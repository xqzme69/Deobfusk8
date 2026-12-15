import operator
from collections import defaultdict, deque

from iced_x86 import (
    Code,
    FlowControl,
    Instruction,
    InstructionInfoFactory,
    MemorySizeExt,
    Mnemonic,
    Register,
)

from .compact import _dead_registers, _effect, _remove, _successors
from .junk import _slot


def _header(code, site, cases):
    if site < 15:
        return
    seq = code[site - 15 : site + 1]
    state, count, temp = (_slot(seq[i]) for i in (0, 2, 8))
    if not all((state, count, temp)) or len({state, count, temp}) != 3:
        return
    if any(
        base != Register.RSP or pos < 32 or pos % 4
        for base, pos in (state, count, temp)
    ):
        return
    if not (
        seq[0].code == seq[2].code == seq[9].code == Code.CMP_RM32_IMM8
        and seq[0].immediate8 < len(cases)
        and 0 < seq[2].immediate8 < 128
        and seq[9].immediate8 == len(cases) - 1
        and seq[1].mnemonic == Mnemonic.JE
        and seq[3].mnemonic == Mnemonic.JGE
        and seq[1].near_branch_target == seq[3].near_branch_target
        and seq[10].mnemonic == Mnemonic.JA
        and tuple(_slot(seq[i]) for i in (4, 6, 7, 9, 11))
        == (count, count, state, temp, temp)
        and seq[4].code == seq[7].code == Code.MOV_R32_RM32
        and seq[6].code == seq[8].code == Code.MOV_RM32_R32
        and seq[4].op0_register == seq[7].op0_register == Register.EAX
        and seq[6].op1_register == seq[8].op1_register == Register.EAX
        and str(seq[5]) == "inc eax"
        and seq[11].code == Code.MOVSXD_R64_RM32
        and seq[11].op0_register == Register.RAX
        and seq[12].code == Code.LEA_R64_M
        and seq[12].op0_register == Register.RCX
        and seq[13].code == Code.MOV_R32_RM32
        and seq[13].op0_register == Register.EAX
        and seq[13].memory_base == Register.RCX
        and seq[13].memory_index == Register.RAX
        and seq[13].memory_index_scale == 4
        and str(seq[14]) == "add rax,rcx"
        and str(seq[15]) == "jmp rax"
    ):
        return
    return state, count, temp


def _fresh_case(code, first, flags):
    # case entry must be independent of the address, base and flags
    info = InstructionInfoFactory()
    unknown = 3 | (flags << 16)
    for x in code[first:]:
        uses, defs, _ = _effect(info, x)
        if uses & unknown or x.flow_control != FlowControl.NEXT:
            return False
        unknown &= ~defs
        if not unknown:
            return True
    return False


def _routes(code, edges, head, site, out, slots, cases):
    state, count, temp = slots
    preds = defaultdict(set)
    for j, targets in enumerate(edges):
        for target in targets:
            preds[target].add(j)
    # watch for a zeroed return register on the way back
    tails = {head: None}
    pending = [head]
    for node in pending:
        for i in preds[node]:
            if i in tails or i >= out:
                continue
            if str(code[i]) == "xor eax,eax":
                tails[i] = code[i]
            elif code[i].flow_control == FlowControl.UNCONDITIONAL_BRANCH:
                tails[i] = tails[node]
            else:
                continue
            pending.append(i)
    for i in range(head + 1, site + 1):
        if preds[i] != {i - 1}:
            return
    if any(dst < head for path in edges[head:] for dst in path):
        return
    if any(dst < out for path in edges[out:] for dst in path):
        return
    for x in code[out:]:
        if x.flow_control in (FlowControl.CALL, FlowControl.RETURN):
            break
        if x.rflags_read or x.flow_control != FlowControl.NEXT:
            return
        if x.rflags_modified == code[site - 1].rflags_modified:
            break
    stores = {}
    initial = None
    for j, x in enumerate(code):
        if head <= j <= site:
            continue
        if j < out and (
            x.op0_register == Register.RSP or x.op1_register == Register.RSP
        ):
            return
        if x.memory_base != Register.RSP:
            continue
        if x.memory_index != Register.NONE or (x.mnemonic == Mnemonic.LEA and j < out):
            return
        offset = x.memory_displacement
        width = MemorySizeExt.size(x.memory_size) or 1
        if not any(offset < pos + 4 and offset + width > pos for _, pos in slots):
            continue
        slot = _slot(x)
        if slot == count and x.mnemonic == Mnemonic.CMP and width == 4:
            continue
        if x.code != Code.MOV_RM32_IMM32:
            return
        if slot == count and j < head and x.immediate32 == 0 and initial is None:
            initial = j
        elif slot == state and j < out and x.immediate32 < len(cases):
            end = j + 1
            while end not in tails:
                if (
                    end >= out
                    or preds[end] != {end - 1}
                    or edges[end] != (end + 1,)
                    or _slot(code[end]) == state
                ):
                    return
                end += 1
            stores[j] = (end, x.immediate32, tails[end])
        else:
            return
    if initial is None or any(edges[j] != (j + 1,) for j in range(head)):
        return
    return stores


_COMPARE = {
    Mnemonic.JE: operator.eq,
    Mnemonic.JNE: operator.ne,
    Mnemonic.JGE: operator.ge,
    Mnemonic.JG: operator.gt,
    Mnemonic.JL: operator.lt,
    Mnemonic.JLE: operator.le,
}


def _counts(code, edges, routes, head, out, cases, stop, bound):
    next_state = {end - 1: state for end, state, _ in routes.values()}
    incoming = defaultdict(int)
    for path in edges:
        for dst in path:
            incoming[dst] += 1
    counter = _slot(code[head + 2])
    decisions = defaultdict(set)
    counts = defaultdict(set)
    seen = set()
    queue = deque([(0, 0)])
    while queue:
        j, n = queue.popleft()
        if (j, n) in seen or j == out:
            continue
        if j >= out or j == head:
            return
        seen.add((j, n))
        if j in next_state:
            state = next_state[j]
            if state == stop:
                continue
            dst = cases[state]
            counts[dst].add(n)
            if n < bound:
                queue.append((dst, n + 1))
        elif (
            j > head
            and incoming[j] == 1
            and edges[j - 1] == (j,)
            and code[j].mnemonic in _COMPARE
            and code[j - 1].code == Code.CMP_RM32_IMM8
            and _slot(code[j - 1]) == counter
            and code[j - 1].immediate8 < 128
        ):
            take = _COMPARE[code[j].mnemonic](n, code[j - 1].immediate8)
            decisions[j].add(take)
            queue.append((edges[j][0 if take else 1], n))
        else:
            queue.extend((k, n) for k in edges[j])
    return counts, {j: next(iter(v)) for j, v in decisions.items() if len(v) == 1}


def thread_dispatch(code, tables):
    if len(tables) != 1:
        return
    address, (_, targets) = next(iter(tables.items()))
    positions = {x.ip: j for j, x in enumerate(code) if x.ip}
    site = positions.get(address)
    if site is None or len(set(targets)) != len(targets):
        return
    slots = _header(code, site, targets)
    if not slots:
        return
    head = site - 15
    stop = code[head].immediate8
    bound = code[head + 2].immediate8
    exit_va = code[head + 1].near_branch_target
    out = positions.get(exit_va)
    edges = _successors(code, tables)
    if out is None or edges is None:
        return
    cases = edges[site]
    if not all(site < j < out for j in cases):
        return
    routes = _routes(code, edges, head, site, out, slots, cases)
    if not routes:
        return
    paths = _counts(code, edges, routes, head, out, cases, stop, bound)
    if not paths:
        return
    counts, decisions = paths
    if not counts or not all(
        _fresh_case(code, j, code[site - 1].rflags_modified) for j in counts
    ):
        return
    if any(
        j != site and set(path).intersection(counts) for j, path in enumerate(edges)
    ):
        return
    result = []
    j = 0
    while j < len(code):
        x = code[j]
        if j in decisions:
            x = (
                Instruction.create_branch(Code.JMP_REL32_64, x.near_branch_target)
                if decisions[j]
                else Instruction.create(Code.NOPD)
            )
            x.ip = code[j].ip
        if j in counts:
            guard = []
            if bound in counts[j]:
                guard = [code[head + 2].copy(), code[head + 3].copy()]
            inc = code[head + 6].copy()
            inc.code = Code.INC_RM32
            guard.append(inc)
            for op in guard:
                op.ip = 0
            guard[0].ip = x.ip
            result.extend(guard)
            x = x.copy()
            x.ip = 0
        if j in routes:
            end, state, zero = routes[j]
            first = len(result)
            result.extend(code[j + 1 : end])
            if zero is not None:
                z = zero.copy()
                z.ip = 0
                result.append(z)
            exhausted = counts.get(cases[state]) == {bound}
            target = exit_va if state == stop or exhausted else targets[state]
            result.append(Instruction.create_branch(Code.JMP_REL32_64, target))
            result[first] = result[first].copy()
            result[first].ip = x.ip
            j = end
        else:
            result.append(x)
            j += 1
    edges = _successors(result, tables)
    if edges is None:
        return
    seen = set()
    pending = [0]
    while pending:
        j = pending.pop()
        if j not in seen:
            if result[j].ip in (address, code[head].ip):
                return
            seen.add(j)
            pending.extend(edges[j])
    kept = [result[j] for j in sorted(seen)]
    edges = _successors(kept, {})
    if edges is not None:
        return _remove(kept, _dead_registers(kept, edges), set())
