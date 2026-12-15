import operator

from iced_x86 import Code, Decoder, FlowControl, Instruction, Mnemonic, Register

from ..generator import leaf_operation
from .junk import _dead, _erase, _slot

_SUB = bytes.fromhex("89542410894c24088b442410f7d08b4c24088d440101c3")


def _parity(seq, seed):
    # TRUE_1 compares consecutive counters in either order
    if len(seq) != 17 or seq[-1].mnemonic != Mnemonic.JNE:
        return False
    if not all(
        seq[i].is_ip_rel_memory_operand
        and seq[i].ip_rel_memory_address == seed
        and seq[i].code == Code.MOV_R32_RM32
        for i in (0, 7)
    ):
        return False
    if seq[0].op0_register != Register.EAX or seq[7].op0_register != Register.ECX:
        return False
    for i, reg in ((1, Register.EAX), (8, Register.ECX)):
        if (
            seq[i].code
            not in (Code.ADD_EAX_IMM32, Code.ADD_RM32_IMM32, Code.ADD_RM32_IMM8)
            or seq[i].op0_register != reg
        ):
            return False
    if abs(seq[1].immediate(1) - seq[8].immediate(1)) != 1:
        return False
    if not _slot(seq[6]) or _slot(seq[6]) != _slot(seq[14]):
        return False
    return (
        seq[6].code == Code.MOV_RM32_R32
        and seq[6].op1_register == Register.EAX
        and seq[14].code == Code.MOV_R32_RM32
        and seq[14].op0_register == Register.ECX
        and str(seq[15]) in ("cmp ecx,eax", "cmp eax,ecx")
        and list(map(str, seq[2:6]))
        == ["xor edx,edx", "mov ecx,2", "div ecx", "mov eax,edx"]
        and list(map(str, seq[9:14]))
        == ["xor edx,edx", "mov eax,ecx", "mov ecx,2", "div ecx", "mov eax,edx"]
    )


def _blocks(flow, code):
    edges = {
        int(b["start"], 16): tuple(int(s, 16) for s in b["successors"])
        for b in flow["blocks"]
    }
    starts = sorted(edges)
    pos = {x.ip: i for i, x in enumerate(code) if x.ip in edges}
    if list(pos) != starts or not starts or pos[starts[0]] != 0:
        return {}, {}
    parts = {a: code[pos[a] : pos[b]] for a, b in zip(starts, starts[1:])}
    parts[starts[-1]] = code[pos[starts[-1]] :]
    return parts, edges


def _prune(parts, edges, seed):
    parity = set()
    for a, block in parts.items():
        tail = block[-17:]
        if len(edges[a]) != 2 or not _parity(tail, seed):
            continue
        dest = tail[-1].near_branch_target
        if dest not in edges[a] or dest not in parts:
            continue
        jump = Instruction.create_branch(Code.JMP_REL32_64, dest)
        jump.ip = tail[-1].ip
        block[-1] = jump
        parity.add(a)
        edges[a] = (dest,)
    if not parity:
        return parity
    live = set()
    todo = [min(parts)]
    while todo:
        a = todo.pop()
        if a in live or a not in parts:
            continue
        live.add(a)
        todo.extend(edges[a])
    for a in parts.keys() - live:
        del parts[a]
    return parity


def _discarded_jump(pe, seq, parts):
    # VORTEX arm A jumps straight to the decrement
    if (
        len(seq) != 2
        or seq[0].mnemonic != Mnemonic.NOP
        or seq[1].flow_control != FlowControl.UNCONDITIONAL_BRANCH
    ):
        return False
    target = parts.get(seq[1].near_branch_target, [])
    if (
        len(target) < 3
        or str(target[0]) != "mov edx,1"
        or not _slot(target[1])
        or target[1].op0_register != Register.ECX
        or target[1].code != Code.MOV_R32_RM32
        or target[2].flow_control != FlowControl.CALL
    ):
        return False
    return pe.read_va(target[2].near_branch_target, len(_SUB)) == _SUB


def _grid(pe, seq, uses, parts):

    if len(seq) < 12 or list(map(str, seq[:3])) != [
        "and eax,1",
        "mov edx,eax",
        "mov ecx,3",
    ]:
        return False
    if (
        seq[3].flow_control != FlowControl.CALL
        or leaf_operation(pe, seq[3].near_branch_target) is not operator.add
    ):
        return False
    if list(map(str, seq[6:11])) != [
        "xor edx,edx",
        "mov ecx,2",
        "div ecx",
        "mov eax,edx",
        "add eax,3",
    ]:
        return False
    temp, count = _slot(seq[4]), _slot(seq[11])
    return (
        temp
        and count
        and uses[temp] == [seq[4].ip, seq[5].ip]
        and uses[count] == [seq[11].ip]
        and seq[4].code == seq[11].code == Code.MOV_RM32_R32
        and seq[5].code == Code.MOV_R32_RM32
        and seq[4].op1_register
        == seq[5].op0_register
        == seq[11].op1_register
        == Register.EAX
        and _dead(seq + parts.get(seq[11].next_ip, []), 12)
    )


def _storm(pe, suffix, parts, edges, uses):
    if len(suffix) < 3 or list(map(str, suffix[:2])) != ["and eax,3", "add eax,3"]:
        return False
    count = _slot(suffix[2])
    if (
        not count
        or suffix[2].code != Code.MOV_RM32_R32
        or suffix[2].op1_register != Register.EAX
        or not _dead(suffix + parts.get(suffix[2].next_ip, []), 3)
    ):
        return False
    for start, block in parts.items():
        if len(block) != 7 or len(edges[start]) != 2 or _slot(block[1]) != count:
            continue
        if not _discarded_decrement(pe, block) or uses[count] != [
            suffix[2].ip,
            block[1].ip,
            block[3].ip,
            block[4].ip,
        ]:
            continue
        dest, other = edges[start]
        branch = parts.get(other, [])
        if len(branch) != 3 or list(map(str, branch[:2])) != [
            "xor eax,eax",
            "cmp eax,1",
        ]:
            continue
        if len(edges[other]) == 1 and branch[2].mnemonic == Mnemonic.JMP:
            last = edges[other][0]
            if branch[2].near_branch_target != last:
                continue
        elif (
            len(edges[other]) == 2
            and edges[other][0] == dest
            and branch[2].mnemonic == Mnemonic.JE
        ):
            last = edges[other][1]
        else:
            continue
        if (
            last not in parts
            or edges[last] != (dest,)
            or len(parts[last]) != 17
            or parts[last][-1].mnemonic != Mnemonic.JMP
        ):
            continue
        if any(
            other in edges[x] and x != start or last in edges[x] and x != other
            for x in parts
        ):
            continue
        if (
            not parts.get(dest)
            or parts[dest][0].code != Code.MOV_R32_RM32
            or parts[dest][0].op0_register != Register.EAX
        ):
            continue
        jump = Instruction.create_branch(Code.JMP_REL32_64, dest)
        jump.ip = start
        block[:] = [jump]
        parts[other].clear()
        parts[last].clear()
        return True
    return False


def _discarded_decrement(pe, block):
    return (
        str(block[0]) == "mov edx,1"
        and block[1].code == Code.MOV_R32_RM32
        and block[1].op0_register == Register.ECX
        and block[2].flow_control == FlowControl.CALL
        and pe.read_va(block[2].near_branch_target, len(_SUB)) == _SUB
        and block[3].code == Code.MOV_RM32_R32
        and block[3].op1_register == Register.EAX
        and block[4].code == Code.MOV_R32_RM32
        and block[4].op0_register == Register.EAX
        and str(block[5]) == "test eax,eax"
        and block[6].mnemonic == Mnemonic.JBE
    )


def _throws(pe, target):
    # _CxxThrowException raises a noncontinuable exception
    imports = {
        i.address
        for lib in getattr(pe.pe, "DIRECTORY_ENTRY_IMPORT", ())
        for i in lib.imports
        if i.name == b"RaiseException"
    }
    tail = []
    for ins in Decoder(64, pe.read_va(target, 256) or b"", ip=target):
        if ins.is_invalid or ins.mnemonic == Mnemonic.RET:
            return False
        if (
            ins.flow_control == FlowControl.INDIRECT_CALL
            and ins.is_ip_rel_memory_operand
            and ins.ip_rel_memory_address in imports
        ):
            return (
                len(tail) >= 6
                and str(tail[-6]) == "mov edx,1"
                and str(tail[-4]) == "mov ecx,0E06D7363h"
                and str(tail[-2]) == "mov r8d,4"
            )
        tail.append(ins)
    return False


def _fault_value(pe, seq, uses):
    # the only use follows an unconditional throw
    if len(seq) < 22 or list(map(str, seq[2:6])) != [
        "cdq",
        "mov ecx,0Ah",
        "idiv ecx",
        "mov eax,edx",
    ]:
        return False
    if list(map(str, seq[7:10])) != ["shl ecx,5", "add ecx,eax", "mov eax,ecx"] or list(
        map(str, seq[13:19])
    ) != [
        "shr edx,8",
        "and edx,0FFh",
        "add edx,ecx",
        "mov ecx,edx",
        "xor ecx,eax",
        "mov eax,ecx",
    ]:
        return False
    if (
        not all(
            _slot(seq[i]) and seq[i].code == Code.MOV_R32_RM32 for i in (1, 6, 10, 12)
        )
        or str(seq[11]) != "and ecx,0FFh"
    ):
        return False
    temp, result = _slot(seq[0]), _slot(seq[19])
    if (
        not temp
        or not result
        or seq[0].code != Code.MOV_RM32_R32
        or seq[19].code != Code.MOV_RM32_R32
        or seq[0].op1_register != Register.EAX
        or seq[19].op1_register != Register.EAX
    ):
        return False
    if (
        uses[temp] != [seq[0].ip, seq[1].ip]
        or len(uses[result]) != 2
        or not _dead(seq, 20)
    ):
        return False
    return any(
        x.flow_control == FlowControl.CALL
        and x.ip < uses[result][1]
        and _throws(pe, x.near_branch_target)
        for x in seq[20:]
    )


def _heavy(pe, seq, seed):
    if len(seq) != 25 or any(a.next_ip != b.ip for a, b in zip(seq, seq[1:])):
        return
    first, second, result = map(_slot, (seq[1], seq[4], seq[6]))
    if not first or not second or not result or len({first, second, result}) != 3:
        return
    if not (
        seq[0].mnemonic == Mnemonic.XOR
        and seq[0].op0_register == Register.EAX
        and seq[2].is_ip_rel_memory_operand
        and seq[2].ip_rel_memory_address == seed
        and seq[2].code == Code.MOV_R32_RM32
        and seq[2].op0_register == Register.EAX
        and seq[3].mnemonic == Mnemonic.ADD
        and seq[3].op0_register == Register.EAX
        and all(
            seq[k].code == Code.MOV_RM32_R32 and seq[k].op1_register == Register.EAX
            for k in (1, 4)
        )
    ):
        return
    # XORs with arithmetic in between don't necessarily cancel.
    ops = (operator.add, operator.xor, operator.sub, operator.add, operator.xor)
    args = (first, second, first, None, second)
    start = seq[6].copy()
    start.op0_register = Register.EAX
    out = [start]
    for i, (op, slot) in enumerate(zip(ops, args)):
        arg, load, call, store = seq[5 + 4 * i : 9 + 4 * i]
        if not (
            arg.op0_register == Register.EDX
            and load.code == Code.MOV_R32_RM32
            and load.op0_register == Register.ECX
            and _slot(load) == result
            and call.code == Code.CALL_REL32_64
            and store.code == Code.MOV_RM32_R32
            and store.op1_register == Register.EAX
            and _slot(store) == result
        ):
            return
        target = call.near_branch_target
        if op == operator.sub:
            if pe.read_va(target, len(_SUB)) != _SUB:
                return
        elif leaf_operation(pe, target) != op:
            return
        if slot is None:
            if arg.code != Code.MOV_R32_IMM32:
                return
            out.append(
                Instruction.create_reg_u32(
                    Code.ADD_EAX_IMM32, Register.EAX, arg.immediate32
                )
            )
        else:
            if arg.code != Code.MOV_R32_RM32 or _slot(arg) != slot:
                return
            step = arg.copy()
            step.code = {
                operator.add: Code.ADD_R32_RM32,
                operator.xor: Code.XOR_R32_RM32,
                operator.sub: Code.SUB_R32_RM32,
            }[op]
            step.op0_register = Register.EAX
            out.append(step)
        out.append(store)
    return out


def _pair(store, load, reg, uses):
    slot = _slot(store)
    return (
        slot
        and _slot(load) == slot
        and store.code == Code.MOV_RM32_R32
        and store.op1_register == Register.EAX
        and load.code == Code.MOV_R32_RM32
        and load.op0_register == reg
        and uses[slot] == [store.ip, load.ip]
        and not any(
            (slot[0], slot[1] + delta) in uses for delta in (-3, -2, -1, 1, 2, 3)
        )
    )


def _combine(pe, call, load):
    if (
        call.code != Code.CALL_REL32_64
        or load.code != Code.MOV_R32_RM32
        or load.op0_register != Register.ECX
    ):
        return
    op = leaf_operation(pe, call.near_branch_target)
    if op not in (operator.add, operator.xor):
        return
    step = load.copy()
    step.code = Code.ADD_R32_RM32 if op is operator.add else Code.XOR_R32_RM32
    step.op0_register = Register.EAX
    return step


def _update(pe, seq, seed, uses):
    # GRID, VORTEX and STORM spill both operands before the seed update
    if (
        len(seq) >= 7
        and _pair(seq[0], seq[3], Register.EDX, uses)
        and _pair(seq[2], seq[4], Register.ECX, uses)
    ):
        load, store = seq[1], seq[6]
        if (
            load.code == Code.MOV_R32_RM32
            and load.op0_register == Register.EAX
            and store.code == Code.MOV_RM32_R32
            and store.op1_register == Register.EAX
            and all(
                x.is_ip_rel_memory_operand and x.ip_rel_memory_address == seed
                for x in (load, store)
            )
        ):
            source = load.copy()
            source.op0_register = Register.ECX
            if step := _combine(pe, seq[5], source):
                return 7, [step, store]
    # Runtime adds this to the decision word, STORM uses it as a key
    if (
        len(seq) >= 7
        and _pair(seq[0], seq[1], Register.EDX, uses)
        and _pair(seq[4], seq[5], Register.EAX, uses)
    ):
        if (
            _slot(seq[2])
            and _slot(seq[2]) == _slot(seq[6])
            and seq[6].code == Code.MOV_RM32_R32
            and seq[6].op1_register == Register.EAX
        ):
            if step := _combine(pe, seq[3], seq[2]):
                return 7, [step, seq[6]]
    if (
        len(seq) >= 4
        and str(seq[0]) == "mov edx,eax"
        and _slot(seq[1])
        and _slot(seq[3])
        and seq[3].code == Code.MOV_RM32_R32
        and seq[3].op1_register == Register.EAX
    ):
        if step := _combine(pe, seq[2], seq[1]):
            return 4, [step, seq[3]]


def _fold_result(pe, seq, seed, uses):
    if (
        len(seq) >= 16
        and _slot(seq[0])
        and _slot(seq[0]) == _slot(seq[11])
        and list(map(str, seq[2:8]))
        == [
            "shr eax,8",
            "xor edx,edx",
            "mov ecx,8",
            "div ecx",
            "mov eax,edx",
            "mov eax,eax",
        ]
        and seq[8].code == Code.LEA_R64_M
        and seq[8].op0_register == Register.RCX
        and seq[8].is_ip_rel_memory_operand
        and str(seq[9]) == "movsx eax,byte ptr [rcx+rax]"
        and str(seq[10]) == "and eax,7"
        and seq[11].op0_register == Register.ECX
        and list(map(str, seq[12:14])) == ["and ecx,3", "add ecx,2"]
        and seq[14].code == Code.MOV_R32_RM32
        and seq[14].op0_register == Register.EDX
        and _slot(seq[14])
        and str(seq[15]) == "shr edx,cl"
    ):
        return 3, 8, [Instruction.create_reg_i32(Code.AND_RM32_IMM8, Register.EAX, 7)]
    for offset in (0, 1, 6):
        result = _update(pe, seq[offset:], seed, uses)
        if not result:
            continue
        length, steps = result
        end = offset + length
        if any(a.next_ip != b.ip for a, b in zip(seq[: end - 1], seq[1:end])):
            return
        if offset == 1 and (
            seq[0].mnemonic != Mnemonic.XOR or seq[0].op0_register != Register.EAX
        ):
            continue
        if offset == 6:
            if not (
                all(_slot(x) and x.code == Code.MOV_R32_RM32 for x in seq[:2])
                and seq[0].op0_register == Register.ECX
                and seq[1].op0_register == Register.EDX
                and str(seq[2]) in ("add edx,ecx", "xor edx,ecx")
                and list(map(str, seq[3:6]))
                == ["mov ecx,edx", "xor ecx,eax", "mov eax,ecx"]
            ):
                continue
            steps = [
                *seq[:3],
                Instruction.create_reg_reg(
                    Code.XOR_R32_RM32, Register.EAX, Register.EDX
                ),
                *steps,
            ]
            offset = 0
        return offset, end, steps


def _true2_tail(seq, seed):
    if len(seq) != 42 or any(a.next_ip != b.ip for a, b in zip(seq, seq[1:])):
        return False
    for indices in ((0, 5, 14, 24, 34), (1, 6, 15, 25, 35)):
        slot = _slot(seq[indices[0]])
        if not slot or any(_slot(seq[i]) != slot for i in indices):
            return False
    for i, reg in zip(
        (0, 1, 5, 6, 12, 14, 15, 23, 24, 25, 33, 34, 35),
        (
            Register.EAX,
            Register.ECX,
            Register.ECX,
            Register.EDX,
            Register.EAX,
            Register.ECX,
            Register.EDX,
            Register.EAX,
            Register.ECX,
            Register.EDX,
            Register.ECX,
            Register.EDX,
            Register.EDI,
        ),
    ):
        if seq[i].code != Code.MOV_R32_RM32 or seq[i].op0_register != reg:
            return False
    if not all(
        seq[i].is_ip_rel_memory_operand and seq[i].ip_rel_memory_address == seed
        for i in (12, 23, 33)
    ):
        return False
    a, b = seq[28], seq[38]
    if not (
        a.code == b.code == Code.LEA_R32_M
        and a.op0_register == Register.EAX
        and b.op0_register == Register.ECX
        and (a.memory_base, a.memory_index) == (Register.RCX, Register.RAX)
        and (b.memory_base, b.memory_index) == (Register.RDX, Register.RCX)
        and a.memory_index_scale == b.memory_index_scale == 1
        and a.memory_displacement == b.memory_displacement
    ):
        return False
    ops = list(map(str, seq))
    return (
        ops[2:5] == ["xor ecx,eax", "mov eax,ecx", "or eax,0F00DFACEh"]
        and ops[7:9] == ops[16:18] == ops[26:28] == ["xor edx,ecx", "mov ecx,edx"]
        and ops[9:11] == ["or ecx,0F00DFACEh", "cmp ecx,eax"]
        and ops[13] == "and eax,0FFh"
        and ops[18:22] == ["and ecx,0FFh", "xor ecx,eax", "mov eax,ecx", "cmp eax,100h"]
        and ops[29:33] == ["xor edx,edx", "mov ecx,2", "div ecx", "mov eax,edx"]
        and ops[36:38] == ["xor edi,edx", "mov edx,edi"]
        and ops[39:41] == ["and ecx,1", "cmp ecx,eax"]
        and [seq[i].mnemonic for i in (11, 22, 41)]
        == [Mnemonic.JNE, Mnemonic.JAE, Mnemonic.JE]
    )


def _fold_true2(parts, edges, seed):
    starts = list(parts)
    incoming = {}
    for src, targets in edges.items():
        for dst in targets:
            incoming.setdefault(dst, set()).add(src)
    for a, b, c in zip(starts, starts[1:], starts[2:]):
        if len(parts[a]) != 12 or len(parts[b]) != 11 or len(parts[c]) != 19:
            continue
        if incoming.get(b) != {a} or incoming.get(c) != {b}:
            continue
        seq = parts[a] + parts[b] + parts[c]
        if not _true2_tail(seq, seed):
            continue
        keep = seq[33:40]
        keep[0].ip = a
        parts[a] = keep + [
            seq[3],
            seq[40],
            Instruction.create_branch(Code.JMP_REL32_64, seq[41].near_branch_target),
        ]
        parts[b].clear()
        parts[c].clear()


def simplify_consumers(pe, flow, code, retained, seed):
    # assumes a stable seed within each predicate
    if set(retained.values()) != {seed} or flow.get("unresolved_transfers"):
        return
    parts, edges = _blocks(flow, code)
    if not parts:
        return
    parity = _prune(parts, edges, seed)
    uses = {}
    for block in parts.values():
        for ins in block:
            if slot := _slot(ins):
                uses.setdefault(slot, []).append(ins.ip)
    for block in parts.values():
        for i in reversed(
            [i for i, x in enumerate(block) if x.ip in retained and i >= 11]
        ):
            suffix = block[i + 1 :]
            if steps := _heavy(pe, suffix[:25], seed):
                block[i + 6 : i + 26] = steps
            elif folded := _fold_result(pe, suffix, seed, uses):
                start, end, steps = folded
                block[i + 1 + start : i + 1 + end] = steps
            elif _discarded_jump(pe, suffix, parts):
                _erase(block, i - 11, i + 1, parts)
            elif _storm(pe, suffix, parts, edges, uses):
                _erase(block, i - 11, i + 4, parts)
            elif _fault_value(pe, suffix, uses):
                _erase(block, i - 11, i + 21, parts)
            elif _grid(pe, suffix, uses, parts):
                _erase(block, i - 11, i + 13, parts)
    for a in parity & parts.keys():
        block = parts[a]
        tail = block[-17:]
        if len(tail) < 17:  # optional in STORM
            continue
        mask = Instruction.create_reg_i32(Code.AND_RM32_IMM8, Register.EAX, 1)
        remainder = Instruction.create_reg_reg(
            Code.MOV_R32_RM32, Register.EDX, Register.EAX
        )
        block[-17:] = [
            tail[0],
            tail[1],
            mask,
            *tail[6:9],
            tail[10],
            mask.copy(),
            remainder,
            *tail[14:16],
            tail[-1],
        ]
    _fold_true2(parts, edges, seed)
    code[:] = [ins for block in parts.values() for ins in block]
