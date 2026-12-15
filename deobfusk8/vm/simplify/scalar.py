from collections import defaultdict, deque

from iced_x86 import (
    Code,
    Decoder,
    FlowControl,
    Instruction,
    InstructionInfoFactory,
    MemorySizeExt,
    Mnemonic,
    OpAccess,
    OpKind,
    Register,
    RegisterExt,
)

from .compact import _effect, _register_mask


def _control(edges, exit_node):
    parents = defaultdict(set)
    for node, successors in edges.items():
        for dst in successors:
            if dst not in edges:
                return
            parents[dst].add(node)
    seen, order = set(), []
    work = [(exit_node, False)]
    while work:
        node, leave = work.pop()
        if leave:
            order.append(node)
        elif node not in seen:
            seen.add(node)
            work.append((node, True))
            work.extend((pred, False) for pred in parents[node])
    if len(seen) != len(edges):
        return
    rank = {addr: i for i, addr in enumerate(order)}
    parent = {exit_node: exit_node}
    changed = True
    while changed:
        changed = False
        for node in reversed(order[:-1]):
            paths = [s for s in edges[node] if s in parent]
            if not paths:
                continue
            common = paths[0]
            for other in paths[1:]:
                while common != other:
                    if rank[common] < rank[other]:
                        common = parent[common]
                    else:
                        other = parent[other]
            if parent.get(node) != common:
                changed = True
                parent[node] = common
    controls = defaultdict(set)
    for node, successors in edges.items():
        for dst in successors:
            while dst != parent[node]:
                controls[dst].add(node)
                dst = parent[dst]
    return parents, controls, parent


def _slice(effects, edges, exit_node):
    graph = _control(edges, exit_node)
    if graph is None:
        return
    parents, controls, parent = graph
    live = defaultdict(int)
    kept = defaultdict(set)
    branches = set()
    queue = deque([exit_node])
    while queue:
        node = queue.popleft()
        needed = _register_mask(Register.RAX) if node == exit_node else 0
        for dst in edges[node]:
            needed |= live[dst]
        for j in reversed(range(len(effects[node]))):
            uses, defs, opaque = effects[node][j]
            if not (
                needed & defs or (node in branches and j == len(effects[node]) - 1)
            ):
                continue
            if opaque:
                return
            kept[node].add(j)
            needed = (needed & ~defs) | uses
        if kept[node] or node == exit_node:
            for head in controls[node] - branches:
                branches.add(head)
                queue.append(head)
        if live[node] != needed:
            live[node] = needed
            queue.extend(parents[node])
    return live, kept, branches, parent


def _emit(blocks, edges, first, exit_node, epilogue, result):
    _, kept, branches, parent = result
    paths = {
        node: [blocks[node][j] for j in sorted(indices)]
        for node, indices in kept.items()
        if indices
    }
    paths.setdefault(exit_node, []).extend(epilogue)

    def follow(node):
        while node not in paths:
            node = parent[node]
        return node

    start = follow(first)
    order = [start, *sorted(paths.keys() - {start})]
    code = []
    for j, node in enumerate(order):
        body = paths[node]
        if node == exit_node:
            code.extend(body)
            continue
        if node in branches:
            last = body[-1]
            if last.flow_control != FlowControl.CONDITIONAL_BRANCH or set(
                edges[node]
            ) != {last.next_ip, last.near_branch_target}:
                return
            body[-1] = last.copy()
            body[-1].near_branch64 = paths[follow(last.near_branch_target)][0].ip
            dst = follow(last.next_ip)
        else:
            dst = follow(parent[node])
        code.extend(body)
        if j + 1 == len(order) or order[j + 1] != dst:
            code.append(Instruction.create_branch(Code.JMP_REL32_64, paths[dst][0].ip))
    return code


def _signed(x):
    return x - (1 << 64) if x >= 1 << 63 else x


def _frame(pe, entry, u, last):
    if u.Flags or u.FrameRegister:
        return
    codes = u.UnwindCodes
    if not codes or codes[0].struct.UnwindOp not in (1, 2):
        return
    size = codes[0].get_alloc_size()
    if any(c.struct.UnwindOp != 0 for c in codes[1:]):
        return
    saved = [Register.RAX + c.struct.Reg for c in codes[1:]]
    delta = size + 8 * len(saved)
    n = len(saved) + 2
    if len(last) < n:
        return
    epilogue = last[-n:]
    add = epilogue[0]
    if (
        add.code not in (Code.ADD_RM64_IMM32, Code.ADD_RM64_IMM8)
        or add.op0_register != Register.RSP
        or add.immediate(1) != size
        or epilogue[-1].code != Code.RETNQ
    ):
        return
    for x, reg in zip(epilogue[1:-1], saved):
        if x.code != Code.POP_R64 or x.op0_register != reg:
            return
    fp = None
    homes = set()
    pushes = 0
    for x in Decoder(64, pe.read_va(entry, u.SizeOfProlog) or b"", ip=entry):
        if x.code == Code.PUSH_R64:
            pushes += 8
        elif (
            x.code == Code.LEA_R64_M
            and x.op0_register == Register.RBP
            and x.memory_base == Register.RSP
            and x.memory_index == Register.NONE
        ):
            fp = delta - pushes + _signed(x.memory_displacement)
        elif (
            x.code in (Code.MOV_RM32_R32, Code.MOV_RM64_R64)
            and x.memory_base == Register.RSP
            and x.memory_index == Register.NONE
        ):
            offset = _signed(x.memory_displacement) - pushes
            args = (Register.RCX, Register.RDX, Register.R8, Register.R9)
            if (
                offset in (8, 16, 24, 32)
                and RegisterExt.full_register(x.op1_register) == args[offset // 8 - 1]
            ):
                homes.update(
                    range(
                        delta + offset,
                        delta + offset + MemorySizeExt.size(x.memory_size),
                    )
                )
    if pushes != delta - size:
        return
    return size, delta, fp, homes, epilogue


def _safe_div(block, j):
    ins = block[j]
    if ins.code != Code.DIV_RM32 or ins.op0_kind != OpKind.REGISTER:
        return False
    prev = block[max(j - 7, 0) : j]
    if not prev:
        return False
    # stock selectors divide a zero-extended DWORD
    for k in range(len(prev) - 1, -1, -1):
        if str(prev[k]) == "xor edx,edx":
            break
        if prev[k].mnemonic not in (Mnemonic.MOV, Mnemonic.LEA) or (
            RegisterExt.full_register(prev[k].op0_register) == Register.RDX
        ):
            return False
    else:
        return False
    load = prev[-1]
    if load.code == Code.MOV_R32_IMM32 and load.op0_register == ins.op0_register:
        return load.immediate32 != 0
    if ins.op0_register != Register.ECX:
        return False
    # both MSVC forms of (junk() & 3) + 5
    if len(prev) >= 4 and [str(x) for x in prev[-4:-1]] == [
        "and eax,3",
        "xor edx,edx",
        "lea ecx,[rax+5]",
    ]:
        return load.code == Code.MOV_R32_RM32 and load.op0_register == Register.EAX
    if len(prev) == 7 and [str(x) for x in prev[:2]] == ["and eax,3", "add eax,5"]:
        save = prev[2]
        return (
            save.code == Code.MOV_RM32_R32
            and save.op1_register == Register.EAX
            and load.code == Code.MOV_R32_RM32
            and load.op0_register == Register.ECX
            and save.memory_base == load.memory_base == Register.RSP
            and save.memory_displacement == load.memory_displacement
            and all(x.op0_kind == OpKind.REGISTER for x in prev[3:6])
        )
    return False


def _clock_import(pe, target):
    imports = {
        i.address
        for dll in getattr(pe.pe, "DIRECTORY_ENTRY_IMPORT", ())
        for i in dll.imports
        if i.name in (b"_time64", b"time")
    }
    if target in imports:
        return True
    # /Od wraps _time64 in time()
    body = list(Decoder(64, pe.read_va(target, 26) or b"", ip=target))
    return (
        len(body) >= 6
        and list(map(str, body[:3]))
        == ["mov [rsp+8],rcx", "sub rsp,28h", "mov rcx,[rsp+30h]"]
        and body[3].code == Code.CALL_RM64
        and body[3].is_ip_rel_memory_operand
        and body[3].ip_rel_memory_address in imports
        and list(map(str, body[4:6])) == ["add rsp,28h", "ret"]
    )


def _bounded_indices(block, effects):
    # /O2: n % 28 via mulhi(n, 0x24924925) and a correction
    words = {}
    for x, (_, defs, _) in zip(block, effects):
        if x.memory_index_scale == 8 and x.mnemonic in (Mnemonic.MOV, Mnemonic.CALL):
            if words.get(x.memory_index) != "remainder":
                return False
        dest = RegisterExt.full_register(x.op0_register)
        lhs = words.get(dest)
        rhs = words.get(RegisterExt.full_register(x.op1_register))
        value = high = None
        if x.code == Code.MOV_R32_IMM32:
            value = x.immediate32
        elif x.code == Code.BTR_RM32_IMM8 and x.immediate8 == 31:
            value = ("source", x.ip)
        elif x.code == Code.MUL_RM32 and words.get(Register.RAX) == 0x24924925 and lhs:
            high = ("high", lhs)
        elif x.code == Code.DIV_RM32 and lhs == 28:
            high = "remainder"
        elif x.mnemonic == Mnemonic.MOV and x.op1_kind == OpKind.REGISTER:
            value = rhs
        elif x.mnemonic == Mnemonic.SUB and lhs:
            if rhs == ("high", lhs):
                value = ("difference", lhs)
            elif rhs == ("multiple", lhs):
                value = "remainder"
        elif x.mnemonic == Mnemonic.SHR and isinstance(lhs, tuple):
            if (
                lhs[0] == "difference"
                and x.op1_kind == OpKind.IMMEDIATE8
                and x.immediate8 == 1
            ):
                value = ("half", lhs[1])
            if (
                lhs[0] == "sum"
                and x.op1_kind == OpKind.IMMEDIATE8
                and x.immediate8 == 4
            ):
                value = ("quotient", lhs[1])
        elif x.mnemonic == Mnemonic.ADD and isinstance(lhs, tuple):
            if lhs[0] == "half" and rhs == ("high", lhs[1]):
                value = ("sum", lhs[1])
        elif x.code == Code.IMUL_R32_RM32_IMM8 and x.immediate8 == 28:
            if isinstance(rhs, tuple) and rhs[0] == "quotient":
                value = ("multiple", rhs[1])
        for reg in tuple(words):
            if defs & _register_mask(reg):
                del words[reg]
        if high is not None:
            words[Register.RDX] = high
        if (
            value is not None
            and x.op0_kind == OpKind.REGISTER
            and RegisterExt.size(x.op0_register) == 4
        ):
            words[dest] = value
    return True


def _stock_calls(pe, blocks, edges, effects, entry, table, clock):
    # an RVA alone doesn't identify the base register
    if not _clock_import(pe, clock):
        return False
    if not all(_bounded_indices(block, effects[a]) for a, block in blocks.items()):
        return False
    starts = {entry: {}}
    pending = deque([entry])
    slot = object()
    while pending:
        addr = pending.popleft()
        values = starts[addr].copy()
        for x, (_, defs, _) in zip(blocks[addr], effects[addr]):
            value = None
            if (
                x.memory_index_scale == 8
                and x.memory_index != Register.NONE
                and values.get(x.memory_base) == table - x.memory_displacement
            ):
                value = slot
            if x.mnemonic == Mnemonic.CALL:
                if x.flow_control == FlowControl.CALL or x.is_ip_rel_memory_operand:
                    dst = (
                        x.ip_rel_memory_address
                        if x.is_ip_rel_memory_operand
                        else x.near_branch_target
                    )
                    if dst != clock or values.get(Register.RCX) != 0:
                        return False
                elif x.op0_kind == OpKind.REGISTER:
                    if values.get(x.op0_register) is not slot:
                        return False
                elif value is not slot:
                    return False
                value = None
            elif x.code == Code.LEA_R64_M and x.is_ip_rel_memory_operand:
                value = x.ip_rel_memory_address
            elif (
                x.mnemonic == Mnemonic.XOR
                and x.op0_register == x.op1_register != Register.NONE
                and RegisterExt.size(x.op0_register) >= 4
            ):
                value = 0
            elif x.mnemonic == Mnemonic.MOV and x.op1_kind == OpKind.REGISTER:
                value = values.get(x.op1_register)
            if defs & 0xFFFF:
                for reg in tuple(values):
                    if defs & _register_mask(reg):
                        del values[reg]
            if value is not None and x.op0_kind == OpKind.REGISTER:
                values[RegisterExt.full_register(x.op0_register)] = value
        for dst in edges[addr]:
            if dst not in starts:
                starts[dst] = values
            else:
                merged = {k: v for k, v in values.items() if starts[dst].get(k) == v}
                if merged == starts[dst]:
                    continue
                starts[dst] = merged
            pending.append(dst)
    return True


def _effects(blocks, frame, seed, table, base, switches):
    size, delta, fp, homes, _ = frame
    frame_regs = _register_mask(Register.RSP) | _register_mask(Register.RBP)
    bits = {}

    def mask(offset, width):
        value = 0
        for pos in range(offset, offset + width):
            value |= 1 << bits.setdefault(pos, 32 + len(bits))
        return value

    allowed = sum(mask(pos, 1) for pos in homes)
    info = InstructionInfoFactory()
    effects = {}
    for addr, block in blocks.items():
        steps = effects[addr] = []
        for j, x in enumerate(block):
            uses, defs, _ = _effect(info, x)
            if (
                x.op0_kind == OpKind.REGISTER
                and 0 < RegisterExt.size(x.op0_register) < 4
                and x.mnemonic not in (Mnemonic.CMP, Mnemonic.TEST)
            ):
                return
            if x.mnemonic == Mnemonic.CALL:
                steps.append((0, defs, True))
                continue
            if defs & frame_regs:
                return
            if x.mnemonic == Mnemonic.DIV and not _safe_div(block, j):
                return
            if x.mnemonic == Mnemonic.NOP:
                steps.append((0, 0, False))
                continue
            if x.mnemonic not in _SCALAR and x.flow_control not in (
                FlowControl.UNCONDITIONAL_BRANCH,
                FlowControl.CONDITIONAL_BRANCH,
                FlowControl.INDIRECT_BRANCH,
            ):
                return
            opaque = (
                x.mnemonic == Mnemonic.RDTSC
                or x.flow_control == FlowControl.INDIRECT_BRANCH
            )
            mem = info.info(x).used_memory()
            if mem:
                if len(mem) != 1 or x.has_segment_prefix:
                    return
                width = MemorySizeExt.size(x.memory_size)
                access = mem[0].access
                if x.memory_base in (Register.RSP, Register.RBP):
                    if (
                        x.memory_index != Register.NONE
                        or not width
                        or (x.memory_base == Register.RBP and fp is None)
                    ):
                        return
                    pos = _signed(x.memory_displacement) + (
                        fp if x.memory_base == Register.RBP else 0
                    )
                    if not (
                        32 <= pos
                        and pos + width <= size
                        or delta + 8 <= pos
                        and pos + width <= delta + 40
                    ):
                        return
                    slot = mask(pos, width)
                    if access != OpAccess.WRITE:
                        uses |= slot
                    if access in (OpAccess.WRITE, OpAccess.READ_WRITE):
                        defs |= slot
                    uses &= ~frame_regs
                elif x.is_ip_rel_memory_operand:
                    if x.ip_rel_memory_address != seed or width != 4:
                        return
                    opaque = True
                elif access == OpAccess.READ and (
                    x.ip in switches
                    or (x.mnemonic == Mnemonic.MOVSX and width == 1)
                    or (
                        x.mnemonic == Mnemonic.MOV
                        and x.memory_index_scale == 8
                        and x.memory_displacement == table - base
                    )
                ):
                    opaque = True
                else:
                    return
            elif uses & frame_regs:
                return
            if x.code in (Code.MOV_RM32_R32, Code.MOV_RM64_R64) and (
                RegisterExt.full_register(x.op1_register)
                in (Register.RSP, Register.RBP)
            ):
                return
            steps.append((uses, defs, opaque))
    return effects, allowed


_SCALAR = {
    Mnemonic.ADD,
    Mnemonic.AND,
    Mnemonic.BTR,
    Mnemonic.CMP,
    Mnemonic.DEC,
    Mnemonic.DIV,
    Mnemonic.IMUL,
    Mnemonic.INC,
    Mnemonic.LEA,
    Mnemonic.MOV,
    Mnemonic.MOVSX,
    Mnemonic.MOVSXD,
    Mnemonic.MOVZX,
    Mnemonic.MUL,
    Mnemonic.NEG,
    Mnemonic.NOT,
    Mnemonic.OR,
    Mnemonic.RDTSC,
    Mnemonic.SHL,
    Mnemonic.SHR,
    Mnemonic.SUB,
    Mnemonic.TEST,
    Mnemonic.XOR,
}


def scalar_body(pe, entry, unwind, groups, cfg, switches, table, clock, seed):
    if cfg["unresolved_transfers"]:
        return
    edges = {
        int(b["start"], 16): tuple(int(t, 16) for t in b["successors"])
        for b in cfg["blocks"]
    }
    blocks = {block[0].ip: block for block in groups}
    first = entry + unwind.SizeOfProlog
    exits = [a for a, dst in edges.items() if not dst]
    if len(exits) != 1 or first not in blocks or blocks.keys() != edges.keys():
        return
    exit_node = exits[0]
    frame = _frame(pe, entry, unwind, blocks[exit_node])
    if not frame:
        return
    epilogue = frame[-1]
    blocks[exit_node] = blocks[exit_node][: -len(epilogue)]
    loads = {int(sw["table_load"], 16) for sw in switches}
    analyzed = _effects(blocks, frame, seed, table, pe.base, loads)
    if not analyzed:
        return
    effects, allowed = analyzed
    result = _slice(effects, edges, exit_node)
    if not result or result[0][first] & ~allowed or not result[0][first]:
        return
    if not _stock_calls(pe, blocks, edges, effects, first, table, clock):
        return
    return _emit(blocks, edges, first, exit_node, epilogue, result)
