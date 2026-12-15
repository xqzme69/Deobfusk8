import operator
from collections import defaultdict, deque

from iced_x86 import (
    Code,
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

from ..generator import leaf_operation
from .consumers import _SUB
from .junk import _slot
from .predicates import fold_predicates, masked_seed_test
from .prefix import _TRIPLE

_NOT = bytes.fromhex("894c2408b8ffffffff2b442408c3")
_SHIFT_SUB = bytes.fromhex(
    "89542410894c24084883ec18837c24282073128b4424280fb6c88b442420d3e0"
    "890424eb07c70424000000008b0424894424048b4424208b4c24042bc88bc14883c418c3"
)


def _leaf(pe, target):
    op = leaf_operation(pe, target)
    if op:
        return op
    for raw, op in (
        (_SUB, operator.sub),
        (_NOT, operator.invert),
        (_TRIPLE, operator.mul),
        (_SHIFT_SUB, operator.lshift),
    ):
        if pe.read_va(target, len(raw)) == raw:
            return op


def _arithmetic(op, arg):
    # wrap at 32 bits first
    if op is operator.mul:
        return [
            Instruction.create_reg_reg_i32(
                Code.IMUL_R32_RM32_IMM8, Register.EAX, Register.ECX, 3
            )
        ]
    result = [Instruction.create_reg_reg(Code.MOV_R32_RM32, Register.EAX, Register.ECX)]
    if op is operator.invert:
        result.append(Instruction.create_reg(Code.NOT_RM32, Register.EAX))
    elif op is operator.lshift:
        if arg is None:
            return
        scale = (1 << arg) - 1 if arg < 32 else 0xFFFFFFFF
        result[0] = Instruction.create_reg_reg_u32(
            Code.IMUL_R32_RM32_IMM32, Register.EAX, Register.ECX, scale
        )
    elif arg is not None:
        code = {
            operator.add: Code.ADD_EAX_IMM32,
            operator.sub: Code.SUB_EAX_IMM32,
            operator.xor: Code.XOR_EAX_IMM32,
        }[op]
        result.append(Instruction.create_reg_u32(code, Register.EAX, arg))
    else:
        code = {
            operator.add: Code.ADD_R32_RM32,
            operator.sub: Code.SUB_R32_RM32,
            operator.xor: Code.XOR_R32_RM32,
        }[op]
        result.append(Instruction.create_reg_reg(code, Register.EAX, Register.EDX))
    return result


def _lower_leaves(pe, instructions, targets):
    ops = {}
    out = []
    for ins in instructions:
        if ins.code != Code.CALL_REL32_64:
            out.append(ins)
            continue
        dest = ins.near_branch_target
        if dest not in ops:
            ops[dest] = _leaf(pe, dest)
        op = ops[dest]
        if not op:
            out.append(ins)
            continue
        arg = None
        if (
            len(out) >= 2
            and ins.ip not in targets
            and out[-1].ip not in targets
            and out[-2].code == Code.MOV_R32_IMM32
            and out[-2].op0_register == Register.EDX
            and out[-1].code == Code.MOV_R32_RM32
            and out[-1].op0_register == Register.ECX
            and (_slot(out[-1]) or out[-1].op1_register == Register.EAX)
        ):
            arg = out[-2].immediate32
        lowered = _arithmetic(op, arg)
        if lowered:
            lowered[0].ip = ins.ip
            out.extend(lowered)
        else:
            out.append(ins)
    return out


def _frame_usage(code):
    uses = defaultdict(list)
    for x in code:
        slot = _slot(x)
        if slot is None:
            continue
        base, offset = slot
        width = MemorySizeExt.size(x.memory_size) or 1
        for word in range(offset // 4, (offset + width - 1) // 4 + 1):
            uses[base, word * 4].append(x.ip)
    return uses


def _private(seq, uses, *indices):
    slot = _slot(seq[indices[0]])
    if not slot or slot[1] % 4 or (slot[0] == Register.RSP and slot[1] < 32):
        return False
    return all(
        _slot(seq[i]) == slot and MemorySizeExt.size(seq[i].memory_size) == 4
        for i in indices
    ) and uses[slot] == [seq[i].ip for i in indices]


def _nop_update(seq, seed, uses):
    # NOP() reads the seed before time(). Keep that order.
    if len(seq) == 16:
        if (
            seq[1].code != Code.MOV_R32_RM32
            or seq[1].op0_register != Register.EAX
            or seq[2].op0_register != Register.ECX
            or str(seq[3]) != "xor ecx,eax"
            or str(seq[4]) != "mov eax,ecx"
        ):
            return
        load = seq[2]
        mask = 1
    else:
        if (
            seq[2].code != Code.MOV_R32_RM32
            or seq[2].op0_register != Register.ECX
            or seq[1].op0_register != Register.EAX
            or str(seq[3]) != "xor eax,ecx"
        ):
            return
        load = seq[1]
        mask = 2
    tail = seq[-11:]
    if not (
        seq[0].code == Code.MOV_RM32_IMM32
        and _private(seq, uses, 0, mask, -2)
        and load.is_ip_rel_memory_operand
        and load.ip_rel_memory_address == seed
        and load.code == Code.MOV_R32_RM32
        and _private(tail, uses, 0, 5)
        and _private(tail, uses, 3, 4)
        and _private(tail, uses, 10)
        and str(tail[1]) == "xor ecx,ecx"
        and all(
            tail[k].code == Code.MOV_RM32_R32 and tail[k].op1_register == Register.EAX
            for k in (0, 3, 8, 10)
        )
        and all(
            tail[k].code == Code.MOV_R32_RM32 and tail[k].op0_register == Register.EAX
            for k in (4, 9)
        )
        and tail[5].code == Code.MOV_R32_RM32
        and tail[5].op0_register == Register.ECX
        and str(tail[6]) == "xor ecx,eax"
        and str(tail[7]) == "mov eax,ecx"
        and tail[8].is_ip_rel_memory_operand
        and tail[8].ip_rel_memory_address == seed
    ):
        return
    read = load.copy()
    read.ip = seq[0].ip
    read.op0_register = Register.EAX
    mix = tail[5].copy()
    mix.code = Code.XOR_R32_RM32
    mix.op0_register = Register.EAX
    bias = Instruction.create_reg_u32(
        Code.XOR_EAX_IMM32, Register.EAX, seq[0].immediate32
    )
    return [
        read,
        *tail[:3],
        mix,
        bias,
        tail[8],
        Instruction.create_reg_reg(Code.MOV_R32_RM32, Register.ECX, Register.EAX),
    ]


def _seed_updates(code, seed, targets):
    uses = _frame_usage(code)
    out = []
    j = 0
    while j < len(code):
        x = code[j]
        steps = None
        if x.code == Code.MOV_RM32_IMM32:
            for n in (15, 16):
                if j + n >= len(code) or str(code[j + n]) != "xor eax,eax":
                    continue
                seq = code[j : j + n]
                if (
                    seq[-9].code != Code.CALL_REL32_64
                    or any(y.ip in targets for y in seq[1:])
                    or any(p.next_ip != q.ip for p, q in zip(seq, seq[1:]))
                ):
                    continue
                steps = _nop_update(seq, seed, uses)
                if steps:
                    break
        if steps:
            out.extend(steps)
            j += n
            continue
        out.append(x)
        j += 1
    return out


def _register_mask(reg):
    full = RegisterExt.full_register(reg)
    return 1 << (full - Register.RAX) if Register.RAX <= full <= Register.R15 else 0


_GPRS = (1 << 16) - 1
_ALL = _GPRS | (0xFFFF << 16)
_VOLATILE = sum(
    _register_mask(reg)
    for reg in (
        Register.RAX,
        Register.RCX,
        Register.RDX,
        Register.R8,
        Register.R9,
        Register.R10,
        Register.R11,
    )
)
_PURE = (
    Mnemonic.MOV,
    Mnemonic.MOVZX,
    Mnemonic.MOVSX,
    Mnemonic.MOVSXD,
    Mnemonic.LEA,
    Mnemonic.ADD,
    Mnemonic.SUB,
    Mnemonic.XOR,
    Mnemonic.OR,
    Mnemonic.AND,
    Mnemonic.CMP,
    Mnemonic.TEST,
    Mnemonic.NOT,
    Mnemonic.NEG,
    Mnemonic.INC,
    Mnemonic.DEC,
)


def _effect(info, ins):
    if ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
        # Some private MSVC helpers take an argument in RAX.
        return _GPRS, _VOLATILE | (0xFFFF << 16), False
    if ins.flow_control == FlowControl.RETURN:
        return (_GPRS & ~_VOLATILE) | _register_mask(Register.RAX), 0, False
    if ins.flow_control in (FlowControl.EXCEPTION, FlowControl.INTERRUPT):
        return _ALL, 0, False
    uses = ins.rflags_read << 16
    defs = ins.rflags_modified << 16
    pure = ins.mnemonic in _PURE and (
        ins.mnemonic == Mnemonic.LEA or ins.memory_base == Register.NONE
    )
    for reg in info.info(ins).used_registers():
        mask = _register_mask(reg.register)
        if not mask:
            pure = False
        if reg.access != OpAccess.WRITE:
            uses |= mask
        if reg.access in (
            OpAccess.WRITE,
            OpAccess.READ_WRITE,
        ) and reg.register == RegisterExt.full_register(reg.register):
            defs |= mask
        elif reg.access != OpAccess.READ:
            pure = False
    if ins.mnemonic != Mnemonic.LEA and any(
        ins.op_kind(i) == OpKind.MEMORY for i in range(ins.op_count)
    ):
        pure = False
    return uses, defs, pure and bool(defs)


def _successors(code, tables):
    positions = {x.ip: j for j, x in enumerate(code) if x.ip}
    edges = []
    for j, x in enumerate(code):
        follow = (j + 1,) if j + 1 < len(code) else ()
        kind = x.flow_control
        if kind in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.CONDITIONAL_BRANCH):
            target = positions.get(x.near_branch_target)
            if target is None:
                return
            follow = (target,) + (
                follow if kind == FlowControl.CONDITIONAL_BRANCH else ()
            )
        elif kind == FlowControl.INDIRECT_BRANCH:
            if x.ip not in tables:
                return
            follow = tuple(positions[addr] for addr in tables[x.ip][1])
        elif kind == FlowControl.RETURN:
            follow = ()
        edges.append(follow)
    return edges


def _live_after(code, edges, j, tracked, *, win64=False):
    info = InstructionInfoFactory()
    mask = _register_mask
    pending = [(dst, tracked) for dst in edges[j]]
    seen = defaultdict(int)
    live = 0
    while pending:
        k, need = pending.pop()
        need &= ~seen[k]
        if not need:
            continue
        seen[k] |= need
        ins = code[k]
        uses, defs, _ = _effect(info, ins)
        if win64 and ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
            uses = (
                mask(Register.RCX)
                | mask(Register.RDX)
                | mask(Register.R8)
                | mask(Register.R9)
            )
            if ins.flow_control == FlowControl.INDIRECT_CALL:
                uses |= (
                    mask(ins.op0_register)
                    | mask(ins.memory_base)
                    | mask(ins.memory_index)
                )
        live |= need & uses
        need &= ~(uses | defs)
        if need:
            pending.extend((dst, need) for dst in edges[k])
    return live


def _dead_registers(code, edges, effects=None):
    if effects is None:
        info = InstructionInfoFactory()
        effects = [_effect(info, x) for x in code]
    preds = defaultdict(list)
    for j, targets in enumerate(edges):
        for k in targets:
            preds[k].append(j)
    work = deque(reversed(range(len(code))))
    live = [0] * len(code)
    dead = set()
    while work:
        j = work.popleft()
        uses, defs, pure = effects[j]
        after = 0
        for k in edges[j]:
            after |= live[k]
        if pure and not after & defs:
            dead.add(j)
            before = after
        else:
            dead.discard(j)
            before = uses | (after & ~defs)
        if live[j] != before:
            live[j] = before
            work.extend(preds[j])
    return dead


def _scratch_words(code, size):
    words = set()
    blocked = set()
    for j, x in enumerate(code):
        if (
            x.memory_base == Register.RBP
            or x.op1_register == Register.RSP
            or x.mnemonic
            in (Mnemonic.PUSH, Mnemonic.POP, Mnemonic.ENTER, Mnemonic.LEAVE)
        ):
            return {}
        if x.op0_register == Register.RSP:
            if not (
                x.code in (Code.ADD_RM64_IMM8, Code.ADD_RM64_IMM32)
                and j + 1 < len(code)
                and code[j + 1].mnemonic == Mnemonic.RET
                and x.immediate(1) == size
            ):
                return {}
        if x.memory_base != Register.RSP:
            continue
        if (
            x.memory_index != Register.NONE
            or x.mnemonic == Mnemonic.LEA
            or x.has_segment_prefix
        ):
            return {}
        pos = x.memory_displacement
        width = MemorySizeExt.size(x.memory_size)
        if 32 <= pos and pos + width <= size:
            if width == 4 and pos % 4 == 0:
                words.add(pos)
            else:
                blocked.update(range(pos // 4, (pos + width + 3) // 4))
    return {
        pos: 1 << (32 + i)
        for i, pos in enumerate(sorted(words))
        if pos // 4 not in blocked
    }


def compact_scratch(code, u, seed, clock, retained):
    if u.FrameRegister or len(u.UnwindCodes) != 1:
        return code
    alloc = u.UnwindCodes[0]
    if alloc.struct.UnwindOp not in (1, 2):
        return code
    words = _scratch_words(code, alloc.get_alloc_size())
    edges = _successors(code, {})
    if not words or edges is None:
        return code
    info = InstructionInfoFactory()
    effects = []
    all_words = sum(words.values())
    slots = _frame_usage(code)
    labels = {
        x.near_branch_target
        for x in code
        if x.flow_control
        in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)
    }
    known = set()
    for j, x in enumerate(code):
        uses, defs, pure = _effect(info, x)
        if x.code == Code.CALL_REL32_64 and x.near_branch_target == clock:
            uses = _register_mask(Register.RCX)
        elif x.code == Code.CALL_RM64 and x.ip in retained:
            uses = _register_mask(x.memory_base) | _register_mask(x.memory_index)
            seq = code[j - 11 : j + 1]
            if (
                len(seq) == 12
                and seq[0].is_ip_rel_memory_operand
                and seq[0].ip_rel_memory_address == seed
                and seq[3].code == Code.CALL_REL32_64
                and seq[3].near_branch_target == clock
                and seq[9].mnemonic == Mnemonic.DIV
                and seq[10].mnemonic == Mnemonic.LEA
                and seq[1].memory_displacement in words
                and _private(seq, slots, 1, 4)
                and not any(op.ip in labels for op in seq[1:])
            ):
                known.add(j)
                pure = True
        elif x.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
            uses |= all_words
        elif (
            x.code == Code.MOV_R32_RM32
            and x.is_ip_rel_memory_operand
            and x.ip_rel_memory_address == seed
        ):
            pure = True
        elif x.memory_base == Register.RSP and x.memory_displacement in words:
            bit = words[x.memory_displacement]
            access = info.info(x).used_memory()[0].access
            if access != OpAccess.WRITE:
                uses |= bit
            if access in (OpAccess.WRITE, OpAccess.READ_WRITE):
                defs |= bit
            if x.mnemonic in _PURE and defs:
                pure = True
        effects.append((uses, defs, pure))
    dead = _dead_registers(code, edges, effects)
    for j in known & dead:
        dead.update(range(j - 11, j))
    return _remove(code, dead, set())


def _remove(code, dead, fixed):
    out = []
    redirects = {}
    for j in reversed(range(len(code))):
        x = code[j]
        if out and x.ip not in fixed:
            redundant = (
                x.code in (Code.JMP_REL8_64, Code.JMP_REL32_64)
                or x.is_jcc_short_or_near
            ) and redirects.get(x.near_branch_target, x.near_branch_target) == out[
                -1
            ].ip
            if j in dead or x.mnemonic == Mnemonic.NOP or redundant:
                if x.ip:
                    if not out[-1].ip:
                        out[-1] = out[-1].copy()
                        out[-1].ip = x.ip
                    redirects[x.ip] = out[-1].ip
                continue
        out.append(x)
    out.reverse()
    for j, x in enumerate(out):
        if (
            x.flow_control
            in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.CONDITIONAL_BRANCH)
            and x.near_branch_target in redirects
        ):
            out[j] = x.copy()
            out[j].near_branch64 = redirects[x.near_branch_target]
    return out


def _targets(code, tables):
    sites = {addr for load, cases in tables.values() for addr in (load, *cases)}
    for ins in code:
        if ins.flow_control in (
            FlowControl.CALL,
            FlowControl.CONDITIONAL_BRANCH,
            FlowControl.UNCONDITIONAL_BRANCH,
        ):
            sites.add(ins.near_branch_target)
    return sites


def _mask_tests(code, tables, seed):
    matches = []
    for j in range(len(code)):
        pair = masked_seed_test(code, j, seed)
        if pair:
            matches.append((*pair, j))
    if not matches:
        return code
    edges = _successors(code, tables)
    if edges is None:
        return code
    targets = _targets(code, tables)
    changed = (
        (0xFFFF << 16) | _register_mask(Register.RAX) | _register_mask(Register.RCX)
    )
    out = code.copy()
    for start, steps, end in reversed(matches):
        if any(x.ip in targets for x in code[start + 1 : end]) or _live_after(
            code, edges, end, changed
        ):
            continue
        steps[0].ip = code[start].ip
        out[start:end] = steps
    return out


def compact_locals(code, tables, unwind):
    sizes = [
        op.get_alloc_size() for op in unwind.UnwindCodes if op.struct.UnwindOp in (1, 2)
    ]
    if unwind.FrameRegister not in (0, 5) or len(sizes) != 1:
        return code
    edges = _successors(code, tables)
    if edges is None:
        return code
    base = Register.RBP if unwind.FrameRegister else Register.RSP
    offset = 16 * unwind.FrameOffset if unwind.FrameRegister else 0
    targets = _targets(code, tables)
    out = []
    for j, x in enumerate(code):
        if not out or x.ip in targets:
            out.append(x)
            continue
        prev = out[-1]
        if (
            x.code == Code.MOV_R64_RM64
            and prev.code == Code.MOV_RM64_R64
            and x.memory_base == base
            and x.op0_register not in (Register.RBP, Register.RSP)
            and _slot(x) is not None
            and _slot(x) == _slot(prev)
            and not (x.has_segment_prefix or prev.has_segment_prefix)
            and 32
            <= ((x.memory_displacement + offset) & ((1 << 64) - 1))
            <= sizes[0] - 8
        ):
            # Keep the store in case a later call reads through a pointer.
            if x.op0_register == prev.op1_register:
                continue
            mov = Instruction.create_reg_reg(
                Code.MOV_R64_RM64, x.op0_register, prev.op1_register
            )
            mov.ip = x.ip
            x = mov
        elif (
            x.code in (Code.IMUL_R64_RM64_IMM8, Code.IMUL_R64_RM64_IMM32)
            and prev.code == Code.MOV_R32_IMM32
            and x.op1_kind == OpKind.REGISTER
            and x.op0_register
            == x.op1_register
            == RegisterExt.full_register(prev.op0_register)
            and not _live_after(code, edges, j, x.rflags_modified << 16)
        ):
            value = (prev.immediate32 * x.immediate(2)) & ((1 << 64) - 1)
            if value <= 0xFFFFFFFF:
                out[-1] = prev.copy()
                out[-1].immediate32 = value
                continue
        out.append(x)
    return out


def compact_body(pe, code, tables, seed):
    fixed = {addr for load, cases in tables.values() for addr in (load, *cases)}
    targets = _targets(code, tables)
    code = _seed_updates(code, seed, targets)
    reduced = _lower_leaves(pe, code, targets)
    reduced = fold_predicates(reduced, targets, seed)
    edges = _successors(reduced, tables)
    if edges is None:
        return code
    live = {0}
    todo = [0]
    while todo:
        for dst in edges[todo.pop()]:
            if dst not in live:
                live.add(dst)
                todo.append(dst)
    if len(live) != len(reduced):
        reachable = [x for i, x in enumerate(reduced) if i in live]
        if not (fixed | tables.keys()).issubset({x.ip for x in reachable}):
            return code
        reduced = reachable
        edges = _successors(reduced, tables)
    reduced = _remove(reduced, _dead_registers(reduced, edges), fixed)
    return _mask_tests(reduced, tables, seed)
