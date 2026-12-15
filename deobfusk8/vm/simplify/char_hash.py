from collections import defaultdict

from iced_x86 import (
    Code,
    Instruction,
    MemorySizeExt,
    Mnemonic,
    Register,
)

from .compact import _live_after, _register_mask, _successors
from .junk import _slot

# k8_kse::from_u32 and mix use an invertible multiply and rotate
_FROM_U32 = bytes.fromhex(
    "8954241048894c240856574883ec188b442438c1e8080fb6c08b4c2438c1e918"
    "0fb6c933c1359d00000083c801884424018b44243883f06b884424088b442438"
    "c1e81035c7000000884424090fb64424018844240ac6042401c744240400000000"
    "eb0a8b442404ffc089442404837c2404077d240fb604240fb64c24010fb61424"
    "0fafcaba020000002bd18bca0fb6c90fafc1880424ebcb0fb6042488442402"
    "0fb64424028844240b8b"
    "442438c1e8180fb6c08b4c2438c1e9100fb6c933c183e0078844240c488d4424"
    "08488b7c2430488bf0b905000000f3a4488b4424304883c4185f5ec3"
)
_MIX = bytes.fromhex(
    "4889542410884c24084883ec180fb6442420488b4c24280fb60933c1488b4c24"
    "280fb649020fafc10fb6c0488b4c24280fb6490103c188442408488b4424280f"
    "b640048804240fb6042485c074370fb64424080fb60c24d3e00fb64c2408894c"
    "240c0fb6142441b808000000442bc2418bd00fb6ca8b54240cd3fa8bca0bc188"
    "442409eb090fb6442408884424090fb64424098844240a0fb644240a4883c418c3"
)


def _normalize(c):
    # _char_hasher subtracts 32 from 'A'..'Z' too.
    return c - 32 if 65 <= c <= 90 or 97 <= c <= 122 else c


def matching_bytes(c):
    value = _normalize(c)
    return [x for x in range(256) if _normalize(x) == value]


def _hash(seq, pe, base):
    if len(seq) != 68:
        return
    if not (
        seq[1].code == Code.MOV_R32_IMM32
        and seq[1].op0_register == Register.EDX
        and seq[9].code == Code.MOV_RM32_IMM32
        and seq[9].immediate32 == seq[1].immediate32
        and seq[3].code == seq[42].code == Code.CALL_REL32_64
        and pe.read_va(seq[3].near_branch_target, len(_FROM_U32)) == _FROM_U32
        and pe.read_va(seq[42].near_branch_target, len(_MIX)) == _MIX
    ):
        return
    fields = (
        (1, (0, 10, 13, 16, 19, 22, 24, 29, 32, 36)),
        (5, (2,)),
        (5, (4, 40)),
        (4, (9, 30, 34, 44, 46, 49, 51, 55, 57, 61, 65, 66)),
        (1, (39, 41)),
        (1, (43, 56, 60)),
        (4, (67,)),
    )
    storage = set()
    for width, indices in fields:
        key = _slot(seq[indices[0]])
        if not key or key[0] != base:
            return
        for j in indices:
            if _slot(seq[j]) != key or seq[j].has_segment_prefix:
                return
        span = set(range(key[1], key[1] + width))
        if span & storage:
            return
        storage.update(span)
    for j, dst, op in (
        (12, 16, Mnemonic.JL),
        (15, 22, Mnemonic.JLE),
        (18, 30, Mnemonic.JL),
        (21, 30, Mnemonic.JG),
    ):
        if seq[j].mnemonic != op or seq[j].near_branch_target != seq[dst].ip:
            return
    for indices, kind, reg in (
        ((2, 4), Code.LEA_R64_M, Register.RCX),
        ((40,), Code.LEA_R64_M, Register.RDX),
        ((10, 13, 16, 19, 22), Code.MOVSX_R32_RM8, Register.EAX),
        ((24, 32), Code.MOVSX_R32_RM8, Register.ECX),
        ((36,), Code.MOVSX_R32_RM8, Register.EDX),
        ((30, 44, 66), Code.MOV_R32_RM32, Register.EAX),
        ((34, 46, 49, 57), Code.MOV_R32_RM32, Register.ECX),
        ((51, 61), Code.MOV_R32_RM32, Register.EDX),
        ((41, 60), Code.MOVZX_R32_RM8, Register.ECX),
        ((56,), Code.MOVZX_R32_RM8, Register.EAX),
    ):
        if any(seq[j].code != kind or seq[j].op0_register != reg for j in indices):
            return
    for j in (29, 39, 43, 55, 65, 67):
        kind, reg = (
            (Code.MOV_RM8_R8, Register.AL)
            if j < 55
            else (Code.MOV_RM32_R32, Register.EAX)
        )
        if seq[j].code != kind or seq[j].op1_register != reg:
            return
    if str(seq[27]) not in ("imul ecx,2", "shl ecx,1"):
        return
    for j, asm in (
        (5, "mov rdi,rcx;mov rsi,rax;mov ecx,5;rep movsb"),
        (11, "cmp eax,61h"),
        (14, "cmp eax,7Ah"),
        (17, "cmp eax,41h"),
        (20, "cmp eax,5Ah"),
        (23, "xor eax,20h"),
        (25, "not ecx;and ecx,20h"),
        (28, "sub eax,ecx"),
        (31, "and eax,0FFh"),
        (33, "or eax,ecx"),
        (35, "and ecx,0FFh"),
        (37, "and ecx,edx;sub eax,ecx"),
        (45, "shr eax,8"),
        (47, "shl ecx,18h;add eax,ecx"),
        (50, "shr ecx,8"),
        (52, "shl edx,18h;and ecx,edx;sub eax,ecx"),
        (58, "or ecx,eax;mov eax,ecx"),
        (62, "and edx,ecx;mov ecx,edx;sub eax,ecx"),
    ):
        if any(str(seq[j + k]) != op for k, op in enumerate(asm.split(";"))):
            return
    return storage


def _live(code, edges, j):
    # both paths must kill the result and flags before use
    mask = _register_mask
    tracked = (0xFFFF << 16) | sum(
        mask(r)
        for r in (
            Register.RAX,
            Register.RCX,
            Register.RDX,
            Register.R8,
            Register.RSI,
            Register.RDI,
        )
    )
    return _live_after(code, edges, j, tracked, win64=True)


def _compare(seq, pe, live, base):
    if (
        seq[0].code != Code.MOV_RM8_R8
        or seq[0].op1_register != Register.AL
        or seq[68].code != Code.MOV_RM8_IMM8
        or seq[69].immediate32 != seq[1].immediate32
        or seq[139].mnemonic not in (Mnemonic.JE, Mnemonic.JNE)
        or str(seq[138]) != "cmp eax,ecx"
    ):
        return
    for j, origin, reg in ((136, 67, Register.EAX), (137, 135, Register.ECX)):
        if (
            seq[j].code != Code.MOV_R32_RM32
            or seq[j].op0_register != reg
            or _slot(seq[j]) != _slot(seq[origin])
            or seq[j].has_segment_prefix
        ):
            return
    left = _hash(seq[:68], pe, base)
    right = _hash(seq[68:136], pe, base)
    if not left or not right or left & right:
        return
    mask = _register_mask
    if live & ~(mask(Register.RCX) | mask(Register.RDX) | mask(Register.R8)):
        return
    iv = seq[1].immediate32
    literal = seq[68].immediate8
    # With the same IV, only the initial normalization loses information.
    values = matching_bytes(literal)
    rot = ((iv >> 24) ^ (iv >> 16)) & 7
    mul = ((iv >> 8) ^ (iv >> 24) ^ 0x9D) | 1
    sub = ((_normalize(literal) ^ 0x6B) * mul + ((iv >> 16) ^ 0xC7)) & 255
    sub = ((sub << rot) | (sub >> (8 - rot))) & 255
    rotated = ((iv >> 8) | (iv << 24)) & 0xFFFFFFFF
    steps = []
    for reg, value in (
        (Register.RDX, rotated & sub),
        (Register.RCX, rotated ^ sub),
        (Register.R8, 8),
    ):
        if live & mask(reg) and (reg != Register.R8 or rot):
            target = Register.EAX + reg - Register.RAX
            steps.append(Instruction.create_reg_u32(Code.MOV_R32_IMM32, target, value))
    jump = seq[-1]
    for v in values[:-1]:
        steps.append(Instruction.create_reg_i32(Code.CMP_AL_IMM8, Register.AL, v))
        dst = jump.near_branch_target if jump.mnemonic == Mnemonic.JE else jump.next_ip
        steps.append(Instruction.create_branch(Code.JE_REL32_64, dst))
    steps.extend(
        (Instruction.create_reg_i32(Code.CMP_AL_IMM8, Register.AL, values[-1]), jump)
    )
    steps[0].ip = seq[0].ip
    return left | right, steps


def fold_hashes(pe, code, tables, unwind):
    sites = [
        j
        for j, x in enumerate(code)
        if x.code == Code.MOV_RM8_R8
        and j + 140 < len(code)
        and code[j + 68].code == Code.MOV_RM8_IMM8
        and code[j + 139].is_jcc_short_or_near
    ]
    if not sites or unwind.FrameRegister not in (0, 5):
        return code
    sizes = [
        op.get_alloc_size() for op in unwind.UnwindCodes if op.struct.UnwindOp in (1, 2)
    ]
    if len(sizes) != 1:
        return code
    base = Register.RBP if unwind.FrameRegister else Register.RSP
    frame_offset = 16 * unwind.FrameOffset if unwind.FrameRegister else 0
    edges = _successors(code, tables)
    if edges is None:
        return code
    incoming = defaultdict(set)
    refs = defaultdict(set)
    for j, x in enumerate(code):
        for dst in edges[j]:
            incoming[dst].add(j)
        if x.mnemonic in (Mnemonic.ENTER, Mnemonic.LEAVE, Mnemonic.PUSH):
            return code
        if x.op0_register == Register.RSP or x.mnemonic == Mnemonic.POP:
            tail = code[j + 1 :]
            if (
                x.mnemonic == Mnemonic.LEA
                and tail
                and tail[0].op0_register == Register.RSP
            ):
                tail = tail[1:]
            if any(y.mnemonic not in (Mnemonic.POP, Mnemonic.RET) for y in tail):
                return code
        if x.memory_base in (base, Register.RSP):
            if x.memory_index != Register.NONE:
                return code
            slot = x.memory_displacement
            if x.memory_base == Register.RSP:
                slot -= frame_offset
            for n in range(MemorySizeExt.size(x.memory_size) or 1):
                refs[(slot + n) & ((1 << 64) - 1)].add(j)
    edits = []
    for j in sites:
        region = set(range(j, j + 140))
        if any(incoming[k] - region for k in range(j + 1, j + 140)):
            continue
        seq = code[j : j + 140]
        if any(x.next_ip != y.ip for x, y in zip(seq, code[j + 1 : j + 141])):
            continue
        if any(j < dst < j + 140 for dst in edges[j + 139]):
            continue
        match = _compare(seq, pe, _live(code, edges, j + 139), base)
        if not match:
            continue
        storage, steps = match
        if any(
            not 32 <= ((pos + frame_offset) & ((1 << 64) - 1)) < sizes[0]
            or refs[pos] - region
            for pos in storage
        ):
            continue
        edits.append((j, steps))
    out = code.copy()
    for j, steps in reversed(edits):
        out[j : j + 140] = steps
    return out
