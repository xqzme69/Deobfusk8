import operator

import z3
from iced_x86 import (
    Code,
    FlowControl,
    Instruction,
    MemorySizeExt,
    Mnemonic,
    OpKind,
    Register,
    RegisterExt,
)

from .junk import _slot

_OPS = {
    Mnemonic.AND: operator.and_,
    Mnemonic.OR: operator.or_,
    Mnemonic.XOR: operator.xor,
    Mnemonic.ADD: operator.add,
    Mnemonic.SUB: operator.sub,
}
_TESTS = {
    Mnemonic.JE: operator.eq,
    Mnemonic.JNE: operator.ne,
    Mnemonic.JB: z3.ULT,
    Mnemonic.JAE: z3.UGE,
    Mnemonic.JA: z3.UGT,
    Mnemonic.JBE: z3.ULE,
}
_WORD = z3.BitVecSort(32)


def masked_seed_test(code, j, seed):
    # For a stable seed and m = 2**k - 1,
    # ((x + seed) & m) == (seed & m) iff (x & m) == 0.
    # Only ZF is preserved.
    if j < 6 or code[j].mnemonic not in (Mnemonic.JE, Mnemonic.JNE):
        return
    if str(code[j - 1]) != "cmp eax,ecx":
        return

    def load(x, reg):
        return (
            x.code == Code.MOV_R32_RM32
            and x.op0_register == reg
            and x.is_ip_rel_memory_operand
            and not x.has_segment_prefix
            and x.ip_rel_memory_address == seed
        )

    if not load(code[j - 3], Register.ECX):
        return
    for pos, reg in ((j - 4, Register.EAX), (j - 2, Register.ECX)):
        x = code[pos]
        if (
            x.code not in (Code.AND_EAX_IMM32, Code.AND_RM32_IMM32, Code.AND_RM32_IMM8)
            or x.op0_register != reg
        ):
            return
    mask = code[j - 2].immediate(1) & 0xFFFFFFFF
    if not mask or mask & (mask + 1) or code[j - 4].immediate(1) & 0xFFFFFFFF != mask:
        return
    if load(code[j - 6], Register.ECX) and str(code[j - 5]) == "add eax,ecx":
        return j - 6, [
            Instruction.create_reg_u32(Code.TEST_RM32_IMM32, Register.EAX, mask)
        ]
    if j < 8 or not load(code[j - 8], Register.EAX):
        return
    value = code[j - 7]
    if (
        value.code == Code.MOV_R32_RM32
        and value.op0_register == Register.ECX
        and _slot(value)
        and not value.has_segment_prefix
        and str(code[j - 6]) == "add ecx,eax"
        and str(code[j - 5]) == "mov eax,ecx"
    ):
        return j - 8, [
            value.copy(),
            Instruction.create_reg_u32(Code.TEST_RM32_IMM32, Register.ECX, mask),
        ]


def _condition(instructions, jump, seed):
    values = {}
    frame = None

    def get(key):
        if key not in values:
            values[key] = z3.FreshConst(_WORD)
        return values[key]

    def source(x, index):
        nonlocal frame
        kind = x.op_kind(index)
        if kind in (OpKind.IMMEDIATE32, OpKind.IMMEDIATE8TO32):
            return z3.BitVecVal(x.immediate(index), 32)
        if kind == OpKind.REGISTER and RegisterExt.size(x.op_register(index)) == 4:
            return get(RegisterExt.full_register(x.op_register(index)))
        if (
            kind == OpKind.MEMORY
            and not x.has_segment_prefix
            and MemorySizeExt.size(x.memory_size) == 4
        ):
            if x.is_ip_rel_memory_operand and x.ip_rel_memory_address == seed:
                return get("seed")
            slot = _slot(x)
            if slot and not slot[1] % 4 and frame in (None, slot[0]):
                frame = slot[0]
                return get(slot)

    for x in instructions:
        op = x.mnemonic
        if op in (Mnemonic.CMP, Mnemonic.TEST):
            if x is not instructions[-1]:
                return
            left, right = source(x, 0), source(x, 1)
            if left is None or right is None:
                return
            if op == Mnemonic.TEST:
                left, right = left & right, 0
            return _TESTS[jump.mnemonic](left, right)
        if x.code == Code.MOV_RM32_R32 and x.op0_kind == OpKind.MEMORY:
            key = _slot(x)
            if not key or source(x, 0) is None:
                return
            values[key] = source(x, 1)
            continue
        if x.code == Code.DIV_RM32:
            divisor = source(x, 0)
            if (
                divisor is None
                or not z3.is_bv_value(divisor)
                or divisor.as_long() == 0
                or not z3.is_true(z3.simplify(get(Register.RDX) == 0))
            ):
                return
            dividend = get(Register.RAX)
            values[Register.RDX] = z3.URem(dividend, divisor)
            values[Register.RAX] = z3.UDiv(dividend, divisor)
            continue
        if x.op0_kind != OpKind.REGISTER or RegisterExt.size(x.op0_register) != 4:
            return
        dest = RegisterExt.full_register(x.op0_register)
        if dest in (Register.RSP, Register.RBP):
            return
        if op == Mnemonic.LEA:
            if x.is_ip_rel_memory_operand or x.has_segment_prefix:
                return
            value = z3.BitVecVal(x.memory_displacement, 32)
            if x.memory_base:
                value += get(RegisterExt.full_register(x.memory_base))
            if x.memory_index:
                value += (
                    get(RegisterExt.full_register(x.memory_index))
                    * x.memory_index_scale
                )
        elif op == Mnemonic.NOT:
            value = ~get(dest)
        elif op in (Mnemonic.INC, Mnemonic.DEC):
            value = get(dest) + (1 if op == Mnemonic.INC else -1)
        elif op in _OPS or op == Mnemonic.MOV:
            right = source(x, 1)
            if right is None:
                return
            value = right if op == Mnemonic.MOV else _OPS[op](get(dest), right)
        else:
            return
        values[dest] = value


def _prove(window, jump, seed):
    for n in (20, 8, 4, 3):
        value = _condition(window[-n:], jump, seed)
        if value is not None:
            value = z3.simplify(value)
            if z3.is_true(value):
                return True
            if z3.is_false(value):
                return False
            break


def fold_predicates(code, targets, seed):
    start = 0
    out = list(code)
    for j, x in enumerate(code):
        if x.ip in targets:
            start = j
        if (
            x.mnemonic in _TESTS
            and j > start
            and code[j - 1].mnemonic in (Mnemonic.CMP, Mnemonic.TEST)
        ):
            taken = _prove(code[max(start, j - 20) : j], x, seed)
            if taken is not None:
                out[j] = (
                    Instruction.create_branch(Code.JMP_REL32_64, x.near_branch_target)
                    if taken
                    else Instruction.create(Code.NOPD)
                )
                out[j].ip = x.ip
        if x.flow_control != FlowControl.NEXT:
            start = j + 1
        elif (
            x.mnemonic in (Mnemonic.CMP, Mnemonic.TEST)
            and j + 1 < len(code)
            and code[j + 1].mnemonic not in _TESTS
        ):
            start = j + 1
    return out
