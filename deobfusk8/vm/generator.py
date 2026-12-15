import operator
import re
import struct

import z3
from capstone import CS_OP_IMM, CS_OP_MEM, CS_OP_REG

from .decoy import mba_word
from .state import _full

_OPS = {
    "add": operator.add,
    "sub": operator.sub,
    "imul": operator.mul,
    "xor": operator.xor,
    "or": operator.or_,
    "and": operator.and_,
}
_TIME_INDEX = bytes.fromhex("b8 01 00 00 00 48 6b c0 05 48 8d 0d")


_LEAVES = {
    bytes.fromhex(
        "89542410894c24088b4424108b4c24080bc88bc18b4c24108b54240823d18bca2bc1c3"
    ): operator.xor,
    bytes.fromhex(
        "89542410894c24088b4424108b4c240833c88bc18b4c24108b54240823d18bca8d0448c3"
    ): operator.add,
}


def leaf_operation(pe, target):
    for body, operation in _LEAVES.items():
        if pe.read_va(target, len(body)) == body:
            return operation
    return None


def _lift(
    code,
    ip,
    frame,
    *,
    seed_va=None,
    seed=None,
    stamp=None,
    output=None,
    word=None,
    helpers=None,
):
    regs = {"rax": word} if word is not None else {}

    def read(ins, op):
        if op.type == CS_OP_IMM:
            return op.imm
        if op.type == CS_OP_REG:
            return regs[_full(ins.reg_name(op.reg))]
        if op.type == CS_OP_MEM and not op.mem.index and not op.mem.segment:
            base = ins.reg_name(op.mem.base)
            if base == "rbp":
                return frame[op.mem.disp]
            if (
                base == "rip"
                and ins.address + ins.size + op.mem.disp == seed_va
                and op.size == 4
            ):
                return seed
            if base == "rax" and op.size == 1 and op.mem.disp == 0:
                return stamp[regs["rax"]]
        raise ValueError("unknown writer operand")

    for ins in code:
        op = ins.mnemonic
        if not ins.operands:
            return None
        dst, *src = ins.operands
        if op == "call":
            if dst.type != CS_OP_IMM or not helpers or dst.imm not in helpers:
                return None
            value = helpers[dst.imm](regs["rcx"], regs["rdx"])
            for reg in ("rcx", "rdx", "r8", "r9", "r10", "r11"):
                regs.pop(reg, None)
            regs["rax"] = value & 0xFFFFFFFF
            continue
        if dst.type == CS_OP_MEM:
            if (
                op != "mov"
                or dst.size != 4
                or ins.reg_name(dst.mem.base) != "rbp"
                or dst.mem.index
                or dst.mem.segment
            ):
                return None
            frame[dst.mem.disp] = read(ins, src[0])
            continue
        if dst.type != CS_OP_REG or dst.size not in (4, 8):
            return None
        name = _full(ins.reg_name(dst.reg))
        if op == "lea":
            arg = src[0].mem
            if ins.reg_name(arg.base) != "rip" or arg.index or arg.segment:
                return None
            value = ins.address + ins.size + arg.disp
        elif op == "div":
            divisor = 30 if word is not None else 8
            if regs["rdx"] != 0 or regs[name] != divisor or regs["rax"] != ip:
                return None
            regs["rax"], regs["rdx"] = divmod(ip, divisor)
            continue
        elif op in ("mov", "movsx"):
            value = read(ins, src[0])
        elif op == "not":
            value = ~regs[name]
        elif op == "xor" and src[0].type == CS_OP_REG and src[0].reg == dst.reg:
            value = 0
        elif op in _OPS:
            left = read(ins, src[0]) if len(src) == 2 else regs[name]
            value = _OPS[op](left, read(ins, src[-1]))
        else:
            return None
        if isinstance(value, int):
            value &= (1 << (8 * dst.size)) - 1
        elif dst.size != 4:
            return None
        regs[name] = value
    return frame[output] if output is not None else regs["rax"]


def _identity(x):
    return x


def _xor(x):
    return x ^ (x << 1)


def generated_word(row, seed):
    """Use the seed at the write site."""
    x = ((seed + row["bias"]) & 0xFFFFFFFF) ^ row["time_byte"]
    if row.get("operation") == "xor":
        return x ^ row["key"]
    return _xor(_xor(x) ^ row["key"]) & 0xFFFFFFFF


def _fetch_code(pe, cs, fetch, state):
    match = re.fullmatch(r"\[rbp ([+-]) (0x[0-9a-f]+|[0-9]+)\]", state)
    if not match:
        return None
    pc_slot = int(match[1] + match[2], 0) + 12
    start = fetch + 5
    raw = pe.read_va(start, 4096) or b""
    finish = bytes.fromhex("33 d2 b9 08 00 00 00 f7 f1 8b c2")
    pos = raw.find(finish)
    if not raw.startswith(b"\x8b\x00") or pos < 2:
        return None
    code = list(cs.disasm(raw[2:pos], start + 2))
    if not code or code[-1].address + code[-1].size != start + pos:
        return None
    return code, pc_slot, start + pos + len(finish)


def lift_writer(pe, cs, first, second, stamp, cipher, seed_va, fetch, state):
    if seed_va is None:
        return None
    data = pe.read_va(first, second - first)
    if not data:
        return None
    offset = data.rfind(_TIME_INDEX)
    key_at = data.find(bytes.fromhex("35 29 88 37 00 89 85"))
    if key_at < 0 or offset < key_at + 11:
        return None
    key_slot = struct.unpack_from("<i", data, key_at + 7)[0]
    code = list(cs.disasm(data[offset:], first + offset))
    if len(code) < 16 or code[-1].address + code[-1].size != second:
        return None
    tail = pe.read_va(second, 13) or b""
    if len(tail) != 13 or tail[5:7] != b"\x8b\x8d" or tail[11:] != b"\x89\x08":
        return None
    output = struct.unpack_from("<i", tail, 7)[0]
    if (
        not code[-2].op_str.startswith("rdx, qword ptr [rbp")
        or code[-2].mnemonic != "mov"
    ):
        return None
    idx = code[-2].operands[1].mem.disp
    counter = None
    reads = 0
    for ins in code[:-2]:
        if ins.mnemonic == "add" and ins.operands[-1].type == CS_OP_IMM and not reads:
            counter = ins.operands[-1].imm & 0xFFFFFFFF
        for operand in ins.operands:
            if (
                operand.type == CS_OP_MEM
                and ins.reg_name(operand.mem.base) == "rip"
                and ins.address + ins.size + operand.mem.disp == seed_va
            ):
                reads += 1
    if idx == key_slot or counter is None or reads != 1:
        return None
    chars = {}
    for ins in code[:-2]:
        if ins.mnemonic != "lea":
            continue
        va = ins.address + ins.size + ins.operands[1].mem.disp
        if pe.read_va(va, 8) != stamp:
            return None
        chars.update({va + i: c for i, c in enumerate(stamp)})
    decoder = _fetch_code(pe, cs, fetch, state)
    if not decoder:
        return None
    fetch_code, pc_slot, decode_end = decoder
    helpers = {}
    for ins in (*code[:-2], *fetch_code):
        if ins.mnemonic == "call":
            if ins.operands[0].type != CS_OP_IMM:
                return None
            target = ins.operands[0].imm
            operation = leaf_operation(pe, target)
            if operation is None:
                return None
            helpers[target] = operation
    transform = _identity if helpers else _xor
    rows = []
    word = z3.BitVec("raw_word", 32)
    # adding the bias permutes all 32-bit words
    variable = z3.BitVec("writer_input", 32)
    for ip in range(30):
        bias = (ip * (17 + stamp[5]) + counter) & 0xFFFFFFFF
        operand = ip * 0x101 ^ cipher
        key = (
            (0xDEADBEEF + operand) & 0xFFFFFFFF
            if helpers
            else mba_word(0, 0xDEADBEEF, operand)
        )
        try:
            actual = _lift(
                code[:-2],
                ip,
                {idx: ip, key_slot: cipher},
                seed_va=seed_va,
                seed=variable - bias,
                stamp=chars,
                output=output,
                helpers=helpers,
            )
            decoded = _lift(
                fetch_code,
                ip,
                {pc_slot: ip, key_slot: cipher},
                word=word,
                helpers=helpers,
            )
        except (KeyError, ValueError, TypeError, IndexError, z3.Z3Exception):
            return None
        if actual is None or decoded is None:
            return None
        expected = transform(transform(variable ^ stamp[ip % 8]) ^ key)
        solver = z3.SolverFor("QF_BV")
        solver.set(timeout=1500)
        solver.add(
            z3.Or(actual != expected, (decoded & 7) != (transform(word ^ key) & 7))
        )
        if solver.check() != z3.unsat:
            return None
        row = dict(ip=ip, bias=bias, time_byte=stamp[ip % 8], key=key)
        if helpers:
            row["operation"] = "xor"
        row["slot_by_seed_low3"] = [
            transform(generated_word(row, s) ^ key) & 7 for s in range(8)
        ]
        rows.append(row)
    return dict(
        start=hex(first + offset),
        decode_end=hex(decode_end),
        counter=counter,
        seed_address=hex(seed_va),
        rows=rows,
    )
