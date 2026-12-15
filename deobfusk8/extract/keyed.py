from __future__ import annotations

import struct

from capstone import CS_OP_IMM, CS_OP_MEM, CS_OP_REG

from ..pe import expansion_functions
from .aes import decrypt_aes_ecb
from .hash import mix32
from .interpreter import ConcreteState, CopyingLocalInterpreter
from .result import UNKNOWN, UniversalResult


def expand_key(seed, material):
    x = seed ^ 0x5A17C9E3
    key = bytearray()
    for i in range(16):
        x = mix32(x ^ material[i & 3] ^ (i * 0x9E3779B1))
        key.append((x ^ material[(3 * i + 1) & 3] ^ (x >> 11)) & 255)
    return bytes(key)


def _callers(an, expands):
    text = an.pe.text
    if not text:
        return
    base, data = text["va"], text["data"]
    pos = data.find(b"\xe8")
    while 0 <= pos <= len(data) - 5:
        va = base + pos
        target = va + 5 + struct.unpack_from("<i", data, pos + 1)[0]
        if target in expands:
            start, end = an.find_function_boundaries(va)
            if (
                start is not None
                and end is not None
                and start <= va < end <= start + 8192
            ):
                yield start, end, va
        pos = data.find(b"\xe8", pos + 1)


class WrapperReader(CopyingLocalInterpreter):

    def write_op(self, st, insn, op, value):
        if value is UNKNOWN and op.type == CS_OP_MEM:
            addr = self.mem_addr(st, insn, op)
            if isinstance(addr, int):
                for i in range(op.size):
                    st.mem.pop(addr + i, None)
            return
        super().write_op(st, insn, op, value)

    def step(self, st, insn):
        ops = insn.operands
        if (
            insn.mnemonic == "xor"
            and ops[0].type == ops[1].type == CS_OP_REG
            and ops[0].reg == ops[1].reg
        ):
            self.write_op(st, insn, ops[0], 0)
        elif insn.mnemonic == "imul" and len(ops) == 3:
            a = self.read_op(st, insn, ops[1])
            b = self.read_op(st, insn, ops[2])
            self.write_op(st, insn, ops[0], UNKNOWN if UNKNOWN in (a, b) else a * b)
        elif (
            insn.mnemonic == "btc"
            and ops[0].type == CS_OP_REG
            and ops[1].type == CS_OP_IMM
        ):
            a = self.read_op(st, insn, ops[0])
            bit = ops[1].imm % (8 * ops[0].size)
            self.write_op(st, insn, ops[0], UNKNOWN if a is UNKNOWN else a ^ (1 << bit))
        elif insn.mnemonic == "div":
            divisor = self.read_op(st, insn, ops[0])
            a = st.regs["rax"]
            if (
                not isinstance(divisor, int)
                or not divisor
                or st.regs["rdx"] != 0
                or a is UNKNOWN
            ):
                return False
            st.regs["rax"], st.regs["rdx"] = divmod(a, divisor)
        elif insn.mnemonic == "rep movsb":
            count, src, dst = (st.regs[r] for r in ("rcx", "rsi", "rdi"))
            if not isinstance(count, int) or not 0 <= count <= 16:
                return False
            if isinstance(src, int) and isinstance(dst, int):
                data = st.read_bytes(src, count)
                if data is not None:
                    st.write_bytes(dst, data)
                st.regs["rsi"], st.regs["rdi"] = src + count, dst + count
            st.regs["rcx"] = 0
        elif insn.mnemonic in {
            "nop",
            "not",
            "push",
            "mov",
            "movzx",
            "lea",
            "xor",
            "or",
            "and",
            "add",
            "sub",
            "shr",
            "shl",
            "movaps",
            "movups",
            "movdqu",
            "movdqa",
            "imul",
            "inc",
            "dec",
        }:
            super().execute(st, insn, -1)
        else:
            return False
        return not st.halted

    def helper(self, target, caller, depth=0):
        if depth == 0:
            self.helper_budget = 96
        if depth >= 5:
            return UNKNOWN
        state = caller.copy()
        if not isinstance(state.regs["rsp"], int):
            return UNKNOWN
        state.regs["rsp"] -= 8
        for insn in self.an.disasm_range(target, 96):
            self.helper_budget -= 1
            if self.helper_budget < 0:
                return UNKNOWN
            if insn.mnemonic == "ret":
                return state.regs["rax"]
            if insn.mnemonic == "call" and insn.operands[0].type == CS_OP_IMM:
                ret = self.helper(insn.operands[0].imm, state, depth + 1)
                if ret is UNKNOWN:
                    return UNKNOWN
                state.regs["rax"] = ret
            elif not self.step(state, insn):
                return UNKNOWN
        return UNKNOWN

    def read(self, start, end, expand_call):
        st = ConcreteState(self.an)
        for reg in st.regs:
            if reg not in ("rsp", "rbp"):
                st.regs[reg] = UNKNOWN
        key = None
        for insn in self.an.disasm_range(start, end - start):
            if insn.mnemonic != "call":
                if not self.step(st, insn):
                    break
                continue
            if insn.operands[0].type != CS_OP_IMM:
                break
            target = insn.operands[0].imm
            rsp = st.regs["rsp"]
            if not isinstance(rsp, int):
                break
            if insn.address == expand_call:
                seed = st.regs["rdx"]
                words = [
                    st.regs["r8"],
                    st.regs["r9"],
                    st.read_int(rsp + 32, 1),
                    st.read_int(rsp + 40, 1),
                ]
                if UNKNOWN in [seed, *words] or not isinstance(st.regs["rcx"], int):
                    break
                seed &= 0xFFFFFFFF
                key = expand_key(seed, [w & 255 for w in words])
                ret = st.regs["rcx"]
                st.write_bytes(ret, key)
            else:
                if key is not None:
                    ptr, chunks, size = (st.regs[r] for r in ("rdx", "r8", "r9"))
                    key_ptr = st.read_int(rsp + 32, 8)
                    if (
                        all(isinstance(v, int) for v in (ptr, chunks, size, key_ptr))
                        and 0 < size <= 640
                        and chunks == (size + 15) // 16
                        and st.read_bytes(key_ptr, 16) == key
                    ):
                        result = self.literal(
                            insn.address, target, ptr, chunks, size, key
                        )
                        if result is not None:
                            return seed, result
                ret = self.helper(target, st)
            st.regs["rax"] = ret
            for reg in ("rcx", "rdx", "r8", "r9", "r10", "r11"):
                st.regs[reg] = UNKNOWN
        return None

    def literal(self, call, target, ptr, chunks, size, key):
        section = self.an.pe.section_for_va(ptr)
        if not section or ptr + chunks * 16 > section["va"] + len(section["data"]):
            return None
        data = self.an.pe.read_va(ptr, chunks * 16)
        plain = decrypt_aes_ecb(data, key, keyed=True)
        wide = self.is_wide(target)
        width = 2 if wide else 1
        if size % width or any(plain[size - width :]):
            return None
        raw = plain[: size - width]
        if not wide:
            raw = raw.split(b"\0", 1)[0]
        try:
            text = raw.decode("utf-16-le" if wide else "utf-8")
        except UnicodeDecodeError:
            if wide:
                return None
            text = raw.decode("latin-1")
        return UniversalResult(
            call_addr=hex(call),
            decrypt_func=hex(target),
            source="aes_decrypt:k8_kse",
            confidence="high",
            text=text,
            text_type="wchar" if wide else "char",
            raw_size=size,
            chunks=chunks,
            source_va=hex(ptr),
            helper_func=None,
            runtime_key=key.hex(),
            key_source="k8_expand_key",
            reason=None,
        )

    def is_wide(self, target):
        start, end = self.an.find_function_boundaries(target)
        limit = min(2048, end - target) if start == target and end else 2048
        for insn in self.an.disasm_range(target, limit):
            if insn.mnemonic == "ret":
                break
            if (
                insn.mnemonic == "mov"
                and insn.operands[0].type == CS_OP_MEM
                and insn.operands[0].size == 2
                and self.reg_name(insn.operands[0].mem.base) not in {"rsp", "rbp"}
            ):
                return True
        return False


def _block_pair(an, site, end):
    code = list(an.disasm_range(site + 5, min(512, end - site - 5)))
    if len(code) < 10:
        return None

    def frame(ins, reg):
        if ins.mnemonic == "lea" and ins.op_str.startswith(reg + ", [rbp "):
            mem = ins.operands[1].mem
            if not mem.index and not mem.segment:
                return mem.disp
        return None

    def direct(ins):
        if ins.mnemonic == "call" and ins.operands[0].type == CS_OP_IMM:
            return ins.operands[0].imm
        return None

    key = frame(code[0], "rcx")
    if (
        key is None
        or [(i.mnemonic, i.op_str) for i in code[1:4]]
        != [("mov", "rdi, rcx"), ("mov", "rsi, rax"), ("mov", "ecx, 0x10")]
        or code[4].mnemonic != "rep movsb"
    ):
        return None
    accessor = direct(code[6])
    if not accessor or frame(code[5], "rcx") != key:
        return None
    if an.pe.read_va(accessor, 11) != bytes.fromhex("48894c2408488b442408c3"):
        return None
    calls = [i for i, ins in enumerate(code) if ins.mnemonic == "call"]
    if len(calls) < 8 or calls[:2] != [6, 9]:
        return None
    operations = []
    for pos in (2, 5):
        load, op, check = calls[pos : pos + 3]
        if direct(code[load]) != accessor or frame(code[load - 1], "rcx") != key:
            return None
        if op != load + 4 or check < op + 4 or check > op + 8:
            return None
        if (code[op - 2].mnemonic, code[op - 2].op_str) != ("mov", "rdx, rax"):
            return None
        block = frame(code[op - 1], "rcx")
        state = frame(code[op - 3], "r8")
        other = frame(code[check - 2], "rdx")
        if None in (block, state, other) or len({block, state, other, key}) != 4:
            return None
        if (code[check - 3].mnemonic, code[check - 3].op_str) != ("mov", "r8d, 0x10"):
            return None
        if frame(code[check - 1], "rcx") != block:
            return None
        target, compare = direct(code[op]), direct(code[check])
        if not target or not compare:
            return None
        operations.append((target, block, state, other, compare))
    first, second = operations
    if first[0] == second[0] or first[1:] != second[1:]:
        return None
    return dict(
        expansion=hex(site),
        operations=[hex(first[0]), hex(second[0])],
        comparison=hex(first[-1]),
    )


def recover_wrappers(an, *, block_pairs=None):
    expands = expansion_functions(an.pe.pe)
    results, seeds, missed = [], set(), []
    if expands:
        reader = WrapperReader(an)
        for start, end, call in _callers(an, expands):
            recovered = reader.read(start, end, call)
            if recovered:
                seed, result = recovered
                seeds.add(seed)
                results.append(result)
            elif pair := _block_pair(an, call, end):
                if block_pairs is not None:
                    block_pairs.append(pair)
            else:
                missed.append(hex(call))
    return results, seeds, missed
