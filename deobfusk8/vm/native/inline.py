import re
import struct
from bisect import bisect_right
from collections import Counter

import z3
from capstone import CS_OP_IMM, CS_OP_MEM, CS_OP_REG

from ..flow import NativeFlow
from ..state import _full
from .spawn import _end, _frame_slot, _rip

_LOAD = re.compile(rb"\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
_STORE = re.compile(rb"\x89[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
_JUNK = re.compile(rb"\x25\x49\x92\x24|[\xb8-\xbf]\x1c\x00\x00\x00[\x40-\x4f]?\xf7")
_MASK = 0xFFFFFFFF


def _word(value):
    return z3.BitVecVal(value, 32)


def _lift(code, address, seed):
    regs = {}
    stack = {}
    constants = Counter()
    for ins in code:
        if not ins.operands:
            return None
        dst = ins.operands[0]
        if dst.type != CS_OP_REG or dst.size != 4:
            return None
        name = _full(ins.reg_name(dst.reg))
        left = regs.get(name)
        op = ins.mnemonic
        if op == "not" and left is not None:
            regs[name] = ~left
            continue
        if op == "imul" and len(ins.operands) == 3:
            _, src, scale = ins.operands
            if src.type != CS_OP_REG or src.size != 4 or scale.type != CS_OP_IMM:
                return None
            value = regs.get(_full(ins.reg_name(src.reg)))
            if value is None:
                return None
            regs[name] = value * scale.imm
            continue
        if len(ins.operands) != 2:
            return None
        src = ins.operands[1]
        if op == "lea" and src.type == CS_OP_MEM:
            mem = src.mem
            a = regs.get(ins.reg_name(mem.base)) if mem.base else _word(0)
            b = regs.get(ins.reg_name(mem.index)) if mem.index else _word(0)
            if a is None or b is None or mem.segment:
                return None
            regs[name] = a + b * mem.scale + mem.disp
            continue
        if src.type == CS_OP_IMM:
            right = _word(src.imm)
            constants[src.imm & _MASK] += 1
        elif src.type == CS_OP_REG and src.size == 4:
            right = regs.get(_full(ins.reg_name(src.reg)))
            if op == "xor" and src.reg == dst.reg:
                regs[name] = _word(0)
                continue
        elif src.type == CS_OP_MEM and src.size == 4 and not src.mem.segment:
            if _rip(ins, src) == address:
                right = seed
            elif ins.reg_name(src.mem.base) in ("rbp", "rsp") and not src.mem.index:
                slot = ins.reg_name(src.mem.base), src.mem.disp
                if slot not in stack:
                    if len(stack) >= 3:
                        return None
                    stack[slot] = z3.BitVec(f"local{len(stack)}", 32)
                right = stack[slot]
            else:
                return None
        else:
            return None
        if right is None or (op != "mov" and left is None):
            return None
        if op == "mov":
            result = right
        elif op == "add":
            result = left + right
        elif op == "sub":
            result = left - right
        elif op == "xor":
            result = left ^ right
        elif op == "and":
            result = left & right
        elif op == "or":
            result = left | right
        elif op == "shl" and src.type == CS_OP_IMM:
            result = left << (src.imm & 31)
        else:
            return None
        regs[name] = result
    return regs, stack, constants


def _prove(code, address, reads):
    seed = z3.BitVec("seed", 32)
    store = code[-1]
    needed = {_full(store.reg_name(store.operands[1].reg))}
    updates = []
    stack_write = False
    for ins in reversed(code[:-1]):
        if not ins.operands or ins.mnemonic.startswith(("j", "call", "ret")):
            return None
        if ins.operands[0].type == CS_OP_MEM:
            if ins.mnemonic == "mov" and ins.reg_name(ins.operands[0].mem.base) in (
                "rbp",
                "rsp",
            ):
                stack_write = True
                continue
            if ins.mnemonic == "mov" and ins.address < code[0].address + 8:
                continue
            return None
        inputs, outputs = ins.regs_access()
        written = {_full(ins.reg_name(r)) for r in outputs}
        if not needed.intersection(written):
            continue
        needed -= written
        needed.update(_full(ins.reg_name(r)) for r in inputs)
        updates.append(ins)
    if sum(_rip(x, x.operands[-1]) == address for x in updates) != reads:
        return None
    result = _lift(reversed(updates), address, seed)
    if not result:
        return None
    regs, stack, constants = result
    if stack_write and stack:
        return None
    value = regs.get(_full(store.reg_name(store.operands[1].reg)))
    if value is None:
        return None
    # at zero the result is k or k ^ (k << 1)
    zeros = [(v, _word(0)) for v in (seed, *stack.values())]
    k = z3.simplify(z3.substitute(value, *zeros)).as_long()
    if reads == 10:
        for shift in (1, 2, 4, 8, 16):
            k = (k ^ (k << shift)) & _MASK
        x = seed ^ k
        for local in stack.values():
            x ^= local
        expected = x ^ (x << 1)
    else:
        expected = (seed ^ k) + 6 * (seed & k)
    if (
        k not in constants
        and (~k & _MASK) not in constants
        and not (k == 0 and len(stack) == 3)
    ):
        return None
    solver = z3.SolverFor("QF_BV")
    solver.set(timeout=3000)
    solver.add(value != expected)
    if solver.check() != z3.unsat:
        return None
    return k, tuple(stack)


def _classify(before, after, k, stack, reads):
    if reads == 14:
        if not stack and _JUNK.search(after):
            return "K8_HARDEN_FUNCTION_EXIT"
    elif stack:
        if len(_JUNK.findall(before)) >= 14:
            return "K8_HARDEN_LOOP_BODY"
    elif (
        k == 0xDEADC0DE
        and b"\x0f\x31" in before[-135:]
        and b"\x20\xa1\x07\0" in before[-40:]
    ):
        return "K8_ANTI_DEBUG_TIMING"
    elif (
        k == 0xDEADBEEF
        and b"\xce\xfa\x0d\xf0" in before[-420:]
        and b"\xbe\xba\xfe\xca" in before[-550:]
    ):
        return "K8_OPAQUE_ASSERT"
    elif b"\xde\xc0\xad\xde" in before[-260:] and b"\x48\x8d" in before[-100:]:
        return "K8_HARDEN_FUNCTION_ENTRY"
    elif _JUNK.search(after):
        return "K8_POISON_RETURN"
    return None


def seed_updates(pe, ranges, cs):
    text = pe.text
    data, base = text["data"], text["va"]
    for store in _STORE.finditer(data):
        end = store.end() + 4
        if end > len(data):
            continue
        owner = ranges.owner(base + store.start())
        if owner is None:
            continue
        ptr = end + struct.unpack_from("<i", data, store.end())[0]
        loads = [
            m.start()
            for m in _LOAD.finditer(data, max(0, store.start() - 360), store.start())
            if m.end() + 4 + struct.unpack_from("<i", data, m.end())[0] == ptr
        ]
        if len(loads) < 10:
            continue
        after = data[end : end + 112]
        before = data[max(0, owner - base, end - 2350) : end]
        if not (
            _JUNK.search(after)
            or b"\xde\xc0\xad\xde" in before[-510:]
            or b"\xef\xbe\xad\xde" in before[-260:]
            or len(_JUNK.findall(before)) >= 14
        ):
            continue
        for reads in (14, 10):
            if len(loads) < reads:
                continue
            start = loads[-reads]
            if start and data[start - 1] in (0x40, 0x44):
                start -= 1
            if ranges.owner(base + start) != owner:
                continue
            starts = [start]
            if reads == 10 and start >= 8:
                # also handle the volatile load before the seed read
                starts.extend(
                    i
                    for i in range(start - 8, start)
                    if data[i] in (0x44, 0x8B) or 0xB8 <= data[i] <= 0xBF
                )
            for pos in starts:
                code = list(cs.disasm(data[pos:end], base + pos))
                if not code or _end(code[-1]) != base + end:
                    continue
                last = code[-1]
                if (
                    last.mnemonic != "mov"
                    or last.operands[0].size != 4
                    or _rip(last, last.operands[0]) != base + ptr
                    or last.operands[1].type != CS_OP_REG
                ):
                    continue
                proof = _prove(code, base + ptr, reads)
                if not proof:
                    continue
                k, slots = proof
                if len(slots) > 1:
                    continue
                stack = slots[0] if slots else None
                prefix = data[max(0, owner - base, pos - 2200) : pos]
                kind = _classify(prefix, after, k, stack, reads)
                if not kind:
                    continue
                item = {
                    "function": hex(owner),
                    "site": hex(last.address),
                    "start": hex(base + pos),
                    "seed": hex(base + ptr),
                    "macro_candidate": kind,
                    "operation": "mba_xor" if reads == 10 else "mba_add",
                    "constant": hex(k),
                    "reads": reads,
                }
                if stack:
                    item["local"] = {"base": stack[0], "offset": stack[1]}
                yield item
                break
            else:
                continue
            break


_FIELD = re.compile(
    rb"[\x48-\x4f](?:\x83[\xc0-\xc7].|\x81[\xc0-\xc7].{4}|\x8d[\x40-\xbf].{1,5})"
    rb".{0,6}?[\x48-\x4f]\x89.{1,9}?[\x48-\x4f]\x8b",
    re.S,
)


def _field(code):
    if not code:
        return None
    addr = code[0]
    if addr.mnemonic not in ("lea", "add"):
        return None
    dst, src = addr.operands
    if (
        dst.type != CS_OP_REG
        or dst.size != 8
        or addr.reg_name(dst.reg) in ("rsp", "rbp")
    ):
        return None
    if (
        addr.mnemonic == "lea"
        and src.type == CS_OP_MEM
        and not src.mem.index
        and not src.mem.segment
    ):
        if addr.reg_name(src.mem.base) in ("rsp", "rbp", "rip"):
            return None
        offset = src.mem.disp
    elif addr.mnemonic == "add" and src.type == CS_OP_IMM:
        offset = src.imm
    else:
        return None
    if offset <= 0:
        return None
    reg = dst.reg
    slot = None
    reloads = []
    for ins in code[1:]:
        if ins.mnemonic not in ("mov", "xor"):
            break
        out, arg = ins.operands
        if ins.mnemonic == "mov" and out.type == CS_OP_MEM:
            if (
                reloads
                and out.mem.base == reg
                and not (out.mem.index or out.mem.disp or out.mem.segment)
            ):
                return ins, offset, reloads
            if slot is not None or arg.type != CS_OP_REG or arg.reg != reg:
                break
            slot = _frame_slot(out)
            if not slot:
                break
        elif (
            out.type == CS_OP_REG
            and ins.mnemonic == "mov"
            and slot
            and _frame_slot(arg) == slot
        ):
            if out.reg != reg:
                break
            reloads.append(ins)
            slot = None
        elif out.type != CS_OP_REG or _full(ins.reg_name(out.reg)) in (
            ins.reg_name(reg),
            "rsp",
            "rbp",
        ):
            break
    return None


def recover_fields(pe, ranges, cs, switches):
    text = pe.text
    data, base = text["data"], text["va"]
    graphs = {}
    for hit in _FIELD.finditer(data):
        start = base + hit.start()
        owner = ranges.owner(start)
        if owner is None:
            continue
        code = list(cs.disasm(data[hit.start() : hit.start() + 96], start, count=12))
        match = _field(code)
        if not match:
            continue
        store, offset, reloads = match
        if owner not in graphs:
            graphs[owner] = NativeFlow(
                pe, ranges, owner, switches(pe, ranges, owner, cs)
            )
        graph = graphs[owner]
        block = next(
            (a for a, b in graph.blocks.items() if a <= start and store.address <= b),
            None,
        )
        if block is None:
            continue
        if not any(
            ip == start
            for ip, *_ in cs.disasm_lite(
                pe.read_va(block, start - block + 15) or b"", block
            )
        ):
            continue
        # live pointer: store width and order matter
        yield (
            {
                "function": hex(owner),
                "site": hex(store.address),
                "offset": offset,
                "size": store.operands[0].size,
                "reloads": [hex(x.address) for x in reloads],
            },
            {x.address: b"\x90" * x.size for x in reloads},
        )


_FLOW_EXITS = {
    (0x1AB71214, 0): "LABYRINTH",
    (0x5C2A3B1E, 1): "SCRAMBLE",
    (0xFEEDF00D, 2): "STORM",
    (0xC0FFEE, 2): "VORTEX",
    (0xDEADBEEF, 1): "WEAVER",
    (0, 3): "CASCADE",
    (0xC1C0FFEE, 1): "CYCLONE",
}
_GRID = 0x621D3E17
_CASCADE = 0x11223344


def bogus_flow(pe, ranges, cs):
    data, base = pe.text["data"], pe.text["va"]
    seen = set()
    for key in {_GRID, _CASCADE, *(k for k, _ in _FLOW_EXITS if k)}:
        token = struct.pack("<I", key)
        pos = data.find(token)
        while pos >= 0:
            limit = pos + (1600 if key == _GRID else 460)
            if data.count(token, pos, limit) < 6:
                pos = data.find(token, pos + 4)
                continue
            start = pos
            pos = data.find(token, limit)
            owner = ranges.owner(base + start)
            if owner is None:
                continue
            if key == _CASCADE:
                if data.count(b"\x88\x77\x66\x55", start, limit) < 2:
                    continue
                limit = start + 12000
            for store in _STORE.finditer(data, start, limit):
                end = store.end() + 4
                if (
                    end > len(data)
                    or end in seen
                    or ranges.owner(base + end - 1) != owner
                ):
                    continue
                ptr = end + struct.unpack_from("<i", data, store.end())[0]
                reads = 20 if key == _GRID else 10
                loads = [
                    m.start()
                    for m in _LOAD.finditer(
                        data,
                        max(0, end - (1800 if reads == 20 else 520)),
                        store.start(),
                    )
                    if m.end() + 4 + struct.unpack_from("<i", data, m.end())[0] == ptr
                ]
                if len(loads) < reads:
                    continue
                first = loads[-reads]
                if first and data[first - 1] in (0x40, 0x44):
                    first -= 1
                item = _flow_exit(data, base, cs, first, end, ptr, key)
                if item and ranges.owner(int(item["start"], 16)) == owner:
                    seen.add(end)
                    if "junk_calls" in item:
                        table = _grid_table(pe, cs, item)
                        if table:
                            item["junk_table"] = table
                    yield dict(function=hex(owner), seed=hex(base + ptr), **item)
                    break


def _flow_exit(data, base, cs, first, end, ptr, key):
    # /O2 sometimes combines locals before the first seed read
    for pos in range(first, max(-1, first - 33), -1):
        if pos != first and data[pos] not in (0x44, 0x8B):
            continue
        code = list(cs.disasm(data[pos:end], base + pos))
        if not code or _end(code[-1]) != base + end or code[-1].mnemonic != "mov":
            continue
        if _rip(code[-1], code[-1].operands[0]) != base + ptr:
            continue
        if code[-1].operands[0].size != 4 or code[-1].operands[1].type != CS_OP_REG:
            continue
        result = {"start": hex(base + pos), "site": hex(code[-1].address)}
        if key == _GRID:
            # each right operand has its own side effects
            junk = [
                hex(i.address)
                for j, i in enumerate(code)
                if i.mnemonic == "call"
                and i.operands[0].type == CS_OP_MEM
                and (
                    i.operands[0].mem.scale == 8
                    or any(
                        x.mnemonic == "imul"
                        and len(x.operands) == 3
                        and x.operands[2].type == CS_OP_IMM
                        and x.operands[2].imm == 8
                        for x in code[max(0, j - 5) : j]
                    )
                )
            ]
            tags = [
                i
                for i in code
                if i.mnemonic == "xor"
                and i.operands[1].type == CS_OP_IMM
                and i.operands[1].imm & _MASK == key
            ]
            if len(junk) == len(tags) == 10 and all(
                int(s, 16) < t.address for s, t in zip(junk, tags)
            ):
                return dict(
                    result,
                    macro_candidate="OBF_BOGUS_FLOW_GRID",
                    junk_calls=junk,
                    xor_mask=hex(key),
                )
            return None
        proof = _prove(code, base + ptr, 10)
        if not proof:
            continue
        k, slots = proof
        if k != (0 if key == _CASCADE else key):
            continue
        name = _FLOW_EXITS.get((k, len(slots)))
        if name:
            return dict(
                result,
                macro_candidate="OBF_BOGUS_FLOW_" + name,
                operation="mba_xor",
                constant=hex(k),
                locals=[dict(base=b, offset=d) for b, d in slots],
            )


def _grid_table(pe, cs, item):
    start = int(item["start"], 16)
    last = int(item["site"], 16)
    calls = {int(site, 16) for site in item["junk_calls"]}
    code = list(cs.disasm(pe.read_va(start, last - start) or b"", start))
    tables = set()
    for j, ins in enumerate(code):
        if ins.address not in calls:
            continue
        mem = ins.operands[0].mem
        if mem.scale == 8 and mem.disp > 0:
            tables.add(pe.base + mem.disp)
            continue
        # /Od variant with the index already scaled
        for prev in reversed(code[max(0, j - 5) : j]):
            if prev.mnemonic != "lea":
                continue
            table = _rip(prev, prev.operands[1])
            if table is not None:
                tables.add(table)
                break
        else:
            return None
    if len(tables) != 1:
        return None
    return _read_table(pe, tables.pop())


def indexed_tables(pe, flow):
    """On-disk targets only. The runtime index is unknown."""
    prefix = bytes.fromhex("0fbaf01f 33d2 b91c000000 f7f1 8bc2 8bc0 488d0d")
    calls = {
        int(c["site"], 16): c
        for c in flow["calls"]
        if c["operand"] == "qword ptr [rcx + rax*8]"
    }
    if not calls:
        return
    tables = {}
    starts = sorted(int(b["start"], 16) for b in flow["blocks"])
    for site, call in calls.items():
        pos = bisect_right(starts, site)
        if not pos or site - starts[pos - 1] < len(prefix) + 4:
            continue
        raw = pe.read_va(site - len(prefix) - 4, len(prefix) + 7) or b""
        if not raw.startswith(prefix) or raw[len(prefix) + 4:] != b"\xff\x14\xc1":
            continue
        address = site + struct.unpack_from("<i", raw, len(prefix))[0]
        if address not in tables:
            table = _read_table(pe, address)
            if not table:
                continue
            tables[address] = table
        call["indexed_table"] = hex(address)
    if tables:
        flow["indexed_tables"] = list(tables.values())


def _read_table(pe, address):
    raw = pe.read_va(address, 28 * 8)
    if not raw or len(raw) != 28 * 8:
        return None
    slots = struct.unpack("<28Q", raw)
    lo = pe.text["va"]
    if not all(lo <= va < lo + len(pe.text["data"]) for va in slots):
        return None
    return {"address": hex(address), "slots": [hex(x) for x in slots]}
