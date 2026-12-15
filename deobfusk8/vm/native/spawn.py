import re
import struct
from collections import defaultdict
from dataclasses import dataclass

from capstone import CS_OP_IMM, CS_OP_MEM, CS_OP_REG, CsInsn
from capstone.x86_const import (
    X86_REG_EBX,
    X86_REG_EDI,
    X86_REG_ESI,
    X86_REG_R12,
    X86_REG_R12D,
    X86_REG_R13,
    X86_REG_R13D,
    X86_REG_R14,
    X86_REG_R14D,
    X86_REG_R15,
    X86_REG_R15D,
    X86_REG_RAX,
    X86_REG_RBP,
    X86_REG_RBX,
    X86_REG_RCX,
    X86_REG_RDI,
    X86_REG_RIP,
    X86_REG_RSI,
    X86_REG_RSP,
)

from ..flow import NativeFlow
from ..state import _full

_MASK = 0xFFFFFFFF
_DEPTHS = {3: "light", 7: "medium", 15: "heavy"}
_FAKE_BODIES = (
    "rc4_sched",
    "murmur3",
    "fnv1a",
    "crc32",
    "aes_sbox",
    "str_scan",
    "bitpack",
    "memchk",
    "lfsr",
    "wang",
    "rol_chain",
    "xor_ladder",
    "matrix_mul",
    "poly_eval",
    "bubble_sort",
    "base64_enc",
    "entropy_mix",
    "crypt_stream",
    "vm_dispatch",
    "rol_chain",
)
_SAVES = {
    X86_REG_EBX: X86_REG_RBX,
    X86_REG_ESI: X86_REG_RSI,
    X86_REG_EDI: X86_REG_RDI,
    X86_REG_R12D: X86_REG_R12,
    X86_REG_R13D: X86_REG_R13,
    X86_REG_R14D: X86_REG_R14,
    X86_REG_R15D: X86_REG_R15,
}
_NONVOLATILE = frozenset(_SAVES.values()) | {X86_REG_RBP}


@dataclass(frozen=True)
class Level:
    kind: str
    address: int
    seed: int
    target: int
    site: int
    patch: tuple
    chain: int | None = None


@dataclass(frozen=True)
class BlockCall:
    arm: int
    join: int
    initial: CsInsn
    saves: tuple[CsInsn, ...]
    chain_call: CsInsn
    load: CsInsn
    body_call: CsInsn
    body: int


def _end(ins):
    return ins.address + ins.size


def _direct(ins):
    if ins.mnemonic in ("call", "jmp") and ins.operands[0].type == CS_OP_IMM:
        return ins.operands[0].imm
    return None


def _rip(ins, op):
    if op.type == CS_OP_MEM and op.mem.base == X86_REG_RIP and not op.mem.index:
        return _end(ins) + op.mem.disp
    return None


def _stack(op):
    if (
        op.type == CS_OP_MEM
        and op.size == 8
        and op.mem.base == X86_REG_RSP
        and not op.mem.index
        and not op.mem.segment
    ):
        return op.mem.disp
    return None


def _spill(ins, reg, slot_of=_stack):
    if ins.mnemonic == "mov" and ins.operands[1].type == CS_OP_REG:
        if ins.operands[1].reg == reg:
            return slot_of(ins.operands[0])
    return None


def _reload(ins, slot_of=_stack):
    if ins.mnemonic == "mov" and ins.operands[0].type == CS_OP_REG:
        slot = slot_of(ins.operands[1])
        if slot is not None:
            return ins.operands[0].reg, slot
    return None


def _indirect(ins):
    if ins.mnemonic in ("call", "jmp") and ins.operands[0].type == CS_OP_REG:
        return ins.operands[0].reg
    return None


def _xor_key(ins, reg, slot):
    if ins.mnemonic != "xor" or ins.operands[0].type != CS_OP_REG:
        return None
    dst, key = ins.operands
    if dst.reg != reg or dst.size != 8:
        return None
    if key.type == CS_OP_REG and key.reg not in (reg, X86_REG_RSP):
        return "reg", key.reg
    if key.type == CS_OP_IMM:
        return "imm", key.imm
    offset = _stack(key)
    if offset is not None and abs(offset - slot) >= 8:
        return "stack", offset
    return None


def _restores_stack(ins, target_reg):
    if not ins.operands:
        return False
    dst = ins.operands[0]
    if dst.type != CS_OP_REG or dst.reg == target_reg:
        return False
    if ins.mnemonic == "pop":
        return dst.reg in _NONVOLATILE
    if ins.mnemonic == "mov":
        return dst.reg in _NONVOLATILE and _stack(ins.operands[1]) is not None
    return (
        ins.mnemonic == "add"
        and dst.reg == X86_REG_RSP
        and ins.operands[1].type == CS_OP_IMM
        and ins.operands[1].imm > 0
    )


def _branch(site, target, opcode):
    delta = target - site - 5
    if -(1 << 31) <= delta < (1 << 31):
        return bytes((opcode,)) + struct.pack("<i", delta)
    raise ValueError("spawn target is outside rel32 range")


def _replace_tail(load, transfer, target, restore=()):
    end = _end(transfer)
    if transfer.mnemonic == "call":
        site = end - 5
        return load.address, b"\x90" * (site - load.address) + _branch(
            site, target, 0xE8
        )
    code = b"".join(bytes(ins.bytes) for ins in restore)
    site = load.address + len(code)
    code += _branch(site, target, 0xE9)
    return load.address, code.ljust(end - load.address, b"\x90")


def _xs32(seed):
    seed ^= (seed << 13) & _MASK
    seed ^= seed >> 17
    return seed ^ ((seed << 5) & _MASK)


def _source_seed(prefix):
    for i, (read, transform) in enumerate(zip(prefix[:10], prefix[1:11])):
        if read.mnemonic != "mov" or transform.mnemonic != "xor":
            continue
        reg, src = read.operands
        sink = _rip(read, src)
        if (
            sink is None
            or reg.type != CS_OP_REG
            or reg.size != 4
            or transform.operands[0].type != CS_OP_REG
            or transform.operands[0].reg != reg.reg
            or transform.operands[1].type != CS_OP_IMM
        ):
            continue
        if not any(
            ins.mnemonic == "mov"
            and ins.operands[0].size == 4
            and _rip(ins, ins.operands[0]) == sink
            for ins in prefix[2:]
        ):
            continue
        mask = transform.operands[1].imm & _MASK
        if (
            i + 2 < len(prefix)
            and (mul := prefix[i + 2]).mnemonic == "imul"
            and mul.operands[-1].type == CS_OP_IMM
        ):
            seed = mask ^ 0x12345678
            if mul.operands[-1].imm & _MASK == seed ^ 0x9E3779B1:
                return "bb", seed
        else:
            return "factory", mask ^ 0xABCDEF01
    return None


def _key_setup(code, kind, seed):
    if kind == "auto":
        magic = seed ^ 811
    else:
        magic = seed ^ (0xABCD0000 ^ 776 if kind == "bb" else 0xFEED0000)
    valid_constant = any(
        op.type == CS_OP_IMM and op.imm == magic
        for ins in code
        if ins.mnemonic in ("mov", "xor")
        for op in ins.operands[1:]
    )
    stack_key = any(
        ins.mnemonic == "lea"
        and ins.operands[1].type == CS_OP_MEM
        and ins.operands[1].mem.base == X86_REG_RSP
        for ins in code
    )
    return valid_constant and (kind != "factory" or stack_key)


def _level(code, is_code, bb_roots=None):
    # the XORs cancel, the seed writes still matter
    for i, load in enumerate(code):
        if i < 6 or not (value := _reload(load)):
            continue
        reg, slot = value
        a, x, s, b, y, t = code[i - 6 : i]
        if (
            _reload(a) != value
            or _reload(b) != value
            or _spill(s, reg) != slot
            or _spill(t, reg) != slot
            or not (key := _xor_key(x, reg, slot))
            or key != _xor_key(y, reg, slot)
        ):
            continue
        for j in range(i - 7, max(-1, i - 16), -1):
            put = code[j]
            if _spill(put, reg) != slot:
                continue
            addr = code[j - 1]
            if addr.mnemonic != "lea" or addr.operands[0].reg != reg:
                break
            target = _rip(addr, addr.operands[1])
            if target is None or not is_code(target):
                break
            prefix = code[: j - 1]
            chain = None
            calls = [_direct(ins) for ins in prefix if ins.mnemonic == "call"]
            if bb_roots is not None and len(calls) == 1 and bb_roots.get(calls[0]):
                chain = calls[0]
                levels = bb_roots[chain]
                seed = levels[0].seed
                source = ("auto", seed) if len(levels) == seed % 5 + 2 else None
            else:
                source = (
                    _source_seed(prefix) if not calls and bb_roots is None else None
                )
            if source is None or any(
                ins.mnemonic.startswith("j") or ins.mnemonic == "ret"
                for ins in code[:i]
            ):
                break
            kind, seed = source
            setup = code[j + 1 : i - 6]
            if not all(
                ins.mnemonic in ("mov", "lea", "xor")
                and (
                    ins.operands[0].type == CS_OP_REG
                    and ins.operands[0].reg != X86_REG_RSP
                    or ins.mnemonic == "mov"
                    and key == ("stack", _stack(ins.operands[0]))
                )
                for ins in setup
            ) or not _key_setup(code[max(0, j - 16) : i], kind, seed):
                break
            k = i + 1
            while k < len(code) and _restores_stack(code[k], reg):
                k += 1
            if k == len(code) or _indirect(code[k]) != reg:
                break
            transfer = code[k]
            restore = code[i + 1 : k]
            if restore and transfer.mnemonic != "jmp":
                break
            if transfer.mnemonic == "jmp" and k != len(code) - 1:
                break
            return Level(
                kind,
                code[0].address,
                seed,
                target,
                transfer.address,
                _replace_tail(load, transfer, target, restore),
                chain,
            )
    return None


def _thunk(pe, ranges, cs, address, *, leaf=False):
    end = ranges.end(address) if ranges.owner(address) == address else address + 16
    code = list(cs.disasm(pe.read_va(address, end - address) or b"", address))
    if not code:
        return None
    if code[0].mnemonic == "jmp" and (
        ranges.owner(address) == address
        or (leaf and all(ins.mnemonic == "int3" for ins in code[1:]))
    ):
        return _direct(code[0])
    if (
        len(code) in (4, 5)
        and code[0].mnemonic == "sub"
        and code[0].op_str == "rsp, 0x28"
        and code[1].mnemonic == "call"
        and (len(code) == 4 or code[2].mnemonic == "nop")
        and code[-2].mnemonic == "add"
        and code[-2].op_str == "rsp, 0x28"
        and code[-1].mnemonic == "ret"
    ):
        return _direct(code[1])
    return None


def _lambda(pe, ranges, cs, ins):
    if ins.mnemonic == "lea" and ins.operands[0].size == 8:
        return ins.operands[0].reg, _rip(ins, ins.operands[1])
    if ins.mnemonic == "call" and (helper := _direct(ins)) is not None:
        # /Od uses a conversion operator for captureless lambdas
        if ranges.owner(helper) is not None and ranges.owner(helper) != helper:
            return None, None
        code = list(cs.disasm(pe.read_va(helper, 32) or b"", helper, count=9))
        for i, addr in enumerate(code):
            if addr.mnemonic != "lea" or addr.operands[0].type != CS_OP_REG:
                continue
            if addr.operands[0].reg != X86_REG_RAX:
                continue
            boilerplate = code[:i]
            if (
                i + 1 < len(code)
                and code[i + 1].mnemonic == "ret"
                and all(_spill(x, X86_REG_RCX) == 8 for x in boilerplate)
            ):
                return addr.operands[0].reg, _rip(addr, addr.operands[1])
    return None, None


def _chains(pe, ranges, levels, cs, is_code):
    successors = {level.target for level in levels.values()}
    for root in sorted(levels.keys() - successors):
        chain = []
        level = levels[root]
        seen = set()
        while level and level.address not in seen:
            chain.append(level)
            seen.add(level.address)
            next_level = levels.get(level.target)
            if next_level and (
                level.kind != next_level.kind or _xs32(level.seed) != next_level.seed
            ):
                break
            level = next_level
        if level is not None:
            continue
        terminal = chain[-1].target
        target = _thunk(pe, ranges, cs, terminal, leaf=True)
        if target is None or not is_code(target) or target in seen:
            continue
        yield root, chain, target


def _calls_in_block(cs, pe, graph):
    for first, last in graph.blocks.items():
        code = []
        for ins in cs.disasm(pe.read_va(first, last - first + 15) or b"", first):
            if ins.address > last:
                break
            code.append(ins)
        yield first, code


def _frame_base(code):
    offset = 0
    base = None
    for i, ins in enumerate(code):
        if ins.mnemonic == "push":
            offset += 8
        elif (
            ins.mnemonic == "call"
            and i
            and i + 1 < len(code)
            and code[i - 1].mnemonic == "mov"
            and code[i - 1].op_str.startswith("eax, ")
            and code[i - 1].operands[1].type == CS_OP_IMM
            and code[i + 1].mnemonic == "sub"
            and code[i + 1].op_str == "rsp, rax"
        ):
            # MSVC probes large frames before adjusting RSP
            offset += code[i - 1].operands[1].imm
        elif ins.mnemonic == "sub" and ins.op_str.startswith("rsp, "):
            if i and code[i - 1].mnemonic == "call" and ins.op_str == "rsp, rax":
                continue
            if ins.operands[1].type != CS_OP_IMM:
                return None
            offset += ins.operands[1].imm
        elif ins.mnemonic == "lea" and ins.operands[0].reg == X86_REG_RBP:
            mem = ins.operands[1].mem
            if mem.base != X86_REG_RSP or mem.index:
                return None
            base = mem.disp - offset
        elif ins.mnemonic != "mov":
            break
    return base + offset if base is not None else None


def _block_sites(pe, ranges, cs, owner, roots, is_code, switches):
    graph = NativeFlow(pe, ranges, owner, switches)
    blocks = dict(_calls_in_block(cs, pe, graph))
    frame_base = _frame_base(blocks.get(owner, ()))

    def slot_of(op):
        if frame_base is not None and op.type == CS_OP_MEM and op.size == 8:
            mem = op.mem
            if mem.base == X86_REG_RBP and not mem.index and not mem.segment:
                return frame_base + mem.disp
        return _stack(op)

    by_transfer = defaultdict(list)
    for block, code in blocks.items():
        for i, call in enumerate(code):
            root = _direct(call)
            if call.mnemonic != "call" or root not in roots or i < 2:
                continue
            for j in range(i - 2, max(-1, i - 5), -1):
                initial = code[j]
                reg, body = _lambda(pe, ranges, cs, initial)
                if body is None or not is_code(body):
                    continue
                saves = []
                slot = None
                for move in code[j + 1 : i]:
                    if move.mnemonic != "mov":
                        break
                    if (loc := _spill(move, reg, slot_of)) is not None and slot is None:
                        slot = loc
                        continue
                    dst, src = move.operands
                    if _rip(move, dst) is None:
                        if (
                            dst.type != CS_OP_REG
                            or _SAVES.get(dst.reg, dst.reg) not in _NONVOLATILE
                        ):
                            break
                    if src.type != CS_OP_REG or any(
                        _full(move.reg_name(r)) == move.reg_name(reg)
                        for regs in move.regs_access()
                        for r in regs
                    ):
                        break
                    saves.append(move)
                if len(saves) + 1 != i - j - 1 or slot is None or slot < 0x20:
                    break
                join, after = block, code[i + 1 :]
                if not after or all(ins.mnemonic in ("nop", "jmp") for ins in after):
                    edges = graph.successors[block]
                    if len(edges) != 1 or edges[0] == block or edges[0] not in blocks:
                        break
                    join, after = edges[0], blocks[edges[0]]
                if (
                    len(after) < 2
                    or not (value := _reload(after[0], slot_of))
                    or value[1] != slot
                    or _indirect(after[1]) != value[0]
                    or after[1].mnemonic != "call"
                    or after[1].address in blocks
                ):
                    break
                by_transfer[after[1].address].append(
                    BlockCall(
                        block,
                        join,
                        initial,
                        tuple(saves),
                        call,
                        after[0],
                        after[1],
                        body,
                    )
                )
                break
    for sites in by_transfer.values():
        arms = {site.arm for site in sites}
        first = sites[0]
        if first.arm == first.join and len(sites) == 1:
            yield sites, [_replace_tail(first.load, first.body_call, first.body)]
            continue
        if len(arms) != len(sites) or arms != graph.preds[first.join]:
            continue
        patches = []
        for site in sites:
            if site.initial.mnemonic != "lea" or any(
                x.operands[0].type != CS_OP_REG for x in site.saves
            ):
                break
            data = b"".join(bytes(ins.bytes) for ins in site.saves)
            pc = site.initial.address + len(data)
            data += _branch(pc, _direct(site.chain_call), 0xE8)
            data += _branch(pc + 5, site.body, 0xE8)
            size = _end(site.chain_call) - site.initial.address
            if len(data) > size:
                break
            patches.append((site.initial.address, data.ljust(size, b"\x90")))
        else:
            start = first.load.address
            patches.append((start, b"\x90" * (_end(first.body_call) - start)))
            yield sites, patches


def _frame_slot(op):
    if op.type == CS_OP_MEM and op.size == 8 and not (op.mem.index or op.mem.segment):
        if op.mem.base in (X86_REG_RSP, X86_REG_RBP):
            return op.mem.base, op.mem.disp
    return None


def _has_block_call(pe, cs, refs, bb_roots):
    for site, root in refs:
        if root not in bb_roots:
            continue
        code = list(cs.disasm(pe.read_va(site, 64) or b"", site, count=3))
        if len(code) < 2 or code[0].mnemonic != "call" or _direct(code[0]) != root:
            continue
        after = code[1:]
        if after[0].mnemonic == "nop":
            return True
        if after[0].mnemonic == "jmp" and (join := _direct(after[0])) is not None:
            after = list(cs.disasm(pe.read_va(join, 24) or b"", join, count=2))
        if len(after) == 2 and (value := _reload(after[0], _frame_slot)):
            if after[1].mnemonic == "call" and _indirect(after[1]) == value[0]:
                return True
    return False


def _auto_counts(seed):
    hour, minute, seconds, second = (x - 48 for x in seed.to_bytes(4, "big"))
    if not (
        0 <= hour <= 2 and 0 <= minute < 6 and 0 <= seconds < 6 and 0 <= second < 10
    ):
        return ()
    # _seed0 skips the second hour digit used by _base
    return tuple(
        30 + (hour * 10 + digit * 5 + seconds * 3 + second) % 51
        for digit in range(4 if hour == 2 else 10)
    )


def _auto_gate(code, roots):
    # split key: both halves have to cancel
    values = {}
    spills = {}
    for i, ins in enumerate(code):
        if ins.mnemonic == "lea" and len(ins.operands) == 2:
            target = _rip(ins, ins.operands[1])
            if target not in roots:
                continue
        else:
            continue
        values.clear()
        spills.clear()
        values[_full(ins.reg_name(ins.operands[0].reg))] = target, frozenset()
        stores = defaultdict(int)

        def place(op):
            slot = _frame_slot(op)
            if slot is not None:
                return spills, slot
            if op.type == CS_OP_REG:
                return values, _full(ins.reg_name(op.reg))
            return None, None

        def read(op):
            bank, key = place(op)
            if bank is not None:
                return bank.get(key)
            if op.type == CS_OP_IMM:
                return op.imm & ((1 << 64) - 1), frozenset()
            addr = _rip(ins, op)
            if addr is not None and op.size == 4:
                return 0, frozenset({(addr, False)})
            return None

        for j in range(i + 1, min(i + 30, len(code))):
            ins = code[j]
            if ins.mnemonic == "call":
                reg = _indirect(ins)
                load = code[j - 1]
                val = _reload(load, _frame_slot)
                if reg and val and val[0] == reg and stores[val[1]] == 3:
                    if values.get(_full(ins.reg_name(reg))) == (target, frozenset()):
                        yield ins, target, _replace_tail(load, ins, target)
                break
            if ins.mnemonic == "cdqe":
                old = values.get("rax")
                if old and not old[0] and len(old[1]) == 1:
                    values["rax"] = 0, frozenset({(next(iter(old[1]))[0], True)})
                    continue
                break
            if ins.mnemonic not in ("mov", "movsxd", "xor") or len(ins.operands) != 2:
                break
            dst, src = ins.operands
            bank, key = place(dst)
            if bank is None or key in ("rsp", "rbp") and dst.size == 8:
                break
            value = read(src)
            if ins.mnemonic == "xor":
                left = bank.get(key)
                value = (
                    (left[0] ^ value[0], left[1] ^ value[1]) if left and value else None
                )
            elif ins.mnemonic == "movsxd":
                if value and not value[0] and len(value[1]) == 1:
                    value = 0, frozenset({(next(iter(value[1]))[0], True)})
                else:
                    value = None
            if bank is spills:
                stores[key] += 1
            if value is not None and dst.size == 8:
                bank[key] = value
            elif value is not None and dst.size == 4 and not value[0]:
                bank[key] = value
            else:
                bank.pop(key, None)


def _gate_blocks(pe, ranges, owner, cs, switches, sites):
    end = max(sites) + 15
    if end <= ranges.end(owner) and end - owner <= 65536:
        raw = pe.read_va(owner, end - owner) or b""
        entry = []
        for ins in cs.disasm(raw, owner):
            if ins.mnemonic.startswith(("j", "ret", "loop")) or ins.mnemonic in (
                "ud2",
                "int3",
            ):
                break
            entry.append(ins)
            if ins.address == max(sites):
                yield entry
                return
    graph = NativeFlow(pe, ranges, owner, switches(pe, ranges, owner, cs))
    for first, last in graph.blocks.items():
        if any(first <= site <= last for site in sites):
            raw = pe.read_va(first, last - first + 15) or b""
            yield [ins for ins in cs.disasm(raw, first) if ins.address <= last]


def _decoy(pe, ranges, cs, chain, is_code):
    seed = _xs32(chain[-1].seed)
    slot = seed % len(_FAKE_BODIES)
    # specialization 19 updates the seed once more before joining 10
    result = {
        "slot": slot,
        "name": "k8_fake_" + _FAKE_BODIES[slot],
        "seed": hex(_xs32(seed) if slot == 19 else seed),
    }
    dispatch = _thunk(pe, ranges, cs, chain[-1].target, leaf=True)
    if dispatch and is_code(dispatch):
        body = _thunk(pe, ranges, cs, dispatch, leaf=True)
        if body and is_code(body):
            result["address"] = hex(body)
    return result


def _autospawn(pe, ranges, cs, references, switches, bb_roots, is_code):
    levels = {}
    for address, parts in ranges.parts.items():
        if len(parts) != 1:
            continue
        _, end = parts[0]
        if not 54 <= end - address <= 110:
            continue
        raw = pe.read_va(address, end - address)
        if raw and (level := _level(list(cs.disasm(raw, address)), is_code, bb_roots)):
            levels[address] = level
    roots = {}
    for root, chain, terminal in _chains(pe, ranges, levels, cs, is_code):
        final = bb_roots.get(terminal)
        seed = chain[0].seed
        if (
            final
            and len(final) == 2
            and final[0].seed == _xs32(chain[-1].seed)
            and len(chain) in _auto_counts(seed)
        ):
            roots[root] = chain, final
    for owner, refs in references(pe.text, ranges, roots).items():
        sites = {}
        for start, _ in refs:
            raw = pe.read_va(start, min(ranges.end(start) - start, 240)) or b""
            for site, target, patch in _auto_gate(
                list(cs.disasm(raw, start, count=30)), roots
            ):
                sites[site.address] = target, patch
        if not sites:
            continue
        for code in _gate_blocks(pe, ranges, owner, cs, switches, sites):
            for site, root, patch in _auto_gate(code, roots):
                if sites.get(site.address) != (root, patch):
                    continue
                chain, final = roots[root]
                all_levels = [*chain, *final]
                for level in chain:
                    all_levels.extend(bb_roots[level.chain])
                yield (
                    {
                        "function": hex(owner),
                        "site": hex(site.address),
                        "entry": hex(root),
                        "spawners": len(chain),
                        "chains": len(chain) + 1,
                        "terminal_chain": hex(final[0].address),
                        "decoys": [
                            _decoy(pe, ranges, cs, workers, is_code)
                            for workers in [
                                *(bb_roots[level.chain] for level in chain),
                                final,
                            ]
                        ],
                        "levels": [
                            {
                                "address": hex(level.address),
                                "site": hex(level.site),
                                "next": hex(level.target),
                                "chain": hex(level.chain),
                            }
                            for level in chain
                        ],
                    },
                    dict([patch, *(level.patch for level in all_levels)]),
                    owner,
                )


def _zero_depth(pe, ranges, cs, is_code):
    # no K8_XS32 worker at depth zero
    code = pe.text
    data, base = code["data"], code["va"]
    for match in re.finditer(
        rb"\xe8....[\x48-\x4f]\x8b.{1,6}\x41?\xff[\xd0-\xd7]", data, re.S
    ):
        root = (
            base
            + match.start()
            + 5
            + struct.unpack_from("<i", data, match.start() + 1)[0]
        )
        pc = root
        for _ in range(2):
            if (
                not pc
                or not is_code(pc)
                or (ranges.owner(pc) and ranges.end(pc) - pc > 16)
            ):
                break
            pc = _thunk(pe, ranges, cs, pc, leaf=True)
        else:
            if not pc or ranges.owner(pc) != pc or not is_code(pc):
                continue
            end = ranges.end(pc)
            raw = pe.read_va(max(pc, end - 768), min(end - pc, 768)) or b""
            for store in re.finditer(
                rb"\x89[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....", raw, re.S
            ):
                dest = store.end() + struct.unpack_from("<i", raw, store.end() - 4)[0]
                reads = sum(
                    m.end() + struct.unpack_from("<i", raw, m.end() - 4)[0] == dest
                    for m in re.finditer(
                        rb"\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....",
                        raw[: store.start()],
                        re.S,
                    )
                )
                if reads >= 8:
                    yield root, pc
                    break


def recover_spawn(pe, ranges, cs, references, switches):
    code = pe.text
    lo, hi = code["va"], code["va"] + len(code["data"])

    def is_code(address):
        return lo <= address < hi and ranges.owner(address) in (None, address)

    levels = {}
    for address, parts in ranges.parts.items():
        if len(parts) != 1:
            continue
        _, end = parts[0]
        if not (170 <= end - address <= 640 and lo <= address < end <= hi):
            continue
        data = pe.read_va(address, end - address)
        if data and (level := _level(list(cs.disasm(data, address)), is_code)):
            levels[address] = level
    zero = dict(_zero_depth(pe, ranges, cs, is_code))
    if not levels and not zero:
        return {"factories": [], "blocks": []}, {}, set()

    report = {"factories": [], "blocks": []}
    edits, owners, bb_roots = {}, set(), {}
    chains = list(_chains(pe, ranges, levels, cs, is_code))
    roots = {root for root, _, _ in chains}
    for root, chain, target in chains:
        if chain[0].kind == "bb":
            for i, level in enumerate(chain):
                bb_roots[level.address] = chain[i:]
            continue
    bb_roots.update({root: () for root in zero if root not in bb_roots})
    refs = references(code, ranges, roots | bb_roots.keys(), direct=True)
    for root, chain, target in chains:
        if chain[0].kind == "bb":
            continue
        wrappers = {entry for entry in refs if _thunk(pe, ranges, cs, entry) == root}
        # An /O2 leaf tail jump doesn't need a .pdata entry.
        for ip in range(lo, hi - 4, 16):
            off = ip - lo
            if code["data"][off] != 0xE9:
                continue
            dest = ip + 5 + struct.unpack_from("<i", code["data"], off + 1)[0]
            if dest == root and ranges.owner(ip) is None:
                if _thunk(pe, ranges, cs, ip, leaf=True) == root:
                    wrappers.add(ip)
        if not wrappers:
            continue
        report["factories"].append(
            {
                "entries": [hex(entry) for entry in sorted(wrappers)],
                "core": hex(target),
                "levels": [
                    {
                        "address": hex(x.address),
                        "site": hex(x.site),
                        "next": hex(x.target),
                    }
                    for x in chain
                ],
            }
        )
        edits.update(level.patch for level in chain)
        owners.update(wrappers)
    for owner, sites in refs.items():
        if not _has_block_call(pe, cs, sites, bb_roots):
            continue
        cases = switches(pe, ranges, owner, cs)
        for sites, patches in _block_sites(
            pe, ranges, cs, owner, bb_roots, is_code, cases
        ):
            edits.update(patches)
            owners.add(owner)
            for site in sites:
                root = _direct(site.chain_call)
                chain = bb_roots[root]
                edits.update(level.patch for level in chain)
                report["blocks"].append(
                    {
                        "function": hex(owner),
                        "variant": _DEPTHS.get(len(chain), "spawn"),
                        "depth": len(chain),
                        "chain": hex(root),
                        "chain_call": hex(site.chain_call.address),
                        "body_call": hex(site.body_call.address),
                        "body": hex(site.body),
                        "decoy": _decoy(pe, ranges, cs, chain, is_code)
                        if chain
                        else {"address": hex(zero[root])},
                    }
                )
    for item, patches, owner in _autospawn(
        pe, ranges, cs, references, switches, bb_roots, is_code
    ):
        report.setdefault("autospawn", []).append(item)
        edits.update(patches)
        owners.add(owner)
    return report, edits, owners
