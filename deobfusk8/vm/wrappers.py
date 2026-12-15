import operator
import re
import struct
from collections import defaultdict

from .flow import NativeFlow
from .generator import leaf_operation
from .icff import wrapper_line

_DISP = rb"[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]"
_WRITES = re.compile(rb"[\x89\x31\x01\x29\x21\x09]" + _DISP)
_LOOP_CMP = re.compile(rb"[\x48-\x4f]\x83[\x78-\x7f\xb8-\xbf]")
_JUNK_LINE = re.compile(rb"\xff\x10(?:\x35(.{4})|\x83\xf0(.))", re.S)


def _writes(code, lo, hi):
    data, base = code["data"], code["va"]
    for match in _WRITES.finditer(data, lo - base, hi - base):
        end = match.end() + 4
        if end <= len(data):
            yield base + end, base + end + struct.unpack_from("<i", data, end - 4)[0]


def common_seed(pe, funcs, slots):
    sets = []
    for handler in slots:
        targets = {
            target
            for lo, hi in funcs.parts[handler]
            for _, target in _writes(pe.text, lo, hi)
        }
        sets.append(targets)
    common = set.intersection(*sets) if sets else set()
    writable = [
        (
            pe.base + s.VirtualAddress,
            pe.base + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData),
        )
        for s in pe.pe.sections
        if s.Characteristics & 0x80000000
    ]
    seeds = [a for a in common if any(lo <= a < hi for lo, hi in writable)]
    return seeds[0] if len(seeds) == 1 else None


def _outlined_update(pe, site, end, seed, cs):
    # the outlined form spills both operands after one junk call
    code = list(cs.disasm(pe.read_va(site, end - site) or b"", site))
    if [i.mnemonic for i in code] != ["mov"] * 5 + ["call", "mov"]:
        return False
    save, load, spill, rhs, lhs, call, store = code
    if (
        not call.op_str.startswith("0x")
        or leaf_operation(pe, call.operands[0].imm) is not operator.xor
    ):
        return False
    a, b = (i.op_str.split(", ")[0] for i in (save, spill))
    if a == b or not all(slot.startswith("dword ptr [rbp") for slot in (a, b)):
        return False
    return (
        save.op_str == a + ", eax"
        and spill.op_str == b + ", eax"
        and rhs.op_str == "edx, " + a
        and lhs.op_str == "ecx, " + b
        and load.op_str.startswith("eax, dword ptr [rip")
        and load.address + load.size + load.operands[1].mem.disp == seed
        and store.op_str.startswith("dword ptr [rip")
        and store.op_str.endswith(", eax")
        and store.address + store.size == end
    )


def _main_entry(pe, first, stop, seed, source_line, cs):
    code = pe.text
    # ten junk samples per OBF_MBA_XOR, possibly sharing the payload seed
    previous = first
    candidates = []
    for end, target in _writes(code, first, stop):
        if target != seed:
            continue
        line = [
            int.from_bytes(m[1] or m[2], "little")
            for m in _JUNK_LINE.finditer(
                code["data"], previous - code["va"], end - code["va"]
            )
        ]
        if line[-10:] == [source_line] * 10:
            candidates.append(end)
        elif line and line[-1] == source_line:
            for match in _JUNK_LINE.finditer(
                code["data"], max(previous, end - 64) - code["va"], end - code["va"]
            ):
                if int.from_bytes(
                    match[1] or match[2], "little"
                ) == source_line and _outlined_update(
                    pe, code["va"] + match.end(), end, seed, cs
                ):
                    candidates.append(end)
        previous = end
    return candidates[0] if len(candidates) == 1 else None


def _counter_loops(pe, cs, lo, hi):
    code = pe.text
    data, base = code["data"], code["va"]
    pairs = defaultdict(list)
    for m in _LOOP_CMP.finditer(data, lo - base, hi - base):
        pos = m.start()
        ins = next(cs.disasm(data[pos : pos + 12], base + pos, count=1), None)
        if (
            not ins
            or ins.mnemonic != "cmp"
            or not ins.op_str.endswith(", 0x1e")
            or pos < 48
        ):
            continue
        counter = ins.op_str.split(",")[0]
        if not counter.startswith(("qword ptr [rbp", "qword ptr [rsp")):
            continue
        for match in re.finditer(rb"\x48\xc7", data[pos - 48 : pos]):
            start = pos - 48 + match.start()
            prep = list(cs.disasm(data[start:pos], base + start, count=2))
            if (
                len(prep) == 2
                and prep[0].op_str == counter + ", 0"
                and prep[1].mnemonic == "jmp"
                and prep[1].op_str == hex(base + pos)
            ):
                pairs[counter].append(base + start)
    matches = [p for p in pairs.values() if len(p) == 2]
    return matches[0] if len(matches) == 1 else None


def _zero_arguments(data, site, cs):
    # MUL and DIV implicitly write EDX
    for pattern in (b"\x45\x33\xc0", b"\x45\x31\xc0", b"\x33\xd2", b"\x31\xd2"):
        offset = data.rfind(pattern)
        if offset < 0:
            continue
        zero = set()
        end = site - len(data) + offset
        for ins in cs.disasm(data[offset:], end):
            if ins.mnemonic.startswith(("j", "ret", "loop")) or ins.mnemonic == "call":
                break
            for reg in ins.regs_access()[1]:
                name = ins.reg_name(reg)
                if name in ("rdx", "edx", "dx", "dl", "dh"):
                    zero.discard("edx")
                if name in ("r8", "r8d", "r8w", "r8b"):
                    zero.discard("r8d")
            if ins.mnemonic == "xor" and ins.op_str in ("edx, edx", "r8d, r8d"):
                zero.add(ins.op_str.split(",")[0])
            end = ins.address + ins.size
        if end == site and zero == {"edx", "r8d"}:
            return True
    return False


def _weaver_start(pe, cs, start, end, seed):
    if seed is None:
        return None
    code = pe.text
    data, base = code["data"], code["va"]
    loads = []
    for m in re.finditer(rb"\x8b" + _DISP, data[start - base : end - base]):
        pos = start - base + m.start()
        if (
            pos + 6 > len(data)
            or base + pos + 6 + struct.unpack_from("<i", data, pos + 2)[0] != seed
        ):
            continue
        seq = list(cs.disasm(data[pos : pos + 16], base + pos, count=2))
        if len(seq) != 2 or seq[1].mnemonic != "xor":
            continue
        dst, _, value = seq[1].op_str.partition(", ")
        if seq[0].op_str.split(", ")[0] != dst or not value.startswith("0x"):
            continue
        loads.append((base + pos, int(value, 16)))
    candidates = []
    for (a, first), (b, second) in zip(loads, loads[1:]):
        if b - a > 80 or second != first + 1:
            continue
        tail = data[b - base : end - base]
        if all(
            struct.pack("<I", marker) in tail for marker in (0xDEAD0001, 0xBEEF0002)
        ):
            candidates.append(a)
    return candidates[0] if len(candidates) == 1 else None


def main_return_blocks(pe, ranges, entry, body, cs):
    stop = int(body["stop_exclusive"], 16)
    cfg = body["normal_flow"]
    blocks = cfg["blocks"]
    seen = {int(b["start"], 16) for b in blocks}
    external = {int(a, 16) for b in blocks for a in b["successors"]} - seen - {stop}
    if not external:
        return body
    extra, calls = [], []
    for target in sorted(external):
        if target < stop or ranges.owner(target) != entry:
            continue
        epilogue = []
        size = min(96, ranges.end(target) - target)
        for ins in cs.disasm(pe.read_va(target, size) or b"", target):
            epilogue.append(ins)
            if ins.mnemonic == "ret":
                break
        if not epilogue or epilogue[-1].mnemonic != "ret":
            continue
        restore = epilogue
        if len(restore) > 3 and (
            restore[0].mnemonic == "mov"
            and restore[0].op_str.startswith("rcx, qword ptr [")
            and restore[1].mnemonic == "xor"
            and restore[1].op_str in ("rcx, rbp", "rcx, rsp")
            and restore[2].mnemonic == "call"
            and restore[2].op_str.startswith("0x")
        ):
            restore = restore[3:]
        first = restore[0]
        if first.mnemonic in ("add", "lea") and first.op_str.startswith("rsp, "):
            restore = restore[1:]
        if not all(
            ins.mnemonic == "pop"
            and ins.op_str in ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15")
            for ins in restore[:-1]
        ):
            continue
        extra.append(
            {
                "start": hex(target),
                "last": hex(epilogue[-1].address),
                "successors": [],
                "terminator": "ret",
            }
        )
        calls.extend(
            {"site": hex(ins.address), "operand": ins.op_str}
            for ins in epilogue
            if ins.mnemonic == "call"
        )
    return {
        **body,
        "normal_flow": {**cfg, "blocks": blocks + extra, "calls": cfg["calls"] + calls},
    }


def wrapper_body(pe, funcs, entry, switches, dispatch_sites, seed, cs, cfg):
    if len(dispatch_sites) != 1:
        return None
    dcff = [s for s in switches if s.get("candidate_state_layout") == "dcff"]
    epd = [s for s in switches if s.get("candidate_state_layout") == "epd"]
    stop = None
    if len(dcff) == len(epd) == 1 and seed is not None:
        loops = _counter_loops(
            pe, cs, int(dcff[0]["jump"], 16), int(epd[0]["jump"], 16)
        )
        if not loops:
            return None
        first, stop = loops
        line = wrapper_line(pe, dcff[0], "dcff")
        start = _main_entry(pe, first, stop, seed, line, cs)
        if start is None:
            return None
        evidence = "paired_30_iteration_loops_and_line_keyed_seed_update"
    elif not dcff and not epd:
        site = dispatch_sites[0]
        # OBF_METHOD passes argc = 0 and argv = nullptr
        raw = pe.read_va(site - 80, 80) or b""
        if not _zero_arguments(raw, site, cs):
            return None
        start = site + 5
        stop = _weaver_start(pe, cs, start, funcs.end(site), seed)
        evidence = (
            "zero_dispatch_arguments_and_weaver_prologue"
            if stop is not None
            else "zero_dispatch_arguments_and_native_continuation"
        )
    else:
        return None
    result = {
        "start": hex(start),
        "stop_exclusive": hex(stop) if stop is not None else None,
        "evidence": evidence,
    }
    if cfg:
        g = NativeFlow(
            pe,
            funcs,
            entry,
            switches,
            start=start,
            stop=stop if dcff else None,
            barrier=None if dcff else stop,
        )
        result["normal_flow"] = g.report()
        if dcff:
            result = main_return_blocks(pe, funcs, entry, result, cs)
    return result
