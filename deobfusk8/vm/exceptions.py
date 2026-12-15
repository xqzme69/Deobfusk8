import struct
from bisect import bisect_right
from dataclasses import dataclass

from capstone import CS_OP_IMM, CS_OP_MEM


class _Reader:
    def __init__(self, pe, rva):
        section = pe.section_for_va(pe.base + rva)
        if section is None:
            raise ValueError
        self.data = section["data"]
        self.pos = rva + pe.base - section["va"]

    def take(self, n):
        if self.pos < 0 or self.pos + n > len(self.data):
            raise ValueError
        value = int.from_bytes(self.data[self.pos : self.pos + n], "little")
        self.pos += n
        return value

    def uint(self):
        tag = self.take(1)
        if tag & 15 == 15:
            return self.take(4)
        width = 1
        while tag & (1 << (width - 1)):
            width += 1
        return (tag | (self.take(width - 1) << 8)) >> width

    def entries(self):
        count = self.uint()
        if count > len(self.data) - self.pos:
            raise ValueError
        return range(count)


def _personality(pe, ranges, handler, imports, cs):
    # /GS thunk
    def imported(ins):
        op = ins.operands[0]
        if op.type == CS_OP_MEM and ins.reg_name(op.mem.base) == "rip":
            return imports.get(ins.address + ins.size + op.mem.disp)
        return None

    length = min(256, ranges.end(handler) - handler) if ranges.owner(handler) else 6
    for ins in cs.disasm(pe.read_va(handler, length) or b"", handler):
        if ins.mnemonic not in ("jmp", "call"):
            continue
        name = imported(ins)
        if not name and ins.operands[0].type == CS_OP_IMM:
            addr = ins.operands[0].imm
            thunk = next(cs.disasm(pe.read_va(addr, 7) or b"", addr, count=1), None)
            if thunk and thunk.mnemonic == "jmp":
                name = imported(thunk)
        if name:
            return name
    return None


def _seh(pe, data, ranges, entry):
    reader = _Reader(pe, data)
    count = reader.take(4)
    if count > (len(reader.data) - reader.pos) // 16:
        raise ValueError
    scopes = []
    for _ in range(count):
        begin, end, filter_, target = (reader.take(4) for _ in range(4))
        lo, hi = pe.base + begin, pe.base + end
        if begin >= end or ranges.owner(lo) != entry or ranges.owner(hi - 1) != entry:
            raise ValueError
        scopes.append(
            {
                "start": hex(lo),
                "stop_exclusive": hex(hi),
                "filter_or_finally": (
                    hex(pe.base + filter_)
                    if filter_ not in (0, 1, 0xFFFFFFFF)
                    else filter_
                ),
                "handler": hex(pe.base + target) if target else None,
            }
        )
    return {"scopes": scopes}


def _catches(pe, rva, start):
    handlers = _Reader(pe, rva)
    result = []
    for _ in handlers.entries():
        header = handlers.take(1)
        n = (header >> 4) & 3
        if header & 0xC0 or n == 3:
            raise ValueError
        adjectives = handlers.uint() if header & 1 else None
        type_rva = handlers.take(4) if header & 2 else 0
        object_offset = handlers.uint() if header & 4 else None
        addr = handlers.take(4)
        continuations = [
            pe.base + handlers.take(4) if header & 8 else start + handlers.uint()
            for _ in range(n)
        ]
        result.append(
            {
                "handler": hex(pe.base + addr),
                "type_descriptor": hex(pe.base + type_rva) if type_rva else None,
                "adjectives": adjectives,
                "object_offset": object_offset,
                "continuations": [hex(c) for c in continuations],
            }
        )
    return result


def _cpp(pe, data, start):
    descriptor = _Reader(pe, _Reader(pe, data).take(4))
    header = descriptor.take(1)
    if header & 0x80:
        raise ValueError
    if not header & 16:
        return {}
    bbt = descriptor.uint() if header & 4 else None
    unwind_map = descriptor.take(4) if header & 8 else None
    tries = _Reader(pe, descriptor.take(4))
    ip_table = descriptor.take(4)
    if header & 2:
        segments = _Reader(pe, ip_table)
        ip_table = 0
        for _ in segments.entries():
            segment, mapping = segments.take(4), segments.take(4)
            if segment == start - pe.base:
                ip_table = mapping
                break
    states = []
    if ip_table:
        ips = _Reader(pe, ip_table)
        pc = start
        for _ in ips.entries():
            pc += ips.uint()
            states.append({"address": hex(pc), "state": ips.uint() - 1})
    regions = []
    for _ in tries.entries():
        lo, hi, catch_high = tries.uint(), tries.uint(), tries.uint()
        regions.append(
            {
                "try_low": lo,
                "try_high": hi,
                "catch_high": catch_high,
                "catches": _catches(pe, tries.take(4), start),
            }
        )
    return {
        "try_blocks": regions,
        "ip_states": states,
        "fh4_header": header,
        "bbt_flags": bbt,
        "unwind_map_rva": unwind_map,
    }


def exception_regions(pe, ranges, roots, cs):
    imports = {
        i.address: i.name.decode("ascii")
        for dll in getattr(pe.pe, "DIRECTORY_ENTRY_IMPORT", ())
        for i in dll.imports
        if i.name in (b"__C_specific_handler", b"__CxxFrameHandler4")
    }
    names = {}
    result = []
    for entry in getattr(pe.pe, "DIRECTORY_ENTRY_EXCEPTION", ()):
        start = pe.base + entry.struct.BeginAddress
        if ranges.owner(start) not in roots:
            continue
        unwind = getattr(entry, "unwindinfo", None)
        handler = getattr(unwind, "ExceptionHandler", None)
        if handler is None:
            continue
        addr = pe.base + handler
        if addr not in names:
            names[addr] = _personality(pe, ranges, addr, imports, cs)
        kind = names[addr]
        data = entry.struct.UnwindData + 8 + 4 * ((unwind.CountOfCodes + 1) // 2)
        try:
            if kind == "__C_specific_handler":
                info = _seh(pe, data, ranges, ranges.owner(start))
            elif kind == "__CxxFrameHandler4":
                info = _cpp(pe, data, start)
            else:
                info = {"unresolved": True}
        except ValueError:
            info = {"unresolved": True}
        if info:
            result.append(
                {
                    "function": hex(start),
                    "personality": kind,
                    "unwind_handler": hex(addr),
                    **info,
                }
            )
    return result


@dataclass
class ExceptionPlan:
    info: dict
    regions: list
    states: list
    targets: set
    fixups: list


def plan_cpp_catches(pe, ranges, entry, end, body, info, runtime, cs):
    if not info or not info.get("try_blocks"):
        return None
    start = int(body["start"], 16)
    stop = int(body["stop_exclusive"], 16) if body["stop_exclusive"] else end
    states = [(int(s["address"], 16), s["state"]) for s in info["ip_states"]]
    wanted = {state for address, state in states if start <= address < stop}
    tries = [
        block
        for block in info["try_blocks"]
        if any(block["try_low"] <= state <= block["try_high"] for state in wanted)
    ]
    if not tries:
        return None
    personality = int(info["unwind_handler"], 16)
    if pe.read_va(personality, 2) != b"\xff\x25" or info["fh4_header"] & 1:
        raise ValueError("unsupported C++ unwind wrapper")

    targets, fixups = set(), []
    for block in tries:
        for catch in block["catches"]:
            resumes = [int(a, 16) for a in catch["continuations"]]
            if not resumes:
                # No continuation table here. Each arm puts its resume address in RAX.
                addr = int(catch["handler"], 16)
                record = runtime.get(addr)
                if record is None:
                    raise ValueError("missing catch funclet")
                size = pe.base + record.struct.EndAddress - addr
                for ins in cs.disasm(pe.read_va(addr, size) or b"", addr):
                    if ins.mnemonic != "lea" or ins.op_str.split(",", 1)[0] != "rax":
                        continue
                    operand = ins.operands[1]
                    if (
                        operand.type != CS_OP_MEM
                        or ins.reg_name(operand.mem.base) != "rip"
                    ):
                        continue
                    target = ins.address + ins.size + operand.mem.disp
                    if ranges.owner(target) != entry:
                        continue
                    resumes.append(target)
                    fixups.append(
                        (
                            pe.va_to_offset(ins.address) + ins.disp_offset,
                            ins.address + ins.size,
                            target,
                        )
                    )
            if not resumes or any(not start <= target <= stop for target in resumes):
                raise ValueError("catch resumes outside the recovered body")
            targets.update(resumes)
    return ExceptionPlan(info, tries, states, targets, fixups)


def cpp_state_sites(instructions, plan):
    tries, old_states = plan.regions, plan.states
    state_addresses = [a for a, _ in old_states]
    state, sites = -1, {}
    for ins in instructions:
        if not ins.ip:
            continue
        index = bisect_right(state_addresses, ins.ip)
        next_states = [(ins.ip, old_states[index - 1][1] if index else -1)]
        while index < len(old_states) and old_states[index][0] < ins.next_ip:
            next_states.append(old_states[index])
            index += 1
        for address, candidate in next_states:
            if not any(t["try_low"] <= candidate <= t["catch_high"] for t in tries):
                candidate = -1
            if state != candidate:
                sites.setdefault(ins.ip, []).append((address - ins.ip, candidate))
                state = candidate
    return sites


def _uint(value):
    # FH4 allows a five-byte encoding for 0 too.
    return b"\x0f" + struct.pack("<I", value)


def encode_cpp_catches(pe, entry, info_va, unwind, plan, sites, relocated):
    info, tries = plan.info, plan.regions
    data = bytearray(unwind)
    data += struct.pack("<II", int(info["unwind_handler"], 16) - pe.base, 0)
    descriptor_offset = len(data) - 4
    handler_tables = []
    for block in tries:
        handler_tables.append(info_va + len(data) - pe.base)
        data += _uint(len(block["catches"]))
        for catch in block["catches"]:
            descriptor = catch["type_descriptor"]
            adjectives = catch["adjectives"]
            obj = catch["object_offset"]
            resumes = catch["continuations"]
            header = (adjectives is not None) | (2 if descriptor else 0)
            header |= (4 if obj is not None else 0) | (len(resumes) << 4)
            data.append(header)
            if adjectives is not None:
                data += _uint(adjectives)
            if descriptor:
                data += struct.pack("<I", int(descriptor, 16) - pe.base)
            if obj is not None:
                data += _uint(obj)
            data += struct.pack("<I", int(catch["handler"], 16) - pe.base)
            for value in resumes:
                data += _uint(relocated[int(value, 16)] - entry)
    try_map = info_va + len(data) - pe.base
    data += _uint(len(tries))
    for block, handler_map in zip(tries, handler_tables):
        for name in ("try_low", "try_high", "catch_high"):
            data += _uint(block[name])
        data += struct.pack("<I", handler_map)

    ip_map = info_va + len(data) - pe.base
    states = sorted(
        (relocated[ip] + offset, state)
        for ip, rows in sites.items()
        for offset, state in rows
    )
    data += _uint(len(states))
    previous = entry
    for address, state in states:
        data += _uint(address - previous) + _uint(state + 1)
        previous = address

    struct.pack_into("<I", data, descriptor_offset, info_va + len(data) - pe.base)
    data.append(info["fh4_header"] & ~2)
    if info["bbt_flags"] is not None:
        data += _uint(info["bbt_flags"])
    if info["unwind_map_rva"] is not None:
        data += struct.pack("<I", info["unwind_map_rva"])
    data += struct.pack("<II", try_map, ip_map)
    edits = [
        (off, struct.pack("<i", relocated[target] - pc))
        for off, pc, target in plan.fixups
    ]
    return data, edits


def plan_seh(pe, end, body, info):
    start = int(body["start"], 16)
    stop = int(body["stop_exclusive"], 16) if body["stop_exclusive"] else end
    scopes, targets = [], set()
    for scope in info.get("scopes", ()):
        lo, hi = int(scope["start"], 16), int(scope["stop_exclusive"], 16)
        if lo >= stop or hi <= start:
            continue
        handler = int(scope["handler"], 16) if scope["handler"] else None
        if (
            lo < start
            or hi > stop
            or (handler is not None and not start <= handler <= stop)
        ):
            raise ValueError("SEH scope crosses the recovered body boundary")
        scopes.append(scope)
        if handler is not None:
            targets.add(handler)
    if not scopes:
        return None
    personality = int(info["unwind_handler"], 16)
    if pe.read_va(personality, 2) != b"\xff\x25":
        raise ValueError("unsupported SEH unwind wrapper")
    return ExceptionPlan(info, scopes, [], targets, [])


def seh_scope_sites(instructions, plan):
    instructions = [ins for ins in instructions if ins.ip]
    ips = [ins.ip for ins in instructions]
    sites = {}
    for scope in plan.regions:
        for key in ("start", "stop_exclusive"):
            address = int(scope[key], 16)
            index = bisect_right(ips, address) - 1
            if index < 0 or (
                address != ips[index] and address >= instructions[index].next_ip
            ):
                raise ValueError("unmapped SEH boundary")
            sites[address] = ips[index], address - ips[index]
    return sites


def relocated_seh_scopes(plan, sites, relocated):
    for scope in plan.regions:
        bounds = []
        for key in ("start", "stop_exclusive"):
            ip, delta = sites[int(scope[key], 16)]
            bounds.append(relocated[ip] + delta)
        handler = relocated[int(scope["handler"], 16)] if scope["handler"] else None
        yield (bounds[0], bounds[1], scope["filter_or_finally"], handler)


def encode_seh(pe, unwind, plan, scopes):
    personality = int(plan.info["unwind_handler"], 16) - pe.base
    data = bytearray(unwind)
    data += struct.pack("<II", personality, len(scopes))
    for lo, hi, filter_, target in scopes:
        if isinstance(filter_, str):
            filter_ = int(filter_, 16) - pe.base
        data += struct.pack(
            "<IIII",
            lo - pe.base,
            hi - pe.base,
            filter_,
            target - pe.base if target else 0,
        )
    return data
