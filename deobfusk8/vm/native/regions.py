import re
import struct
from bisect import bisect_right
from collections import defaultdict

from iced_x86 import Decoder, FlowControl, Mnemonic, Register

from ..simplify.junk import _dead, _selector, _slot, _stock_table

# /Od uses LEA. Under /O2 the RVA is often part of the load or call.
_TABLE = re.compile(rb"\x48\x8d[\x0d\x15]....\xff\x14[\xc1\xc2]", re.S)
_INDEXED = re.compile(
    rb"[\x40-\x4f]?(?:\xff\x94|\x8b[\x84\x8c\x94\x9c\xa4\xac\xb4\xbc])[\xc0-\xff]....",
    re.S,
)
_RELATIVE = re.compile(
    rb"[\xe8\xe9]|\x0f[\x80-\x8f]|[\x48-\x4f][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]"
)
_SHORT = re.compile(rb"[\x70-\x7f\xe0-\xe3\xeb]")


def _clock(pe, address, seed):
    data = pe.read_va(address, 28 * 8)
    if not data or len(data) != 28 * 8:
        return
    slots = struct.unpack("<28Q", data)
    text = pe.text["va"]
    if not all(text <= a < text + len(pe.text["data"]) for a in slots):
        return
    for ins in Decoder(64, pe.read_va(slots[0], 160) or b"", ip=slots[0]):
        if ins.is_invalid or ins.mnemonic == Mnemonic.RET:
            return
        if ins.flow_control == FlowControl.CALL:
            clock = ins.near_branch_target
        elif (
            ins.flow_control == FlowControl.INDIRECT_CALL
            and ins.is_ip_rel_memory_operand
        ):
            clock = ins.ip_rel_memory_address
            if not any(
                i.address == clock and i.name in (b"_time64", b"time")
                for lib in getattr(pe.pe, "DIRECTORY_ENTRY_IMPORT", ())
                for i in lib.imports
            ):
                return
        else:
            continue
        if _stock_table(pe, slots, seed, clock):
            return clock
        return


def _tables(pe, ranges, runs, excluded, seed):
    data, base = pe.text["data"], pe.text["va"]
    known = {}
    for pattern in (_TABLE, _INDEXED):
        for match in pattern.finditer(data):
            owner = ranges.owner(base + match.start())
            if not owner or owner in excluded or owner not in runs:
                continue
            if pattern is _TABLE:
                table = (
                    base
                    + match.start()
                    + 7
                    + struct.unpack_from("<i", data, match.start() + 3)[0]
                )
            else:
                table = pe.base + struct.unpack_from("<I", data, match.end() - 4)[0]
            if (
                table % 8
                or not pe.base <= table < pe.base + pe.pe.OPTIONAL_HEADER.SizeOfImage
            ):
                continue
            if table not in known:
                known[table] = _clock(pe, table, seed)
            if known[table]:
                yield owner, table, known[table]


def _instruction_start(pe, ranges, site):
    # E8 in a displacement looks just like a call to a byte scan.
    j = bisect_right(ranges.starts, site) - 1
    if j < 0 or ranges.owner(site) is None:
        return True
    start = ranges.starts[j]
    data = pe.read_va(start, min(ranges.end(site), site + 15) - start)
    for ins in Decoder(64, data or b"", ip=start):
        if ins.is_invalid or ins.ip == site:
            return True
        if ins.next_ip > site:
            return False
    return True


def _interior_targets(pe, ranges, regions):
    starts = sorted(regions)

    def inside(target):
        j = bisect_right(starts, target) - 1
        if j >= 0 and starts[j] < target < regions[starts[j]]:
            return starts[j]

    for symbol in getattr(
        getattr(pe.pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", ()
    ):
        owner = inside(pe.base + symbol.address)
        if owner:
            yield owner
    for sec in pe.pe.sections:
        if not sec.Characteristics & 0x20000000:
            continue
        data = sec.get_data()
        base = pe.base + sec.VirtualAddress
        # rel8 only reaches in from the edges
        for entry, end in regions.items():
            for lo, hi in ((entry - 128, entry), (end, end + 126)):
                for match in _SHORT.finditer(
                    data, max(0, lo - base), max(0, min(len(data) - 1, hi - base))
                ):
                    site = base + match.start()
                    target = site + 2 + struct.unpack_from("<b", data, match.end())[0]
                    if entry < target < end and _instruction_start(pe, ranges, site):
                        yield entry
                        break
        for match in _RELATIVE.finditer(data):
            if match.end() + 4 > len(data):
                continue
            target = (
                base + match.end() + 4 + struct.unpack_from("<i", data, match.end())[0]
            )
            owner = inside(target)
            site = base + match.start()
            if (
                owner
                and not owner <= site < regions[owner]
                and _instruction_start(pe, ranges, site)
            ):
                yield owner
    for page in getattr(pe.pe, "DIRECTORY_ENTRY_BASERELOC", ()):
        for fixup in page.entries:
            if fixup.type == 10:
                raw = pe.read_va(pe.base + fixup.rva, 8)
                if raw and len(raw) == 8:
                    owner = inside(struct.unpack("<Q", raw)[0])
                    if owner:
                        yield owner


def reusable_body(pe, ranges, entry, end, start, code):
    for x in Decoder(64, code, ip=start):
        if x.is_invalid or (
            x.is_ip_rel_memory_operand and entry <= x.ip_rel_memory_address < end
        ):
            return False
        if x.flow_control == FlowControl.CALL and entry < x.near_branch_target < end:
            return False
    return not any(_interior_targets(pe, ranges, {entry: end}))


def seed_observed(pe, image, ranges, runs, entry, seed):
    """Check callers and their callees in the rewritten image."""
    data = pe.text
    base = data["va"]
    offset = data["raw_offset"]
    text = memoryview(image)[offset : offset + len(data["data"])]
    for symbol in getattr(
        getattr(pe.pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", ()
    ):
        if pe.base + symbol.address == entry:
            return True
    for page in getattr(pe.pe, "DIRECTORY_ENTRY_BASERELOC", ()):
        for fixup in page.entries:
            if fixup.type == 10 and pe.read_va(pe.base + fixup.rva, 8) == struct.pack(
                "<Q", entry
            ):
                return True

    def limit(site):
        j = bisect_right(ranges.starts, site) - 1
        if j < 0 or ranges.owner(site) is None:
            return None
        owner = ranges.starts[j]
        run = runs[owner]
        return (
            pe.base
            + struct.unpack_from("<I", image, run.struct.get_file_offset() + 4)[0]
        )

    pending = []
    for match in _RELATIVE.finditer(text):
        if match.end() + 4 > len(text):
            continue
        after = base + match.end() + 4
        if after + struct.unpack_from("<i", text, match.end())[0] != entry:
            continue
        site = base + match.start()
        end = limit(site)
        if end is None:
            return True
        if site >= end:
            continue
        if text[match.start()] != 0xE8:
            return True
        pending.append(after)
    if not pending:
        return True
    seen = set()
    decoder = Decoder(64, bytes(text), ip=base)
    while pending:
        start = pending.pop()
        if start in seen:
            continue
        end = limit(start)
        if end is None:
            continue
        if not base <= start < end <= base + len(text):
            return True
        decoder.position = start - base
        decoder.ip = start
        for x in decoder:
            if x.ip in seen or x.ip >= end:
                break
            seen.add(x.ip)
            if x.is_invalid or (
                x.is_ip_rel_memory_operand and x.ip_rel_memory_address == seed
            ):
                return True
            if x.flow_control in (
                FlowControl.CALL,
                FlowControl.UNCONDITIONAL_BRANCH,
                FlowControl.CONDITIONAL_BRANCH,
            ):
                if x.near_branch_target == entry:
                    return True
                pending.append(x.near_branch_target)
            if x.flow_control not in (
                FlowControl.NEXT,
                FlowControl.CALL,
                FlowControl.INDIRECT_CALL,
                FlowControl.CONDITIONAL_BRANCH,
            ):
                break
    return False


def candidates(pe, ranges, runs, report, written):
    if not report.get("shared_seed_address"):
        return
    seed = int(report["shared_seed_address"], 16)
    excluded = set(written)
    excluded.update(int(x["address"], 16) for x in report["functions"])
    excluded.update(int(x, 16) for x in report.get("handler_cfgs", {}))
    excluded.update(int(x["function"], 16) for x in report.get("decoy_programs", ()))
    found = {}
    for entry, table, clock in _tables(pe, ranges, runs, excluded, seed):
        run = runs[entry]
        u = getattr(run, "unwindinfo", None)
        if not u or u.Version != 1 or u.Flags & ~3 or len(ranges.parts[entry]) != 1:
            excluded.add(entry)
            continue
        if entry in found and found[entry] != (table, clock):
            excluded.add(entry)
            del found[entry]
            continue
        found[entry] = (table, clock)
    if not found:
        return
    regions = {entry: pe.base + runs[entry].struct.EndAddress for entry in found}
    blocked = set(_interior_targets(pe, ranges, regions))
    for entry in sorted(found.keys() - blocked):
        yield entry, *found[entry], seed


def validate_region(pe, blocks, entry, end, table, seed):
    seen_seed = seen_table = False
    limit = entry
    for block in sorted(blocks, key=lambda group: group[0].ip):
        if block[0].ip < limit or block[-1].next_ip > end:
            return False
        limit = block[-1].next_ip
        for ins in block:
            if ins.is_ip_rel_memory_operand:
                ptr = ins.ip_rel_memory_address
                if entry <= ptr < end:
                    return False
                seen_seed |= ptr == seed
                seen_table |= ptr == table and ins.mnemonic == Mnemonic.LEA
            elif (
                ins.memory_index != Register.NONE
                and ins.memory_index_scale == 8
                and ins.memory_displacement == table - pe.base
                and ins.mnemonic in (Mnemonic.MOV, Mnemonic.CALL)
            ):
                seen_table = True
            if (
                ins.flow_control == FlowControl.CALL
                and entry < ins.near_branch_target < end
            ):
                return False
    return seen_seed and seen_table


_PADDING = tuple(
    bytes.fromhex(s)
    for s in (
        "",
        "90",
        "66 90",
        "0f1f00",
        "0f1f4000",
        "0f1f440000",
        "660f1f440000",
        "0f1f8000000000",
        "0f1f840000000000",
        "660f1f840000000000",
    )
)


def fixed_edits(pe, cfg, blocks, table, clock, seed):
    # A catch or filter can enter here without an edge in the normal CFG.
    from .inline import indexed_tables

    indexed_tables(pe, cfg)
    sites = {
        int(x["site"], 16) for x in cfg["calls"] if x.get("indexed_table") == hex(table)
    }
    if not sites:
        return []
    uses = defaultdict(list)
    by_ip = {block[0].ip: block for block in blocks}
    for block in blocks:
        for x in block:
            if slot := _slot(x):
                uses[slot].append(x.ip)
    edits = []
    for block in blocks:
        for j, call in enumerate(block):
            if j < 18 or call.ip not in sites:
                continue
            seq = block[j - 18 : j + 1]
            if (
                not _selector(seq, uses)
                or seq[0].ip_rel_memory_address != seed
                or seq[4].near_branch_target != clock
                or any(x.len >= len(_PADDING) for x in seq)
            ):
                continue
            tail = [
                call,
                *block[j + 1 : j + 13],
                *by_ip.get(block[-1].next_ip, ())[:12],
            ]
            if len(tail) < 3 or tail[1].mnemonic != Mnemonic.NOP or not _dead(tail, 1):
                continue
            if any(
                fix.type and seq[0].ip <= pe.base + fix.rva < call.next_ip
                for page in getattr(pe.pe, "DIRECTORY_ENTRY_BASERELOC", ())
                for fix in page.entries
            ):
                continue
            edits.append(
                (pe.va_to_offset(seq[0].ip), b"".join(_PADDING[x.len] for x in seq))
            )
    return edits
