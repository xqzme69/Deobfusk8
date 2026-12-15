import re
import struct
from bisect import bisect_right

from iced_x86 import (
    BlockEncoder,
    Code,
    Decoder,
    FlowControl,
    Instruction,
    InstructionInfoFactory,
    Mnemonic,
    OpAccess,
    OpKind,
    Register,
    RegisterExt,
)

_TEB_LOAD = bytes.fromhex("65 48 8b 04 25 30 00 00 00")
_NULL_EXIT = re.compile(rb"\x48\xc7\x85(.{4})\0{4}\xe9(.{4})", re.S)
_EXPORT_ENTRY = re.compile(
    rb"\x48\x8b\x85.{4}\x48\x89\x85(.{4})"
    rb"\xb8\x06\0{3}\x85\xc0\x73."
    rb"\x48\xc7\x85.{4}\0{4}\xe9.{4}\x48\x83\xbd\1\0\x75.",
    re.S,
)
_DIRECT = (
    FlowControl.CONDITIONAL_BRANCH,
    FlowControl.UNCONDITIONAL_BRANCH,
    FlowControl.CALL,
)


def _exit_at(pe, start, scan_size):
    for match in _NULL_EXIT.finditer(pe.read_va(start, scan_size) or b""):
        end = start + match.end() + struct.unpack("<i", match[2])[0]
        if end > start + scan_size and pe.read_va(end, 7) == b"\x48\x8b\x85" + match[1]:
            yield end, match[1]


def _peb_entry(pe, start):
    # GetNtdllBase: TEB+0x60 -> PEB+0x18 -> Ldr+0x20
    data = pe.read_va(start, 0x7C) or b""
    if not data.startswith(_TEB_LOAD):
        return False
    offsets = b"\x48\x83\xc0"
    return all(offsets + bytes([offset]) in data for offset in (0x60, 0x18, 0x20))


def _peb_exit(pe, start):
    for end, slot in _exit_at(pe, start, 0x200):
        if not 0x1000 < end - start < 0x4000:
            continue
        # the last two stub bytes identify the DoSyscall tail
        tail = pe.read_va(end - 0x300, 0x300) or b""
        if all(b"\xc6\x00" + bytes([byte]) in tail for byte in (0x0F, 0x05, 0xC3)):
            yield end, slot


def _frame_safe(instructions, frame_offset):
    # The helper borrows RBP. Its RSP points into a different frame.
    factory = InstructionInfoFactory()
    for ins in instructions:
        info = factory.info(ins)
        if ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
            if ins.memory_base == Register.RSP or ins.op0_register == Register.RSP:
                return False
        else:
            rsp = [
                r
                for r in info.used_registers()
                if RegisterExt.full_register(r.register) == Register.RSP
            ]
            if rsp and (
                ins.memory_base != Register.RSP
                or ins.memory_index != Register.NONE
                or ins.memory_displacement not in (0x20, 0x28)
                or ins.op0_kind != OpKind.MEMORY
                or info.op0_access != OpAccess.WRITE
            ):
                return False
        if ins.memory_base == Register.RBP:
            if ins.memory_index != Register.NONE:
                return False
            if ins.memory_displacement > 0x7FFFFFFFFFFFFFFF and (
                ins.memory_displacement - (1 << 64) < -frame_offset
            ):
                return False
        if any(
            RegisterExt.full_register(r.register) == Register.RBP
            and r.access not in (OpAccess.READ, OpAccess.COND_READ)
            for r in info.used_registers()
        ):
            return False
    return True


def _single_region(instructions, branches, start, end, frame_offset):
    for source, target, flow in branches:
        if start <= source < end:
            if flow == FlowControl.CALL:
                if start <= target <= end:
                    return False
            elif not start <= target <= end:
                return False
        elif start < target <= end:
            return False
    if any(
        ins.flow_control in (FlowControl.INDIRECT_BRANCH, FlowControl.RETURN)
        for ins in instructions
    ):
        return False
    return _frame_safe(instructions, frame_offset)


def _helper_code(instructions, address, end, slot):
    encoder = BlockEncoder(64)
    encoder.add_many(list(Decoder(64, bytes.fromhex("55 48 8d 64 24 d0"))))
    encoder.add_many(instructions)
    epilogue = b"\x48\x8b\x85" + slot + bytes.fromhex("48 8d 64 24 30 5d c3")
    encoder.add_many(list(Decoder(64, epilogue, ip=end)))
    return encoder.encode(address)


def _peb_regions(pe, ins):
    start = ins.ip
    if ins.segment_prefix != Register.GS or not _peb_entry(pe, start):
        return []
    exits = list(_peb_exit(pe, start))
    if len(exits) != 1:
        return []
    peb_end, _ = exits[0]
    return [
        (end, slot, "GetModuleHandleH", False)
        for end, slot in _exit_at(pe, peb_end, 0x50)
        if 0x120 < end - peb_end < 0x1800
    ] + [(*exits[0], "GetPEB_ViaSyscall", False)]


def _export_regions(pe, ins):
    if ins.memory_base != Register.RBP or ins.code not in (
        Code.MOV_RM64_R64,
        Code.MOV_R64_RM64,
    ):
        return []
    start = ins.ip
    head = pe.read_va(start, 0x80) or b""
    if not _EXPORT_ENTRY.match(head):
        return []
    exits = set(_exit_at(pe, start, 0x80))
    if len(exits) != 1:
        return []
    end, slot = exits.pop()
    if not 0x1000 < end - start < 0x40000:
        return []
    # handle the outlined GetModuleHandleH case with the module still in RAX
    return [(end, slot, "GetProcAddressH", ins.code == Code.MOV_RM64_R64)]


def _result_copies(pe, blocks, end, slot, calls):
    # A copy tells us where the value came from on this path.
    # At a join the other path might just pass nullptr.
    pending = [(end, {struct.unpack("<i", slot)[0] & ((1 << 64) - 1)})]
    seen = {}
    found = set()
    while pending:
        start, slots = pending.pop()
        if start not in blocks or slots <= seen.get(start, set()):
            continue
        seen.setdefault(start, set()).update(slots)
        last, edges = blocks[start]
        previous = None
        for ins in Decoder(64, pe.read_va(start, last - start + 15) or b"", ip=start):
            if ins.ip > last or not slots:
                break
            frame = (
                ins.memory_base == Register.RBP and ins.memory_index == Register.NONE
            )
            offset = ins.memory_displacement
            if frame and ins.op0_kind == OpKind.MEMORY and ins.mnemonic == Mnemonic.MOV:
                slots.discard(offset)
                if (
                    ins.code == Code.MOV_RM64_R64
                    and previous
                    and previous.op0_register == ins.op1_register
                ):
                    slots.add(offset)
            if frame and ins.ip in calls and offset in slots:
                found.add(ins.ip)
            previous = (
                ins
                if frame and ins.code == Code.MOV_R64_RM64 and offset in slots
                else None
            )
        pending.extend(
            (target, slots.copy())
            for target in edges
            if slots and end <= target < end + 1024
        )
    return found


def _compact_flow(blocks, regions):
    starts = sorted(blocks)
    incoming = {}
    for source, (_, edges) in blocks.items():
        for dest in edges:
            incoming.setdefault(dest, set()).add(source)
    hidden = set()
    summaries = {}
    for start, end, slot, name in sorted(regions, key=lambda item: (item[0], -item[1])):
        pos = bisect_right(starts, start) - 1
        if pos < 0 or end not in blocks:
            continue
        entry = starts[pos]
        if entry in hidden or entry in summaries or not start <= blocks[entry][0] < end:
            continue
        members = set(starts[pos : bisect_right(starts, end) - 1])
        if any(incoming.get(node, set()) - members for node in members - {entry}):
            continue
        if any(
            not blocks[node][1] or set(blocks[node][1]) - members - {end}
            for node in members
        ):
            continue
        reachable = set()
        todo = [end]
        while todo:
            node = todo.pop()
            for parent in incoming.get(node, ()):
                if parent in members and parent not in reachable:
                    reachable.add(parent)
                    todo.append(parent)
        if members != reachable:
            continue
        summaries[entry] = dict(
            name=name,
            site=hex(start),
            continuation=hex(end),
            result_rbp_offset=struct.unpack("<i", slot)[0],
            block_count=len(members),
        )
        hidden.update(members - {entry})
    if not summaries:
        return None
    nodes = []
    for start in starts:
        if start in hidden:
            continue
        row = {"start": hex(start)}
        if start in summaries:
            row["helper"] = summaries[start]
            row["successors"] = [summaries[start]["continuation"]]
        else:
            last, edges = blocks[start]
            row["last"] = hex(last)
            row["successors"] = [hex(a) for a in edges]
        nodes.append(row)
    return {"blocks": nodes, "collapsed_blocks": len(hidden)}


def annotate_indirect_calls(pe, flow):
    calls = {
        int(c["site"], 16): c
        for c in flow["calls"]
        if not c["operand"].startswith("0x")
    }
    flow["unresolved_calls"] = []
    flow["unattributed_calls"] = []
    if not calls:
        return
    imports = {
        imp.address: {
            "module": lib.dll.decode("ascii", "replace"),
            "name": imp.name.decode("ascii", "replace")
            if imp.name
            else f"#{imp.ordinal}",
        }
        for lib in getattr(pe.pe, "DIRECTORY_ENTRY_IMPORT", ())
        for imp in lib.imports
    }
    regions = []
    blocks = {}
    for block in flow["blocks"]:
        start, last = (int(block[k], 16) for k in ("start", "last"))
        blocks[start] = last, [int(s, 16) for s in block["successors"]]
        raw = pe.read_va(start, last - start + 15) or b""
        for ins in Decoder(64, raw, ip=start):
            if ins.ip > last:
                break
            if ins.ip in calls and ins.is_ip_rel_memory_operand:
                symbol = imports.get(ins.ip_rel_memory_address)
                if symbol and ins.flow_control == FlowControl.INDIRECT_CALL:
                    calls[ins.ip]["import"] = symbol
            for end, slot, name, _ in _peb_regions(pe, ins) + _export_regions(pe, ins):
                regions.append((ins.ip, end, slot, name))
    compact = _compact_flow(blocks, regions)
    if compact:
        flow["compact_flow"] = compact
    for start, end, slot, name in regions:
        for site, call in calls.items():
            if start <= site < end:
                call.setdefault("inside_helpers", []).append(name)
        if name == "GetProcAddressH":
            for site in _result_copies(pe, blocks, end, slot, calls):
                calls[site].setdefault("resolver_candidates", []).append(hex(start))
    flow["unresolved_calls"] = [c["site"] for c in calls.values() if "import" not in c]
    flow["unattributed_calls"] = flow["unresolved_calls"].copy()


def _outline(pe, instructions, frame_offset, limit, switch_targets, regions):
    at = {ins.ip: index for index, ins in enumerate(instructions) if ins.ip}
    branches = []
    previous_ip = 0
    for ins in instructions:
        previous_ip = ins.ip or previous_ip
        if ins.flow_control in _DIRECT:
            branches.append((previous_ip, ins.near_branch_target, ins.flow_control))
    branches.extend(
        (0, target, FlowControl.INDIRECT_BRANCH) for target in switch_targets
    )
    helpers = []
    kept = []
    previous = 0
    for index, ins in enumerate(instructions):
        start = ins.ip
        if index < previous:
            continue
        for end, slot, name, module_in_rax in regions(pe, ins):
            if end not in at:
                continue
            end_index = at[end]
            region = instructions[index:end_index]
            if not region:
                continue
            if not _single_region(region, branches, start, end, frame_offset):
                continue
            size = max(
                sum(max(i.len, 5) if not i.ip else i.len for i in region), end - start
            )
            address = (limit - size - 0x100) & ~0xF
            try:
                code = _helper_code(region, address, end, slot)
            except ValueError:
                continue
            if address + len(code) > limit:
                continue
            helpers.append((address, code, name, module_in_rax))
            limit = address
            call = Instruction.create_branch(Code.CALL_REL32_64, address)
            call.ip = start
            kept.extend(instructions[previous:index])
            kept.append(call)
            kept.extend(Decoder(64, b"\x48\x89\x85" + slot, ip=end))
            previous = end_index + 1
            break
    kept.extend(instructions[previous:])
    return kept, helpers, limit


def outline_resolvers(pe, instructions, frame_offset, limit, switch_targets):
    kept, peb, limit = _outline(
        pe, instructions, frame_offset, limit, switch_targets, _peb_regions
    )
    kept, exports, limit = _outline(
        pe, kept, frame_offset, limit, switch_targets, _export_regions
    )
    return kept, peb + exports, limit
