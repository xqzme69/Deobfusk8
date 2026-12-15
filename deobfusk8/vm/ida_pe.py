import os
import struct
import tempfile
from pathlib import Path

import pefile
from capstone import CS_AC_WRITE, CS_OP_MEM
from iced_x86 import (
    BlockEncoder,
    Code,
    Decoder,
    FlowControl,
    Instruction,
    MemoryOperand,
    Register,
)

from ..disasm import make_cs
from ..pe import PEImage
from . import FunctionRanges, analyze_vm
from .analysis import _references, _switches
from .exceptions import (
    cpp_state_sites,
    encode_cpp_catches,
    encode_seh,
    plan_cpp_catches,
    plan_seh,
    relocated_seh_scopes,
    seh_scope_sites,
)
from .flow import NativeFlow
from .native.calls import recover_native_calls
from .native.spawn import recover_spawn
from .native.targets import rewrite_calls
from .peb import outline_resolvers
from .wrappers import main_return_blocks


def _jump(target):
    return Instruction.create_branch(Code.JMP_REL32_64, target)


def _fastfail_tail(pe, code):
    # INT 29h never reaches the trailing INT3
    if len(code) < 2 or code[-2].code != Code.CALL_REL32_64:
        return False
    target = code[-2].near_branch_target
    data = pe.read_va(target, 7) or b""
    return len(data) == 7 and data[0] == 0xB9 and data[5:] == b"\xcd\x29"


def _exit_bytes(unwind):
    result = bytearray()
    for code in unwind.UnwindCodes:
        op = code.struct.UnwindOp
        if op == 3 and unwind.FrameRegister == 5:
            result.extend(b"\x48\x8d\xa5" + struct.pack("<i", -16 * unwind.FrameOffset))
        elif op in (1, 2):
            result.extend(b"\x48\x81\xc4" + struct.pack("<I", code.get_alloc_size()))
        elif op == 0:
            reg = code.struct.Reg
            if reg >= 8:
                result.append(0x41)
            result.append(0x58 + (reg & 7))
        else:
            raise ValueError(f"unsupported fallthrough unwind operation {op}")
    result.append(0xC3)
    return bytes(result)


def _block(pe, first, last):
    data = pe.read_va(first, last - first + 15) or b""
    result = []
    for ins in Decoder(64, data, ip=first):
        if ins.is_invalid or ins.ip > last:
            break
        result.append(ins)
        if ins.ip == last:
            return result
    raise ValueError(f"incomplete native block at {first:#x}")


def _encode_body(pe, start, instructions, tables, loads, call_sites):
    def encode():
        encoder = BlockEncoder(64)
        encoder.add_many(instructions)
        return encoder.encode(start)

    if not tables and not call_sites:
        return encode(), b"", {}

    # rel32 placeholders for the relocated cases and annotations
    cases = {case for _, targets in tables.values() for case in targets}
    sites = sorted(set(call_sites) | cases)
    instructions.extend(
        Instruction.create_branch(Code.CALL_REL32_64, site) for site in sites
    )
    probe = encode()
    length = len(probe) - 5 * len(sites)
    labels = list(Decoder(64, probe[length:], ip=start + length))
    if len(labels) != len(sites) or any(
        ins.code != Code.CALL_REL32_64
        or not start <= ins.near_branch_target < start + length
        for ins in labels
    ):
        raise ValueError("could not recover relocated addresses")
    relocated = {site: label.near_branch_target for site, label in zip(sites, labels)}
    data = bytearray((-(start + length)) % 4)
    for load, targets in tables.values():
        loads[load].memory_displacement = start + length + len(data) - pe.base
        data.extend(
            struct.pack(f"<{len(targets)}I", *(relocated[t] - pe.base for t in targets))
        )
    del instructions[-len(sites) :]
    code = encode()
    if len(code) != length:
        raise ValueError("switch relocation changed instruction layout")
    return (
        code,
        bytes(data) if tables else b"",
        {site: relocated[site] for site in call_sites},
    )


def _body_code(pe, entry, body, unwind, switches, annotate, *, outline=True, eh=None):
    cfg = body["normal_flow"]
    if cfg["unresolved_transfers"]:
        raise ValueError("unresolved transfer in the recovered body")
    stop = int(body["stop_exclusive"], 16) if body["stop_exclusive"] else None
    blocks = sorted(cfg["blocks"], key=lambda b: int(b["start"], 16))
    starts = [int(b["start"], 16) for b in blocks]
    if not starts or starts[0] != int(body["start"], 16):
        raise ValueError("body entry is ambiguous")
    targets = set(starts)
    folded = {
        int(c["site"], 16): int(c["target"], 16) for c in cfg["constant_branches"]
    }
    tables = {}
    loads = {}
    for switch in switches:
        site = int(switch["jump"], 16)
        load = int(switch["table_load"], 16)
        tables[site] = (load, [int(case, 16) for case in switch["cases"]])
        loads[load] = int(switch["table"], 16) - pe.base
    instructions = []
    relocated_loads = {}
    live_tables = {}
    needs_exit = False
    for i, block in enumerate(blocks):
        begin = starts[i]
        code = _block(pe, begin, int(block["last"], 16))
        tail = code[-1]
        edges = [int(a, 16) for a in block["successors"]]
        for dest in edges:
            if dest not in targets:
                if dest != stop:
                    raise ValueError(f"edge leaves body at {dest:#x}")
                needs_exit = True
        following = starts[i + 1] if i + 1 < len(starts) else None
        if tail.ip in folded:
            branch = _jump(folded[tail.ip])
            branch.ip = tail.ip
            code[-1] = branch
        elif tail.code == Code.INT3 and (following == tail.next_ip or _fastfail_tail(pe, code)):
            # INT3 must touch its resume address
            pass
        elif tail.flow_control in (
            FlowControl.EXCEPTION,
            FlowControl.INTERRUPT,
        ):
            raise ValueError(f"unsupported control transfer at {tail.ip:#x}")
        elif tail.flow_control == FlowControl.INDIRECT_BRANCH:
            if tail.ip not in tables or set(tables[tail.ip][1]) != set(edges):
                raise ValueError(f"unsupported jump table at {tail.ip:#x}")
            live_tables[tail.ip] = tables[tail.ip]
        elif tail.flow_control not in (
            FlowControl.RETURN,
            FlowControl.UNCONDITIONAL_BRANCH,
        ):
            if tail.next_ip not in edges:
                raise ValueError(f"missing fallthrough at {tail.ip:#x}")
            if following != tail.next_ip:
                code.append(_jump(tail.next_ip))
        for ins in code:
            if ins.ip in loads:
                if (
                    ins.memory_displ_size != 8
                    or ins.memory_index_scale != 4
                    or ins.memory_displacement != loads[ins.ip]
                ):
                    raise ValueError(f"unsupported table reference at {ins.ip:#x}")
                relocated_loads[ins.ip] = ins
                # If /O2 hoisted the image base load into the prefix, we just removed it.
                base = ins.memory_base
                if base in (
                    Register.NONE,
                    Register.RIP,
                    Register.RSP,
                    ins.memory_index,
                ):
                    raise ValueError(f"unsupported switch base register at {ins.ip:#x}")
                address = MemoryOperand(Register.RIP, displ=pe.base, displ_size=4)
                load_base = Instruction.create_reg_mem(Code.LEA_R64_M, base, address)
                load_base.ip = ins.ip
                ins.ip = 0
                instructions.append(load_base)
            instructions.append(ins)
    if needs_exit:
        instructions.extend(Decoder(64, _exit_bytes(unwind), ip=stop))
    if any(load not in relocated_loads for load, _ in live_tables.values()):
        raise ValueError("missing switch table load")
    limit = starts[0]
    helpers = []
    if outline and eh is None and unwind.FrameRegister == 5:
        instructions, helpers, limit = outline_resolvers(
            pe,
            instructions,
            16 * unwind.FrameOffset,
            limit,
            [t for _, cases in live_tables.values() for t in cases],
        )
    retained = rewrite_calls(pe, cfg, instructions, simplify=eh is None)
    if retained and body.get("stable_seed") and not helpers:
        from .simplify.consumers import simplify_consumers

        seed = int(body["stable_seed"], 16)
        simplify_consumers(pe, cfg, instructions, retained, seed)
        if body.get("scan_prefix") and not unwind.FrameRegister and eh is None:
            from .simplify.prefix import seed_prefix_end

            body["_prefix_end"] = seed_prefix_end(pe, cfg, instructions, retained, seed)
        elif body.get("omit_prefix"):
            end = body["omit_prefix"]
            instructions[:end] = instructions[end - 3 : end - 1]
    if body.get("scan_prefix"):
        body["_seed_view"] = instructions.copy()
    if live_tables:
        labels = {ins.ip for ins in instructions}
        live_tables = {site: table for site, table in live_tables.items() if site in labels}
        for load, cases in live_tables.values():
            if load not in labels or not labels.issuperset(cases):
                raise ValueError("lost a live switch target")
    if body.get("stable_seed") and not annotate and eh is None:
        from .simplify.char_hash import fold_hashes

        instructions = fold_hashes(pe, instructions, live_tables, unwind)
    if body.get("stable_seed") and not annotate and eh is None and not helpers:
        from .simplify.compact import compact_body

        instructions = compact_body(pe, instructions, live_tables, int(body["stable_seed"], 16))
        if live_tables and body.get("stock_table"):
            from .simplify.unflatten import thread_dispatch

            threaded = thread_dispatch(instructions, live_tables)
            if threaded:
                instructions = threaded
                live_tables.clear()
        if not live_tables and body.get("stock_clock"):
            from .simplify.compact import compact_scratch

            instructions = compact_scratch(
                instructions, unwind, int(body["stable_seed"],16), body["stock_clock"], retained,
            )
    if body.get("stable_seed") and not annotate and eh is None:
        from .simplify.compact import compact_locals

        instructions = compact_locals(instructions, live_tables, unwind)
    kept = {ins.ip for ins in instructions} if annotate else None
    call_sites = {int(call["site"], 16) for call in cfg["calls"]} if annotate else set()
    address_sites = call_sites.copy() if kept is None else call_sites & kept
    sites = {}
    if eh:
        address_sites |= eh.targets
        if eh.info["personality"] == "__C_specific_handler":
            sites = seh_scope_sites(instructions, eh)
            address_sites.update(ip for ip, _ in sites.values())
        else:
            sites = cpp_state_sites(instructions, eh)
            address_sites.update(sites)
    code, tables, relocated = _encode_body(
        pe,
        entry + unwind.SizeOfProlog,
        instructions,
        live_tables,
        relocated_loads,
        address_sites,
    )
    annotations = {site: va for site, va in relocated.items() if site in call_sites}
    return code, tables, annotations, helpers, limit, (sites, relocated) if eh else None


def _wrapper_edits(pe, ranges, func, runtime, annotate, exception, runs):
    entry = int(func["address"], 16)
    body = func["native_body_candidate"]
    if runtime is None or len(ranges.parts[entry]) != 1:
        raise ValueError("missing or chained runtime function")
    u = runtime.unwindinfo
    if u.Version != 1 or u.Flags & 4:
        raise ValueError("unsupported unwind metadata")
    start = entry + u.SizeOfProlog
    cs = make_cs()
    old_end = pe.base + runtime.struct.EndAddress
    eh = (
        plan_seh(pe, old_end, body, exception)
        if exception and exception["personality"] == "__C_specific_handler"
        else plan_cpp_catches(pe, ranges, entry, old_end, body, exception, runs, cs)
    )
    if eh:
        stop = int(body["stop_exclusive"], 16) if body["stop_exclusive"] else None
        is_main = body["evidence"].startswith("paired_")
        graph = NativeFlow(
            pe,
            ranges,
            entry,
            func["switches"],
            start=int(body["start"], 16),
            stop=stop if is_main else None,
            barrier=None if is_main else stop,
            extra_entries=sorted(eh.targets),
        )
        body = {**body, "normal_flow": graph.report()}
    if body["stop_exclusive"] and body["evidence"].startswith("paired_"):
        body = main_return_blocks(pe, ranges, entry, body, cs)
    code, tables, relocated, helpers, limit, eh_sites = _body_code(
        pe, entry, body, u, func["switches"], annotate, eh=eh
    )
    info = bytearray(
        pe.read_va(
            pe.base + runtime.struct.UnwindData, 4 + 4 * ((u.CountOfCodes + 1) // 2)
        )
        or b""
    )
    if len(info) != 4 + 4 * ((u.CountOfCodes + 1) // 2):
        raise ValueError("truncated unwind metadata")
    end = start + len(code) + len(tables)
    if helpers and ((end + 3) & ~3) + len(info) > limit:
        code, tables, relocated, helpers, limit, _ = _body_code(
            pe, entry, body, u, func["switches"], annotate, outline=False
        )
        end = start + len(code) + len(tables)
    if (
        eh is None and not helpers
        and limit < ((end + 3) & ~3) + len(info) <= old_end
    ):
        from .native.regions import reusable_body

        # The inline resolver doesn't always fit in the old prefix.
        if reusable_body(pe, ranges, entry, old_end, start, code):
            limit = old_end
    scopes = []
    if eh and eh.info["personality"] == "__CxxFrameHandler4":
        info, fixups = encode_cpp_catches(
            pe, entry, (end + 3) & ~3, info, eh, *eh_sites
        )
    elif eh:
        scopes = list(relocated_seh_scopes(eh, *eh_sites))
        info, fixups = encode_seh(pe, info, eh, scopes), []
    else:
        info[0] &= 7
        fixups = []
    edits = _function_edits(pe, runtime, start, code, info, limit, tables)
    edits.extend((pe.va_to_offset(address), code) for address, code, _, _ in helpers)
    edits.extend(fixups)
    names = [
        (address, address + len(code), name, module_in_rax)
        for address, code, name, module_in_rax in helpers
    ]
    return edits, relocated, names, scopes


def _function_edits(pe, runtime, start, code, info, limit, tables=b""):
    entry = pe.base + runtime.struct.BeginAddress
    end = start + len(code)
    info_va = (end + len(tables) + 3) & ~3
    if end + len(tables) > limit or (info is not None and info_va + len(info) > limit):
        raise ValueError("insufficient space in original wrapper")
    for page in getattr(pe.pe, "DIRECTORY_ENTRY_BASERELOC", ()):
        for fixup in page.entries:
            if fixup.type and entry - pe.base <= fixup.rva < runtime.struct.EndAddress:
                raise ValueError("wrapper contains absolute relocations")
    if info is None:
        return [
            (pe.va_to_offset(start), code + tables),
            (runtime.struct.get_file_offset() + 4, struct.pack("<I", end - pe.base)),
        ]
    return [
        (pe.va_to_offset(start), code + tables),
        (pe.va_to_offset(info_va), info),
        (
            runtime.struct.get_file_offset() + 4,
            struct.pack("<II", end - pe.base, info_va - pe.base),
        ),
    ]


def _native_edits(pe, ranges, runtime, entry, table, clock, seed, auto, *, image=None, runs=None):
    from .native.regions import fixed_edits, seed_observed, validate_region

    u = runtime.unwindinfo
    start = entry + u.SizeOfProlog
    end = pe.base + runtime.struct.EndAddress
    switches = _switches(pe, ranges, entry, make_cs())
    cfg = NativeFlow(pe, ranges, entry, switches, start=start).report()
    if not cfg["blocks"] or cfg["unresolved_transfers"]:
        return
    blocks = [
        _block(pe, int(b["start"], 16), int(b["last"], 16)) for b in cfg["blocks"]
    ]
    if not validate_region(pe, blocks, entry, end, table, seed):
        return
    if u.Flags:
        return fixed_edits(pe, cfg, blocks, table, clock, seed)
    projected = None
    if auto:
        from .simplify.scalar import scalar_body

        projected = scalar_body(pe, entry, u, blocks, cfg, switches, table, clock, seed)
    if projected and image is not None and not seed_observed(pe, image, ranges, runs, entry, seed):
        code, tables, _ = _encode_body(pe, start, projected, {}, {}, set())
    else:
        body = {
            "start": hex(start),
            "stop_exclusive": None,
            "normal_flow": cfg,
            "stable_seed": hex(seed),
            "stock_table": table,
            "stock_clock": clock,
        }
        code, tables, *_ = _body_code(pe, entry, body, u, switches, False, outline=False)
    if start + len(code) + len(tables) >= end:
        return
    decoded = list(Decoder(64, code, ip=start))
    labels = {x.ip for x in decoded}
    for x in decoded:
        if x.is_invalid or (
            x.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)
            and x.near_branch_target not in labels
        ):
            raise ValueError("invalid branch after native recovery")
    return _function_edits(pe, runtime, start, code, None, end, tables)


def _rip_va(ins, op):
    if op.type == CS_OP_MEM and ins.reg_name(op.mem.base) == "rip" and not op.mem.index:
        return ins.address + ins.size + op.mem.disp
    return None


def _decoy_edits(pe, ranges, program, runtime, shared_seed):
    entry = int(program["function"], 16)
    if runtime is None or len(ranges.parts[entry]) != 1:
        raise ValueError("missing or chained decoy runtime function")
    end = pe.base + runtime.struct.EndAddress
    ins = list(make_cs().disasm(pe.read_va(entry, end - entry) or b"", entry))
    if not ins or ins[-1].mnemonic != "ret":
        raise ValueError("unknown decoy epilogue")
    # only the sink XOR and seed update escape
    stores = []
    for i, op in enumerate(ins):
        for dest in op.operands:
            if dest.type != CS_OP_MEM or not (dest.access & CS_AC_WRITE):
                continue
            if op.reg_name(dest.mem.base) in ("rbp", "rsp"):
                continue
            if op.mnemonic != "mov" or dest.size != 4:
                raise ValueError("unexpected decoy memory write")
            stores.append(i)
    if len(stores) != 2:
        raise ValueError("ambiguous decoy output stores")
    first, last = stores
    seed = _rip_va(ins[last], ins[last].operands[0])
    sink = _rip_va(ins[first], ins[first].operands[0])
    if sink is None and first >= 3:
        scale, index, base = ins[first - 3 : first]
        dest = ins[first].operands[0].mem
        if (
            scale.mnemonic == "mov"
            and scale.op_str == "ecx, 4"
            and index.mnemonic == "imul"
            and index.op_str.startswith("rcx, rcx, ")
            and base.mnemonic == "lea"
            and base.op_str.startswith("rdx, [rip")
            and ins[first].reg_name(dest.base) == "rdx"
            and ins[first].reg_name(dest.index) == "rcx"
            and dest.scale == 1
            and dest.disp == 0
        ):
            table = _rip_va(base, base.operands[1])
            slot = index.operands[2].imm
            initial = int(program["initial_registers"][0], 16) ^ 1
            if slot == (initial >> 13) & 63:
                sink = table + 4 * slot
    writable = [
        (pe.base + s.VirtualAddress, pe.base + s.VirtualAddress + s.Misc_VirtualSize)
        for s in pe.pe.sections
        if s.Characteristics & 0x80000000
    ]
    if (
        None in (seed, sink)
        or seed == sink
        or (shared_seed is not None and hex(seed) != shared_seed)
        or not all(
            any(lo <= va and va + 4 <= hi for lo, hi in writable) for va in (seed, sink)
        )
    ):
        raise ValueError("unresolved decoy sink or seed")
    mask = int(program["final_registers"][0], 16) ^ int(
        program["final_registers"][3], 16
    )
    # stable inputs: x ^ (x << 1) with x = a ^ b
    opaque = MemoryOperand(Register.RIP, displ=seed)
    sink_slot = MemoryOperand(Register.RIP, displ=sink)
    eax, ecx = Register.EAX, Register.ECX
    block = BlockEncoder(64)
    block.add_many(
        [
            Instruction.create_mem_u32(Code.XOR_RM32_IMM32, sink_slot, mask),
            Instruction.create_reg_mem(Code.MOV_R32_RM32, eax, opaque),
            Instruction.create_reg_u32(Code.XOR_EAX_IMM32, eax, mask),
            Instruction.create_reg_mem(
                Code.LEA_R32_M, ecx, MemoryOperand(Register.RAX, Register.RAX)
            ),
            Instruction.create_reg_reg(Code.XOR_RM32_R32, eax, ecx),
            Instruction.create_mem_reg(Code.MOV_RM32_R32, opaque, eax),
            Instruction.create(Code.RETNQ),
        ]
    )
    return _function_edits(pe, runtime, entry, block.encode(entry), b"\x01\0\0\0", end)


def _literal_edits(pe, image, literals):
    from ..extract.aes import decrypt_aes_ecb

    candidates = {}
    for item in literals:
        va = int(item.source_va, 16)
        size = item.chunks * 16
        section = pe.section_for_va(va)
        if not section or section["name"] not in (".rdata", ".data"):
            continue
        pos = pe.va_to_offset(va)
        if pos < pe.pe.OPTIONAL_HEADER.SizeOfHeaders or pos + size > len(image):
            continue
        raw = pe.read_va(va, size)
        if len(raw) != size or raw != image[pos : pos + size]:
            continue
        plain = decrypt_aes_ecb(raw, bytes.fromhex(item.runtime_key), keyed=True)
        candidates.setdefault(pos, set()).add((va, bytes(plain)))
    end = 0
    positions = sorted(candidates)
    for i, pos in enumerate(positions):
        options = candidates[pos]
        limit = pos + max(len(data) for _, data in options)
        overlaps = pos < end or i + 1 < len(positions) and positions[i + 1] < limit
        end = max(end, limit)
        if not overlaps and len(options) == 1:
            va, data = next(iter(options))
            yield va, pos, data


def write_ida_pe(source, output, *, annotation_ranges=None, literal_sites=None, omit_prefix=False):
    """Return rewritten addresses and skipped functions with reasons."""
    source, output = Path(source), Path(output)
    if output.exists() and source.samefile(output):
        raise ValueError("choose a separate analysis PE")
    try:
        pe = PEImage(str(source))
    except pefile.PEFormatError as exc:
        raise ValueError(f"invalid PE: {exc}") from exc
    try:
        if pe.pe.FILE_HEADER.Machine != 0x8664 or pe.pe.OPTIONAL_HEADER.Magic != 0x20B:
            raise ValueError("the analysis PE requires a Windows x64 image")
        ranges = FunctionRanges(pe)
        image = bytearray(pe.raw)
        written, skipped, annotations = [], [], []
        if pe.text:
            _, edits, owners = recover_spawn(pe, ranges, make_cs(), _references, _switches)
            _, native_edits, native_owners = recover_native_calls(pe, ranges, make_cs(), _switches)
            for entry in edits.keys() & native_edits.keys():
                if edits[entry] != native_edits[entry]:
                    raise ValueError(f"conflicting call recovery at {entry:#x}")
            edits.update(native_edits)
            owners.update(native_owners)
            end = 0
            for entry, data in sorted(edits.items()):
                if entry < end:
                    raise ValueError(f"overlapping call recovery at {entry:#x}")
                pos = pe.va_to_offset(entry)
                if pos is None or pos < 0 or pos + len(data) > len(image):
                    raise ValueError(f"invalid file offset for recovered call at {entry:#x}")
                image[pos : pos + len(data)] = data
                end = entry + len(data)
            if edits:
                text = pe.text
                start = text["raw_offset"]
                text["data"] = bytes(image[start : start + len(text["data"])])
                pe.raw = bytes(image)
                written.extend(sorted(owners))
        literals = None
        restored = []
        if literal_sites is not None:
            from ..extract.analyzer import FastUniversalAnalyzer
            from ..extract.keyed import recover_wrappers

            literals, _, missed = recover_wrappers(FastUniversalAnalyzer(pe))
            skipped.extend((int(site, 16), "unresolved AES8 literal") for site in missed)
        report = analyze_vm(pe, include_cfg=True, include_spawn=False, literals=literals)
        if literals:
            from .native.imports import bind_candidates
            from .native.lookups import recover_lookups

            recover_lookups(pe, ranges, report["functions"], _references, literals)
            bind_candidates(pe, image, report["functions"])
        exceptions = {
            int(info["function"], 16): info
            for info in report.get("exception_regions", ())
            if info["personality"] in ("__CxxFrameHandler4", "__C_specific_handler")
        }
        runs = {
            pe.base + e.struct.BeginAddress: e
            for e in getattr(pe.pe, "DIRECTORY_ENTRY_EXCEPTION", ())
        }
        candidates = [
            (int(f["address"], 16), f)
            for f in report["functions"]
            if f["role"] == "vm_caller"
        ]
        candidates.extend(
            (int(p["function"], 16), p) for p in report.get("decoy_programs", ())
        )
        auto = (
            omit_prefix and literal_sites is not None and annotation_ranges is None
            and report.get("shared_seed_address") is not None
        )
        pending = {}
        for entry, item in candidates:
            relocated = {}
            helpers = []
            scopes = []
            try:
                if "steps" in item:
                    edits = _decoy_edits(
                        pe,
                        ranges,
                        item,
                        runs.get(entry),
                        report.get("shared_seed_address"),
                    )
                elif "native_body_candidate" in item:
                    if literal_sites is not None:
                        item["native_body_candidate"]["scan_prefix"] = bool(auto)
                        item["native_body_candidate"]["stable_seed"] = report.get("shared_seed_address")
                    edits, relocated, helpers, scopes = _wrapper_edits(
                        pe,
                        ranges,
                        item,
                        runs.get(entry),
                        annotation_ranges is not None,
                        exceptions.get(entry),
                        runs,
                    )
                else:
                    raise ValueError("could not locate the native body")
            except ValueError as exc:
                skipped.append((entry, str(exc)))
                continue
            if auto and "native_body_candidate" in item:
                body = item["native_body_candidate"]
                body.pop("scan_prefix", None)
                if body.get("_prefix_end"):
                    pending[entry] = (item, edits, body["_prefix_end"])
                    edits = []
            for pos, data in edits:
                if pos is None or pos < 0 or pos + len(data) > len(image):
                    raise ValueError("invalid file offset in recovered wrapper")
                image[pos : pos + len(data)] = data
            if entry not in written:
                written.append(entry)
            if annotation_ranges is not None:
                old_end = pe.base + runs[entry].struct.EndAddress
                calls = {}
                if relocated:
                    for call in item["native_body_candidate"]["normal_flow"]["calls"]:
                        operand = call["operand"]
                        site = int(call["site"], 16)
                        if operand.startswith("0x") and site in relocated:
                            target = int(operand, 16)
                            calls.setdefault(target, []).append(relocated[site])
                annotations.append((entry, old_end, relocated, calls, helpers, scopes))
        if pending:
            from .simplify.prefix import choose_prefixes

            selected = choose_prefixes(pe, candidates, int(report["shared_seed_address"], 16))
            for entry, (item, edits, end) in pending.items():
                if entry in selected:
                    item["native_body_candidate"]["omit_prefix"] = end
                    try:
                        edits, *_ = _wrapper_edits(
                            pe, ranges, item, runs[entry], False, exceptions.get(entry), runs
                        )
                    except ValueError:
                        pass
                for pos, data in edits:
                    if pos is None or pos < 0 or pos + len(data) > len(image):
                        raise ValueError("invalid file offset in recovered wrapper")
                    image[pos : pos + len(data)] = data
        if literal_sites is not None and annotation_ranges is None and pe.text:
            from .native.regions import candidates as native_regions

            for entry, table, clock, seed in native_regions(pe, ranges, runs, report, written):
                try:
                    edits = _native_edits(
                        pe, ranges, runs[entry], entry, table, clock, seed, auto,
                        image=image, runs=runs
                    )
                except ValueError as exc:
                    skipped.append((entry, str(exc)))
                    continue
                if not edits:
                    continue
                for pos, data in edits:
                    if pos is None or pos < 0 or pos + len(data) > len(image):
                        raise ValueError("invalid file offset in native function")
                    image[pos : pos + len(data)] = data
                written.append(entry)
        if literals:
            for va, pos, data in _literal_edits(pe, image, literals):
                image[pos : pos + len(data)] = data
                restored.append(va)
            missing = {int(r.source_va, 16) for r in literals} - set(restored)
            skipped.extend((va, "ambiguous AES8 storage") for va in sorted(missing))
        if not written and not restored:
            reasons = ", ".join(f"{a:#x}: {reason}" for a, reason in skipped)
            raise ValueError(
                "no recoverable x64 VM wrapper" + (f" ({reasons})" if reasons else "")
            )
        header = pe.pe.FILE_HEADER
        optional = pe.pe.OPTIONAL_HEADER
        struct.pack_into(
            "<H",
            image,
            header.get_field_absolute_offset("Characteristics"),
            header.Characteristics & ~2,
        )
        struct.pack_into(
            "<I", image, optional.get_field_absolute_offset("AddressOfEntryPoint"), 0
        )
        struct.pack_into("<I", image, optional.get_field_absolute_offset("CheckSum"), 0)
        if len(optional.DATA_DIRECTORY) > 4:
            struct.pack_into(
                "<II", image, optional.DATA_DIRECTORY[4].get_file_offset(), 0, 0
            )
    finally:
        pe.pe.close()
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as f:
            tmp = Path(f.name)
            f.write(image)
        os.replace(tmp, output)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
    if annotation_ranges is not None:
        annotation_ranges.extend(annotations)
    if literal_sites is not None:
        literal_sites.extend(restored)
    return written, skipped
