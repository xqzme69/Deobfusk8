from __future__ import annotations

import re
import struct
from bisect import bisect_right
from collections import defaultdict

from capstone import CS_OP_IMM, CS_OP_MEM, CS_OP_REG

from ..disasm import make_cs
from .bytecode import array_accessors, main_bytecode
from .decoy import decoy_programs
from .exceptions import exception_regions
from .flow import NativeFlow
from .handlers import handler_semantics
from .icff import switch_semantics, wrapper_line
from .native.calls import recover_native_calls
from .native.inline import bogus_flow, indexed_tables, seed_updates
from .native.lookups import recover_lookups
from .native.spawn import recover_spawn
from .native.targets import local_targets
from .peb import annotate_indirect_calls
from .state import pointer_accesses
from .wrappers import common_seed, wrapper_body

# Only the writable copy gets shuffled at runtime.
HANDLERS = (
    ("arith", 0x1A2B3C4D),
    ("bitwise_logic", 0xCAFEFACE),
    ("key_mangle", 0xBEEFBABE),
    ("junk_sequence", 0xF00DFACE),
    ("conditional_update", 0xBAD0C0DE),
    ("mem_sim", 0xFEEDBEEF),
    ("pc_mangle", 0xC0DE1337),
    ("multi_mba", 0xFACEB00C),
)
DISPATCH_STATES = (
    "initialize_dispatch_loop",
    "check_main_loop_condition",
    "determine_and_execute_handler",
    "maybe_call_extra_junk",
    "execute_extra_junk",
    "determine_pc_update_path",
    "execute_pc_update_path_a",
    "execute_pc_update_path_b",
    "increment_main_loop_counter",
    "exit_dispatch_loop",
    "dead_code_target_block",
)


class FunctionRanges:
    def __init__(self, pe):
        intervals = {}
        for entry in getattr(pe.pe, "DIRECTORY_ENTRY_EXCEPTION", ()):
            start = pe.base + entry.struct.BeginAddress
            end = pe.base + entry.struct.EndAddress
            if end <= start:
                continue
            info = getattr(entry, "unwindinfo", None)
            parent = getattr(info, "FunctionEntry", None)
            chained = getattr(info, "UNW_FLAG_CHAININFO", False)
            root = pe.base + parent if chained and isinstance(parent, int) else start
            intervals[start] = end, root
        self.starts = sorted(intervals)
        self.intervals = intervals
        self.parts = defaultdict(list)
        for start in self.starts:
            end, root = intervals[start]
            seen = set()
            while root in intervals and root != intervals[root][1] and root not in seen:
                seen.add(root)
                root = intervals[root][1]
            intervals[start] = end, root
            self.parts[root].append((start, end))

    def end(self, va):
        return self.intervals[self.starts[bisect_right(self.starts, va) - 1]][0]

    def owner(self, va):
        i = bisect_right(self.starts, va) - 1
        if i >= 0:
            end, root = self.intervals[self.starts[i]]
            if va < end:
                return root
        return None


def _tables(pe, functions):
    tables = {}
    code = pe.text
    for sec in pe.pe.sections:
        if sec.Characteristics & 0x20000000 or not sec.Characteristics & 0x40000000:
            continue
        data = sec.get_data()
        for off in range(0, len(data) - 63, 8):
            first = struct.unpack_from("<Q", data, off)[0]
            if first not in functions.parts:
                continue
            slots = struct.unpack_from("<8Q", data, off)
            if len(set(slots)) != 8 or not all(p in functions.parts for p in slots):
                continue
            for addr, (_, tag) in zip(slots, HANDLERS):
                marker = struct.pack("<I", tag)
                if not any(
                    code["data"].find(marker, lo - code["va"], hi - code["va"]) >= 0
                    for lo, hi in functions.parts[addr]
                    if lo >= code["va"]
                ):
                    break
            else:
                tables[pe.base + sec.VirtualAddress + off] = slots
    return tables


_RIP_LOAD = re.compile(rb"[\x48-\x4f][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
_JMP_REG = re.compile(rb"\xff[\xe0-\xe7]")


def _references(code, funcs, targets, direct=False):
    data, va = code["data"], code["va"]
    pattern = re.compile(b"\xe8") if direct else _RIP_LOAD
    refs = defaultdict(list)
    for m in pattern.finditer(data):
        if m.end() + 4 > len(data):
            continue
        dst = va + m.end() + 4 + struct.unpack_from("<i", data, m.end())[0]
        if dst in targets:
            site = va + m.start()
            owner = funcs.owner(site)
            if owner is not None:
                refs[owner].append((site, dst))
    return refs


def _reg(insn, op):
    if op.type == CS_OP_REG:
        name = insn.reg_name(op.reg)
        if name.startswith("e"):
            return "r" + name[1:]
        return name.removesuffix("d")
    return None


def _switch_at(pe, funcs, owner, jump, cs):
    data = pe.read_va(jump - 64, 67) or b""
    for off in range(len(data) - 10):
        if data[off] not in (0x83, 0x81, 0x3D, 0x41, 0x48):
            continue
        ins = list(cs.disasm(data[off:], jump - 64 + off, count=10))
        end = next(
            (
                i
                for i, x in enumerate(ins)
                if x.address in (jump, jump - 1) and x.mnemonic == "jmp"
            ),
            None,
        )
        if end is None or end < 4:
            continue
        cmp, guard, *middle, load, add, jmp = ins[: end + 1]
        if (
            cmp.mnemonic != "cmp"
            or guard.mnemonic != "ja"
            or load.mnemonic not in ("mov", "movsxd")
            or add.mnemonic != "add"
        ):
            continue
        if cmp.operands[-1].type != CS_OP_IMM or guard.operands[0].type != CS_OP_IMM:
            continue
        n = cmp.operands[-1].imm + 1
        if not 2 <= n <= 256:
            continue
        dst, src = load.operands
        if (
            src.type != CS_OP_MEM
            or src.size != 4
            or src.mem.scale != 4
            or not src.mem.index
        ):
            continue
        reg = _reg(load, dst)
        if (
            not reg
            or _reg(add, add.operands[0]) != reg
            or _reg(jmp, jmp.operands[0]) != reg
        ):
            continue
        base = load.reg_name(src.mem.base)
        if _reg(add, add.operands[1]) != base or any(
            x.mnemonic not in ("mov", "movsxd", "lea") for x in middle
        ):
            continue
        index = load.reg_name(src.mem.index)
        selector = cmp.op_str.rsplit(", ", 1)[0]
        if index != _reg(cmp, cmp.operands[0]) and not any(
            x.mnemonic in ("mov", "movsxd")
            and _reg(x, x.operands[0]) == index
            and x.op_str.split(", ", 1)[-1] == selector
            for x in middle
        ):
            continue
        if any(
            x.mnemonic == "lea"
            and _reg(x, x.operands[0]) == base
            and (
                x.reg_name(x.operands[1].mem.base) != "rip"
                or x.address + x.size + x.operands[1].mem.disp != pe.base
            )
            for x in middle
        ):
            continue
        table = pe.base + src.mem.disp
        sec = pe.section_for_va(table)
        if not sec or table + 4 * n > sec["va"] + len(sec["data"]):
            continue
        raw = pe.read_va(table, 4 * n)
        if not raw or len(raw) != 4 * n:
            continue
        rvas = struct.unpack("<" + "I" * n, raw)
        targets = [pe.base + x for x in rvas]
        default = guard.operands[0].imm
        if any(funcs.owner(x) != owner for x in [default, *targets]):
            continue
        return {
            "compare": hex(cmp.address),
            "guard": hex(guard.address),
            "selector": cmp.op_str.rsplit(", ", 1)[0],
            "jump": hex(jmp.address),
            "table": hex(table),
            "table_load": hex(load.address),
            "default": hex(default),
            "cases": [hex(x) for x in targets],
        }
    return None


def _switches(pe, funcs, owner, cs):
    code = pe.text
    out = []
    for lo, hi in funcs.parts[owner]:
        for m in _JMP_REG.finditer(
            code["data"], max(0, lo - code["va"]), hi - code["va"]
        ):
            switch = _switch_at(pe, funcs, owner, code["va"] + m.start(), cs)
            if switch:
                out.append(switch)
    return out


def _runtime_table(pe, funcs, address, cs):
    candidates = set()
    for lo, hi in funcs.parts[address]:
        if hi - lo > 65536:
            continue
        insns = list(cs.disasm(pe.read_va(lo, hi - lo) or b"", lo))
        for lea, adjust, ret in zip(insns, insns[1:], insns[2:]):
            if (
                lea.mnemonic != "lea"
                or not lea.op_str.startswith("rax, [rip")
                or ret.mnemonic != "ret"
            ):
                continue
            if adjust.mnemonic != "add" or not adjust.op_str.startswith("rsp, "):
                continue
            target = lea.address + lea.size + lea.operands[1].mem.disp
            for section in pe.pe.sections:
                start = pe.base + section.VirtualAddress
                if (
                    section.Characteristics & 0x80000000
                    and start <= target
                    and target + 64 <= start + section.Misc_VirtualSize
                ):
                    candidates.add(target)
    return candidates.pop() if len(candidates) == 1 else None


def analyze_vm(pe, *, include_cfg=False, include_spawn=True, literals=None):
    if not pe.text or pe.pe.FILE_HEADER.Machine != 0x8664:
        return {"tables": [], "functions": []}
    funcs = FunctionRanges(pe)
    cs = make_cs()
    decoys = decoy_programs(pe, funcs, cs, _references)
    spawn = {}
    if include_cfg and include_spawn:
        report, _, _ = recover_spawn(pe, funcs, cs, _references, _switches)
        if any(report.values()):
            spawn["spawn"] = report
        native, _, _ = recover_native_calls(pe, funcs, cs, _switches, _references)
        if any(native.values()):
            spawn["native_calls"] = native
        exits = sorted(bogus_flow(pe, funcs, cs), key=lambda x: int(x["site"], 16))
        if exits:
            spawn["bogus_flow"] = exits
        # a trailing junk call matches both macros
        covered = {item["site"] for item in exits}
        updates = [
            item for item in seed_updates(pe, funcs, cs) if item["site"] not in covered
        ]
        if updates:
            spawn["seed_updates"] = updates
    tables = _tables(pe, funcs)
    if not tables:
        if include_cfg and include_spawn:
            lookups = recover_lookups(pe, funcs, [], _references, literals)
            if lookups:
                spawn["lookup_calls"] = lookups
        return {"tables": [], "functions": [], "decoy_programs": decoys, **spawn}
    refs = _references(pe.text, funcs, tables)
    # /O2 folds the table RVA into the displacement
    data = pe.text["data"]
    for table in tables:
        token = struct.pack("<I", table - pe.base)
        pos = data.find(token)
        while pos >= 0:
            for back in (4, 3):
                if pos < back:
                    continue
                addr = pe.text["va"] + pos - back
                insn = next(cs.disasm(data[pos - back : pos + 4], addr, count=1), None)
                if (
                    insn
                    and insn.size == back + 4
                    and insn.mnemonic in ("call", "mov")
                    and any(
                        op.type == CS_OP_MEM
                        and op.mem.scale == 8
                        and op.mem.disp == table - pe.base
                        for op in insn.operands
                    )
                ):
                    owner = funcs.owner(addr)
                    if owner is not None:
                        refs[owner].append((addr, table))
                    break
            pos = data.find(token, pos + 4)
    callers = _references(pe.text, funcs, refs, direct=True)
    switches_by_owner = {}
    roles = {}
    table_roles = {}
    for caller, sites in callers.items():
        for _, callee in sites:
            if caller == callee or caller not in refs or callee not in refs:
                continue
            same = {a for _, a in refs[caller]} & {a for _, a in refs[callee]}
            if not same:
                continue
            # look for the state switch to tell the dispatcher apart from its wrappers
            if caller not in switches_by_owner:
                switches_by_owner[caller] = _switches(pe, funcs, caller, cs)
            if any(
                len(sw["cases"]) == len(DISPATCH_STATES)
                for sw in switches_by_owner[caller]
            ):
                roles[callee] = "dispatch_table_initializer"
                roles[caller] = "dispatcher"
                for va in same:
                    table_roles[va] = "raw"
    for caller, sites in callers.items():
        if (
            caller not in roles
            and caller in refs
            and any(roles.get(callee) == "dispatcher" for _, callee in sites)
        ):
            roles[caller] = "hardened_dispatcher"
            for _, va in refs[caller]:
                if table_roles.get(va) != "raw":
                    table_roles[va] = "mutable"
    for caller, sites in callers.items():
        if caller not in roles and any(
            roles.get(t) == "hardened_dispatcher" for _, t in sites
        ):
            roles[caller] = "vm_caller"
    functions = []
    seed = common_seed(pe, funcs, next(iter(tables.values())))
    initializers = {}
    for address, role in roles.items():
        if role == "dispatch_table_initializer":
            table = _runtime_table(pe, funcs, address, cs)
            if table is not None:
                initializers[address] = table
    handler_tables = set(tables) | set(initializers.values())
    accessors = array_accessors(pe) if "vm_caller" in roles.values() else set()
    accesses = _references(pe.text, funcs, accessors, direct=True) if accessors else {}
    for va, role in sorted(roles.items()):
        switches = (
            (switches_by_owner.get(va) or _switches(pe, funcs, va, cs))
            if role in ("dispatcher", "vm_caller")
            else []
        )
        for s in switches:
            n = len(s["cases"])
            if role == "dispatcher" and n == len(DISPATCH_STATES):
                s["state_layout"] = "dispatch"
                s["state_names"] = list(DISPATCH_STATES)
            elif role == "vm_caller" and n in (14, 16):
                layout = "dcff" if n == 16 else "epd"
                if wrapper_line(pe, s, layout) is None:
                    continue
                s["candidate_state_layout"] = layout
                s["state_names"] = [
                    "init_selector",
                    *(f"case_{i}" for i in range(n - 6)),
                    "default",
                    "common_continue",
                    "exit_icff_loop",
                    "decoy_a",
                    "decoy_b",
                ]
        native = {}
        if role == "dispatcher":
            graph = NativeFlow(pe, funcs, va, switches, track_state=True)
            for sw in switches:
                if sw.get("state_layout") == "dispatch":
                    sw["transitions"] = graph.state_edges(sw)
            if include_cfg:
                native["native_cfg"] = graph.report()
                refs_by_call = pointer_accesses(
                    pe, graph, va, handler_tables, initializers
                )["handler_calls"]
                native["handler_calls"] = [
                    {"site": hex(site), "table": hex(table)}
                    for site, table in sorted(refs_by_call)
                ]
        elif include_cfg:
            graph = NativeFlow(pe, funcs, va, switches)
            native["native_cfg"] = graph.report()
        if role == "dispatch_table_initializer":
            runtime_table = initializers.get(va)
            if runtime_table is not None:
                native["runtime_table"] = hex(runtime_table)
        if role == "vm_caller":
            sites = [
                i
                for i, t in callers.get(va, ())
                if roles.get(t) == "hardened_dispatcher"
            ]
            body = wrapper_body(pe, funcs, va, switches, sites, seed, cs, include_cfg)
            if body is not None:
                if include_cfg and (include_spawn or literals):
                    annotate_indirect_calls(pe, body["normal_flow"])
                if include_cfg and include_spawn:
                    indexed_tables(pe, body["normal_flow"])
                native["native_body_candidate"] = body
            program = main_bytecode(
                pe, cs, accesses.get(va, ()), refs.get(va, ()),
                seed_va=seed if include_cfg else None,
            )
            if program:
                native["bytecode"] = program
                native["handler_calls"] = [
                    {"site": program["handler_call"], "table": program["mutable_table"]}
                ]
            if include_cfg:
                layouts = [
                    sw["candidate_state_layout"]
                    for sw in switches
                    if "candidate_state_layout" in sw
                ]
                for sw in switches:
                    if sw.get("candidate_state_layout"):
                        if program and body and sorted(layouts) == ["dcff", "epd"]:
                            sw["semantics"] = switch_semantics(pe, graph, sw, cs)
                        sw["case_routes"] = graph.case_routes(sw, switches, body)
        functions.append(
            {
                **native,
                "address": hex(va),
                "role": role,
                "switches": switches,
                "table_references": [
                    {"site": hex(i), "table": hex(t)} for i, t in refs.get(va, ())
                ],
                "calls": [
                    {"site": hex(i), "target": hex(t)}
                    for i, t in callers.get(va, ())
                    if t in roles
                ],
            }
        )
    result = {
        "tables": [
            {
                "address": hex(k),
                "role": table_roles.get(k, "unclassified"),
                "initial_slots": [
                    {"name": n, "address": hex(p)} for (n, _), p in zip(HANDLERS, slots)
                ],
            }
            for k, slots in sorted(tables.items())
        ],
        "functions": functions,
    }
    result["decoy_programs"] = decoys
    result.update(spawn)
    if include_cfg and include_spawn:
        lookups = recover_lookups(pe, funcs, functions, _references, literals)
        if lookups:
            result["lookup_calls"] = lookups
        for function in functions:
            if "native_body_candidate" not in function:
                continue
            flow = function["native_body_candidate"]["normal_flow"]
            targets = local_targets(pe, flow)
            direct = {
                hex(site) for site, item in targets.items() if item["kind"] != "vtable"
            }
            flow["unresolved_calls"] = [
                s for s in flow["unresolved_calls"] if s not in direct
            ]
            flow["unattributed_calls"] = [
                c["site"]
                for c in flow["calls"]
                if c["site"] in flow["unresolved_calls"]
                and not any(
                    k in c
                    for k in ("symbol_candidate", "indexed_table", "local_target")
                )
            ]
    if seed is not None:
        result["shared_seed_address"] = hex(seed)
    if include_cfg:
        handlers = {
            p: name
            for slots in tables.values()
            for (name, _), p in zip(HANDLERS, slots)
        }
        result["semantic_model"] = {
            "source": "x86byte/Obfusk8@4d81f1041e1a9d0ff1c224ba7cf2a1c7e890a48a",
            "word_bits": 32,
            "operators": "deobfusk8.vm.words",
            "runtime_key": "xor(add(dispatch_key ^ crc, (tsc ^ return_slot) & 65535), address & 65535)",
            "nop": "opaque ^= mask ^ low32(time)",
            "pred1": "False (stable global seed)",
            "pred2": "u32(x ^ (0x12345678 + counter + opaque)) != u32(0xdeadbeef + line) or (x & 15) == 0",
            "junk": "uint32 result per expanded operand, in source order",
        }
        result["handler_cfgs"] = {}
        for address in sorted(handlers):
            graph = NativeFlow(pe, funcs, address, _switches(pe, funcs, address, cs))
            access = pointer_accesses(pe, graph, address)
            result["handler_cfgs"][hex(address)] = {
                **graph.report(),
                "semantics": handler_semantics(
                    pe, funcs, address, handlers[address], seed, cs
                ),
                "vm_state_accesses": {
                    k: sorted(access[k]) for k in ("reads", "writes")
                },
            }
        roots = set(roles) | set(handlers)
        graphs = [f["native_cfg"] for f in functions] + list(
            result["handler_cfgs"].values()
        )
        for cfg in graphs:
            roots.update(
                int(c["operand"], 16)
                for c in cfg["calls"]
                if c["operand"].startswith("0x")
            )
        result["exception_regions"] = exception_regions(pe, funcs, roots, cs)
    return result
