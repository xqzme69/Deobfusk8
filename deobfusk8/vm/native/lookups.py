import re
from bisect import bisect_right
from collections import defaultdict

from iced_x86 import (
    Code,
    Decoder,
    FlowControl,
    MemorySizeExt,
    Mnemonic,
    OpKind,
    Register,
    RegisterExt,
)

from ..flow import NativeFlow
from ..peb import annotate_indirect_calls


class _Paths:
    def __init__(self, pe, flow):
        self.pe = pe
        self.blocks = {int(b["start"], 16): b for b in flow["blocks"]}
        self.starts = sorted(self.blocks)

    def block(self, site):
        i = bisect_right(self.starts, site) - 1
        if i >= 0 and site <= int(self.blocks[self.starts[i]]["last"], 16):
            return self.starts[i]

    def next_sites(self, site, stops):
        # Follow the edges. MSVC sometimes puts the cold block before the lookup.
        pending = [(self.block(site), site + 1)]
        seen = set()
        stops = sorted(stops)
        while pending:
            start, pos = pending.pop()
            if start not in self.blocks or (start, pos) in seen:
                continue
            seen.add((start, pos))
            b = self.blocks[start]
            i = bisect_right(stops, pos - 1)
            if i < len(stops) and stops[i] <= int(b["last"], 16):
                yield stops[i]
                continue
            pending.extend((int(t, 16), int(t, 16)) for t in b["successors"])

    def before(self, site):
        start = self.block(site)
        if start is None:
            return []
        return list(Decoder(64, self.pe.read_va(start, site - start) or b"", ip=start))


def _allocation(paths, site):
    args = {}
    for ins in paths.before(site)[-10:]:
        if (
            ins.code == Code.MOV_RM32_IMM32
            and ins.memory_base == Register.RSP
            and ins.memory_index == Register.NONE
        ):
            args[ins.memory_displacement] = ins.immediate32
    if args.get(0x28) == 0x40:
        return args.get(0x20)


def _gate(paths, site):
    code = paths.before(site)
    return any(
        i.mnemonic in (Mnemonic.MOV, Mnemonic.MOVQ)
        and i.memory_base == Register.RSP
        and i.op0_kind == OpKind.MEMORY
        and i.memory_displacement == 0x20
        for i in code[-24:]
    )


def _guarded(paths, site, operand):
    if not operand.isidentifier() or _allocation(paths, site) or _gate(paths, site):
        return False
    start = paths.block(site)
    for ins in paths.before(site):
        if ins.mnemonic == Mnemonic.CALL:
            return False
        if ins.op0_kind == OpKind.REGISTER and ins.mnemonic not in (
            Mnemonic.TEST,
            Mnemonic.CMP,
        ):
            if RegisterExt.full_register(ins.op0_register) == getattr(
                Register, operand.upper(), None
            ):
                return False
    return any(
        b.get("condition") == f"test {operand}, {operand}"
        and hex(start) in b["successors"]
        for b in paths.blocks.values()
    )


def _pointer_slot(ins):
    if (
        ins.memory_base in (Register.RSP, Register.RBP)
        and ins.memory_index == Register.NONE
    ):
        return ins.memory_base, ins.memory_displacement


def _outlined(paths, module_hash, site):
    # /Od: EDX = hash, R8D = depth (0), up to two spills
    if not 0 < site - module_hash <= 2048:
        return False
    data = paths.pe.read_va(module_hash, site - module_hash + 15)
    code = list(Decoder(64, data or b"", ip=module_hash))
    calls = [i for i, x in enumerate(code) if x.code == Code.CALL_REL32_64]
    if len(calls) < 3 or calls[0] != 0:
        return False
    lo, hi = calls[1:3]
    if not any(
        x.mnemonic == Mnemonic.XOR and x.op0_register == x.op1_register == Register.R8D
        for x in code[lo + 1 : hi]
    ):
        return False
    pending = [(code[hi].next_ip, frozenset(), True)]
    seen = set()
    by_ip = {ins.ip: ins for ins in code}
    while pending and len(seen) < 4096:
        ip, slots, live = pending.pop()
        if (ip, slots, live) in seen or ip not in by_ip:
            continue
        seen.add((ip, slots, live))
        ins = by_ip[ip]
        slot = _pointer_slot(ins)
        if ip == site:
            if ins.op0_kind == OpKind.MEMORY and slot in slots:
                return True
            continue
        if (
            ins.op0_kind == OpKind.MEMORY
            and slot
            and ins.mnemonic not in (Mnemonic.CMP, Mnemonic.TEST)
        ):
            base, offset = slot
            size = MemorySizeExt.size(ins.memory_size)
            slots = frozenset(
                (b, d)
                for b, d in slots
                if b != base or offset >= d + 8 or offset + size <= d
            )
            if (
                live
                and ins.code == Code.MOV_RM64_R64
                and ins.op1_register == Register.RAX
            ):
                slots = slots | {slot}
        if ins.mnemonic == Mnemonic.CALL or (
            ins.op0_kind == OpKind.REGISTER
            and RegisterExt.full_register(ins.op0_register) == Register.RAX
            and ins.mnemonic not in (Mnemonic.CMP, Mnemonic.TEST)
        ):
            live = ins.code == Code.MOV_R64_RM64 and slot in slots
        if ins.flow_control in (
            FlowControl.CONDITIONAL_BRANCH,
            FlowControl.UNCONDITIONAL_BRANCH,
        ):
            pending.append((ins.near_branch_target, slots, live))
        if ins.flow_control in (
            FlowControl.NEXT,
            FlowControl.CALL,
            FlowControl.CONDITIONAL_BRANCH,
        ):
            pending.append((ins.next_ip, slots, live))
    return False


def _hash_pairs(literals, direct):
    sites = sorted(direct)
    ordered = sorted(literals)
    for api, dll in zip(ordered, ordered[1:]):
        if not literals[dll].lower().endswith(".dll"):
            continue
        if not re.fullmatch(r"[a-zA-Z_]\w*", literals[api]):
            continue
        i, j = bisect_right(sites, api), bisect_right(sites, dll)
        count = j - i - 1
        if count not in (1, 2) or j + count > len(sites):
            continue
        if dll - api > 512 or sites[j + count - 1] - dll > 256:
            continue
        if [direct[x] for x in sites[i : i + count]] == [
            direct[x] for x in sites[j : j + count]
        ]:
            yield api, dll, sites[j + count - 1]


def _attribute(pe, flow, wrappers):
    paths = _Paths(pe, flow)
    direct = {
        int(c["site"], 16): int(c["operand"], 16)
        for c in flow["calls"]
        if c["operand"].startswith("0x")
    }
    literals = {s: wrappers[t] for s, t in direct.items() if t in wrappers}
    calls = {
        int(c["site"], 16): c
        for c in flow["calls"]
        if int(c["site"], 16) not in direct and "import" not in c
    }
    for call in calls.values():
        call.pop("symbol_candidate", None)
    if not calls or not literals:
        flow["unattributed_calls"] = [hex(s) for s in sorted(calls)]
        return []
    found = {}

    def record(site, kind, name, evidence, module="ntdll.dll"):
        found[site] = {
            "kind": kind,
            "module": module,
            "name": name,
            "literal_sites": [hex(x) for x in evidence],
        }

    # The first lookup uses a predicate. A single matching name isn't enough.
    events = calls.keys() | literals.keys()
    bootstrap = {
        a
        for a, name in literals.items()
        if name in ("ZwAllocateVirtualMemory", "ZwQueryInformationProcess")
    }
    for a, name in literals.items():
        if name != "ZwAllocateVirtualMemory":
            continue
        for q in paths.next_sites(a, events):
            if literals.get(q) != "ZwQueryInformationProcess" or not 0 < q - a < 0x4000:
                continue
            allocs = {
                s
                for s in paths.next_sites(q, bootstrap | calls.keys())
                if s in calls
                and not any(q < x < s for x in bootstrap)
                and 0 < s - q < 0x4000
                and _allocation(paths, s) == 0x1000
            }
            if len(allocs) != 1:
                continue
            alloc = allocs.pop()
            queries = {
                s
                for s in paths.next_sites(alloc, calls)
                if 0 < s - alloc < 0x400
                and (
                    "GetPEB_ViaSyscall" in calls[s].get("inside_helpers", ())
                    or any(
                        i.code == Code.MOV_R32_IMM32
                        and i.op0_register == Register.R9D
                        and i.immediate32 == 0x30
                        for i in paths.before(s)
                    )
                )
            }
            if len(queries) != 1:
                continue
            query = queries.pop()
            record(alloc, "GetPEB_ViaSyscall", "NtAllocateVirtualMemory", (a, q))
            record(query, "GetPEB_ViaSyscall", literals[q], (a, q))

    # forwarded exports have two paths to LoadLibraryA
    loaders = [s for s, name in literals.items() if name == "LoadLibraryA"]
    for first, second in zip(loaders, loaders[1:]):
        if second - first > 512:
            continue
        sites = set(paths.next_sites(first, calls)) & set(
            paths.next_sites(second, calls)
        )
        for site in sites:
            if site not in found and 0 < site - second < 2048:
                record(
                    site,
                    "GetProcAddressH",
                    literals[first],
                    (first, second),
                    "kernel32.dll",
                )

    remaining = calls.keys() - found.keys()
    pairs = list(_hash_pairs(literals, direct))
    roots = {api for api, _, _ in pairs}
    names = {
        s
        for s, name in literals.items()
        if re.fullmatch(r"(?:Nt|Zw)[A-Z]\w+", name)
        and name
        not in (
            "ZwAllocateVirtualMemory",
            "ZwQueryInformationProcess",
            "NtAllocateVirtualMemory",
        )
    }
    barriers = remaining | roots | names
    for a, name in literals.items():
        if name != "NtAllocateVirtualMemory":
            continue
        for site in paths.next_sites(a, barriers):
            if site in remaining and _allocation(paths, site) == 0x3000:
                record(site, "K8_SYSCALL.setup", name, (a,))
    setup = {s for s in remaining if s in found}
    barriers -= setup
    candidates = defaultdict(list)
    for root in sorted(names):
        following = set(paths.next_sites(root, events))
        if not any(literals.get(s, "").lower() == "ntdll.dll" for s in following):
            continue
        reached = set(paths.next_sites(root, barriers | setup))
        for site in reached & remaining - setup:
            if any(
                a < site and site in paths.next_sites(a, barriers)
                for a in reached & setup
            ) and _gate(paths, site):
                candidates[site].append(
                    ("K8_SYSCALL", literals[root], (root,), "ntdll.dll")
                )
    for api, dll, hashed in pairs:
        if dll not in paths.next_sites(api, events):
            continue
        sites = set(paths.next_sites(hashed, (remaining - setup) | (roots - names)))
        sites.update(paths.next_sites(hashed, remaining))
        for site in sites:
            if site not in remaining or site in setup:
                continue
            if (
                any(
                    hashed < int(r, 16)
                    and not any(hashed < x < int(r, 16) for x in roots)
                    for r in calls[site].get("resolver_candidates", ())
                )
                or _outlined(paths, hashed, site)
                or (
                    any(
                        hashed < a < site
                        for a in found
                        if found[a]["kind"] == "GetProcAddressH"
                        and not any(hashed < x < a for x in roots)
                    )
                    and _guarded(paths, site, calls[site]["operand"])
                )
            ):
                candidates[site].append(
                    ("STEALTH_API_OBFSTR", literals[api], (api, dll), literals[dll])
                )
    for site, options in candidates.items():
        if len(options) == 1:
            record(site, *options[0])
    for site, target in found.items():
        calls[site]["symbol_candidate"] = target
    flow["unattributed_calls"] = [hex(s) for s in sorted(calls.keys() - found.keys())]
    return [dict(site=hex(s), **found[s]) for s in sorted(found)]


def recover_lookups(pe, funcs, functions, references, results):
    if results is None:
        from ...extract.analyzer import FastUniversalAnalyzer
        from ...extract.keyed import recover_wrappers

        results, _, _ = recover_wrappers(FastUniversalAnalyzer(pe))
    grouped = defaultdict(set)
    for r in results:
        if r.text and r.source == "aes_decrypt:k8_kse":
            grouped[funcs.owner(int(r.call_addr, 16))].add(r.text)
    wrappers = {
        a: next(iter(names)) for a, names in grouped.items() if a and len(names) == 1
    }
    if not any(
        s.lower().endswith(".dll") or s == "ZwQueryInformationProcess"
        for s in wrappers.values()
    ):
        return []
    bodies = {
        int(f["address"], 16): f["native_body_candidate"]["normal_flow"]
        for f in functions
        if "native_body_candidate" in f
    }
    records = []
    for owner, refs in references(pe.text, funcs, wrappers, direct=True).items():
        if len(refs) < 2:
            continue
        flow = bodies.get(owner)
        if flow is None:
            if not any(
                wrappers[t].lower().endswith(".dll")
                or wrappers[t] == "ZwQueryInformationProcess"
                for _, t in refs
            ):
                continue
            flow = NativeFlow(pe, funcs, owner, []).report()
            annotate_indirect_calls(pe, flow)
        for item in _attribute(pe, flow, wrappers):
            records.append(dict(function=hex(owner), **item))
    return records
