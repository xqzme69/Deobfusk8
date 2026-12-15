from bisect import bisect_right
from collections import defaultdict, deque

from capstone import CS_ARCH_X86, CS_MODE_64, Cs


def _direct(operand):
    return int(operand, 16) if operand.startswith("0x") else None


def _constant_branch(insns):
    if len(insns) < 2:
        return None
    _, _, jump, _ = insns[-1]
    _, _, op, args = insns[-2]
    left, _, right = args.partition(", ")
    if op in ("test", "and", "or", "xor"):
        # AND, OR and XOR clear CF and OF regardless of the input
        if jump in ("jae", "jno"):
            return True
        if jump in ("jb", "jo"):
            return False
    zero = op in ("cmp", "sub", "xor") and left == right and bool(left)
    if op in ("test", "and") and right == "0":
        zero = True
    if op == "cmp" and right == "1" and len(insns) == 3:
        # /Od: OBF_OPAQUE_PREDICATE_TRUE_1 becomes xor reg,reg then cmp reg,1
        _, _, previous, operands = insns[0]
        if previous in ("xor", "sub") and operands == f"{left}, {left}":
            if jump in ("jne", "jb", "jbe", "jl", "jle", "js", "jno", "jp"):
                return True
            if jump in ("je", "jae", "ja", "jge", "jg", "jns", "jo", "jnp"):
                return False
    if op == "test" and len(insns) == 3:
        _, _, previous, operands = insns[0]
        if previous in ("xor", "sub") and operands == args and left == right:
            zero = True
        if previous in ("mov","movabs") and left == right:
            dst, _, value = operands.partition(", ")
            if dst == left and value == "0":
                zero = True
    if not zero:
        return None
    if jump in ("je", "jbe", "jae", "jge", "jle", "jns", "jno", "jp"):
        return True
    if jump in ("jne", "ja", "jb", "jl", "jg", "js", "jo", "jnp"):
        return False
    return None


class NativeFlow:
    def __init__(
        self,
        pe,
        ranges,
        entry,
        switches,
        *,
        start=None,
        stop=None,
        barrier=None,
        track_state=False,
        extra_entries=(),
    ):
        start = entry if start is None else start
        self.insns = {}
        self.unresolved = set()
        self.calls = {}
        self.blocks = {}
        self.successors = {}
        self.preds = defaultdict(set)
        self.returns = set()
        self.terminators = {}
        self.conditions = {}
        self.state_blocks = {}
        self.constant_branches = {}
        code = pe.text
        base = code["va"]
        low = max(base, min(lo for lo, _ in ranges.parts[entry]))
        high = min(base + len(code["data"]), max(hi for _, hi in ranges.parts[entry]))
        if stop is not None:
            low, high = max(low, start), min(high, stop)
        if not low <= start < high:
            self.unresolved.add(start)
            return
        # One byte per offset. An /O2 main alone can exceed 50 MB.
        sizes = bytearray(high - low)
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
        cases = {int(s["jump"], 16): [int(t, 16) for t in s["cases"]] for s in switches}
        table_ranges = sorted(
            (int(s["table"], 16), int(s["table"], 16) + 4 * len(s["cases"]))
            for s in switches
        )
        table_starts = [lo for lo, _ in table_ranges]
        roots = (start, *extra_entries)
        pending = deque(roots)
        leaders = set(roots)
        transfers = {}
        while pending:
            pc = pending.popleft()
            if not low <= pc < high or sizes[pc - low] or ranges.owner(pc) != entry:
                continue
            if pc == barrier:
                continue
            pos = bisect_right(table_starts, pc)
            if pos and pc < table_ranges[pos - 1][1]:
                self.unresolved.add(pc)
                continue
            end = min(high, ranges.end(pc))
            if barrier is not None and pc < barrier:
                end = min(end, barrier)
            if pos < len(table_ranges):
                end = min(end, table_starts[pos])
            while pc < end:
                chunk = code["data"][pc - base : min(pc + 512, end) - base]
                original = pc
                finished = False
                for a, size, op, args in cs.disasm_lite(chunk, pc):
                    if sizes[a - low]:
                        leaders.add(a)
                        finished = True
                        break
                    sizes[a - low] = size
                    if track_state:
                        self.insns[a] = op, args
                    pc = a + size
                    if op.startswith("ret") or op in {"ud2", "int3"}:
                        transfers[a] = []
                        if op.startswith("ret"):
                            self.returns.add(a)
                    elif op.startswith("j") or op.startswith("loop"):
                        dst = _direct(args)
                        targets = [dst] if dst is not None else cases.get(a, [])
                        if not targets:
                            self.unresolved.add(a)
                        if op != "jmp":
                            targets = targets + [pc]
                        transfers[a] = list(dict.fromkeys(targets))
                        leaders.update(transfers[a])
                        pending.extend(transfers[a])
                    elif op == "call":
                        self.calls[a] = args
                    if a in transfers:
                        finished = True
                        break
                if finished:
                    break
                if pc == original:
                    self.unresolved.add(pc)
                    break
                if pc == end and pc < high and ranges.owner(pc) == entry:
                    leaders.add(pc)
                    pending.append(pc)

        for leader in sorted(leaders):
            if not low <= leader < high or not sizes[leader - low]:
                continue
            pc = leader
            addresses = []
            prev = prev2 = leader
            while True:
                if track_state:
                    addresses.append(pc)
                after = pc + sizes[pc - low]
                if (
                    pc in transfers
                    or after in leaders
                    or after >= high
                    or not sizes[after - low]
                ):
                    break
                prev2, prev, pc = prev, pc, after
            self.blocks[leader] = pc
            if track_state:
                self.state_blocks[leader] = addresses
            self.successors[leader] = transfers.get(pc, [after])
            if pc in transfers:
                instruction = next(
                    cs.disasm_lite(code["data"][pc - base : after - base], pc)
                )
                self.terminators[leader] = " ".join(instruction[2:]).rstrip()
            if len(self.successors[leader]) == 2:
                tail = list(
                    cs.disasm_lite(code["data"][prev2 - base : after - base], prev2)
                )
                if len(tail) >= 2 and tail[-2][2] in ("cmp", "test"):
                    self.conditions[leader] = " ".join(tail[-2][2:])
                taken = _constant_branch(tail)
                if taken is not None:
                    dest = self.successors[leader][0 if taken else 1]
                    self.successors[leader] = [dest]
                    self.constant_branches[pc] = dest

        reachable = set()
        todo = list(roots)
        while todo:
            block = todo.pop()
            if block in reachable or block not in self.blocks:
                continue
            reachable.add(block)
            for dest in self.successors[block]:
                self.preds[dest].add(block)
                todo.append(dest)
        dead = set(self.blocks) - reachable
        if dead:
            self.returns.difference_update(self.blocks[b] for b in dead)
            for block in dead:
                del self.blocks[block], self.successors[block]
                self.state_blocks.pop(block, None)
                self.conditions.pop(block,None)
                self.terminators.pop(block,None)
            live = sorted(self.blocks)

            def kept(site):
                i = bisect_right(live, site) - 1
                return i >= 0 and site <= self.blocks[live[i]]

            self.calls = {a: v for a, v in self.calls.items() if kept(a)}
            self.constant_branches = {
                a: v for a, v in self.constant_branches.items() if kept(a)
            }
            self.unresolved = {a for a in self.unresolved if kept(a) or a in self.preds}

    def report(self):
        return {
            "blocks": [
                {
                    "start": hex(a),
                    "last": hex(last),
                    "successors": [hex(t) for t in self.successors[a]],
                    **(
                        {"terminator": self.terminators[a]}
                        if a in self.terminators
                        else {}
                    ),
                    **(
                        {"condition": self.conditions[a]}
                        if a in self.conditions
                        else {}
                    ),
                }
                for a, last in self.blocks.items()
            ],
            "constant_branches": [
                {"site": hex(a), "target": hex(v)}
                for a, v in sorted(self.constant_branches.items())
            ],
            "unresolved_transfers": [hex(a) for a in sorted(self.unresolved)],
            "calls": [
                {"site": hex(a), "operand": op} for a, op in sorted(self.calls.items())
            ],
        }

    def case_routes(self, switch, switches, body):
        jumps = {int(s["jump"], 16): s["jump"] for s in switches}
        points = {
            a: ("dispatch", jumps[last])
            for a, last in self.blocks.items()
            if last in jumps
        }
        if body:
            va = int(body["start"], 16)
            for a, last in self.blocks.items():
                if a <= va <= last:
                    points[a] = ("body_candidate", hex(va))
                    break
        rows = []
        for target in switch["cases"]:
            pending = [int(target, 16)]
            seen = set()
            exits = set()
            while pending:
                node = pending.pop()
                if node in seen:
                    continue
                seen.add(node)
                if node in points:
                    exits.add(points[node])
                elif node not in self.blocks:
                    exits.add(("outside_graph", hex(node)))
                elif self.successors[node]:
                    pending.extend(self.successors[node])
                else:
                    last = self.blocks[node]
                    kind = (
                        "return"
                        if last in self.returns
                        else ("unresolved" if last in self.unresolved else "trap")
                    )
                    exits.add((kind, hex(last)))
            rows.append([{"kind": k, "address": a} for k, a in sorted(exits)])
        return rows

    def state_edges(self, switch):
        guard, selector = int(switch["compare"], 16), switch["selector"]
        head = next((s for s, b in self.state_blocks.items() if guard in b), None)
        if head is None:
            return []
        rows = []
        for state, target in enumerate(switch["cases"]):
            start = int(target, 16)
            seen = set()
            pending = [start]
            while pending:
                node = pending.pop()
                if node in seen or node == head or node not in self.blocks:
                    continue
                seen.add(node)
                pending.extend(self.successors[node])
            ends = self.preds[head] & seen
            values = set()
            unknown = start not in self.blocks or any(
                self.blocks[n] in self.unresolved for n in seen
            )
            if ends:
                queue = [(head, self.state_blocks[head].index(guard), selector)]
                visited = set()
                while queue:
                    node, limit, var = queue.pop()
                    if (node, limit, var) in visited:
                        continue
                    visited.add((node, limit, var))
                    found = False
                    for a in reversed(self.state_blocks[node][:limit]):
                        op, args = self.insns[a]
                        dst, _, src = args.partition(", ")
                        if op == "call" and var in (
                            "eax",
                            "ecx",
                            "edx",
                            "r8d",
                            "r9d",
                            "r10d",
                            "r11d",
                        ):
                            unknown = found = True
                            break
                        if dst != var or op in ("cmp", "test", "push"):
                            continue
                        if op == "mov":
                            try:
                                values.add(int(src, 0))
                            except ValueError:
                                var = src
                                continue
                        elif op == "xor" and dst == src:
                            values.add(0)
                        else:
                            unknown = True
                        found = True
                        break
                    if not found:
                        parents = self.preds[node] & seen
                        if node == start or not parents:
                            unknown = True
                        if node != start:
                            queue.extend(
                                (n, len(self.state_blocks[n]), var) for n in parents
                            )
            rows.append(
                {
                    "state": state,
                    "possible_next": sorted(
                        v for v in values if 0 <= v < len(switch["cases"])
                    ),
                    "unresolved_value": unknown
                    or any(v >= len(switch["cases"]) or v < 0 for v in values),
                    "has_static_return_path": any(
                        self.blocks[n] in self.returns for n in seen
                    ),
                }
            )
        return rows
