import re
import struct
from collections import deque

from capstone import CS_AC_WRITE, CS_OP_IMM, CS_OP_MEM, CS_OP_REG
from iced_x86 import BlockEncoder, Code, Decoder, Instruction

from ..flow import NativeFlow
from ..state import _address, _full, _instruction, _load
from .inline import recover_fields
from .spawn import _branch, _direct, _end, _frame_base, _frame_slot, _rip

_PAIR = re.compile(
    rb"[\x48-\x4f][\x31\x33].{1,5}[\x48-\x4f]\x89.{1,6}"
    rb"[\x48-\x4f]\x8b.{1,6}[\x48-\x4f][\x31\x33]",
    re.DOTALL,
)
_STD = re.compile(rb"\x48\x8b\x01\xff\x50\x10|\x25\xff\xff\x00\x00")
_STD_TYPE = re.compile(rb"\.\?AV\?\$_Func_impl_no_alloc@[^\0]{0,512}@@X\$\$V@std@@\0")
_VIA = re.compile(
    rb"[\x48-\x4f][\x31\x33][\xc0-\xff].{0,6}[\x48-\x4f]\x89."
    rb".{18,112}?[\x48-\x4f][\x31\x33][\xc0-\xff].{0,12}?[\x48-\x4f]\x89",
    re.S,
)
_ARGUMENTS = {"rcx", "rdx", "r8", "r9"}
_LEA = re.compile(rb"[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")


def _possible_pair(data, start, end):
    # A spawner loads the target too. Look for the key's non-RIP LEA first.
    for match in _PAIR.finditer(data, start, end):
        prefix = data[max(start, match.start() - 13 * 15) : match.start()]
        if any(
            modrm[0] & 0xC7 != 5
            for modrm in re.findall(rb"[\x48-\x4f]\x8d(.)", prefix, re.S)
        ):
            return True
    return False


def _reg(ins, op):
    return _full(ins.reg_name(op.reg)) if op.type == CS_OP_REG else None


def _load_slot(ins):
    if ins.mnemonic == "mov" and ins.operands[0].type == CS_OP_REG:
        return _frame_slot(ins.operands[1])
    return None


def _xor_pair(code):
    a, x, s, b, y, t = code
    slot = _load_slot(a)
    if not slot or slot != _load_slot(b):
        return None
    key = None
    for load, xor, spill in ((a, x, s), (b, y, t)):
        if xor.mnemonic != "xor" or spill.mnemonic != "mov":
            return None
        out, arg = xor.operands
        reg = _reg(load, load.operands[0])
        if (
            _reg(xor, out) != reg
            or out.size != 8
            or _frame_slot(spill.operands[0]) != slot
            or _reg(spill, spill.operands[1]) != reg
        ):
            return None
        if arg.type == CS_OP_REG and _reg(xor, arg) != reg:
            signature = ("reg", _reg(xor, arg))
        elif (
            (loc := _frame_slot(arg))
            and loc[0] == slot[0]
            and abs(loc[1] - slot[1]) >= 8
        ):
            signature = ("stack", loc)
        else:
            return None
        if key is not None and key != signature:
            return None
        key = signature
    if key == ("reg", _reg(a, a.operands[0])):
        return None
    return slot


def _key_pattern(prefix, aliases):
    # K8_INDIRECT_CALL: volatile DWORD, site counter and return slot address
    return (
        any(
            ins.mnemonic == "mov"
            and ins.operands[-1].size == 4
            and _rip(ins, ins.operands[-1]) is not None
            for ins in prefix
        )
        and any(
            ins.mnemonic == "lea"
            and _address(ins, ins.operands[-1], aliases) == ("stack", 0)
            for ins in prefix
        )
        and any(
            ins.mnemonic == "xor" and ins.operands[-1].type == CS_OP_IMM
            for ins in prefix
        )
        and any(
            ins.mnemonic == "xor" and ins.operands[-1].type == CS_OP_REG
            for ins in prefix
        )
    )


def _live_first_register(first, last, suffix):
    reg = _reg(first, first.operands[0])
    if reg == _reg(last, last.operands[0]):
        return False
    for ins in suffix:
        reads, writes = ins.regs_access()
        if reg in {_full(ins.reg_name(r)) for r in reads}:
            return True
        if any(
            op.type == CS_OP_REG
            and op.size >= 4
            and op.access & CS_AC_WRITE
            and _reg(ins, op) == reg
            for op in ins.operands
        ):
            return False
        if reg in {_full(ins.reg_name(r)) for r in writes}:
            break
    return reg in _ARGUMENTS


def _direct_after_pair(pair, suffix, target):
    start = pair[4].address
    end = _end(suffix[-1])
    ins = [Decoder(64, x.bytes, ip=x.address).decode() for x in (pair[5], *suffix[:-1])]
    ins.append(Instruction.create_branch(Code.CALL_REL32_64, target))
    for address in range(start, start + pair[4].size + 1):
        encoder = BlockEncoder(64)
        encoder.add_many(ins)
        data = encoder.encode(address)
        if address + len(data) == end:
            return start, b"\x90" * (address - start) + data
    return None


def _indirect_calls(owner, code, initial, is_code, advance):
    aliases = initial.copy()
    for i, ins in enumerate(code):
        if i >= 4 and i + 6 < len(code) and _xor_pair(code[i : i + 6]):
            pair = code[i : i + 6]
            prefix = code[max(0, i - 12) : i]
            slot = _address(ins, ins.operands[1], aliases)
            if slot and slot[0] == "stack" and _key_pattern(prefix, aliases):
                suffix = []
                original = aliases.copy()
                for tail in code[i + 6 : i + 28]:
                    suffix.append(tail)
                    if tail.mnemonic == "call":
                        break
                    if tail.mnemonic not in ("mov", "lea", "xor", "add", "sub", "nop"):
                        break
                call = suffix[-1]
                if (
                    call.mnemonic == "call"
                    and _direct(call) is None
                    and not _live_first_register(pair[0], pair[3], suffix)
                ):
                    # same slot under two names, so the XORs still cancel
                    marker = ("target", slot[1])
                    origin = original.get(slot[1])
                    original[slot[1]] = marker
                    for step in (pair[0], pair[2], pair[3], pair[5], *suffix[:-1]):
                        advance(step, original)
                    if _load(call, call.operands[0], original, ()) == marker:
                        target = None
                        if origin and origin[0] == "image" and is_code(origin[1]):
                            target = origin[1]
                        choices = {}
                        if origin and origin[0] == "choices" and len(origin) == 3:
                            choices["target_candidates"] = [hex(x) for x in origin[2]]
                        edits = [
                            (x.address, b"\x90" * x.size) for x in (pair[1], pair[4])
                        ]
                        direct = (
                            _direct_after_pair(pair, suffix, target) if target else None
                        )
                        if direct:
                            edits[-1] = direct
                        yield (
                            {
                                "function": hex(owner),
                                "site": hex(call.address),
                                "target": hex(target) if target else None,
                                "direct": direct is not None,
                                **choices,
                                "xor_sites": [
                                    hex(x.address) for x in (pair[1], pair[4])
                                ],
                            },
                            edits,
                        )
        advance(ins, aliases)


def _code_at(pe, ranges, cs, address, limit=180):
    size = ranges.end(address) - address if ranges.owner(address) == address else limit
    return list(cs.disasm(pe.read_va(address, min(size, limit)) or b"", address))


def _vcall(ins, offset):
    if ins.mnemonic != "call" or ins.operands[0].type != CS_OP_MEM:
        return None
    mem = ins.operands[0].mem
    if mem.index or mem.segment or not mem.base or mem.disp != offset:
        return None
    return ins.reg_name(mem.base)


def _std_invoker(pe, is_code, table):
    raw = pe.read_va(table - 8, 48) or b""
    if len(raw) != 48 or table % 8:
        return None
    rtti, *methods = struct.unpack("<6Q", raw)
    if not all(is_code(entry) for entry in methods):
        return None
    locator = pe.read_va(rtti, 24) or b""
    if len(locator) != 24:
        return None
    signature, offset, _, typed, _, self_rva = struct.unpack("<6I", locator)
    if signature != 1 or offset != 0 or pe.base + self_rva != rtti:
        return None
    name = pe.read_c_string(pe.base + typed + 16, 512)
    if name.startswith(b".?AV?$_Func_impl_no_alloc@") and name.endswith(
        b"@@X$$V@std@@"
    ):
        return methods[2]
    return None


def _imm(ins, value):
    return bool(
        ins.operands
        and ins.operands[-1].type == CS_OP_IMM
        and ins.operands[-1].imm == value
    )


def _std_constructor(pe, ranges, cs, is_code, address):
    def call(code):
        return [d for ins in code if ins.mnemonic == "call" and (d := _direct(ins))]

    def instructions(a):
        return _code_at(pe, ranges, cs, a)

    calls = call(instructions(address))
    if len(calls) != 3:
        return None
    reset = call(instructions(calls[-1]))
    if len(reset) != 5:
        return None
    test, placement, _, impl, setter = reset
    check = instructions(test)[:3]
    alloc = instructions(placement)[:4]
    write = instructions(setter)[:7]
    if (
        [ins.mnemonic for ins in check] != ["mov", "mov", "ret"]
        or check[1].op_str != "al, 1"
        or [ins.mnemonic for ins in alloc] != ["mov", "mov", "mov", "ret"]
        or [ins.op_str for ins in alloc[:3]]
        != [
            "qword ptr [rsp + 0x10], rdx",
            "qword ptr [rsp + 8], rcx",
            "rax, qword ptr [rsp + 0x10]",
        ]
        or len(write) != 7
        or not _imm(write[2], 8)
        or not _imm(write[3], 7)
        or write[5].op_str != "rdx, qword ptr [rsp + 0x10]"
        or write[6].op_str != "qword ptr [rcx + rax], rdx"
    ):
        return None
    body = instructions(impl)
    for load, store in zip(body, body[1:]):
        if (
            load.mnemonic == "lea"
            and load.operands[0].type == CS_OP_REG
            and (table := _rip(load, load.operands[1])) is not None
            and store.mnemonic == "mov"
            and store.operands[0].type == CS_OP_MEM
            and store.operands[0].mem.disp == 0
            and _reg(store, store.operands[1]) == _reg(load, load.operands[0])
            and _std_invoker(pe, is_code, table)
        ):
            return table
    return None


def _std_sites(pe, owner, code, initial, preds, is_code, invoker, advance):
    aliases = initial.copy()
    prefix = list(preds[-100:])
    for i, ins in enumerate(code):
        if ins.mnemonic == "call":
            this = aliases.get("rcx")
            table = aliases.get(this[1]) if this and this[0] == "stack" else None
            if (
                table
                and table[0] == "image"
                and aliases.get(this[1] + 0x38) == this
                and (target := _std_invoker(pe, is_code, table[1])) is not None
            ):
                history = (*prefix, *code[max(0, i - 95) : i])
                if any(
                    (x.mnemonic == "and" and _imm(x, 0xFFFF))
                    or (x.mnemonic == "movzx" and x.operands[1].size == 2)
                    for x in history
                ):
                    if (
                        _vcall(ins, 0x10) == "rax"
                        and i
                        and code[i - 1].op_str == "rax, qword ptr [rcx]"
                    ):
                        start = code[i - 1].address
                    elif (callee := _direct(ins)) is not None and invoker(callee):
                        start = ins.address
                    else:
                        advance(ins, aliases)
                        continue
                    address = _end(ins) - 5
                    yield (
                        {
                            "function": hex(owner),
                            "site": hex(ins.address),
                            "target": hex(target),
                        },
                        [
                            (
                                start,
                                b"\x90" * (address - start)
                                + _branch(address, target, 0xE8),
                            )
                        ],
                    )
        advance(ins, aliases)


def _entries(graph, decode, owner, advance, frame=None):
    initial = {owner: {"rsp": ("stack", 0)}}
    if frame is not None:
        initial[owner]["rbp"] = "stack", frame
    pending = deque([owner])
    while pending:
        block = pending.popleft()
        if block not in graph.blocks:
            continue
        outgoing = initial[block].copy()
        for ins in decode(block):
            advance(ins, outgoing)
        for target in graph.successors[block]:
            if target not in graph.blocks:
                continue
            old = initial.get(target)
            joined = (
                outgoing.copy()
                if old is None
                else {k: v for k, v in old.items() if outgoing.get(k) == v}
            )
            if joined != old:
                initial[target] = joined
                pending.append(target)
    return initial


def _mask_value(ins, aliases):
    # OBF_CALL_VIA_OBF_PTR saves its mask across time()
    if len(ins.operands) != 2:
        return None
    dst, src = ins.operands
    if dst.type != CS_OP_REG or src.size != dst.size:
        return None
    reg = _reg(ins, dst)
    if dst.size == 4:
        if ins.mnemonic == "xor":
            return reg, ("key", ins.address)
        if ins.mnemonic == "mov":
            if src.type == CS_OP_REG:
                token = aliases.get(_reg(ins, src))
                if token and token[0] == "key":
                    return reg, token
            elif src.type == CS_OP_MEM:
                slot = _address(ins, src, aliases)
                if slot and slot[0] == "stack":
                    return reg, ("key", slot[1], "spill")
    if dst.size == 8 and ins.mnemonic == "xor" and src.type == CS_OP_REG:
        a, b = aliases.get(reg), aliases.get(_reg(ins, src))
        if not a or not b:
            return None
        if a[0] == "key":
            a, b = b, a
        if b[0] != "key":
            return None
        if a[0] == "image":
            return reg, ("masked", a[1], b, ins.address)
        if a[0] == "masked" and len(a) == 4 and a[2] == b:
            return reg, ("decoded", a[1], a[3], ins.address)
    return None


def _via_sites(owner, code, initial, is_code, advance, indexed, calls):
    aliases = initial.copy()
    for i, ins in enumerate(code):
        if ins.mnemonic == "call" and _direct(ins) is None:
            ptr = _load(ins, ins.operands[0], aliases, ())
            if ptr and ptr[0] == "decoded" and len(ptr) == 4 and is_code(ptr[1]):
                _, target, first, second = ptr
                if (
                    sum(first - 2048 < pc < first for pc in indexed) >= 10
                    and sum(first < pc < second for pc in calls) == 1
                ):
                    start = _end(ins) - 5
                    patch = None
                    if start >= ins.address:
                        patch = (
                            ins.address,
                            b"\x90" * (start - ins.address)
                            + _branch(start, target, 0xE8),
                        )
                    elif ins.operands[0].type == CS_OP_REG:
                        reg = ins.operands[0].reg
                        for j in range(i - 1, max(-1, i - 6), -1):
                            prev = code[j]
                            if (
                                prev.mnemonic != "mov"
                                or prev.operands[0].type != CS_OP_REG
                            ):
                                break
                            if prev.operands[0].reg == reg and _load_slot(prev):
                                args = b"".join(bytes(x.bytes) for x in code[j + 1 : i])
                                if prev.address + len(args) <= start:
                                    patch = (
                                        prev.address,
                                        args.ljust(start - prev.address, b"\x90")
                                        + _branch(start, target, 0xE8),
                                    )
                                break
                            if not _argument_load(prev, reg):
                                break
                    if patch:
                        yield (
                            {
                                "function": hex(owner),
                                "site": hex(ins.address),
                                "target": hex(target),
                                "xor_sites": [hex(first), hex(second)],
                            },
                            [patch],
                        )
        advance(ins, aliases)


def _argument_load(ins, reg):
    dst, src = ins.operands
    return (
        dst.size >= 4
        and _reg(ins, dst) in _ARGUMENTS
        and _reg(ins, dst) != _full(ins.reg_name(reg))
        and src.type == CS_OP_MEM
        and src.mem.base
        and src.mem.base != reg
        and _rip(ins, src) is None
        and not (src.mem.index or src.mem.segment)
    )


def _captured_choices(pe, ranges, cs, owner, site, is_code, advance):
    # /Od builds the closure after the branches merge
    if not 0 <= site - owner < 8192:
        return
    code = _code_at(pe, ranges, cs, owner, site - owner + 5)
    stop = next((i for i, x in enumerate(code) if x.address == site), None)
    if stop is None or stop < 6 or not _direct(code[stop]):
        return
    ctor, copy = code[stop - 2 : stop]
    ctor_va = _direct(ctor)
    if not ctor_va or copy.mnemonic != "mov" or copy.op_str != "rcx, rax":
        return
    init = _code_at(pe, ranges, cs, ctor_va)
    end = next((i for i, x in enumerate(init) if x.mnemonic == "ret"), None)
    if end is None or any(x.mnemonic not in ("mov", "lea", "nop") for x in init[:end]):
        return
    at = {x.address: i for i, x in enumerate(code)}
    for j in range(stop - 4, max(0, stop - 30), -1):
        jump = code[j]
        if jump.mnemonic != "jmp" or jump.operands[0].type != CS_OP_IMM:
            continue
        join = at.get(jump.operands[0].imm)
        if not join or not j + 1 < join < stop - 2:
            continue
        branch = next(
            (
                i
                for i in range(j - 1, max(-1, j - 9), -1)
                if code[i].mnemonic.startswith("j")
                and code[i].mnemonic != "jmp"
                and code[i].operands[0].type == CS_OP_IMM
                and code[i].operands[0].imm == _end(jump)
            ),
            None,
        )
        if branch is None:
            continue
        targets = set()
        for arm in (code[branch + 1 : j], code[j + 1 : join]):
            aliases = {"rsp": ("stack", 8)}
            for ins in [*arm, *code[join : stop - 2]]:
                if ins.mnemonic not in ("mov", "lea", "nop"):
                    return
                advance(ins, aliases)
            if aliases.get("rcx", (None,))[0] != "stack":
                return
            aliases["rsp"] = "stack", 0
            for ins in init[:end]:
                advance(ins, aliases)
            if aliases.get("rax") is None:
                return
            aliases = {
                k: v for k, v in aliases.items() if isinstance(k, int) and k >= 40
            } | {"rcx": aliases["rax"], "rsp": ("stack", 0)}
            callee = _direct(code[stop])
            body = _code_at(pe, ranges, cs, callee, 256)
            for x in _indirect_calls(callee, body, aliases, is_code, advance):
                item = x[0]
                if item["target"]:
                    targets.add((item["site"], item["target"]))
        if len(targets) == 2 and len({a for a, _ in targets}) == 1:
            return next(iter(targets))[0], sorted(
                (t for _, t in targets), key=lambda v: int(v, 16)
            )
        return


def recover_native_calls(pe, ranges, cs, switches, references=None):
    text = pe.text
    lo, hi = text["va"], text["va"] + len(text["data"])

    def is_code(address):
        return lo <= address < hi and ranges.owner(address) in (None, address)

    constructors = {}
    invokers = {}
    evidence = {"reads": set(), "writes": set(), "handler_calls": set()}

    def invoker(address):
        if address not in invokers:
            code = _code_at(pe, ranges, cs, address, limit=96)
            stops = next((i for i, x in enumerate(code) if x.mnemonic == "ret"), -1)
            code = code[: stops + 1]
            invokers[address] = (
                [ins.mnemonic for ins in code]
                == [
                    "mov",
                    "sub",
                    "mov",
                    "call",
                    "movzx",
                    "test",
                    "je",
                    "call",
                    "nop",
                    "mov",
                    "call",
                    "mov",
                    "mov",
                    "mov",
                    "mov",
                    "call",
                    "nop",
                    "add",
                    "ret",
                ]
                and code[12].op_str == "rax, qword ptr [rsp + 0x20]"
                and code[13].op_str == "rax, qword ptr [rax]"
                and code[14].op_str == "rcx, qword ptr [rsp + 0x20]"
                and _vcall(code[15], 0x10)
            )
        return invokers[address]

    def advance(ins, aliases):
        callee = _direct(ins)
        instance = aliases.get("rcx")
        known = None
        if (
            ins.mnemonic == "call"
            and callee is not None
            and instance
            and instance[0] == "stack"
            and is_code(callee)
        ):
            if callee not in constructors:
                constructors[callee] = _std_constructor(pe, ranges, cs, is_code, callee)
            known = constructors[callee]
        if ins.mnemonic == "call":
            # After another call there's no guarantee this is still the same std::function.
            for reg in _ARGUMENTS:
                ptr = aliases.get(reg)
                if ptr and ptr[0] == "stack" and aliases.get(ptr[1] + 0x38) == ptr:
                    aliases.pop(ptr[1], None)
                    aliases.pop(ptr[1] + 0x38, None)
        if ins.mnemonic != "lea" and any(
            op.type == CS_OP_MEM
            and op.access & CS_AC_WRITE
            and _address(ins, op, aliases) is None
            for op in ins.operands
        ):
            for loc in tuple(aliases):
                if isinstance(loc, int):
                    del aliases[loc]
        if via:
            for op in ins.operands:
                if op.type != CS_OP_MEM or not op.access & CS_AC_WRITE:
                    continue
                addr = _address(ins, op, aliases)
                if addr and addr[0] == "image":
                    continue
                for loc, token in list(aliases.items()):
                    key = (
                        token[2] if token[0] == "masked" and len(token) == 4 else token
                    )
                    if (
                        key[0] == "key"
                        and len(key) == 3
                        and (
                            not addr
                            or addr[0] != "stack"
                            or (addr[1] < key[1] + 4 and key[1] < addr[1] + op.size)
                        )
                    ):
                        aliases.pop(loc, None)
            masked = _mask_value(ins, aliases)
        choice = None
        if ins.mnemonic.startswith("cmov") and ins.operands[0].size == 8:
            dst, src = ins.operands
            left = aliases.get(_reg(ins, dst))
            right = _load(ins, src, aliases, ())
            if all(x and x[0] == "image" and is_code(x[1]) for x in (left, right)):
                choice = tuple(sorted({left[1], right[1]}))
        _instruction(ins, aliases, evidence, (), {})
        if choice:
            aliases[_reg(ins, dst)] = "choices", 0, choice
        if via and masked is not None:
            aliases[masked[0]] = masked[1]
        if known is not None:
            aliases[instance[1]] = "image", known
            aliases[instance[1] + 0x38] = instance

    report = {"indirect": [], "std_function": []}
    edits, owners = {}, set()
    has_std = _STD_TYPE.search(pe.raw) is not None

    def regions():
        data = text["data"]
        for owner, parts in ranges.parts.items():
            if any(
                _possible_pair(data, max(0, a - lo), b - lo)
                or (has_std and _STD.search(data, max(0, a - lo), b - lo))
                for a, b in parts
            ):
                yield owner, owner, None, None
            for a, b in parts:
                for match in _VIA.finditer(data, max(0, a - lo), b - lo):
                    for lea in _LEA.finditer(
                        data, max(a - lo, match.start() - 2048, 0), match.start()
                    ):
                        target = (
                            lo
                            + lea.end()
                            + 4
                            + struct.unpack_from("<i", data, lea.end())[0]
                        )
                        if not is_code(target):
                            continue
                        prologue = _code_at(pe, ranges, cs, owner, 96)
                        frame = _frame_base(prologue)
                        yield (
                            owner,
                            lo + lea.start(),
                            min(b, lo + match.end() + 768),
                            frame,
                        )

    for owner, start, stop, frame in regions():
        via = stop is not None
        cases = [] if via else switches(pe, ranges, owner, cs)
        graph = NativeFlow(pe, ranges, owner, cases, start=start, stop=stop)
        if via:
            indexed = [
                pc
                for pc, op in graph.calls.items()
                if "*8]" in op
                or (
                    op == "qword ptr [rax]"
                    and b"\x48\x6b\xc0\x08" in (pe.read_va(pc - 24, 24) or b"")
                )
            ]
            if len(indexed) < 10:
                continue

        def decode(block):
            last = graph.blocks[block]
            raw = pe.read_va(block, last - block + 15) or b""
            for ins in cs.disasm(raw, block):
                if ins.address > last:
                    break
                yield ins

        for block, aliases in _entries(graph, decode, start, advance, frame).items():
            native = list(decode(block))
            if via:
                for finding, patches in _via_sites(
                    owner, native, aliases, is_code, advance, indexed, graph.calls
                ):
                    report.setdefault("via_pointer", []).append(finding)
                    edits.update(patches)
                    owners.add(owner)
                continue
            preds = graph.preds.get(block, ())
            prev = (
                list(deque(decode(next(iter(preds))), maxlen=100))
                if len(preds) == 1
                else ()
            )
            for kind, matches in (
                ("indirect", _indirect_calls(owner, native, aliases, is_code, advance)),
                (
                    "std_function",
                    _std_sites(
                        pe, owner, native, aliases, prev, is_code, invoker, advance
                    ),
                ),
            ):
                for finding, patches in matches:
                    report[kind].append(finding)
                    owners.add(owner)
                    edits.update(patches)
    unresolved = {
        int(x["function"], 16): x
        for x in report["indirect"]
        if not x["target"] and not x.get("target_candidates")
    }
    if references and unresolved:
        via = False
        callers = references(pe.text, ranges, unresolved, direct=True)
        for owner, refs in callers.items():
            for site, callee in refs:
                match = _captured_choices(pe, ranges, cs, owner, site, is_code, advance)
                if match and match[0] == unresolved[callee]["site"]:
                    unresolved[callee].setdefault("by_caller", {})[hex(site)] = match[1]
    for field, reloads in recover_fields(pe, ranges, cs, switches):
        report.setdefault("field_stores", []).append(field)
        edits.update(reloads)
        owners.add(int(field["function"], 16))
    return report, edits, owners
