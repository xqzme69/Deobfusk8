from collections import deque

from capstone import CS_AC_READ, CS_AC_WRITE, CS_OP_IMM, CS_OP_MEM, CS_OP_REG

from ..disasm import make_cs

_FIELDS = {
    0: "r0",
    4: "r1",
    8: "r2",
    12: "pc",
    16: "dispatch_key",
    24: "global_seed_ref",
}
_VOLATILE = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")


def _full(name):
    for group in (
        ("rax", "eax", "ax", "al", "ah"),
        ("rbx", "ebx", "bx", "bl", "bh"),
        ("rcx", "ecx", "cx", "cl", "ch"),
        ("rdx", "edx", "dx", "dl", "dh"),
        ("rsi", "esi", "si", "sil"),
        ("rdi", "edi", "di", "dil"),
        ("rsp", "esp", "sp", "spl"),
        ("rbp", "ebp", "bp", "bpl"),
    ):
        if name in group:
            return group[0]
    return name.rstrip("dwb") if name.startswith("r") else name


def _address(ins, operand, aliases):
    mem = operand.mem
    if ins.reg_name(mem.base) == "rip" and not mem.index and not mem.segment:
        return "image", ins.address + ins.size + mem.disp
    if mem.index or mem.segment or not mem.base:
        return None
    ptr = aliases.get(ins.reg_name(mem.base))
    if ptr:
        return ptr[0], ptr[1] + mem.disp
    return None


def _forget_stack(aliases, offset, size):
    for key in list(aliases):
        if isinstance(key, int) and offset < key + 8 and key < offset + size:
            del aliases[key]


def _load(ins, arg, aliases, tables):
    if arg.type == CS_OP_REG:
        return aliases.get(ins.reg_name(arg.reg))
    if arg.type != CS_OP_MEM:
        return None
    address = _address(ins, arg, aliases)
    if address == ("state", 24):
        return "seed", 0
    if address and address[0] == "stack":
        return aliases.get(address[1])
    mem = arg.mem
    base = aliases.get(ins.reg_name(mem.base)) if mem.base else None
    if base and base[0] == "image" and mem.index and mem.scale == 8:
        table = base[1] + mem.disp
        if table in tables:
            return "slot", table
    return None


def _instruction(ins, aliases, evidence, tables, initializers):
    operands = ins.operands
    result = dest = None
    for op in operands:
        if op.type != CS_OP_MEM or ins.mnemonic == "lea":
            continue
        ptr = _address(ins, op, aliases)
        if ptr == ("seed", 0) and op.size == 4:
            if op.access & CS_AC_READ:
                evidence["reads"].add("global_seed")
            if op.access & CS_AC_WRITE:
                evidence["writes"].add("global_seed")
        if ptr and ptr[0] == "state" and ptr[1] in _FIELDS:
            field = _FIELDS[ptr[1]]
            if op.size == (8 if ptr[1] == 24 else 4):
                if op.access & CS_AC_READ:
                    evidence["reads"].add(field)
                if op.access & CS_AC_WRITE:
                    evidence["writes"].add(field)
        if op.access & CS_AC_WRITE and ptr and ptr[0] == "stack":
            _forget_stack(aliases, ptr[1], op.size)
    if len(operands) == 2:
        out, arg = operands
        if out.size == 8 and ins.mnemonic in ("mov", "lea"):
            if ins.mnemonic == "mov":
                result = _load(ins, arg, aliases, tables)
            elif arg.type == CS_OP_MEM:
                result = _address(ins, arg, aliases)
            if out.type == CS_OP_REG:
                dest = ins.reg_name(out.reg)
            elif out.type == CS_OP_MEM:
                address = _address(ins, out, aliases)
                if address and address[0] == "stack":
                    dest = address[1]
        elif (
            ins.mnemonic in ("add", "sub")
            and out.type == CS_OP_REG
            and arg.type == CS_OP_IMM
        ):
            dest = ins.reg_name(out.reg)
            old = aliases.get(dest)
            if old:
                result = old[0], old[1] + (
                    arg.imm if ins.mnemonic == "add" else -arg.imm
                )
    if ins.mnemonic == "call":
        callee = _load(ins, operands[0], aliases, tables)
        if callee and callee[0] == "slot":
            evidence["handler_calls"].add((ins.address, callee[1]))
        for reg in _VOLATILE:
            aliases.pop(reg, None)
        sp = aliases.get("rsp")
        if sp and sp[0] == "stack":
            _forget_stack(aliases, sp[1], 32)
        if operands[0].type == CS_OP_IMM and operands[0].imm in initializers:
            aliases["rax"] = "image", initializers[operands[0].imm]
        return
    if ins.mnemonic in ("push", "pop"):
        sp = aliases.get("rsp")
        if sp and sp[0] == "stack":
            dest = "rsp"
            result = "stack", sp[1] + (-8 if ins.mnemonic == "push" else 8)
            _forget_stack(aliases, min(sp[1], result[1]), 8)
    for reg in ins.regs_access()[1]:
        aliases.pop(_full(ins.reg_name(reg)), None)
    if dest is not None and result is not None:
        aliases[dest] = result


def pointer_accesses(pe, graph, entry, tables=(), initializers=None):
    cs = make_cs()
    initializers = initializers or {}
    incoming = {entry: {"rcx": ("state", 0), "rsp": ("stack", 0)}}
    pending = deque([entry])
    evidence = {"reads": set(), "writes": set(), "handler_calls": set()}
    while pending:
        block = pending.popleft()
        if block not in graph.blocks:
            continue
        aliases = incoming[block].copy()
        last = graph.blocks[block]
        for ins in cs.disasm(pe.read_va(block, last - block + 15) or b"", block):
            _instruction(ins, aliases, evidence, tables, initializers)
            if ins.address == last:
                break
        for successor in graph.successors[block]:
            if successor not in graph.blocks:
                continue
            previous = incoming.get(successor)
            merged = (
                aliases.copy()
                if previous is None
                else {k: v for k, v in previous.items() if aliases.get(k) == v}
            )
            if previous != merged:
                incoming[successor] = merged
                pending.append(successor)
    return evidence
