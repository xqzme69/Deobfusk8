import struct

from capstone import CS_OP_IMM, CS_OP_MEM

_PREFIXES = (0x01230000, 0x12300000, 0x23010000, 0x30120000)
_PROGRAM = struct.pack("<16I", *(_PREFIXES[i % 4] | i for i in range(16)))
_MASK = 0xFFFFFFFF


def mba_word(op, a, b):
    # stable inputs: x ^ (x << 1) with x = a ^ b
    x = a ^ b
    if op == 0:
        value = x + 6 * (a & b)
    elif op == 1:
        value = x ^ (x << 1)
    elif op == 2:
        diff = a - b
        value = diff ^ ((a ^ (~b ^ 1)) + diff - (a & diff) + ((a | ~b) - ~b)) ^ x
    else:
        value = 3 * ~x
    return value & _MASK


def _initial_state(pe, funcs, entry, cs):
    size = min(256, funcs.end(entry) - entry)
    stores = {}
    for ins in cs.disasm(pe.read_va(entry, size) or b"", entry):
        ops = ins.operands
        if (
            ins.mnemonic != "mov"
            or len(ops) != 2
            or ops[0].type != CS_OP_MEM
            or ops[1].type != CS_OP_IMM
        ):
            continue
        mem = ops[0].mem
        base = ins.reg_name(mem.base)
        if ops[0].size == 4 and not mem.index and base in ("rbp", "rsp"):
            stores.setdefault((base, mem.disp), ops[1].imm & _MASK)
    for (base, offset), first in stores.items():
        seed = first ^ 1
        regs = [seed ^ i for i in range(1, 5)]
        slots = [(base, offset + 4 * i) for i in range(4)]
        if [stores.get(slot) for slot in slots] != regs:
            continue
        ip = seed & 15
        if any(k not in slots and v == ip for k, v in stores.items()):
            return ip, regs
    return None


def decoy_programs(pe, funcs, cs, references):
    tables = {}
    for section in pe.sections:
        pos = section["data"].find(_PROGRAM)
        while pos >= 0:
            addr = section["va"] + pos
            tables[addr] = struct.unpack_from("<16I", section["data"], pos)
            pos = section["data"].find(_PROGRAM, pos + len(_PROGRAM))
    if not tables:
        return []
    result = []
    for entry, refs in references(pe.text, funcs, tables).items():
        state = _initial_state(pe, funcs, entry, cs)
        if state is None:
            continue
        for address in sorted({t for _, t in refs}):
            ip, initial = state
            regs = initial.copy()
            steps = []
            for _ in range(8):
                word = tables[address][ip]
                op, rd, rs = (word >> 24) & 3, (word >> 16) & 3, (word >> 8) & 3
                regs[rd] = mba_word(op, regs[rd], regs[rs])
                steps.append(
                    {
                        "ip": ip,
                        "operation": ("mba_add", "mba_xor", "mba_sub", "mba_not_xor")[
                            op
                        ],
                        "destination": rd,
                        "source": rs,
                        "value": hex(regs[rd]),
                    }
                )
                ip = (ip + 1) & 15
            result.append(
                {
                    "function": hex(entry),
                    "program": hex(address),
                    "initial_registers": list(map(hex, initial)),
                    "steps": steps,
                    "final_registers": list(map(hex, regs)),
                }
            )
    return result
