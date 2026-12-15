import re
from zlib import crc32

from .words import add, xor

PROGRAMS = {
    "arith": """i0 = xor(0x1a2b3c4d, key)
i1 = xor(0xdeadf00d, key ^ crc)
nop()
tmp = xor(s.r1, 1246)
tmp = add(tmp, s.seed ^ s.pc ^ key)
s.r0 = add(s.r0, xor(tmp, i0 ^ crc))
a = sub(s.r1, (s.r2 + argc + s.pc * 7) ^ junk() ^ i1)
b = sub(s.r1, (s.r2 + argc + s.pc * 7) ^ junk() ^ i1)
s.r1 = a if s.dispatch_key & 1 else b
s.r2 = xor(s.r2, s.dispatch_key ^ (argv0 if argc > 0 and argv0 else fallback_counter))
s.dispatch_key = add(s.dispatch_key, xor(s.r0 ^ i0, s.r1 ^ crc))
s.pc = add(s.pc, 1 ^ (s.r2 & 1))
s.seed = xor(s.seed, s.r0 ^ s.r1 ^ s.pc ^ crc ^ key)
junk()""",
    "bitwise_logic": """i0 = xor(0xdeadbeef, key)
i1 = xor(0xcafeface, key ^ crc)
nop()
s.r0 = xor((s.r0 & s.r1) | (inv(s.r0) & s.r2), s.r1 ^ s.r2 ^ key)
rotation = (((s.pc % 3 + 1) ^ (key & 31)) % 31) + 1
s.r1 = rol(s.r1, rotation)
s.r2 = xor(s.r2, i0 ^ s.seed ^ crc)
s.dispatch_key = sub(s.dispatch_key, s.r1 ^ 0x55aa55aa ^ key ^ s.r2)
s.pc = add(s.pc, (2 if s.r0 & 1 else 1) + (s.r1 & 1))
s.seed = add(s.seed, s.r2 ^ s.dispatch_key ^ s.pc ^ i1 ^ crc)
junk()""",
    "key_mangle": """i0 = xor(0xbeefbabe, key)
nop()
t = mul3(s.dispatch_key ^ 1295 ^ i0 ^ (s.r0 | s.r1) ^ crc)
t = add(t, s.r0 ^ s.r1 ^ s.r2 ^ s.pc ^ key)
t = rol(t, ((crc >> 8) & 31) or 7)
s.dispatch_key = u32(t ^ junk() ^ key)
s.r0 = xor(s.r0, s.dispatch_key ^ s.r2 ^ i0)
s.pc = sub(s.pc, 1 if s.r1 & 7 else 3)
s.seed = xor(s.seed, s.dispatch_key ^ s.r2 ^ crc ^ key)
junk()""",
    "junk_sequence": """i0 = xor(0xf00dface, key ^ crc)
nop()
s.r0 = add(s.r0, junk() ^ s.r1 ^ key)
s.r1 = xor(s.r1, junk() ^ s.r2 ^ argc ^ i0)
s.r2 = sub(s.r2, junk() ^ arg_byte ^ crc)
s.dispatch_key = inv(s.dispatch_key ^ s.r0 ^ s.r2 ^ key)
s.pc = add(s.pc, 1 + (s.r2 & 3))
s.seed = xor(s.seed, s.r0 ^ s.r1 ^ s.r2 ^ s.pc ^ i0 ^ crc)
junk()
nop()""",
    "conditional_update": """i0 = xor(0xbad0c0de, key)
i1 = xor(0xc001f00d, key ^ crc)
nop()
if pred2(xor(s.r0 ^ s.dispatch_key ^ s.seed, key)):
    s.r0 = add(s.r0, s.r1 ^ (s.pc | (0xa5a5 ^ i0)))
    s.r1 = sub(s.r1, s.r2 ^ (s.pc & (0x5a5a ^ i1)))
    s.dispatch_key = xor(s.dispatch_key, (s.pc * 0x1001) ^ s.r1 ^ crc)
else:
    s.r0 = xor(s.r0, i0 ^ 0xbad0bad0 ^ s.r2)
    s.r1 = inv(s.r1 ^ s.r0 ^ key)
    s.dispatch_key = add(s.dispatch_key, i1 ^ 0xc001c001 ^ s.r0)
s.r2 = xor(s.r2, junk() ^ s.r0 ^ i0)
s.pc = add(s.pc, ((s.r1 & 1) + 1) ^ (s.r2 & 3))
s.seed = sub(s.seed, s.r0 + s.r1 + s.pc + crc + key)
junk()""",
    "mem_sim": """i0 = xor(0xfeedbeef, key)
nop()
a = (s.r0 ^ s.pc ^ s.dispatch_key ^ key) & 31
b = (s.r1 ^ s.dispatch_key ^ s.r2 ^ crc) & 31
if pred1():
    mem[a] = add(s.r2, s.dispatch_key ^ (s.r1 & 0xaa55) ^ i0)
mem[b] = xor(s.r0, s.r1 ^ junk() ^ key)
s.r0 = xor(s.r0, mem[b])
s.r1 = add(s.r1, mem[a & 7] ^ s.r2 ^ key)
s.dispatch_key = sub(s.dispatch_key, mem[(a + b) & 31] ^ i0)
s.pc = add(s.pc, 1 ^ (s.dispatch_key & 1))
s.seed = xor(s.seed, mem[s.pc & 31] ^ crc ^ key)
junk()""",
    "pc_mangle": """i0 = xor(0xc0de1337, key ^ crc)
nop()
s.pc = xor(s.pc, s.r0 ^ s.r1 ^ s.dispatch_key ^ s.r2 ^ key)
s.pc = add(s.pc, 1392 + (s.dispatch_key & 63)) & 255
s.r0 = add(s.r0, s.pc ^ (s.r1 & 0xf0f0) ^ crc)
s.dispatch_key = inv(s.dispatch_key ^ s.pc ^ key)
s.seed = add(s.seed, s.pc ^ junk() ^ i0)
s.r1 = xor(s.r1, junk() ^ s.r2 ^ crc)""",
    "multi_mba": """i0 = xor(0xfaceb00c, key)
i1 = xor(0x600dc0de, key ^ crc)
nop()
s.r0 = add(xor(s.r0, s.dispatch_key ^ s.pc ^ i0), mul3(s.r1 ^ s.r2 ^ key))
s.r1 = sub(inv(s.r1 ^ s.r0 ^ crc), xor(s.r2 ^ s.r0, s.pc ^ key))
s.r2 = add(mul_alt(s.r2 ^ i1, 3), sub(s.r0, s.r1) ^ s.dispatch_key ^ crc)
s.dispatch_key = xor(s.dispatch_key, inv(s.r0 ^ s.r1 ^ s.r2 ^ key))
s.pc = add(s.pc, 1 + (s.r0 & 1))
s.seed = xor(s.seed, junk() ^ s.dispatch_key ^ i0 ^ crc)
junk()""",
}


def handler_crc(first32, address):
    if len(first32) != 32:
        raise ValueError("the handler CRC requires exactly 32 bytes")
    return crc32(first32) ^ (address & 65535)


def runtime_key(dispatch_key, crc, address, tsc, return_slot):
    return xor(add(dispatch_key ^ crc, (tsc ^ return_slot) & 65535), address & 65535)


_NOP_LINES = {
    "arith": (1245,),
    "bitwise_logic": (1271,),
    "key_mangle": (1294,),
    "junk_sequence": (1315, 1328),
    "conditional_update": (1336,),
    "mem_sim": (1363,),
    "pc_mangle": (1389,),
    "multi_mba": (1408,),
}


def _nop_masks(pe, funcs, address, seed, cs):
    masks = []
    data, base = pe.text["data"], pe.text["va"]
    for lo, hi in funcs.parts[address]:
        for m in re.finditer(rb"\xc7[\x44\x45\x84\x85]", data[lo - base : hi - base]):
            site = lo + m.start()
            ins = list(
                cs.disasm(data[site - base : min(hi, site + 96) - base], site, count=16)
            )
            if len(ins) < 7:
                continue
            store = ins[0]
            idx = 2 if (ins[1].mnemonic, ins[1].op_str) == ("xor", "ecx, ecx") else 1
            read, reload, combine = ins[idx : idx + 3]
            slot, _, imm = store.op_str.partition(", ")
            if not (
                store.mnemonic == "mov"
                and slot.startswith(("dword ptr [rsp", "dword ptr [rbp"))
                and read.mnemonic == "mov"
                and "[rip" in read.op_str
                and read.address + read.size + read.operands[1].mem.disp == seed
                and reload.mnemonic == "mov"
                and reload.op_str.endswith(", " + slot)
                and combine.mnemonic == "xor"
                and combine.op_str
                == read.op_str.split(",")[0] + ", " + reload.op_str.split(",")[0]
            ):
                continue
            if any(i.mnemonic == "call" for i in ins[4:]) and any(
                i.mnemonic == "mov"
                and i.op_str.startswith("dword ptr [rip")
                and i.address + i.size + i.operands[0].mem.disp == seed
                for i in ins[4:]
            ):
                masks.append((site, int(imm, 0)))
    return sorted(masks)


def handler_semantics(pe, funcs, address, name, seed, cs):
    result = {"handler": name, "program": PROGRAMS[name].splitlines()}
    data = pe.read_va(address, 32)
    if data and len(data) == 32:
        result["crc_at_preferred_va"] = hex(handler_crc(data, address))
    binds = _nop_masks(pe, funcs, address, seed, cs) if seed is not None else []
    lines = _NOP_LINES[name]
    if len(binds) == len(lines):
        result["nop_sites"] = [
            {"site": hex(site), "mask": mask} for site, mask in binds
        ]
        counter = binds[0][1] ^ lines[0]
        if name == "arith":
            result["fallback_counter"] = counter + 3
        if name == "conditional_update":
            result["predicate_counter"] = counter + 1
    return result


def predicate2(value, opaque, counter, line):
    return ((value ^ (0x12345678 + counter + opaque)) & 0xFFFFFFFF) != (
        (0xDEADBEEF + line) & 0xFFFFFFFF
    ) or (value & 15) == 0


def replay_handler(
    binding,
    state,
    *,
    address,
    tsc,
    return_slot,
    times,
    junk,
    mem,
    argc=0,
    argv0=0,
    first_char=None,
    signed_char=True,
):
    from .words import evaluate_handler

    name = binding["handler"]
    sites = binding.get("nop_sites")
    if sites is None:
        raise ValueError(f"{name}: NOP masks unavailable for this build")
    times = list(times)
    if len(times) != len(sites):
        raise ValueError(f"{name}: expected {len(sites)} NOP time samples")
    if name == "mem_sim" and len(mem) != 32:
        raise ValueError("mem_sim requires 32 DWORDs")
    if name == "junk_sequence" and argc > 0 and argv0 and first_char is None:
        raise ValueError("junk_sequence requires the first byte of argv[0]")
    masks = iter(n["mask"] for n in sites)
    times = iter(times)

    def nop():
        state.seed = (state.seed ^ next(masks) ^ next(times)) & 0xFFFFFFFF

    crc = int(binding["crc_at_preferred_va"], 16)
    char = ((first_char or 0) if argc > 0 and argv0 else 1322) & 255
    if signed_char and char >= 128:
        char -= 256
    env = {
        "crc": crc,
        "key": runtime_key(state.dispatch_key, crc, address, tsc, return_slot),
        "argc": argc,
        "argv0": argv0,
        "arg_byte": char,
        "fallback_counter": binding.get("fallback_counter"),
        "junk": junk,
        "nop": nop,
        "pred1": lambda: False,
        "pred2": lambda x: predicate2(
            x, state.seed, binding["predicate_counter"], 1339
        ),
        "mem": mem,
    }
    evaluate_handler(name, state, env)
