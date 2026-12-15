import re
import struct
from collections import defaultdict

from .decoy import mba_word
from .generator import lift_writer

# std::array<unsigned, 30>::operator[] under /O2 and /Od
_INDEX = (
    bytes.fromhex("48 8d 04 91 c3"),
    bytes.fromhex(
        "48 89 54 24 10 48 89 4c 24 08 48 8b 44 24 08 48 8b 4c 24 10 48 8d 04 88 c3"
    ),
)


def array_accessors(pe):
    return {va for code in _INDEX for va in pe.find_pattern(code, [pe.text["name"]])}


def _mutable_call(pe, cs, address):
    seq = list(cs.disasm(pe.read_va(address, 80) or b"", address, count=10))
    if len(seq) < 9:
        return None
    load, add, copy, deref, spill, arg3, arg2, arg1, call = seq[:9]
    if (
        load.mnemonic != "lea"
        or not load.op_str.startswith("rcx, [rip")
        or (add.mnemonic, add.op_str) != ("add", "rcx, rax")
        or (copy.mnemonic, copy.op_str) != ("mov", "rax, rcx")
        or (deref.mnemonic, deref.op_str) != ("mov", "rax, qword ptr [rax]")
        or spill.mnemonic != "mov"
        or not spill.op_str.endswith(", rax")
        or arg3.mnemonic != "mov"
        or not arg3.op_str.startswith("r8, ")
        or arg2.mnemonic != "mov"
        or not arg2.op_str.startswith("edx, ")
        or arg1.mnemonic != "lea"
        or not arg1.op_str.startswith("rcx, [")
        or call.mnemonic != "call"
        or call.op_str != spill.op_str.rsplit(", ", 1)[0]
    ):
        return None
    return call.address, arg1.op_str.split(", ", 1)[1]


def _build_time(pe, lo, hi):
    data, base = pe.text["data"], pe.text["va"]
    offset = data.find(bytes.fromhex("35 29 88 37 00"), lo - base, hi - base)
    if offset < 0:
        return None
    for m in re.finditer(rb"\x48\x8d\x0d", data[max(0, offset - 36) : offset]):
        pos = max(0, offset - 36) + m.start()
        time_va = base + pos + 7 + struct.unpack_from("<i", data, pos + 3)[0]
        stamp = pe.read_va(time_va, 9) or b""
        if re.fullmatch(rb"[0-9]{2}:[0-9]{2}:[0-9]{2}\x00", stamp):
            return stamp[:8]
    return None


def main_bytecode(pe, cs, accessor_calls, table_refs, *, seed_va=None):
    groups = defaultdict(list)
    for site, _ in accessor_calls:
        raw = pe.read_va(site - 7, 7) or b""
        ins = next(cs.disasm(raw, site - 7, count=1), None)
        if (
            not ins
            or ins.size != 7
            or ins.mnemonic != "lea"
            or not ins.op_str.startswith("rcx, [rbp")
        ):
            continue
        after = list(cs.disasm(pe.read_va(site + 5, 24) or b"", site + 5, count=2))
        if not after or after[0].mnemonic != "mov":
            continue
        if after[0].op_str == "eax, dword ptr [rax]":
            use = "read"
        elif (
            len(after) == 2
            and after[1].mnemonic == "mov"
            and after[1].op_str == "dword ptr [rax], ecx"
        ):
            use = "write"
        else:
            continue
        groups[ins.op_str.split(", ", 1)[1]].append((site, use))
    for storage, uses in groups.items():
        uses.sort()
        if [kind for _, kind in uses] != ["write", "write", "read"]:
            continue
        (first, _), (second, _), (fetch, _) = uses
        stamp = _build_time(pe, first, second)
        calls = [
            (hit, table)
            for addr, table in table_refs
            if addr > fetch and (hit := _mutable_call(pe, cs, addr))
        ]
        if stamp is None or len(calls) != 1:
            continue
        (call, state), table = calls[0]
        seed = 0x378829 ^ stamp[5]
        program = {
            "words": 30,
            "array": storage,
            "vm_state": state,
            "writes": [hex(first), hex(second)],
            "fetch": hex(fetch),
            "handler_call": hex(call),
            "mutable_table": hex(table),
            "cipher_seed": hex(seed),
            "build_time": stamp.decode("ascii"),
        }
        writer = lift_writer(pe, cs, first, second, stamp, seed, seed_va, fetch, state)
        if writer:
            program["writer"] = writer
            slots = []
            for row in writer["rows"][:8]:
                key = row["key"]
                if row.get("operation") == "xor":
                    slots.append([(word ^ key) & 7 for word in range(8)])
                else:
                    slots.append([mba_word(1, word, key) & 7 for word in range(8)])
            program["slot_by_ip_low3_and_word_low3"] = slots
        return program
    return None
