from collections import defaultdict

from iced_x86 import (
    Code,
    Decoder,
    FlowControl,
    Instruction,
    InstructionInfoFactory,
    Mnemonic,
    OpAccess,
    OpKind,
    Register,
)


def _stock_table(pe, slots, seed, clock):
    # 14 bodies, two copies each, with a seed read in the lambda
    shapes = []
    for index, target in enumerate(slots):
        shape = []
        reads = False
        calls_clock = False
        for ins in Decoder(64, pe.read_va(target, 512) or b"", ip=target):
            if ins.is_invalid:
                return False
            # /O2 doesn't always align both copies
            if ins.mnemonic != Mnemonic.NOP:
                shape.append(ins.mnemonic)
            if ins.flow_control == FlowControl.CALL and ins.near_branch_target == clock:
                calls_clock = True
            if (
                ins.flow_control == FlowControl.INDIRECT_CALL
                and ins.is_ip_rel_memory_operand
                and ins.ip_rel_memory_address == clock
            ):
                calls_clock = True
            if ins.is_ip_rel_memory_operand and ins.ip_rel_memory_address == seed:
                reads = True
            if ins.mnemonic == Mnemonic.RET:
                break
        if (
            not shape
            or shape[-1] != Mnemonic.RET
            or not reads
            and index not in (12, 22)
        ):
            return False
        if index in (7, 17) and Mnemonic.RDTSC not in shape:
            return False
        if index in (0, 14) and not calls_clock:
            return False
        shapes.append(shape)
    return len(shapes) == 28 and all(
        shapes[14 + i] == shapes[j]
        for i, j in enumerate((0, 1, 2, 7, 8, 9, 10, 11, 12, 13, 3, 4, 5, 6))
    )


def _slot(ins):
    if (
        ins.memory_base in (Register.RBP, Register.RSP)
        and ins.memory_index == Register.NONE
    ):
        return ins.memory_base, ins.memory_displacement


def _dead(code, pos):
    info = InstructionInfoFactory()
    pc = code[pos - 1].next_ip
    for ins in code[pos : pos + 12]:
        if ins.ip != pc or ins.flow_control != FlowControl.NEXT:
            return False
        pc = ins.next_ip
        if (
            ins.code in (Code.XOR_RM32_R32, Code.XOR_R32_RM32)
            and ins.op0_register == ins.op1_register == Register.EAX
        ):
            return True
        accesses = [
            r
            for r in info.info(ins).used_registers()
            if r.register
            in (Register.RAX, Register.EAX, Register.AX, Register.AH, Register.AL)
        ]
        if accesses:
            return all(
                r.access == OpAccess.WRITE
                and r.register in (Register.EAX, Register.RAX)
                for r in accesses
            )
    return False


def _selector(seq, uses):
    if len(seq) != 19 or any(a.next_ip != b.ip for a, b in zip(seq, seq[1:])):
        return False
    if tuple(x.mnemonic for x in seq[:11]) != (
        Mnemonic.MOV,
        Mnemonic.XOR,
        Mnemonic.MOV,
        Mnemonic.XOR,
        Mnemonic.CALL,
        Mnemonic.MOV,
        Mnemonic.MOV,
        Mnemonic.MOV,
        Mnemonic.XOR,
        Mnemonic.MOV,
        Mnemonic.XOR,
    ):
        return False
    first, second = _slot(seq[2]), _slot(seq[5])
    return (
        seq[0].is_ip_rel_memory_operand
        and seq[0].op0_register == Register.EAX
        and all(
            seq[i].op0_register == Register.EAX
            and seq[i].op1_kind in (OpKind.IMMEDIATE32, OpKind.IMMEDIATE8TO32)
            for i in (1, 10)
        )
        and seq[3].op0_register == seq[3].op1_register == Register.ECX
        and seq[4].flow_control == FlowControl.CALL
        and first
        and second
        and first[0] == second[0]
        and abs(first[1] - second[1]) >= 4
        and seq[2].op1_register == seq[5].op1_register == Register.EAX
        and uses[first] == [seq[2].ip, seq[7].ip]
        and uses[second] == [seq[5].ip, seq[6].ip]
        and seq[6].op0_register == Register.EAX
        and seq[7].op0_register == Register.ECX
        and seq[8].op0_register == seq[9].op1_register == Register.ECX
        and seq[8].op1_register == seq[9].op0_register == Register.EAX
    )


def _mask_end(pe, code, i, stores, uses, leaders):
    import operator

    from ..generator import leaf_operation

    if i < 20 or i + 14 >= len(code) or code[i + 14].ip not in stores:
        return
    part = code[i + 1 : i + 15]
    if any(x.ip in leaders for x in part) or any(
        x.next_ip != y.ip for x, y in zip(part, part[1:])
    ):
        return
    if [x.code for x in part[:8]] != [
        Code.MOV_RM32_R32,
        Code.MOV_R32_RM32,
        Code.MOV_R32_RM32,
        Code.XOR_R32_RM32,
        Code.MOV_R32_RM32,
        Code.MOV_R32_RM32,
        Code.MOV_R32_IMM32,
        Code.CALL_REL32_64,
    ]:
        return
    if leaf_operation(pe, part[7].near_branch_target) is not operator.xor:
        return
    saved, spill, mask, ptr = map(_slot, (code[i - 19], part[0], part[8], part[13]))
    if (
        not all((saved, spill, mask, ptr))
        or code[i - 20].code != Code.MOV_R32_RM32
        or not code[i - 20].is_ip_rel_memory_operand
        or code[i - 20].ip_rel_memory_address != code[i - 18].ip_rel_memory_address
    ):
        return
    if code[i - 19].code != Code.MOV_RM32_R32 or part[8].code != Code.MOV_RM32_R32:
        return
    if uses[saved] != [code[i - 19].ip, part[2].ip] or uses[spill] != [
        part[0].ip,
        part[1].ip,
    ]:
        return
    second = stores[part[13].ip]
    j = next(
        (k for k in range(i + 19, min(len(code), i + 96)) if code[k].ip == second), None
    )
    if (
        j is None
        or uses[mask] != [part[8].ip, part[9].ip, code[j - 4].ip]
        or len(uses[ptr]) != 6
    ):
        return
    if any(x.ip in leaders for x in code[i - 19 : i + 1] + code[j - 3 : j + 1]):
        return
    if not _dead(code, i + 15) or not _dead(code, j + 1):
        return
    return j


def _erase(code, start, end, leaders):
    replacement = []
    if code[start].ip in leaders:
        nop = Instruction.create(Code.NOPD)
        nop.ip = code[start].ip
        replacement.append(nop)
    code[start:end] = replacement


def simplify_junk(pe, flow, code, local):
    tables = {
        t["address"]: [int(a, 16) for a in t["slots"]]
        for t in flow.get("indexed_tables", ())
    }
    sites = {
        int(c["site"], 16): c for c in flow["calls"] if c.get("indexed_table") in tables
    }
    if not sites:
        return
    leaders = {int(b["start"], 16) for b in flow["blocks"]}
    uses = defaultdict(list)
    for ins in code:
        slot = _slot(ins)
        if slot:
            uses[slot].append(ins.ip)
    verified = {}
    retained = {}
    stores = {
        int(item["mask_stores"][0], 16): int(item["mask_stores"][1], 16)
        for item in local.values()
        if item.get("mask_stores")
    }
    for i in reversed([i for i, ins in enumerate(code) if i >= 18 and ins.ip in sites]):
        call = sites[code[i].ip]
        seq = code[i - 18 : i + 1]
        if any(x.ip in leaders for x in seq[1:]) or not _selector(seq, uses):
            continue
        key = (
            call["indexed_table"],
            seq[0].ip_rel_memory_address,
            seq[4].near_branch_target,
        )
        if key not in verified:
            verified[key] = _stock_table(pe, tables[key[0]], key[1], key[2])
        if not verified[key]:
            continue
        second = _mask_end(pe, code, i, stores, uses, leaders)
        if second is not None:
            _erase(code, second - 4, second + 1, leaders)
            _erase(code, i - 20, i + 15, leaders)
            continue
        if _dead(code, i + 1):
            _erase(code, i - 18, i + 1, leaders)
            continue
        # seed read before time(), index in the DIV remainder
        bias = (seq[1].immediate(1) ^ seq[10].immediate(1)) & 0xFFFFFFFF
        combine = Instruction.create_reg_u32(Code.XOR_EAX_IMM32, Register.EAX, bias)
        mix = seq[7].copy()
        mix.code = Code.XOR_R32_RM32
        mix.op0_register = Register.EAX
        positive = Instruction.create_reg_u32(
            Code.AND_EAX_IMM32, Register.EAX, 0x7FFFFFFF
        )
        retained[seq[18].ip] = key[1]
        invoke = seq[18].copy()
        invoke.memory_index = Register.RDX
        code[i - 18 : i + 1] = [
            seq[0],
            seq[2],
            seq[3],
            seq[4],
            mix,
            combine,
            positive,
            *seq[12:15],
            seq[17],
            invoke,
        ]
    return retained
