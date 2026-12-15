import struct
from bisect import bisect_right
from collections import defaultdict

from capstone import CS_AC_WRITE, CS_OP_MEM

from ...disasm import make_cs


def _rip(ins):
    return ins.address + ins.size + ins.operands[1].mem.disp


def _code(pe, target):
    return pe.text["va"] <= target < pe.text["va"] + len(pe.text["data"])


def _pointer_leaf(pe, target):
    raw = pe.read_va(target, 13) or b""
    if raw.startswith(bytes.fromhex("48894c2408")):
        target += 5
        raw = raw[5:]
    if raw[:3] == b"\x48\x8d\x05" and raw[7:8] == b"\xc3":
        return target + 7 + struct.unpack_from("<i", raw, 3)[0]


def _signature(ins):
    return ins.mnemonic, ins.op_str


def _frame(ins, index):
    op = ins.operands[index]
    if (
        op.type == CS_OP_MEM
        and not op.mem.index
        and not op.mem.segment
        and ins.reg_name(op.mem.base) == "rbp"
    ):
        return op.mem.disp


def _private(code, start, slot, size, allowed):
    for i in range(start, len(code)):
        ins = code[i]
        if any(
            ins.reg_name(r) in ("rbp", "ebp", "bp", "bpl") for r in ins.regs_access()[1]
        ):
            return False
        for op in ins.operands:
            if op.type != CS_OP_MEM or ins.reg_name(op.mem.base) != "rbp":
                continue
            if ins.mnemonic != "lea" and not op.access & CS_AC_WRITE:
                continue
            if op.mem.index:
                return False
            if (
                op.mem.disp < slot + size
                and slot < op.mem.disp + op.size
                and i not in allowed
            ):
                return False
    return True


def _masked(code, slot):
    writes = [
        i for i, ins in enumerate(code) if _signature(ins) == ("mov", slot + ", rax")
    ]
    if len(writes) < 3:
        return
    init, first, second = writes[-3:]
    if not init or first < 4 or second < 4:
        return
    address = code[init - 1]
    if address.mnemonic != "lea" or not address.op_str.startswith("rax, [rip "):
        return
    ptr = _frame(code[init], 0)
    if ptr is None or not _private(code, init, ptr, 8, {init, first, second}):
        return
    for distance, width in ((2, 8), (4, 4)):
        read = code[first - 1 if width == 8 else first - distance]
        mask = _frame(read, 1) if len(read.operands) > 1 else None
        if mask is None or mask < ptr + 8 and ptr < mask + width:
            continue
        if not _private(code, first - distance, mask, width, set()):
            continue
        for end in (first, second):
            part = code[end - distance : end]
            if width == 8:
                if (
                    _signature(part[0]) != ("mov", "rax, " + slot)
                    or part[1].mnemonic != "xor"
                    or not part[1].op_str.startswith("rax, qword ptr [rbp ")
                ):
                    break
                operand = part[1]
            else:
                if part[0].mnemonic != "mov" or not part[0].op_str.startswith(
                    "eax, dword ptr [rbp "
                ):
                    break
                if list(map(_signature, part[1:])) != [
                    ("mov", "rcx, " + slot),
                    ("xor", "rcx, rax"),
                    ("mov", "rax, rcx"),
                ]:
                    break
                operand = part[0]
            if _frame(operand, 1) != mask:
                break
        else:
            return _rip(address), code[first].address, code[second].address, width


def _constructor_table(pe, cs, target):
    raw = pe.read_va(target, 256) or b""
    if not raw.startswith(bytes.fromhex("8954241048894c24084883ec28")):
        return
    code = []
    for ins in cs.disasm(raw, target):
        if ins.mnemonic.startswith("j"):
            return
        if ins.mnemonic == "ret":
            break
        code.append(ins)
    else:
        return
    if len(code) < 3:
        return
    for prev, lea, store in reversed(list(zip(code, code[1:], code[2:]))):
        if _signature(store) == ("mov", "qword ptr [rax], rcx"):
            if (
                _signature(prev) == ("mov", "rax, qword ptr [rsp + 0x30]")
                and lea.mnemonic == "lea"
                and lea.op_str.startswith("rcx, [rip ")
            ):
                return _rip(lea)
            return


def _virtual(pe, cs, code, index):
    if index < 3:
        return
    load, deref, method = code[index - 3 : index]
    if not load.op_str.startswith("rax, qword ptr [rbp ") or load.mnemonic != "mov":
        return
    if (
        _signature(deref) != ("mov", "rax, qword ptr [rax]")
        or method.mnemonic != "mov"
        or not method.op_str.startswith("rax, qword ptr [rax")
    ):
        return
    mem = method.operands[1].mem
    if mem.index or mem.disp < 0 or mem.disp % 8:
        return
    obj = _frame(load, 1)
    if obj is None:
        return
    for i in range(index - 4, 3, -1):
        save = code[i]
        if _signature(save) != ("mov", load.op_str[5:] + ", rax"):
            continue
        arg, ctor, nop, pointer = code[i - 4 : i]
        if (
            pointer.mnemonic != "lea"
            or not pointer.op_str.startswith("rax, [rbp ")
            or nop.mnemonic != "nop"
        ):
            return
        if (
            _signature(arg) != ("lea", "rcx, " + pointer.op_str[5:])
            or ctor.mnemonic != "call"
            or not ctor.op_str.startswith("0x")
        ):
            return
        table = _constructor_table(pe, cs, ctor.operands[0].imm)
        if table and _private(code, i, obj, 8, {i}):
            data = pe.read_va(table + mem.disp, 8)
            if data and len(data) == 8:
                return struct.unpack("<Q", data)[0], table, mem.disp
        return


def _resolve(pe, cs, code, call):
    if call.op_str == "rax":
        if (
            not code
            or not code[-1].op_str.startswith("rax, qword ptr [rbp ")
            or code[-1].mnemonic != "mov"
        ):
            return
        slot = code[-1].op_str[5:]
        if len(code) >= 4 and _signature(code[-3]) == ("mov", slot + ", rax"):
            leaf, _, middle = code[-4:-1]
            if (
                leaf.mnemonic == "call"
                and leaf.op_str.startswith("0x")
                and middle.mnemonic == "call"
                and middle.op_str.startswith("0x")
            ):
                target = _pointer_leaf(pe, leaf.operands[0].imm)
                if target:
                    return dict(kind="pointer_leaf", target=hex(target))
    else:
        offset = _frame(call, 0)
        if offset is None:
            return
        for i in range(len(code) - 1, 0, -1):
            if _signature(code[i]) != ("mov", call.op_str + ", rax"):
                continue
            if not _private(code, i, offset, 8, {i}):
                return
            virtual = _virtual(pe, cs, code, i)
            if virtual:
                target, table, disp = virtual
                return dict(
                    kind="vtable", target=hex(target), table=hex(table), offset=disp
                )
            load = code[i - 1]
            if load.mnemonic != "mov" or not load.op_str.startswith(
                "rax, qword ptr [rbp "
            ):
                return
            slot = load.op_str[5:]
            code = code[:i]
            break
        else:
            return
    target = _masked(code, slot)
    if target:
        address, first, second, width = target
        result = dict(kind="cancelled_xor", target=hex(address))
        if width == 4:
            result["mask_stores"] = [hex(first), hex(second)]
        return result


def local_targets(pe, flow):
    calls = {
        int(c["site"], 16): c
        for c in flow["calls"]
        if c["operand"] == "rax" or c["operand"].startswith("qword ptr [rbp ")
    }
    if not calls:
        return {}
    cs = make_cs()
    preds = defaultdict(set)
    blocks = {int(b["start"], 16): b for b in flow["blocks"]}
    starts = sorted(blocks)
    for start, b in blocks.items():
        for dest in b["successors"]:
            preds[int(dest, 16)].add(start)
    found = {}
    for site, call in calls.items():
        pos = bisect_right(starts, site) - 1
        if pos < 0:
            continue
        ins = next(cs.disasm(pe.read_va(site, 15) or b"", site, count=1), None)
        if not ins or _signature(ins) != ("call", call["operand"]):
            continue
        start = starts[pos]
        if site - start > 4096:
            continue
        seq = list(cs.disasm(pe.read_va(start, site - start) or b"", start))
        if start != site and (not seq or seq[-1].address + seq[-1].size != site):
            continue
        visited = {start}
        guarded = False
        result = None
        while len(seq) <= 256:
            if seq:
                result = _resolve(pe, cs, seq, ins)
                if result and (not guarded or result["kind"] == "vtable"):
                    break
                result = None
            if not preds[start]:
                break
            guarded |= len(preds[start]) != 1
            start = min(preds[start])
            if start in visited or start not in blocks:
                break
            visited.add(start)
            end = int(blocks[start]["last"], 16)
            if not 0 <= end - start < 2048:
                break
            prev = [
                i
                for i in cs.disasm(pe.read_va(start, end - start + 15) or b"", start)
                if i.address <= end
            ]
            if not prev or prev[-1].address != end:
                break
            seq = prev + seq
        if result and _code(pe, int(result["target"], 16)):
            found[site] = result
            call["local_target"] = result
    return found


def _virtual_operand(code, i, offset, leaders):
    from iced_x86 import Code, Mnemonic, OpKind, Register

    # Reload the vptr. The previous method could have changed it.
    if i < 6:
        return
    call = code[i]
    if call.memory_base != Register.RBP or call.memory_index != Register.NONE:
        return
    for j in range(i - 1, i - 5, -1):
        save = code[j]
        if (
            save.code == Code.MOV_RM64_R64
            and save.memory_base == Register.RBP
            and save.memory_index == Register.NONE
            and save.memory_displacement == call.memory_displacement
            and save.op1_register == Register.RAX
        ):
            break
        if (
            save.mnemonic not in (Mnemonic.MOV, Mnemonic.LEA)
            or save.op0_kind != OpKind.REGISTER
            or save.op0_register
            not in (
                Register.RCX,
                Register.RDX,
                Register.EDX,
                Register.R8D,
                Register.R9D,
            )
            or save.memory_base == Register.RAX
        ):
            return
    else:
        return
    load = code[j - 1]
    if (
        load.code != Code.MOV_R64_RM64
        or load.memory_base != Register.RAX
        or load.memory_index != Register.NONE
        or load.memory_displacement != offset
    ):
        return
    if any(x.ip in leaders for x in code[j - 1 : i + 1]):
        return
    if (
        sum(
            x.memory_base == Register.RBP
            and x.memory_displacement == call.memory_displacement
            for x in code
        )
        != 2
    ):
        return
    call.memory_base = Register.RAX
    call.memory_displacement = offset
    call.memory_displ_size = 1 if offset < 128 else 8
    del code[j - 1 : j + 1]


def rewrite_calls(pe, flow, instructions, *, simplify=True):
    from iced_x86 import Code, FlowControl, Instruction, MemoryOperand, OpKind, Register

    from ..simplify.junk import simplify_junk
    from .inline import indexed_tables

    local = local_targets(pe, flow)
    retained = {}
    if simplify:
        indexed_tables(pe, flow)
        retained = simplify_junk(pe, flow, instructions, local) or {}
    api = {
        int(c["site"], 16): c["candidate_iat"]
        for c in flow["calls"]
        if "candidate_iat" in c
    }
    leaders = {int(b["start"], 16) for b in flow["blocks"]}
    sites = [
        i
        for i, ins in enumerate(instructions)
        if ins.flow_control == FlowControl.INDIRECT_CALL
    ]
    for i in reversed(sites):
        ins = instructions[i]
        site = ins.ip
        item = local.get(site)
        if item and item["kind"] == "vtable":
            if simplify:
                _virtual_operand(instructions, i, item["offset"], leaders)
            continue
        if item:
            call = Instruction.create_branch(
                Code.CALL_REL32_64, int(item["target"], 16)
            )
        elif (
            site in api
            and ins.code == Code.CALL_RM64
            and (
                ins.op0_kind == OpKind.REGISTER
                or (
                    ins.memory_base in (Register.RBP, Register.RSP)
                    and ins.memory_index == Register.NONE
                    and not ins.has_segment_prefix
                )
            )
        ):
            call = Instruction.create_mem(
                Code.CALL_RM64,
                MemoryOperand(Register.RIP, displ=api[site], displ_size=4),
            )
        else:
            continue
        call.ip = site
        instructions[i] = call
    return retained
