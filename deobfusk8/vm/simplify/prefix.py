import operator

from iced_x86 import (
    Code,
    Decoder,
    FlowControl,
    InstructionInfoFactory,
    MemorySizeExt,
    Mnemonic,
    OpAccess,
    OpKind,
    Register,
    RegisterExt,
)

from ..generator import leaf_operation
from .consumers import _SUB
from .junk import _slot

_TRIPLE = bytes.fromhex("894c24088b4424088b4c24088d0448c3")
_REGS = {
    Register.EAX,
    Register.ECX,
    Register.EDX,
    Register.RAX,
    Register.RCX,
    Register.RDX,
}


def _boundary(pe, flow, code):
    if (
        len(code) < 4
        or code[0].mnemonic != Mnemonic.NOP
        or code[0].next_ip != code[1].ip
    ):
        return
    folded = {
        int(x["site"], 16): int(x["target"], 16) for x in flow["constant_branches"]
    }
    for j, tail in enumerate(code[:-1]):
        if tail.ip not in folded or folded[tail.ip] != code[j + 1].ip or j < 3:
            continue
        if [str(x) for x in code[j - 2 : j]] != ["xor eax,eax", "test eax,eax"]:
            continue
        end = code[j + 1].ip
        if end - tail.ip not in (2, 6):
            continue
        branch = Decoder(
            64, pe.read_va(tail.ip, end - tail.ip) or b"", ip=tail.ip
        ).decode()
        if branch.mnemonic != Mnemonic.JNE or branch.near_branch_target != code[1].ip:
            continue
        crossings = [
            (int(b["last"], 16), int(dst, 16))
            for b in flow["blocks"]
            for dst in b["successors"]
            if (int(b["start"], 16) < end) != (int(dst, 16) < end)
        ]
        if crossings == [(tail.ip, end)]:
            return j + 1


def _exit(pe, prefix, seed):
    for j in range(max(0, len(prefix) - 34), len(prefix) - 2):
        ins = prefix[j]
        if ins.code != Code.XOR_EAX_IMM32:
            continue
        if ins.immediate32 == 0x621D3E17:
            if (
                prefix[j + 1].code != Code.XOR_R32_RM32
                or prefix[j + 1].op0_register != Register.EAX
            ):
                continue
            store = j + 2
        elif ins.immediate32 in (0xC0FFEE, 0xFEEDF00D) and j + 6 < len(prefix):
            if (
                not _slot(prefix[j + 1])
                or prefix[j + 1].op0_register != Register.ECX
                or list(map(str, prefix[j + 2 : j + 4]))
                != ["xor eax,ecx", "mov edx,eax"]
                or prefix[j + 4].op0_register != Register.ECX
                or prefix[j + 5].code != Code.CALL_REL32_64
                or leaf_operation(pe, prefix[j + 5].near_branch_target)
                is not operator.xor
            ):
                continue
            store = j + 6
        else:
            continue
        load = prefix[j + 1 if store == j + 2 else j + 4]
        write = prefix[store]
        if (
            all(
                x.is_ip_rel_memory_operand and x.ip_rel_memory_address == seed
                for x in (load, write)
            )
            and write.code == Code.MOV_RM32_R32
            and write.op1_register == Register.EAX
        ):
            return True
    return False


def _fresh_inputs(prefix, body):
    info = InstructionInfoFactory()
    live = set()
    for ins in reversed(prefix):
        if ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
            break
        for reg in info.info(ins).used_registers():
            full = RegisterExt.full_register(reg.register)
            if full in (Register.RCX, Register.RDX) and reg.access == OpAccess.WRITE:
                live.add(full)
    for ins in body:
        if not live:
            return True
        if ins.flow_control != FlowControl.NEXT:
            return False
        writes = set()
        for reg in info.info(ins).used_registers():
            full = RegisterExt.full_register(reg.register)
            if full in live:
                if reg.access != OpAccess.WRITE or reg.register != full:
                    return False
                writes.add(full)
        live -= writes
    return not live


def _isolated(pe, prefix, body, retained, seed):
    sites = [
        j for j, x in enumerate(prefix) if x.flow_control == FlowControl.INDIRECT_CALL
    ]
    if len(sites) != 2 or any(
        j < 11
        or retained.get(prefix[j].ip) != seed
        or prefix[j - 8].code != Code.CALL_REL32_64
        for j in sites
    ):
        return False
    clock = prefix[sites[0] - 8].near_branch_target
    if prefix[sites[1] - 8].near_branch_target != clock:
        return False
    # watch for two DWORDs sharing an 8-byte slot
    scratch = set()
    for x in prefix:
        if x.code == Code.CALL_REL32_64:
            target = x.near_branch_target
            if (
                target != clock
                and not leaf_operation(pe, target)
                and not any(
                    pe.read_va(target, len(raw)) == raw for raw in (_SUB, _TRIPLE)
                )
            ):
                return False
            continue
        if x.flow_control == FlowControl.INDIRECT_CALL:
            continue
        if x.flow_control in (
            FlowControl.CONDITIONAL_BRANCH,
            FlowControl.UNCONDITIONAL_BRANCH,
        ):
            continue
        if x.mnemonic not in (
            Mnemonic.MOV,
            Mnemonic.MOVSX,
            Mnemonic.LEA,
            Mnemonic.ADD,
            Mnemonic.XOR,
            Mnemonic.AND,
            Mnemonic.OR,
            Mnemonic.SHR,
            Mnemonic.SHL,
            Mnemonic.IMUL,
            Mnemonic.INC,
            Mnemonic.DEC,
            Mnemonic.CMP,
            Mnemonic.TEST,
            Mnemonic.DIV,
            Mnemonic.NOP,
            Mnemonic.RDTSC,
        ):
            return False
        if x.op_count and x.op0_kind == OpKind.REGISTER and x.op0_register not in _REGS:
            return False
        if x.memory_base == Register.NONE:
            if x.op_count and x.op0_kind == OpKind.MEMORY:
                return False
            continue
        if _slot(x):
            if (
                x.memory_base != Register.RSP
                or x.mnemonic == Mnemonic.LEA
                or x.memory_displacement < 32
            ):
                return False
            scratch.update(
                range(
                    x.memory_displacement,
                    x.memory_displacement + MemorySizeExt.size(x.memory_size),
                )
            )
        elif x.is_ip_rel_memory_operand:
            if x.mnemonic != Mnemonic.LEA and x.ip_rel_memory_address != seed:
                return False
        elif x.mnemonic != Mnemonic.LEA and str(x) != "movsx eax,byte ptr [rcx+rax]":
            return False
    for j, x in enumerate(body):
        if x.memory_base == Register.RBP:
            return False
        if x.memory_base != Register.RSP:
            continue
        start = x.memory_displacement
        if x.memory_index:
            # /Od sometimes emits MOV + IMUL for a constant index
            for k in range(j - 1, max(-1, j - 5), -1):
                mul = body[k]
                if mul.op0_register != x.memory_index:
                    continue
                if (
                    k == 0
                    or mul.code
                    not in (Code.IMUL_R64_RM64_IMM8, Code.IMUL_R64_RM64_IMM32)
                    or mul.op1_register != x.memory_index
                ):
                    return False
                init = body[k - 1]
                if (
                    init.code != Code.MOV_R32_IMM32
                    or init.op0_register - Register.EAX != x.memory_index - Register.RAX
                    or mul.immediate(2) > 0x7FFFFFFF
                ):
                    return False
                if any(
                    t.flow_control != FlowControl.NEXT
                    or t.op0_register in (x.memory_index, init.op0_register)
                    for t in body[k + 1 : j]
                ):
                    return False
                start += init.immediate32 * mul.immediate(2) * x.memory_index_scale
                break
            else:
                return False
        if not scratch.isdisjoint(
            range(start, start + max(1, MemorySizeExt.size(x.memory_size)))
        ):
            return False
    return True


def seed_prefix_end(pe, flow, code, retained, seed):
    end = _boundary(pe, flow, code)
    if not end:
        return
    prefix, body = code[:end], code[end:]
    if (
        _fresh_inputs(prefix, body)
        and _exit(pe, prefix, seed)
        and _isolated(pe, prefix, body, retained, seed)
    ):
        return end


def _overwrite(code):
    for x in code:
        if x.mnemonic != Mnemonic.NOP:
            return str(x) == "xor eax,eax" or (
                x.code == Code.MOV_R32_RM32
                and x.op0_register == Register.EAX
                and _slot(x)
            )
    return False


def _observable(pe, code, seed):
    for j, x in enumerate(code):
        if not x.is_ip_rel_memory_operand or x.ip_rel_memory_address != seed:
            continue
        if x.code == Code.MOV_RM32_R32 and x.op1_register == Register.EAX:
            continue
        # only the stock exit can read the seed without exposing the update
        if j == 0 or j + 3 >= len(code):
            return True
        arg, load, call, store = code[j - 1 : j + 3]
        if not (
            arg.code == Code.MOV_R32_IMM32
            and arg.op0_register == Register.EDX
            and load.code == Code.MOV_R32_RM32
            and load.op0_register == Register.ECX
            and call.code == Code.CALL_REL32_64
            and leaf_operation(pe, call.near_branch_target)
            and store.code == Code.MOV_RM32_R32
            and store.is_ip_rel_memory_operand
            and store.ip_rel_memory_address == seed
            and store.op1_register == Register.EAX
            and all(
                a.next_ip == b.ip for a, b in zip(code[j - 1 : j + 2], code[j : j + 3])
            )
            and _overwrite(code[j + 3 :])
        ):
            return True
    return False


def choose_prefixes(pe, candidates, seed):
    """Propagate seed reads back through wrapper calls."""
    wrappers = {
        entry for entry, item in candidates if item.get("native_body_candidate")
    }
    callers = {}
    blocked = set()
    eligible = set()
    for entry, item in candidates:
        body = item.get("native_body_candidate") or {}
        code = body.pop("_seed_view", None)
        end = body.pop("_prefix_end", None)
        flow = body.get("normal_flow", {})
        if code and end and not _observable(pe, code[end:], seed):
            eligible.add(entry)
        positions = {ins.ip: j for j, ins in enumerate(code or ()) if ins.ip}
        for call in flow.get("calls", ()):
            target = (call.get("local_target") or {}).get("target") or call.get(
                "operand", ""
            )
            if not target.startswith("0x"):
                continue
            callee = int(target, 16)
            if callee not in wrappers:
                continue
            callers.setdefault(callee, set()).add(entry)
            pos = positions.get(int(call["site"], 16))
            if pos is None or _observable(pe, code[pos + 1 :], seed):
                blocked.add(callee)
                continue
            # A read above this write still counts on the next iteration.
            if any(
                ins.flow_control
                in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)
                and positions.get(ins.near_branch_target, -1) <= pos
                for ins in code[pos + 1 :]
            ):
                blocked.add(callee)
    todo = list(blocked)
    while todo:
        caller = todo.pop()
        for callee, parents in callers.items():
            if caller in parents and callee not in blocked:
                blocked.add(callee)
                todo.append(callee)
    return (eligible & callers.keys()) - blocked
