import re
from dataclasses import dataclass
from struct import pack, unpack_from

from .words import _compile_program, add, inv, sub, word_functions, xor


@dataclass
class DispatchFrame:
    i: int
    opaque: int
    selector: int = 0
    direct_seed: int = 0
    epi: int = 0
    salt: int = 0
    encoded: int = 0
    jumps: int = 0
    limit: int = 0
    running: bool = False


@dataclass(frozen=True)
class Case:
    effect: str
    target: str | None
    guard: str | None = None
    other: str | None = None
    after: str = ""
    assume: str | None = None


# ENCODE_STATE takes the enum value before decoding the switch index
DCFF = (
    Case("", "select_case()", after="fake_frame()"),
    Case("s.r0 = add(s.r0, v.i ^ 0x1111)\ns.r1 = xor(s.r1, s.pc)", "12"),
    Case(
        "s.dispatch_key = mul3(add(s.dispatch_key, v.i | 3))\njunk()",
        "6",
        "pred2(s.dispatch_key ^ v.i)",
        "3",
    ),
    Case("s.r2 = sub((s.r2 | v.i) ^ (0xabc + line), 3)", "12"),
    Case(
        "s.r0 = xor(s.r0, v.direct_seed)\nv.selector = add(v.selector, 1) % 10",
        "0",
        "pred2(v.selector)",
        "12",
        assume="false",
    ),
    Case(
        "v.direct_seed = add(v.direct_seed, s.r0 ^ s.r2)\ns.pc = u32(add(s.pc, 2) + 3) % 30",
        "12",
    ),
    Case("s.r1 = inv(xor(s.r1, junk()))", "1", "((v.opaque ^ v.i) % 3) == 0", "12"),
    Case(
        "s.r0 = mul_alt(s.r0, 2) if pred2(s.dispatch_key) else xor(s.r0, 7)",
        "13",
        assume="false_effect",
    ),
    Case("s.r2 = rol(s.r2, 1)\nv.opaque = xor(v.opaque, v.direct_seed)", "2"),
    Case(
        "s.dispatch_key = add(s.dispatch_key, sub(s.r0, s.r1))\nv.direct_seed = inv(v.direct_seed)",
        "12",
    ),
    Case("s.pc = xor(s.pc, junk() ^ v.direct_seed) % 30", "13"),
    Case("nop()", "13", after="fake_frame()", assume="entry"),
    Case("nop()\nv.opaque = xor(v.opaque, v.i ^ s.pc)", "13", after="fake_frame()"),
    Case("v.running = False", None),
    Case("junk()\ns.r1 = add(s.r1, junk() ^ v.i)", "(junk() ^ v.opaque ^ v.i) % 16"),
    Case(
        "s.dispatch_key = inv(s.dispatch_key ^ junk() ^ v.i)", "5", "pred2(s.r0)", "12"
    ),
)
EPD = (
    Case("", "select_case()"),
    Case("v.epi = add(v.epi, junk() ^ v.i)", "10"),
    Case(
        "v.epi = sub(v.epi, s.pc + line)", "4", "not pred2(v.epi)", "3", assume="true"
    ),
    Case("v.epi = xor(v.epi, s.dispatch_key)\ns.r0 = xor(s.r0, v.epi)", "10"),
    Case(
        "v.epi = inv(v.epi)\ns.r1 = add(s.r1, v.epi)\nv.selector = add(v.selector, 2) % 8",
        "0",
    ),
    Case(
        "v.epi = rol(v.epi, (v.i % 2) + 1)\njunk()",
        "1",
        "((v.opaque ^ v.i) % 4) == 0",
        "11",
    ),
    Case("s.r2 = xor(s.r2, v.epi + argc)", "10"),
    Case(
        "s.dispatch_key = add(s.dispatch_key, v.epi ^ s.pc)\nv.opaque = xor(v.opaque, s.r0)",
        "11",
    ),
    Case(
        "v.epi = u32(mul3(v.epi) ^ junk())\nnop()",
        "2",
        "pred2(v.epi)",
        "10",
        assume="false",
    ),
    Case("", "11", assume="entry"),
    Case("nop()\nv.epi = add(v.epi, v.i ^ s.dispatch_key)", "11"),
    Case("v.running = False", None),
    Case(
        "junk()\nv.epi = xor(v.epi, v.i + junk())",
        "(junk() ^ v.opaque ^ v.i ^ v.epi) % 14",
    ),
    Case("s.r2 = xor(s.r2, junk() ^ v.i ^ v.epi)", "10"),
)
CASES = {"dcff": DCFF, "epd": EPD}


def key(layout, s, v, salt, stamp):
    if len(stamp) != 8:
        raise ValueError("expected eight build-time bytes")
    if layout == "dcff":
        a = add(
            v.i * add(0xADDECFFA, salt ^ stamp[0]),
            s.dispatch_key ^ stamp[(v.i ^ salt) & 7],
        )
        b = sub(
            v.opaque * sub(0x10CCFB1A, salt ^ stamp[1]),
            s.pc ^ s.r0 ^ s.r1 ^ s.r2 ^ salt ^ stamp[2],
        )
    elif layout == "epd":
        a = sub(
            v.i * xor(0xBEEFB00B, salt ^ stamp[3]),
            v.epi ^ stamp[(v.i ^ v.epi ^ salt) & 7],
        )
        b = add(
            v.opaque * inv(0xF00DBAAC + salt),
            s.dispatch_key ^ s.r1 ^ s.r2 ^ v.epi ^ salt ^ stamp[4],
        )
    else:
        raise ValueError("unknown ICFF layout")
    return xor(a, b)


def case_program(layout, index):
    cases = CASES[layout]
    if not 0 <= index < len(cases):
        raise ValueError("case index out of range")
    c = cases[index]
    lines = c.effect.splitlines()
    if c.target is not None:

        value = f"xor({c.target}, encode_key())"
        if c.guard:
            value = f"{value} if {c.guard} else xor({c.other}, encode_key())"
        lines.extend(["v.encoded = " + value, "v.salt = salt"])
    lines.extend(c.after.splitlines())
    return "\n".join(lines)


def evaluate_case(
    layout,
    index,
    state,
    frame,
    *,
    salt,
    stamp,
    line,
    argc,
    junk,
    nop,
    fake_frame,
    pred2,
):
    ext = {
        **word_functions(),
        "junk": junk,
        "s": state,
        "v": frame,
        "salt": salt,
        "stamp": stamp,
        "line": line,
        "argc": argc,
        "nop": nop,
        "fake_frame": fake_frame,
        "pred2": pred2,
    }

    def select_case():
        expr = (
            "mapped = xor(v.selector, v.opaque ^ junk())"
            if layout == "dcff"
            else "mapped = xor(v.selector, v.opaque ^ junk() ^ 2542)"
        )
        exec(_compile_program(expr), {"__builtins__": {}}, ext)
        value = ext["mapped"]
        if layout == "dcff":
            return 1 + add(value, stamp[value & 7] ^ 2475) % 10
        return 1 + (add(value, (stamp + b"\0")[(value & 7) + 1]) & 7)

    ext.update(
        select_case=select_case,
        encode_key=lambda: key(layout, state, frame, salt, stamp),
    )
    exec(_compile_program(case_program(layout, index)), {"__builtins__": {}}, ext)


def next_case(layout, state, frame, stamp):
    """Case index, -1 for default, None for loop exit."""
    if not frame.running or frame.jumps >= frame.limit:
        return None
    decoded = xor(frame.encoded, key(layout, state, frame, frame.salt, stamp))
    return decoded if decoded < len(CASES[layout]) else -1


HEAD_EFFECT = {
    "dcff": "v.opaque = xor(v.opaque, decoded ^ v.i ^ v.selector ^ junk())\nfake_frame()",
    "epd": "v.opaque = add(v.opaque, decoded ^ v.i ^ v.selector ^ v.epi ^ junk())",
}


def enter_case(layout, state, frame, stamp, *, junk, fake_frame):
    """Even the default case advances the seed."""
    if not frame.running or frame.jumps >= frame.limit:
        return None
    frame.jumps += 1
    decoded = xor(frame.encoded, key(layout, state, frame, frame.salt, stamp))
    env = {
        **word_functions(),
        "v": frame,
        "decoded": decoded,
        "junk": junk,
        "fake_frame": fake_frame,
    }
    exec(_compile_program(HEAD_EFFECT[layout]), {"__builtins__": {}}, env)
    return decoded if decoded < len(CASES[layout]) else -1


def start_loop(
    layout, state, frame, stamp, *, selector_counter, salt, junk, fake_frame
):
    if layout == "dcff":
        selector = (
            (
                frame.direct_seed
                ^ (frame.i * (0x1F1F1F1F + selector_counter))
                ^ (frame.opaque << (frame.i % 2 + 2))
            )
            & 0xFFFFFFFF
        ) % 10
        frame.opaque = add(frame.opaque, selector)
        fake_frame()
    elif layout == "epd":
        selector = (
            frame.epi ^ frame.opaque ^ selector_counter ^ (frame.i * 0x7654321)
        ) & 7
        frame.opaque = xor(frame.opaque, selector ^ frame.epi)
    else:
        raise ValueError("unknown ICFF layout")
    frame.salt = salt
    frame.encoded = xor(0, key(layout, state, frame, salt, stamp))
    frame.running = True
    frame.limit = 15 + (junk() & 15) if layout == "dcff" else 12 + (junk() & 7)
    frame.jumps = 0
    frame.selector = selector


def _salt_writes(pe, graph, switch, cs):
    cmp_va = int(switch["compare"], 16)
    cmp = next(cs.disasm(pe.read_va(cmp_va, 16) or b"", cmp_va, count=1), None)
    if not cmp or not cmp.op_str.startswith("dword ptr [rbp"):
        return {}
    disp = cmp.operands[0].mem.disp + 4
    token = b"\xc7\x85" + pack("<i", disp)
    text, base = pe.text["data"], pe.text["va"]
    cases = [int(s, 16) for s in switch["cases"]]
    stops = set(cases) | {cmp_va, int(switch["jump"], 16), int(switch["default"], 16)}
    found = {}
    for idx, entry in enumerate(cases):
        todo, seen, values = [entry], set(), set()
        while todo:
            start = todo.pop()
            if (
                start in seen
                or start not in graph.blocks
                or (start in stops and start != entry)
            ):
                continue
            seen.add(start)
            end = graph.blocks[start]
            offset = text.find(token, start - base, end - base + len(token))
            if offset >= 0 and offset + 10 <= len(text):
                loc = base + offset
                if any(
                    a == loc and size == 10 and op == "mov"
                    for a, size, op, _ in cs.disasm_lite(
                        text[start - base : offset + 10], start
                    )
                ):
                    values.add(unpack_from("<I", text, offset + 6)[0])
                    continue
            todo.extend(graph.successors.get(start, ()))
        if len(values) == 1:
            found[idx] = values.pop()
    return found


def wrapper_line(pe, switch, layout):
    # PRED2 adds __LINE__ to 0xDEADBEEF
    pred_cases = (2, 4, 7, 15) if layout == "dcff" else (2, 8)
    entries = [int(a, 16) for a in switch["cases"]]
    bounds = sorted(set(entries + [int(switch["default"], 16)]))
    lines = []
    for i in pred_cases:
        start = entries[i]
        end = next((v for v in bounds if v > start), start + 65536)
        data = pe.read_va(start, min(end - start, 65536)) or b""
        candidates = set()
        for m in re.finditer(rb"\x33\xc1\x3d(.{4})", data, re.S):
            value = unpack_from("<I", m[1])[0] - 0xDEADBEEF
            if 0 < value <= 0xFFFFFF:
                candidates.add(value)
        if candidates:
            lines.append(candidates)
    common = set.intersection(*lines) if len(lines) >= 2 else set()
    return next(iter(common)) if len(common) == 1 else None


def switch_semantics(pe, graph, switch, cs):
    layout = switch["candidate_state_layout"]
    salts = _salt_writes(pe, graph, switch, cs)
    pred_cases = (2, 4, 7, 15) if layout == "dcff" else (2, 8)
    rules = []
    for i, case in enumerate(CASES[layout]):
        rule = {
            "state": i,
            "name": switch["state_names"][i],
            "address": switch["cases"][i],
            "program": case_program(layout, i).splitlines(),
        }
        if rule["address"] == switch["default"]:
            rule["shares_native_default"] = True
        if case.target is not None:
            rule["encode_salt"] = salts.get(i)
        if i in pred_cases and i in salts:
            rule["predicate_counter"] = salts[i] + (
                -1 if layout == "dcff" and i == 7 else 1
            )
        if case.assume:
            rule["compiler_assumes_unreachable"] = case.assume
        rules.append(rule)
    return {
        "layout": layout,
        "wrapper_line": wrapper_line(pe, switch, layout),
        "case_rules": rules,
        "head_effect": HEAD_EFFECT[layout].splitlines(),
        "jump_limit": "15 + (junk() & 15)" if layout == "dcff" else "12 + (junk() & 7)",
        "loop_guard": "running and jumps < limit",
        "redispatch": "decoded = xor(encoded, key(layout, state, frame, frame.salt, build_time))",
        "destination": "cases[decoded] if decoded < len(cases) else default",
        "out_of_range": {
            "address": switch["default"],
            "compiler_assumes_unreachable": True,
            "source_effect": [
                "nop()",
                (
                    "seh_effect()"
                    if layout == "dcff"
                    else "seh_effect() if pred2(v.epi) else runtime()"
                ),
                "v.running = False",
            ],
        },
    }


def fake_prologue(frame, seed_address, junk, nop):
    bp = seed_address - (junk() & 255)
    sp = bp - (junk() & 127) - 16
    frame.opaque = xor(frame.opaque, bp ^ sp)
    nop()
