import ast
import copy
from dataclasses import dataclass
from functools import lru_cache

from .decoy import mba_word

MASK = 0xFFFFFFFF


@dataclass
class VMState:
    r0: int
    r1: int
    r2: int
    pc: int
    dispatch_key: int
    seed: int


def add(a, b):
    return mba_word(0, a, b)


def xor(a, b):
    return mba_word(1, a, b)


def sub(a, b):
    return mba_word(2, a, b)


def inv(a):
    return (3 * ~a) & MASK


def mul3(a):
    shifted = a << 1
    return ((3 * a) ^ (6 * a - (a & ~shifted) + ((a | shifted) - (a & shifted)))) & MASK


def mul_alt(a, c):
    shifted = a << c
    return (
        (shifted - a)
        ^ (
            a * ((1 << c) - 1)
            + (shifted ^ a)
            - 2 * (shifted & a)
            + (shifted | a)
            - (a & shifted)
        )
    ) & MASK


def rol(a, b):
    b &= 31
    return ((a << b) | ((a & MASK) >> ((32 - b) & 31))) & MASK


# Each occurrence of junk() in the expanded macro consumes a fresh sample.
EXPANSIONS = {
    "add": "(((a|b)+(a&b))-(a^b)+((a^b)+2*(a&b))-((a|b)-(a&b))+((a&~b)+(b&~a)+2*(a&b))) ^ ((a|b)-(a&b)) ^ ((a|b)&~(a&b))",
    "xor": "((a&~b)|(~a&b)) ^ ((a|b)-(a&b)) ^ (~(~a&~b)&~(a&b)) ^ (((a|b)&(~a|~b)) + ((a+b)-2*(a&b)))",
    "sub": "(a-b) ^ ((a^(~b^1))+((a^~b)+2*(a&~b)+1)-(a&(a-b))+((a|~b)-~b)) ^ ((a|b)-(a&b))",
    "inv": "(~a) ^ ((~a)+(~a)-2*(~a&a)+(~a)) ^ (~a)",
}


class _Substitute(ast.NodeTransformer):
    def __init__(self, args):
        self.args = args

    def visit_Name(self, node):
        return copy.deepcopy(self.args[node.id]) if node.id in self.args else node


class _ExpandCalls(ast.NodeTransformer):
    def visit_Call(self, node):
        node = self.generic_visit(node)
        if not isinstance(node.func, ast.Name) or node.func.id not in EXPANSIONS:
            return node
        if not any(
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Name)
            and n.func.id in ("junk", "select_case")
            for arg in node.args
            for n in ast.walk(arg)
        ):
            return node
        tree = ast.parse(EXPANSIONS[node.func.id], mode="eval").body
        tree = _Substitute(dict(zip(("a", "b"), node.args))).visit(tree)
        return ast.copy_location(
            ast.BinOp(tree, ast.BitAnd(), ast.Constant(MASK)), node
        )


@lru_cache(maxsize=64)
def _compile_program(program):
    # only bundled handler programs reach exec
    tree = _ExpandCalls().visit(ast.parse(program))
    return compile(ast.fix_missing_locations(tree), "<Obfusk8 v1.6>", "exec")


def word_functions():
    return {
        "add": add,
        "xor": xor,
        "sub": sub,
        "inv": inv,
        "mul3": mul3,
        "mul_alt": mul_alt,
        "rol": rol,
        "u32": lambda n: n & MASK,
    }


def evaluate_handler(name, state, inputs):
    """Apply handler effects in operand order.

    inputs: crc, key, argc, argv0, arg_byte (promoted char), fallback_counter,
    junk(), nop(), pred1(), pred2(value) and mem[32].
    nop() may update state.seed. Each junk() consumes one sample left to right.
    """
    from .handlers import PROGRAMS

    env = {**inputs, **word_functions(), "s": state}
    exec(_compile_program(PROGRAMS[name]), {"__builtins__": {}}, env)


def grid_exit(seed, junk_results):
    """Requires a stable seed and ten junk results in call order."""
    if len(junk_results) != 10:
        raise ValueError("GRID requires ten junk results")
    # MSVC evaluates the final AND before the addition
    values = iter([*junk_results[:8], junk_results[9], junk_results[8]])
    env = {"seed": seed & MASK, "junk": lambda: next(values) & MASK}
    program = _compile_program("result = xor(seed, 0x621D3E17 ^ junk())")
    exec(program, {"__builtins__": {}}, env)
    return env["result"]
