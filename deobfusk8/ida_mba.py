from functools import lru_cache


def install_mba(entries, simplify_mba, typed_candidate):
    import ida_hexrays as h
    import ida_nalt
    import ida_typeinf

    try:
        import z3
    except ImportError:
        z3 = None

    if not h.init_hexrays_plugin():
        return None
    input_path = ida_nalt.get_input_file_path()
    operators = {
        h.cot_add: "add",
        h.cot_sub: "sub",
        h.cot_mul: "mul",
        h.cot_shl: "shift",
        h.cot_band: "and",
        h.cot_bor: "or",
        h.cot_xor: "xor",
        h.cot_bnot: "not",
        h.cot_neg: "neg",
    }
    cot = {name: op for op, name in operators.items()}
    cot["cast"] = h.cot_cast
    binary = {op for op in operators.values() if op not in ("not", "neg")}
    types = {
        (bits, signed): getattr(ida_typeinf, f"BTF_{'' if signed else 'U'}INT{bits}")
        for bits in (8, 16, 32, 64)
        for signed in (False, True)
    }

    @lru_cache(maxsize=4096)
    def prove(tree, variables):
        return typed_candidate(tree, variables, z3)

    def cost(tree):
        return 1 + sum(cost(child) for child in tree[1:] if isinstance(child, tuple))

    class Simplify(h.ctree_visitor_t):
        def __init__(self, func):
            super().__init__(h.CV_FAST | h.CV_POST)
            self.func = func

        def typed(self, expr):
            if z3 is None:
                return None
            leaves, specs = {}, []
            fuel = 48
            has_bitwise = has_arithmetic = False

            def read(node):
                nonlocal fuel, has_bitwise, has_arithmetic
                fuel -= 1
                if fuel <= 0 or not node.type.is_integral():
                    return None
                spec = node.type.get_size() * 8, bool(node.type.is_signed())
                if spec not in types:
                    return None
                if node.op == h.cot_num:
                    return ("num", spec, node.numval())
                if node.op == h.cot_var:
                    idx = node.v.idx
                    if self.func.get_lvars()[idx].type().is_volatile():
                        return None
                    key = idx, spec
                    if key not in leaves:
                        if len(leaves) == 2:
                            return None
                        leaves[key] = len(leaves), node
                        specs.append(spec)
                    return ("var", spec, leaves[key][0])
                op = "cast" if node.op == h.cot_cast else operators.get(node.op)
                if op is None:
                    return None
                x = read(node.x)
                if x is None:
                    return None
                has_bitwise |= op in ("and", "or", "xor", "not")
                has_arithmetic |= op in ("add", "sub", "mul", "shift", "neg")
                if op not in binary:
                    return op, spec, x
                y = read(node.y)
                if op == "shift" and (y is None or y[0] != "num" or y[2] >= spec[0]):
                    return None
                return (op, spec, x, y) if y is not None else None

            program = read(expr)
            if program is None or not (has_bitwise and has_arithmetic) or not leaves:
                return None
            root = prove(program, tuple(specs))
            if root is None:
                return None
            variables = dict(leaves.values())

            def make(tree):
                op, (bits, signed), *args = tree
                if op == "var":
                    return h.cexpr_t(variables[args[0]])
                if op == "num":
                    return h.make_num(
                        args[0], self.func, expr.ea, -1, signed, bits // 8
                    )
                result = h.cexpr_t()
                result.op, result.ea = cot[op], expr.ea
                result.type.create_simple_type(types[tree[1]])

                def operand(arg):
                    if op == "cast" or arg[1][0] == bits:
                        return make(arg)
                    return make(("cast", (bits, signed), arg))

                x = operand(args[0])
                result.x = x
                x.thisown = False
                if len(args) == 2:
                    y = operand(args[1])
                    result.y = y
                    y.thisown = False
                return result

            return make(root)

        def leave_expr(self, expr):
            if expr.op not in operators or not expr.type.is_integral():
                return 0
            size = expr.type.get_size()
            if size not in (1, 2, 4, 8):
                return 0
            leaves = {}
            fuel = 96

            def read(node):
                nonlocal fuel
                fuel -= 1
                if fuel <= 0:
                    return None
                if node.op == h.cot_num:
                    value = node.numval()
                    width = node.type.get_size() * 8
                    if node.type.is_signed() and 0 < width <= 64:
                        value = value & ((1 << width) - 1)
                        if value & (1 << (width - 1)):
                            value -= 1 << width
                    return "num", value
                if node.type.get_size() != size or not node.type.is_integral():
                    return None
                if node.op == h.cot_var:
                    idx = node.v.idx
                    if self.func.get_lvars()[idx].type().is_volatile():
                        return None
                    if idx not in leaves:
                        if len(leaves) == 2:
                            return None
                        leaves[idx] = len(leaves), node
                    return ("var", leaves[idx][0])
                if node.op == h.cot_cast:
                    return read(node.x)
                op = operators.get(node.op)
                if op is None:
                    return None
                x = read(node.x)
                if x is None:
                    return None
                if op in ("not", "neg"):
                    return op, x
                y = read(node.y)
                if op == "shift" and (y is None or y[0] != "num" or y[1] >= 8 * size):
                    return None
                return (op, x, y) if y is not None else None

            original = read(expr)
            simple = (
                simplify_mba(original, 8 * size)
                if original and cost(original) >= 5
                else None
            )

            def make(tree):
                op, *args = tree
                if op == "var":
                    return h.cexpr_t(variables[args[0]])
                if op == "num":
                    return h.make_num(args[0], self.func, expr.ea, -1, False, size)
                result = h.cexpr_t()
                result.op, result.ea, result.type = cot[op], expr.ea, expr.type
                x = make(args[0])
                result.x = x
                x.thisown = False
                if len(args) == 2:
                    y = make(args[1])
                    result.y = y
                    y.thisown = False
                return result

            if simple is not None and cost(simple) < cost(original):
                variables = dict(leaves.values())
                replacement = make(simple)
            else:
                replacement = self.typed(expr)
            if replacement is None:
                return 0
            replacement.type = expr.type
            expr.swap(replacement)
            return 0

    class Hooks(h.Hexrays_Hooks):
        def maturity(self, func, stage):
            if (
                stage == h.CMAT_FINAL
                and func.entry_ea in entries
                and ida_nalt.get_input_file_path() == input_path
            ):
                Simplify(func).apply_to(func.body, None)
            return 0

    hook = Hooks()
    hook.hook()
    return hook
