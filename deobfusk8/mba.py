import operator


def _linear(expression, mask):
    """Constant term and one coefficient per input bit pair."""
    op, *args = expression
    zero = (0, 0, 0, 0)
    if op == "var":
        return 0, ((0, 1, 0, 1) if args[0] == 0 else (0, 0, 1, 1))
    if op == "num":
        return args[0], zero
    if op == "xor":
        terms = []

        def append(term):
            if term[0] == "xor":
                append(term[1])
                append(term[2])
            else:
                terms.append(_linear(term, mask))

        for arg in args:
            append(arg)
        if None in terms:
            return None
        terms = [(c & mask, tuple(v & mask for v in bits)) for c, bits in terms]
        remaining = []
        for term in terms:
            if term in remaining:
                remaining.remove(term)
            else:
                remaining.append(term)
        if not remaining:
            return 0, zero
        if len(remaining) == 1:
            return remaining[0]
        bits, arithmetic = zero, []
        for term in remaining:
            boolean = _boolean(term, mask)
            if boolean is None:
                arithmetic.append(term)
            else:
                bits = tuple(a ^ b for a, b in zip(bits, boolean))
        if not arithmetic:
            return 0, bits
        if len(arithmetic) == 1 and bits == zero:
            return arithmetic[0]
        return None

    left = _linear(args[0], mask)
    if left is None:
        return None
    if op in ("not", "neg"):
        boolean = _boolean(left, mask)
        if op == "not" and boolean is not None:
            return 0, tuple(1 - value for value in boolean)
        return -left[0] - (op == "not"), tuple(-value for value in left[1])
    right = _linear(args[1], mask)
    if right is None:
        return None
    if op in ("add", "sub"):
        sign = 1 if op == "add" else -1
        return left[0] + sign * right[0], tuple(
            a + sign * b for a, b in zip(left[1], right[1])
        )
    if op in ("mul", "shift"):
        if op == "mul" and left[1] == zero:
            left, right = right, left
        if right[1] != zero or not 0 <= right[0] <= (63 if op == "shift" else 65536):
            return None
        factor = 1 << right[0] if op == "shift" else right[0]
        return left[0] * factor, tuple(value * factor for value in left[1])
    if op in ("or", "and"):
        x, y = _boolean(left, mask), _boolean(right, mask)
        if x is not None and y is not None:
            return 0, tuple((a | b) if op == "or" else (a & b) for a, b in zip(x, y))
    return None


def _boolean(term, mask):
    offset, bits = term
    if not offset and all(bit in (0, 1) for bit in bits):
        return bits
    if offset & mask == mask and not any(bits):
        return (1, 1, 1, 1)
    return None


def simplify_mba(expression, width):
    mask = (1 << width) - 1
    form = _linear(expression, mask)
    if form is None:
        return None
    offset, (neither, x, y, both) = form
    offset = (offset - neither) & mask
    a, b, joint = (
        (x - neither) & mask,
        (y - neither) & mask,
        (both - x - y + neither) & mask,
    )
    left, right = ("var", 0), ("var", 1)

    def scale(factor, term):
        return term if factor == 1 else ("mul", ("num", factor), term)

    if a == b and a and joint in ((-a) & mask, (-2 * a) & mask):
        op = "or" if joint == (-a) & mask else "xor"
        value = scale(a, (op, left, right))
    elif a == offset and a > mask // 2 and b == joint == 0:
        return scale((-a) & mask, ("not", left))
    elif b == offset and b > mask // 2 and a == joint == 0:
        return scale((-b) & mask, ("not", right))
    elif a == 1 and b == mask and not joint:
        value = ("sub", left, right)
    elif b == 1 and a == mask and not joint:
        value = ("sub", right, left)
    else:
        terms = []
        for factor, term in ((a, left), (b, right), (joint, ("and", left, right))):
            if factor:
                terms.append(scale(factor, term))
        value = terms[0] if terms else ("num", offset)
        for term in terms[1:]:
            value = ("add", value, term)
        if not terms:
            return value
    return ("add", value, ("num", offset)) if offset else value


_ARITHMETIC = {
    "add": operator.add,
    "sub": operator.sub,
    "mul": operator.mul,
    "and": operator.and_,
    "or": operator.or_,
    "xor": operator.xor,
    "not": operator.invert,
    "neg": operator.neg,
    "shift": operator.lshift,
}


def _eval_typed(tree, values, solver=None):
    op, (width, _), *args = tree
    mask = (1 << width) - 1
    if op in ("var", "num"):
        if op == "var":
            return values[args[0]]
        return solver.BitVecVal(args[0], width) if solver else args[0] & mask

    def extend(arg):
        size, signed = arg[1]
        value = _eval_typed(arg, values, solver)
        if solver:
            if size > width:
                return solver.Extract(width - 1, 0, value)
            if size < width:
                conv = solver.SignExt if signed else solver.ZeroExt
                return conv(width - size, value)
            return value
        if signed and value & (1 << (size - 1)):
            value -= 1 << size
        return value & mask

    inputs = [extend(arg) for arg in args]
    value = inputs[0] if op == "cast" else _ARITHMETIC[op](*inputs)
    return value if solver else value & mask


def _cost(tree):
    return 1 + sum(_cost(child) for child in tree[2:] if isinstance(child, tuple))


def _typed_candidate(tree, variables, z3):
    limit = _cost(tree)
    if limit < 6:
        return None
    fmt = tree[1]
    width = fmt[0]
    mask = (1 << width) - 1
    zero = (0,) * len(variables)
    offset = _eval_typed(tree, zero)
    constants = {offset}

    def collect(node):
        if node[0] == "num":
            constants.add(node[2] & mask)
        elif node[0] != "var":
            for child in node[2:]:
                collect(child)

    collect(tree)
    if len(constants) > 8:
        return None
    probes = [zero]
    for seed in range(1, 10):
        probes.append(
            tuple(
                (seed * seed * factor + (seed << (size // 2))) & ((1 << size) - 1)
                for (size, _), factor in zip(variables, (0x9E3779B9, 0x85EBCA6B))
            )
        )
    probes.extend(
        tuple(
            ((1 << bits) - 1) if i == index else 0
            for i, (bits, _) in enumerate(variables)
        )
        for index in range(len(variables))
    )
    signature = tuple(_eval_typed(tree, trial) for trial in probes)
    leaves = [("var", spec, i) for i, spec in enumerate(variables)]
    candidates = [("num", fmt, offset)]
    for left in leaves:
        candidates.extend((op, fmt, left) for op in ("cast", "not", "neg"))
        for literal in sorted(constants):
            number = ("num", fmt, literal)
            candidates.extend(
                (op, fmt, left, number) for op in ("add", "sub", "and", "or", "xor")
            )
    if len(leaves) == 2:
        a, b = leaves
        for op in ("add", "sub", "and", "or", "xor"):
            base = (op, fmt, a, b)
            candidates.append(base)
            if offset:
                candidates.append(("add", fmt, base, ("num", fmt, offset)))
        candidates.append(("sub", fmt, b, a))
    matching = [
        candidate
        for candidate in candidates
        if _cost(candidate) < limit
        and tuple(_eval_typed(candidate, trial) for trial in probes) == signature
    ]
    if not matching:
        return None
    atoms = [z3.BitVec(f"v{i}", bits) for i, (bits, _) in enumerate(variables)]
    original = _eval_typed(tree, atoms, z3)
    solver = z3.Solver()
    solver.set(timeout=60)
    for candidate in sorted(matching, key=_cost):
        solver.push()
        solver.add(original != _eval_typed(candidate, atoms, z3))
        equivalent = solver.check() == z3.unsat
        solver.pop()
        if equivalent:
            return candidate
    return None
