import ast
import subprocess


def simplify_expression(expression, width, executable):
    """Z3 must prove equivalence at the original bit width."""
    import z3

    if not 1 <= width <= 64:
        raise ValueError("MBA width must be between 1 and 64")
    if not expression.strip() or len(expression) > 4096:
        raise ValueError("empty or oversized MBA expression")
    expression = expression.strip()
    names = {}
    binary = {
        ast.Add: lambda x, y: x + y,
        ast.Sub: lambda x, y: x - y,
        ast.Mult: lambda x, y: x * y,
        ast.BitAnd: lambda x, y: x & y,
        ast.BitOr: lambda x, y: x | y,
        ast.BitXor: lambda x, y: x ^ y,
        ast.LShift: lambda x, y: x << y,
        ast.RShift: z3.LShR,
    }

    def parse(text, new_names):
        def word(node):
            if isinstance(node, ast.Constant) and type(node.value) is int:
                return z3.BitVecVal(node.value, width)
            if isinstance(node, ast.Name):
                if new_names and node.id not in names and len(names) < 8:
                    names[node.id] = z3.BitVec(node.id, width)
                if node.id in names:
                    return names[node.id]
            if isinstance(node, ast.UnaryOp):
                if isinstance(node.op, ast.Invert):
                    return ~word(node.operand)
                if isinstance(node.op, ast.USub):
                    return -word(node.operand)
            if isinstance(node, ast.BinOp) and (op := binary.get(type(node.op))):
                return op(word(node.left), word(node.right))
            raise ValueError("unsupported MBA syntax")

        tree = ast.parse(text, mode="eval").body
        value = word(tree)
        cost = sum(isinstance(n, (ast.BinOp, ast.UnaryOp)) for n in ast.walk(tree))
        return value, cost

    try:
        original, cost = parse(expression, True)
    except (SyntaxError, RecursionError) as exc:
        raise ValueError("invalid MBA expression") from exc
    try:
        result = subprocess.run(
            [
                str(executable),
                "--mba",
                expression,
                "--bitwidth",
                str(width),
                "--max-vars",
                "8",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        return expression
    candidate = result.stdout.strip()
    if result.returncode or not candidate or len(candidate) > 4096:
        return expression
    try:
        simplified, new_cost = parse(candidate, False)
    except (SyntaxError, RecursionError, ValueError):
        return expression
    if new_cost >= cost:
        return expression
    proof = z3.Solver()
    proof.set(timeout=1500)
    proof.add(original != simplified)
    return candidate if proof.check() == z3.unsat else expression
