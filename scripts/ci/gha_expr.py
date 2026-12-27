#!/usr/bin/env python3
"""A small evaluator for the GitHub Actions expressions our workflow tests
read out of the workflow files (`runs-on`, `if`): no `eval`.

The expression is parsed with `ast` (after turning `&&`, `||` and `!` into
Python's `and`, `or` and `not`) and interpreted node by node. Only what
these expressions use is accepted: string, number, boolean and null
literals; context names given by the caller (`github`, `vars`, `inputs`,
...) and attribute access into them (never a name starting with `_`);
`==` and `!=`; `&&`, `||` and `!`; parentheses; the functions `fromJSON`
and `startsWith`; and the status functions `success()`, `always()`,
`cancelled()` and `failure()` when the caller gives their values. A name may
hold a hyphen, as a job id does (`needs.repro-check.result`). Anything else
(a subscript, another call, a lambda, an arithmetic operator) raises
ValueError, so a workflow line can't make a test run code.

Semantics as GitHub's: `&&` and `||` give one of their operands, string
comparison and `startsWith` ignore case, a missing context field reads as
null, an unset `vars` entry as the empty string, and '', 0, false and null
are false.
"""
import ast
import json

FUNCTIONS = ("fromJSON", "startsWith")
STATUS = ("success", "always", "cancelled", "failure")
# A hyphen inside a name (GitHub has no minus operator), held through parsing.
HYPHEN = "x_hyphen_x"


def truthy(value):
    return not (value is None or value is False or value == "" or value == 0)


def _equal(a, b):
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    return a == b


def _starts_with(a, b):
    return isinstance(a, str) and isinstance(b, str) and a.lower().startswith(b.lower())


def _from_json(text):
    if not isinstance(text, str):
        raise ValueError(f"fromJSON of a non-string: {text!r}")
    return json.loads(text)


def _translate(expr):
    """`&&`, `||` and a lone `!` as Python operators, outside string literals."""
    out, i, n = [], 0, len(expr)
    while i < n:
        c = expr[i]
        if c == "'":  # a string literal: '' is an escaped quote
            j = i + 1
            while j < n:
                if expr[j] == "'" and j + 1 < n and expr[j + 1] == "'":
                    j += 2
                    continue
                if expr[j] == "'":
                    break
                j += 1
            if j >= n:
                raise ValueError(f"unterminated string in {expr!r}")
            out.append(repr(expr[i + 1:j].replace("''", "'")))
            i = j + 1
        elif expr.startswith("&&", i):
            out.append(" and ")
            i += 2
        elif expr.startswith("||", i):
            out.append(" or ")
            i += 2
        elif c == "!" and not expr.startswith("!=", i):
            out.append(" not ")
            i += 1
        elif c == "-" and out and out[-1][-1:].isalnum() and i + 1 < n and (expr[i + 1].isalnum() or expr[i + 1] == "_"):
            out.append(HYPHEN)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


class _Unset:
    """`vars.X` for an unset X: the empty string."""


def evaluate(expr, context, status=None):
    """The value of `expr` (with or without `${{ }}`) in `context`, a dict
    from context names to nested dicts and values. `vars` may be a dict whose
    missing keys read as ''. `status`, if given, holds the values of the
    status functions the expression may call (say {"cancelled": False})."""
    text = expr.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    tree = ast.parse(_translate(text).strip(), mode="eval")
    return _node(tree.body, context, status or {})


def _node(n, ctx, status):
    if isinstance(n, ast.Constant) and (n.value is None or isinstance(n.value, (str, int, float, bool))):
        return n.value
    if isinstance(n, ast.Name):
        if n.id in ("true", "false", "null"):
            return {"true": True, "false": False, "null": None}[n.id]
        if n.id not in ctx or HYPHEN in n.id:
            raise ValueError(f"unknown context {n.id!r}")
        return ctx[n.id]
    if isinstance(n, ast.Attribute):
        if n.attr.startswith("_"):
            raise ValueError(f"attribute {n.attr!r} refused")
        attr = n.attr.replace(HYPHEN, "-")
        base = _node(n.value, ctx, status)
        if isinstance(n.value, ast.Name) and n.value.id == "vars":
            return base.get(attr, "") if isinstance(base, dict) else ""
        return base.get(attr) if isinstance(base, dict) else None
    if isinstance(n, ast.BoolOp):
        value = None
        for part in n.values:
            value = _node(part, ctx, status)
            if isinstance(n.op, ast.And) and not truthy(value):
                return value
            if isinstance(n.op, ast.Or) and truthy(value):
                return value
        return value
    if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
        return not truthy(_node(n.operand, ctx, status))
    if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
        same = _equal(_node(n.left, ctx, status), _node(n.comparators[0], ctx, status))
        return same if isinstance(n.ops[0], ast.Eq) else not same
    if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in FUNCTIONS
            and not n.keywords):
        args = [_node(a, ctx, status) for a in n.args]
        if n.func.id == "fromJSON" and len(args) == 1:
            return _from_json(args[0])
        if n.func.id == "startsWith" and len(args) == 2:
            return _starts_with(*args)
    if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in STATUS
            and not n.args and not n.keywords and n.func.id in status):
        return bool(status[n.func.id])
    raise ValueError(f"not an expression this evaluator accepts: {ast.dump(n)[:120]}")


if __name__ == "__main__":
    import unittest

    class Evaluator(unittest.TestCase):
        CTX = {"github": {"event_name": "push", "ref": "refs/heads/Merge-Train/1",
                          "event": {"pull_request": None}},
               "vars": {"SET": '["a","b"]', "EMPTY": ""}, "inputs": {"flag": False}}

        def ev(self, expr):
            return evaluate(expr, self.CTX)

        def test_operands_and_truthiness(self):
            self.assertEqual(self.ev("vars.SET && fromJSON(vars.SET) || 'x'"), ["a", "b"])
            self.assertEqual(self.ev("vars.EMPTY && fromJSON(vars.EMPTY) || 'x'"), "x")
            self.assertEqual(self.ev("vars.UNSET && fromJSON(vars.UNSET) || 'x'"), "x")
            self.assertEqual(self.ev("${{ github.event.pull_request.head.repo.full_name || 'none' }}"), "none")
            self.assertTrue(self.ev("!inputs.flag"))
            self.assertTrue(self.ev("github.event_name != 'pull_request'"))

        def test_case_and_quotes(self):
            self.assertTrue(self.ev("github.event_name == 'PUSH'"))
            self.assertTrue(self.ev("startsWith(github.ref, 'refs/heads/merge-train/')"))
            self.assertEqual(self.ev("'it''s && not || an ! operator'"), "it's && not || an ! operator")

        def test_hyphenated_names_and_status_functions(self):
            ctx = {"needs": {"repro-check": {"result": "success"}, "plan": {"outputs": {"mode": "release"}}}}
            self.assertTrue(evaluate("!cancelled() && needs.repro-check.result == 'success'", ctx, {"cancelled": False}))
            self.assertFalse(evaluate("!cancelled() && needs.repro-check.result == 'success'", ctx, {"cancelled": True}))
            self.assertEqual(evaluate("needs.no-such-job.result || 'x'", ctx), "x")
            self.assertEqual(evaluate("'a-b' == 'A-B'", ctx), True)
            # Not given by the caller, a status function is refused.
            with self.assertRaises(ValueError):
                evaluate("always()", ctx)
            # A minus is still no operator, and the placeholder can't name a context.
            for bad in ("1 - 1", "needs.plan - 1", "x_hyphen_x.a"):
                with self.assertRaises((ValueError, SyntaxError), msg=bad):
                    evaluate(bad, ctx, {"cancelled": False})

        def test_anything_else_is_refused(self):
            for bad in ("github.__class__", "github.event_name.__class__", "().__class__", "open('x')",
                        "[1][0]", "vars['SET']", "1 + 1", "lambda: 1", "fromJSON(vars.SET).__len__",
                        "unknown.x", "github.event_name < 'q'", "startsWith(x='a')"):
                with self.assertRaises((ValueError, SyntaxError), msg=bad):
                    self.ev(bad)

    unittest.main(verbosity=1)
