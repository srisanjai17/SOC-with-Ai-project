"""One-shot repair: add `request: Request` to endpoint functions that use
`auth_manager.authenticate_request(request)` (or otherwise reference `request`)
without declaring it. Returns 500 NameError at runtime otherwise."""
import ast
import glob
import re

total = 0
for path in sorted(glob.glob("src/api/routers/*.py")):
    src = open(path, encoding="utf-8", newline="").read()
    tree = ast.parse(src)
    fixes = []  # (lineno, col of '(')
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        params = {a.arg for a in fn.args.args} | {a.arg for a in fn.args.kwonlyargs}
        if "request" in params:
            continue
        uses_request = any(
            isinstance(n, ast.Name) and n.id == "request" and isinstance(n.ctx, ast.Load)
            for n in ast.walk(fn)
        )
        if uses_request:
            fixes.append(fn)
    if not fixes:
        continue
    lines = src.splitlines(keepends=True)
    # process from last to first so earlier line numbers stay valid
    for fn in sorted(fixes, key=lambda f: f.lineno, reverse=True):
        # find the def line and the first '(' after the name
        start = fn.lineno - 1
        # locate name start col on that line (decorator lines may share? fn.lineno points at def)
        seg = "".join(lines[start:start + 8])
        m = re.search(r"\(\s*", seg)
        if not m:
            print(f"SKIP {path}:{fn.lineno} {fn.name}: no paren found")
            continue
        insert_at = start + m.start()
        lines[insert_at] = lines[insert_at][:m.end()] + "request: Request, " + lines[insert_at][m.end():]
        total += 1
        print(f"FIX  {path}:{fn.lineno} {fn.name}")
    open(path, "w", encoding="utf-8", newline="").write("".join(lines))

print(f"\n{total} endpoints patched")
