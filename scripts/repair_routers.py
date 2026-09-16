"""Repair the six routers: remove misplaced 'request: Request, ' insertions,
then re-add the parameter correctly on each def line."""
import glob
import re

TARGETS = [
    "src/api/routers/ai.py", "src/api/routers/alerts.py",
    "src/api/routers/network.py", "src/api/routers/reports.py",
    "src/api/routers/security.py", "src/api/routers/websockets.py",
]
MARK = "request: Request, "


def is_correct_def_insertion(line: str, idx: int) -> bool:
    m = re.match(r"^(\s*)(async\s+)?def\s+\w+\s*\(", line)
    if not m:
        return False
    p = m.end()  # index right after '('
    return line[p:p + len(MARK)] == MARK and idx == p


removed = 0
for path in TARGETS:
    lines = open(path, encoding="utf-8", newline="").read().splitlines(keepends=True)
    out = []
    for line in lines:
        while MARK in line:
            idx = line.index(MARK)
            if is_correct_def_insertion(line, idx):
                break
            line = line[:idx] + line[idx + len(MARK):]
            removed += 1
        out.append(line)
    open(path, "w", encoding="utf-8", newline="").write("".join(out))
print(f"removed {removed} misplaced insertions")

# Phase 2: re-add properly using the def line for each function still missing it
import ast


def find_def_line(lines, name, start):
    pat = re.compile(r"^(\s*)(async\s+)?def\s+" + re.escape(name) + r"\s*\(")
    for i in range(max(0, start - 1), min(start + 30, len(lines))):
        if pat.match(lines[i]):
            return i, pat.match(lines[i])
    return None, None


added = 0
for path in TARGETS:
    src = open(path, encoding="utf-8", newline="").read()
    tree = ast.parse(src)
    todo = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        params = {a.arg for a in fn.args.args}
        if "request" in params:
            continue
        if any(isinstance(n, ast.Name) and n.id == "request" and isinstance(n.ctx, ast.Load) for n in ast.walk(fn)):
            todo.append((fn.name, fn.lineno))
    if not todo:
        continue
    lines = src.splitlines(keepends=True)
    for name, lineno in todo:
        i, m = find_def_line(lines, name, lineno)
        if i is None:
            print(f"MISS {path} {name}")
            continue
        p = m.end()
        lines[i] = lines[i][:p] + "request: Request, " + lines[i][p:]
        added += 1
    open(path, "w", encoding="utf-8", newline="").write("".join(lines))
print(f"re-added {added} request params")
