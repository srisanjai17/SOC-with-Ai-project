"""Split dashboard.js into focused lazy-load modules with correct boundaries."""
from pathlib import Path

# Read original from git
import subprocess
src = subprocess.check_output(
    ["git", "show", "HEAD:static/dashboard.js"],
    cwd=str(Path(__file__).resolve().parent.parent)
).decode("utf-8")
lines = src.splitlines(keepends=True)
total = len(lines)
print(f"Source: {total} lines")

# Find actual boundaries
core_end = None
watchdog_start = None
for i, line in enumerate(lines, 1):
    if line.strip() == "/* Network Admin Watchdog */":
        watchdog_start = i
        core_end = i - 1
        break

if not watchdog_start:
    print("ERROR: Could not find Network Admin Watchdog boundary")
    exit(1)

ui_start = watchdog_start + 1262  # Approximate
# Find the actual end of watchdog section
for i in range(watchdog_start, total):
    line = lines[i].strip()
    if line.startswith("function openReportModal") or line.startswith("function generateSOCReport"):
        ui_start = i
        break

print(f"Boundaries: core=1-{core_end}, watchdog={watchdog_start}-{ui_start-1}, ui={ui_start}-{total}")

OUT = Path("static/modules")
OUT.mkdir(exist_ok=True)

modules = {
    "core.js": (1, core_end, "Core utilities, auth, fetch, CSRF, theme, search, toast, keyboard"),
    "watchdog.js": (watchdog_start, ui_start - 1, "Network admin watchdog, alerts, feedback, compliance"),
    "ui.js": (ui_start, total, "Reports, command palette, notifications, metrics, utilities"),
}

for name, (start, end, desc) in modules.items():
    chunk = lines[start - 1 : end]
    content = "".join(chunk)
    OUT.joinpath(name).write_text(content, encoding="utf-8")
    size = len(content.encode("utf-8"))
    line_count = end - start + 1
    print(f"  {name:20s}: lines {start:4d}-{end:4d} ({line_count:5d} lines, {size:7d} bytes)")

# Verify
for name in modules:
    content = OUT.joinpath(name).read_text(encoding="utf-8")
    has_auth = "authFetch" in content
    has_setText = "setText" in content
    print(f"  {name:20s}: authFetch={has_auth} setText={has_setText}")

total_new = sum(OUT.joinpath(n).stat().st_size for n in modules)
print(f"\nTotal modules: {total_new:,} bytes")
