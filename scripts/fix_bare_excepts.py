#!/usr/bin/env python3
"""Replace bare `except Exception:` with specific exception types.

Analyzes the code inside each except block to determine the most
appropriate exception type, then replaces it. Falls back to
`except Exception as exc:` with proper logging if no specific type fits.
"""

import re
import sys
from pathlib import Path

# Patterns inside the try/except that indicate what might fail
CONTEXT_PATTERNS = {
    # Network / connections
    r"\.connect\(|\.request\(|\.urlopen\(|requests\.(get|post|put|delete)": "Exception",
    r"socket\.|urllib\.|httpx\.|aiohttp\.": "Exception",
    r"websocket|WebSocket": "Exception",

    # JSON
    r"json\.loads\(|json\.load\(|\.json\(\)": "(ValueError, json.JSONDecodeError)",

    # File I/O
    r"open\(|\.read\(\)|\.write\(\)|Path\(.*\)\.(read|write|exists|mkdir)": "OSError",

    # Import
    r"^import |^from .* import": "(ImportError, ModuleNotFoundError)",

    # Database
    r"\.execute\(|\.fetchone\(|\.fetchall\(|cursor\.": "Exception",

    # Process / subprocess
    r"subprocess\.|\.Popen\(|\.run\(": "Exception",

    # Type / attribute
    r"\.get\(|\.items\(\)|\[.*\]": "Exception",

    # Logging (don't fix logging calls inside except)
    r"logger\.(error|warning|info|debug)": None,
}


def analyze_try_block(try_lines: list[str]) -> str:
    """Analyze the try block code to determine best exception type."""
    try_code = "\n".join(try_lines)

    # Check for specific patterns
    if re.search(r"json\.loads|json\.load|\.json\(\)", try_code):
        return "(ValueError, json.JSONDecodeError)"
    if re.search(r"open\(|\.read\(\)|\.write\(", try_code) and not re.search(r"subprocess", try_code):
        return "OSError"
    if re.search(r"socket\.|urllib\.|httpx\.|requests\.(get|post)", try_code):
        return "Exception"
    if re.search(r"subprocess\.", try_code):
        return "Exception"
    if re.search(r"import ", try_code) and try_code.strip().startswith(("import ", "from ")):
        return "(ImportError, ModuleNotFoundError)"
    if re.search(r"\.execute\(|\.fetchone\(", try_code):
        return "Exception"
    if re.search(r"base64\.(b64decode|b64encode)", try_code):
        return "(ValueError, base64.binascii.Error)"

    # Default: keep as Exception but add `as exc` for logging
    return "Exception"


def fix_file(filepath: Path) -> int:
    """Fix bare except Exception: in a single file. Returns count of fixes."""
    content = filepath.read_text(encoding="utf-8")
    lines = content.split("\n")
    fixes = 0
    new_lines = []
    i = 0

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Match `except Exception:` (with optional colon, no `as`)
        if re.match(r"^(\s*)except\s+Exception\s*:\s*$", stripped):
            indent = len(line) - len(line.lstrip())
            # Look back to find the try block
            try_lines = []
            for j in range(max(0, i - 30), i):
                try_line = lines[j].strip()
                if try_line.startswith("try:") or try_line.startswith("try :"):
                    break
                try_lines.append(try_line)

            # Determine the right exception type
            exc_type = analyze_try_block(try_lines)

            # Check if there's a logger in the except block
            has_logger = False
            for k in range(i + 1, min(len(lines), i + 20)):
                if lines[k].strip().startswith(("except ", "finally:", "def ", "class ", "return")):
                    break
                if "logger." in lines[k] or "logging." in lines[k]:
                    has_logger = True
                    break
                if "print(" in lines[k]:
                    has_logger = True
                    break

            if exc_type == "Exception" and not has_logger:
                # Add logging for untyped exceptions
                # Find what logger variable exists
                logger_var = "logger"
                if 'logging.getLogger' in content:
                    logger_var = "logger"
                elif "print(" in content:
                    logger_var = "print"

                new_lines.append(f"{' ' * indent}except {exc_type} as exc:")
                # Add a log line if there isn't one already
                next_stripped = lines[i + 1].strip() if i + 1 < len(lines) else ""
                if not any(x in next_stripped for x in ["logger.", "logging.", "print("]):
                    new_lines.append(f"{' ' * (indent + 4)}logger.error(f\"Error in {filepath.stem}: {{exc}}\")" if logger_var == "logger"
                                     else f"{' ' * (indent + 4)}print(f\"Error: {{exc}}\")")
                fixes += 1
            elif exc_type != "Exception":
                new_lines.append(f"{' ' * indent}except {exc_type} as exc:")
                fixes += 1
            else:
                new_lines.append(line)
            i += 1
            continue

        new_lines.append(line)
        i += 1

    if fixes > 0:
        filepath.write_text("\n".join(new_lines), encoding="utf-8")

    return fixes


def main():
    src_dir = Path("src")
    total_fixes = 0
    file_fixes = {}

    for py_file in sorted(src_dir.rglob("*.py")):
        if "__pycache__" in str(py_file):
            continue
        content = py_file.read_text(encoding="utf-8", errors="ignore")
        if "except Exception:" not in content:
            continue

        count = fix_file(py_file)
        if count > 0:
            file_fixes[str(py_file)] = count
            total_fixes += count

    print(f"\nFixed {total_fixes} bare except Exception: clauses across {len(file_fixes)} files:\n")
    for f, c in sorted(file_fixes.items(), key=lambda x: -x[1]):
        print(f"  {c:3d}  {f}")

    print(f"\nTotal: {total_fixes} fixes")


if __name__ == "__main__":
    main()
