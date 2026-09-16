"""Replace print() with logger in integration modules."""
import re
import os

FILES = [
    "src/integration/elk.py",
    "src/integration/splunk.py",
    "src/integration/xsoar.py",
    "src/soar/phantom.py",
]

for filepath in FILES:
    full = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), filepath)
    if not os.path.exists(full):
        print(f"SKIP {filepath} - not found")
        continue
    
    with open(full, "r", encoding="utf-8") as f:
        content = f.read()
    
    # Add logger import if not present
    if "import logging" not in content:
        # Add after "from __future__ import annotations" or at top
        content = content.replace(
            "from __future__ import annotations\n",
            "from __future__ import annotations\n\nimport logging\nlogger = logging.getLogger(__name__)\n"
        )
        if "import logging" not in content:
            # Fallback: add at very top
            content = "import logging\nlogger = logging.getLogger(__name__)\n\n" + content
    
    # Replace print() calls with appropriate logger calls
    # Pattern: print(f"[MODULE] message: {var}") -> logger.warning(f"...")
    # Pattern: print("message") -> logger.info("...")
    # Pattern: print(f"Error: {exc}") -> logger.error(f"...")
    
    def replace_print(match):
        indent = match.group(1)
        args = match.group(2).strip()
        
        # Determine log level from content
        args_lower = args.lower()
        if "error" in args_lower or "fail" in args_lower:
            level = "error"
        elif "warn" in args_lower or "no " in args_lower or "not configured" in args_lower:
            level = "warning"
        else:
            level = "info"
        
        return f"{indent}logger.{level}({args})"
    
    # Match print(...) with optional indentation
    content = re.sub(r'^(\s*)print\(([^)]+)\)$', replace_print, content, flags=re.MULTILINE)
    
    with open(full, "w", encoding="utf-8") as f:
        f.write(content)
    
    remaining = content.count("print(")
    print(f"FIXED {filepath} (remaining print calls: {remaining})")
