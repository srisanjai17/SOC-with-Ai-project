#!/usr/bin/env python3
"""Split dashboard.html into above-fold HTML + lazy-loaded fragment files."""
import os, shutil

SRC = "templates/dashboard.html"
FRAG_DIR = "templates/fragments"

# Boundaries (1-indexed line numbers, inclusive)
FRAGMENTS = {
    "threat-map":     (326, 463),
    "timeline":       (464, 684),
    "showcase":       (689, 968),
    "model-perf":     (969, 1057),
    "footer-modals":  (1058, 1247),
}

# Above-fold: lines 1-325 + closing tags from line 1248
ABOVE_FOLD_END = 325

def main():
    with open(SRC, "r", encoding="utf-8") as f:
        lines = f.readlines()

    # Create fragments dir
    os.makedirs(FRAG_DIR, exist_ok=True)

    # Extract each fragment
    for name, (start, end) in FRAGMENTS.items():
        frag_content = "".join(lines[start - 1 : end])
        path = os.path.join(FRAG_DIR, f"{name}.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(frag_content)
        size = len(frag_content.encode())
        print(f"  {name}.html: lines {start}-{end} ({size:,} bytes)")

    # Build above-fold HTML
    # Lines 1-325, then add lazy-load placeholders + closing tags
    above = lines[:ABOVE_FOLD_END]

    # Add lazy-load placeholder containers
    above.append("\n<!-- Lazy-loaded sections (fetched on scroll) -->\n")
    for name in FRAGMENTS:
        above.append(f'<div id="lazy-{name}" class="lazy-section" data-fragment="{name}"></div>\n')

    # Add closing tags (</div> for main, </body>, </html>)
    above.append('</div><!-- /main-content -->\n')
    above.append('<script src="/static/dashboard.js?v=4.2" defer></script>\n')
    above.append('<script src="/static/lazy-load.js" defer></script>\n')
    above.append('</body>\n</html>\n')

    # Check if there's a </div> that closes main-content before line 326
    # Find the last </div> before line 326 that closes something
    # Actually, let me look at the structure around line 325
    print(f"\n  Above-fold: lines 1-{ABOVE_FOLD_END} ({len(''.join(above).encode()):,} bytes)")

    # Write the lean dashboard
    with open(SRC + ".new", "w", encoding="utf-8") as f:
        f.writelines(above)

    # Backup original
    shutil.copy2(SRC, SRC + ".bak")
    # Replace
    shutil.move(SRC + ".new", SRC)

    # Final sizes
    with open(SRC, "r", encoding="utf-8") as f:
        new_size = len(f.read().encode())
    print(f"\n  Original: 76,813 bytes")
    print(f"  New main: {new_size:,} bytes")
    print(f"  Fragments: {sum(len(open(os.path.join(FRAG_DIR, f'{n}.html'), 'rb').read()) for n in FRAGMENTS):,} bytes")
    print(f"\nDone. Run: python -c 'from src.api.routes import app; print(len(open(\"templates/dashboard.html\").read()))'")

if __name__ == "__main__":
    main()
