#!/usr/bin/env python3
"""Remove all JavaScript Unicode emoji escapes from HTML/JS/CSS files."""
import re
import glob

# Unicode escape patterns to remove (emoji ranges)
# Format: \uXXXX (4 hex digits) or \uXXXXXXXX (surrogate pairs)
EMOJI_ESCAPE = re.compile(r'\\u[0-9a-fA-F]{4,8}')

def fix_file(filepath):
    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Find all emoji escapes
    matches = EMOJI_ESCAPE.findall(content)
    if not matches:
        return 0
    
    # Replace emoji escapes with empty string
    new_content = EMOJI_ESCAPE.sub('', content)
    
    # Clean up extra spaces left behind
    new_content = re.sub(r'  +', ' ', new_content)
    # Clean up space before punctuation
    new_content = re.sub(r' ([,.\])])', r'\1', new_content)
    # Clean up space after opening bracket
    new_content = re.sub(r'([(\[]) ', r'\1', new_content)
    
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(new_content)
    
    return len(matches)

# Fix all relevant files
total = 0
patterns = ['templates/*.html', 'static/*.js', 'static/*.css']
for pattern in patterns:
    for filepath in glob.glob(pattern, root_dir='C:\\Users\\SRISANJAI\\Downloads\\SOC project'):
        full = f'C:\\Users\\SRISANJAI\\Downloads\\SOC project\\{filepath}'
        count = fix_file(full)
        if count > 0:
            print(f'{filepath}: {count} emoji escapes removed')
            total += count

print(f'\nTotal: {total} emoji escapes removed')
