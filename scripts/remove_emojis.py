"""Remove all emojis from project source files."""
import os
import re

emoji_pattern = re.compile(
    "["
    "\U0001F300-\U0001F9FF"  # Misc Symbols, Emoticons, etc
    "\U00002600-\U000027BF"  # Misc Symbols
    "\U0000FE00-\U0000FE0F"  # Variation Selectors
    "\U0001F000-\U0001FFFF"  # Supplementary Symbols
    "\U0000200D"             # Zero Width Joiner
    "\U00002702-\U000027B0"  # Dingbats
    "\U000024C2-\U0001F251"  # Enclosed characters
    "\U0001F600-\U0001F64F"  # Emoticons
    "\U0001F680-\U0001F6FF"  # Transport & Map
    "\U0001F1E0-\U0001F1FF"  # Flags
    "\U0001FA00-\U0001FA6F"  # Chess, Extended-A
    "\U0001FA70-\U0001FAFF"  # Symbols Extended-A
    "\U00002702-\U000027B0"  # Dingbats
    "\U0000231A-\U0000231B"  # Watch, Hourglass
    "\U000023E9-\U000023F3"  # Various symbols
    "\U000023F8-\U000023FA"
    "\U000025AA-\U000025AB"  # Squares
    "\U000025B6"
    "\U000025C0"
    "\U000025FB-\U000025FE"
    "\U00002614-\U00002615"
    "\U00002648-\U00002653"
    "\U0000267F"
    "\U00002693"
    "\U000026A1"
    "\U000026AA-\U000026AB"
    "\U000026BD-\U000026BE"
    "\U000026C4-\U000026C5"
    "\U000026CE-\U000026CF"
    "\U000026D4"
    "\U000026EA"
    "\U000026F2-\U000026F3"
    "\U000026F5"
    "\U000026FA"
    "\U000026FD"
    "\U00002702"
    "\U00002705"
    "\U00002708-\U0000270D"
    "\U0000270F"
    "\U00002712"
    "\U00002714"
    "\U00002716"
    "\U0000271D"
    "\U00002721"
    "\U00002728"
    "\U00002733-\U00002734"
    "\U00002744"
    "\U00002747"
    "\U0000274C"
    "\U0000274E"
    "\U00002753-\U00002755"
    "\U00002757"
    "\U00002763-\U00002764"
    "\U00002795-\U00002797"
    "\U000027A1"
    "\U000027B0"
    "\U000027BF"
    "\U00002934-\U00002935"
    "\U00002B05-\U00002B07"
    "\U00002B1B-\U00002B1C"
    "\U00002B50"
    "\U00002B55"
    "\U00003030"
    "\U0000303D"
    "\U00003297"
    "\U00003299"
    "\U0001F004"
    "\U0001F0CF"
    "\U0001F18E"
    "\U0001F191-\U0001F19A"
    "\U0001F201-\U0001F251"
    "\U0001F300-\U0001F5FF"
    "\U0001F600-\U0001F64F"
    "\U0001F680-\U0001F6FF"
    "\U0001F700-\U0001F77F"
    "\U0001F780-\U0001F7FF"
    "\U0001F800-\U0001F8FF"
    "\U0001F900-\U0001F9FF"
    "\U0001FA00-\U0001FA6F"
    "\U0001FA70-\U0001FAFF"
    "\U0001FB00-\U0001FBFF"
    "]+",
    flags=re.UNICODE
)

# Also common HTML entities that render as emojis
html_entity_emojis = [
    '&amp;',  # not emoji but check
]

total_replaced = 0
files_modified = 0

for root, dirs, files in os.walk('.'):
    if '__pycache__' in root or '.git' in root or 'node_modules' in root:
        continue
    for f in files:
        if f.endswith(('.html', '.js', '.py', '.css', '.md', '.json')):
            path = os.path.join(root, f)
            try:
                with open(path, 'r', encoding='utf-8', errors='ignore') as fh:
                    content = fh.read()
                
                new_content = emoji_pattern.sub('', content)
                
                # Also remove specific unicode arrows and symbols commonly used as emojis
                # but keep basic ASCII
                replacements = {
                    '\u2139': '',   # info symbol
                    '\u26a0': '',   # warning sign
                    '\u2714': '',   # check mark
                    '\u2716': '',   # heavy multiplication
                    '\u274c': '',   # cross mark
                    '\u2757': '',   # exclamation
                    '\U0001f4ca': '',  # chart
                    '\U0001f6a8': '',  # revolving light
                    '\U0001f4a5': '',  # collision
                    '\U0001f525': '',  # fire
                    '\U0001f680': '',  # rocket
                    '\U0001f3af': '',  # target
                    '\U0001f4e2': '',  # loudspeaker
                    '\U0001f50d': '',  # magnifying glass
                    '\U0001f512': '',  # lock
                    '\U0001f3c6': '',  # trophy
                    '\U0001f4a4': '',  # sleeping
                    '\U0001f4ad': '',  # thought balloon
                    '\U0001f52e': '',  # crystal ball
                    '\u2b50': '',   # star
                    '\u2728': '',   # sparkles
                    '\U0001f4ab': '',  # dizzy
                    '\U0001f440': '',  # eyes
                    '\U0001f44d': '',  # thumbs up
                    '\U0001f44e': '',  # thumbs down
                    '\U0001f389': '',  # party
                    '\U0001f38a': '',  # confetti
                    '\U0001f4a1': '',  # lightbulb
                    '\U0001f48e': '',  # gem
                    '\U0001f4b0': '',  # money bag
                    '\U0001f511': '',  # key
                    '\U0001f6e1': '',  # shield
                    '\U0001f4dc': '',  # scroll
                    '\U0001f4dd': '',  # memo
                    '\U0001f4cb': '',  # clipboard
                    '\U0001f4c8': '',  # chart upwards
                    '\U0001f4c9': '',  # chart downwards
                    '\U0001f4ca': '',  # bar chart
                    '\U0001f4c2': '',  # open folder
                    '\U0001f4c1': '',  # folder
                    '\U0001f5c3': '',  # card box
                    '\U0001f5c4': '',  # file cabinet
                    '\U0001f4e6': '',  # package
                    '\U0001f4e5': '',  # inbox tray
                    '\U0001f4e4': '',  # outbox tray
                    '\U0001f310': '',  # globe with meridians
                    '\U0001f30d': '',  # globe Europe-Africa
                    '\U0001f30e': '',  # globe Americas
                    '\U0001f30f': '',  # globe Asia-Australia
                    '\U0001f4bb': '',  # laptop
                    '\U0001f4e1': '',  # satellite antenna
                    '\U0001f4f0': '',  # newspaper
                    '\U0001f4f1': '',  # mobile phone
                    '\U0001f4f6': '',  # antenna bars
                    '\U0001f50a': '',  # speaker high volume
                    '\U0001f514': '',  # bell
                    '\U0001f515': '',  # bell with slash
                    '\U0001f525': '',  # fire
                    '\U0001f6a8': '',  # revolving light
                    '\U0001f6e1': '',  # shield
                    '\U0001f3db': '',  # classical building
                    '\U0001f3d9': '',  # cityscape
                    '\U0001f3da': '',  # house
                    '\U0001f3dc': '',  # derelict house
                    '\U0001f3dd': '',  # mountain
                    '\U0001f3df': '',  # milky way
                    '\U0001f30b': '',  # volcano
                    '\U0001f3d6': '',  # stadium
                    '\U0001f3d8': '',  # houses
                    '\U0001f3db': '',  # building
                }
                for emoji, replacement in replacements.items():
                    new_content = new_content.replace(emoji, replacement)
                
                if new_content != content:
                    with open(path, 'w', encoding='utf-8') as fh:
                        fh.write(new_content)
                    count = len(emoji_pattern.findall(content))
                    total_replaced += count
                    files_modified += 1
                    import sys
                    print(f"  Fixed: {path} ({count} emojis removed)", file=sys.stderr)
            except Exception as e:
                import sys
                print(f"  Error: {path}: {e}", file=sys.stderr)

import sys
print(f"\nDone: {files_modified} files modified, {total_replaced} emojis removed", file=sys.stderr)
