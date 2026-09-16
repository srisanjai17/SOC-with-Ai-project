path = r"C:\Users\SRISANJAI\Downloads\SOC project\src\api\routers\network.py"
content = open(path, "r", encoding="utf-8").read()

old_line = '            "endpoints": len([r for r in app.routes if hasattr(r, "methods")]),'
new_line = '            "endpoints": 0,  # counted by main health endpoint'

if old_line in content:
    content = content.replace(old_line, new_line)
    open(path, "w", encoding="utf-8").write(content)
    print("OK - fixed")
else:
    print("NOT FOUND")
