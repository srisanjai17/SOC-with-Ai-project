path = r"C:\Users\SRISANJAI\Downloads\SOC project\src\api\routes.py"
content = open(path, "r", encoding="utf-8").read()

old_func = '''def _count_routes(routes) -> int:
    """Recursively count all API endpoint routes."""
    count = 0
    for route in routes:
        if hasattr(route, "methods") and hasattr(route, "path"):
            if route.path.startswith("/api"):
                count += 1
        if hasattr(route, "routes"):
            count += _count_routes(route.routes)
    return count'''

new_func = '''def _count_routes(routes) -> int:
    """Count all API endpoints by walking router tree."""
    count = 0
    for route in routes:
        t = type(route).__name__
        if t == "_IncludedRouter" and hasattr(route, "original_router"):
            router = route.original_router
            if hasattr(router, "routes"):
                for sub in router.routes:
                    if hasattr(sub, "methods") and sub.methods:
                        count += 1
        elif hasattr(route, "methods") and route.methods:
            count += 1
    return count'''

if old_func in content:
    content = content.replace(old_func, new_func)
    open(path, "w", encoding="utf-8").write(content)
    print("OK - fixed")
else:
    print("NOT FOUND")
