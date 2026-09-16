import re

path = r"C:\Users\SRISANJAI\Downloads\SOC project\src\api\routes.py"
content = open(path, "r", encoding="utf-8").read()

# Add the helper function before the health check
old_health = '''#  Health Check 
@app.get("/api/health", summary="Health check endpoint")
async def health_check():
    """Health check — returns 200 if server is alive."""
    import psutil
    try:
        mem = psutil.virtual_memory()
        uptime = time.time() - _server_start_time
        return JSONResponse({
            "status": "healthy",
            "version": "2.1.0",
            "uptime_seconds": int(uptime),
            "memory_usage_mb": round(mem.used / 1024 / 1024, 1),
            "memory_percent": mem.percent,
            "endpoints": len(app.routes),
            "capture_mode": "live" if os.environ.get("SOC_ADMIN_MODE") else "demo",
        })
    except Exception as exc:
        logger.error("Unexpected error: %s" % exc)
        return JSONResponse({"status": "unhealthy", "error": str(exc)}, status_code=503)'''

new_health = '''def _count_routes(routes) -> int:
    """Recursively count all API endpoint routes."""
    count = 0
    for route in routes:
        if hasattr(route, "methods") and hasattr(route, "path"):
            if route.path.startswith("/api"):
                count += 1
        if hasattr(route, "routes"):
            count += _count_routes(route.routes)
    return count


#  Health Check 
@app.get("/api/health", summary="Health check endpoint")
async def health_check():
    """Health check — returns 200 if server is alive."""
    import psutil
    try:
        mem = psutil.virtual_memory()
        uptime = time.time() - _server_start_time
        return JSONResponse({
            "status": "healthy",
            "version": "2.1.0",
            "uptime_seconds": int(uptime),
            "memory_usage_mb": round(mem.used / 1024 / 1024, 1),
            "memory_percent": mem.percent,
            "endpoints": _count_routes(app.routes),
            "capture_mode": "live" if os.environ.get("SOC_ADMIN_MODE") else "demo",
        })
    except Exception as exc:
        logger.error("Unexpected error: %s" % exc)
        return JSONResponse({"status": "unhealthy", "error": str(exc)}, status_code=503)'''

if old_health in content:
    content = content.replace(old_health, new_health)
    open(path, "w", encoding="utf-8").write(content)
    print("OK - replaced")
else:
    print("NOT FOUND - checking line by line")
    # Try line by line
    lines = content.split('\n')
    for i, line in enumerate(lines):
        if '"endpoints": len(app.routes),' in line:
            print(f"Found at line {i+1}: {line.strip()}")
            # Add function before and fix the line
            insert_point = None
            for j in range(i-1, -1, -1):
                if '#  Health Check ' in lines[j] or '# u2500' in lines[j]:
                    insert_point = j
                    break
            
            if insert_point is not None:
                # Add helper function before health check
                helper = '''def _count_routes(routes) -> int:
    """Recursively count all API endpoint routes."""
    count = 0
    for route in routes:
        if hasattr(route, "methods") and hasattr(route, "path"):
            if route.path.startswith("/api"):
                count += 1
        if hasattr(route, "routes"):
            count += _count_routes(route.routes)
    return count


'''
                lines.insert(insert_point, helper)
                # Fix the endpoints line
                for k, l in enumerate(lines):
                    if '"endpoints": len(app.routes),' in l:
                        lines[k] = l.replace('"endpoints": len(app.routes),', '"endpoints": _count_routes(app.routes),')
                        break
                
                open(path, "w", encoding="utf-8").write('\n'.join(lines))
                print("OK - fixed line by line")
            break
