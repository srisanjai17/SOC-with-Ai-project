# Fix 1: Remove duplicate health endpoint from network.py
path = r"C:\Users\SRISANJAI\Downloads\SOC project\src\api\routers\network.py"
content = open(path, "r", encoding="utf-8").read()

old_health = '''@network_router.get("/api/health", summary="Health check endpoint for Docker/K8s/load balancers")
async def health_check():
    """Health check endpoint — returns 200 if the server is alive."""
    import psutil
    try:
        mem = psutil.virtual_memory()
        uptime_sec = time.time() - _server_start_time
        health = {
            "status": "healthy",
            "version": "2.0.0",
            "uptime_seconds": int(uptime_sec),
            "memory_usage_mb": round(mem.used / 1024 / 1024, 1),
            "memory_total_mb": round(mem.total / 1024 / 1024, 1),
            "memory_percent": mem.percent,
            "endpoints": 0,  # counted by main health endpoint
            "capture_mode": os.environ.get("SOC_ADMIN_MODE", "") and "live" or "demo",
            "admin_mode": bool(os.environ.get("SOC_ADMIN_MODE")),
        }
        return JSONResponse(health)
    except Exception as exc:
        logger.error("Unexpected error: %s" % exc)
        return JSONResponse({"status": "unhealthy", "error": str(exc)}, status_code=503)'''

if old_health in content:
    content = content.replace(old_health, '')
    open(path, "w", encoding="utf-8").write(content)
    print("Removed duplicate health endpoint from network.py")
else:
    print("NOT FOUND in network.py")

# Fix 2: Move health endpoint in routes.py to after routers
path2 = r"C:\Users\SRISANJAI\Downloads\SOC project\src\api\routes.py"
content2 = open(path2, "r", encoding="utf-8").read()

# Check if health endpoint is defined
if '_count_routes' in content2:
    print("routes.py already has _count_routes")
else:
    print("routes.py missing _count_routes")
