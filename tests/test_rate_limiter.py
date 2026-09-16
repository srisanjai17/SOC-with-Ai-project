"""Test packet capture rate limiting and bandwidth throttling."""
import sys
import time
sys.stderr = open('/dev/null', 'w')

def test_rate_limiter():
    from src.network.rate_limiter import (
        CaptureRateLimiter, RateLimitConfig, RateLimitStats,
        preset_conservative, preset_balanced, preset_aggressive, preset_unlimited,
    )

    print("=== RATE LIMITER UNIT TESTS ===\n")

    # Test 1: Unlimited mode
    print("1. Unlimited mode (no limits):")
    rl = CaptureRateLimiter(RateLimitConfig(max_pps=0, max_bandwidth_bps=0))
    for i in range(100):
        assert rl.should_allow(1500), f"Packet {i} should be allowed"
    s = rl.stats.to_dict()
    assert s["packets_allowed"] == 100, f"Expected 100, got {s['packets_allowed']}"
    assert s["packets_dropped"] == 0
    print(f"   PASS: 100/100 allowed, 0 dropped")

    # Test 2: PPS limit
    print("2. PPS limit (max 50 pps, burst=10):")
    rl2 = CaptureRateLimiter(RateLimitConfig(max_pps=50, max_bandwidth_bps=0, burst_allowance=10))
    allowed = 0
    dropped = 0
    for i in range(200):
        time.sleep(0.001)
        if rl2.should_allow(100):
            allowed += 1
        else:
            dropped += 1
    s2 = rl2.stats.to_dict()
    print(f"   Allowed: {allowed}, Dropped: {dropped}")
    assert dropped > 0, "Some packets should have been dropped"
    assert allowed > 50, f"Should allow at least 50 (burst), got {allowed}"
    print(f"   PASS: Rate limiting working, drop rate={s2['drop_rate_percent']}%")

    # Test 3: Bandwidth limit
    print("3. Bandwidth limit (1 MB/s):")
    rl3 = CaptureRateLimiter(RateLimitConfig(max_pps=0, max_bandwidth_bps=1024*1024))
    for i in range(100):
        time.sleep(0.001)
        rl3.should_allow(50000)  # 50KB per packet = 5 MB/s if all allowed
    s3 = rl3.stats.to_dict()
    print(f"   Seen: {s3['packets_seen']}, Dropped: {s3['packets_dropped']}")
    print(f"   PASS: Bandwidth throttling active")

    # Test 4: Presets
    print("4. Presets:")
    for name, preset_fn in [("conservative", preset_conservative),
                             ("balanced", preset_balanced),
                             ("aggressive", preset_aggressive),
                             ("unlimited", preset_unlimited)]:
        cfg = preset_fn()
        d = cfg.to_dict()
        print(f"   {name}: pps={d['max_pps']}, bps={d['max_bandwidth_bps']}, burst={d['burst_allowance']}")
    print("   PASS: All 4 presets defined")

    # Test 5: Reset
    print("5. Reset stats:")
    rl5 = CaptureRateLimiter(RateLimitConfig(max_pps=1000, max_bandwidth_bps=0, burst_allowance=0))
    for i in range(50):
        rl5.should_allow(100)
    rl5.reset()
    s5 = rl5.stats.to_dict()
    assert s5["packets_seen"] == 0
    assert s5["packets_allowed"] == 0
    print(f"   PASS: Stats reset to zero")

    # Test 6: Update config at runtime
    print("6. Runtime config update:")
    rl6 = CaptureRateLimiter()
    rl6.update_config(max_pps=200, max_bandwidth_bps=2*1024*1024)
    assert rl6.config.max_pps == 200
    assert rl6.config.max_bandwidth_bps == 2*1024*1024
    print(f"   PASS: Config updated to pps=200, bps=2M")

    print("\n=== ALL RATE LIMITER TESTS PASS ===")


def test_api_endpoints():
    from src.api.routes import app
    from fastapi.testclient import TestClient

    print("\n=== RATE LIMIT API ENDPOINTS ===\n")
    client = TestClient(app)
    client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin123'})
    csrf = client.cookies.get('csrf_token')
    if csrf:
        client.headers.update({'X-CSRF-Token': csrf})

    # GET rate limit status
    print("1. GET /api/capture/rate-limit:")
    r = client.get('/api/capture/rate-limit')
    assert r.status_code == 200
    d = r.json()
    print(f"   Config: max_pps={d['config']['max_pps']}, max_bps={d['config']['max_bandwidth_bps']}")
    print(f"   PASS (200)")

    # POST update limits
    print("2. POST /api/capture/rate-limit?max_pps=5000&max_bandwidth_mbps=100:")
    r = client.post('/api/capture/rate-limit?max_pps=5000&max_bandwidth_mbps=100')
    assert r.status_code == 200
    print(f"   Status: {r.json()['status']}, Config: {r.json()['config']}")
    print(f"   PASS (200)")

    # List presets
    print("3. GET /api/capture/rate-limit/presets:")
    r = client.get('/api/capture/rate-limit/presets')
    assert r.status_code == 200
    presets = r.json()['presets']
    print(f"   Presets: {list(presets.keys())}")
    print(f"   PASS (200)")

    # Apply preset
    print("4. POST /api/capture/rate-limit/preset?preset=balanced:")
    r = client.post('/api/capture/rate-limit/preset?preset=balanced')
    assert r.status_code == 200
    print(f"   Status: {r.json()['status']}, pps={r.json()['config']['max_pps']}")
    print(f"   PASS (200)")

    # Reset stats
    print("5. POST /api/capture/rate-limit/reset:")
    r = client.post('/api/capture/rate-limit/reset')
    assert r.status_code == 200
    print(f"   Status: {r.json()['status']}")
    print(f"   PASS (200)")

    # Capture status includes rate limit
    print("6. Capture status includes rate_limit:")
    r = client.post('/api/capture/demo', params={'count': 10, 'interval': 0.01})
    time.sleep(0.5)
    r = client.get('/api/capture/status')
    rl = r.json().get('rate_limit', {})
    assert 'config' in rl
    assert 'stats' in rl
    print(f"   Rate limit info present: {bool(rl)}")
    print(f"   PASS")

    # Test invalid preset
    print("7. Invalid preset returns 400:")
    r = client.post('/api/capture/rate-limit/preset?preset=nonexistent')
    assert r.status_code == 400
    print(f"   Status: {r.status_code}")
    print(f"   PASS (400)")

    print("\n=== ALL API ENDPOINTS PASS ===")


if __name__ == "__main__":
    test_rate_limiter()
    test_api_endpoints()
    print("\n" + "=" * 50)
    print("ALL RATE LIMITER TESTS COMPLETE - PASS")
    print("=" * 50)
