import urllib.request, http.cookiejar, json, sys

try:
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    
    # Login
    opener.open(urllib.request.Request(
        'http://127.0.0.1:8002/api/auth/login',
        data=json.dumps({'username': 'admin', 'password': 'admin123'}).encode(),
        headers={'Content-Type': 'application/json'}
    ))
    print("Login OK")
    
    # Get CSRF token from cookie
    csrf = ''
    for c in cj:
        if c.name == 'csrf_token':
            csrf = c.value
            break
    print(f"CSRF: {csrf[:20]}...")
    
    # Start watchdog in demo mode
    r = opener.open(urllib.request.Request(
        'http://127.0.0.1:8002/api/watchdog/start?mode=demo',
        method='POST',
        headers={'X-CSRF-Token': csrf, 'Content-Type': 'application/json'}
    ))
    d = json.loads(r.read())
    print(f"Watchdog: {d.get('status', 'unknown')} mode={d.get('mode', 'unknown')}")
    
    # Load demo alerts (correct format - array of AlertItem objects)
    import time as _time
    now = _time.time()
    demo_alerts = [
        {'title': 'Ransomware encryption on WS-PROD-03', 'description': 'Rapid file encryption across shares', 'source': 'edr', 'severity': 'critical', 'category': 'malware', 'metadata': {'source_ip': '10.0.5.32', 'destination_ip': '10.0.1.50'}, 'confidence': 0.97},
        {'title': 'Credential dump on DC-01', 'description': 'Mimikatz on domain controller', 'source': 'edr', 'severity': 'critical', 'category': 'credential_access', 'metadata': {'source_ip': '10.0.1.10'}, 'confidence': 0.95},
        {'title': 'Data exfiltration to external IP', 'description': '2GB encrypted transfer to 198.51.100.23', 'source': 'firewall', 'severity': 'high', 'category': 'data_exfiltration', 'metadata': {'source_ip': '10.0.5.32', 'destination_ip': '198.51.100.23'}, 'confidence': 0.85},
        {'title': 'Lateral movement via PsExec', 'description': 'PsExec on DB-PROD', 'source': 'siem', 'severity': 'high', 'category': 'lateral_movement', 'metadata': {'source_ip': '10.0.5.32', 'destination_ip': '10.0.2.20'}, 'confidence': 0.88},
        {'title': 'C2 DNS query detected', 'description': 'Emotet C2 domain resolved', 'source': 'ndr', 'severity': 'high', 'category': 'command_and_control', 'metadata': {'source_ip': '10.0.4.18'}, 'confidence': 0.88},
        {'title': 'Brute force on VPN', 'description': '847 failed logins', 'source': 'ids', 'severity': 'medium', 'category': 'initial_access', 'metadata': {'source_ip': '203.0.113.45'}, 'confidence': 0.75},
        {'title': 'Suspicious PowerShell', 'description': 'Base64-encoded command', 'source': 'edr', 'severity': 'medium', 'category': 'execution', 'metadata': {'source_ip': '10.0.3.47'}, 'confidence': 0.7},
        {'title': 'Phishing email to finance', 'description': 'Invoice phishing with credential harvesting', 'source': 'email', 'severity': 'medium', 'category': 'phishing', 'metadata': {'source_ip': '10.0.0.1'}, 'confidence': 0.5},
        {'title': 'SSH brute force from Tor', 'description': '200+ SSH failures from 185.220.101.1', 'source': 'firewall', 'severity': 'medium', 'category': 'initial_access', 'metadata': {'source_ip': '185.220.101.1'}, 'confidence': 0.72},
        {'title': 'Port scan from internal', 'description': 'SYN scan across 10.0.1.0/24', 'source': 'ndr', 'severity': 'low', 'category': 'discovery', 'metadata': {'source_ip': '10.0.3.22'}, 'confidence': 0.6},
    ]
    r2 = opener.open(urllib.request.Request(
        'http://127.0.0.1:8002/api/triage',
        data=json.dumps(demo_alerts).encode(),
        headers={'Content-Type': 'application/json', 'X-CSRF-Token': csrf}
    ))
    d2 = json.loads(r2.read())
    print(f"Triage: {d2.get('total_alerts_received', len(d2.get('results', [])))} alerts")
    
    # Check watchdog status
    r3 = opener.open(urllib.request.Request('http://127.0.0.1:8002/api/watchdog/stats'))
    stats = json.loads(r3.read())
    print(f"Stats: running={stats.get('running', 'unknown')} devices={stats.get('devices_count', 0)}")
    
    # Check incidents
    r4 = opener.open(urllib.request.Request('http://127.0.0.1:8002/api/incidents/timeline?limit=5'))
    tl = json.loads(r4.read())
    print(f"Timeline: {tl.get('count', 0)} incidents")
    
except Exception as e:
    print(f"Error: {e}")
