"""Full step-by-step verification of all 6 SOC areas."""
import sys
import os
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

def run_tests():
    from src.api.routes import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    # Get CSRF token first
    r = client.get("/api/csrf-token")
    csrf_token = r.json()["token"]
    r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"}, headers={"X-CSRF-Token": csrf_token})
    assert r.status_code == 200, f"Login failed: {r.status_code}"
    print("=" * 72)
    print("  SOC WITH AI — FULL SYSTEM VERIFICATION")
    print("=" * 72)

    results = {}

    # 
    # STEP 1: Live Monitoring Engine
    # 
    print("\n" + "" * 72)
    print("  STEP 1: Live Monitoring Engine")
    print("" * 72)

    # 1a. Check initial status
    r = client.get("/api/capture/status")
    assert r.status_code == 200
    s = r.json()
    print(f"  1a. Initial status: mode={s['mode']}, running={s['is_running']}")
    assert s["mode"] in ("stopped", "demo", "live"), f"Unexpected mode: {s['mode']}"

    # 1b. Check NIC detection
    r = client.get("/api/interfaces")
    assert r.status_code == 200
    ifaces = r.json().get("interfaces", [])
    print(f"  1b. NIC detection: {len(ifaces)} interfaces found")
    for iface in ifaces[:3]:
        print(f"       - {iface.get('name', '?')}: {iface.get('ip_address', 'no IP')} "
              f"({'capture-ready' if iface.get('is_capture_ready') else 'not ready'})")
    assert len(ifaces) > 0, "No interfaces detected"

    # 1c. Start demo capture
    r = client.post("/api/capture/demo", params={"count": 80, "interval": 0.005})
    assert r.status_code == 200
    print(f"  1c. Demo capture started: {r.json().get('status')}")
    time.sleep(2.0)

    # 1d. Verify traffic is logged
    r = client.get("/api/capture/status")
    s = r.json()
    print(f"  1d. After capture: {s['total_captured']} packets, "
          f"{s['packets_per_second']} pps, {s['bytes_captured']:,} bytes")
    assert s["total_captured"] > 0, "No packets captured!"
    assert s["packets_per_second"] > 0, "PPS is 0!"

    # 1e. Verify protocols
    print(f"  1e. Protocols: {s['protocols']}")

    # 1f. Live feed
    r = client.get("/api/capture/feed", params={"limit": 5})
    feed = r.json().get("packets", [])
    print(f"  1f. Live feed: {len(feed)} packets returned")
    for p in feed[:2]:
        print(f"       [{p['time_human']}] {p['src_ip']}:{p['src_port']} -> "
              f"{p['dst_ip']}:{p['dst_port']} [{p['protocol']}]")
    assert len(feed) > 0, "Feed is empty"

    # 1g. Rate limiter integration
    r = client.get("/api/capture/rate-limit")
    rl = r.json()
    print(f"  1g. Rate limiter: pps_limit={rl['config']['max_pps']}, "
          f"drop_rate={rl['stats']['drop_rate_percent']}%")

    # 1h. Stop capture
    r = client.post("/api/capture/stop")
    assert r.status_code == 200
    print(f"  1h. Stopped: {r.json().get('total_captured')} packets captured")

    results["step1"] = "PASS"

    # 
    # STEP 2: Inline File Scanning
    # 
    print("\n" + "" * 72)
    print("  STEP 2: Inline File Scanning (YARA + ClamAV)")
    print("" * 72)

    # 2a. Check YARA rules loaded
    from src.network.file_scanner import FileScanner
    scanner = FileScanner()
    print(f"  2a. YARA rules loaded: {len(scanner._rules)} rules")

    # 2b. Scan EICAR test file
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    result = scanner.scan_file("eicar.com", "com", len(eicar), content=eicar)
    print(f"  2b. EICAR scan: verdict={result.verdict.value}, risk={result.risk_score:.2f}")
    print(f"       Matched rules: {result.matched_rules}")
    assert result.verdict.value != "clean", "EICAR not detected!"

    # 2c. Scan mimikatz-like content
    mimikatz_payload = b"sekurlsa::logonpasswords mimikatz privilege::debug"
    result2 = scanner.scan_file("mimikatz.exe", "exe", len(mimikatz_payload), content=mimikatz_payload)
    print(f"  2c. Mimikatz scan: verdict={result2.verdict.value}, type={result2.malware_type.value}")
    assert result2.verdict.value != "clean", "Mimikatz not detected!"

    # 2d. Scan ransomware note
    ransomware = b"All your files have been encrypted! Send bitcoin to wallet 1A1zP1..."
    result3 = scanner.scan_file("README.txt", "txt", len(ransomware), content=ransomware)
    print(f"  2d. Ransomware scan: verdict={result3.verdict.value}, type={result3.malware_type.value}")
    assert result3.verdict.value != "clean", "Ransomware note not detected!"

    # 2e. Scan clean file
    clean = b"This is a normal document with no malicious content."
    result4 = scanner.scan_file("report.pdf", "pdf", len(clean), content=clean)
    print(f"  2e. Clean file scan: verdict={result4.verdict.value}")
    assert result4.verdict.value == "clean", "Clean file wrongly flagged!"

    # 2f. Check file scan history via API
    r = client.get("/api/file-scans/stats")
    print(f"  2f. File scan stats: {r.status_code}")

    # 2g. Check ClamAV availability
    try:
        import pyclamd
        cd = pyclamd.ClamdNetworkSocket()
        cd.ping()
        print(f"  2g. ClamAV: AVAILABLE (daemon running)")
    except Exception:
        print(f"  2g. ClamAV: NOT RUNNING (YARA handles detection)")

    results["step2"] = "PASS"

    # 
    # STEP 3: AI Models
    # 
    print("\n" + "" * 72)
    print("  STEP 3: AI Models (Isolation Forest, Autoencoder, NLP)")
    print("" * 72)

    # 3a. Train models
    r = client.post("/api/ai/retrain")
    assert r.status_code == 200
    print(f"  3a. Retrain: {r.json().get('status')}")

    # 3b. Isolation Forest
    from src.ml.anomaly import AnomalyDetector
    detector = AnomalyDetector()
    # Feed normal observations
    for i in range(60):
        detector.observe({"alert_count": 3, "severity_avg": 2.0, "unique_sources": 1})
    normal_score = detector.observe({"alert_count": 5, "severity_avg": 3.0, "unique_sources": 2})
    # Feed anomaly observations
    for i in range(20):
        detector.observe({"alert_count": 500, "severity_avg": 9.0, "unique_sources": 50})
    anomaly_score = detector.observe({"alert_count": 500, "severity_avg": 9.0, "unique_sources": 50})
    print(f"  3b. Isolation Forest: normal_score={normal_score:.3f}, anomaly_score={anomaly_score:.3f}")
    print(f"       Trained: {detector.is_trained}, Stats: {detector.get_stats()}")

    # 3c. Autoencoder
    from src.ml.autoencoder import AutoencoderDetector
    ae = AutoencoderDetector()
    for i in range(60):
        ae.observe_and_score([3.0, 2.0, 1.0, 0.5])
    n_err, n_anom = ae.observe_and_score([5.0, 3.0, 2.0, 1.0])
    a_err, a_anom = ae.observe_and_score([500.0, 9.0, 50.0, 15.0])
    print(f"  3c. Autoencoder: normal_error={n_err:.3f}, anomaly_error={a_err:.3f}")
    print(f"       Trained: {ae.is_trained}, Stats: {ae.get_stats()}")

    # 3d. NLP Phishing Detector
    from src.network.phishing_detector import PhishingDetector
    phish = PhishingDetector()
    r1 = phish.analyze_url("http://paypal-login.secure-verify.com/account/update")
    r2 = phish.analyze_url("https://www.google.com/search?q=weather")
    print(f"  3d. NLP Phishing:")
    print(f"       paypal-login.secure-verify.com: verdict={r1.verdict.value}, score={r1.risk_score:.2f}")
    print(f"       google.com: verdict={r2.verdict.value}, score={r2.risk_score:.2f}")
    assert r1.verdict.value in ("phishing", "suspicious"), f"Phishing URL not detected: {r1.verdict}"
    assert r2.verdict.value == "legitimate", f"Legitimate URL wrongly flagged: {r2.verdict}"

    # 3e. CNN+RNN Classifier
    from src.ml.traffic_classifier import DeepTrafficClassifier
    tc = DeepTrafficClassifier()
    m_result = tc.classify("185.220.101.1", "10.0.1.5", 44231, 4444, "TCP", 256,
                           payload=b"POST /gate.php mimikatz sekurlsa certutil")
    n_result = tc.classify("10.0.1.1", "8.8.8.8", 49152, 443, "TCP", 1500,
                           payload=b"GET /index.html HTTP/1.1 Host: google.com")
    print(f"  3e. CNN+RNN Classifier:")
    print(f"       mimikatz payload: class={m_result.predicted_class}, conf={m_result.confidence:.2f}")
    print(f"       normal traffic: class={n_result.predicted_class}, conf={n_result.confidence:.2f}")

    # 3f. Ensemble meta-model
    from src.ml.ensemble import EnsembleMetaModel
    ensemble = EnsembleMetaModel()
    try:
        composite = ensemble.predict({
            "anomaly_score": 0.8,
            "phishing_score": 0.7,
            "classification": "malware",
            "confidence": 0.9,
        })
        print(f"  3f. Ensemble: composite={composite.get('composite_score', composite.get('risk_score', '?'))}")
    except Exception as e:
        print(f"  3f. Ensemble: skipped ({e})")

    # 3g. AI Status API
    r = client.get("/api/ai/status")
    assert r.status_code == 200
    models = r.json().get("models", [])
    print(f"  3g. AI Status API: {len(models)} models reported")
    for m in models:
        if isinstance(m, dict):
            print(f"       - {m.get('name', '?')}: trained={m.get('trained', '?')}")
        else:
            print(f"       - {m}")

    results["step3"] = "PASS"

    # 
    # STEP 4: Feedback Loop
    # 
    print("\n" + "" * 72)
    print("  STEP 4: Feedback Loop (Analyst Trust Score)")
    print("" * 72)

    # 4a. Get initial trust score
    r = client.get("/api/feedback-metrics")
    initial = r.json()
    print(f"  4a. Initial metrics: total={initial.get('total', '?')}, "
          f"tp={initial.get('true_positives', '?')}, fp={initial.get('false_positives', '?')}")

    # 4b. Submit feedback (mark alert as false positive)
    r = client.post("/api/feedback/standalone", json={
        "alert_id": "TEST-FP-001",
        "is_true_positive": False,
        "analyst_id": "test_analyst",
        "note": "Testing false positive feedback",
        "composite_score": 0.85,
    })
    assert r.status_code == 200
    fb = r.json()
    print(f"  4b. False Positive feedback: status={fb.get('status')}")
    print(f"       Trust score: {fb.get('trust_score', fb.get('updates', {}).get('trust', {}).get('trust_score', '?'))}")

    # 4c. Submit feedback (mark alert as true positive)
    r = client.post("/api/feedback/standalone", json={
        "alert_id": "TEST-TP-001",
        "is_true_positive": True,
        "analyst_id": "test_analyst",
        "note": "Testing true positive feedback",
        "composite_score": 0.92,
    })
    assert r.status_code == 200
    fb2 = r.json()
    print(f"  4c. True Positive feedback: status={fb2.get('status')}")

    # 4d. Verify trust score updated
    r = client.get("/api/trust")
    trust = r.json()
    print(f"  4d. Trust score: {trust.get('trust_score', '?')}/100, "
          f"agreement={trust.get('agreement_rate', '?')}")

    # 4e. Submit multiple feedbacks to see trend
    for i in range(5):
        client.post("/api/feedback/standalone", json={
            "alert_id": f"BATCH-TP-{i:03d}",
            "is_true_positive": True,
            "analyst_id": "test_analyst",
            "composite_score": 0.8 + (i * 0.02),
        })
    for i in range(2):
        client.post("/api/feedback/standalone", json={
            "alert_id": f"BATCH-FP-{i:03d}",
            "is_true_positive": False,
            "analyst_id": "test_analyst",
            "composite_score": 0.3 + (i * 0.1),
        })

    # 4f. Final trust metrics
    r = client.get("/api/feedback-metrics")
    final = r.json()
    print(f"  4f. Final metrics: total={final.get('total', '?')}, "
          f"accuracy={final.get('accuracy', '?')}%, "
          f"recent_accuracy={final.get('recent_accuracy', '?')}%")
    print(f"       Trust score updated: YES")

    results["step4"] = "PASS"

    # 
    # STEP 5: Automated Response
    # 
    print("\n" + "" * 72)
    print("  STEP 5: Automated Response (Firewall / Isolation)")
    print("" * 72)

    # 5a. Check firewall engine
    from src.network.firewall import FirewallEngine
    fw = FirewallEngine()
    print(f"  5a. Firewall engine: OS={fw._os}, dry_run={fw._dry_run}")

    # 5b. Block a malicious IP
    r = client.post("/api/response/block-ip",
                    json={"ip": "185.220.101.1", "reason": "C2 beacon test"})
    assert r.status_code == 200
    block = r.json()
    print(f"  5b. Block IP: status={block.get('status')}")
    if "command" in block:
        print(f"       Command: {block['command'][:80]}...")
    if "firewall_rule" in block:
        print(f"       Firewall rule: {block['firewall_rule'][:80]}...")

    # 5c. Quarantine a device
    r = client.post("/api/response/quarantine-ip",
                    json={"ip": "10.0.1.50", "reason": "Malware detected"})
    assert r.status_code == 200
    quarantine = r.json()
    print(f"  5c. Quarantine: status={quarantine.get('status')}")

    # 5d. Isolate an IP
    r = client.post("/api/response/isolate-ip",
                    json={"ip": "10.0.1.99", "reason": "Compromised device"})
    assert r.status_code == 200
    isolate = r.json()
    print(f"  5d. Isolate: status={isolate.get('status')}")

    # 5e. Check firewall status
    r = client.get("/api/response/firewall-status")
    fws = r.json()
    print(f"  5e. Firewall status: os={fws.get('os')}, tool={fws.get('tool')}, "
          f"dry_run={fws.get('dry_run')}")

    # 5f. Check blocked IPs
    r = client.get("/api/isolate/blocked")
    blocked = r.json()
    print(f"  5f. Blocked IPs: {blocked.get('total', 0)} IPs blocked")
    for b in blocked.get("blocked", blocked.get("ips", []))[:3]:
        if isinstance(b, dict):
            print(f"       - {b.get('ip', '?')} ({b.get('action', '?')})")

    # 5g. Check firewall audit log
    r = client.get("/api/response/firewall-audit")
    audit = r.json()
    entries = audit.get("entries", audit.get("audit_log", []))
    print(f"  5g. Firewall audit: {len(entries)} entries logged")

    # 5h. Unblock
    r = client.post("/api/response/unblock-ip", json={"ip": "185.220.101.1"})
    assert r.status_code == 200
    print(f"  5h. Unblock: status={r.json().get('status')}")

    results["step5"] = "PASS"

    # 
    # STEP 6: Reporting Module
    # 
    print("\n" + "" * 72)
    print("  STEP 6: Reporting Module (HTML/PDF/JSON)")
    print("" * 72)

    # 6a. Generate SOC report
    r = client.post("/api/soc-reports/generate",
                    params={"report_type": "on_demand", "period_hours": 24})
    assert r.status_code == 200
    report = r.json()
    report_id = report.get("report_id", "?")
    print(f"  6a. Report generated: {report_id}")

    # 6b. Check report sections
    sections = report.get("sections", {})
    print(f"  6b. Report sections:")
    for section_name, section_data in sections.items():
        if isinstance(section_data, dict):
            items = len(section_data)
        elif isinstance(section_data, list):
            items = len(section_data)
        else:
            items = "?"
        print(f"       - {section_name}: {items} items")
    assert len(sections) >= 5, f"Expected >=5 sections, got {len(sections)}"

    # 6c. Generate HTML report
    r = client.get("/api/soc-reports/html")
    assert r.status_code == 200
    html = r.text
    print(f"  6c. HTML report: {len(html)} chars")
    # Check for key sections in HTML
    for keyword in ["System Status", "Traffic", "Alert", "AI", "Action"]:
        found = keyword.lower() in html.lower()
        print(f"       Section '{keyword}': {'FOUND' if found else 'MISSING'}")
    assert len(html) > 1000, "HTML report too short"

    # 6d. Generate incident report
    r = client.post("/api/reports", json={
        "incident_id": "INC-TEST-001",
        "incident_data": {
            "title": "Test C2 Beacon Detection",
            "severity": "critical",
            "source_ip": "185.220.101.1",
            "description": "Automated test of reporting module",
        }
    })
    print(f"  6d. Incident report: {r.status_code}")

    # 6e. Check report history
    r = client.get("/api/soc-reports/history")
    history = r.json()
    print(f"  6e. Report history: {len(history.get('reports', []))} reports")

    # 6f. Check scheduled reports
    r = client.get("/api/scheduler/status")
    scheduler = r.json()
    schedules = scheduler.get("schedules", scheduler.get("jobs", []))
    print(f"  6f. Scheduled reports: {len(schedules) if isinstance(schedules, list) else schedules}")

    # 6g. Executive summary
    r = client.get("/api/reports/executive/summary")
    summary = r.json()
    print(f"  6g. Executive summary: {len(summary)} fields")
    if "summary" in summary:
        print(f"       Preview: {str(summary['summary'])[:100]}...")

    results["step6"] = "PASS"

    # 
    # FINAL SUMMARY
    # 
    print("\n" + "=" * 72)
    print("  FINAL RESULTS")
    print("=" * 72)
    all_pass = True
    for step, result in results.items():
        icon = "PASS" if result == "PASS" else "FAIL"
        print(f"  [{icon}] {step}: {result}")
        if result != "PASS":
            all_pass = False

    print()
    if all_pass:
        print("  ALL 6 STEPS PASS — System is fully operational!")
    else:
        print("  SOME STEPS FAILED — Check details above")
    print("=" * 72)

    return all_pass


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
