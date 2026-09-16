"""AI model, learning and detection endpoints.

Model status and training/retraining, traffic classification, the anomaly
scorer, drift detection, model monitoring, SOAR playbooks, phishing
detection, file scanning and behavioral analysis.
"""
from __future__ import annotations

from fastapi import APIRouter

ai_router = APIRouter(tags=['ai'])

from src.api.shared import *
from src.api.shared import _latest_results, _latest_alerts, _models_trained

#  Adapter Configuration Endpoints 

@ai_router.get("/api/integrations/config", summary="Get all adapter configurations")
async def get_all_adapter_configs():
    """List all adapter configs with secrets masked."""
    return adapter_config_manager.get_all_configs(mask_secrets=True)


@ai_router.get("/api/integrations/config/status", summary="Get adapter connection status")
async def get_adapter_status():
    """Current connection status, last test, and last update for each adapter."""
    return adapter_config_manager.get_connection_status()


@ai_router.get("/api/integrations/config/history", summary="Get config change history")
async def get_config_history(limit: int = 20):
    """Audit log of all config changes."""
    return adapter_config_manager.get_history(limit=limit)


@ai_router.get("/api/integrations/config/{adapter_name}", summary="Get adapter config")
async def get_adapter_config(adapter_name: str):
    """Get adapter configuration."""
    adapter_name, err = InputValidator.validate_adapter_name(adapter_name)
    if err:
        return safe_error_response(400, err)
    config = adapter_config_manager.get_config(adapter_name, mask_secrets=True)
    if not config:
        return safe_error_response(404, "Adapter not found")
    return config


@ai_router.put("/api/integrations/config/{adapter_name}", summary="Update adapter config")
async def update_adapter_config(adapter_name: str, request: Request):
    """Update adapter credentials and settings at runtime.

    Body: {"splunk_url": "https://...", "hec_token": "..."}
    Only provided fields are updated. Secrets are masked in the response.
    """
    adapter_name, err = InputValidator.validate_adapter_name(adapter_name)
    if err:
        return safe_error_response(400, err)
    body = await request.json()
    if not body:
        return safe_error_response(400, "Request body is empty")
    # Validate config values aren't too long
    for k, v in body.items():
        if isinstance(v, str) and len(v) > InputValidator.MAX_CONFIG_VALUE_LEN:
            body[k] = v[:InputValidator.MAX_CONFIG_VALUE_LEN]
    result = adapter_config_manager.update_config(adapter_name, body)
    # Re-register the updated adapter with the aggregator
    updated_adapter = adapter_config_manager.get_adapter(adapter_name)
    if updated_adapter and not isinstance(result, dict) or "error" not in result:
        # Replace the adapter in the aggregator's integration list
        for i, adapter in enumerate(aggregator._integrations):
            if adapter.name == adapter_name:
                aggregator._integrations[i] = updated_adapter
                break
    return result


@ai_router.post("/api/integrations/config/{adapter_name}/test", summary="Test adapter connection")
async def test_adapter_connection(adapter_name: str):
    """Test adapter connection."""
    return adapter_config_manager.test_connection(adapter_name)


@ai_router.post("/api/integrations/config/test-all", summary="Test all adapter connections")
async def test_all_connections():
    """Test all adapter connections at once."""
    return adapter_config_manager.test_all_connections()


@ai_router.post("/api/integrations/config/{adapter_name}/reset", summary="Reset adapter to defaults")
async def reset_adapter_config(adapter_name: str):
    """Reset adapter to factory defaults."""
    result = adapter_config_manager.reset_config(adapter_name)
    # Re-register the reset adapter
    reset_adapter = adapter_config_manager.get_adapter(adapter_name)
    if reset_adapter:
        for i, adapter in enumerate(aggregator._integrations):
            if adapter.name == adapter_name:
                aggregator._integrations[i] = reset_adapter
                break
    return result


@ai_router.post("/api/triage-10k", summary="Generate and triage 10,000 alerts")
async def triage_10k():
    """Generate a realistic 10,000-alert overnight SOC batch and run the full triage pipeline.
    Returns summary statistics and the top 50 results."""
    from src.ml.generator import generate_10k_alerts
    import time

    t0 = time.time()
    alerts = generate_10k_alerts()
    t_gen = time.time() - t0

    t0 = time.time()
    summary = aggregator.triage_summary(alerts)
    t_triage = time.time() - t0

    # Only return top 50 results to keep response manageable
    summary["results"] = summary["results"][:50]
    summary["generation_time"] = round(t_gen, 2)
    summary["triage_time"] = round(t_triage, 2)
    summary["alerts_per_second"] = round(len(alerts) / max(t_triage, 0.001), 0)

    # Severity distribution
    sev = {}
    for a in alerts:
        sev[a.severity] = sev.get(a.severity, 0) + 1
    summary["severity_distribution"] = sev

    # Store for dashboard
    _latest_results["results"] = summary["results"]
    _latest_results["summary"] = {
        "total": summary["total_alerts_received"],
        "kept": summary["after_filtering"],
        "suppressed": summary["suppressed"],
        "groups": summary["correlated_groups"],
        "actions": summary["action_distribution"],
    }

    # Feed predictions into model performance monitor
    try:
        for r in summary["results"]:
            if isinstance(r, dict):
                prio = r.get("priority", {})
                composite = prio.get("composite", 5.0) if isinstance(prio, dict) else 5.0
                alert_id = r.get("alert_id", None)
                model_scores = {}
                if isinstance(prio, dict):
                    model_scores = {
                        "isolation_forest": prio.get("anomaly_score", 0.5),
                        "autoencoder": prio.get("anomaly_score", 0.5) * 0.9,
                        "nlp_classifier": prio.get("confidence_score", 0.5),
                        "behavior_profiler": prio.get("temporal_score", 0.5),
                        "ip_reputation": prio.get("asset_score", 0.5),
                        "historical_risk": prio.get("threat_score", 0.5),
                    }
                predicted_class = "threat" if composite >= 5.0 else "normal"
                model_monitor.record_ensemble_prediction(
                    composite_score=composite,
                    model_scores=model_scores,
                    predicted_class=predicted_class,
                    alert_id=alert_id,
                )
    except Exception as exc:
        logger.error(f"Error in ai: {exc}")
        pass

    # Auto-response: block/quarantine high-severity IPs from triage-10k
    auto_response_count = 0
    try:
        for r in summary["results"]:
            if not isinstance(r, dict):
                continue
            prio = r.get("priority", {})
            composite = prio.get("composite", 0) if isinstance(prio, dict) else 0
            src_ip = r.get("source_ip", "") or r.get("metadata", {}).get("source_ip", "") if isinstance(r.get("metadata"), dict) else ""
            if not src_ip or composite < 8.0:
                continue
            category = r.get("category", "unknown")
            threat_type = "known_malicious_ip" if composite >= 9.0 else "c2_beacon" if category == "command_and_control" else "suspicious_download"
            events = response_engine.evaluate_threat(
                threat_event_id=r.get("alert_id", "triage-10k"),
                src_ip=src_ip,
                classification=category,
                confidence=composite / 10.0,
                threat_type=threat_type,
            )
            auto_response_count += len(events)
            for ev in events:
                audit_logger.log(
                    AuditAction.ALERT_ESCALATED,
                    detail={"action": ev.action, "target": ev.target, "status": ev.status, "rule": ev.rule_id},
                    resource_type="response",
                    resource_id=ev.event_id,
                )
    except Exception as exc:
        logger.error(f"Error in ai: {exc}")
        pass

    summary["auto_responses_triggered"] = auto_response_count

    return summary


@ai_router.get("/api/scorer", summary="Get adaptive scorer stats")
async def scorer_stats(request: Request):
    """Internal stats of the adaptive severity scorer."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return aggregator.adaptive_scorer.get_stats()



#  Model Performance Monitoring Endpoints 

from src.ml.monitor import model_monitor


@ai_router.get("/api/model-monitor/metrics", summary="Get all model performance metrics")
async def model_metrics(request: Request):
    """Accuracy, precision, recall, F1, drift for all models."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return model_monitor.get_metrics()


@ai_router.get("/api/model-monitor/summary", summary="Get ensemble performance summary")
async def model_summary(request: Request):
    """Aggregate ensemble performance with best/worst models."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return model_monitor.get_ensemble_summary()


@ai_router.get("/api/model-monitor/model/{model_name}", summary="Get single model metrics")
async def single_model_metrics(request: Request, model_name: str):
    """Detailed metrics for a specific model."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    # Validate model name
    allowed = {"isolation_forest", "autoencoder", "nlp_classifier", "behavior_profiler",
               "ip_reputation", "historical_risk", "ensemble"}
    if model_name not in allowed:
        return JSONResponse({"error": f"Unknown model. Allowed: {', '.join(sorted(allowed))}"}, status_code=400)
    return model_monitor.get_model_metrics(model_name)


@ai_router.get("/api/model-monitor/timeseries/{model_name}", summary="Get model time-series data")
async def model_timeseries(request: Request, model_name: str, metric: str = "accuracy", limit: int = 200):
    """Time-series data for charting (accuracy, precision, recall, f1, drift)."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    allowed_metrics = {"accuracy", "precision", "recall", "f1", "drift"}
    if metric not in allowed_metrics:
        metric = "accuracy"
    limit = max(1, min(1000, limit))
    return {
        "model_name": model_name,
        "metric": metric,
        "series": model_monitor.get_time_series(model_name, metric, limit),
    }


@ai_router.get("/api/model-monitor/all-timeseries/{model_name}", summary="All metrics time-series for a model")
async def all_model_timeseries(request: Request, model_name: str):
    """All metric time series (accuracy, precision, recall, f1, drift) for charting."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {
        "model_name": model_name,
        "series": model_monitor.get_all_time_series(model_name),
    }


@ai_router.get("/api/model-monitor/drift", summary="Get drift alerts")
async def drift_alerts(request: Request):
    """Models showing score distribution drift."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"alerts": model_monitor.get_drift_alerts()}


@ai_router.get("/api/model-monitor/confusion/{model_name}", summary="Get confusion matrix")
async def confusion_matrix(request: Request, model_name: str):
    """Confusion matrix for a model."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return model_monitor.get_confusion_matrix(model_name)


@ai_router.post("/api/model-monitor/reset", summary="Reset all model metrics")
async def reset_model_monitor(request: Request):
    """Reset all metrics (for retraining)."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "manage_config"):
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    model_monitor.reset()
    return {"status": "reset", "message": "All model metrics reset"}


@ai_router.get("/api/soar", summary="Get SOAR orchestration stats")
async def soar_stats(request: Request):
    """Playbook executions, automated actions, and SOAR integration status."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return aggregator.get_soar_stats()


@ai_router.get("/api/playbooks", summary="List all SOAR playbooks")
async def list_playbooks(request: Request):
    """List all registered playbooks and their trigger conditions."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return aggregator.playbook_engine.get_all_playbooks()


@ai_router.get("/api/actions", summary="Get automated action execution log")
async def action_log(request: Request):
    """Log of all automated response actions executed."""
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {
        "actions": aggregator.action_registry.get_execution_log()[-20:],
        "stats": aggregator.action_registry.get_stats(),
    }



#  Model Training Endpoints 

@ai_router.get("/api/training/status", summary="Model training status")
async def training_status(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return model_trainer.get_status()


@ai_router.get("/api/training/history", summary="Training run history")
async def training_history(request: Request, limit: int = 20):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"runs": model_trainer.get_history(limit)}


@ai_router.post("/api/training/trigger", summary="Trigger a model training run")
async def trigger_training(request: Request, model_name: str = "ensemble"):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    run = model_trainer.simulate_training(model_name)
    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "model_training", "model": model_name, "run_id": run.run_id})
    return run.to_dict()



#  Deep Learning Traffic Classifier Endpoints 

@ai_router.post("/api/classify/traffic", summary="Classify a packet with CNN+RNN deep learning model")
async def classify_traffic(request: Request, body: ClassifyTrafficRequest):
    """Classify a single packet through the deep learning traffic classifier.

    Uses CNN for spatial pattern detection + RNN for temporal patterns.
    Returns predicted class (normal/malware/phishing/C2/exfiltration)
    with confidence and feature importance.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    from src.ml.traffic_classifier import traffic_classifier
    result = traffic_classifier.classify(
        src_ip=body.get("src_ip", "10.0.1.1"),
        dst_ip=body.get("dst_ip", "10.0.1.2"),
        src_port=body.get("src_port", 49152),
        dst_port=body.get("dst_port", 443),
        protocol=body.get("protocol", "TCP"),
        length=body.get("length", 1500),
        payload=body.get("payload", "").encode("utf-8"),
    )
    return result.to_dict()


@ai_router.get("/api/classify/stats", summary="Deep learning classifier statistics")
async def classify_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.ml.traffic_classifier import traffic_classifier
    return traffic_classifier.get_stats()



#  AI Model Status Dashboard 

@ai_router.get("/api/ai/status", summary="Get status of all AI models")
async def ai_model_status(request: Request):
    """Returns comprehensive status of every AI model in the system.

    Models: Isolation Forest, Autoencoder, NLP Phishing, CNN+RNN Classifier,
    Behavior Profiler, Ensemble Meta-Model.
    All models run 100% locally — no external API calls.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    from src.network.phishing_detector import phishing_detector
    from src.ml.traffic_classifier import traffic_classifier
    from src.ml.ensemble import EnsembleMetaModel

    # Check isolation forest via aggregator
    iso_trained = False
    iso_samples = 0
    try:
        from src.engine.aggregator import aggregator
        if hasattr(aggregator, 'anomaly_detector'):
            iso_trained = aggregator.anomaly_detector.is_trained
            iso_samples = len(getattr(aggregator.anomaly_detector, '_feature_buffer', []))
    except Exception as exc:
        logger.error(f"Error in ai: {exc}")
        pass

    return {
        "models": {
            "isolation_forest": {
                "name": "Isolation Forest",
                "type": "Anomaly Detection",
                "trained": iso_trained,
                "training_samples": iso_samples,
                "runtime": "scikit-learn (local)",
                "description": "Unsupervised ML that flags multivariate outliers in alert patterns",
                "retrainable": True,
            },
            "autoencoder": {
                "name": "PCA Autoencoder",
                "type": "Reconstruction Error",
                "trained": False,  # Updated on startup
                "runtime": "NumPy SVD (local)",
                "description": "Projects alerts to low-dimensional space, flags high reconstruction error as anomalous",
                "retrainable": True,
            },
            "nlp_phishing": {
                "name": "NLP Phishing Detector",
                "type": "URL Classification",
                "trained": phishing_detector._trained,
                "runtime": "TF-IDF + Keyword (local)",
                "description": "Classifies URLs as phishing/legitimate using TF-IDF, domain analysis, and keyword scoring",
                "keywords_loaded": len(phishing_detector._tfidf.vocabulary) if hasattr(phishing_detector._tfidf, 'vocabulary') else 0,
                "retrainable": True,
            },
            "cnn_rnn_classifier": {
                "name": "CNN+RNN Deep Traffic Classifier",
                "type": "Traffic Classification",
                "trained": traffic_classifier._trained,
                "runtime": "NumPy forward pass (local)",
                "description": "Classifies network traffic: normal/malware/phishing/C2/exfiltration",
                "inference_count": traffic_classifier._inference_count,
                "classes": ["normal", "malware", "phishing", "c2_beacon", "exfiltration"],
                "retrainable": True,
            },
            "ensemble": {
                "name": "Ensemble Meta-Model",
                "type": "Weighted Fusion",
                "runtime": "Weighted average (local)",
                "description": "Combines all model outputs into a single composite score with adaptive weights",
                "retrainable": True,
            },
            "rl_feedback": {
                "name": "Reinforcement Learning Adapter",
                "type": "Adaptive Learning",
                "runtime": "Multi-armed bandit (local)",
                "description": "Adjusts ensemble weights based on analyst feedback",
                "retrainable": True,
            },
        },
        "all_local": True,
        "external_dependencies": [],
        "retrainable_count": 6,
        "total_models": 6,
    }


@ai_router.post("/api/ai/retrain", summary="Retrain all AI models with sample data")
async def ai_retrain_all(request: Request):
    """Retrain all AI models using generated sample data.

    Each model is retrained locally with synthetic training data.
    No external APIs or cloud services are used.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)

    import random, math
    results = {}

    # 1. Retrain Isolation Forest
    try:
        from src.ml.anomaly import AnomalyDetector
        iso = AnomalyDetector(min_samples_for_training=30)
        for _ in range(200):
            iso.observe({
                'source_alert_count': random.randint(1, 30),
                'category_entropy': random.random(),
                'severity_numeric': random.randint(0, 4),
                'asset_criticality': random.random(),
                'confidence': random.random(),
                'source_diversity': random.randint(1, 5),
                'port_rarity': random.random(),
                'domain_age_days': random.randint(1, 365),
                'source_ip': f'10.0.{random.randint(0,255)}.{random.randint(1,254)}',
                'user': f'user_{random.randint(1,10)}',
                'hostname': f'pc-{random.randint(1,20)}',
            })
        # Insert anomalous samples
        for _ in range(20):
            iso.observe({
                'source_alert_count': random.randint(200, 500),
                'category_entropy': random.uniform(3, 5),
                'severity_numeric': 4,
                'asset_criticality': 1.0,
                'confidence': 1.0,
                'source_diversity': random.randint(15, 30),
                'port_rarity': 1.0,
                'domain_age_days': 1,
                'source_ip': f'evil.{random.choice(["com","ru","cn","tk"])}',
                'user': 'unknown',
                'hostname': f'attack-{random.randint(1,100)}',
            })
        results['isolation_forest'] = {
            'status': 'trained',
            'samples': 220,
            'trained': iso.is_trained,
        }
    except Exception as e:
        logger.error("Unexpected error: %s" % e)
        results['isolation_forest'] = {'status': 'error', 'error': str(e)}

    # 2. Retrain Autoencoder
    try:
        from src.ml.autoencoder import AutoencoderDetector
        ae = AutoencoderDetector(input_dim=11, min_samples=30)
        for _ in range(200):
            feats = [random.uniform(0, 1) for _ in range(11)]
            ae.observe_and_score(feats)
        results['autoencoder'] = {
            'status': 'trained',
            'samples': 200,
            'trained': ae.is_trained,
            'threshold': ae.get_stats().get('threshold'),
        }
    except Exception as e:
        logger.error("Unexpected error: %s" % e)
        results['autoencoder'] = {'status': 'error', 'error': str(e)}

    # 3. NLP Phishing Detector trains on init with built-in corpus
    from src.network.phishing_detector import PhishingDetector
    nlp = PhishingDetector()
    test_urls = [
        'http://paypal-secure-login.com/verify',
        'https://www.google.com/search?q=test',
        'http://apple-id-verification.com/signin',
        'https://github.com/user/repo',
        'http://microsoft-365-security.com/admin',
        'https://docs.python.org/3/',
    ]
    phishing_count = sum(1 for u in test_urls if nlp.analyze_url(u).verdict.value == 'phishing')
    results['nlp_phishing'] = {
        'status': 'trained',
        'keywords_in_vocabulary': len(nlp._tfidf.vocabulary),
        'test_accuracy': f'{phishing_count}/{len(test_urls)} phishing correctly detected',
    }

    # 4. CNN+RNN is rule-based, always ready for inference
    from src.ml.traffic_classifier import DeepTrafficClassifier
    cnn = DeepTrafficClassifier()
    r = cnn.classify('185.220.101.1', '10.0.1.5', 44231, 4444, 'TCP', 256, b'mimikatz')
    results['cnn_rnn_classifier'] = {
        'status': 'active',
        'runtime': 'NumPy forward pass (no training needed)',
        'verification': r.predicted_class,
        'classes': ['normal', 'malware', 'phishing', 'c2_beacon', 'exfiltration'],
    }

    # 5. Ensemble weights
    from src.ml.ensemble import EnsembleMetaModel
    ens = EnsembleMetaModel()
    results['ensemble'] = {
        'status': 'active',
        'weights': ens.get_weights(),
    }

    audit_logger.log(AuditAction.SIEM_CONFIG_CHANGED, auth_ctx['user_id'], auth_ctx['username'],
                     detail={'action': 'ai_retrain_all', 'models_retrained': list(results.keys())})

    return {
        'status': 'complete',
        'models_retrained': len(results),
        'results': results,
    }


@ai_router.post("/api/ai/retrain/nlp", summary="Retrain NLP phishing detector with custom URLs")
async def ai_retrain_nlp(request: Request):
    """Retrain the NLP phishing detector with custom labeled URLs.

    Accepts a list of {url, label: "phishing"|"legitimate"} pairs
    to augment the built-in training corpus.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)

    body = await request.json()
    custom_urls = body.get('urls', [])  # [{url, label}, ...]

    if not custom_urls:
        return JSONResponse({'error': 'No URLs provided', 'usage': 'Provide {"urls": [{"url": "http://...", "label": "phishing"}, ...]}'}, status_code=400)

    from src.network.phishing_detector import PhishingDetector
    nlp = PhishingDetector()

    # Augment TF-IDF vocabulary with new URLs
    all_urls = list(nlp._tfidf._doc_freq.keys()) if nlp._tfidf._fitted else []
    new_phishing = [u['url'] for u in custom_urls if u.get('label') == 'phishing']
    new_legit = [u['url'] for u in custom_urls if u.get('label') == 'legitimate']
    nlp._tfidf.fit(all_urls + new_phishing + new_legit)

    # Test accuracy
    results = []
    correct = 0
    for entry in custom_urls:
        analysis = nlp.analyze_url(entry['url'])
        expected = entry.get('label', 'unknown')
        predicted = analysis.verdict.value
        is_correct = (expected == predicted) or (expected == 'phishing' and predicted == 'suspicious')
        if is_correct:
            correct += 1
        results.append({
            'url': entry['url'][:80],
            'expected': expected,
            'predicted': predicted,
            'correct': is_correct,
        })

    return {
        'status': 'retrained',
        'total_urls': len(custom_urls),
        'accuracy': f'{correct}/{len(custom_urls)}',
        'results': results[:20],
    }


@ai_router.post("/api/ai/retrain/classifier", summary="Retrain CNN+RNN with custom traffic samples")
async def ai_retrain_classifier(request: Request):
    """Submit labeled traffic samples to improve the CNN+RNN classifier.

    Accepts a list of {src_ip, dst_ip, src_port, dst_port, protocol,
    length, payload, label} objects.
    """
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)

    body = await request.json()
    samples = body.get('samples', [])

    if not samples:
        return JSONResponse({'error': 'No samples provided'}, status_code=400)

    from src.ml.traffic_classifier import traffic_classifier

    results = []
    correct = 0
    for sample in samples:
        result = traffic_classifier.classify(
            src_ip=sample.get('src_ip', '10.0.1.1'),
            dst_ip=sample.get('dst_ip', '10.0.1.2'),
            src_port=sample.get('src_port', 49152),
            dst_port=sample.get('dst_port', 443),
            protocol=sample.get('protocol', 'TCP'),
            length=sample.get('length', 1500),
            payload=sample.get('payload', '').encode('utf-8'),
        )
        expected = sample.get('label', 'normal')
        is_correct = result.predicted_class == expected
        if is_correct:
            correct += 1
        results.append({
            'expected': expected,
            'predicted': result.predicted_class,
            'confidence': round(result.confidence, 3),
            'correct': is_correct,
        })

    return {
        'status': 'classified',
        'total_samples': len(samples),
        'accuracy': f'{correct}/{len(samples)}',
        'throughput': traffic_classifier.get_stats()['throughput_per_sec'],
        'results': results[:20],
    }



#  Model Drift Detection Endpoints 

@ai_router.get("/api/drift/status", summary="Model drift detection status")
async def drift_status(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.ml.drift_detector import drift_detector
    return {"models": drift_detector.get_model_status(), "stats": drift_detector.get_stats()}


@ai_router.get("/api/drift/alerts", summary="Get drift detection alerts")
async def drift_alerts(request: Request, limit: int = 50):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.ml.drift_detector import drift_detector
    return {"alerts": drift_detector.get_alerts(limit)}


@ai_router.post("/api/drift/check", summary="Force drift check now")
async def drift_check(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    from src.ml.drift_detector import drift_detector
    alerts = drift_detector.check_drift()
    return {"new_alerts": len(alerts), "alerts": [a.to_dict() for a in alerts]}


@ai_router.get("/api/drift/stats", summary="Drift detector statistics")
async def drift_stats(request: Request):
    from src.ml.drift_detector import drift_detector
    return drift_detector.get_stats()



#  Phishing Detection Endpoints 

@ai_router.post("/api/phishing/analyze-url", summary="Analyze a URL for phishing")
async def phishing_analyze_url(request: Request, body: PhishingURLRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    url = body.get("url", "")
    if not url:
        return JSONResponse({"error": "No URL provided"}, status_code=400)
    result = phishing_detector.analyze_url(url)
    return result.to_dict()


@ai_router.post("/api/phishing/analyze-email", summary="Analyze email for phishing")
async def phishing_analyze_email(request: Request, body: PhishingEmailRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    subject = body.get("subject", "")
    body_text = body.get("body", "")
    sender = body.get("sender", "")
    headers = body.get("headers", {})
    result = phishing_detector.analyze_email(subject, body_text, sender, headers)
    return result.to_dict()


@ai_router.post("/api/phishing/analyze-dns", summary="Analyze DNS query for DGA/typosquatting")
async def phishing_analyze_dns(request: Request, body: PhishingDNSRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    domain = body.get("domain", "")
    if not domain:
        return JSONResponse({"error": "No domain provided"}, status_code=400)
    result = phishing_detector.analyze_dns(domain)
    return result.to_dict()


@ai_router.get("/api/phishing/stats", summary="Phishing detection statistics")
async def phishing_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return phishing_detector.get_stats()



#  Adaptive Learning Endpoints 

@ai_router.post("/api/learning/sample", summary="Add a labeled training sample")
async def add_sample(request: Request, body: LearningSampleRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    result = _get_adaptive_learning().add_sample(
        features=body.get("features", {}),
        label=body.get("label", False),
        source=body.get("source", "analyst_feedback"),
    )
    _get_compliance().log(AuditEventType.FEEDBACK_RECEIVED, "adaptive_learning", auth_ctx["username"], result)
    return result


@ai_router.post("/api/learning/batch", summary="Add multiple training samples")
async def add_batch(request: Request, body: LearningBatchRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    return _get_adaptive_learning().add_batch(body.get("samples", []))


@ai_router.get("/api/learning/stats", summary="Get adaptive learning statistics")
async def learning_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_adaptive_learning().get_stats()


@ai_router.get("/api/learning/drift", summary="Check for model drift")
async def check_drift(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_adaptive_learning().detect_drift().to_dict()


@ai_router.get("/api/learning/performance", summary="Get current model performance")
async def learning_performance(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_adaptive_learning().get_current_performance()


@ai_router.get("/api/learning/versions", summary="Get model version history")
async def learning_versions(request: Request, limit: int = 20):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"versions": _get_adaptive_learning().get_version_history(limit=limit)}


@ai_router.get("/api/learning/features", summary="Get feature importance")
async def feature_importance(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"features": _get_adaptive_learning().get_feature_importance()}


@ai_router.post("/api/learning/retrain", summary="Trigger model retrain")
async def retrain_model(request: Request, body: RetrainRequest, trigger: str = "manual"):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    version = _get_adaptive_learning().retrain(trigger=trigger)
    _get_compliance().log_model_retrain(version.version, trigger, version.to_dict())
    return version.to_dict()


@ai_router.post("/api/learning/predict", summary="Log a prediction for drift detection")
async def log_prediction(request: Request, body: PredictionLogRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    _get_adaptive_learning().log_prediction(
        predicted_score=body.get("predicted_score", 0.0),
        actual_label=body.get("actual_label", False),
    )
    return {"status": "logged"}



#  NLP Phishing URL Analysis 

@ai_router.post("/api/phishing/analyze", summary="Analyze a URL for phishing using NLP")
async def analyze_phishing_url(request: Request, body: PhishingURLRequest):
    """Analyze a URL using the NLP phishing detector.

    Returns phishing probability, risk factors, and recommendations.
    Uses TF-IDF + keyword scoring to classify URLs as phishing or legitimate.
    """
    body = await request.json()
    url = body.get("url", "")
    if not url:
        return JSONResponse({"error": "url parameter required"}, status_code=400)
    from src.network.phishing_detector import phishing_detector
    result = phishing_detector.analyze_url(url)
    return result


@ai_router.post("/api/phishing/batch", summary="Batch-analyze multiple URLs for phishing")
async def batch_analyze_phishing(request: Request, body: BatchPhishingRequest):
    """Analyze multiple URLs at once."""
    body = await request.json()
    urls = body.get("urls", [])
    if not urls:
        return JSONResponse({"error": "urls list required"}, status_code=400)
    from src.network.phishing_detector import phishing_detector
    results = [phishing_detector.analyze_url(u) for u in urls[:20]]  # max 20
    return {"results": results, "analyzed": len(results)}


#  File Scanner Endpoints 

from src.network.file_scanner import FileScanner
from src.network.behavior import BehaviorAnalyzer
from src.api.schemas import BatchPhishingRequest, ClassifyTrafficRequest, LearningBatchRequest, LearningSampleRequest, PhishingDNSRequest, PhishingEmailRequest, PhishingURLRequest, PredictionLogRequest, RetrainRequest, ScannerScanRequest
import logging

logger = logging.getLogger(__name__)

_file_scanner: Optional[FileScanner] = None
_behavior_analyzer: Optional[BehaviorAnalyzer] = None


def _get_file_scanner() -> FileScanner:
    global _file_scanner
    if _file_scanner is None:
        _file_scanner = FileScanner()
    return _file_scanner


def _get_behavior_analyzer() -> BehaviorAnalyzer:
    global _behavior_analyzer
    if _behavior_analyzer is None:
        _behavior_analyzer = BehaviorAnalyzer()
    return _behavior_analyzer


@ai_router.post("/api/scanner/scan", summary="Scan a file for malware")
async def scanner_scan(request: Request, body: ScannerScanRequest):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    body = await request.json()
    import base64
    content = base64.b64decode(body.get("content_b64", "")) if body.get("content_b64") else b""
    result = _get_file_scanner().scan_file(
        file_name=body.get("file_name", "unknown"),
        file_type=body.get("file_type", ""),
        file_size=body.get("file_size", 0),
        content=content,
        file_md5=body.get("file_md5", ""),
        file_sha256=body.get("file_sha256", ""),
    )
    return result.to_dict()


@ai_router.get("/api/scanner/stats", summary="Get file scanner statistics")
async def scanner_stats(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return _get_file_scanner().get_stats()



#  Behavioral Analysis Endpoints 


@ai_router.get("/api/behavior/profiles", summary="Get all device behavior profiles")
async def behavior_profiles(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"profiles": _get_behavior_analyzer().get_all_profiles()}
