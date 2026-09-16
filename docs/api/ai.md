# AI Models, Learning & Behavior

> Six-model ensemble, adaptive learning, drift detection, model monitoring and behavioral profiling.

**52 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/actions` | Get automated action execution log |
| POST | `/api/ai/retrain` | Retrain all AI models with sample data |
| POST | `/api/ai/retrain/classifier` | Retrain CNN+RNN with custom traffic samples |
| POST | `/api/ai/retrain/nlp` | Retrain NLP phishing detector with custom URLs |
| GET | `/api/ai/status` | Get status of all AI models |
| GET | `/api/behavior/profiles` | Get all device behavior profiles |
| GET | `/api/classify/stats` | Deep learning classifier statistics |
| POST | `/api/classify/traffic` | Classify a packet with CNN+RNN deep learning model |
| GET | `/api/drift/alerts` | Get drift detection alerts |
| POST | `/api/drift/check` | Force drift check now |
| GET | `/api/drift/stats` | Drift detector statistics |
| GET | `/api/drift/status` | Model drift detection status |
| GET | `/api/integrations/config` | Get all adapter configurations |
| GET | `/api/integrations/config/history` | Get config change history |
| GET | `/api/integrations/config/status` | Get adapter connection status |
| POST | `/api/integrations/config/test-all` | Test all adapter connections |
| GET | `/api/integrations/config/{adapter_name}` | Get adapter config |
| PUT | `/api/integrations/config/{adapter_name}` | Update adapter config |
| POST | `/api/integrations/config/{adapter_name}/reset` | Reset adapter to defaults |
| POST | `/api/integrations/config/{adapter_name}/test` | Test adapter connection |
| POST | `/api/learning/batch` | Add multiple training samples |
| GET | `/api/learning/drift` | Check for model drift |
| GET | `/api/learning/features` | Get feature importance |
| GET | `/api/learning/performance` | Get current model performance |
| POST | `/api/learning/predict` | Log a prediction for drift detection |
| POST | `/api/learning/retrain` | Trigger model retrain |
| POST | `/api/learning/sample` | Add a labeled training sample |
| GET | `/api/learning/stats` | Get adaptive learning statistics |
| GET | `/api/learning/versions` | Get model version history |
| GET | `/api/model-monitor/all-timeseries/{model_name}` | All metrics time-series for a model |
| GET | `/api/model-monitor/confusion/{model_name}` | Get confusion matrix |
| GET | `/api/model-monitor/drift` | Get drift alerts |
| GET | `/api/model-monitor/metrics` | Get all model performance metrics |
| GET | `/api/model-monitor/model/{model_name}` | Get single model metrics |
| POST | `/api/model-monitor/reset` | Reset all model metrics |
| GET | `/api/model-monitor/summary` | Get ensemble performance summary |
| GET | `/api/model-monitor/timeseries/{model_name}` | Get model time-series data |
| POST | `/api/phishing/analyze` | Analyze a URL for phishing using NLP |
| POST | `/api/phishing/analyze-dns` | Analyze DNS query for DGA/typosquatting |
| POST | `/api/phishing/analyze-email` | Analyze email for phishing |
| POST | `/api/phishing/analyze-url` | Analyze a URL for phishing |
| POST | `/api/phishing/batch` | Batch-analyze multiple URLs for phishing |
| GET | `/api/phishing/stats` | Phishing detection statistics |
| GET | `/api/playbooks` | List all SOAR playbooks |
| POST | `/api/scanner/scan` | Scan a file for malware |
| GET | `/api/scanner/stats` | Get file scanner statistics |
| GET | `/api/scorer` | Get adaptive scorer stats |
| GET | `/api/soar` | Get SOAR orchestration stats |
| GET | `/api/training/history` | Training run history |
| GET | `/api/training/status` | Model training status |
| POST | `/api/training/trigger` | Trigger a model training run |
| POST | `/api/triage-10k` | Generate and triage 10,000 alerts |
