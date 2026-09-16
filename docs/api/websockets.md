# Webhooks & WebSockets

> Outbound webhook delivery and live WebSocket streaming.

**10 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/webhooks` | List all webhook configurations |
| POST | `/api/webhooks` | Create a new webhook |
| GET | `/api/webhooks/deliveries` | Get webhook delivery log |
| DELETE | `/api/webhooks/{webhook_id}` | Delete a webhook |
| PUT | `/api/webhooks/{webhook_id}` | Update a webhook |
| POST | `/api/webhooks/{webhook_id}/disable` | Disable a webhook |
| POST | `/api/webhooks/{webhook_id}/enable` | Enable a webhook |
| POST | `/api/webhooks/{webhook_id}/test` | Test a webhook |
| GET | `/api/ws/stats` | WebSocket connection stats |
| GET | `/static/{file_path}` | Serve static assets |
