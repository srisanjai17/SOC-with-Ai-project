"""Live streaming and webhook endpoints.

The dashboard WebSocket stream and its statistics, outbound webhook
registration, delivery history and enable/disable/test controls.
"""
from __future__ import annotations

from fastapi import APIRouter

ws_router = APIRouter(tags=['websockets'])

from src.api.shared import *
from src.api.shared import _latest_results, _latest_alerts, _models_trained

#  WebSocket Real-Time Streaming 

# WebSocket Real-Time Streaming

@ws_router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """Real-time alert streaming WebSocket.

    Authenticated via query param ?token=<session_id> or cookie.
    Message size limited to 64 KB. Only 'ping' and 'get_status' types accepted.
    """
    from src.api.ws_manager import MAX_WS_MESSAGE_SIZE

    # Rate limit WebSocket connections per IP
    client_ip = websocket.client.host if websocket.client else "unknown"
    if not ws_rate_limiter.can_connect(client_ip):
        await websocket.close(code=1013, reason="Too many connections")
        return

    # Authenticate via query param or cookie
    token = websocket.query_params.get("token", "")
    session_id = websocket.cookies.get("soc_session", token)
    if not session_id or len(session_id) != 32:
        await websocket.close(code=4001, reason="Authentication required")
        return
    session = auth_manager.validate_session(session_id)
    if not session:
        await websocket.close(code=4001, reason="Invalid or expired session")
        return

    ws_rate_limiter.register(client_ip)
    try:
        conn_id = await ws_manager.connect(websocket)

        # Send welcome event with current state
        try:
            welcome = {
                "event": "connected",
                "connection_id": conn_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "data": {
                    "active_alerts": len(_latest_results.get("results", [])),
                    "active_incidents": len(aggregator.incident_engine.get_active_incidents()),
                    "server_time": datetime.now(timezone.utc).isoformat(),
                },
            }
            await websocket.send_text(json.dumps(welcome, default=str))
        except Exception as exc:
            logger.error(f"Error in websockets: {exc}")
            ws_manager.disconnect(websocket)
            return

        # Listen for client messages (ping, subscribe, etc.)
        try:
            while True:
                raw = await websocket.receive_text()
                # Enforce message size limit
                if len(raw) > MAX_WS_MESSAGE_SIZE:
                    await websocket.send_text(json.dumps({"error": "Message too large"}))
                    continue
                try:
                    msg = json.loads(raw)
                    msg_type = msg.get("type", "")

                    if msg_type == "ping":
                        pong = {
                            "event": "pong",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "data": {
                                "connections": ws_manager.connection_count,
                                "events_broadcast": ws_manager.total_events_broadcast,
                            },
                        }
                        await websocket.send_text(json.dumps(pong, default=str))

                    elif msg_type == "pong":
                        # Client responding to server-initiated ping
                        await ws_manager.handle_pong(websocket)

                    elif msg_type == "get_status":
                        status = {
                            "event": "status",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "data": {
                                "alerts_loaded": len(_latest_results.get("results", [])),
                                "incidents_active": len(aggregator.incident_engine.get_active_incidents()),
                                "connections": ws_manager.connection_count,
                                "feedback_count": aggregator.feedback_loop.get_metrics().get("total_feedback", 0),
                                "trust_score": aggregator.adaptive_scorer.trust_engine.get_trust_summary().get("trust_score", 0),
                            },
                        }
                        await websocket.send_text(json.dumps(status, default=str))

                except json.JSONDecodeError as exc:
                    logger.warning("Validation/parse error: %s" % exc)

        except WebSocketDisconnect as exc:
            ws_manager.disconnect(websocket)
        except Exception as exc:
            logger.error(f"Error in websockets: {exc}")
            ws_manager.disconnect(websocket)
    except Exception as exc:
        logger.error(f"Error in websockets: {exc}")
        ws_manager.disconnect(websocket)
    finally:
        ws_rate_limiter.unregister(client_ip)



#  Webhook Notification Endpoints 

@ws_router.get("/api/webhooks", summary="List all webhook configurations")
async def list_webhooks():
    """List all registered webhook endpoints with status."""
    return {
        "webhooks": aggregator.webhook_engine.get_all_webhooks(),
        "stats": aggregator.webhook_engine.get_stats(),
        "providers": aggregator.webhook_engine.get_provider_status(),
    }


@ws_router.get("/api/webhooks/deliveries", summary="Get webhook delivery log")
async def webhook_deliveries(limit: int = 20):
    """Recent webhook delivery attempts."""
    return {"deliveries": aggregator.webhook_engine.get_delivery_log(limit)}


@ws_router.post("/api/webhooks", summary="Create a new webhook")
async def create_webhook(request: Request, body: WebhookCreateRequest):
    """Register a new webhook endpoint for Slack, Teams, or PagerDuty."""
    body = await request.json()
    if not body:
        return safe_error_response(400, "Request body is empty")

    name = body.get("name", "unnamed")
    provider_str = body.get("provider", "slack")
    url = body.get("url", "")
    events = body.get("events")
    signing_secret = body.get("signing_secret", "")
    routing_key = body.get("routing_key", "")
    headers = body.get("headers", {})

    if not url:
        return safe_error_response(400, "URL is required")

    from src.soar.webhook_engine import WebhookProvider
    try:
        provider = WebhookProvider(provider_str)
    except ValueError as exc:
        logger.warning("Validation/parse error: %s" % exc)
        return safe_error_response(400, f"Invalid provider: {provider_str}. Use slack, teams, or pagerduty.")

    webhook = aggregator.webhook_engine.add_webhook(
        name=name, provider=provider, url=url, events=events,
        signing_secret=signing_secret, routing_key=routing_key, headers=headers,
    )
    return webhook.to_dict(mask_secrets=True)


@ws_router.put("/api/webhooks/{webhook_id}", summary="Update a webhook")
async def update_webhook(request: Request, webhook_id: str, body: WebhookUpdateRequest):
    """Update an existing webhook configuration."""
    body = await request.json()
    if not body:
        return safe_error_response(400, "Request body is empty")
    result = aggregator.webhook_engine.update_webhook(webhook_id, body)
    if not result:
        return safe_error_response(404, "Webhook not found")
    return result.to_dict(mask_secrets=True)


@ws_router.delete("/api/webhooks/{webhook_id}", summary="Delete a webhook")
async def delete_webhook(webhook_id: str):
    """Remove a webhook endpoint."""
    removed = aggregator.webhook_engine.remove_webhook(webhook_id)
    if not removed:
        return safe_error_response(404, "Webhook not found")
    return {"status": "deleted", "webhook_id": webhook_id}


@ws_router.post("/api/webhooks/{webhook_id}/test", summary="Test a webhook")
async def test_webhook(webhook_id: str):
    """Send a test notification to verify webhook connectivity."""
    return aggregator.webhook_engine.test_webhook(webhook_id)


@ws_router.post("/api/webhooks/{webhook_id}/enable", summary="Enable a webhook")
async def enable_webhook(webhook_id: str):
    """Enable a webhook endpoint."""
    ok = aggregator.webhook_engine.enable_webhook(webhook_id)
    if not ok:
        return safe_error_response(404, "Webhook not found")
    return {"status": "enabled", "webhook_id": webhook_id}


@ws_router.post("/api/webhooks/{webhook_id}/disable", summary="Disable a webhook")
async def disable_webhook(webhook_id: str):
    """Disable a webhook endpoint without deleting it."""
    ok = aggregator.webhook_engine.disable_webhook(webhook_id)
    if not ok:
        return safe_error_response(404, "Webhook not found")
    return {"status": "disabled", "webhook_id": webhook_id}


@ws_router.get("/api/ws/stats", summary="WebSocket connection stats")
async def ws_stats():
    """Get WebSocket connection and broadcast statistics."""
    return ws_manager.get_stats()

import hashlib as _hashlib
from fastapi.responses import FileResponse as _FileResponse
import os as _os
from src.api.schemas import WebhookCreateRequest, WebhookUpdateRequest
import logging

logger = logging.getLogger(__name__)

@ws_router.get("/static/{file_path:path}", summary="Serve static assets")
async def serve_static(file_path: str):
    """Serve static files (CSS, JS) with cache headers and ETags."""
    full_path = _os.path.join("static", file_path)
    if not _os.path.isfile(full_path):
        from fastapi.responses import JSONResponse
        return JSONResponse({"error": "Not found"}, status_code=404)
    # Compute ETag from file content
    with open(full_path, "rb") as f:
        content = f.read()
    etag = _hashlib.md5(content).hexdigest()
    # Determine content type
    ct_map = {".css": "text/css", ".js": "application/javascript", ".png": "image/png", ".jpg": "image/jpeg", ".svg": "image/svg+xml", ".ico": "image/x-icon", ".woff2": "font/woff2", ".woff": "font/woff"}
    ext = _os.path.splitext(file_path)[1].lower()
    ct = ct_map.get(ext, "application/octet-stream")
    from fastapi.responses import Response
    return Response(
        content=content,
        media_type=ct,
        headers={
            "Cache-Control": f"public, max-age={3600 if ext in ('.css', '.js') else 3600}",
            "ETag": f'"{etag}"',
            "X-Content-Type-Options": "nosniff",
        },
    )




