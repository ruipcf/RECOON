import json
import asyncio
from typing import Set
from datetime import datetime
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from loguru import logger

from app.core.state import get_app_state
from app.services.background import TaskNotification

router = APIRouter()


class ConnectionManager:
    def __init__(self):
        self.global_connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.global_connections.add(websocket)
        logger.info("WebSocket connected")

    def disconnect(self, websocket: WebSocket):
        self.global_connections.discard(websocket)
        logger.info("WebSocket disconnected")

    async def broadcast(self, message: dict):
        disconnected = set()
        for connection in self.global_connections:
            try:
                await connection.send_json(message)
            except Exception as e:
                logger.error(f"Failed to broadcast to WebSocket: {e}")
                disconnected.add(connection)
        for conn in disconnected:
            self.global_connections.discard(conn)

    async def broadcast_notification(self, notification: TaskNotification):
        await self.broadcast({
            "type": "notification",
            "data": notification.to_dict(),
            "timestamp": datetime.now().isoformat()
        })


manager = ConnectionManager()


def get_connection_manager() -> ConnectionManager:
    return manager


def setup_notification_callback():
    """Set up the callback for background task notifications."""
    state = get_app_state()
    if state.background_executor:
        # Capture the main event loop at setup time (called from async context).
        # The callback fires from a background thread, so we need run_coroutine_threadsafe.
        try:
            main_loop = asyncio.get_event_loop()
        except RuntimeError:
            main_loop = asyncio.new_event_loop()

        def on_notification(notification: TaskNotification):
            try:
                asyncio.run_coroutine_threadsafe(
                    manager.broadcast_notification(notification),
                    main_loop
                )
            except Exception as e:
                logger.error(f"Failed to broadcast notification: {e}")

        state.background_executor.register_notification_callback(on_notification)
        logger.info("WebSocket notification callback registered")


@router.websocket("/notifications")
async def websocket_notifications(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            try:
                msg_type = json.loads(data).get("type")
                if msg_type == "ping":
                    await websocket.send_json({
                        "type": "pong",
                        "timestamp": datetime.now().isoformat()
                    })
            except json.JSONDecodeError:
                logger.warning(f"Invalid JSON received: {data}")
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        manager.disconnect(websocket)
