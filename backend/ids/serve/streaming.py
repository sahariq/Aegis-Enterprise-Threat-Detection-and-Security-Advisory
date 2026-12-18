import asyncio
import json
from secrets import SystemRandom
from typing import Any, AsyncIterator

from starlette.websockets import WebSocket, WebSocketDisconnect

from backend import container
from backend.core.logs import get_error_logger

_random = SystemRandom()


async def live_detections() -> AsyncIterator[dict[str, Any]]:
    service = container.detection_service()
    while True:
        for detection in await asyncio.to_thread(service.generate_detections, 1):
            yield detection
        await asyncio.sleep(_random.uniform(0.5, 2.0))


async def stream_alerts(websocket: WebSocket, alerts: AsyncIterator[dict[str, Any]]) -> None:
    """Send alerts until the stream ends or the client leaves, whichever is first."""
    await websocket.accept()
    tasks = [asyncio.create_task(_send(websocket, alerts)), asyncio.create_task(_wait_for_disconnect(websocket))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        sending, disconnect = await asyncio.gather(*tasks, return_exceptions=True)
        if isinstance(sending, Exception) and not isinstance(sending, (WebSocketDisconnect, RuntimeError)):
            get_error_logger().error("Alert stream failed", exc_info=sending)
    if isinstance(disconnect, asyncio.CancelledError):
        await websocket.close()


async def _send(websocket: WebSocket, alerts: AsyncIterator[dict[str, Any]]) -> None:
    mitigation, history = container.mitigation_repository(), container.alert_history()
    async for alert in alerts:
        if mitigation.without_blocked([alert]):
            history.record(alert)
            await websocket.send_text(json.dumps(alert))


async def _wait_for_disconnect(websocket: WebSocket) -> None:
    while (await websocket.receive())["type"] != "websocket.disconnect":
        pass
