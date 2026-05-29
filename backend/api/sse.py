from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import structlog
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy.exc import SQLAlchemyError

from recon.progress import (
    scan_exists,
    stream_scan_progress,
    stream_target_progress,
    target_exists,
)

log = structlog.get_logger()
router = APIRouter()

SSE_MEDIA_TYPE = "text/event-stream"
SSE_HEADERS = {
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}


def _json_default(value: Any) -> str:
    return str(value)


def _encode_sse(event: dict[str, Any]) -> str:
    event_type = str(event.get("type") or "message")
    event_id = event.get("id")

    if event_type == "heartbeat":
        return ": heartbeat\n\n"

    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event_type}")

    data = json.dumps(event, default=_json_default, separators=(",", ":"))
    for line in data.splitlines() or ["{}"]:
        lines.append(f"data: {line}")
    lines.append("")
    lines.append("")
    return "\n".join(lines)


async def _scan_event_stream(
    request: Request,
    scan_id: int,
) -> AsyncIterator[str]:
    log.info("sse_scan_listener_connected", scan_id=scan_id)
    try:
        async for event in stream_scan_progress(
            scan_id,
            is_disconnected=request.is_disconnected,
        ):
            yield _encode_sse(event)
    except SQLAlchemyError as exc:
        log.error(
            "sse_scan_stream_database_error",
            scan_id=scan_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        yield _encode_sse(
            {
                "type": "error",
                "scan_id": scan_id,
                "message": "failed to load scan progress",
            }
        )
    finally:
        log.info("sse_scan_listener_closed", scan_id=scan_id)


async def _target_event_stream(
    request: Request,
    target_id: int,
) -> AsyncIterator[str]:
    log.info("sse_target_listener_connected", target_id=target_id)
    try:
        async for event in stream_target_progress(
            target_id,
            is_disconnected=request.is_disconnected,
        ):
            yield _encode_sse(event)
    except SQLAlchemyError as exc:
        log.error(
            "sse_target_stream_database_error",
            target_id=target_id,
            error=str(exc),
            error_type=type(exc).__name__,
            exc_info=True,
        )
        yield _encode_sse(
            {
                "type": "error",
                "target_id": target_id,
                "message": "failed to load target progress",
            }
        )
    finally:
        log.info("sse_target_listener_closed", target_id=target_id)


@router.get("/events/scans/{scan_id}")
async def scan_events(request: Request, scan_id: int) -> StreamingResponse:
    if scan_id < 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="scan id must be positive",
        )
    if not await scan_exists(scan_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="scan not found",
        )

    return StreamingResponse(
        _scan_event_stream(request, scan_id),
        media_type=SSE_MEDIA_TYPE,
        headers=SSE_HEADERS,
    )


@router.get("/events/targets/{target_id}")
async def target_events(request: Request, target_id: int) -> StreamingResponse:
    if target_id < 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="target id must be positive",
        )
    if not await target_exists(target_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="target not found",
        )

    return StreamingResponse(
        _target_event_stream(request, target_id),
        media_type=SSE_MEDIA_TYPE,
        headers=SSE_HEADERS,
    )
