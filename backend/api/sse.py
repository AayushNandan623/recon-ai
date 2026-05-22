import redis.asyncio as redis
from fastapi import APIRouter
from fastapi.responses import StreamingResponse

from config import settings

router = APIRouter()


@router.get("/api/v1/scans/{scan_run_id}/stream")
async def scan_stream(scan_run_id: int):
    async def events():
        client = redis.from_url(settings.redis_url, decode_responses=True)
        pubsub = client.pubsub()
        await pubsub.subscribe(f"scan:{scan_run_id}:progress")
        try:
            async for message in pubsub.listen():
                if message.get("type") == "message":
                    yield f"data: {message['data']}\n\n"
        finally:
            await pubsub.unsubscribe(f"scan:{scan_run_id}:progress")
            await pubsub.aclose()
            await client.aclose()

    return StreamingResponse(events(), media_type="text/event-stream")
