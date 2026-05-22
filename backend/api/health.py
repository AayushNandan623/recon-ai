from fastapi import APIRouter

from recon.capabilities import build_registry, registry

router = APIRouter()


@router.get("/api/v1/health")
async def health():
    if not registry.all():
        await build_registry()
    caps = registry.summary()
    required_ok = True
    return {
        "status": "healthy" if required_ok else "degraded",
        "capabilities": caps,
    }
