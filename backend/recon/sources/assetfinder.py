import asyncio
import os


async def run_assetfinder(domain: str, artifacts_dir: str) -> list[str]:
    os.makedirs(artifacts_dir, exist_ok=True)
    proc = await asyncio.create_subprocess_exec(
        "assetfinder",
        "--subs-only",
        domain,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
    lines = [line.strip() for line in stdout.decode(errors="ignore").splitlines() if line.strip()]
    try:
        with open(os.path.join(artifacts_dir, "assetfinder.txt"), "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
    except Exception:
        pass
    return lines
