#!/bin/bash
set -e

echo "[entrypoint] Writing subfinder provider config..."
python3 -c "
from recon.sources.subfinder import write_provider_config
count = write_provider_config()
print(f'[entrypoint] {count} API provider(s) configured for subfinder')
"

echo "[entrypoint] Checking fingerprints..."
FINGERPRINTS="/app/data/fingerprints.json"
if [ ! -f "$FINGERPRINTS" ] || [ ! -s "$FINGERPRINTS" ]; then
    echo "[entrypoint] Downloading takeover fingerprints..."
    curl -fsSL -o "$FINGERPRINTS" \
        "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json" \
        || echo "[entrypoint] WARNING: fingerprint download failed - takeover detection degraded"
fi

echo "[entrypoint] Starting ARQ worker..."
exec python3 -m arq worker.WorkerSettings
