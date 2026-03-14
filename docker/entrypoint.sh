#!/usr/bin/env bash
# docker/entrypoint.sh
#
# Initialises the /data volume on first run, then executes the requested
# Python script with /data as the working directory so that all runtime-
# generated artefacts (blockchain JSON files, logs, charts) are written to
# the persistent volume rather than the read-only image layer.
#
# Usage (via docker-compose or docker run):
#   default  -> runs the main blockchain script
#   plot     -> runs the plotting script
#   bash     -> drops into an interactive shell (debugging)
set -euo pipefail

DATA_DIR="/data"
APP_DIR="/app"

# ── Seed the data volume on first run ───────────────────────────────────────
# Copy the bundled input dataset if it is not already present in the volume.
if [ ! -f "${DATA_DIR}/anonymized_data_specific.json" ]; then
    echo "[entrypoint] First run detected – seeding ${DATA_DIR} from image..."
    cp "${APP_DIR}/anonymized_data_specific.json" "${DATA_DIR}/"
fi

# ── Switch to the data directory ────────────────────────────────────────────
# All scripts use relative paths; running from /data keeps every generated
# file (blockchain JSON, logs, charts) inside the persistent volume.
cd "${DATA_DIR}"

# Make the application source importable (needed by the plot script which
# imports Blockchain from the main module).
export PYTHONPATH="${APP_DIR}:${PYTHONPATH:-}"

# ── Dispatch ────────────────────────────────────────────────────────────────
CMD="${1:-run}"

case "${CMD}" in
    run)
        echo "[entrypoint] Starting pallet_price_index_zero_trust_blockchain..."
        exec python "${APP_DIR}/pallet_price_index_zero_trust_blockchain.py"
        ;;
    plot)
        echo "[entrypoint] Starting plotting script..."
        exec python "${APP_DIR}/pallet_price_index_zero_trust_blockchain_plot.py"
        ;;
    bash|sh)
        exec /bin/bash
        ;;
    *)
        # Pass arbitrary commands straight through (e.g. python, pytest …)
        exec "$@"
        ;;
esac
