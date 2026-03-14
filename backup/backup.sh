#!/usr/bin/env bash
# backup/backup.sh
#
# Creates a timestamped, compressed backup of every file that must survive a
# container or host failure:
#
#   Source-code layer (from the Docker image build context)
#   ├── pallet_price_index_zero_trust_blockchain.py
#   ├── pallet_price_index_zero_trust_blockchain_plot.py
#   ├── requirements.txt
#   └── anonymized_data_specific.json
#
#   Runtime-data layer (from the ppi_blockchain_data Docker volume)
#   ├── blockchain_<timestamp>.json   – blockchain state files
#   ├── blockchain.log                – application log
#   ├── audit_log.txt                 – audit trail
#   └── *.png                         – generated price-index charts
#
# Usage:
#   ./backup/backup.sh [OPTIONS]
#
# Options:
#   -d <dir>   Backup destination directory (default: ./backup/backups)
#   -v <name>  Docker volume name           (default: ppi_blockchain_data)
#   -k <n>     Keep last <n> backups        (default: 7, 0 = keep all)
#   -h         Show this help message
#
# The script creates one archive per run:
#   <dest>/<YYYY-MM-DD_HH-MM-SS>_ppi_backup.tar.gz
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

# ── Defaults ─────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "${SCRIPT_DIR}")"
BACKUP_DIR="${SCRIPT_DIR}/backups"
VOLUME_NAME="ppi_blockchain_data"
KEEP_LAST=7
TIMESTAMP="$(date +%Y-%m-%d_%H-%M-%S)"
ARCHIVE_NAME="${TIMESTAMP}_ppi_backup.tar.gz"
TMP_STAGE=""

# ── Helpers ──────────────────────────────────────────────────────────────────
log()  { echo "[backup] $*"; }
warn() { echo "[backup] WARNING: $*" >&2; }
die()  { echo "[backup] ERROR: $*" >&2; exit 1; }

usage() {
    sed -n '/^# Usage:/,/^# ─/p' "$0" | sed 's/^# \{0,3\}//'
    exit 0
}

cleanup() {
    if [ -n "${TMP_STAGE}" ] && [ -d "${TMP_STAGE}" ]; then
        rm -rf "${TMP_STAGE}"
    fi
}
trap cleanup EXIT

# ── Parse arguments ──────────────────────────────────────────────────────────
while getopts ":d:v:k:h" opt; do
    case $opt in
        d) BACKUP_DIR="$OPTARG" ;;
        v) VOLUME_NAME="$OPTARG" ;;
        k) KEEP_LAST="$OPTARG" ;;
        h) usage ;;
        \?) die "Unknown option: -$OPTARG" ;;
        :)  die "Option -$OPTARG requires an argument." ;;
    esac
done

# ── Preflight checks ─────────────────────────────────────────────────────────
command -v docker >/dev/null 2>&1 || die "docker is not installed or not in PATH"

mkdir -p "${BACKUP_DIR}"

# ── Stage directory ──────────────────────────────────────────────────────────
TMP_STAGE="$(mktemp -d)"
mkdir -p "${TMP_STAGE}/source" "${TMP_STAGE}/data"

# ── 1. Back up source-code files ─────────────────────────────────────────────
log "Backing up source-code files from ${PROJECT_DIR} ..."

SOURCE_FILES=(
    "pallet_price_index_zero_trust_blockchain.py"
    "pallet_price_index_zero_trust_blockchain_plot.py"
    "requirements.txt"
    "anonymized_data_specific.json"
    "Dockerfile"
    "docker-compose.yml"
    ".dockerignore"
    "docker/entrypoint.sh"
)

for f in "${SOURCE_FILES[@]}"; do
    src="${PROJECT_DIR}/${f}"
    if [ -f "${src}" ]; then
        dest_dir="${TMP_STAGE}/source/$(dirname "${f}")"
        mkdir -p "${dest_dir}"
        cp "${src}" "${dest_dir}/"
        log "  copied: ${f}"
    else
        warn "Source file not found, skipping: ${f}"
    fi
done

# ── 2. Back up the Docker volume (runtime data) ───────────────────────────────
log "Backing up Docker volume '${VOLUME_NAME}' ..."

# Verify the volume exists
if ! docker volume inspect "${VOLUME_NAME}" >/dev/null 2>&1; then
    warn "Volume '${VOLUME_NAME}' does not exist yet."
    warn "Run the container at least once before taking a data backup."
    log "Continuing with source-only backup..."
else
    # Use a temporary Alpine container to tar the volume contents
    docker run --rm \
        -v "${VOLUME_NAME}:/volume_data:ro" \
        -v "${TMP_STAGE}/data:/backup_out" \
        alpine:3 \
        sh -c "tar -czf /backup_out/volume.tar.gz -C /volume_data ."
    log "  volume snapshot created: volume.tar.gz"
fi

# ── 3. Create the final archive ───────────────────────────────────────────────
ARCHIVE_PATH="${BACKUP_DIR}/${ARCHIVE_NAME}"
log "Creating archive: ${ARCHIVE_PATH} ..."
tar -czf "${ARCHIVE_PATH}" -C "${TMP_STAGE}" .
log "Backup completed: ${ARCHIVE_PATH}"
log "Archive size: $(du -sh "${ARCHIVE_PATH}" | cut -f1)"

# ── 4. Rotate old backups ─────────────────────────────────────────────────────
if [ "${KEEP_LAST}" -gt 0 ]; then
    log "Rotating backups (keeping last ${KEEP_LAST}) ..."
    # shellcheck disable=SC2012
    mapfile -t OLD_BACKUPS < <(ls -1t "${BACKUP_DIR}"/*_ppi_backup.tar.gz 2>/dev/null | tail -n +"$((KEEP_LAST + 1))")
    for old in "${OLD_BACKUPS[@]}"; do
        log "  removing old backup: $(basename "${old}")"
        rm -f "${old}"
    done
fi

log "Done."
