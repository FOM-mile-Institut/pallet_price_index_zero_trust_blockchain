#!/usr/bin/env bash
# backup/restore.sh
#
# Restores source-code files and/or the Docker volume from a backup archive
# previously created by backup/backup.sh.
#
# Usage:
#   ./backup/restore.sh [OPTIONS] <archive>
#
# Arguments:
#   <archive>    Path to the *_ppi_backup.tar.gz archive to restore from.
#                Use 'latest' to restore from the most recent archive in the
#                default backup directory (./backup/backups/).
#
# Options:
#   -d <dir>     Backup directory to search for 'latest' (default: ./backup/backups)
#   -v <name>    Docker volume name                      (default: ppi_blockchain_data)
#   -s           Restore source-code files only (skip volume restore)
#   -D           Restore Docker volume only     (skip source-code restore)
#   -f           Force: do not prompt for confirmation
#   -h           Show this help message
#
# Recovery procedure
# ──────────────────
# 1. Stop running containers:
#      docker compose down
# 2. Restore from backup:
#      ./backup/restore.sh latest          # restores both source + volume
#      ./backup/restore.sh -D latest       # restores volume only
#      ./backup/restore.sh -s latest       # restores source files only
# 3. Restart:
#      docker compose up ppi
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

# ── Defaults ─────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "${SCRIPT_DIR}")"
BACKUP_DIR="${SCRIPT_DIR}/backups"
VOLUME_NAME="ppi_blockchain_data"
RESTORE_SOURCE=true
RESTORE_VOLUME=true
FORCE=false
ARCHIVE=""
TMP_STAGE=""

# ── Helpers ──────────────────────────────────────────────────────────────────
log()  { echo "[restore] $*"; }
warn() { echo "[restore] WARNING: $*" >&2; }
die()  { echo "[restore] ERROR: $*" >&2; exit 1; }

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

confirm() {
    local prompt="$1"
    if [ "${FORCE}" = true ]; then
        return 0
    fi
    read -r -p "${prompt} [y/N] " answer
    case "${answer}" in
        [yY][eE][sS]|[yY]) return 0 ;;
        *) return 1 ;;
    esac
}

# ── Parse arguments ──────────────────────────────────────────────────────────
while getopts ":d:v:sDfh" opt; do
    case $opt in
        d) BACKUP_DIR="$OPTARG" ;;
        v) VOLUME_NAME="$OPTARG" ;;
        s) RESTORE_SOURCE=true;  RESTORE_VOLUME=false ;;
        D) RESTORE_SOURCE=false; RESTORE_VOLUME=true ;;
        f) FORCE=true ;;
        h) usage ;;
        \?) die "Unknown option: -$OPTARG" ;;
        :)  die "Option -$OPTARG requires an argument." ;;
    esac
done
shift $((OPTIND - 1))

ARCHIVE="${1:-}"
[ -z "${ARCHIVE}" ] && die "No archive specified. Pass a path or 'latest'. Use -h for help."

# Resolve 'latest' shorthand
if [ "${ARCHIVE}" = "latest" ]; then
    # shellcheck disable=SC2012
    ARCHIVE="$(ls -1t "${BACKUP_DIR}"/*_ppi_backup.tar.gz 2>/dev/null | head -n1 || true)"
    [ -z "${ARCHIVE}" ] && die "No backup archives found in ${BACKUP_DIR}"
    log "Resolved 'latest' -> $(basename "${ARCHIVE}")"
fi

[ -f "${ARCHIVE}" ] || die "Archive not found: ${ARCHIVE}"

# ── Preflight ────────────────────────────────────────────────────────────────
command -v docker >/dev/null 2>&1 || die "docker is not installed or not in PATH"

log "Archive : ${ARCHIVE}"
log "Source  : restore=${RESTORE_SOURCE}"
log "Volume  : restore=${RESTORE_VOLUME}, name=${VOLUME_NAME}"
echo ""

confirm "⚠️  This will OVERWRITE existing files/data. Continue?" \
    || { log "Aborted."; exit 0; }

# ── Extract archive to temp stage ────────────────────────────────────────────
TMP_STAGE="$(mktemp -d)"
log "Extracting archive to temporary staging directory..."
tar -xzf "${ARCHIVE}" -C "${TMP_STAGE}"

# ── 1. Restore source-code files ─────────────────────────────────────────────
if [ "${RESTORE_SOURCE}" = true ]; then
    SOURCE_STAGE="${TMP_STAGE}/source"
    if [ -d "${SOURCE_STAGE}" ]; then
        log "Restoring source-code files to ${PROJECT_DIR} ..."
        # Copy everything from the staged source directory, preserving subdirs
        cp -r "${SOURCE_STAGE}/." "${PROJECT_DIR}/"
        log "  source-code files restored."
    else
        warn "No 'source' directory found in archive; skipping source restore."
    fi
fi

# ── 2. Restore the Docker volume ─────────────────────────────────────────────
if [ "${RESTORE_VOLUME}" = true ]; then
    DATA_STAGE="${TMP_STAGE}/data"
    VOLUME_SNAPSHOT="${DATA_STAGE}/volume.tar.gz"

    if [ -f "${VOLUME_SNAPSHOT}" ]; then
        log "Restoring Docker volume '${VOLUME_NAME}' ..."

        # (Re-)create the volume
        if docker volume inspect "${VOLUME_NAME}" >/dev/null 2>&1; then
            log "  existing volume found – removing before restore..."
            # Safety check: stop any containers using the volume
            RUNNING_CONTAINERS="$(docker ps -q --filter "volume=${VOLUME_NAME}" 2>/dev/null || true)"
            if [ -n "${RUNNING_CONTAINERS}" ]; then
                warn "Containers using volume are still running:"
                docker ps --filter "volume=${VOLUME_NAME}" --format "  {{.Names}} ({{.ID}})" 2>/dev/null || true
                confirm "Stop and remove these containers before continuing?" \
                    || die "Please stop the containers first, then re-run restore."
                # shellcheck disable=SC2086
                docker stop ${RUNNING_CONTAINERS} >/dev/null
                # shellcheck disable=SC2086
                docker rm ${RUNNING_CONTAINERS} >/dev/null
            fi
            docker volume rm "${VOLUME_NAME}"
        fi

        docker volume create "${VOLUME_NAME}" >/dev/null
        log "  created fresh volume '${VOLUME_NAME}'"

        # Extract snapshot into the new volume via a temporary Alpine container
        docker run --rm \
            -v "${VOLUME_NAME}:/volume_data" \
            -v "${VOLUME_SNAPSHOT}:/backup/volume.tar.gz:ro" \
            alpine:3 \
            sh -c "tar -xzf /backup/volume.tar.gz -C /volume_data"

        log "  Docker volume '${VOLUME_NAME}' restored successfully."
    else
        warn "No volume snapshot (volume.tar.gz) found in archive; skipping volume restore."
    fi
fi

log "Restore completed successfully."
log ""
log "Next steps:"
log "  1. Verify restored data:  docker compose run ppi bash"
log "  2. Start the application: docker compose up ppi"
