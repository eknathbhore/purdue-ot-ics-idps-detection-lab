#!/usr/bin/env bash
set -Eeuo pipefail

readonly REQUIRED_UNITS=(
    "docker.service"
    "ssh.service"
    "wazuh-agent.service"
)
readonly FUXA_CONTAINER="fuxa"

if [[ "${EUID}" -ne 0 ]]; then
    if ! command -v sudo >/dev/null 2>&1; then
        printf 'ERROR: sudo is required to start Supervisory services.\n' >&2
        exit 1
    fi
    exec sudo -- bash "$0" "$@"
fi

for command_name in systemctl docker; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
        printf 'ERROR: required command not found: %s\n' "$command_name" >&2
        exit 1
    fi
done

for unit in "${REQUIRED_UNITS[@]}"; do
    if ! systemctl cat "$unit" >/dev/null 2>&1; then
        printf 'ERROR: required systemd unit is not installed: %s\n' "$unit" >&2
        exit 1
    fi
done

start_unit() {
    local unit="$1"

    printf 'Starting and enabling %s...\n' "$unit"
    if ! systemctl enable --now "$unit"; then
        printf 'ERROR: could not enable/start %s. Inspect: sudo journalctl -u %s -n 50 --no-pager\n' \
            "$unit" "$unit" >&2
        return 1
    fi
    if ! systemctl is-active --quiet "$unit"; then
        printf 'ERROR: %s is not active after start.\n' "$unit" >&2
        return 1
    fi
    printf 'OK: %s is active and enabled.\n' "$unit"
}

start_unit "docker.service"

if ! docker inspect --type container "$FUXA_CONTAINER" >/dev/null 2>&1; then
    printf 'ERROR: Docker container "%s" does not exist.\n' "$FUXA_CONTAINER" >&2
    printf 'Create/configure it using the FUXA Docker command in the OT-Supervisory setup guide, then rerun this script.\n' >&2
    exit 1
fi

if [[ "$(docker inspect --format '{{.State.Running}}' "$FUXA_CONTAINER")" != "true" ]]; then
    printf 'Starting Docker container %s...\n' "$FUXA_CONTAINER"
    if ! docker start "$FUXA_CONTAINER" >/dev/null; then
        printf 'ERROR: could not start Docker container "%s". Inspect it with: sudo docker logs %s\n' \
            "$FUXA_CONTAINER" "$FUXA_CONTAINER" >&2
        exit 1
    fi
fi

if [[ "$(docker inspect --format '{{.State.Running}}' "$FUXA_CONTAINER")" != "true" ]]; then
    printf 'ERROR: Docker container "%s" is not running after start.\n' "$FUXA_CONTAINER" >&2
    exit 1
fi
printf 'OK: Docker container %s is running.\n' "$FUXA_CONTAINER"

start_unit "wazuh-agent.service"
start_unit "ssh.service"

printf '\nSupervisory services are running:\n'
systemctl --no-pager --full status docker.service wazuh-agent.service ssh.service
docker ps --filter "name=^/${FUXA_CONTAINER}$" --format 'FUXA container: {{.Names}} ({{.Status}})'
printf '\nFUXA URL: http://192.168.20.20:1881/editor\n'
