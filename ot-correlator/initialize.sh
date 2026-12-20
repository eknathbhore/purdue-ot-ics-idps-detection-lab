#!/usr/bin/env bash
set -uo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    printf 'ERROR  Run this script as root (sudo).\n' >&2
    exit 1
fi

readonly SERVICES=(
    "suricata.service"
    "ot-zeek@enp0s9.service"
    "ot-zeek@enp0s10.service"
    "wazuh-agent.service"
    "ot-correlator.service"
)

overall_status=0

printf '%-34s %-12s %s\n' "SERVICE" "STATUS" "BOOT"
printf '%-34s %-12s %s\n' "----------------------------------" "------------" "------------"

for service in "${SERVICES[@]}"; do
    if ! systemctl cat "$service" >/dev/null 2>&1; then
        printf '%-34s %-12s %s\n' "$service" "NOT FOUND" "check install"
        overall_status=1
        continue
    fi

    boot_status="ENABLED"
    if ! systemctl is-enabled --quiet "$service"; then
        if systemctl enable "$service" >/dev/null 2>&1; then
            boot_status="ENABLED NOW"
        else
            boot_status="ENABLE FAILED"
            overall_status=1
        fi
    fi

    if systemctl is-active --quiet "$service"; then
        runtime_status="RUNNING"
    elif systemctl start "$service" >/dev/null 2>&1 && systemctl is-active --quiet "$service"; then
        runtime_status="STARTED"
    else
        runtime_status="FAILED"
        overall_status=1
    fi

    printf '%-34s %-12s %s\n' "$service" "$runtime_status" "$boot_status"
done

if (( overall_status == 0 )); then
    printf '\nResult: all sensor services are active and enabled for boot.\n'
else
    printf '\nResult: one or more services need attention; inspect with journalctl -u <service>.\n'
fi

exit "$overall_status"
