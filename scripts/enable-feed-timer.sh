#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
UNITS_DIR="${SCRIPT_DIR}/../systemd"
[[ -f "${UNITS_DIR}/fragment-ads-feed-update.service" ]] \
    || UNITS_DIR="/usr/local/lib/fragment-ads/systemd"
[[ "${EUID}" -eq 0 ]] || { printf 'Run this utility as root (sudo).\n' >&2; exit 1; }
[[ -x /usr/local/sbin/fragment-ads-update-feed ]] \
    || { printf 'Run install.sh before enabling the optional timer.\n' >&2; exit 1; }
[[ -f "${UNITS_DIR}/fragment-ads-feed-update.service" && -f "${UNITS_DIR}/fragment-ads-feed-update.timer" ]] \
    || { printf 'Timer unit files are missing.\n' >&2; exit 1; }
install -o root -g root -m 0644 \
    "${UNITS_DIR}/fragment-ads-feed-update.service" \
    /etc/systemd/system/fragment-ads-feed-update.service
install -o root -g root -m 0644 \
    "${UNITS_DIR}/fragment-ads-feed-update.timer" \
    /etc/systemd/system/fragment-ads-feed-update.timer
systemctl daemon-reload
systemctl enable --now fragment-ads-feed-update.timer
printf 'Feed timer enabled: systemd fetches the saved source URL every three minutes and validates the feed. A valid changed feed replaces the ads outbound list. An unchanged feed alone does not trigger a config update or restart; separate Xray-template changes may still apply. Disable with: systemctl disable --now fragment-ads-feed-update.timer\n'
