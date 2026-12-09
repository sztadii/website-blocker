#!/bin/bash
# Restarts the proxy: clears all unlocks and title checks (they only live in memory).
#   sudo ./restart.sh
set -euo pipefail
[ "$EUID" -eq 0 ] || exec sudo "$0" "$@"
launchctl kickstart -k system/com.website-blocker
echo "Restarted. All sites are blocked again."
