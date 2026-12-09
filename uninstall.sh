#!/bin/bash
# Removes the website blocker completely.
#   sudo ./uninstall.sh
set -euo pipefail

DIR=/usr/local/website-blocker
PLIST=/Library/LaunchDaemons/com.website-blocker.plist
LABEL=com.website-blocker
CA_NAME="Website Blocker Local CA"
KEYCHAIN=/Library/Keychains/System.keychain
PAC_URL=http://127.0.0.1:18888/proxy.pac

[ "$EUID" -eq 0 ] || exec sudo "$0" "$@"

# Turn off our PAC file on every network service (leaves other proxy settings alone).
networksetup -listallnetworkservices | tail -n +2 | sed 's/^\*//' | while IFS= read -r svc; do
  if networksetup -getautoproxyurl "$svc" | grep -qF "$PAC_URL"; then
    networksetup -setautoproxystate "$svc" off
  fi
done

launchctl bootout "system/$LABEL" 2>/dev/null || true
rm -f "$PLIST"
while security delete-certificate -c "$CA_NAME" "$KEYCHAIN" >/dev/null 2>&1; do :; done
rm -rf "$DIR"
# Older versions blocked through /etc/hosts.
sed -i '' '/^# >>> website-blocker/,/^# <<< website-blocker/d' /private/etc/hosts

echo "Uninstalled."
