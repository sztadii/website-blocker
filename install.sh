#!/bin/bash
# Website blocker for macOS. Blocks the reflex, not the site.
#   sudo ./install.sh     install / update (re-run after editing config.sh or blocklist.txt)
#   sudo ./uninstall.sh   remove everything
#
# How: every network service gets a PAC file that sends browser traffic through a tiny local
# proxy. The proxy tunnels everything untouched, except hosts matching blocklist.txt: those get
# block.html instead. Nothing about visited sites is written to disk or kept in memory by name.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
[ "$EUID" -eq 0 ] || exec sudo "$0" "$@"
source "$SRC/config.sh"

DIR=/usr/local/website-blocker
PLIST=/Library/LaunchDaemons/com.website-blocker.plist
LABEL=com.website-blocker
CA_NAME="Website Blocker Local CA"
KEYCHAIN=/Library/Keychains/System.keychain
PORT=18888

# The proxy runs on macOS's own python3. Resolve the real binary: /usr/bin/python3 is only a shim.
PYTHON="$(/usr/bin/python3 -c 'import sys; print(sys.executable)' 2>/dev/null)" \
  || { echo "python3 is missing. Run: xcode-select --install   and then this script again."; exit 1; }

"$SRC/uninstall.sh" >/dev/null   # start clean (also on re-install)
mkdir -p "$DIR"
cp "$SRC/server.py" "$SRC/block.html" "$SRC/blocklist.txt" "$DIR/"
cd "$DIR"
chown nobody blocklist.txt && chmod 400 blocklist.txt   # what you block is private too

# --- Local CA: the proxy signs a certificate on the fly for each blocked host to show block.html.
printf '[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > ca.cnf
/usr/bin/openssl req -x509 -new -nodes -newkey rsa:2048 -days 3650 -subj "/CN=$CA_NAME" \
  -config ca.cnf -extensions ca -keyout ca.key -out ca.pem 2>/dev/null
rm ca.cnf
chown nobody ca.key && chmod 400 ca.key   # only the proxy user can read it
echo "macOS will ask for your password to trust the local certificate..."
security add-trusted-cert -d -r trustRoot -k "$KEYCHAIN" ca.pem

"$PYTHON" server.py --check   # prints bad rules from blocklist.txt, if any

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array>
    <string>$PYTHON</string><string>-u</string><string>$DIR/server.py</string>
    <string>$PORT</string><string>$WAIT_SECONDS</string><string>$UNLOCK_MINUTES</string>
  </array>
  <key>UserName</key><string>nobody</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>$DIR/server.log</string>
</dict></plist>
EOF
touch server.log && chown nobody server.log
launchctl bootstrap system "$PLIST"

# --- Point every network service (Wi-Fi, Ethernet, ...) at the PAC file.
networksetup -listallnetworkservices | tail -n +2 | sed 's/^\*//' | while IFS= read -r svc; do
  networksetup -setautoproxyurl "$svc" "http://127.0.0.1:$PORT/proxy.pac"
done

echo "Installed. Restart your browser."
