#!/usr/bin/env bash
# SMBOING demo recording: captures REAL output of both tools against a
# local-only (127.0.0.1) throwaway SMB share with fully fictitious
# files, set up and torn down by this script - never a real external
# host. The SMB server is a throwaway impacket smbserver bound to
# 127.0.0.1 only.
#
# Run with sudo (smboing.py mounts with mount.cifs, which needs root):
#   sudo bash ~/SMBOING/smboing-demo.sh
#
# Writes docs/demo_scan.ansi and docs/demo_browse.ansi, ready for:
#   python3 docs/make_demo.py
set -euo pipefail

REPO=/home/london/SMBOING
DOCS="$REPO/docs"
VENV_SMB=/home/london/.venvs/smboing-demo/bin/smbserver.py
SHARE=/tmp/smboing-demo-share
PORT=1445

SERVER_PID=""
cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$SHARE"
    rm -rf /root/smb-loot/127.0.0.1_DEMO
}
trap cleanup EXIT

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo (mount.cifs needs root)."; exit 1; }
[ -x "$VENV_SMB" ] || { echo "Missing $VENV_SMB (python3 -m venv + pip install impacket)."; exit 1; }

# leftover server from a previous run would hold the port
pkill -f "smbserver.py.*smboing-demo-share" 2>/dev/null || true
sleep 0.5

# throwaway share with fictitious files
rm -rf "$SHARE"
mkdir -p "$SHARE/captures" "$SHARE/videos"
printf 'Audit of the throwaway demo target - fictitious content.\n' > "$SHARE/audit-report.txt"
printf 'Server notes for the demo recording.\n' > "$SHARE/server-notes.txt"
head -c 3000  /dev/urandom | base64 > "$SHARE/captures/capture-1.txt"
head -c 6000  /dev/urandom | base64 > "$SHARE/captures/capture-2.txt"
head -c 9000  /dev/urandom | base64 > "$SHARE/captures/capture-3.txt"
head -c 40000 /dev/urandom | base64 > "$SHARE/videos/clip-a.txt"
head -c 9000  /dev/urandom | base64 > "$SHARE/videos/clip-b.txt"

# throwaway SMB server, bound to loopback only, SMB2 enabled
"$VENV_SMB" -ip 127.0.0.1 -port "$PORT" -smb2support demo "$SHARE" \
    > /tmp/smboing-demo-server.log 2>&1 &
SERVER_PID=$!
sleep 1
echo "--- demo server up (pid $SERVER_PID), recording real runs ..."

# 1) detection (real run of smboingscan.py)
python3 "$DOCS/demo_recorder.py" scan  "$REPO" 127.0.0.1 "$PORT" > "$DOCS/demo_scan.ansi"
echo "--- demo_scan.ansi recorded"

# 2) full flow (real run of smboing.py: listing -> mount ro -> browse -> copy -> cleanup)
python3 "$DOCS/demo_recorder.py" browse "$REPO" 127.0.0.1 "$PORT" > "$DOCS/demo_browse.ansi"
echo "--- demo_browse.ansi recorded"

echo "OK. Generate the gif with: python3 $DOCS/make_demo.py"
