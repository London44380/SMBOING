#!/usr/bin/env bash
# SMBOING demo recording: captures REAL output of both tools against a
# local-only (127.0.0.1) throwaway SMB share with fully fictitious
# files, set up and torn down by this script - never a real external
# host. The SMB server is a throwaway impacket smbserver bound to
# 127.0.0.1 only, run UNPRIVILEGED (it needs no root to serve).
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
LOG=/tmp/smboing-demo-server.log
PORT=1445

SERVER_PID=""
cleanup() {
    pkill -f "smbserver.py.*smboing-demo-share" 2>/dev/null || true
    rm -rf "$SHARE"
    rm -rf /root/smb-loot/127.0.0.1_DEMO
}
trap cleanup EXIT

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo (mount.cifs needs root)."; exit 1; }
[ -x "$VENV_SMB" ] || { echo "Missing $VENV_SMB (python3 -m venv + pip install impacket)."; exit 1; }

# leftover server from a previous run would hold the port
pkill -f "smbserver.py.*smboing-demo-share" 2>/dev/null || true
sleep 0.5

wait_port() {
    # the throwaway server can take a few seconds to bind; never record
    # against a half-started server
    for _ in $(seq 1 60); do
        port_open && return 0
        sleep 0.5
    done
    return 1
}

start_server() {
    # unprivileged, detached from any terminal: proven-stable context,
    # and least privilege for a throwaway target
    setsid runuser -u london -- "$VENV_SMB" -ip 127.0.0.1 -port "$PORT" \
        -smb2support demo "$SHARE" > "$LOG" 2>&1 < /dev/null &
    SERVER_PID=$!
}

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

port_open() {
    # TCP probe, immune to any ss output format: is something serving?
    timeout 1 bash -c "echo > /dev/tcp/127.0.0.1/$PORT" 2>/dev/null
}

start_server() {
    # unprivileged, detached from any terminal: proven-stable context,
    # and least privilege for a throwaway target. sudo from root asks
    # for no password; runuser's PAM path was refused on this machine.
    rm -f "$LOG"   # a stale log from another context can refuse the redirect (protected_regular on /tmp)
    setsid sudo -u london -- "$VENV_SMB" -ip 127.0.0.1 -port "$PORT" \
        -smb2support demo "$SHARE" > "$LOG" 2>&1 < /dev/null &
    SERVER_PID=$!
}

# a server may already be listening (e.g. started outside the script,
# unprivileged): reuse it rather than fight for the port
if port_open; then
    echo "--- a demo server is already listening on $PORT, reusing it"
    SERVER_PID="(external)"
else
    start_server
    if ! wait_port; then
        echo "ERROR: demo server never started listening:" >&2
        cat "$LOG" >&2
        exit 1
    fi
fi
echo "--- recording real runs ..."

# 1) detection (real run of smboingscan.py)
python3 "$DOCS/demo_recorder.py" scan "$REPO" 127.0.0.1 "$PORT" > "$DOCS/demo_scan.ansi"
if ! grep -aq "SMB CONFIRMED" "$DOCS/demo_scan.ansi"; then
    echo "ERROR: the scan recording did NOT confirm SMB - refusing to use it:" >&2
    cat "$DOCS/demo_scan.ansi" >&2
    cat "$LOG" >&2
    exit 1
fi
echo "--- demo_scan.ansi recorded (SMB confirmed)"

# the server must still be serving before the full flow: it has no
# reason to stop, but a throwaway that died mid-way would waste the
# recording - restart it rather than record garbage
if ! port_open; then
    echo "--- demo server stopped listening, restarting it before the browse ..." >&2
    cat "$LOG" >&2
    start_server
    if ! wait_port; then
        echo "ERROR: demo server would not restart:" >&2
        cat "$LOG" >&2
        exit 1
    fi
fi

# 2) full flow (real run of smboing.py: listing -> mount ro -> browse -> copy -> cleanup)
python3 "$DOCS/demo_recorder.py" browse "$REPO" 127.0.0.1 "$PORT" > "$DOCS/demo_browse.ansi"
if ! grep -aq "Done. Files in:" "$DOCS/demo_browse.ansi"; then
    echo "ERROR: the browse recording did not reach the copy step:" >&2
    cat "$DOCS/demo_browse.ansi" >&2
    cat "$LOG" >&2
    exit 1
fi
echo "--- demo_browse.ansi recorded (files copied)"

echo "OK. Generate the gif with: python3 $DOCS/make_demo.py"
