#!/usr/bin/env python3
"""SMBOINGSCAN - detects whether a host genuinely exposes an SMB service.

Unlike a simple port scan, this tool attempts a real anonymous SMB
session against the target host: it doesn't just check that TCP port
445 is open, it verifies that an SMB service actually responds to the
protocol behind it. A refused listing (access denied, logon failure)
still proves a real SMB service exists - it just doesn't advertise its
shares anonymously.

No mount, no file read: this tool ONLY detects / lists the advertised
shares. To go further (read-only mount, file retrieval), use smboing.py.

Dependencies: none (Python 3.10+, standard library); requires the samba
client tools (smbclient). No root needed: smbclient runs as a normal
user, unlike the iSCSI equivalent.

Only use this on hosts you own or are explicitly authorized to test.
"""
import os
import shutil
import socket
import subprocess
import sys

VERSION = "1.0.0"

# ------------------------------------------------------------------ banner
BANNER = r"""
 ____  __  __ ____   ___ ___ _   _  ____
/ ___||  \/  | __ ) / _ \\_ _| \ | |/ ___|
\___ \| |\/| |  _ \| | | || ||  \| | |  _
 ___) | |  | | |_) | |_| | || |\  | |_| |
|____/|_|  |_|____/ \___/___|_| \_|\____|
"""
# military green -> vivid green ramp, swept horizontally across the banner
GRADIENT = [22, 28, 34, 40, 46, 70, 76, 82]


def use_color(stream):
    return stream.isatty() and "NO_COLOR" not in os.environ


def paint(text, code, stream=sys.stdout):
    return f"\033[38;5;{code}m{text}\033[0m" if use_color(stream) else text


def print_banner(stream=sys.stderr):
    lines = [l.rstrip() for l in BANNER.strip("\n").split("\n")]
    if not use_color(stream):
        for line in lines:
            print(line, file=stream)
    else:
        width = max(len(l) for l in lines)
        for line in lines:
            chars = []
            for x, ch in enumerate(line):
                pos = x / max(width - 1, 1) * (len(GRADIENT) - 1)
                code = GRADIENT[int(pos + 0.5)]
                chars.append(f"\033[38;5;{code}m{ch}")
            print("".join(chars) + "\033[0m", file=stream)
    print(paint(f"  SMB detection - v{VERSION}\n", 82), file=stream)


def ok(msg: str) -> None:
    print(paint(f"[+] {msg}", 34))


def warn(msg: str) -> None:
    print(paint(f"[!] {msg}", 142))  # olive-yellow


def err(msg: str) -> None:
    print(paint(f"[x] {msg}", 160))  # red


def run(cmd: list[str], check: bool = True, timeout: float = 20.0) -> subprocess.CompletedProcess:
    try:
        # errors="replace": a server configured with a non-UTF8 charset
        # must not crash the tool over a share comment
        return subprocess.run(cmd, capture_output=True, text=True, check=check,
                              errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 1, "", "timed out")


def require_tools() -> None:
    if shutil.which("smbclient") is None:
        err("Missing tool: smbclient. Install samba-client.")
        sys.exit(1)


def tcp_check(ip: str, port: int, timeout: float = 5.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def smb_list(ip: str, port: str) -> subprocess.CompletedProcess:
    """Attempts a real anonymous SMB listing. The return code and any
    NT_STATUS line in the output tell a real SMB service from an open
    port with nothing valid behind it."""
    return run(["smbclient", "-L", f"//{ip}", "--port", port, "-N", "-g"], check=False)


def parse_shares(output: str) -> list[tuple[str, str, str]]:
    """Parses `smbclient -L -g` output: one share per line as
    Type|Name|Comment (a comment containing a '|' stays whole)."""
    shares = []
    for line in output.splitlines():
        parts = line.split("|", 2)
        if len(parts) >= 2 and parts[0] in ("Disk", "IPC", "Printer"):
            name = parts[1]
            comment = parts[2].strip() if len(parts) > 2 else ""
            shares.append((name, parts[0], comment))
    return shares


# Statuses that mean the connection itself failed (the peer closed it,
# refused it, or never answered) - e.g. an HTTP server on the port drops
# the SMB negotiation. They prove NOTHING about SMB. Any OTHER NT_STATUS
# answer (access denied, logon failure, encryption required, old-SMB
# negotiation error...) is a real SMB service speaking the protocol.
TRANSPORT_STATUS = ("CONNECTION_DISCONNECTED", "CONNECTION_REFUSED",
                    "CONNECTION_ABORTED", "IO_TIMEOUT")


def smb_status(output: str) -> str:
    """The NT_STATUS word from the output, empty if none."""
    return next((w for w in output.split() if w.startswith("NT_STATUS")), "")


def transport_failed(output: str) -> bool:
    status = smb_status(output)
    return any(t in status for t in TRANSPORT_STATUS) or "timed out" in output


def main() -> None:
    print_banner()
    if len(sys.argv) < 2:
        print("Usage: python3 smboingscan.py <target_ip> [port=445]")
        sys.exit(1)

    ip = sys.argv[1]
    port = sys.argv[2] if len(sys.argv) > 2 else "445"
    if not port.isdigit():
        err("Port must be numeric.")
        sys.exit(1)

    require_tools()

    ok(f"TCP test on {ip}:{port} ...")
    port_open = tcp_check(ip, int(port))
    if not port_open:
        err(f"Port {port} closed or unreachable on {ip}. No SMB here.")
        sys.exit(1)
    ok(f"Port {port} open.")

    ok("Attempting a real anonymous SMB listing ...")
    proc = smb_list(ip, port)
    output = proc.stdout + proc.stderr

    print()
    if proc.returncode == 0:
        shares = parse_shares(proc.stdout)
        if shares:
            ok(f"SMB CONFIRMED on {ip}:{port} — {len(shares)} share(s) advertised:")
            for name, typ, comment in shares:
                print(f"    - [{typ}] {name}" + (f" ({comment})" if comment else ""))
        else:
            ok(f"SMB CONFIRMED on {ip}:{port} — the session succeeded but no share "
               "is advertised anonymously.")
        print()
        warn("To explore/retrieve files: smboing.py (sudo)")
        sys.exit(0)
    elif smb_status(output) and not transport_failed(output):
        # An NT_STATUS answer that is not a transport failure means the
        # SMB protocol itself responded: access denied or logon failure is
        # a REAL SMB service refusing the anonymous listing, not a dead
        # port.
        ok(f"SMB CONFIRMED on {ip}:{port} — the service answered with {smb_status(output)}.")
        warn("The anonymous listing was refused: the host likely needs an account "
             "to even list its shares (hidden shares are never advertised anyway).")
        warn("To explore/retrieve files: smboing.py (sudo, asks for credentials)")
        sys.exit(0)
    else:
        warn(f"Port {port} open but NO valid SMB response received.")
        if "timed out" in output:
            warn("The connection was opened but the host never completed the SMB "
                 "negotiation (firewall dropping, or non-SMB service).")
        else:
            warn("The port is probably open with no real SMB service behind it "
                 "(or a firewall silently blocks the session).")
        sys.exit(2)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
        warn("Interrupted by user.")
        sys.exit(1)
