#!/usr/bin/env python3
"""Records real SMBOING output to a raw .ansi file, for make_demo.py.

Runs the tool inside a pty (so colors are on), with terminal echo
turned OFF: the keystrokes fed by this recorder appear in the .ansi
only as the tool's own output, never echoed - make_demo.py replays them
as typed animation frames.

Usage: python3 demo_recorder.py <scan|browse> <smboing_dir> <ip> <port>
Writes the raw capture to stdout; exit 0 only if every expected
keystroke was actually accepted.
"""
import os
import select
import struct
import sys
import termios
import time
import fcntl
import pty


def feed_sequence(mode):
    """Marker -> key to send when the marker appears on screen. The
    browse menu redisplays after each action, so each step has its own
    marker occurrence."""
    if mode == "scan":
        return []
    # share choice: 2 = DEMO (1 = IPC$); then select folder captures,
    # then finish and copy
    return [
        ("Choose a share", "2\n"),
        ("Current folder:", "c1\n"),
        ("Selected folder", "s\n"),
    ]


def main():
    if len(sys.argv) != 5:
        print(__doc__)
        sys.exit(2)
    mode, smboing_dir, ip, port = sys.argv[1:5]
    if mode == "scan":
        cmd = ["python3", "smboingscan.py", ip, port]
    elif mode == "browse":
        cmd = ["python3", "smboing.py", ip, port]
    else:
        print(f"unknown mode: {mode}", file=sys.stderr)
        sys.exit(2)

    seq = feed_sequence(mode)
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(smboing_dir)
        os.environ.pop("NO_COLOR", None)
        os.execvp(cmd[0], cmd)
        os._exit(127)

    # 125x24, like the terminal drawn by make_demo.py; echo OFF so the
    # fed keys never appear in the capture
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 125, 0, 0))
    attrs = termios.tcgetattr(fd)
    attrs[3] &= ~termios.ECHO  # lflags
    termios.tcsetattr(fd, termios.TCSANOW, attrs)

    out = bytearray()
    buf = b""
    step = 0
    # the mount fallback chain can take up to 5 attempts x 90s when the
    # throwaway server only speaks an old dialect
    deadline = time.monotonic() + 600
    while True:
        if time.monotonic() > deadline:
            os.kill(pid, 9)
            print("recorder: timeout", file=sys.stderr)
            sys.exit(1)
        r, _, _ = select.select([fd], [], [], 1.0)
        if not r:
            if os.waitpid(pid, os.WNOHANG)[0] != 0:
                break
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
        buf += chunk
        # keep a sliding tail big enough to hold a marker
        buf = buf[-200:]
        if step < len(seq):
            marker, key = seq[step]
            if marker in buf.decode(errors="replace"):
                time.sleep(0.3)  # let the tool's prompt settle
                os.write(fd, key.encode())
                step += 1
                buf = b""
        else:
            # all keys sent: wait for the child to end on its own
            if os.waitpid(pid, os.WNOHANG)[0] != 0:
                # drain what's left
                while True:
                    r, _, _ = select.select([fd], [], [], 0.5)
                    if not r:
                        break
                    try:
                        chunk = os.read(fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    out += chunk
                break

    os.close(fd)
    os.waitpid(pid, 0)
    if step != len(seq):
        print(f"recorder: only {step}/{len(seq)} keystrokes accepted", file=sys.stderr)
        sys.exit(1)
    # the pty adds \r before each \n (ONLCR): make_demo.py's parser would
    # render the \r as an end-of-line character, so normalize to \n
    sys.stdout.buffer.write(bytes(out).replace(b"\r\n", b"\n"))


if __name__ == "__main__":
    main()
