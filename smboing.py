#!/usr/bin/env python3
"""SMBOING - discovers and retrieves files from an SMB share.

Testing tool for your own infrastructure: discovers the shares exposed
by a host (port 445 by default), lets you pick a share, mounts it
READ-ONLY, lets you browse its files with an interactive selector,
and copies whatever you pick to a local folder ("loot").
The mount is cleaned up at the end (umount), even on error.

Dependencies: none (Python 3.10+, standard library only); requires the
samba client tools (smbclient), cifs-utils (mount.cifs), mount, umount.

Only use this on hosts you own or are explicitly authorized to test.
"""
import atexit
import getpass
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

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
    print(paint(f"  SMB share explorer - v{VERSION}\n", 82), file=stream)


def ok(msg: str) -> None:
    print(paint(f"[+] {msg}", 34))


def warn(msg: str) -> None:
    print(paint(f"[!] {msg}", 142))  # olive-yellow


def err(msg: str) -> None:
    print(paint(f"[x] {msg}", 160))  # red


# ------------------------------------------------------------------ helpers
def run(cmd: list[str], check: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess:
    try:
        # errors="replace": a server configured with a non-UTF8 charset
        # must not crash the tool over a share comment
        return subprocess.run(cmd, capture_output=True, text=True, check=check,
                              errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 1, "", "timed out")


def require_root() -> None:
    if os.geteuid() != 0:
        err("This script must be run with sudo (mount.cifs needs it).")
        sys.exit(1)


def require_tools() -> None:
    for tool in ("smbclient", "mount.cifs", "mount", "umount"):
        if shutil.which(tool) is None:
            err(f"Missing tool: {tool}. Install samba-client and cifs-utils.")
            sys.exit(1)


AUTH_FILE = None   # smbclient -A format
CRED_FILE = None   # mount.cifs cred= format


def cleanup_auth_files() -> None:
    global AUTH_FILE, CRED_FILE
    for path in (AUTH_FILE, CRED_FILE):
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
    AUTH_FILE = CRED_FILE = None


# Safety net: any exit path (typing 'q' at a prompt, sys.exit on a failed
# mount...) must not leave the credential files behind. Idempotent.
atexit.register(cleanup_auth_files)


def write_auth_files(username: str, password: str, domain: str) -> None:
    """Writes the credentials to two temp files with 0600 permissions,
    then overwrites the in-memory password copy. Unlike a command-line
    argument, the password is never visible to another local account
    running `ps`; the files live only while the tool runs (they are
    deleted in the finally cleanup and by the signal handlers) and are
    readable by root only."""
    global AUTH_FILE, CRED_FILE
    stamp = int(time.time())
    AUTH_FILE = f"/tmp/smboing-auth-{stamp}"
    CRED_FILE = f"/tmp/smboing-cred-{stamp}"
    with open(os.open(AUTH_FILE, os.O_CREAT | os.O_WRONLY, 0o600), "w") as f:
        f.write(f"username = {username}\npassword = {password}\n"
                + (f"domain = {domain}\n" if domain else ""))
    with open(os.open(CRED_FILE, os.O_CREAT | os.O_WRONLY, 0o600), "w") as f:
        f.write(f"username={username}\npassword={password}\n"
                + (f"domain={domain}\n" if domain else ""))


def parse_shares(output: str) -> list[tuple[str, str, str]]:
    """Parses `smbclient -L -g` output: one share per line as
    Type|Name|Comment (a comment containing a '|' stays whole). Only
    Disk shares are mountable; IPC and Printer entries are kept so the
    listing shows what the host advertises."""
    shares = []
    for line in output.splitlines():
        parts = line.split("|", 2)
        if len(parts) >= 2 and parts[0] in ("Disk", "IPC", "Printer"):
            name = parts[1]
            comment = parts[2].strip() if len(parts) > 2 else ""
            shares.append((name, parts[0], comment))
    return shares


def denied(output: str) -> bool:
    return any(s in output for s in (
        "NT_STATUS_ACCESS_DENIED", "NT_STATUS_LOGON_FAILURE",
        "NT_STATUS_ACCOUNT_LOCKED_OUT", "NT_STATUS_ACCOUNT_DISABLED",
        "NT_STATUS_PASSWORD_EXPIRED", "NT_STATUS_PASSWORD_MUST_CHANGE"))


# Transport-level failures (peer closed/refused, timeout): no SMB dialogue
# happened, e.g. an HTTP server on the port drops the negotiation.
TRANSPORT_STATUS = ("CONNECTION_DISCONNECTED", "CONNECTION_REFUSED",
                    "CONNECTION_ABORTED", "IO_TIMEOUT")


def list_shares(ip: str, port: str) -> tuple[list[tuple[str, str, str]], bool]:
    """Anonymous listing first (like the iSCSI discovery: no account
    needed). Returns (shares, need_auth)."""
    ok(f"Listing shares on {ip}:{port} (anonymous) ...")
    proc = run(["smbclient", "-L", f"//{ip}", "--port", port, "-N", "-g"], check=False)
    output = proc.stdout + proc.stderr
    if proc.returncode == 0:
        return parse_shares(proc.stdout), False
    if denied(output):
        return [], True
    # The listing failed for another reason: transport failure (nothing
    # speaks SMB there), or an SMB service that reset the anonymous
    # session (server requiring an account, SMB1-only server...).
    # Any confirmed SMB status is worth a credentials retry: the mount
    # has its own protocol fallback and its own diagnostics.
    status = next((w for w in output.split() if w.startswith("NT_STATUS")), "")
    if status and not any(t in status for t in TRANSPORT_STATUS):
        warn(f"The SMB service answered with {status} but the anonymous listing "
             "failed. Credentials may still work.")
        return [], True
    warn("The share listing failed: "
         + (proc.stderr.strip() or proc.stdout.strip() or "no answer from the host"))
    warn("Nothing on this port seems to speak SMB, but you can still try a "
         "share name by hand (the mount has its own diagnostics).")
    return [], False


def ask_credentials() -> None:
    username = input(paint("SMB username: ", 34)).strip()
    domain = input(paint("SMB domain (empty if none): ", 34)).strip()
    password = getpass.getpass(paint("SMB password (masked input): ", 34))
    write_auth_files(username, password, domain)
    del password


def choose_share(shares: list[tuple[str, str, str]]) -> str:
    """Numbered choice, like the iSCSI target selector. A share name can
    also be typed directly: hidden shares (C$, ADMIN$...) are usually not
    advertised by the listing but remain accessible with credentials."""
    if shares:
        print(paint("Choose a share:", 40))
        for i, (name, typ, comment) in enumerate(shares, 1):
            print(f"  {i}. [{typ}] {name}" + (f"  ({comment})" if comment else ""))
    else:
        print(paint("No share advertised - type a name:", 40))
    while True:
        choice = input(paint("> ", 34)).strip()
        if choice.lower() == "q":
            sys.exit(0)
        if not choice:
            print("Invalid entry.")
            continue
        if choice.isdigit() and 1 <= int(choice) <= len(shares):
            return shares[int(choice) - 1][0]
        if choice.isdigit():
            print("Invalid entry.")
            continue
        warn(f"Using share name as typed: '{choice}' (not in the advertised list).")
        return choice


def explain_mount_failure(stderr: str) -> None:
    """Gives a hint about WHY the mount failed (credentials, missing
    share, protocol version...) instead of only the raw mount error."""
    hints = [
        ("BAD_NETWORK_NAME", "The share does not exist on this host: check the name."),
        ("ACCESS_DENIED", "Access refused: wrong credentials, or the share is not "
                          "open to this account/guest."),
        ("LOGON_FAILURE", "Wrong username or password for this share."),
        ("abruptly closed", "The server closed the SMB negotiation: it probably "
                            "speaks only an older protocol version (or requires a "
                            "specific dialect). Retrying older versions is the "
                            "right move."),
        ("Host is down", "The server did not answer SMB on this address/port "
                         "(wrong IP, port, or service stopped)."),
        ("Operation not supported", "Protocol negotiation failed: the server may "
                                     "only speak an SMB version the kernel client "
                                     "refuses by default."),
        ("Permission denied", "Access refused: wrong credentials, or the share "
                               "is not open to this account/guest."),
    ]
    for needle, hint in hints:
        if needle in stderr:
            warn(hint)
            return
    if "cifs" in stderr.lower() or "bad option" in stderr.lower():
        warn("The cifs filesystem may be missing: check that the kernel cifs "
             "module and cifs-utils are installed.")


def mount_readonly(ip: str, share: str, port: str, use_cred: bool) -> tuple[Path | None, str, str]:
    """Mounts //ip/share read-only and hardened. Modern kernels refuse
    SMB1 by default, so if the first attempt fails for a reason that is
    not a bad share name or bad credentials, older protocol versions are
    retried in order - with a warning for SMB1 (deprecated, but the mount
    stays read-only and hardened, so no write is ever possible)."""
    mountpoint = Path(f"/mnt/smboing-{int(time.time())}")
    mountpoint.mkdir(parents=True, exist_ok=True)

    attempts = ["", "vers=3.0,", "vers=2.1,", "vers=2.0,", "vers=1.0,"]
    last_stderr = ""
    for prefix in attempts:
        options = f"{prefix}ro,nodev,nosuid,noexec,port={port},iocharset=utf8,"
        options += f"cred={CRED_FILE}" if use_cred else "guest"
        ok(f"Mounting //{ip}/{share} read-only on {mountpoint} ...")
        # a WAN host with packet loss can take much longer than the
        # default 30s to answer (or not answer) the TCP negotiation
        proc = run(["mount", "-t", "cifs", f"//{ip}/{share}", str(mountpoint),
                    "-o", options.rstrip(",")], check=False, timeout=90.0)
        if proc.returncode == 0:
            return mountpoint, (prefix or "default SMB version"), ""
        last_stderr = proc.stderr
        err(f"Mount failed: {proc.stderr.strip()}")
        explain_mount_failure(proc.stderr)
        if proc.stderr == "timed out":
            warn("The server did not answer in 90s: unreachable host - not retrying "
                 "other protocol versions, they cannot help.")
            break
        stop_words = ("BAD_NETWORK_NAME", "ACCESS_DENIED", "LOGON_FAILURE",
                      "Permission denied")
        if any(word in proc.stderr for word in stop_words):
            break
        if prefix != attempts[-1]:
            vers = attempts[attempts.index(prefix) + 1].replace("vers=", "").rstrip(",")
            warn(f"Retrying with an older protocol version ({vers}) ...")
    try:
        mountpoint.rmdir()
    except OSError:
        pass
    return None, "", last_stderr


def install_signal_cleanup(mountpoint) -> None:
    """Make sure SIGTERM/SIGHUP also trigger umount.

    Only Ctrl+C (SIGINT -> KeyboardInterrupt) unwinds the Python stack and
    runs the try/finally cleanup on its own. A closed terminal (SIGHUP) or
    an external kill (SIGTERM) bypasses that entirely, leaving the share
    mounted. These handlers unmount first, then re-raise the default
    behavior so the process still exits as the signal intended.
    """
    def _handler(signum, _frame):
        try:
            run(["umount", str(mountpoint)], check=False)
        except OSError:
            pass
        try:
            mountpoint.rmdir()
        except OSError:
            pass
        cleanup_auth_files()
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _handler)


def escapes_mount(entry: Path, root: Path) -> bool:
    """True if entry (possibly a symlink) resolves outside the read-only
    mount. The remote share is untrusted content: a symlink planted on
    its filesystem could otherwise point anywhere on the local machine
    (e.g. /etc, /home), and following it would silently read/copy local
    files instead of the remote share's actual content."""
    try:
        entry.resolve().relative_to(root.resolve())
        return False
    except ValueError:
        return True


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "K", "M", "G", "T"):
        if size < 1024 or unit == "T":
            return f"{int(size)}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return f"{n}B"


def dir_size(path: Path, budget: float = 1.0) -> tuple[int, bool]:
    """Total size of the files under `path` and whether the count is complete.
    Never follows symlinks (the remote share is untrusted, and a link could
    point at local files). Stops after `budget` seconds: a big tree on a
    remote SMB share can take very long to walk."""
    deadline = time.monotonic() + budget
    total, stack = 0, [path]
    while stack:
        if time.monotonic() > deadline:
            return total, False
        try:
            with os.scandir(stack.pop()) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append(Path(e.path))
                        else:
                            total += e.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total, True


def browse_and_select(root: Path) -> list[Path]:
    """Numbered-menu navigation. Returns the chosen files."""
    selected: list[Path] = []
    current = root
    sizes: dict[Path, str] = {}  # computed once per entry, reused on revisit
    while True:
        try:
            entries = sorted(current.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except PermissionError:
            warn(f"Access denied: {current}")
            current = current.parent if current != root else root
            continue

        print(paint(f"\nCurrent folder: {current}", 40))
        print(f"  (selected so far: {len(selected)})")
        walk_budget = 5.0  # total seconds spent measuring folders per listing
        for i, entry in enumerate(entries, 1):
            if escapes_mount(entry, root):
                tag, size = "blocked symlink", ""
            elif entry.is_dir():
                tag = "DIR"
                if entry not in sizes:
                    start = time.monotonic()
                    if walk_budget > 0:
                        total, done = dir_size(entry, min(1.0, walk_budget))
                        sizes[entry] = human_size(total) if done else f">{human_size(total)}"
                    else:
                        sizes[entry] = "?"
                    walk_budget -= time.monotonic() - start
                size = sizes[entry]
            else:
                tag = "file"
                try:
                    size = human_size(entry.lstat().st_size)
                except OSError:
                    size = "?"
            mark = "*" if entry in selected else " "
            print(f" {mark}{i}. [{tag}] {entry.name}" + (f"  ({size})" if size else ""))
        print("  c<N>. Select/deselect FOLDER N to copy it entirely (e.g. c3)")
        print("  0. .. (go up)")
        print("  s. Finish selection and copy")
        print("  q. Quit without copying")

        choice = input(paint("> ", 34)).strip().lower()
        if choice == "q":
            return []
        if choice == "s":
            return selected
        if choice == "0":
            current = current.parent if current != root else root
            continue
        if choice.startswith("c") and choice[1:].isdigit() and 1 <= int(choice[1:]) <= len(entries):
            entry = entries[int(choice[1:]) - 1]
            if escapes_mount(entry, root):
                warn(f"'{entry.name}' is a symlink pointing outside the mounted share - refused.")
            elif not entry.is_dir():
                warn(f"'{entry.name}' is a file: just type its number to select it.")
            elif entry in selected:
                selected.remove(entry)
                ok(f"Deselected folder: {entry.name}")
            else:
                selected.append(entry)
                ok(f"Selected folder: {entry.name} ({sizes.get(entry, '?')})")
            continue
        if choice.isdigit() and 1 <= int(choice) <= len(entries):
            entry = entries[int(choice) - 1]
            if escapes_mount(entry, root):
                warn(f"'{entry.name}' is a symlink pointing outside the mounted "
                     "share - refusing to follow it (would read local files, "
                     "not the remote share's).")
            elif entry.is_dir():
                current = entry
            elif entry in selected:
                selected.remove(entry)
                ok(f"Deselected: {entry.name}")
            else:
                selected.append(entry)
                ok(f"Selected: {entry.name}")
        else:
            print("Invalid entry.")


def copy_tree(src: Path, dest: Path) -> tuple[int, int]:
    """Copies a folder recursively. Symlinks are skipped: the source is an
    untrusted remote share and a link could point at local files.
    Returns (copied, failed)."""
    copied = failed = 0
    dest.mkdir(parents=True, exist_ok=True)
    stack = [(src, dest)]
    while stack:
        s_dir, d_dir = stack.pop()
        try:
            entries = list(os.scandir(s_dir))
        except OSError as e:
            err(f"Cannot read {s_dir}: {e}")
            failed += 1
            continue
        for e in entries:
            try:
                if e.is_symlink():
                    continue
                if e.is_dir(follow_symlinks=False):
                    (d_dir / e.name).mkdir(exist_ok=True)
                    stack.append((Path(e.path), d_dir / e.name))
                elif not e.is_file(follow_symlinks=False):
                    # FIFO/socket/device node: opening a FIFO would hang, and a
                    # device node would read a LOCAL device, not the share's data.
                    warn(f"Skipping special file: {e.path}")
                else:
                    shutil.copy2(e.path, d_dir / e.name, follow_symlinks=False)
                    copied += 1
            except Exception as ex:
                err(f"Failed to copy {e.path}: {ex}")
                failed += 1
    return copied, failed


def copy_selected(files: list[Path], loot_dir: Path, root: Path | None = None) -> None:
    """Copies files and folders. With `root` (the mountpoint), the folder
    layout is kept so two items with the same name don't overwrite each
    other."""
    loot_dir.mkdir(parents=True, exist_ok=True)
    base = loot_dir.resolve()
    for f in files:
        rel = f.relative_to(root) if root is not None else Path(f.name)
        dest = loot_dir / rel
        if base not in dest.resolve().parents and dest.resolve() != base:
            err(f"Refusing to write outside {loot_dir}: {rel}")
            continue
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            if f.is_dir():
                copied, failed = copy_tree(f, dest)
                ok(f"Copied folder: {f} -> {dest} ({copied} files"
                   + (f", {failed} errors" if failed else "") + ")")
            elif not stat.S_ISREG(f.stat().st_mode):
                warn(f"Skipping special file (not a regular file): {f}")
            else:
                shutil.copy2(f, dest)
                ok(f"Copied: {f} -> {dest}")
        except Exception as e:
            err(f"Failed to copy {f}: {e}")


def main() -> None:
    print_banner()
    if len(sys.argv) < 2:
        print("Usage: sudo python3 smboing.py <target_ip> [port=445]")
        sys.exit(1)

    ip = sys.argv[1]
    port = sys.argv[2] if len(sys.argv) > 2 else "445"
    if not port.isdigit():
        err("Port must be numeric.")
        sys.exit(1)

    require_root()
    require_tools()

    shares, need_auth = list_shares(ip, port)
    use_cred = False
    if need_auth:
        warn("The anonymous listing failed: the server probably requires an "
             "account (or dropped the guest session).")
        retry = input(paint("Enter SMB credentials and retry? (y/n) ", 142)).strip().lower()
        if retry == "y":
            ask_credentials()
            use_cred = True
            ok(f"Listing shares on {ip}:{port} with credentials ...")
            proc = run(["smbclient", "-L", f"//{ip}", "--port", port, "-A", AUTH_FILE, "-g"],
                       check=False)
            if proc.returncode == 0:
                shares = parse_shares(proc.stdout)
            else:
                # Keep the credentials: a direct share name may still mount
                # with them even when the enumeration stays refused.
                err("Listing still refused with these credentials.")
                print(proc.stderr.strip() or proc.stdout.strip())
    if not shares:
        warn("No share advertised. If you know a share name (hidden shares like "
             "C$ are not listed), type it at the next prompt.")

    if shares:
        for name, typ, comment in shares:
            print(f"    - [{typ}] {name}" + (f" ({comment})" if comment else ""))

    share = choose_share(shares)
    advertised = [name for name, typ, _ in shares if typ == "Disk"]
    if not use_cred and share not in advertised:
        warn(f"'{share}' was typed manually: hidden shares (C$, ADMIN$...) usually "
             "require an account even when the anonymous listing works.")
        if input(paint("Enter SMB credentials? (y/n) ", 142)).strip().lower() == "y":
            ask_credentials()
            use_cred = True

    mountpoint, vers_used, mount_err = mount_readonly(ip, share, port, use_cred)
    if mountpoint is None and not use_cred and any(
            word in mount_err for word in ("Permission denied", "ACCESS_DENIED",
                                           "EACCES", "LOGON_FAILURE")):
        warn("The mount was refused as guest: an anonymous listing doesn't "
             "guarantee a guest mount (server-side 'restrict anonymous').")
        if input(paint("Enter SMB credentials and retry? (y/n) ", 142)).strip().lower() == "y":
            ask_credentials()
            use_cred = True
            mountpoint, vers_used, mount_err = mount_readonly(ip, share, port, use_cred)
    if mountpoint is None:
        cleanup_auth_files()
        sys.exit(1)
    if "vers=1.0" in vers_used:
        warn("This share was mounted over SMB1: deprecated and unsafe protocol "
             "(read-only mount, so no write is possible, but avoid SMB1 servers).")

    install_signal_cleanup(mountpoint)

    try:
        selected = browse_and_select(mountpoint)
        if selected:
            loot_dir = Path.home() / "smb-loot" / re.sub(
                r"[^A-Za-z0-9._-]", "_", f"{ip}_{share}")
            copy_selected(selected, loot_dir, mountpoint)
            ok(f"Done. Files in: {loot_dir}")
        else:
            warn("No file copied.")
    finally:
        ok("Cleaning up ...")
        run(["umount", str(mountpoint)], check=False)
        try:
            mountpoint.rmdir()
        except OSError:
            pass
        cleanup_auth_files()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
        warn("Interrupted by user.")
        sys.exit(1)
