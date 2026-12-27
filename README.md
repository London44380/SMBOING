# SMBOING

> Command-line SMB toolkit — detect, explore and retrieve files from your own SMB shares, read-only.

```
 ____  __  __ ____   ___ ___ _   _  ____
/ ___||  \/  | __ ) / _ \_ _| \ | |/ ___|
\___ \| |\/| |  _ \| | | || ||  \| | |  _
 ___) | |  | | |_) | |_| | || |\  | |_| |
|____/|_|  |_|____/ \___/___|_| \_|\____|
```

![Demo: detection, then list/mount/browse/retrieve on a local-only throwaway target with fictitious files](docs/demo.gif)

## ⚠️ Warning

**Only use these tools on hosts you own or are explicitly authorized to test.** Connecting to an SMB server belonging to a third party without authorization is illegal in most jurisdictions. The authors are not responsible for unauthorized use.

## Tools

### `smboingscan.py` — detection only
(no sudo needed: smbclient runs as a normal user)

Checks whether a host **actually** exposes an SMB service, not just an open port. Attempts a real anonymous SMB session and distinguishes:
- a real SMB service that responds (and lists its shares anonymously), from
- a service that answers but refuses the anonymous listing (access denied, logon failure — still a confirmed SMB service), from
- an open TCP port with nothing valid behind it (firewall, honeypot, misconfigured service).

Does not mount anything or read any file.

```bash
python3 smboingscan.py <target_ip> [port=445]
```

Exit codes, for scripting: `0` SMB confirmed (listing or any SMB-level NT_STATUS answer), `1` port closed or unreachable, `2` port open but nothing speaks SMB behind it. Ports other than 445 work too (e.g. 139 for SMB over NetBIOS).

### `smboing.py` — full exploration and retrieval

Anonymous listing → credentials fallback if refused (masked input) → choice of a share → mounting it **read-only** → interactive file browsing → copying the chosen files to `~/smb-loot/<ip>_<share>/`. Cleans up the mount at the end (umount), even on error.

```bash
sudo python3 smboing.py <target_ip> [port=445]
```

Navigation: a numbered menu lets you enter a folder, select/deselect files, or whole folders with `c<N>` (e.g. `c3`; marked with `*`), `s` to confirm and copy, `0` to go up, `q` to cancel). Copies keep the folder layout under `~/smb-loot/<ip>_<share>/`; symlinks inside copied folders are skipped. Each folder shows its total size (measured with a short time limit, shown as `>X` if cut off).

**Useful automatic behaviors:**
- **Real share listing**: anonymous listing first (like the iSCSI discovery, no account needed); if the server refuses or resets the anonymous session, the tool offers to enter a username/domain/password (masked input) and retries. If the listing still fails, a share name can be typed directly at the next prompt (the credentials are kept and reused for the mount).
- **Guest-mount refusal fallback**: an anonymous listing that works does not guarantee a guest *mount* (server-side `restrict anonymous`); if the mount is refused as guest, the tool offers to enter credentials and retries.
- **Hidden shares**: the share prompt accepts a name typed directly (e.g. `C$`), since hidden shares are never advertised in the listing — with a reminder that they usually need an account.
- **Protocol fallback**: modern kernels refuse SMB1 by default; if the mount fails for a reason that is not a bad share name or bad credentials, the tool retries with SMB3.0, then SMB2.1, then SMB2.0, then SMB1 — with an explicit warning when SMB1 was the only one that worked.
- **Mount diagnostics**: each failed attempt explains WHY (wrong credentials, non-existent share, service down, protocol version, missing cifs support) instead of only the raw mount error.

## Installation

```bash
git clone https://forgejo.london.li/London088/SMBOING.git
# or, from the GitHub mirror:
git clone https://github.com/London44380/SMBOING.git
cd SMBOING
chmod +x smboing.py smboingscan.py
```

No external Python dependency (standard library only, Python 3.10+).

### System requirements

- `smbclient` (samba client package) — both tools
- `cifs-utils` (provides `mount.cifs`) — smboing.py only
- `mount` / `umount` (already present on any standard Linux distribution)

```bash
sudo apt install smbclient cifs-utils   # Debian/Ubuntu
```

## Why `sudo`?

`smboing.py` needs root to mount a CIFS filesystem. `smboingscan.py` does not: smbclient works as a normal user, so the scan needs no privileges and only probes. Both tools check their requirements at startup.

## Security and best practices

- Mounting is always **read-only** and hardened (`-o ro,nodev,nosuid,noexec`) — no write is ever possible on the tested share, and device nodes on it are unusable.
- The share's filesystem is untrusted content: a symlink on it that resolves outside the mountpoint is detected and refused, both when entering it as a folder and when selecting it as a file — so a malicious share can't use one to make the tool read or copy files from your own machine instead of the share's. When copying, only regular files are read: FIFOs, sockets and device nodes found on the share are skipped (a device node would otherwise read one of *your* local devices).
- The mount is systematically unmounted at the end, including on error or interruption (`Ctrl+C`).
- Credentials are never passed on a command line: they are written to two root-only temp files (`0600`, one `smbclient -A` format, one `mount.cifs` cred= format), used for the session, and deleted at exit and by the signal handlers — nothing is ever visible to another local account running `ps`.
- Terminal colors are automatically disabled if the output isn't a terminal, or if the `NO_COLOR` environment variable is set.
- Always test `smboingscan.py` before `smboing.py` to confirm a real SMB service responds, before attempting a full mount.

## Known limitations

- Simple numbered-menu file selector (no `fzf`/fuzzy search).
- Only one share explored per run.
- If the server restricts access by account, the tool cannot bypass that — valid credentials are required.
- The SMB1 fallback is a last resort: SMB1 is deprecated and unsafe (the mount stays read-only and hardened, but the server itself should be upgraded or retired).
- Anonymous (guest) mounting depends on the server's `restrict anonymous` setting: a listing that works anonymously does not guarantee a guest mount will.
- The loot folder lands under the HOME of the account sudo resolves to (`/root/smb-loot` with plain `sudo`, your own home with `sudo -E`) — run with `sudo -E` if you want the files in your user home.

## License

All rights reserved. No license is granted to use, copy, modify, or
distribute this software.
