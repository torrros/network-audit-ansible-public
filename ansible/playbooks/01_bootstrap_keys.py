#!/usr/bin/env python3
"""NetBox-aware Aruba 2530 SSH-key bootstrap (v3.3; concurrent; optional hostkey refresh).

Modes:
  --test (default): read-only independent public-key login check. Does not
      change switch running/startup configuration; SSH requires a trusted host key.
  --apply: install/reuse the manager RSA key when needed, set SSH AAA to
      public-key, verify a second manager session, then write memory. On
      verification failure, attempt to restore the old Local AAA in AM.

Targets: NetBox aruba_2530 group only. Select by hostname/IP, several names/IPs,
  or --all. No args: check all (same as --all --test).
Concurrency: independent SSH sessions in a bounded thread pool (default 3,
  --workers 1..8). Debug output is optional and prefixed by device.
  Bulk --apply (2+ devices) requires --yes; single-device --apply does not.

Quick examples:
  python3 01_bootstrap_keys.py 192.0.2.10
  python3 01_bootstrap_keys.py 192.0.2.10 --test
  python3 01_bootstrap_keys.py 192.0.2.10 192.0.2.20 --test
  python3 01_bootstrap_keys.py --all --test --workers 5
  python3 01_bootstrap_keys.py 192.0.2.10 --apply
  python3 01_bootstrap_keys.py example-switch-a example-switch-b --apply --yes --workers 2
  python3 01_bootstrap_keys.py --all --apply --yes --workers 3
  python3 01_bootstrap_keys.py --all --apply --yes --debug
  python3 01_bootstrap_keys.py 192.0.2.30 --test --refresh-hostkeys
  python3 01_bootstrap_keys.py 192.0.2.30 --test --refresh-hostkeys \
      --expect-hostkey '192.0.2.30=SHA256:REPLACE_WITH_VERIFIED_FINGERPRINT'

Older single-target arguments remain accepted:
  python3 01_bootstrap_keys.py --device 192.0.2.10 --apply \
      --confirm 192.0.2.10
  python3 01_bootstrap_keys.py --all --apply --confirm ALL

Requires Python >=3.10, paramiko, python-dotenv, OpenSSH client.
NetBox is read-only. No plaintext passwords/keys are written to reports.
Unknown or changed SSH host keys are rejected. Refresh requires an independently
verified fingerprint. First APPLY should be done with out-of-band console
recovery access. Only one explicitly configured password is attempted.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
import base64
import binascii
import ipaddress
import json
import os
import re
import selectors
import tempfile
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import paramiko
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")
INVENTORY = ROOT / "ansible" / "inventory" / "inventory.py"
KEY_FILE = Path(os.getenv("ANSIBLE_SSH_KEY", str(Path.home() / ".ssh" / "id_rsa"))).expanduser()
SSH_USER = os.getenv("ANSIBLE_SSH_USER", "admin")
MAX_ATTEMPTS = 1
CONNECT_TIMEOUT = 12
DEBUG = False
MAX_WORKERS = 8
OUTPUT_LOCK = threading.Lock()
WORKER_CONTEXT = threading.local()
HOSTKEY_LOCK = threading.Lock()
REFRESH_HOSTKEYS = False
EXPECTED_HOSTKEYS: dict[str, str] = {}
HOSTKEY_FP = re.compile(r"SHA256:[A-Za-z0-9+/]{20,64}=?")

# The final Aruba CLI prompt. Some devices have an actual System Name
# enclosed in parentheses, e.g. (example-switch)# and (example-switch)(config)#.
# Accept either an unwrapped name or a fully parenthesized name, optionally
# followed by a mode, without confusing the SSH login banner with a prompt.
PROMPT = re.compile(
    r"(?:^|[ \t])((?:[A-Za-z0-9_.-]{1,80}|\([A-Za-z0-9_.-]{1,80}\))"
    r"(?:\([A-Za-z0-9_./-]+\))?[#>])\s*$"
)
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[78=>])")
CONTINUE = re.compile(r"press\s+any\s+key\s+to\s+continue", re.I)
CLI_ERROR = re.compile(
    r"(?i)(?:invalid\s+(?:input|command|key)|unknown\s+command|"
    r"incomplete\s+command|ambiguous\s+command|access\s+denied|"
    r"permission\s+denied|not\s+legal\s+combination|"
    r"(?:^|\n)\s*(?:%\s*)?(?:error|failed)\s*:)"
)
FW_2530 = re.compile(r"\b(?:YA|YB)\.16\.\d+", re.I)
AUTH_LINE = re.compile(r"^\s*SSH\s*(?:\|\s*)?(PublicKey|Public-Key|Local|Radius|Tacacs)\b", re.I)


class BootstrapError(RuntimeError):
    pass


def println(message: str) -> None:
    """Atomic console lines; concurrent switches never mix mid-line."""
    with OUTPUT_LOCK:
        print(message, flush=True)


def log(message: str) -> None:
    if DEBUG:
        label = getattr(WORKER_CONTEXT, "device", "main")
        println(f"    [debug] [{label}] {message}")


def normalized(raw: str) -> str:
    """Strip terminal control sequences but preserve text and line boundaries."""
    raw = ANSI.sub("", raw).replace("\r\n", "\n").replace("\r", "\n")
    # Remove backspaces with their preceding printable characters.
    while "\b" in raw:
        raw = re.sub(r"[^\n]\x08", "", raw)
        raw = raw.replace("\b", "")
    return re.sub(r"[^\t\n\x20-\x7e\u0080-\uffff]", "", raw)


def find_prompt(raw: str) -> str | None:
    """Inspect the last nonblank line, not an earlier echoed prompt."""
    for line in reversed(normalized(raw).splitlines()):
        if not line.strip():
            continue
        m = PROMPT.search(line.strip())
        return m.group(1) if m else None
    return None


def collect(ch, seconds: float, *, until_prompt: bool = True) -> str:
    """Read until a stable prompt or timeout; no fixed one-second sleeps."""
    end = time.monotonic() + seconds
    text = ""
    idle_since = None
    while time.monotonic() < end:
        if ch.recv_ready():
            data = ch.recv(65535)
            if not data:
                break
            text += data.decode("utf-8", errors="replace")
            idle_since = None
        elif until_prompt and find_prompt(text):
            if idle_since is None:
                idle_since = time.monotonic()
            elif time.monotonic() - idle_since >= 0.35:
                break
            time.sleep(0.04)
        else:
            time.sleep(0.07)
    return text


def open_shell(client: paramiko.SSHClient):
    ch = client.invoke_shell(width=180, height=48)
    ch.settimeout(0.5)
    collected = ""
    for step in range(9):
        chunk = collect(ch, 3 if step == 0 else 2, until_prompt=True)
        collected += chunk
        prompt = find_prompt(chunk) or find_prompt(collected)
        # Prompt can be from a previous buffer; require current output to be CLI
        # if a continuation banner is still the last thing in the current chunk.
        if prompt and not CONTINUE.search(normalized(chunk).splitlines()[-1] if chunk else ""):
            log(f"CLI ready: {prompt}")
            return ch, prompt
        if CONTINUE.search(normalized(chunk)):
            log("Post-login 'Press any key' banner detected; sending Enter")
        ch.send("\n")
    log("No recognizable CLI prompt after Enter; check hostname formatting, banners, and terminal mode")
    raise BootstrapError("Login succeeded, but Aruba CLI prompt was not received")


def command(ch, cmd: str, *, timeout: float = 7, key_command: bool = False) -> str:
    """Run CLI command once; request a fresh prompt with Enter if necessary."""
    label = "[public-key import]" if key_command else cmd
    if ch.recv_ready():
        collect(ch, 0.35, until_prompt=False)
    log(f"CLI -> {label}")
    ch.send(cmd + "\n")
    output = collect(ch, timeout)
    if CLI_ERROR.search(normalized(output)):
        raise BootstrapError(f"CLI rejected: {label}")
    if find_prompt(output):
        return output
    # An empty line does not re-apply the configuration change.
    ch.send("\n")
    output += collect(ch, 5)
    if CLI_ERROR.search(normalized(output)):
        raise BootstrapError(f"CLI rejected: {label}")
    if find_prompt(output):
        return output
    raise BootstrapError(f"CLI prompt was not detected after: {label}")


def get_login_method(output: str) -> str | None:
    """Read SSH primary method from show authentication (Login table first)."""
    text = normalized(output)
    # First SSH line is in Login section for Aruba YA/YB.
    for line in text.splitlines():
        match = AUTH_LINE.search(line)
        if match:
            return match.group(1).replace("-", "").lower()
    return None


def load_targets() -> dict[str, dict]:
    if not INVENTORY.is_file():
        raise BootstrapError(f"NetBox inventory not found: {INVENTORY}")
    proc = subprocess.run(
        [sys.executable, str(INVENTORY), "--list"],
        text=True, capture_output=True, timeout=45, cwd=ROOT, check=False,
    )
    if proc.returncode:
        # Inventory stderr may contain deployment credentials: don't log it.
        raise BootstrapError("NetBox inventory exited unsuccessfully")
    try:
        data = json.loads(proc.stdout)
        group = data["aruba_2530"]["hosts"]
        hostvars = data["_meta"]["hostvars"]
    except (ValueError, KeyError, TypeError) as exc:
        raise BootstrapError("Invalid Aruba 2530 dynamic inventory data") from exc
    targets = {}
    for name in group:
        info = hostvars.get(name, {})
        model = str(info.get("netbox_model", ""))
        ip = str(info.get("ansible_host", ""))
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise BootstrapError(f"Invalid management address for {name}") from exc
        if addr.version != 4 or not model.startswith("2530") or name in targets:
            raise BootstrapError(f"Not a unique Aruba 2530 IPv4 entry: {name}")
        targets[name] = {"ip": str(addr), "model": model,
                         "site": info.get("netbox_site"),
                         "netbox_device_id": info.get("netbox_device_id")}
    if not targets:
        raise BootstrapError("NetBox Aruba 2530 group contains no targets")
    return targets


def resolve_target(selector: str, targets: dict[str, dict]) -> str:
    if selector in targets:
        return selector
    try:
        ip = ipaddress.IPv4Address(selector)
    except ValueError as exc:
        raise BootstrapError("Device absent from NetBox Aruba 2530 inventory") from exc
    matches = [n for n, v in targets.items() if v["ip"] == str(ip)]
    if len(matches) != 1:
        raise BootstrapError("Management IPv4 absent or duplicated in NetBox group")
    return matches[0]


def ssh_client() -> paramiko.SSHClient:
    cli = paramiko.SSHClient()
    cli.load_system_host_keys()
    kh = Path.home() / ".ssh" / "known_hosts"
    if kh.is_file():
        cli.load_host_keys(str(kh))
    cli.set_missing_host_key_policy(paramiko.RejectPolicy())
    return cli


def connect(ip: str, password: str) -> paramiko.SSHClient:
    cli = ssh_client()
    try:
        cli.connect(
            ip, username=SSH_USER, password=password, timeout=CONNECT_TIMEOUT,
            banner_timeout=CONNECT_TIMEOUT, auth_timeout=CONNECT_TIMEOUT,
            look_for_keys=False, allow_agent=False,
        )
        return cli
    except Exception:
        cli.close()
        raise


def password_candidates(ip: str) -> list[str]:
    """Return one explicitly configured device password."""
    import os

    password = os.environ.get("NETWORK_DEVICE_PASSWORD")
    return [password] if password else []



def connect_password_verified(ip: str) -> tuple[paramiko.SSHClient, str]:
    """Return the verified password only to the private caller; never log it."""
    candidates = password_candidates(ip)
    for idx, pw in enumerate(candidates, 1):
        try:
            log(f"Password login attempt {idx}/{len(candidates)}")
            return connect(ip, pw), pw
        except paramiko.AuthenticationException:
            if idx < len(candidates):
                time.sleep(0.9)
    raise BootstrapError(f"Password SSH login rejected after max {MAX_ATTEMPTS} attempts")


def connect_password(ip: str) -> paramiko.SSHClient:
    client, _ = connect_password_verified(ip)
    return client


def validate_public_key() -> str:
    pub = Path(str(KEY_FILE) + ".pub")
    if not KEY_FILE.is_file() or not pub.is_file():
        raise BootstrapError("SSH RSA private/public key pair not found")
    parts = pub.read_text(encoding="ascii").strip().split()
    if len(parts) < 2 or parts[0] != "ssh-rsa":
        raise BootstrapError("This Aruba 2530 bootstrap expects an ssh-rsa public key")
    try:
        blob = base64.b64decode(parts[1], validate=True)
        if not blob.startswith(b"\x00\x00\x00\x07ssh-rsa"):
            raise BootstrapError("Public key blob does not encode an RSA key")
    except (binascii.Error, ValueError) as exc:
        raise BootstrapError("Invalid SSH public key base64") from exc
    # One single line is required by ip ssh public-key.
    key = " ".join(parts)
    if "'" in key or '"' in key or len(key) > 1024:
        raise BootstrapError("Public key is too long or contains unsupported quotes")
    return key


def public_key_visible(output: str, key: str) -> bool:
    """Allow Aruba's wrapped 72-column Base64 and backslash continuations.

    No assumption about 'Key Index:'/'Key String:' labels. Must match the FULL
    RSA blob; never compare only comment, prefix, or fingerprint.
    """
    blob = key.split()[1]
    compact = re.sub(r"[\s\\]", "", normalized(output))
    return blob in compact


def inspect_key(ch, key: str) -> tuple[bool, bool]:
    """(exact_match, output_available). Does not print other devices' keys."""
    commands = ("show crypto client-public-key manager", "show ip client-public-key")
    readable = False
    for cmd in commands:
        try:
            data = command(ch, cmd, timeout=8)
        except BootstrapError:
            log(f"Cannot reliably read public keys using {cmd}")
            continue
        readable = True
        if public_key_visible(data, key):
            log(f"Exact RSA key matched through {cmd}")
            return True, True
    return False, readable


def _key_check_once(ip: str, *, strict: bool = False) -> tuple[str, str]:
    """Perform one independent OpenSSH publickey login and verify manager (#)."""
    args = [
        "ssh", "-vv", "-tt", "-i", str(KEY_FILE),
        "-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey",
        "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
        "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=8", "-o", "ConnectionAttempts=1",
        "-o", "NumberOfPasswordPrompts=0", "-o", "Compression=no",
    ]
    if os.getenv("ARUBA_SSH_LEGACY_RSA") == "1":
        args += ["-o", "PubkeyAcceptedAlgorithms=+ssh-rsa"]
    args.append(f"{SSH_USER}@{ip}")
    try:
        proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, bufsize=0)
    except OSError:
        return "SSH_ERROR", "Cannot start OpenSSH client"

    stdout = bytearray()
    stderr = bytearray()
    authed = False
    manager = False
    logout_sent = False
    last_enter = 0.0
    deadline = time.monotonic() + 22
    selector = selectors.DefaultSelector()
    try:
        selector.register(proc.stdout, selectors.EVENT_READ, stdout)
        selector.register(proc.stderr, selectors.EVENT_READ, stderr)
        while time.monotonic() < deadline:
            for event, _ in selector.select(0.25):
                chunk = os.read(event.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(event.fileobj)
                else:
                    event.data.extend(chunk)
            debug = stderr.decode("utf-8", errors="replace")
            text = stdout.decode("utf-8", errors="replace")
            if re.search(r"Authenticated to .* using ['\"]publickey['\"]", debug):
                authed = True
            prompt = find_prompt(text)
            if authed and prompt and prompt.endswith("#"):
                manager = True
                if not logout_sent:
                    try:
                        proc.stdin.write(b"logout\ny\n")
                        proc.stdin.flush()
                    except (OSError, ValueError):
                        pass
                    logout_sent = True
            elif authed and not logout_sent and time.monotonic() - last_enter > 1.8:
                # Aruba 2530 may require one or more Enters after its login banner.
                try:
                    proc.stdin.write(b"\n")
                    proc.stdin.flush()
                except (OSError, ValueError):
                    pass
                last_enter = time.monotonic()
            if proc.poll() is not None and not selector.get_map():
                break
            if logout_sent and proc.poll() is not None:
                break
    finally:
        selector.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream:
                stream.close()

    debug = stderr.decode("utf-8", errors="replace")
    if manager:
        return "KEY_OK", "Independent SSH publickey login reached manager (#)"
    if "REMOTE HOST IDENTIFICATION HAS CHANGED" in debug:
        return "HOST_KEY_MISMATCH", "Trusted SSH server key has changed"
    if "Host key verification failed" in debug or "No host key is known" in debug:
        return "HOST_KEY_UNKNOWN", "SSH host key was not trusted"
    if authed:
        return "KEY_ACCEPTED_UNVERIFIED", "SSH accepted key, but manager (#) prompt not confirmed"
    if "Permission denied (" in debug or "Permission denied (publickey)" in debug:
        return "KEY_NOT_ACCEPTED", "SSH did not accept public-key login"
    if "no mutual signature algorithm" in debug or "sign_and_send_pubkey" in debug:
        return "RSA_COMPAT", "Legacy RSA signature negotiation may be unsupported"
    if any(phrase in debug for phrase in ("Connection timed out", "Connection refused", "No route to host")):
        return "SSH_UNAVAILABLE", "SSH transport is unavailable"
    return "SSH_ERROR", "Unable to determine SSH authentication outcome"



def scanned_hostkeys(ip: str) -> list[tuple[str, str]]:
    """Fetch candidate public HOST keys, with local fingerprints (NOT authentication).

    ssh-keyscan is untrusted until compared with an expected, independently
    verified fingerprint. Avoid copying raw subprocess diagnostics to reports.
    """
    try:
        proc = subprocess.run(
            ["ssh-keyscan", "-T", "7", "-t", "rsa,ecdsa,ed25519", ip],
            capture_output=True, text=True, timeout=20, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BootstrapError("Cannot scan replacement SSH host keys") from exc

    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in proc.stdout.splitlines():
        fields = raw.split()
        if (len(fields) < 3 or fields[0] != ip or
                fields[1] not in {"ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256",
                                  "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"} or
                not re.fullmatch(r"[A-Za-z0-9+/=]{40,10000}", fields[2])):
            continue
        entry = f"{ip} {fields[1]} {fields[2]}"
        if entry in seen:
            continue
        try:
            fp_proc = subprocess.run(
                ["ssh-keygen", "-lf", "-"], input=entry + "\n",
                capture_output=True, text=True, timeout=8, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BootstrapError("Cannot compute SSH host key fingerprint") from exc
        match = HOSTKEY_FP.search(fp_proc.stdout) if fp_proc.returncode == 0 else None
        if match:
            found.append((entry, match.group(0)))
            seen.add(entry)
    if not found:
        raise BootstrapError("ssh-keyscan did not return a usable host key; known_hosts unchanged")
    return found


def refresh_known_host_key(ip: str, expected: str | None) -> list[str]:
    """Explicitly replace one IP's known_hosts keys atomically.

    Only the supplied NetBox management IP is touched. Only a key matching
    the independently verified fingerprint is saved.
    """
    if not expected or not HOSTKEY_FP.fullmatch(expected):
        raise BootstrapError("Verified SSH host fingerprint is required; known_hosts unchanged")
    with HOSTKEY_LOCK:
        candidates = [item for item in scanned_hostkeys(ip) if item[1] == expected]
        if not candidates:
            raise BootstrapError("SSH host fingerprint differs from --expect-hostkey; known_hosts unchanged")

        kh = Path.home() / ".ssh" / "known_hosts"
        kh.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if kh.is_symlink():
            raise BootstrapError("Refusing to modify symlinked known_hosts")
        if kh.exists() and not kh.is_file():
            raise BootstrapError("known_hosts is not a regular file")

        original = kh.read_bytes() if kh.exists() else b""
        # ssh-keygen -R can remove hashed host entries as well. Work on a
        # temporary file, then switch it into place using a single rename.
        fd, filename = tempfile.mkstemp(prefix=".known_hosts.tmp.", dir=kh.parent)
        tmp = Path(filename)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as out:
                out.write(original)
                out.flush()
                os.fsync(out.fileno())
            proc = subprocess.run(
                ["ssh-keygen", "-q", "-f", str(tmp), "-R", ip],
                capture_output=True, text=True, timeout=12, check=False,
            )
            if proc.returncode != 0:
                raise BootstrapError("ssh-keygen -R failed; known_hosts unchanged")
            with tmp.open("ab") as out:
                # New entries are public HOST keys; never put private user
                # credentials here. Preserve a terminal newline.
                if tmp.stat().st_size:
                    with tmp.open("rb") as inspect:
                        inspect.seek(-1, os.SEEK_END)
                        if inspect.read(1) != b"\n":
                            out.write(b"\n")
                for entry, _fp in candidates:
                    out.write((entry + "\n").encode("ascii"))
                out.flush()
                os.fsync(out.fileno())
            # Create a recoverable 0600 backup of the original local store.
            if kh.exists():
                backup = kh.with_name("known_hosts.pre-aruba-refresh")
                if backup.is_symlink():
                    raise BootstrapError("Unsafe known_hosts backup symlink; no changes made")
                with backup.open("wb") as out:
                    out.write(original)
                backup.chmod(0o600)
            os.replace(tmp, kh)
        finally:
            if tmp.exists():
                tmp.unlink()
            # ssh-keygen -R may create a <temp>.old snapshot.
            stale = Path(filename + ".old")
            if stale.exists():
                stale.unlink()
    return [fingerprint for _entry, fingerprint in candidates]


def key_check(ip: str) -> tuple[str, str]:
    """Check key login and optionally refresh a changed HOST key once."""
    status, detail = _key_check_once(ip)
    if status not in ("HOST_KEY_MISMATCH", "HOST_KEY_UNKNOWN") or not REFRESH_HOSTKEYS:
        return status, detail
    log("Changed SSH host key detected; explicit --refresh-hostkeys enabled")
    try:
        fingerprints = refresh_known_host_key(ip, EXPECTED_HOSTKEYS.get(ip))
    except BootstrapError as exc:
        return "HOST_KEY_REVIEW", str(exc)
    log("Updated local known_hosts; fingerprint(s): " + ", ".join(fingerprints))
    changes = getattr(WORKER_CONTEXT, "refreshed_hostkeys", None)
    if changes is not None:
        changes.append({"ip": ip, "fingerprints": fingerprints,
                        "verified_against_pin": bool(EXPECTED_HOSTKEYS.get(ip))})
    # Independent retry requires an EXACT known_hosts match; NEVER accept
    # another unexpected key in the tiny interval after the scanned update.
    status, detail = _key_check_once(ip, strict=True)
    if status in ("HOST_KEY_MISMATCH", "HOST_KEY_UNKNOWN"):
        return "HOST_KEY_REVIEW", "SSH host key remains untrusted after refresh; check SSH config/system known_hosts"
    return status, detail


def result(name: str, ip: str, status: str, detail: str) -> dict:
    return {"device": name, "ip": ip, "status": status, "detail": detail}


def rollback(ch) -> bool:
    """Restore Local in RAM and confirm it; never write memory during rollback."""
    try:
        command(ch, "aaa authentication ssh login local", timeout=8)
        auth = command(ch, "show authentication", timeout=8)
        return get_login_method(auth) == "local"
    except Exception:
        return False


def bootstrap(name: str, ip: str, public_key: str, *, skip_key_install: bool = False) -> dict:
    status, detail = key_check(ip)
    log(f"Initial publickey check: {status}")
    if status == "KEY_OK":
        return result(name, ip, "ALREADY_CONFIGURED", detail)
    if status != "KEY_NOT_ACCEPTED":
        return result(name, ip, "REVIEW", detail)

    try:
        client = connect_password(ip)
    except Exception as exc:
        return result(name, ip, "FAILED", f"Password login failed: {type(exc).__name__}")

    aaa_might_be_changed = False
    save_attempted = False
    try:
        ch, prompt = open_shell(client)
        if not prompt.endswith("#"):
            raise BootstrapError("Password login did not reach manager (#)")

        # 'no page' is optional; failure must not interrupt an otherwise valid CLI.
        try:
            command(ch, "no page", timeout=5)
        except BootstrapError:
            log("no page unsupported or not confirmed; continuing")

        version = command(ch, "show version", timeout=8)
        if not FW_2530.search(normalized(version)):
            raise BootstrapError("Expected Aruba 2530 YA/YB.16.x firmware was not confirmed")

        auth = command(ch, "show authentication", timeout=8)
        old_method = get_login_method(auth)
        if old_method != "local":
            raise BootstrapError(f"SSH Login method is {old_method or 'unknown'}, not Local")

        present, readable = inspect_key(ch, public_key)
        log(f"Key before import: matched={present}; listing_available={readable}")
        command(ch, "configure terminal")
        if not present and not skip_key_install:
            command(ch, f"ip ssh public-key manager '{public_key}'", key_command=True, timeout=12)
            present, readable = inspect_key(ch, public_key)
            log(f"Key after import: matched={present}; listing_available={readable}")
            # Important: lack of a printed key is NOT proof that import failed.
            # A separate publickey login will be the authoritative verification.
        elif skip_key_install:
            log("--skip-key-install: will test previously installed key, without appending another")

        # Mark as potentially changed BEFORE issuing AAA: the CLI may execute
        # the command but lose the prompt. This ensures rollback is attempted.
        aaa_might_be_changed = True
        command(ch, "aaa authentication ssh login public-key", timeout=8)
        method = get_login_method(command(ch, "show authentication", timeout=8))
        if method != "publickey":
            raise BootstrapError("SSH AAA did not report PublicKey in running config")

        verified, info = key_check(ip)
        log(f"Independent new SSH session: {verified}")
        if verified != "KEY_OK":
            raise BootstrapError(f"Independent publickey SSH validation failed: {verified}")

        # Save ONLY after verifying both runtime AAA and a fresh manager login.
        save_attempted = True
        command(ch, "write memory", timeout=22)
        aaa_might_be_changed = False
        return result(name, ip, "CONFIGURED", "Independent manager key login verified; AAA saved as PublicKey")

    except Exception as exc:
        # If write memory was sent, it MAY have saved even if our prompt timed
        # out. Never roll back only RAM in that ambiguous state.
        if save_attempted:
            return result(name, ip, "CRITICAL_REVIEW",
                          "write memory outcome uncertain; publickey login was verified; "
                          "inspect running/startup AAA from console before any further change")
        # If AAA was issued, attempt Local restoration in *running* config.
        if aaa_might_be_changed:
            if not rollback(ch):
                return result(name, ip, "CRITICAL_REVIEW",
                              "Could not confirm AAA rollback to Local; check CLI/console immediately")
            return result(name, ip, "FAILED",
                          f"{str(exc)[:170]}; AAA restored to Local in running config")
        return result(name, ip, "FAILED", str(exc)[:220])
    finally:
        client.close()


def save_report(rows: list[dict], mode: str, directory=None) -> Path:
    directory = directory or ROOT / "outputs" / "bootstrap"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"bootstrap_{datetime.now(timezone.utc):%Y%m%d_%H%M%S_%f}.json"
    path.write_text(json.dumps({"mode": mode, "generated_utc": datetime.now(timezone.utc).isoformat(),
                                "results": rows}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def select_names(selectors: list[str], all_devices: bool,
                 targets: dict[str, dict], apply: bool) -> list[str]:
    """Resolve targets once and reject duplicate IPs, unsafe with parallel work."""
    if all_devices and selectors:
        raise BootstrapError("Use specific devices OR --all, not both")
    if not selectors and apply and not all_devices:
        raise BootstrapError("--apply needs device name(s)/IP(s) or --all")
    names = ([resolve_target(sel, targets) for sel in selectors]
             if selectors else sorted(targets))
    names = list(dict.fromkeys(names))
    unique_ips: dict[str, str] = {}
    for name in names:
        ip = targets[name]["ip"]
        if ip in unique_ips:
            raise BootstrapError(f"Multiple NetBox targets share management IPv4 {ip}; "
                                 "refusing concurrent access")
        unique_ips[ip] = name
    return names


def run_one(name: str, ip: str, apply: bool, public_key: str,
            skip_key_install: bool) -> dict:
    """Run in one worker; all network clients and state are device-local."""
    WORKER_CONTEXT.device = name
    WORKER_CONTEXT.refreshed_hostkeys = []
    try:
        println(f"{name} ({ip}): {'bootstrap requested' if apply else 'checking'}")
        if apply:
            row = bootstrap(name, ip, public_key, skip_key_install=skip_key_install)
        else:
            status, detail = key_check(ip)
            log(f"Read-only key check: {status}")
            row = result(name, ip, status, detail)
        if WORKER_CONTEXT.refreshed_hostkeys:
            row["ssh_host_key_refreshed"] = WORKER_CONTEXT.refreshed_hostkeys
        return row
    except Exception as exc:
        # A worker crash must never abort unrelated switches or leak passwords.
        return result(name, ip, "FAILED", f"Unhandled worker error: {type(exc).__name__}")
    finally:
        WORKER_CONTEXT.device = None
        WORKER_CONTEXT.refreshed_hostkeys = []


def main(argv: list[str] | None = None) -> int:
    global DEBUG, REFRESH_HOSTKEYS, EXPECTED_HOSTKEYS
    p = argparse.ArgumentParser(
        description="Aruba 2530 SSH-key bootstrap; NetBox inventory; TEST (read-only) by default",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=("Examples:\n"
                "  %(prog)s 192.0.2.10 --test\n"
                "  %(prog)s 192.0.2.10 192.0.2.20 --apply --yes\n"
                "  %(prog)s --all --test --workers 5\n"
                "  %(prog)s --all --apply --yes --workers 3\n"
                "TEST never modifies switch config; APPLY saves only after key login verifies."),
    )
    p.add_argument("devices", nargs="*", metavar="DEVICE",
                   help="One or more NetBox device names or management IPv4s")
    p.add_argument("--device", dest="old_devices", action="append", default=[],
                   metavar="DEVICE", help="Alternative selector (repeat for several devices)")
    p.add_argument("--all", action="store_true", help="Select all NetBox Aruba 2530 devices")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--test", "--check", "--dry-run", action="store_true",
                      help="Read-only public-key SSH check (default); NEVER writes switch config")
    mode.add_argument("--apply", action="store_true",
                      help="Install/reuse SSH key, verify separate manager login, write memory")
    p.add_argument("--yes", action="store_true",
                   help="Confirm configuration changes to multiple switches (2+ or --all)")
    p.add_argument("--workers", type=int, default=3, metavar="N",
                   help="Parallel switches (1..8; default: 3)")
    p.add_argument("--report-dir", type=Path)
    p.add_argument("--progress-dir", type=Path, help="Optional private per-device progress files")
    p.add_argument("--expected-targets", type=Path, help="Controller-only identity binding JSON")
    p.add_argument("--debug", action="store_true", help="Show per-device CLI stages (optional)")
    p.add_argument("--refresh-hostkeys", action="store_true",
                   help="Update known_hosts only with independently verified fingerprints")
    p.add_argument("--expect-hostkey", action="append", default=[], metavar="IP=SHA256:FINGERPRINT",
                   help="Pin a trusted SSH HOST key fingerprint; repeat for multiple IPs")
    p.add_argument("--skip-key-install", action="store_true",
                   help="APPLY only: do not import a key, even if not visible")
    # Compatibility with previous v3.1 command lines; new examples omit it.
    p.add_argument("--confirm", help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    DEBUG = args.debug
    REFRESH_HOSTKEYS = args.refresh_hostkeys
    EXPECTED_HOSTKEYS = {}

    if not 1 <= args.workers <= MAX_WORKERS:
        p.error(f"--workers must be between 1 and {MAX_WORKERS}")
    if args.all and (args.devices or args.old_devices):
        p.error("Use one or more DEVICE selectors OR --all, not both")
    if args.apply and not (args.all or args.devices or args.old_devices):
        p.error("--apply requires selected DEVICE(s) or --all")
    if args.apply and args.all and not (args.yes or args.confirm == "ALL"):
        p.error("Bulk changes require --all --apply --yes")
    if args.confirm and args.confirm != "ALL" and (not args.apply or args.confirm not in (args.devices + args.old_devices)):
        p.error("Legacy --confirm must match a selected device (or ALL for --all)")
    if args.confirm == "ALL" and not (args.apply and args.all):
        p.error("--confirm ALL is only for --all --apply")
    if args.yes and not args.apply:
        p.error("--yes applies only to --apply")
    if args.skip_key_install and not args.apply:
        p.error("--skip-key-install requires --apply")
    if args.expect_hostkey and not args.refresh_hostkeys:
        p.error("--expect-hostkey requires --refresh-hostkeys")
    for item in args.expect_hostkey:
        ip, separator, fingerprint = item.partition("=")
        if not separator or not HOSTKEY_FP.fullmatch(fingerprint):
            p.error("--expect-hostkey must look like IP=SHA256:... (as from ssh-keygen -lf)")
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            p.error("--expect-hostkey requires an IPv4 address")
        if ip in EXPECTED_HOSTKEYS and EXPECTED_HOSTKEYS[ip] != fingerprint:
            p.error("Conflicting trusted fingerprints for the same host")
        EXPECTED_HOSTKEYS[ip] = fingerprint

    try:
        targets = load_targets()
        selectors = args.devices + args.old_devices
        names = select_names(selectors, args.all, targets, args.apply)
        if args.apply and len(names) > 1 and not (args.yes or (args.all and args.confirm == "ALL")):
            p.error("Applying to multiple devices requires --yes")
        if args.expected_targets:
            expected = json.loads(args.expected_targets.read_text(encoding="utf-8"))
            actual = {name: {"ip": targets[name]["ip"], "device_id": targets[name]["netbox_device_id"]}
                      for name in names}
            if actual != expected:
                raise BootstrapError("Selected device identity changed; refusing SSH operation")
        selected_ips = {targets[name]["ip"] for name in names}
        if set(EXPECTED_HOSTKEYS) - selected_ips:
            p.error("--expect-hostkey contains an IP not selected from NetBox")
        if REFRESH_HOSTKEYS and set(EXPECTED_HOSTKEYS) != selected_ips:
            p.error("--refresh-hostkeys requires a verified fingerprint for every selected IP")
        if not KEY_FILE.is_file():
            raise BootstrapError(f"Private SSH key is missing: {KEY_FILE}")
        public_key = validate_public_key() if args.apply else ""
        mode_label = "APPLY" if args.apply else "CHECK"
        println(f"Mode: {'APPLY' if args.apply else 'TEST (no device changes)'} | Devices: {len(names)} | Workers: {min(args.workers, len(names))}")
        if REFRESH_HOSTKEYS:
            println("SSH host key refresh requires matching verified fingerprints.")
        if args.progress_dir:
            args.progress_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        def mark_progress(name, stage):
            if not args.progress_dir:
                return
            # File name is a numeric inventory index, not untrusted hostname.
            path = args.progress_dir / (str(names.index(name)) + ".json")
            tmp = path.with_suffix(".tmp")
            try:
                tmp.write_text(json.dumps({"device": name, "ip": targets[name]["ip"],
                                           "stage": stage}), encoding="utf-8")
                tmp.chmod(0o600)
                tmp.replace(path)
            except OSError:
                pass  # Observability must never interrupt a switch operation.

        def run_with_progress(name):
            mark_progress(name, "checking")
            row = run_one(name, targets[name]["ip"], args.apply, public_key, args.skip_key_install)
            mark_progress(name, "completed")
            return row

        results_by_name: dict[str, dict] = {}
        with ThreadPoolExecutor(max_workers=min(args.workers, len(names)),
                                thread_name_prefix="aruba-bootstrap") as pool:
            futures = {
                pool.submit(run_with_progress, name): name
                for name in names
            }
            for future in as_completed(futures):
                name = futures[future]
                row = future.result()  # run_one handles its own exceptions.
                results_by_name[name] = row
                println(f"{name} ({row['ip']}): {row['status']} — {row['detail']}")

        # Preserve NetBox/selector ordering in the report despite completion order.
        rows = [results_by_name[name] for name in names]
        report = save_report(rows, mode_label, args.report_dir)
        acceptable = ({"CONFIGURED", "ALREADY_CONFIGURED"} if args.apply else {"KEY_OK"})
        good = sum(row["status"] in acceptable for row in rows)
        println(f"Summary: {good}/{len(rows)} verified; {len(rows)-good} need review")
        println(f"Report: {report}")
        return 0 if good == len(rows) else 1
    except (BootstrapError, OSError, ValueError, subprocess.TimeoutExpired,
            paramiko.SSHException) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
