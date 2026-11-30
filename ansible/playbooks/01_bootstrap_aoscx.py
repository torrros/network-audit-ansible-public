#!/usr/bin/env python3
"""Pilot: single NetBox Aruba 6000 SSH-key bootstrap, no AAA changes."""
from __future__ import annotations

import argparse
import importlib
import ipaddress
import re
import sys
from pathlib import Path

# Reuse the existing strict host-key handling and CLI transport, without
# modifying the validated 2530 bootstrap or the production inventory.
common = importlib.import_module("01_bootstrap_keys")
sys.path.insert(0, str(common.ROOT / "ansible" / "inventory"))
inventory = importlib.import_module("inventory")

class Refused(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def target(selector, *, expected_id=None, expected_ip=None):
    devices = inventory.fetch_devices()
    matches = [d for d in devices
               if selector in (d.get("name"), inventory.get_ip(d))]
    require(len(matches) == 1, "Target missing or ambiguous in active NetBox devices")
    d = matches[0]
    name = str(d.get("name") or "")
    ip = inventory.get_ip(d)
    require(inventory.api_platform(d) == 'aruba_aoscx', "Not an eligible Aruba 6000 AOS-CX device")
    require(ip and sum(inventory.get_ip(x) == ip for x in devices) == 1,
            "Management IPv4 missing or duplicated")
    require(inventory.safe_name(name, 'aruba_aoscx'), "Unexpected NetBox hostname")
    require(expected_id is None or (type(expected_id) is int and d.get("id") == expected_id),
            "NetBox device ID changed")
    require(expected_ip is None or ip == expected_ip, "NetBox management IPv4 changed")
    return name, str(ipaddress.IPv4Address(ip))


def cli_body(output, sent):
    lines = [line.rstrip() for line in common.normalized(output).splitlines()]
    lines = [line for line in lines if line.strip()]
    if lines and (lines[0].strip() == sent or
                  lines[0].strip().endswith("# " + sent)):
        lines.pop(0)
    if lines and common.find_prompt(lines[-1]):
        lines.pop()
    return "\n".join(lines)


def read(ch, cmd):
    return cli_body(common.command(ch, cmd, timeout=20), cmd)


def verify_identity(ch, prompt, name):
    require(prompt == name + "#", "Manager prompt does not match NetBox hostname")
    version = read(ch, "show version")
    require(re.search(r"(?m)^[ \t]*AOS-CX[ \t\r]*$", version),
            "Missing AOS-CX identity in show version")
    require(re.search(r"(?m)^[ \t]*Version[ \t]*:[ \t]*[A-Za-z0-9][A-Za-z0-9._+-]{0,79}[ \t\r]*$", version),
            "Missing or malformed firmware evidence")


def auth_ready(ch):
    status = read(ch, "show ssh authentication-method")
    for label, value in (("publickey", "Enabled"), ("password", "Enabled"),
                         ("two factor", "Disabled")):
        require(re.search(r"(?mi)^\s*SSH " + label +
                          r" authentication\s*:\s*" + value + r"\s*$", status),
                "Unexpected SSH authentication policy")


def config(ch):
    data = read(ch, "show running-config")
    require(data.startswith("Current configuration:") and
            re.search(r"(?m)^!Version AOS-CX [A-Za-z0-9][A-Za-z0-9._+-]{0,79}[ \t\r]*$", data)
            and "\nhostname " in data,
            "Incomplete running configuration")
    return data


def clean(ch):
    return read(ch, "checkpoint diff startup-config running-config").strip() == "No difference in configs."


def key_delta_only(before, after, key):
    """Allow only the one exact new admin key statement (or no RAW change)."""
    if before == after:
        return True
    prefix = "user admin authorized-key " + " ".join(key.split()[:2])
    lines = after.splitlines()
    matches = [i for i, line in enumerate(lines)
               if line == prefix or line.startswith(prefix + " ")]
    if len(matches) != 1:
        return False
    return before.splitlines() == lines[:matches[0]] + lines[matches[0]+1:]


def key_login(ip, name):
    # Paramiko's generic key_filename authentication tries several key
    # classes after RSA rejection; older versions can misread RSA as DSA.
    # Explicitly load RSA and verify it corresponds to the public file.
    key = common.validate_public_key()
    private = common.paramiko.RSAKey.from_private_key_file(str(common.KEY_FILE))
    require(private.get_base64() == key.split()[1],
            "RSA private/public key mismatch")
    client = common.ssh_client()
    try:
        client.connect(ip, username="admin", pkey=private,
                       look_for_keys=False, allow_agent=False,
                       timeout=12, banner_timeout=12, auth_timeout=12)
        ch, prompt = common.open_shell(client)
        verify_identity(ch, prompt, name)
        auth_ready(ch)
    finally:
        client.close()


def run(selector, apply, *, expected_id=None, expected_ip=None):
    require(common.SSH_USER == "admin", "Pilot requires configured SSH user admin")
    name, ip = target(selector, expected_id=expected_id, expected_ip=expected_ip)
    key = common.validate_public_key()
    try:
        key_login(ip, name)
    except common.paramiko.AuthenticationException:
        if not apply:
            print(f"{name}: KEY_REQUIRED")
            return 1
    else:
        print(f"{name}: KEY_OK (no change)")
        return 0

    # Share the existing private rules file and bounded retry policy.
    client = common.connect_password(ip)
    attempted = False
    try:
        ch, prompt = common.open_shell(client)
        verify_identity(ch, prompt, name)
        auth_ready(ch)
        existing = read(ch, "show user admin authorized-key")
        require(existing == "Public key is not installed for user admin.",
                "Existing or unrecognized key list; no key will be replaced")
        require(clean(ch), "Startup differs from running; refusing bootstrap")
        # No configuration changes before this point. Disable pagination
        # only for this session; fail closed if complete RAW is unavailable.
        common.command(ch, "no page")
        before = config(ch)
        require(clean(ch), "Startup changed during initial capture")
        common.command(ch, "configure terminal")
        attempted = True
        common.command(ch, "user admin authorized-key " + " ".join(key.split()[:2]),
                       timeout=20, key_command=True)
        common.command(ch, "end")
        require(common.public_key_visible(read(ch, "show user admin authorized-key"), key),
                "New public key not confirmed")
        key_login(ip, name)  # independent, password-free manager session
        auth_ready(ch)
        after = config(ch)
        require(key_delta_only(before, after, key),
                "Unexpected running-config delta; refusing save")
        if not clean(ch):
            # If the key is stored outside running-config, a dirty status is
            # not attributable to a known key-only RAW change.
            require(before != after, "Unexplained startup difference; refusing save")
            require(config(ch) == after, "Running-config changed before save")
            common.command(ch, "write memory", timeout=30)
        require(clean(ch), "Startup verification failed")
        require(config(ch) == after, "Running-config changed during save")
        print(f"{name}: BOOTSTRAP_OK")
        return 0
    except Exception:
        if attempted:
            print(f"{name}: REVIEW_REQUIRED (key installation may have changed device; password access retained)", file=sys.stderr)
        raise
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device", help="Exact NetBox hostname or IPv4")
    parser.add_argument("--expected-id", type=int)
    parser.add_argument("--expected-ip")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--test", action="store_true")
    modes.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        require((args.expected_id is None) == (args.expected_ip is None),
                "Both pinned identity fields must be supplied together")
        return run(args.device, args.apply, expected_id=args.expected_id, expected_ip=args.expected_ip)
    except Refused as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
    except common.BootstrapError as exc:
        # Common command errors can include CLI command labels; the key
        # import is explicitly masked by key_command=True.
        print(f"BLOCKED: {exc}", file=sys.stderr)
    except Exception as exc:
        print(f"BLOCKED: {type(exc).__name__}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
