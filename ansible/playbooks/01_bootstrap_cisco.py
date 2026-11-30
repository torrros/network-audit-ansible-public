#!/usr/bin/env python3
"""Cisco bootstrap capability and access audit, first stage (no device writes).

Six verified building-13 Catalyst 2960 addresses only. Reuses the existing
explicitly configured credentials and pinned host keys. Tests the existing local RSA key
without installing it or changing SSH authentication. No credentials or RAW
configuration are printed or stored. Does not register devices in NetBox.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib
import re
import sys

lldp = importlib.import_module("01_cisco_lldp")
common = lldp.common
TARGETS = lldp.TARGETS


def diagnostic(exc):
    """Categorize failures without exposing exception text from SSH."""
    p = common.paramiko
    if isinstance(exc, lldp.Refused):
        return str(exc)
    if isinstance(exc, p.BadHostKeyException):
        return "HOST_KEY_MISMATCH"
    if isinstance(exc, p.AuthenticationException):
        return "AUTH_FAILED"
    if isinstance(exc, common.BootstrapError):
        return "BOOTSTRAP_CREDENTIALS_OR_AUTH_FAILED"
    if isinstance(exc, (TimeoutError,)):
        return "SSH_TIMEOUT"
    if isinstance(exc, p.SSHException):
        message = str(exc).lower()
        if "not found in known_hosts" in message:
            return "HOST_KEY_UNKNOWN"
        if any(s in message for s in ("incompatible", "no acceptable", "no matching")):
            return "SSH_ALGORITHM_MISMATCH"
        return "SSH_ERROR"
    return type(exc).__name__


def parse_version(text):
    match = re.search(r"(?m)^Cisco IOS Software, C2960 Software \(([^()\r\n]+)\), Version ([^,\s]+),", text)
    model = re.search(r"(?m)^\s*Model number\s*:\s*(WS-C2960[A-Z0-9-]*)\s*$", text)
    if model is None:
        model = re.search(r"(?mi)^cisco (WS-C2960[A-Z0-9-]*)\s+\(", text)
    lldp.require(match and model, "Incomplete IOS identity")
    return {"model": model.group(1).upper(), "ios": match.group(2), "image": match.group(1)}


def parse_ssh(text):
    match = re.search(r"(?mi)^\s*SSH Enabled\s*-\s*version\s+(\d+\.\d+)\s*$", text)
    lldp.require(match and match.group(1) in ("2.0", "1.99"), "SSHv2 readiness not confirmed")
    methods = re.search(r"(?mi)^\s*Authentication methods\s*:\s*([a-z0-9_, -]+)\s*$", text)
    advertised = None if methods is None else {
        x for x in re.split(r"[,\s]+", methods.group(1).lower()) if x}
    return match.group(1), advertised


def key_chain_present(config):
    return any(line == "ip ssh pubkey-chain" for line in config)


def configured_rsa():
    if not common.KEY_FILE.is_file() or not common.KEY_FILE.with_name(common.KEY_FILE.name+".pub").is_file():
        return None
    public = common.validate_public_key()
    key = common.paramiko.RSAKey.from_private_key_file(str(common.KEY_FILE))
    lldp.require(key.get_base64() == public.split()[1], "Local RSA key pair mismatch")
    return key


def key_login(ip, expected, key, *, password_identity):
    """Single independent key-only login; never falls back to passwords."""
    if key is None:
        return "LOCAL_KEY_MISSING"
    p = common.paramiko
    client = common.ssh_client()
    try:
        client.connect(ip, username=common.SSH_USER, pkey=key,
                       look_for_keys=False, allow_agent=False,
                       timeout=12, banner_timeout=12, auth_timeout=12)
        session = lldp.Session(client, expected)
        version = parse_version(lldp.identity(session, ip))
        before, _ = lldp.capture(session, ip)
        lldp.require(session.host == password_identity[0]
                     and version == password_identity[1]
                     and before == password_identity[2], "Key session identity or RAW mismatch")
        return "KEY_OK"
    except p.BadAuthenticationType as exc:
        methods = getattr(exc, "allowed_types", None)
        return ("PUBLICKEY_NOT_OFFERED" if isinstance(methods, (list, tuple))
                and methods and "publickey" not in methods else "KEY_NOT_ACCEPTED")
    except p.AuthenticationException:
        return "KEY_NOT_ACCEPTED"
    finally:
        client.close()


def run_one(ip, key, *, expected_model=None):
    client = None
    try:
        client = common.connect_password(ip)
        session = lldp.Session(client, TARGETS[ip])
        info = parse_version(lldp.identity(session, ip))
        if expected_model is not None:
            lldp.require(info['model'] == expected_model.upper(), 'NetBox model mismatch')
        ssh, methods = parse_ssh(session.command("show ip ssh"))
        before, startup = lldp.capture(session, ip)
        clean = before == startup
        chain = key_chain_present(before)
        identity = (session.host, info, before)
        # Close the password session first; many legacy switches have very
        # few VTY lines. No config commands or saves have been sent.
        client.close()
        client = None
        status = key_login(ip, TARGETS[ip], key, password_identity=identity)
        # A rejected key alone is not proof that the CLI lacks pubkey-chain.
        if status == "KEY_OK":
            capability = "KEY_LOGIN_VERIFIED"
        elif status == "PUBLICKEY_NOT_OFFERED" or (methods is not None and "publickey" not in methods):
            capability = "PUBLICKEY_NOT_ADVERTISED"
        elif chain:
            capability = "PUBKEY_CHAIN_PRESENT"
        else:
            capability = "UNCONFIRMED"
        result = "KEY_OK" if status == "KEY_OK" else "PASSWORD_READY"
        return result, (
            f"model={info['model']} ios={info['ios']} ssh={ssh} "
            f"startup={'clean' if clean else 'dirty'} "
            f"key={status} capability={capability} "
            f"pubkey_chain={'present' if chain else 'not_seen'}"
        )
    except Exception as exc:
        return "BLOCKED", diagnostic(exc)
    finally:
        if client is not None:
            client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ips", nargs="*", help="Exact listed IPv4 targets; default all six")
    parser.add_argument("--test", action="store_true", help="Read-only access audit (default)")
    parser.add_argument("--expected-model", help="Exact NetBox PID; requires one explicit IP")
    parser.add_argument("--workers", type=int, default=3, choices=range(1, 4))
    args = parser.parse_args()
    if args.expected_model is not None and (len(args.ips) != 1 or not re.fullmatch(r"WS-C2960(?:-[A-Z0-9]+)+", args.expected_model, re.I)):
        parser.error("Expected model requires a single explicit IP and exact Catalyst PID")
    ips = args.ips or list(TARGETS)
    if len(set(ips)) != len(ips) or any(ip not in TARGETS for ip in ips):
        parser.error("Only distinct verified building-13 Cisco IPv4 targets are accepted")
    try:
        for ip in ips:
            common.password_candidates(ip)
        key = configured_rsa()
    except Exception as exc:
        print("BLOCKED: " + diagnostic(exc))
        return 2
    failed = False
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for ip, (status, reason) in zip(ips, pool.map(lambda ip: run_one(ip, key, expected_model=args.expected_model), ips)):
            print(f"{ip} {TARGETS[ip]} {status}: {reason}", flush=True)
            failed |= status == "BLOCKED"
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
