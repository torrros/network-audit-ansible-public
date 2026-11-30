#!/usr/bin/env python3
"""C0: bounded, explicit 13th-building Catalyst 2960 LLDP maintenance.

Default is read-only. Apply requires --yes, pinned SSH host keys, verified
device identity and clean startup. Never changes VLANs, AAA or SSH keys.
Uses the existing private Aruba bootstrap credential rules without copying them.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib
import re
import sys
import time
from pathlib import Path

common = importlib.import_module("01_bootstrap_keys")

# Shared scope for C0 and C1.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'netbox-plugin/netbox_l2_topology'))
from platform_registry import CISCO_PILOT

TARGETS = CISCO_PILOT
PROMPT = re.compile(r"(?P<host>(?:\([A-Za-z0-9_.-]+\))?[A-Za-z0-9_.-]+)(?P<mode>\(config\))?(?P<end>[#>])")
ERROR = re.compile(r"(?mi)^\s*%\s*(?:Invalid input|Incomplete command|Ambiguous command|Authorization failed|Permission denied|Error|Unrecognized command)")
DISABLED = re.compile(r"(?mi)^\s*(?:%\s*LLDP is not enabled|Status:\s*(?:INACTIVE|DISABLED|NOT ACTIVE))\s*$")


class Refused(RuntimeError):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def hostname_matches(actual, expected):
    match = re.match(r"^\(([^()]+)\)", actual)
    return (match.group(1) if match else actual.split(".")[0]).casefold() == expected.casefold()


def last_prompt(text):
    lines = common.normalized(text).rstrip().splitlines()
    return PROMPT.fullmatch(lines[-1].strip()) if lines else None


def receive(channel, timeout):
    deadline = time.monotonic() + timeout
    text = ""
    stable = None
    while time.monotonic() < deadline:
        if channel.recv_ready():
            data = channel.recv(65535)
            require(bool(data), "SSH channel closed")
            text += data.decode("utf-8", errors="replace")
            require(len(text) <= 2_000_000 and "\ufffd" not in text, "Invalid or oversized CLI output")
            stable = None
        elif last_prompt(text):
            stable = stable or time.monotonic()
            if time.monotonic() - stable >= .35:
                return common.normalized(text)
        elif channel.closed:
            raise Refused("SSH channel closed")
        time.sleep(.04)
    raise Refused("CLI prompt timeout; no command retry")


class Session:
    def __init__(self, client, expected):
        self.ch = client.invoke_shell(width=240, height=48)
        self.ch.settimeout(2)
        prompt = last_prompt(receive(self.ch, 20))
        require(prompt and prompt["end"] == "#" and not prompt["mode"]
                and hostname_matches(prompt["host"], expected), "Unexpected hostname or privilege")
        self.host = prompt["host"]

    def command(self, cmd, *, mode=False, timeout=35, allow_disabled=False):
        self.ch.sendall(cmd + "\n")
        raw = receive(self.ch, timeout)
        prompt = last_prompt(raw)
        require(prompt and prompt["host"] == self.host and prompt["end"] == "#"
                and bool(prompt["mode"]) == mode, "Unexpected CLI mode")
        lines = raw.rstrip().splitlines()[:-1]
        while lines and not lines[0].strip():
            lines.pop(0)
        require(bool(lines) and lines[0].strip() in
                (cmd, self.host + "#" + cmd, self.host + "(config)#" + cmd),
                "Missing exact CLI command echo")
        body = "\n".join(lines[1:]).strip("\n")
        require(not ERROR.search(body), "CLI rejected command")
        require(not any(line.lstrip().startswith("%") for line in body.splitlines())
                or (allow_disabled and DISABLED.fullmatch(body.strip())), "Unexpected CLI diagnostic")
        return body


def config_body(text, kind):
    """Remove only known IOS headers and formatting separators; preserve commands/order."""
    lines = text.splitlines()
    marker = (r"Current configuration\s*:\s*\d+ bytes" if kind == "running"
              else r"Using \d+ out of \d+ bytes")
    matches = [i for i, line in enumerate(lines) if re.fullmatch(marker, line.strip())]
    require(len(matches) == 1, "Missing configuration header")
    prefix = [x.strip() for x in lines[:matches[0]] if x.strip()]
    require(prefix in ([], ["Building configuration..."]), "Unexpected configuration header")
    body = tuple(line.rstrip() for line in lines[matches[0]+1:]
                 if line.strip() and line.strip() != "!")
    require(bool(body) and body[-1] == "end" and any(x.startswith("hostname ") for x in body),
            "Incomplete configuration")
    return body


def lldp_state(text):
    if re.search(r"(?mi)^\s*Status:\s*ACTIVE\s*$", text):
        return "enabled"
    if DISABLED.search(text):
        return "disabled"
    raise Refused("Unrecognized LLDP state")


def only_lldp_delta(before, after):
    if before.count("lldp run") != 0 or after.count("lldp run") != 1:
        return False
    return tuple(x for x in after if x != "lldp run") == tuple(x for x in before if x != "no lldp run")


def identity(session, ip):
    session.command("terminal length 0")
    privilege = session.command("show privilege")
    require(re.search(r"(?mi)^\s*Current privilege level is 15\s*$", privilege), "Privilege 15 required")
    version = session.command("show version")
    require(re.search(r"(?m)^Cisco IOS Software, C2960 Software\b", version)
            and re.search(r"\bWS-C2960[A-Z0-9-]*\b", version), "Not verified classic Catalyst 2960")
    return version


def capture(session, ip):
    running = config_body(session.command("show running-config"), "running")
    startup = config_body(session.command("show startup-config"), "startup")
    require("hostname " + session.host in running, "Running hostname mismatch")
    require(any(re.fullmatch(r"\s+ip address " + re.escape(ip) + r" \d+\.\d+\.\d+\.\d+", x)
                for x in running), "Management IP not confirmed in running configuration")
    return running, startup


def enable(session, ip, before, startup):
    require(before == startup, "Running/Startup differ")
    require(capture(session, ip) == (before, startup), "Configuration changed during precheck")
    session.command("configure terminal", mode=True)
    session.command("lldp run", mode=True)
    session.command("end")
    require(lldp_state(session.command("show lldp", allow_disabled=True)) == "enabled",
            "LLDP activation not confirmed")
    after, old_startup = capture(session, ip)
    require(old_startup == startup and only_lldp_delta(before, after),
            "Unexpected configuration delta; refusing save")
    require(capture(session, ip) == (after, startup), "Configuration changed before save")
    session.command("write memory", timeout=60)
    require(capture(session, ip) == (after, after), "Post-save Running/Startup mismatch")
    require(lldp_state(session.command("show lldp", allow_disabled=True)) == "enabled",
            "Post-save LLDP not confirmed")


def run_one(ip, *, apply=False):
    client = None
    attempted = False
    try:
        # Same credential file, substitution, order, deduplication and bounded
        # password attempts as the existing bootstrap. No passwords in output.
        client = common.connect_password(ip)
        session = Session(client, TARGETS[ip])
        identity(session, ip)
        state = lldp_state(session.command("show lldp", allow_disabled=True))
        before, startup = capture(session, ip)
        clean = before == startup
        if state == "enabled":
            return "ALREADY_ENABLED", "startup=" + ("clean" if clean else "dirty")
        if not clean:
            return "BLOCKED_DIRTY", "Running/Startup differ; no changes"
        if not apply:
            return "READY_DISABLED", "startup=clean"
        attempted = True
        enable(session, ip, before, startup)
        return "ENABLED_SAVED", "verified Running/Startup and LLDP"
    except Exception as exc:
        # Only fixed, locally generated diagnostics; never SSH exception text.
        reason = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        return ("REVIEW_REQUIRED" if attempted else "BLOCKED"), reason
    finally:
        if client is not None:
            client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ips", nargs="*", choices=None, help="Exact listed IPv4 targets; default all six")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--test", action="store_true")
    modes.add_argument("--apply", action="store_true")
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--workers", type=int, default=3, choices=range(1, 4))
    args = parser.parse_args()
    ips = args.ips or list(TARGETS)
    if len(set(ips)) != len(ips) or any(ip not in TARGETS for ip in ips):
        parser.error("Only distinct 13th-building allowlisted IPs are accepted")
    if args.apply and not args.yes:
        parser.error("--apply requires --yes (explicit enable and save)")
    # Validate private rules before making any connections.
    try:
        for ip in ips:
            common.password_candidates(ip)
    except Exception as exc:
        print("BLOCKED: credential rules unavailable or invalid (" + type(exc).__name__ + ")")
        return 2
    failed = False
    if args.apply:
        # Serial writes. A potentially partial write halts the entire batch.
        for ip in ips:
            status, reason = run_one(ip, apply=True)
            print(f"{ip} {TARGETS[ip]} {status}: {reason}", flush=True)
            failed |= status not in ("ENABLED_SAVED", "ALREADY_ENABLED")
            if status == "REVIEW_REQUIRED":
                print("Batch stopped: investigate this device before continuing.", flush=True)
                break
    else:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            for ip, (status, reason) in zip(ips, pool.map(run_one, ips)):
                print(f"{ip} {TARGETS[ip]} {status}: {reason}", flush=True)
                failed |= status not in ("READY_DISABLED", "ALREADY_ENABLED")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
