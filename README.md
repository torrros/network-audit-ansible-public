# Network Audit Ansible

An experimental multi-vendor network configuration audit and management project
using Ansible, Python and NetBox.

## Scope

- Aruba AOS-Switch and AOS-CX: configuration and LLDP collection,
  normalization, topology analysis and platform-dependent VLAN planning.
- Cisco IOS: limited, explicitly approved audit and onboarding operations.
- D-Link: discovery and identification; automated configuration is not claimed.
- NetBox plugin: configuration snapshots, topology, prechecks, execution tracking
  and platform-dependent rollback.

## Local configuration

Copy `.env.example` to `.env` outside version control and set file permissions to
0600. Configure verified HTTPS, trusted SSH host keys, dedicated API credentials,
and explicitly approved device addresses. Export the required environment
variables before starting controller processes or CLI scripts; configure the same
non-secret scope variables for the NetBox service and its workers as applicable.
Do not export controller passwords or SSH private keys to the NetBox web service.

`MANAGEMENT_NETWORKS_JSON` maps VLAN IDs to IPv4 prefixes;
`DEVICE_LOCATIONS_JSON` maps device names to explicit `site`, `site_name`,
`location` and `location_name` strings. `CISCO_PILOT_JSON` maps approved IPv4
addresses to exact device names. All are empty by default. Use disjoint prefixes.
SNMPv2c is unencrypted on the network; use only in an authorized management
environment. Raw configuration snapshots and logs may contain secrets.

No production inventory, credentials or topology are intended to be distributed.
The code is a research prototype, not a production-ready security product.
Validate supported operations and recovery in an isolated lab. Do not enable
write operations without explicit approval and out-of-band recovery access.

## Offline tests

Use a clean Python environment with the controller dependencies (including
Paramiko, python-dotenv, PyYAML and Jinja2). The NetBox plugin requires a
compatible NetBox 4.6 environment (Python >=3.12 per its package metadata).
Run regression tests without production credentials and with network access
disabled.

    python3 -m unittest discover -s netbox-plugin/tests
    node netbox-plugin/tests/test_map_routes.js

See `netbox-plugin/` and `docs/` for scope and operational limitations.
