# Independent SSH Bootstrap policy

The VLAN controller --apply-mode is no longer used to authorize SSH Bootstrap.
Both independent gates are OFF by default. Enable only during an approved
Aruba SSH authentication maintenance window.

## NetBox server
Merge into the existing docker-compose.override.yml environment for the
netbox service (preserve every existing setting):

    services:
      netbox:
        environment:
          NETBOX_L2_BOOTSTRAP_LIVE: "1"

Rebuild/redeploy the updated plugin and recreate the netbox service.
If using an env_file instead, set the same environment variable there.
A shared Django cache is required for the short-lived worker capability
(60 seconds, refreshed on claim polls). Without a recent enabled poll the
UI and enqueue endpoint refuse Bootstrap Apply. Cache failure denies Apply.

## Automation controller
Keep --apply-mode check. Use --bootstrap-mode live or set the systemd user
service environment variable NETBOX_L2_BOOTSTRAP_MODE=live.
For example, create a separate drop-in:

    [Service]
    Environment=NETBOX_L2_BOOTSTRAP_MODE=live

Reload systemd and restart the controller after ensuring no work is active.
The journal must show SSH Bootstrap mode: live and Execution controller mode:
check. Do not set the VLAN live flags.

Only the new bootstrap_mode field grants permission, with server policy
also required. Legacy mode=live never grants Bootstrap on the new server.
New workers send legacy mode=off for safe mixed-version rollout. A disabled
poll rejects pending Bootstrap Apply jobs; a live poll expires approvals
older than two minutes rather than replaying stale work after an outage.
Running jobs are not cancelled; inspect and complete them before disabling.
This design assumes the existing single controller (local process lock).

Cisco Bootstrap remains read-only. Existing Aruba Bootstrap Apply changes
SSH AAA and may save the entire running configuration: check startup
agreement, manager access and a recovery path before authorizing each device.
Explicit UI confirmation is still required. After completion turn both
Bootstrap gates off, leaving VLAN mode check. No schema migration required.

Offline regression tests:

    python -m unittest discover -s netbox-plugin/tests -p 'test_bootstrap_policy.py' -v
    python -m unittest discover -s netbox-plugin/tests -v
