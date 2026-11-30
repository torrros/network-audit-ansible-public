# Add Devices — v0.10.0

One administrator-only page for the existing discovery, import, SSH bootstrap,
configuration capture and LLDP scripts. No new service, Python environment or
API token is required. The existing collect_worker.py starts one extra slot;
--apply-mode live is required for SSH Bootstrap Apply. Existing token permissions
must also permit ordinary NetBox device/interface/IP inventory writes and L2 sync.
No arbitrary shell commands, user paths or host patterns are accepted.

1. Enter management IPv4s or upload TXT/CSV. Discover; select responding rows.
2. Import Preview, inspect actions/review/conflicts, then confirm Apply.
   Apply recomputes the plan digest before the first write. A partial failure
   requires a new preview. Existing local verified overrides are filtered to
   the selected discovery IPs. The underlying importer is not transactional.
3. Select matching NetBox devices. Test SSH or explicitly confirm Bootstrap.
   Only Aruba 2530 is supported for SSH, configuration capture and LLDP.
   Bootstrap uses its native three-worker pool. The active session auto-refreshes
   and shows bounded per-device progress (no raw debug output).
4. Collect & Parse Configurations submits ordinary CollectionRequest records.
   History derives aggregate progress from their actual states, including old batches.
5. Collect & Sync LLDP captures up to four devices concurrently and synchronizes
   the fresh batch sequentially. It uses exact capture and parser output, may
   create missing interfaces (type=other), never marks links stale or enables
   automation. Only reciprocal evidence within this fresh selection verifies
   links; outside neighbors may remain candidates/unresolved.

Exclusive onboarding jobs block new configuration/VLAN jobs while active;
they cannot be queued when any configuration job or execution lock is active.
This is a deliberately conservative global gate for the existing UI/API queues,
not a lock on independent external CLI tools or manual NetBox editing.
Do not run independent CLI writes while onboarding is active.
Queued requests can be cancelled before a worker claims them. Interrupted
claims remain running for review and retain the automation gate; never replay
an uncertain write. If the worker was stopped mid-operation, inspect the
private reports and actual device state before an administrator clears the
abandoned job through a controlled database operation.
Private evidence/logs are in outputs/onboarding/<job-id>/ on the controller;
do not expose these paths or raw logs to the web. UI shows per-device status
and import reports, not credentials or raw CLI output.

See [CHANGELOG.md](CHANGELOG.md) for the public-source version summary.
Validate the workflow in an isolated lab before deployment.

Deployment: back up existing NetBox PostgreSQL, update the existing plugin
image and apply migrations 0010/0011; update the existing controller checkout,
restart its current collect_worker.py with the same venv, .env and options.
Do not run a second collect worker. No separate NetBox instance needed.
