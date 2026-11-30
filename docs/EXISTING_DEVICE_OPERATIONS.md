# Existing device operations

Add Devices now exposes a filtered inventory of eligible active NetBox
devices in the configured management subnets. Search by name, IP,
model or site; filter by platform. Select devices explicitly (up to 200).
The server resolves the selected IDs against current NetBox records.
No discovery/import is needed, and no synthetic discovery job is created.
Existing-device operations create a normal onboarding session containing
the selected management addresses and reuse the existing queue/guards.
Discovery/import remain available for new devices.

Duplicate names or IPs and unsupported identities are excluded from this
inventory. Cisco remains restricted to explicitly approved IP/name pairs.
Bootstrap Apply and LLDP Sync still require explicit confirmation and
all existing backend policy checks. The UI enables only operations common
to all selected devices. No new device configuration permissions are added.

While a session is active, GET polling replaces the page content in place,
without navigation, preserving scroll, checkbox state and expanded results.
It stops when the session completes, skips hidden tabs, and never replays
POST. A failed poll retains the last rendered state.

Deploy the plugin; no model migration or controller change is required.
Run the offline unit suite and Django manage.py check before restarting.
Manually verify the existing-device flow and scrolling in the browser.
