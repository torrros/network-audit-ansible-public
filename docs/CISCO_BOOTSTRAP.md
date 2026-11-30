# Cisco SSH bootstrap

Cisco devices must be explicitly approved through local
configuration before automation is enabled.

Required configuration:
- NETBOX_URL
- NETBOX_TOKEN
- ANSIBLE_SSH_USER
- ANSIBLE_SSH_KEY
- CISCO_PILOT_JSON

Optional password authentication uses NETWORK_DEVICE_PASSWORD.

No production inventory or credentials are included.
Unknown SSH host keys must be verified before use.
