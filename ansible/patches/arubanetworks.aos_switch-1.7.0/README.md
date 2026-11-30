# Aruba AOS-Switch CLI context compatibility patch

## Problem

The original Aruba AOS-Switch collection may confuse
manager prompts containing parentheses with configuration
mode prompts, causing execution timeouts.

## Tested environment

- Ansible Core 2.17.14
- arubanetworks.aos_switch 1.7.0
- ansible.netcommon 6.1.3
- Paramiko 2.8.1
- Python 3.10.12

## Installation

Run install.sh as the Ansible controller user.

The original collection remains unchanged. The patched
collection is installed under ~/.ansible/patched-collections.

For the controller environment, configure:

ANSIBLE_COLLECTIONS_PATH=$HOME/.ansible/patched-collections:$HOME/.ansible/collections:/usr/share/ansible/collections

For systemd, use absolute paths in the service environment
override.

## Validation

Run collection, LLDP, check mode and CLI context recovery tests in a
dedicated laboratory. This repository excludes production measurements and
device identities. Verify compatibility with the installed collection before use.
