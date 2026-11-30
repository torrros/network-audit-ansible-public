"""Opt-in timing callback. Never serialize task arguments, hosts or results."""
import json
import os
from time import monotonic, monotonic_ns
from ansible.plugins.callback import CallbackBase

CALLBACK_VERSION = 2.0
CALLBACK_TYPE = 'aggregate'
CALLBACK_NAME = 'nb_phase_timing'
CALLBACK_NEEDS_ENABLED = True

# Fixed, non-sensitive labels for supported platform playbooks and included tasks.
TASKS = {
    'Require a single literal inventory target': 'target-guard',
    'Require explicit phase authorization': 'authorization',
    'Re-read exact RAW and startup before any operation': 'raw-startup-guard',
    'Guard operation against current RAW': 'hash-assert',
    'Process one approved configuration context at a time': 'include-contexts',
    'Simulate or apply approved CX commands without saving': 'config-module',
    'Require module command order to equal approved sequence': 'command-order-assert',
    'Apply approved CX contexts through persistent CLI': 'config-rpc',
    'Require RPC command order to equal approved sequence': 'command-order-assert',
    'Save only the separately verified running configuration': 'save-and-read-evidence',
    'Profile write memory only': 'write-memory',
    'Require one host and explicit controller parameters': 'target-guard',
    'Read current running configuration and save status': 'raw-startup-guard',
    'Check exact running configuration before any write': 'hash-assert',
    'Simulate or apply exact approved commands': 'config-module',
    'Require module to preserve exact command order': 'command-order-assert',
    'Save only previously verified running configuration': 'save-and-read-evidence',
    'Require startup and running configuration to agree': 'post-hash-startup-assert',
    'Read post-write running configuration and save status': 'read-evidence',
    'Validate post-write capture': 'post-hash-startup-assert',
    'Read live VLAN and interface evidence': 'read-evidence',
    'Require complete live evidence': 'capture-assert',
    'Require complete save capture': 'capture-assert',
    'Select fresh post-operation evidence': 'select-evidence',
    'Read live CX evidence': 'read-evidence',
    'Require complete capture': 'capture-assert',
    'Require check and save to preserve exact running RAW': 'post-hash-startup-assert',
    'Store private probe on controller': 'store-capture',
    'Store private minimal save proof': 'store-capture',
    'Store only failing task name': 'diagnostic',
    'Stop after failed phase': 'stop',
}


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = CALLBACK_VERSION
    CALLBACK_TYPE = CALLBACK_TYPE
    CALLBACK_NAME = CALLBACK_NAME
    CALLBACK_NEEDS_ENABLED = CALLBACK_NEEDS_ENABLED

    def __init__(self):
        super().__init__()
        self.pending = None
        self.rows = []
        self.save_write_count = 0
        self.save_read_count = 0
        self.save_read_started = None
        self.save_read_task = None
        self.save_read_proven = None

    def v2_playbook_on_task_start(self, task, is_conditional):
        self._finish()
        name = task.get_name().strip()
        self.pending = (TASKS.get(name, 'other-task'), monotonic())
        if (os.environ.get('NETBOX_L2_SAVE_CAPTURE_STAMP_FILE')
                and name in ('Read post-write running configuration and save status',
                             'Read live CX evidence')):
            # Timestamp before dispatch, not after receipt of the response.
            self.save_read_task = task._uuid
            self.save_read_started = monotonic_ns()

    def v2_runner_on_ok(self, result):
        if not os.environ.get('NETBOX_L2_SAVE_CAPTURE_STAMP_FILE'):
            return
        task = result._task
        name = task.get_name().strip()
        if name == 'Profile write memory only':
            self.save_write_count += 1
        if (name in ('Read post-write running configuration and save status',
                     'Read live CX evidence') and task._uuid == self.save_read_task):
            self.save_read_count += 1
            if self.save_write_count == 1:
                self.save_read_proven = self.save_read_started

    def _finish(self):
        if self.pending:
            label, started = self.pending
            self.rows.append({'task': label, 'seconds': round(max(0, monotonic()-started), 4)})
            self.pending = None

    def v2_playbook_on_stats(self, stats):
        self._finish()
        stamp_path = os.environ.get('NETBOX_L2_SAVE_CAPTURE_STAMP_FILE')
        if (stamp_path and self.save_write_count == 1 and self.save_read_count == 1
                and type(self.save_read_proven) is int):
            try:
                fd = os.open(stamp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                    json.dump(self.save_read_proven, stream)
            except OSError:
                pass
        path = os.environ.get('NETBOX_L2_TIMING_FILE')
        if not path:
            return
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                json.dump(self.rows, stream)
        except OSError:
            # Profiling is optional and must not change the execution outcome.
            pass
