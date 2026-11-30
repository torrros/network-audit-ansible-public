"""F6: per-execution inventory pin and opt-in isolated persistent sockets."""
import contextvars
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager

CURRENT = contextvars.ContextVar('netbox_execution_context', default=None)
CORE_VERSION = '2.17.14'


class ExecutionContext:
    def __init__(self, *, cache, sessions):
        self.cache = cache
        self.sessions = sessions
        self.lock = threading.Lock()
        self.inventory = None
        self.directory = None
        self.devices = {}
        self.observations = []
        self.last_used = {}
        self.disabled = False

    def load(self, loader):
        if not self.cache or self.disabled:
            return loader()
        with self.lock:
            if self.inventory is None:
                self.inventory = loader()
            return copy.deepcopy(self.inventory)

    def environment(self, env, root, row, static):
        if not self.sessions or self.disabled:
            return env
        from ansible.release import __version__
        if __version__ != CORE_VERSION:
            raise ValueError('Unsupported Ansible core for scoped SSH')
        bridge = root/'ansible/connection_bridge/ansible-connection'
        real = shutil.which('ansible-connection')
        if not real or not bridge.is_file() or Path(real).resolve() == bridge.resolve():
            raise ValueError('Connection helper unavailable')
        # Same single-target static inventory for all phases. No secrets logged.
        fingerprint = hashlib.sha256(json.dumps(static, sort_keys=True).encode()).hexdigest()
        with self.lock:
            if self.directory is None:
                self.directory = tempfile.TemporaryDirectory(prefix='nbctx-', dir='/tmp')
            pk = row['id']
            if type(pk) is not int or pk <= 0:
                raise ValueError('Invalid device identity')
            if pk not in self.devices:
                folder = Path(self.directory.name)/str(pk)
                folder.mkdir(mode=0o700)
                self.devices[pk] = (fingerprint, folder)
            prior, folder = self.devices[pk]
            if prior != fingerprint:
                raise ValueError('Scoped inventory changed')
        result = dict(env)
        result.update(ANSIBLE_CONNECTION_PATH=str(bridge.parent),
                      ANSIBLE_PERSISTENT_CONTROL_PATH_DIR=str(folder),
                      ANSIBLE_PERSISTENT_CONNECT_TIMEOUT='120',
                      ANSIBLE_PERSISTENT_LOG_MESSAGES='False',
                      ANSIBLE_PERSISTENT_BUFFER_READ_TIMEOUT='0.1',
                      ANSIBLE_NETWORK_CLI_SSH_TYPE='paramiko',
                      NETBOX_L2_SESSION_NAMESPACE=str(os.getpid()),
                      NETBOX_L2_REAL_CONNECTION=str(Path(real).resolve()),
                      NETBOX_L2_SESSION_DIRECTORY=str(folder))
        return result

    def close(self):
        if self.directory is None:
            return
        try:
            # Bound cleanup; never send device commands or retry writes.
            paths = [str(p) for _, folder in self.devices.values()
                     for p in folder.iterdir() if stat.S_ISSOCK(p.lstat().st_mode)]
            if paths:
                code = ("import sys\nfrom ansible.module_utils.connection import Connection\n"
                        "for path in sys.argv[1:]:\n"
                        " try: Connection(path).reset()\n"
                        " except Exception: pass\n")
                try:
                    subprocess.run([sys.executable, '-c', code, *paths], timeout=8,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   check=False)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        finally:
            # Detached helpers also have a finite 120s idle timeout.
            self.directory.cleanup()


@contextmanager
def execution_scope(*, cache=None, sessions=None):
    if cache is None:
        cache = os.environ.get('NETBOX_L2_CACHE_INVENTORY') == '1'
    if sessions is None:
        sessions = os.environ.get('NETBOX_L2_REUSE_SSH') == '1'
    if not cache and not sessions:
        yield None
        return
    # Sessions imply inventory pinning. Scope never spans executions.
    context = ExecutionContext(cache=cache or sessions, sessions=sessions)
    token = CURRENT.set(context)
    try:
        yield context
    finally:
        CURRENT.reset(token)
        context.close()


def load_inventory(loader):
    context = CURRENT.get()
    return context.load(loader) if context is not None else loader()


def validate_fresh_identity(device, row, platform):
    # Cache only inventory enumeration, never the fresh per-phase device API read.
    context = CURRENT.get()
    if context is None or context.disabled:
        return
    from platform_registry import api_platform
    info = row['inventory']
    status = device.get('status')
    if isinstance(status, dict):
        status = status.get('value')
    if (device.get('id') != row['id'] or status != 'active'
            or api_platform(device) != platform
            or (device.get('device_type') or {}).get('model') != info['model']):
        raise ValueError('Fresh device identity mismatch')


def phase_environment(env, root, row, static, *, eligible):
    context = CURRENT.get()
    if context is None or not eligible:
        return env
    return context.environment(env, root, row, static)


def fingerprint(directory):
    result = set()
    for path in Path(directory).iterdir():
        try:
            info = path.lstat()
            if stat.S_ISSOCK(info.st_mode):
                result.add((path.name, info.st_dev, info.st_ino))
        except FileNotFoundError:
            pass
    return result


def run_scoped(runner, args, *, timeout, env):
    context = CURRENT.get()
    folder = env.get('NETBOX_L2_SESSION_DIRECTORY')
    if context is None or not folder or context.disabled:
        return runner(args, timeout=timeout, env=env)
    before = fingerprint(folder)
    with tempfile.TemporaryDirectory(prefix='nbtrace-', dir='/tmp') as trace:
        trace_file = Path(trace)/'socket.jsonl'
        try:
            result = runner(args, timeout=timeout,
                            env=dict(env, NETBOX_L2_SOCKET_TRACE_FILE=str(trace_file)))
        except Exception:
            disable_reuse()
            raise
        used = set()
        try:
            if trace_file.is_file():
                for line in trace_file.read_text(encoding='utf-8').splitlines():
                    value = json.loads(line)
                    if (isinstance(value, list) and len(value) == 3
                            and isinstance(value[0], str)
                            and all(type(v) is int for v in value[1:])):
                        used.add(tuple(value))
        except (OSError, ValueError):
            used.clear()
    after = fingerprint(folder)
    with context.lock:
        prior = context.last_used.get(folder, set())
        confirmed = prior & before & after & used
        reused = bool(confirmed)
        context.last_used[folder] = used & after
        context.observations.append(reused)
    # Counts only: never emit socket paths, inode values, credentials or CLI.
    print('F6 scoped socket: '+('reused' if reused else 'new or unconfirmed')
          +f' (before={len(before)} after={len(after)} retained={len(before & after)}'
          +f' used={len(used)} confirmed={len(confirmed)})', flush=True)
    return result


def disable_reuse():
    context = CURRENT.get()
    if context is not None:
        with context.lock:
            context.disabled = True
