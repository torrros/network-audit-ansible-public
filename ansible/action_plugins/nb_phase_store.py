"""Store only the existing private phase evidence, on the controller."""
import json
import os
import stat

from ansible.plugins.action import ActionBase


def store(content, directory):
    if isinstance(content, str):
        content = json.loads(content)
    if (not isinstance(content, dict) or not isinstance(content.get('commands'), dict)
            or content.get('platform') not in ('aruba_aoss', 'aruba_aoscx')):
        raise ValueError('Invalid phase evidence')
    if not os.path.isabs(directory):
        raise OSError('Invalid phase directory')
    dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(dirfd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise OSError('Unsafe phase directory')
        fd = os.open('probe.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=dirfd)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(content, stream)
    finally:
        os.close(dirfd)


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        try:
            if set(self._task.args) != {'content'}:
                raise ValueError('Invalid args')
            store(self._task.args['content'], os.environ['NETBOX_L2_PHASE_CAPTURE_DIR'])
            return dict(result, changed=False)
        except Exception:
            return dict(result, failed=True, msg='Private phase evidence store failed')
