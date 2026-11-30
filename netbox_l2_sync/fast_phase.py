"""Local subprocess environment for opt-in phased read actions."""
def action_environment(env, root, directory):
    result = dict(env)
    result.update(
        ANSIBLE_ACTION_PLUGINS=str(root/'ansible/action_plugins'),
        NETBOX_L2_PHASE_CAPTURE_DIR=str(directory),
        ANSIBLE_PERSISTENT_LOG_MESSAGES='False',
        ANSIBLE_PERSISTENT_BUFFER_READ_TIMEOUT='0.1',
    )
    return result
