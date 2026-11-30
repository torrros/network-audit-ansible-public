"""Independent, fail-closed SSH Bootstrap policy; no VLAN mode dependency."""
import os

CACHE_KEY = 'l2-topology:ssh-bootstrap-live:v1'
HEARTBEAT_SECONDS = 60


def server_enabled():
    return os.environ.get('NETBOX_L2_BOOTSTRAP_LIVE') == '1'


def claim_live(data, enabled):
    # Never use the legacy 'mode' field (formerly the VLAN apply mode).
    return enabled is True and data.get('bootstrap_mode') == 'live'


def publish_mode(cache, live):
    """A disabled poll clears the capability; cache failure denies writes."""
    try:
        if live:
            cache.set(CACHE_KEY, True, timeout=HEARTBEAT_SECONDS)
            return cache.get(CACHE_KEY) is True
        cache.delete(CACHE_KEY)
    except Exception:
        pass
    return False


def controller_ready(cache):
    try:
        return cache.get(CACHE_KEY) is True
    except Exception:
        return False
