"""Select a parser by explicit raw snapshot platform."""
import json
from . import aruba_aoss, aruba_aoscx, cisco_ios


def parse_snapshot(path):
    platform = json.loads(path.read_text(encoding='utf-8')).get('platform')
    if platform == 'aruba_aoss':
        return aruba_aoss.parse_snapshot(path)
    if platform == 'aruba_aoscx':
        return aruba_aoscx.parse_snapshot(path)
    if platform == 'cisco_ios':
        return cisco_ios.parse_snapshot(path)
    raise ValueError('Unsupported raw snapshot platform')
