#!/usr/bin/env python3
"""Offline Aruba LLDP/CDP observation parser, no network writes."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from parsers.aruba_lldp import parse_lldp_snapshot


def known_inventory(normalized_dir: Path) -> tuple[list[dict[str, str]], dict[str, dict]]:
    """Index the most recently written normalized config per device."""
    latest: dict[str, Path] = {}
    for path in normalized_dir.glob('*/*.json'):
        if path.parent.name not in latest or path.name > latest[path.parent.name].name:
            latest[path.parent.name] = path
    devices = []
    local_configs = {}
    for path in latest.values():
        try:
            doc = json.loads(path.read_text(encoding='utf-8'))
            ident = doc.get('identity', {})
            local_configs[path.parent.name] = doc
            if ident.get('management_ip'):
                devices.append({'name': ident.get('inventory_name') or path.parent.name,
                                'management_ip': ident['management_ip']})
            if ident.get('hostname') and ident.get('hostname') != ident.get('inventory_name'):
                devices.append({'name': ident['hostname'], 'management_ip': ident.get('management_ip')})
        except (OSError, ValueError):
            continue
    return devices, local_configs


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('paths', nargs='*', type=Path)
    p.add_argument('--raw-dir', type=Path, default=Path('outputs/topology/raw'))
    p.add_argument('--out-dir', type=Path, default=Path('outputs/topology/observations'))
    p.add_argument('--normalized-dir', type=Path, default=Path('outputs/configs/normalized'))
    p.add_argument('--latest-only', action='store_true')
    p.add_argument('--yaml', action='store_true')
    args = p.parse_args()
    snapshots = args.paths or sorted(args.raw_dir.glob('*/*.json'))
    if args.latest_only and not args.paths:
        latest = {}
        for path in snapshots:
            latest[path.parent.name] = max(path, latest.get(path.parent.name, path))
        snapshots = sorted(latest.values())
    if not snapshots:
        p.error('No LLDP snapshots; run 03_collect_lldp.yml first')
    if args.yaml:
        try:
            import yaml
        except ImportError:
            p.error('Install pyyaml for --yaml')
    known, local_configs = known_inventory(args.normalized_dir)
    failures = 0
    for path in snapshots:
        try:
            cfg = local_configs.get(path.parent.name, {})
            doc = parse_lldp_snapshot(json.loads(path.read_text(encoding='utf-8')),
                                      known_devices=known, local_interfaces=cfg.get('interfaces'),
                                      local_config_collected_utc=cfg.get('metadata', {}).get('collected_utc'))
            dst = args.out_dir / path.parent.name
            dst.mkdir(parents=True, exist_ok=True, mode=0o700)
            out = dst / path.name
            out.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            out.chmod(0o600)
            if args.yaml:
                out.with_suffix('.yml').write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding='utf-8')
                out.with_suffix('.yml').chmod(0o600)
            s = doc['stats']
            print(f"OK {path.parent.name}: summary={s['summary_rows']} detailed={s['detail_rows']} "
                  f"candidates={s['candidates']} excluded={s['excluded']} review={s['review']}")
        except Exception as exc:
            print(f'ERROR {path}: {exc}', file=sys.stderr)
            failures += 1
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
