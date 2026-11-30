#!/usr/bin/env python3
"""Parse ArubaOS-Switch raw snapshots into normalized JSON/YAML (offline)."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from parsers.config_dispatch import parse_snapshot


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("paths", nargs="*", type=Path, help="Raw snapshot JSON files; otherwise scan --raw-dir")
    p.add_argument("--raw-dir", type=Path, default=Path("outputs/configs/raw"))
    p.add_argument("--out-dir", type=Path, default=Path("outputs/configs/normalized"))
    p.add_argument("--latest-only", action="store_true", help="Only newest snapshot per device")
    p.add_argument("--yaml", action="store_true", help="Also export YAML (requires PyYAML)")
    args = p.parse_args()
    files = args.paths or sorted(args.raw_dir.glob("*/*.json"))
    if args.latest_only and not args.paths:
        grouped = {}
        for path in files:
            grouped[path.parent.name] = max(path, grouped.get(path.parent.name, path))
        files = sorted(grouped.values())
    if not files:
        p.error("No snapshots found")
    if args.yaml:
        try: import yaml
        except ImportError:
            p.error("Install pyyaml for --yaml")
    failed = 0
    for path in files:
        try:
            obj = parse_snapshot(path)
            target_dir = args.out_dir / path.parent.name
            target_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            out = target_dir / path.name
            out.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            out.chmod(0o600)
            if args.yaml:
                ypath = out.with_suffix(".yml")
                ypath.write_text(yaml.safe_dump(obj, allow_unicode=True, sort_keys=False), encoding="utf-8")
                ypath.chmod(0o600)
            print(f"OK {path.parent.name}: VLAN={len(obj['vlans'])} ports={len(obj['interfaces'])} "
                  f"unparsed={len(obj['unparsed'])} warnings={len(obj['warnings'])}")
        except Exception as exc:
            failed += 1
            print(f"ERROR {path}: {exc}", file=sys.stderr)
    return 1 if failed else 0

if __name__ == "__main__":
    raise SystemExit(main())
