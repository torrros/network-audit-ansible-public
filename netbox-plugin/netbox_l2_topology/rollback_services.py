"""Strict rollback provenance and independent execution result evidence."""
from django.db import transaction
from django.utils.dateparse import parse_datetime
from dcim.models import Device

from .models import ConfigSnapshot, ExecutionRun
from .planner.execution import (
    require, validate_payload, rollback_plan, restoration_target, verify_restored,
    verify_membership, verify_outside_vlan, completion_allowed,
)
from .planner.precheck import raw_hash
from .planner.validation import snapshot_errors


def original_plan(source):
    require(source.mode == 'live' and source.rollback_of_id is None
            and source.status == 'succeeded' and source.finished_at is not None,
            'config-changed')
    plan = validate_payload(source.plan.payload, source.plan.digest, allow_cx_check=True)
    require(completion_allowed(plan, source.events, 'live'), 'config-changed')
    return plan


def intact_backups(run, plan):
    rows = {row['id']: row for row in plan['devices']}
    backups = {b.device_id: b for b in run.precheck.backups.all()}
    require(run.precheck.status == 'passed' and set(backups) == set(rows),
            'config-changed')
    for device, b in backups.items():
        row = rows[device]
        require(not b.error and b.captured_at is not None and bool(b.raw_config)
                and b.expected_hash == b.source_hash == row['source_hash']
                and raw_hash(b.raw_config) == b.source_hash, 'config-changed')
        require(not snapshot_errors(row['inventory'], {
            'normalized': b.normalized, 'platform': b.platform,
            'parser_schema': b.parser_schema, 'source_hash': b.source_hash,
            'raw_available': True,
        }, preview=True), 'identity-mismatch')
    return backups


def source_hashes(source):
    plan = original_plan(source)
    state = source.post_state
    require(isinstance(state, dict)
            and set(state) == {str(r['id']) for r in plan['devices']}, 'config-changed')
    return {key: entry['sha256'] for key, entry in state.items()}


def rollback_spec(source):
    """Return only validated hashes and the original normalized restoration target."""
    plan = original_plan(source)
    hashes = source_hashes(source)
    rollback_plan(source.plan.payload, source.plan.digest, hashes, allow_cx=True)
    backups = intact_backups(source, plan)
    return {
        'source_execution': source.pk,
        'post_hashes': hashes,
        'restore': {
            str(device): restoration_target(b.raw_config, b.normalized)
            for device, b in backups.items()
        },
    }


def effective_plan(run):
    if run.rollback_of_id is None:
        return validate_payload(run.plan.payload, run.plan.digest, allow_cx_check=True)
    source = run.rollback_of
    require(source.plan_id == run.plan_id, 'config-changed')
    return rollback_plan(run.plan.payload, run.plan.digest, source_hashes(source), allow_cx=True)


def record_post_state(run, captures, *, legacy=False):
    """Pin exact verified result hashes, independent of rotating ConfigSnapshot rows.

    Caller holds the execution row lock. For new executions, captures are the exact
    snapshot IDs and RAW hashes acknowledged by the ingest API in this execution.
    Legacy import additionally requires the original snapshot creation timestamp
    to fall between execution start and the corresponding sync-ok event.
    """
    plan = effective_plan(run)
    rows = {str(row['id']): row for row in plan['devices']}
    require(run.started_at is not None and not run.post_state
            and isinstance(captures, dict) and set(captures) == set(rows),
            'config-changed')
    require(completion_allowed(plan, run.events, 'live'), 'config-changed')
    backups = intact_backups(run, plan)
    restore = rollback_spec(run.rollback_of)['restore'] if run.rollback_of_id else None
    list(Device.objects.select_for_update().filter(pk__in=[r['id'] for r in rows.values()]).order_by('pk'))
    state = {}
    for key, row in rows.items():
        entry = captures[key]
        require(isinstance(entry, dict) and type(entry.get('snapshot_id')) is int,
                'config-changed')
        snap = ConfigSnapshot.objects.filter(pk=entry['snapshot_id'], device_id=row['id']).first()
        require(snap is not None and bool(snap.raw_config)
                and snap.source_hash == entry.get('sha256')
                and raw_hash(snap.raw_config) == snap.source_hash, 'config-changed')
        sync = [e for e in run.events if e.get('code') == 'sync-ok'
                and e.get('device') == row['id'] and e.get('stage') == 'syncing']
        require(len(sync) == 1, 'config-changed')
        stamp = parse_datetime(sync[0]['at'])
        require(stamp is not None
                and run.started_at.replace(microsecond=0) <= snap.collected_at <= stamp,
                'config-changed')
        if legacy:
            require(run.finished_at is not None
                    and run.started_at <= snap.created <= stamp <= run.finished_at,
                    'config-changed')
        else:
            latest = ConfigSnapshot.objects.filter(device_id=row['id']).order_by('-collected_at', '-pk').first()
            require(latest is not None and latest.pk == snap.pk, 'config-changed')
        require(not snapshot_errors(row['inventory'], {
            'normalized': snap.normalized, 'platform': snap.platform,
            'parser_schema': snap.parser_schema, 'source_hash': snap.source_hash,
            'raw_available': True,
        }, preview=True), 'identity-mismatch')
        before = backups[row['id']]
        if restore is None:
            if snap.platform == 'aruba_aoscx':
                from .planner import cx_execution
                cx_execution.verify_membership(before.normalized, snap.normalized, row, plan['vlan'])
                cx_execution.verify_raw_delta(before.raw_config, snap.raw_config, row, plan['vlan'])
            else:
                verify_membership(before.normalized, snap.normalized, row, plan['vlan'])
                verify_outside_vlan(before.raw_config, snap.raw_config, before.normalized, snap.normalized)
        else:
            verify_restored(snap.raw_config, snap.normalized, restore[key])
        state[key] = {
            'snapshot_id': snap.pk, 'sha256': snap.source_hash,
            'collected_at': snap.collected_at.isoformat(),
            'origin': 'legacy-explicit' if legacy else 'controller-sync',
        }
    run.post_state = state
    run.save(update_fields=['post_state'])
    return state


@transaction.atomic
def pin_legacy_success(execution_id, snapshots):
    """Administrator-only shell helper: explicit snapshot ID -> inspected SHA256.

    No auto-selection, no CLI, no changes to historical status or event records.
    """
    run = ExecutionRun.objects.select_for_update().get(pk=execution_id)
    original_plan(run)
    require(isinstance(snapshots, dict) and bool(snapshots), 'config-changed')
    captures = {}
    for pk, sha in snapshots.items():
        require(type(pk) is int, 'config-changed')
        snap = ConfigSnapshot.objects.get(pk=pk)
        key = str(snap.device_id)
        require(key not in captures, 'config-changed')
        captures[key] = {'snapshot_id': pk, 'sha256': sha}
    return record_post_state(run, captures, legacy=True)
