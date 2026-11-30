"""Atomic ingestion: latest collection wins; retain three sequential revisions."""
from django.db import transaction
from dcim.models import Device

from .models import ConfigSnapshot

RETAIN = 3


def revision_action(current, incoming_at, incoming_hash):
    if current is None:
        return 'create'
    if incoming_at < current.collected_at:
        return 'stale'
    if incoming_at == current.collected_at and incoming_hash != current.source_hash:
        return 'conflict'
    return 'refresh' if incoming_hash == current.source_hash else 'create'


@transaction.atomic
def ingest_config(*, device, source_hash, collected_at, parser_schema, platform, normalized, raw_config):
    # Serialize even the first insert by locking the existing parent row.
    Device.objects.select_for_update().get(pk=device.pk)
    rows = ConfigSnapshot.objects.filter(device=device).order_by('-collected_at', '-pk')
    current = rows.first()
    action = revision_action(current, collected_at, source_hash)
    if action in ('stale', 'conflict'):
        raise ValueError('Out-of-order or conflicting collection timestamp')
    if action == 'refresh' and current.raw_config and collected_at == current.collected_at and normalized == current.normalized:
        return current, False
    fields = dict(source_hash=source_hash, collected_at=collected_at, parser_schema=parser_schema,
                  platform=platform, normalized=normalized, raw_config=raw_config)
    if action == 'refresh':
        for key, value in fields.items():
            setattr(current, key, value)
        current.save(update_fields=list(fields))
        snapshot = current
    else:
        snapshot = ConfigSnapshot.objects.create(device=device, **fields)
    old_ids = list(rows.values_list('pk', flat=True)[RETAIN:])
    if old_ids:
        ConfigSnapshot.objects.filter(pk__in=old_ids).delete()
    return snapshot, action == 'create'
