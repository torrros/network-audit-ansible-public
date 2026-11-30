"""Pin exact collection results before normal snapshot rotation can remove them."""
from datetime import timedelta
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from dcim.models import Device
from .models import ChangePlanBackup, ConfigSnapshot
from .planner.precheck import raw_hash
from .planner.approval import digest

MAX_FUTURE = timedelta(minutes=5)
MAX_RUN = timedelta(minutes=30)


def capture_backup(job, snapshot_id, completion):
    """Called within finish_collection's atomic transaction after claim validation."""
    backup = ChangePlanBackup.objects.filter(job_id=job.pk).first()
    if backup is None:
        return
    # Same parent lock used by ingest_config. Protect snapshot contents during copy.
    Device.objects.select_for_update().get(pk=job.device_id)
    snap = ConfigSnapshot.objects.filter(device_id=job.device_id).order_by('-collected_at', '-pk').first()
    now = timezone.now()
    stamp = None
    value = completion.get('collected_at')
    if isinstance(value, str):
        try:
            stamp = parse_datetime(value)
        except ValueError:
            pass
    if (snap is None or snap.pk != snapshot_id or not snap.raw_config
            or not job.started_at or snap.collected_at < job.started_at.replace(microsecond=0)
            or snap.collected_at > now + MAX_FUTURE
            or stamp != snap.collected_at
            or completion.get('source_hash') != snap.source_hash
            or completion.get('normalized_digest') != digest(snap.normalized)
            or raw_hash(snap.raw_config) != snap.source_hash):
        backup.error = 'Missing, stale, superseded or invalid collection capture'
        backup.save(update_fields=['error'])
        return
    fields = dict(snapshot_id=snap.pk, source_hash=snap.source_hash, collected_at=snap.collected_at,
                  parser_schema=snap.parser_schema, platform=snap.platform, normalized=snap.normalized,
                  raw_config=snap.raw_config, captured_at=now, error='')
    for key, value in fields.items():
        setattr(backup, key, value)
    backup.save(update_fields=list(fields))
