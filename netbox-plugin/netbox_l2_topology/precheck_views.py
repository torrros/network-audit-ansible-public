"""Display automatic prechecks and finalize legacy standalone attempts."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required, permission_required
from django.db import transaction
from django.http import JsonResponse, HttpResponse, Http404
from django.shortcuts import redirect, get_object_or_404
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_GET, require_POST
from dcim.models import Device
from .models import ChangePlanBackup, PrecheckRun, ConfigSnapshot, CollectionRequest, ExecutionLock
from .change_plan_views import get_plan, current_record, PERMISSIONS, VIEW, APPROVE
from .collection_views import ADD as COLLECT_ADD, ACTIVE, supported
from .onboarding_guard import gate, onboarding_busy
from .planner.approval import digest
from .planner.precheck import raw_hash, compare_records
from .precheck_services import MAX_RUN, MAX_FUTURE

RUN_PERMS = (*PERMISSIONS, VIEW, APPROVE, COLLECT_ADD)
DETAIL = 'plugins:netbox_l2_topology:change-plan-detail'


def backup_rows(run):
    # Do not read or serialize RAW / normalized configuration for status UI.
    return run.backups.select_related('device', 'job').defer('raw_config', 'normalized')


def context(user, obj, intact):
    run = obj.prechecks.first()
    rows = list(backup_rows(run)) if run else []
    can_run = intact and obj.status == 'approved' and user.has_perms(RUN_PERMS)
    pending = bool(run and run.status == 'pending')
    active = pending and any(b.job.status in ACTIVE for b in rows)
    expired = pending and timezone.now() - run.created_at > MAX_RUN
    history = list(obj.prechecks.all()[:20])
    standalone = bool(obj.payload.get('plan', {}).get('cx_route'))
    may_start = (standalone and can_run and not obj.prechecks.filter(status='pending').exists()
                 and not obj.executions.exists())
    return {'precheck_run': run, 'precheck_rows': rows, 'precheck_history': history,
            'precheck_can_start': may_start,
            'precheck_can_finalize': can_run and pending and (not active or expired),
            'precheck_poll': active and not expired and obj.status == 'approved',
            'precheck_may_finalize': can_run and pending and not hasattr(run, 'execution'),
            'precheck_can_download': user.has_perms(('netbox_l2_topology.view_raw_config',
                                                     'netbox_l2_topology.view_changeplanbackup'))}


def check_run(user, obj, run, rows, *, rollback_expected=None):
    """Under plan and device locks; compare pinned capture to current data."""
    errors, warnings = [], []
    now = timezone.now()
    if obj.status != 'approved' or digest(obj.payload) != obj.digest:
        return ['Plan is not intact and approved.'], warnings
    if now - run.created_at > MAX_RUN:
        return ['Pre-check expired; start a fresh attempt after active collections finish.'], warnings
    expected = ({row['id']: row['source_hash'] for row in obj.payload['plan']['devices']}
                if rollback_expected is None else rollback_expected)
    if set(expected) != {b.device_id for b in rows} or len(expected) != len(rows):
        return ['Incomplete pre-check device set.'], warnings
    for b in rows:
        prefix = b.device.name + ': '
        if b.job.status != 'succeeded' or b.job.result != 'ok':
            errors.append(prefix + 'Collection did not succeed (' + b.job.status + ').')
            continue
        if (b.error or not b.captured_at or not b.raw_config or not b.collected_at
                or not b.job.started_at or b.collected_at < b.job.started_at.replace(microsecond=0)
                or b.collected_at > now + MAX_FUTURE or raw_hash(b.raw_config) != b.source_hash):
            errors.append(prefix + 'No valid fresh pinned backup.')
            continue
        if b.expected_hash != expected[b.device_id] or b.source_hash != expected[b.device_id]:
            errors.append(prefix + 'Running-config SHA-256 differs from approved plan.')
            continue
        current = ConfigSnapshot.objects.filter(device_id=b.device_id).order_by('-collected_at', '-pk').first()
        if (current is None or current.pk != b.snapshot_id or current.collected_at != b.collected_at
                or current.source_hash != b.source_hash or current.raw_config != b.raw_config
                or current.normalized != b.normalized or current.parser_schema != b.parser_schema
                or current.platform != b.platform):
            errors.append(prefix + 'Actual Config changed after this collection; repeat pre-check.')
    if errors:
        return errors, warnings
    if rollback_expected is not None:
        warnings.append('Strict rollback: fresh RAW hashes match the pinned post-Apply state. Live route and startup checks remain required.')
        return errors, warnings
    try:
        fresh = current_record(user, obj.payload['inputs'])
        errors.extend(compare_records(obj.payload, fresh))
        warnings.extend(fresh['plan']['warnings'])
    except (ValueError, KeyError, TypeError):
        errors.append('Current route or configuration no longer passes planner validation.')
    warnings.append('Stored topology checked only; live LLDP/STP, operational port state, startup-config and VLAN capacity require separate checks before Apply.')
    return errors, warnings


@require_POST
@login_required
@permission_required(RUN_PERMS, raise_exception=True)
@csrf_protect
def start(request, pk):
    """CX pilot: pin a fresh backup for every planned device, no ExecutionRun."""
    with transaction.atomic():
        gate()
        if onboarding_busy():
            messages.warning(request, 'Onboarding active; retry pre-check after completion.')
            return redirect(DETAIL, pk=pk)
        obj = get_plan(request.user, pk, lock=True)
        try:
            if (obj.status != 'approved' or not obj.payload['plan'].get('cx_route')
                    or digest(obj.payload) != obj.digest or request.POST.get('digest') != obj.digest
                    or request.POST.get('confirm') != '1'
                    or obj.prechecks.filter(status='pending').exists() or obj.executions.exists()):
                raise ValueError('Ineligible plan')
            planned = obj.payload['plan']['devices']
            ids = sorted({row['id'] for row in planned})
            if not 1 <= len(ids) <= 200 or len(ids) != len(planned):
                raise ValueError('Invalid route device set')
            devices = list(Device.objects.select_for_update().filter(pk__in=ids).order_by('pk'))
            if len(devices) != len(ids) or any(not supported(d) for d in devices):
                raise ValueError('Unavailable collection device')
            if (ExecutionLock.objects.filter(device_id__in=ids).exists()
                    or CollectionRequest.objects.filter(device_id__in=ids, status__in=ACTIVE).exists()):
                raise ValueError('Route device busy')
            fresh = current_record(request.user, obj.payload['inputs'])
            if compare_records(obj.payload, fresh):
                raise ValueError('Plan changed')
            expected = {row['id']: row['source_hash'] for row in planned}
        except (ValueError, KeyError, TypeError):
            messages.error(request, 'Pre-check not queued: plan changed, unavailable, unapproved or busy.')
            return redirect(DETAIL, pk=pk)
        run = PrecheckRun.objects.create(plan=obj, requested_by=request.user)
        for device in devices:
            job = CollectionRequest.objects.create(device=device, requested_by=request.user.get_username()[:150])
            ChangePlanBackup.objects.create(run=run, device=device, job=job, expected_hash=expected[device.pk])
        messages.success(request, f'Read-only pre-check #{run.pk} queued. No execution created.')
    return redirect(DETAIL, pk=pk)


@require_POST
@login_required
@permission_required(RUN_PERMS, raise_exception=True)
@csrf_protect
def finalize(request, pk, run_id):
    with transaction.atomic():
        obj = get_plan(request.user, pk, lock=True)
        run = get_object_or_404(PrecheckRun, pk=run_id, plan=obj)
        if hasattr(run, 'execution'):
            messages.info(request, 'Execution validates this pre-check automatically.')
            return redirect(DETAIL, pk=pk)
        if run.status != 'pending':
            return redirect(DETAIL, pk=pk)
        ids = list(run.backups.order_by('device_id').values_list('device_id', flat=True))
        # Lock in the same order as enqueue and snapshot ingestion. No job row locks.
        list(Device.objects.select_for_update().filter(pk__in=ids).order_by('pk'))
        rows = list(run.backups.select_related('job', 'device'))
        if (any(b.job.status in ACTIVE for b in rows) and timezone.now() - run.created_at <= MAX_RUN
                and obj.status == 'approved'):
            messages.info(request, 'Collections still running. Refresh status after completion.')
            return redirect(DETAIL, pk=pk)
        errors, warnings = check_run(request.user, obj, run, rows)
        run.status = 'blocked' if errors else 'passed'
        run.errors, run.warnings, run.finished_at = errors, warnings, timezone.now()
        run.save(update_fields=['status', 'errors', 'warnings', 'finished_at'])
        if errors:
            messages.error(request, 'Pre-check blocked. No switch configuration was changed.')
        else:
            messages.success(request, 'Pre-check passed; independent backups retained. No execution queued.')
    return redirect(DETAIL, pk=pk)


@require_GET
@login_required
@permission_required((*PERMISSIONS, VIEW), raise_exception=True)
@never_cache
def status(request, pk, run_id):
    obj = get_plan(request.user, pk)
    run = get_object_or_404(PrecheckRun, pk=run_id, plan=obj)
    jobs = [{'id': b.job_id, 'status': b.job.status, 'label': b.job.get_status_display(),
             'result': b.job.result, 'backup': bool(b.captured_at),
             'hash_match': bool(b.captured_at and b.source_hash == b.expected_hash), 'error': b.error,
             'source_hash_prefix': b.source_hash[:12]}
            for b in backup_rows(run)]
    return JsonResponse({'status': run.status, 'jobs': jobs,
                         'done': run.status != 'pending' or obj.status != 'approved'
                         or not any(j['status'] in ACTIVE for j in jobs)
                         or timezone.now() - run.created_at > MAX_RUN})


@require_GET
@login_required
@permission_required((*PERMISSIONS, VIEW, 'netbox_l2_topology.view_raw_config',
                      'netbox_l2_topology.view_changeplanbackup'), raise_exception=True)
@never_cache
def download_backup(request, pk, run_id, backup_id):
    obj = get_plan(request.user, pk)
    backup = get_object_or_404(ChangePlanBackup, pk=backup_id, run_id=run_id, run__plan=obj)
    if not backup.captured_at or not backup.raw_config or raw_hash(backup.raw_config) != backup.source_hash:
        raise Http404('No intact backup')
    response = HttpResponse(backup.raw_config, content_type='text/plain; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="plan-{pk}-run-{run_id}-device-{backup.device_id}.txt"'
    response['X-Content-Type-Options'] = 'nosniff'
    return response
