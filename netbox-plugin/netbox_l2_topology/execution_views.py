"""Explicit execution queue. Controller is trusted; no arbitrary CLI input."""
import uuid
import os
from datetime import timedelta
from django.contrib import messages
from django.contrib.auth.decorators import login_required, permission_required
from django.db import transaction
from django.shortcuts import redirect, get_object_or_404
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_POST, require_GET
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.cache import never_cache
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.exceptions import PermissionDenied, ValidationError
from dcim.models import Device
from .models import (ChangePlan, PrecheckRun, ChangePlanBackup, CollectionRequest,
                     ExecutionRun, ExecutionLock)
from .change_plan_views import get_plan, current_record, payload_visible, PERMISSIONS, VIEW, APPROVE
from .precheck_views import check_run
from .collection_views import controller_scope, ADD, ACTIVE, execution_supported
from .onboarding_guard import gate, onboarding_busy
from .planner.approval import digest
from .planner.precheck import compare_records
from .planner.execution import progress_allowed, completion_allowed, rollback_plan, execution_mode_allowed
from .platform_registry import capable
from .rollback_services import effective_plan, rollback_spec, record_post_state
from .planner_ui import inventory

EXECUTE = 'netbox_l2_topology.execute_changeplan'
CONTROLLER = 'netbox_l2_topology.change_executionrun'
USER_PERMS = (*PERMISSIONS, VIEW, APPROVE, EXECUTE, ADD)
DETAIL = 'plugins:netbox_l2_topology:change-plan-detail'
RETRY = ('checked', 'blocked')
LIMIT = timedelta(minutes=30)
STAGES = ('preflight', 'applying', 'verifying', 'saving', 'syncing')
EVENTS = {'preflight-ok', 'neighbors-ok', 'access-up', 'manual-no-lldp', 'check-mode-ok',
          'apply-start', 'apply-ok', 'verify-ok', 'save-start', 'save-ok',
          'sync-ok', 'preflight-failed', 'apply-failed', 'verify-failed',
          'save-failed', 'sync-failed', 'controller-failed', 'config-changed',
          'vlan-capacity', 'lldp-mismatch', 'port-state', 'startup-dirty',
          'unknown-output', 'identity-mismatch', 'unexpected-change', 'vlan-table-mismatch',
          'unexpected-stp-change', 'unexpected-raw-change', 'postparse-unsupported'}


EVENT_LABELS = {
    'unexpected-stp-change': 'Spanning Tree configuration changed outside the approved plan; save blocked.',
    'unexpected-raw-change': 'Non-VLAN CLI configuration changed; save blocked.',
    'postparse-unsupported': 'Post-change running-config contains unsupported statements; save blocked.',
    'startup-dirty': 'Saved configuration agreement not confirmed (unsaved changes or unrecognized response).',
    'vlan-table-mismatch': 'Live VLAN table differs from the parsed running-config.',
    'unknown-output': 'Unrecognized or incomplete CLI output.',
    'config-changed': 'Configuration differs from the approved plan.',
    'vlan-capacity': 'Insufficient VLAN capacity or VLAN already exists.',
    'lldp-mismatch': 'Live LLDP endpoint does not match the approved path.',
    'port-state': 'Required port is disabled or route link is down.',
    'identity-mismatch': 'Device identity or inventory validation failed.',
    'preflight-failed': 'Live checks stopped; no configuration write authorized.',
    'preflight-ok': 'Configuration, capacity, port and startup checks passed.',
    'neighbors-ok': 'Route neighbor checks passed.',
    'check-mode-ok': 'Ansible simulation passed.',
    'access-up': 'Selected access port is active; client connectivity may change.',
}


def display_events(obj, run):
    if run is None:
        return []
    names = {row['id']: row['name'] for row in obj.payload['plan']['devices']}
    return [dict(e, device_name=names.get(e.get('device'), ''),
                 description=EVENT_LABELS.get(e['code'], '')) for e in run.events]


def event(run, code, device=None):
    run.events = [*run.events, {'at': timezone.now().isoformat(), 'code': code, 'device': device, 'stage': run.status}]
    run.save(update_fields=['events'])


def finish(run, status):
    run.status, run.finished_at, run.claim_token = status, timezone.now(), ''
    run.save(update_fields=['status', 'finished_at', 'claim_token'])
    if status != 'partial':
        run.locks.all().delete()


def eligible_user(user):
    return user.is_active and user.has_perms(USER_PERMS)


def live_enabled():
    return os.environ.get('NETBOX_L2_APPLY_LIVE') == '1'


def cx_live_enabled():
    return os.environ.get('NETBOX_L2_CX_APPLY_LIVE') == '1'


def parallel_save_enabled():
    return os.environ.get('NETBOX_L2_PARALLEL_SAVE') == '1'


def combined_preflight_enabled():
    return os.environ.get('NETBOX_L2_COMBINED_PREFLIGHT') == '1'


def combined_collection_spec(request, job, scope):
    """Optional read-only simulation for an execution-owned collection job."""
    if not combined_preflight_enabled() or not request.user.has_perm(CONTROLLER):
        return None
    try:
        backup = job.plan_backup
        run = backup.run.execution
        if (run.status != 'queued' or backup.run.status != 'pending'
                or timezone.now() - run.created_at > LIMIT
                or not eligible_user(run.requested_by)
                or not topology_ok(run)):
            return None
        plan = effective_plan(run)
        ids = {r['id'] for r in plan['devices']}
        if ids != set(scope.filter(pk__in=ids).values_list('pk', flat=True)):
            return None
        row = next(r for r in plan['devices'] if r['id'] == job.device_id)
        if row['source_hash'] != backup.expected_hash or row['name'] != job.device.name:
            return None
        ports = set()
        manual = False
        for hop in plan['path']:
            for side in ('from', 'to'):
                if hop[side] == job.device_id:
                    ports.add(hop[side+'_port'])
                    manual = manual or hop['status'] == 'manual'
        return {'run_id': run.pk, 'row': row, 'ports': sorted(ports), 'prefer_bulk': not manual}
    except (ValueError, KeyError, TypeError, StopIteration, AttributeError):
        # No execution-linked backup or unsupported plan: normal collection.
        return None


def mode_allowed(plan, mode, *, rollback=False):
    return execution_mode_allowed(plan, mode, rollback=rollback, allow_cx_live=cx_live_enabled())


def execution_context(user, obj, intact):
    run = obj.executions.first()
    retry = not run or run.status in RETRY
    pending = obj.prechecks.filter(status='pending').exists()
    plan = obj.payload.get('plan', {})
    cx = bool(plan.get('cx_route'))
    can = (not plan.get('preview_only') and intact and obj.status in ('draft', 'approved') and eligible_user(user)
           and retry and not pending and not obj.executions.exclude(status__in=RETRY).exists())
    source = obj.executions.filter(status='succeeded', mode='live', rollback_of__isnull=True).first()
    can_rollback = bool(source and mode_allowed(plan, 'check', rollback=True)
                        and source.post_state and intact and obj.status == 'approved'
                        and eligible_user(user) and not pending
                        and not obj.executions.exclude(pk=source.pk).exclude(status__in=RETRY).exists())
    apply_live = live_enabled() and mode_allowed(plan, 'live') and (
        not cx or obj.executions.filter(status='checked', mode='check', rollback_of__isnull=True).exists())
    rollback_live = bool(live_enabled() and mode_allowed(plan, 'live', rollback=True) and source and (
        not cx or obj.executions.filter(status='checked', mode='check', rollback_of=source).exists()))
    return {'execution': run, 'execution_history': list(obj.executions.all()[:20]),
            'rollback_source': source, 'can_rollback': can_rollback,
            'can_execute': can, 'live_enabled': apply_live, 'rollback_live_enabled': rollback_live,
            'execution_check_only': cx and not apply_live, 'execution_cx_route': cx,
            'execution_events': display_events(obj, run),
            'can_cancel_execution': bool(run and run.status == 'queued' and eligible_user(user)),
            'execution_active': bool(run and not run.finished_at),
            'execution_no_cancel': bool(run and run.status not in RETRY)}


@require_POST
@login_required
@permission_required(USER_PERMS, raise_exception=True)
@csrf_protect
def enqueue(request, pk):
    with transaction.atomic():
        gate()
        if onboarding_busy():
            messages.warning(request, 'Onboarding operation active; retry execution after completion.')
            return redirect(DETAIL, pk=pk)
        obj = get_plan(request.user, pk, lock=True)
        try:
            if (obj.status not in ('draft', 'approved') or digest(obj.payload) != obj.digest
                    or request.POST.get('digest') != obj.digest
                    or obj.prechecks.filter(status='pending').exists()):
                raise ValueError('Plan is not eligible or already active.')
            mode = request.POST.get('mode')
            if mode not in ('check', 'live') or (mode == 'live' and not live_enabled()):
                raise ValueError('Execution mode not authorized.')
            source = None
            rollback_id = request.POST.get('rollback_of')
            if not mode_allowed(obj.payload['plan'], mode, rollback=rollback_id is not None):
                raise ValueError('Platform execution mode not authorized.')
            if rollback_id is not None:
                source = obj.executions.filter(pk=int(rollback_id), status='succeeded',
                                               mode='live', rollback_of__isnull=True).first()
                if (source is None or obj.status != 'approved'
                        or obj.executions.exclude(pk=source.pk).exclude(status__in=RETRY).exists()):
                    raise ValueError('Rollback is not eligible.')
                spec = rollback_spec(source)
                planned = rollback_plan(obj.payload, obj.digest, spec['post_hashes'], allow_cx=True)['devices']
            else:
                if obj.executions.exclude(status__in=RETRY).exists():
                    raise ValueError('Plan is not eligible or already active.')
                fresh = current_record(request.user, obj.payload['inputs'])
                if ((obj.status == 'draft' and digest(fresh) != obj.digest)
                        or compare_records(obj.payload, fresh)):
                    raise ValueError('Plan changed; generate a fresh preview.')
                planned = obj.payload['plan']['devices']
            if obj.payload['plan'].get('cx_route') and mode == 'live':
                if (request.POST.get('cx_confirm') != '1'
                        or not obj.executions.filter(status='checked', mode='check', rollback_of=source).exists()):
                    raise ValueError('CX live requires explicit confirmation and a successful check of the same operation.')
            ids = sorted({row['id'] for row in planned})
            if not 1 <= len(ids) <= 200 or len(ids) != len(planned):
                raise ValueError('Invalid route device set.')
            devices = list(Device.objects.select_for_update().filter(pk__in=ids).order_by('pk'))
            eligible = (lambda d: capable(d, 'vlan_check')) if mode == 'check' else execution_supported
            if len(devices) != len(ids) or any(not eligible(d) for d in devices):
                raise ValueError('Route device unavailable.')
            if (ExecutionLock.objects.filter(device_id__in=ids).exists() or
                    CollectionRequest.objects.filter(device_id__in=ids, status__in=ACTIVE).exists()):
                raise ValueError('Route device busy; no execution queued.')
            if obj.status == 'draft':
                obj.status, obj.approved_by, obj.approved_at = 'approved', request.user, timezone.now()
                obj.save(update_fields=['status', 'approved_by', 'approved_at'])
            check = PrecheckRun.objects.create(plan=obj, requested_by=request.user)
            run = ExecutionRun.objects.create(plan=obj, precheck=check, requested_by=request.user,
                                              mode=mode, rollback_of=source)
            expected = {row['id']: row['source_hash'] for row in planned}
            for device in devices:
                ExecutionLock.objects.create(run=run, device=device)
                job = CollectionRequest.objects.create(device=device, requested_by=request.user.get_username()[:150])
                ChangePlanBackup.objects.create(run=check, device=device, job=job, expected_hash=expected[device.pk])
            operation = 'Rollback' if source else 'Execution'
            messages.success(request, f'{operation} #{run.pk} queued in {mode} mode.')
        except (ValueError, KeyError, TypeError) as exc:
            messages.error(request, 'Execution not queued: plan changed, unavailable or busy. Review current data.')
    return redirect(DETAIL, pk=pk)


def controller(request):
    devices = controller_scope(request)
    if not request.user.has_perm(CONTROLLER):
        raise PermissionDenied()
    return devices


def locked_run(request, pk):
    scope = controller(request)
    run = get_object_or_404(ExecutionRun.objects.select_for_update(), pk=pk)
    ids = {r['id'] for r in run.plan.payload['plan']['devices']}
    if ids != set(scope.filter(pk__in=ids).values_list('pk', flat=True)):
        raise PermissionDenied()
    if not run.claim_token or request.data.get('claim_token') != run.claim_token or run.finished_at:
        raise ValidationError('Invalid execution claim')
    return run


def topology_ok(run):
    obj = run.plan
    user = run.requested_by
    if (not mode_allowed(obj.payload['plan'], run.mode, rollback=bool(run.rollback_of_id))
            or obj.status != 'approved' or digest(obj.payload) != obj.digest
            or not eligible_user(user) or not payload_visible(user, obj.payload)):
        return False
    devices, _, graph, _ = inventory(user, load_snapshots=False)
    saved = obj.payload['plan']
    try:
        ids, hops = graph.route(saved['source'], saved['target'], [h['id'] for h in saved['path']])
        if ids != [r['id'] for r in saved['devices']]:
            return False
        for row in saved['devices']:
            if row['inventory'] != {k: devices[row['id']][k] for k in row['inventory']}:
                return False
        # New stored neighbors on any chosen access port invalidate the plan.
        if any((saved['target'], port) in graph.occupied for port in saved['target_ports']):
            return False
        for old, new in zip(saved['path'], hops):
            if any(old[k] != new[k] for k in ('id', 'from', 'to', 'from_port', 'to_port', 'status', 'parent_device', 'automation')):
                return False
        return set(run.locks.values_list('device_id', flat=True)) == set(ids)
    except (ValueError, KeyError, TypeError):
        return False


@api_view(['POST'])
@permission_classes([IsAuthenticated])
@transaction.atomic
def claim(request):
    scope = controller(request)
    mode = request.data.get('mode')
    if mode not in ('check', 'live'):
        raise ValidationError('Invalid controller mode')
    # One controller execution thread; overlapping route devices are reserved in DB.
    modes = ['check', 'live'] if mode == 'live' and live_enabled() else ['check']
    for run in ExecutionRun.objects.filter(status='queued', mode__in=modes).select_for_update(skip_locked=True).order_by('pk')[:20]:
        ids = {r['id'] for r in run.plan.payload['plan']['devices']}
        if ids != set(scope.filter(pk__in=ids).values_list('pk', flat=True)):
            continue
        check = run.precheck
        rows = list(check.backups.select_related('device', 'job'))
        if timezone.now() - run.created_at > LIMIT:
            check.status, check.errors, check.finished_at = 'blocked', ['Queued execution expired.'], timezone.now()
            check.save(update_fields=['status', 'errors', 'finished_at'])
            event(run, 'preflight-failed')
            finish(run, 'blocked')
            continue
        if any(b.job.status in ACTIVE for b in rows):
            continue
        list(Device.objects.select_for_update().filter(pk__in=ids).order_by('pk'))
        rows = list(check.backups.select_related('device', 'job'))
        spec = None
        if not eligible_user(run.requested_by):
            errors, warnings = ['Execution permission revoked.'], []
        else:
            try:
                if run.rollback_of_id:
                    source = run.rollback_of
                    if (source.plan_id != run.plan_id
                            or run.plan.executions.exclude(pk__in=[source.pk, run.pk]).exclude(status__in=RETRY).exists()):
                        raise ValueError('Rollback is not eligible.')
                    spec = rollback_spec(source)
                    expected = {int(key): value for key, value in spec['post_hashes'].items()}
                    errors, warnings = check_run(run.requested_by, run.plan, check, rows,
                                                 rollback_expected=expected)
                else:
                    errors, warnings = check_run(run.requested_by, run.plan, check, rows)
            except (ValueError, KeyError, TypeError):
                errors, warnings = ['Invalid or missing execution evidence.'], []
        if not topology_ok(run):
            errors.append('Stored topology, identity or reservation changed.')
        check.status = 'blocked' if errors else 'passed'
        check.errors, check.warnings, check.finished_at = errors, warnings, timezone.now()
        check.save(update_fields=['status', 'errors', 'warnings', 'finished_at'])
        if errors:
            event(run, 'preflight-failed')
            finish(run, 'blocked')
            continue
        run.status, run.started_at, run.claim_token = 'preflight', timezone.now(), str(uuid.uuid4())
        run.save(update_fields=['status', 'mode', 'started_at', 'claim_token'])
        return Response({'job': {'id': run.pk, 'mode': run.mode, 'claim_token': run.claim_token,
                                 'payload': run.plan.payload, 'digest': run.plan.digest,
                                 'rollback': spec,
                                 'cx_live_authorized': cx_live_enabled(),
                                  'parallel_save': parallel_save_enabled(),
                                  'preflight_refs': ({
                                      str(b.device_id): {'job_id': b.job_id,
                                          'snapshot_id': b.snapshot_id, 'sha256': b.source_hash,
                                          'collected_at': b.collected_at.isoformat()}
                                      for b in rows} if combined_preflight_enabled() else {}),
                                 'baseline': {str(b.device_id): b.normalized for b in rows}}})
    return Response({'job': None})


@api_view(['POST'])
@permission_classes([IsAuthenticated])
@transaction.atomic
def progress(request, pk):
    run = locked_run(request, pk)
    code, device = request.data.get('code'), request.data.get('device')
    stage = request.data.get('stage', run.status)
    ids = {r['id'] for r in run.plan.payload['plan']['devices']}
    if code not in EVENTS or (device is not None and (type(device) is not int or device not in ids)):
        raise ValidationError('Invalid event')
    if stage not in STAGES or STAGES.index(stage) < STAGES.index(run.status):
        raise ValidationError('Invalid stage')
    try:
        planned = effective_plan(run)
    except (ValueError, KeyError, TypeError):
        raise ValidationError('Invalid execution evidence')
    if not progress_allowed(planned, run.events, code, device, stage,
                            parallel_save=parallel_save_enabled()):
        raise ValidationError('Invalid event order')
    if code in ('apply-start', 'save-start'):
        if (run.mode != 'live' or not mode_allowed(run.plan.payload['plan'], 'live', rollback=bool(run.rollback_of_id))
                or not live_enabled() or device is None or timezone.now() - run.started_at > LIMIT
                or not topology_ok(run)):
            raise ValidationError('Write gate refused')
        if code == 'apply-start' and stage != 'applying' or code == 'save-start' and stage != 'saving':
            raise ValidationError('Invalid write stage')
        run.write_started = True
    if stage in ('applying', 'saving') and run.mode != 'live':
        raise ValidationError('Check controller cannot write')
    run.status = stage
    run.save(update_fields=['status', 'write_started'])
    event(run, code, device)
    return Response({'ok': True})


@api_view(['POST'])
@permission_classes([IsAuthenticated])
@transaction.atomic
def complete(request, pk):
    run = locked_run(request, pk)
    outcome = request.data.get('outcome')
    if outcome == 'failed':
        result = 'partial' if run.write_started else 'blocked'
    else:
        try:
            planned = effective_plan(run)
            if (outcome == 'checked' and run.mode == 'check' and not run.write_started
                    and completion_allowed(planned, run.events, 'check')):
                result = 'checked'
            elif (outcome == 'succeeded' and run.mode == 'live' and run.write_started
                    and run.status == 'syncing' and completion_allowed(planned, run.events, 'live')):
                record_post_state(run, request.data.get('snapshots'))
                result = 'succeeded'
            else:
                raise ValueError('Invalid completion')
        except (ValueError, KeyError, TypeError):
            raise ValidationError('Invalid completion or missing verified result evidence')
    finish(run, result)
    return Response({'status': result})


@require_GET
@login_required
@permission_required((*PERMISSIONS, VIEW), raise_exception=True)
@never_cache
def status(request, pk):
    obj = get_plan(request.user, pk)
    run = obj.executions.first()
    return JsonResponse({'id': run.pk if run else None, 'status': run.status if run else '',
                         'events': display_events(obj, run), 'done': bool(run and run.finished_at)})


@require_POST
@login_required
@permission_required(USER_PERMS, raise_exception=True)
@csrf_protect
def cancel_queued(request, pk):
    with transaction.atomic():
        obj = get_plan(request.user, pk, lock=True)
        run = obj.executions.select_for_update().filter(status='queued').first()
        if run is None or request.POST.get('confirm') != '1':
            messages.error(request, 'Only a still-queued execution can be cancelled here.')
        else:
            check = run.precheck
            check.status, check.errors, check.finished_at = 'blocked', ['Execution cancelled before claim.'], timezone.now()
            check.save(update_fields=['status', 'errors', 'finished_at'])
            event(run, 'controller-failed')
            finish(run, 'blocked')
            messages.success(request, 'Queued execution cancelled. Already queued read-only jobs may finish.')
    return redirect(DETAIL, pk=pk)
