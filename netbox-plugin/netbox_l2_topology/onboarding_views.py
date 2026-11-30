"""Administrator-only Add Devices; fixed operations on the existing controller."""
import csv
from collections import Counter
from datetime import timedelta
from django.core.cache import cache
import json
import re
import uuid
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods
from dcim.models import Device
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.exceptions import PermissionDenied as APIDenied, ValidationError
from rest_framework.response import Response
from .models import OnboardingSession, OnboardingJob, CollectionRequest
from .onboarding_input import addresses, discovery_rows, hostname, MAX_BYTES
from .onboarding_guard import gate, automation_busy, onboarding_busy, ACTIVE, EXCLUSIVE
from .collection_views import supported, controller_scope
from .platform_registry import capable, model_platform, platform_label
from .onboarding_selection import select_targets, filter_rows, DEVICE_OPERATIONS
from .bootstrap_policy import server_enabled, controller_ready, publish_mode, claim_live

TEMPLATE = 'netbox_l2_topology/add_devices.html'
DETAIL = 'plugins:netbox_l2_topology:add-devices-session'
DIGEST = re.compile(r'[0-9a-f]{64}')
OPERATIONS = ('discovery', 'import-preview', 'import-apply', 'bootstrap-test', 'bootstrap-apply', 'lldp')


def bootstrap_platform(device):
    if not capable(device, 'bootstrap'):
        return ''
    platform = model_platform(device)
    return 'aruba_2530' if platform == 'aruba_aoss' else platform


def device_row(device):
    platform = model_platform(device)
    return {'id': device.pk, 'name': device.name,
            'ip': str(device.primary_ip4.address).split('/')[0],
            'supported': supported(device), 'lldp_supported': capable(device, 'collect_lldp'),
            'bootstrap_platform': bootstrap_platform(device),
            'bootstrap_apply_supported': capable(device, 'bootstrap_apply'),
            'model': device.device_type.model, 'platform': platform,
            'platform_label': platform_label(platform)}


def existing_devices(scope=None):
    """Use live NetBox identity, never stale discovery or submitted IPs."""
    candidates = list(Device.objects.filter(status='active', primary_ip4__isnull=False)
                      .select_related('primary_ip4', 'platform', 'device_type__manufacturer', 'role', 'site')
                      .order_by('name', 'pk'))
    names = Counter(str(d.name).casefold() for d in candidates)
    ips = Counter(str(d.primary_ip4.address).split('/')[0] for d in candidates)
    found = []
    for device in candidates:
        ip = str(device.primary_ip4.address).split('/')[0]
        if (scope is not None and ip not in scope) or names[str(device.name).casefold()] != 1 or ips[ip] != 1:
            continue
        if not model_platform(device):
            continue
        try:
            addresses(ip)
        except ValueError:
            continue
        row = device_row(device)
        if not any(row[k] for k in ('supported', 'lldp_supported', 'bootstrap_platform')):
            continue
        row['site'] = device.site.name if device.site else ''
        found.append(row)
    return found


def current_devices(discovery):
    if not discovery:
        return []
    found = []
    rows = discovery.result.get('rows', [])
    names = [hostname(r) for r in rows]
    candidates = Device.objects.filter(name__in=names).select_related('primary_ip4', 'platform', 'device_type__manufacturer')
    by_name = {}
    for device in candidates:
        by_name.setdefault(device.name, []).append(device)
    for row, name in zip(rows, names):
        matches = by_name.get(name, [])
        if row['snmp_status'] != 'responding' or names.count(name) != 1 or len(matches) != 1:
            continue
        device = matches[0]
        if device.primary_ip4 and str(device.primary_ip4.address).split('/')[0] == row['ip']:
            found.append(device_row(device))
    return found


def queue_step(request, session):
    with transaction.atomic():
        gate()
        session = OnboardingSession.objects.select_for_update().get(pk=session.pk)
        if request.POST.get('operation') == 'cancel-queued':
            job = session.jobs.select_for_update().filter(pk=request.POST.get('job_id'), status='pending').first() if str(request.POST.get('job_id', '')).isdigit() else None
            if not job:
                raise ValueError('Only an unclaimed queued job can be cancelled.')
            job.status, job.finished_at, job.result = 'failed', timezone.now(), {'code': 'cancelled-before-claim'}
            job.save(update_fields=['status', 'finished_at', 'result'])
            return
        pending_configs = [pk for j in session.jobs.filter(operation='configs')
                           for pk in j.result.get('collection_ids', [])]
        if (session.jobs.filter(status__in=ACTIVE).exists() or
                CollectionRequest.objects.filter(pk__in=pending_configs, status__in=ACTIVE).exists()):
            raise ValueError('An onboarding job is already active in this session.')
        discovery = session.jobs.filter(operation='discovery', status='succeeded').first()
        existing = not session.jobs.filter(operation='discovery').exists()
        operation = request.POST.get('operation')
        if not discovery and (not existing or operation not in DEVICE_OPERATIONS):
            raise ValueError('Complete discovery first for discovery/import operations.')
        params = {}
        if operation == 'import-preview':
            ips = request.POST.getlist('ip')
            valid = {r['ip'] for r in discovery.result['rows'] if r['snmp_status'] == 'responding'}
            if not ips or len(set(ips)) != len(ips) or not set(ips) <= valid:
                raise ValueError('Select responding discovery devices.')
            params = {'discovery_id': discovery.pk, 'ips': ips, 'source_digest': discovery.result.get('source_digest', '')}
        elif operation == 'import-apply':
            preview = session.jobs.filter(operation='import-preview').first()
            if (not preview or preview.status != 'succeeded' or not preview.result.get('eligible')
                    or preview.result.get('conflicts') or not DIGEST.fullmatch(preview.result.get('plan_digest', ''))
                    or request.POST.get('preview_id') != str(preview.pk)
                    or request.POST.get('confirm') != 'yes'):
                raise ValueError('A current, conflict-free import preview and confirmation are required.')
            if session.jobs.filter(operation='import-apply', parameters__preview_id=preview.pk).exists():
                raise ValueError('Generate a new import preview before applying again.')
            params = {'preview_id': preview.pk, 'plan_digest': preview.result['plan_digest']}
        elif operation in ('bootstrap-test', 'bootstrap-apply', 'configs', 'lldp'):
            if operation == 'bootstrap-apply' and not (server_enabled() and controller_ready(cache)):
                raise ValueError('SSH Bootstrap Apply disabled: enable the server policy and start a live Bootstrap controller.')
            rows = existing_devices(set(session.addresses)) if existing else current_devices(discovery)
            targets = select_targets(rows, request.POST.getlist('device'), operation)
            if operation in ('bootstrap-apply', 'lldp') and request.POST.get('confirm') != 'yes':
                raise ValueError('Explicit confirmation is required.')
            if operation == 'configs':
                if automation_busy():
                    raise ValueError('An automation operation is active; retry after completion.')
                ids = [t['id'] for t in targets]
                devices = list(Device.objects.select_for_update().filter(pk__in=ids).order_by('pk'))
                pinned = {t['id']: t for t in targets}
                if len(devices) != len(ids) or any(not supported(d) or d.name != pinned[d.pk]['name']
                        or str(d.primary_ip4.address).split('/')[0] != pinned[d.pk]['ip'] for d in devices):
                    raise ValueError('Device no longer eligible.')
                jobs = [CollectionRequest.objects.create(device=d, requested_by=request.user.get_username()[:150]) for d in devices]
                OnboardingJob.objects.create(session=session, operation=operation, status='succeeded',
                    finished_at=timezone.now(), parameters={'targets': targets},
                    result={'code': 'queued', 'collection_ids': [j.pk for j in jobs]})
                return
            params = {'targets': targets}
        else:
            raise ValueError('Unknown operation.')
        if operation in EXCLUSIVE and automation_busy():
            raise ValueError('Wait until active configuration collection / VLAN execution / onboarding completes.')
        OnboardingJob.objects.create(session=session, operation=operation, parameters=params)


@login_required
@require_http_methods(['GET', 'POST'])
@never_cache
def add_devices(request, pk=None):
    if not request.user.is_superuser:
        raise PermissionDenied()
    sessions = OnboardingSession.objects.filter(requested_by=request.user)
    session = get_object_or_404(sessions, pk=pk) if pk is not None else None
    error, value = '', ''
    if request.method == 'POST':
        try:
            if session:
                queue_step(request, session)
                return redirect(DETAIL, pk=session.pk)
            if request.POST.get('operation') in DEVICE_OPERATIONS:
                # No synthetic discovery job. Session is created only after
                # validating the requested existing-device operation.
                with transaction.atomic():
                    gate()
                    targets = select_targets(existing_devices(), request.POST.getlist('device'),
                                             request.POST['operation'])
                    created = OnboardingSession.objects.create(
                        requested_by=request.user, addresses=[t['ip'] for t in targets])
                    queue_step(request, created)
                return redirect(DETAIL, pk=created.pk)
            value = request.POST.get('addresses', '')
            upload = request.FILES.get('ip_file')
            if upload:
                if value.strip():
                    raise ValueError('Use text OR a file, not both')
                if upload.size > MAX_BYTES or not upload.name.lower().endswith(('.txt', '.csv')):
                    raise ValueError('Upload a TXT or CSV file up to 64 KiB')
                value = upload.read(MAX_BYTES + 1).decode('utf-8-sig')
                ips = addresses(value, csv_file=upload.name.lower().endswith('.csv'))
            else:
                ips = addresses(value)
            with transaction.atomic():
                session = OnboardingSession.objects.create(requested_by=request.user, addresses=ips)
                OnboardingJob.objects.create(session=session, operation='discovery')
            return redirect(DETAIL, pk=session.pk)
        except (ValueError, UnicodeError, csv.Error) as exc:
            error = str(exc)[:250]
    jobs = list(session.jobs.all()) if session else []
    latest = {}
    for job in jobs:
        latest.setdefault(job.operation, job)
    discovery = latest.get('discovery')
    preview = latest.get('import-preview')
    can_apply = bool(preview and preview.status == 'succeeded' and preview.result.get('eligible')
        and not preview.result.get('conflicts')
        and not any(j.operation == 'import-apply' and j.parameters.get('preview_id') == preview.pk for j in jobs))
    config_ids = [pk for j in jobs if j.operation == 'configs' for pk in j.result.get('collection_ids', [])]
    config_jobs = list(CollectionRequest.objects.filter(pk__in=config_ids).select_related('device')
                       .order_by('-requested_at', '-pk'))
    config_by_pk = {c.pk: c for c in config_jobs}
    config_active = any(c.status in ACTIVE for c in config_jobs)
    active = config_active or any(j.status in ACTIVE for j in jobs)
    for j in jobs:
        j.display_status = j.get_status_display()
        j.display_code = j.result.get('code', '')
        j.progress_rows = []
        j.progress_total = 0
        j.progress_done = 0
        if j.operation == 'configs':
            ids = j.result.get('collection_ids', [])
            batch = [config_by_pk[pk] for pk in ids if pk in config_by_pk]
            j.progress_total = len(ids)
            j.progress_done = sum(c.status not in ACTIVE for c in batch)
            good = sum(c.status == 'succeeded' and c.result == 'ok' for c in batch)
            j.progress_rows = [{'name': c.device.name, 'status': c.status} for c in batch]
            j.display_code = f'{good}/{len(ids)} succeeded'
            if any(c.status == 'running' for c in batch):
                j.display_status = 'Running'
            elif any(c.status == 'pending' for c in batch):
                j.display_status = 'Pending'
            elif ids and good == len(ids):
                j.display_status = 'Succeeded'
            else:
                j.display_status = 'Partial' if good else 'Failed / review'
        elif j.operation in ('bootstrap-test', 'bootstrap-apply', 'lldp'):
            targets = j.parameters.get('targets', [])
            evidence = {row['device_id']: row['status'] for row in j.result.get('rows', [])}
            progress = {row['device_id']: row['status'] for row in j.result.get('progress', [])}
            j.progress_total = len(targets)
            j.progress_rows = [{'name': t['name'], 'status': evidence.get(t['id'],
                progress.get(t['id'], j.status) if j.status in ACTIVE else j.status)} for t in targets]
            j.progress_done = (len(targets) if j.status not in ACTIVE else
                sum(p in ('completed', 'failed') for p in progress.values()))
        if j.progress_total:
            j.progress_percent = int(100 * j.progress_done / j.progress_total)
    existing_session = bool(session and not discovery)
    q = request.GET.get('q', '')[:100]
    platform_filter = request.GET.get('platform', '')
    if platform_filter not in ('aruba_aoss', 'aruba_aoscx', 'cisco_ios'):
        platform_filter = ''
    if not session:
        rows = filter_rows(existing_devices(), q, platform_filter)
    elif existing_session:
        rows = existing_devices(set(session.addresses))
    else:
        rows = current_devices(discovery) if discovery.status == 'succeeded' else []
    # Latest evidence per device, not just the latest batch.
    status_by_id = {d['id']: d for d in rows}
    for j in jobs:
        if j.operation not in ('bootstrap-test', 'bootstrap-apply', 'lldp'):
            continue
        if j.result.get('code') in ('cancelled-before-claim', 'bootstrap-disabled', 'bootstrap-expired'):
            continue
        key = 'lldp_status' if j.operation == 'lldp' else 'ssh_status'
        evidence = {item['device_id']: item['status'] for item in j.result.get('rows', [])}
        if j.status in ACTIVE:
            evidence.update({item['device_id']: item['status'] for item in j.result.get('progress', [])})
        for target in j.parameters.get('targets', []):
            if target['id'] in status_by_id:
                status_by_id[target['id']].setdefault(key, evidence.get(target['id'], j.status))
    for c in config_jobs:
        if c.device_id in status_by_id:
            status_by_id[c.device_id].setdefault('config_status', c.status)
    # Existing-device page may have no session history; show the most recent
    # actual collection request regardless of how it was initiated.
    if not session or existing_session:
        recent = CollectionRequest.objects.filter(device_id__in=status_by_id).order_by(
            'device_id', '-requested_at', '-pk').distinct('device_id')
        for c in recent:
            status_by_id[c.device_id]['config_status'] = c.status
    return render(request, TEMPLATE, {'session': session, 'discovery': discovery, 'preview': preview,
        'can_apply': can_apply, 'devices': rows, 'jobs': jobs[:30], 'config_jobs': config_jobs[:100],
        'active': active, 'sessions': sessions[:20], 'error': error,
        'existing_session': existing_session, 'q': q, 'platform_filter': platform_filter,
        'bootstrap_server_enabled': server_enabled(),
        'bootstrap_controller_ready': controller_ready(cache),
        'can_bootstrap_apply': server_enabled() and controller_ready(cache) and any(d['bootstrap_apply_supported'] for d in rows),
        'value': value[:MAX_BYTES]})


def worker_required(request):
    # Reuse the already-authorized collection controller token. The worker
    # must still have ordinary NetBox write permissions for importer/LLDP.
    if not request.user.has_perm('netbox_l2_topology.change_onboardingjob'):
        controller_scope(request)


@api_view(['POST'])
@permission_classes([IsAuthenticated])
@transaction.atomic
def claim_onboarding(request):
    worker_required(request)
    # Only the explicit new Bootstrap mode is accepted; legacy VLAN mode
    # must never authorize an SSH authentication change.
    live = claim_live(request.data, server_enabled())
    live = publish_mode(cache, live)
    pending = OnboardingJob.objects.filter(status='pending', operation='bootstrap-apply')
    now = timezone.now()
    # A disabled controller must not leave a global exclusive reservation.
    # Do not replay old approvals after a controller outage.
    if not live:
        pending.update(status='failed', finished_at=now, result={'code': 'bootstrap-disabled'})
    else:
        pending.filter(requested_at__lt=now - timedelta(minutes=2)).update(
            status='failed', finished_at=now, result={'code': 'bootstrap-expired'})
    allowed = list(OPERATIONS) if live else [x for x in OPERATIONS if x != 'bootstrap-apply']
    job = (OnboardingJob.objects.filter(status='pending', operation__in=allowed)
           .select_for_update(skip_locked=True).order_by('requested_at', 'pk').first())
    if not job:
        return Response({'job': None})
    # A revoked administrator must not trigger queued work.
    if not job.session.requested_by.is_active or not job.session.requested_by.is_superuser:
        job.status, job.finished_at, job.result = 'failed', timezone.now(), {'code': 'permission-revoked'}
        job.save(update_fields=['status', 'finished_at', 'result'])
        return Response({'job': None})
    job.status, job.started_at, job.claim_token = 'running', timezone.now(), str(uuid.uuid4())
    job.save(update_fields=['status', 'started_at', 'claim_token'])
    return Response({'job': {'id': job.pk, 'operation': job.operation,
        'addresses': job.session.addresses, 'parameters': job.parameters, 'claim_token': job.claim_token}})


@api_view(['POST'])
@permission_classes([IsAuthenticated])
@transaction.atomic
def finish_onboarding(request, pk):
    worker_required(request)
    job = get_object_or_404(OnboardingJob.objects.select_for_update(), pk=pk)
    if job.status != 'running' or request.data.get('claim_token') != job.claim_token:
        raise ValidationError('Job is not owned by this claim')
    outcome = request.data.get('outcome')
    if outcome not in ('ok', 'failed', 'partial', 'discovery-error', 'controller-error'):
        raise ValidationError('Invalid result')
    if job.operation == 'discovery' and outcome == 'ok':
        try:
            rows = discovery_rows(request.data.get('rows'), job.session.addresses)
            sha = request.data.get('source_digest', '')
            if not isinstance(sha, str) or not DIGEST.fullmatch(sha):
                raise ValueError('Invalid source digest')
        except ValueError as exc:
            raise ValidationError(str(exc))
        result = {'code': 'ok', 'rows': rows, 'source_digest': sha}
    elif job.operation == 'discovery':
        result = {'code': outcome}
    else:
        result = request.data.get('result', {})
        if not isinstance(result, dict) or len(json.dumps(result, ensure_ascii=True)) > 1000000:
            raise ValidationError('Invalid result report')
        if job.operation in ('bootstrap-test', 'bootstrap-apply', 'lldp'):
            expected = {t['id'] for t in job.parameters['targets']}
            rows = result.get('rows', [])
            if not isinstance(rows, list) or any(not isinstance(row, dict) or row.get('device_id') not in expected for row in rows):
                raise ValidationError('Unexpected result target')
        result = {**result, 'code': outcome}
    job.result, job.status = result, 'succeeded' if outcome == 'ok' else 'failed'
    job.finished_at, job.claim_token = timezone.now(), ''
    job.save(update_fields=['status', 'result', 'finished_at', 'claim_token'])
    return Response({'status': job.status})


@api_view(['POST'])
@permission_classes([IsAuthenticated])
@transaction.atomic
def progress_onboarding(request, pk):
    """Bounded, non-authoritative progress; never changes final job status."""
    worker_required(request)
    job = get_object_or_404(OnboardingJob.objects.select_for_update(), pk=pk)
    if (job.status != 'running' or request.data.get('claim_token') != job.claim_token
            or job.operation not in ('bootstrap-test', 'bootstrap-apply', 'lldp')):
        raise ValidationError('Invalid progress claim')
    allowed = {'queued', 'checking', 'collecting', 'parsing', 'awaiting-sync', 'syncing', 'completed', 'failed'}
    expected = {t['id'] for t in job.parameters.get('targets', [])}
    rows = request.data.get('rows')
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise ValidationError('Invalid progress rows')
    seen, clean = set(), []
    for row in rows:
        if (not isinstance(row, dict) or type(row.get('device_id')) is not int
                or row['device_id'] not in expected or row['device_id'] in seen
                or not isinstance(row.get('status'), str) or row['status'] not in allowed):
            raise ValidationError('Invalid progress target or stage')
        seen.add(row['device_id'])
        clean.append({'device_id': row['device_id'], 'status': row['status']})
    job.result = {'progress': clean}
    job.save(update_fields=['result'])
    return Response({'status': job.status})
