"""UI enqueues; a controller pulls jobs over the existing authenticated API."""
import re
import uuid
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import OuterRef, Subquery
from django.contrib import messages
from django.http import JsonResponse, HttpResponseBadRequest, Http404
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views.decorators.http import require_POST, require_GET
from dcim.models import Device
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.exceptions import PermissionDenied as APIDenied, ValidationError
from .models import CollectionRequest, ConfigSnapshot, ExecutionLock
from .onboarding_guard import gate, onboarding_busy
from .platform_registry import capable, model_platform

ADD = 'netbox_l2_topology.add_collectionrequest'
CHANGE = 'netbox_l2_topology.change_collectionrequest'
VIEW = 'netbox_l2_topology.view_collectionrequest'
CONFIG = 'netbox_l2_topology.view_configsnapshot'
MAX_SELECTION = 200
ACTIVE = ('pending', 'running')
SAFE_NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}')


def supported(device):
    return capable(device, 'collect_config')


def execution_supported(device):
    return capable(device, 'vlan_execution')


def latest_jobs(device_ids):
    newest = CollectionRequest.objects.filter(device_id=OuterRef('device_id')).order_by('-requested_at', '-pk')
    return {job.device_id: job for job in CollectionRequest.objects.filter(
        device_id__in=device_ids, pk=Subquery(newest.values('pk')[:1]))}


def selected_ids(values):
    if not values or len(values) > MAX_SELECTION:
        raise ValueError('Select between 1 and 200 devices')
    if any(not v.isascii() or not v.isdigit() or len(v) > 10
           or not 1 <= int(v) <= 2147483647 for v in values):
        raise ValueError('Invalid device selection')
    return sorted({int(v) for v in values})


def job_data(job):
    if job is None:
        return {'id': None, 'status': '', 'label': 'Not requested', 'result': '', 'requested_at': ''}
    return {'id': job.pk, 'status': job.status, 'label': job.get_status_display(),
            'result': job.result, 'requested_at': job.requested_at.isoformat()}


@login_required
@require_GET
@never_cache
def collection_status(request):
    if not (request.user.has_perm(CONFIG) and (request.user.has_perm(VIEW) or request.user.has_perm(ADD))):
        raise PermissionDenied()
    try:
        ids = selected_ids(request.GET.getlist('device'))
    except ValueError:
        return HttpResponseBadRequest('Invalid device selection')
    visible = list(Device.objects.restrict(request.user, 'view').filter(pk__in=ids).values_list('pk', flat=True))
    if len(visible) != len(ids):
        raise Http404()
    jobs = latest_jobs(visible)
    return JsonResponse({'jobs': {str(pk): job_data(jobs.get(pk)) for pk in visible}})


@login_required
@require_POST
@transaction.atomic
def bulk_collection(request):
    if not (request.user.has_perm(ADD) and request.user.has_perm(CONFIG)):
        raise PermissionDenied()
    try:
        ids = selected_ids(request.POST.getlist('device'))
    except ValueError as exc:
        return HttpResponseBadRequest(str(exc))
    visible = list(Device.objects.restrict(request.user, 'view').filter(pk__in=ids).values_list('pk', flat=True))
    if len(visible) != len(ids):
        raise Http404()
    gate()
    if onboarding_busy():
        messages.warning(request, 'Onboarding operation active; retry collection after completion.')
        return redirect('plugins:netbox_l2_topology:config-overview')
    # Same parent-row lock as the single-device endpoint; order prevents deadlocks.
    devices = list(Device.objects.select_for_update().filter(pk__in=visible).order_by('pk'))
    if len(devices) != len(ids):
        raise Http404()
    active = set(CollectionRequest.objects.filter(device_id__in=ids, status__in=ACTIVE).values_list('device_id', flat=True))
    active.update(ExecutionLock.objects.filter(device_id__in=ids).values_list('device_id', flat=True))
    queued = skipped = unsupported = 0
    for device in devices:
        if not supported(device):
            unsupported += 1
        elif device.pk in active:
            skipped += 1
        else:
            CollectionRequest.objects.create(device=device, requested_by=request.user.get_username()[:150])
            queued += 1
    messages.info(request, f'Collection: {queued} queued, {skipped} already active, {unsupported} unsupported.')
    # Preserve filter parameters; no arbitrary next URL.
    params = request.GET.urlencode()
    target = reverse('plugins:netbox_l2_topology:config-overview')
    return redirect(target + ('?' + params if params else ''))


@login_required
@require_POST
@transaction.atomic
def request_collection(request, pk):
    if not (request.user.has_perm(ADD) and request.user.has_perm(CONFIG)):
        raise PermissionDenied()
    device = get_object_or_404(Device.objects.restrict(request.user, 'view'), pk=pk)
    gate()
    if onboarding_busy():
        messages.warning(request, 'Onboarding operation active; retry collection after completion.')
        return redirect('dcim:device_actual_config', pk=device.pk)
    Device.objects.select_for_update().get(pk=device.pk)
    if not supported(device):
        raise PermissionDenied('Only supported active switches with a primary IPv4 address can be collected')
    if ExecutionLock.objects.filter(device=device).exists():
        messages.warning(request, 'Device reserved by a change execution.')
        return redirect('dcim:device_actual_config', pk=device.pk)
    if not CollectionRequest.objects.filter(device=device, status__in=('pending', 'running')).exists():
        CollectionRequest.objects.create(device=device, requested_by=request.user.get_username()[:150])
    return redirect('dcim:device_actual_config', pk=device.pk)


def controller_scope(request):
    if not (request.user.has_perm(CHANGE) and request.user.has_perm(CONFIG)
            and request.user.has_perm('netbox_l2_topology.add_configsnapshot')):
        raise APIDenied()
    return Device.objects.restrict(request.user, 'view')


@api_view(['POST'])
@permission_classes([IsAuthenticated])
@transaction.atomic
def claim_collection(request):
    devices = controller_scope(request)
    job = (CollectionRequest.objects.filter(status='pending', device__in=devices)
           .select_for_update(skip_locked=True).order_by('requested_at', 'pk').first())
    if not job:
        return Response({'job': None})
    if not supported(job.device):
        job.status, job.result, job.finished_at = 'failed', 'unsupported-device', timezone.now()
        job.save(update_fields=['status', 'result', 'finished_at'])
        return Response({'job': None})
    job.status, job.started_at, job.claim_token = 'running', timezone.now(), str(uuid.uuid4())
    job.save(update_fields=['status', 'started_at', 'claim_token'])
    data = {'id': job.pk, 'device_id': job.device_id, 'name': job.device.name,
            'claim_token': job.claim_token, 'platform': model_platform(job.device)}
    if request.data.get('combined_preflight') is True:
        from .execution_views import combined_collection_spec
        spec = combined_collection_spec(request, job, devices)
        if spec is not None:
            data['execution_preflight'] = spec
    return Response({'job': data})


@api_view(['POST'])
@permission_classes([IsAuthenticated])
@transaction.atomic
def finish_collection(request, pk):
    devices = controller_scope(request)
    job = get_object_or_404(CollectionRequest.objects.select_for_update(), pk=pk, device__in=devices)
    if job.status != 'running' or request.data.get('claim_token') != job.claim_token:
        raise ValidationError('Job is not owned by this claim')
    outcome = request.data.get('result')
    if outcome not in ('ok', 'inventory-error', 'collection-error', 'parse-error', 'sync-error', 'controller-error'):
        raise ValidationError('Invalid result')
    if outcome == 'ok':
        snapshot_id = request.data.get('snapshot_id')
        if type(snapshot_id) is not int or not ConfigSnapshot.objects.filter(
                pk=snapshot_id, device_id=job.device_id, collected_at__gte=job.started_at.replace(microsecond=0)
                ).exclude(raw_config='').exists():
            raise ValidationError('Fresh snapshot required for successful completion')
        from .precheck_services import capture_backup
        capture_backup(job, snapshot_id, request.data)
    job.status = 'succeeded' if outcome == 'ok' else 'failed'
    job.result, job.finished_at, job.claim_token = outcome, timezone.now(), ''
    job.save(update_fields=['status', 'result', 'finished_at', 'claim_token'])
    return Response({'status': job.status})
