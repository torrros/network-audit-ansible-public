"""Persist and approve exact server-generated previews; never execute commands."""
import hashlib
import uuid
from django.contrib import messages
from django.contrib.auth.decorators import login_required, permission_required
from django.core import signing
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import Http404
from django.shortcuts import redirect, render, get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.cache import never_cache
from dcim.models import Device, Interface
from .models import ChangePlan, ConfigSnapshot
from .planner_ui import PERMISSIONS, inventory
from .planner.core import plan
from .planner.approval import digest, record, display_plan

VIEW = 'netbox_l2_topology.view_changeplan'
ADD = 'netbox_l2_topology.add_changeplan'
APPROVE = 'netbox_l2_topology.approve_changeplan'
CHANGE = 'netbox_l2_topology.change_changeplan'
SALT = 'l2-topology-change-preview-v1'
TTL = 900


def current_record(user, inputs):
    devices, snapshots, graph, _ = inventory(user)
    result = plan(devices, snapshots, graph, **inputs)
    payload = record(inputs, result, devices)
    if not payload_visible(user, payload):
        raise ValueError('Plan uses interfaces outside current visibility')
    # Validate actual stored RAW, not just API metadata. No RAW goes into the plan.
    for row in payload['plan']['devices']:
        s = ConfigSnapshot.objects.filter(pk=row['snapshot_id'], device_id=row['id']).first()
        observed = snapshots[row['id']]
        if (s is None or not s.raw_config or s.source_hash != row['source_hash']
                or hashlib.sha256(s.raw_config.encode('utf-8')).hexdigest() != row['source_hash']
                or s.collected_at.isoformat() != row['collected_at']
                or s.normalized != observed['normalized']):
            raise ValueError('Stored configuration changed or failed integrity validation')
    return payload


def signed_preview(user, inputs, payload):
    return signing.dumps({'user': user.pk, 'nonce': str(uuid.uuid4()), 'inputs': inputs,
                          'digest': digest(payload)}, salt=SALT, compress=True)


def own_plans(user):
    qs = ChangePlan.objects.select_related('created_by', 'approved_by', 'cancelled_by')
    return qs if user.is_superuser else qs.filter(created_by=user)


def payload_visible(user, payload):
    if user.is_superuser:
        return True
    rows = payload['plan']['devices']
    ids = {r['id'] for r in rows}
    if set(Device.objects.restrict(user, 'view').filter(pk__in=ids).values_list('pk', flat=True)) != ids:
        return False
    required = {(r['id'], c['port']) for r in rows for c in r['changes'] if c.get('port')}
    required.update((payload['plan']['target'], port) for port in payload['plan']['target_ports'])
    required.update((payload['plan']['target'], port) for port in payload['plan'].get('target_tagged_ports', []))
    for hop in payload['plan']['path']:
        required.update(((hop['from'], hop['from_port']), (hop['to'], hop['to_port'])))
    visible = set(Interface.objects.restrict(user, 'view').filter(device_id__in=ids).values_list('device_id', 'name'))
    return required <= visible


def can_read(user, obj):
    return payload_visible(user, obj.payload)


def get_plan(user, pk, lock=False):
    # Avoid FOR UPDATE on nullable joined users.
    qs = own_plans(user)
    if lock:
        qs = qs.select_related(None).select_for_update()
    obj = get_object_or_404(qs, pk=pk)
    if not can_read(user, obj):
        raise Http404()
    return obj


@require_POST
@login_required
@permission_required((*PERMISSIONS, VIEW, ADD), raise_exception=True)
@csrf_protect
def save_plan(request):
    try:
        data = signing.loads(request.POST.get('preview_token', ''), salt=SALT, max_age=TTL)
        if data['user'] != request.user.pk:
            raise ValueError('Preview belongs to another user')
        nonce = uuid.UUID(data['nonce'])
        payload = current_record(request.user, data['inputs'])
        if digest(payload) != data['digest']:
            raise ValueError('Preview changed')
        with transaction.atomic():
            obj, _ = ChangePlan.objects.get_or_create(
                preview_id=nonce, defaults={'created_by': request.user,
                    'vlan': payload['plan']['vlan'], 'payload': payload, 'digest': data['digest']})
            if obj.created_by_id != request.user.pk or obj.digest != data['digest']:
                raise PermissionDenied()
        messages.success(request, 'Draft saved. No command sent to a switch.')
        return redirect('plugins:netbox_l2_topology:change-plan-detail', pk=obj.pk)
    except (signing.BadSignature, KeyError, TypeError, ValueError):
        messages.error(request, 'Preview expired, changed or failed validation. Generate a new preview.')
        return redirect('plugins:netbox_l2_topology:map')


@require_GET
@login_required
@permission_required((*PERMISSIONS, VIEW), raise_exception=True)
@never_cache
def plan_list(request):
    rows = [obj for obj in own_plans(request.user)[:100] if can_read(request.user, obj)]
    for obj in rows:
        obj.latest_execution = obj.executions.first()
    return render(request, 'netbox_l2_topology/change_plans.html', {'plans': rows})


@require_GET
@login_required
@permission_required((*PERMISSIONS, VIEW), raise_exception=True)
@never_cache
def plan_detail(request, pk):
    obj = get_plan(request.user, pk)
    intact = digest(obj.payload) == obj.digest
    from .precheck_views import context
    from .execution_views import execution_context
    return render(request, 'netbox_l2_topology/change_plan.html', {
        **context(request.user, obj, intact),
        **execution_context(request.user, obj, intact),
        'change_plan': obj, 'intact': intact,
        'planner_result': display_plan(obj.payload) if intact else None,
        'can_approve': intact and obj.status == 'draft' and request.user.has_perm(APPROVE),
        'can_cancel': obj.status in ('draft', 'approved') and request.user.has_perm(CHANGE),
    })


@require_POST
@login_required
@permission_required((*PERMISSIONS, VIEW, APPROVE), raise_exception=True)
@csrf_protect
def approve_plan(request, pk):
    with transaction.atomic():
        obj = get_plan(request.user, pk, lock=True)
        try:
            if obj.status != 'draft' or request.POST.get('confirm') != '1' or request.POST.get('digest') != obj.digest:
                raise ValueError('Invalid approval')
            if digest(obj.payload) != obj.digest or digest(current_record(request.user, obj.payload['inputs'])) != obj.digest:
                raise ValueError('Plan no longer matches current data')
            obj.status = 'approved'
            obj.approved_by = request.user
            obj.approved_at = timezone.now()
            obj.save(update_fields=['status', 'approved_by', 'approved_at'])
            messages.success(request, 'Plan approved and recorded. No execution queued.')
        except (ValueError, KeyError, TypeError):
            messages.error(request, 'Approval refused: plan changed, is invalid or was not confirmed. Generate a new preview.')
    return redirect('plugins:netbox_l2_topology:change-plan-detail', pk=pk)


@require_POST
@login_required
@permission_required((*PERMISSIONS, VIEW, CHANGE), raise_exception=True)
@csrf_protect
def cancel_plan(request, pk):
    with transaction.atomic():
        obj = get_plan(request.user, pk, lock=True)
        if obj.executions.exclude(status__in=('checked', 'blocked')).exists():
            messages.error(request, 'Execution already queued, started or completed; cancellation unavailable.')
            return redirect('plugins:netbox_l2_topology:change-plan-detail', pk=pk)
        if obj.status in ('draft', 'approved') and request.POST.get('confirm') == '1':
            obj.status = 'cancelled'
            obj.cancelled_by = request.user
            obj.cancelled_at = timezone.now()
            obj.save(update_fields=['status', 'cancelled_by', 'cancelled_at'])
            from .models import PrecheckRun
            PrecheckRun.objects.filter(plan=obj, status='pending').update(
                status='blocked', errors=['Plan cancelled. Read-only collections may still finish.'],
                finished_at=timezone.now())
            messages.success(request, 'Plan cancelled. Approval history retained.')
        else:
            messages.error(request, 'Cancellation not accepted.')
    return redirect('plugins:netbox_l2_topology:change-plan-detail', pk=pk)
