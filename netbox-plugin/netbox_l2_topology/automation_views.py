"""Explicit bulk edits of LogicalLink permission flags, never switch writes."""
from urllib.parse import urlencode
from django.contrib import messages
from django.contrib.auth.decorators import login_required, permission_required
from django.core import signing
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.shortcuts import redirect
from django.urls import reverse
from django.views.decorators.http import require_POST
from django.views.decorators.csrf import csrf_protect
from .models import LogicalLink
from .planner_ui import PERMISSIONS, inventory


@require_POST
@login_required
@permission_required((*PERMISSIONS, 'netbox_l2_topology.change_logicallink'), raise_exception=True)
@csrf_protect
def set_automation(request):
    """All-or-nothing update with revalidation of permissions, status and endpoints."""
    form = request.POST
    back = {'planner': '1'}
    for key, maximum in (('site', 100), ('external', 1), ('vid', 4), ('target', 10),
                         ('source', 10), ('new_source', 1), ('vlan_name', 32)):
        value = form.get(key, '')
        if value and len(value) <= maximum:
            back[key] = value
    destination = reverse('plugins:netbox_l2_topology:map') + '?' + urlencode(back)
    try:
        action = form.get('action')
        tokens = form.getlist('link')
        if action not in ('enable', 'disable') or form.get('confirm') != '1':
            raise ValueError('Select an action and confirm the topology permission change.')
        if not 1 <= len(tokens) <= 200:
            raise ValueError('Select between 1 and 200 links.')
        expected = {}
        for token in tokens:
            item = signing.loads(token, salt='l2-topology-automation-v1', max_age=3600)
            pk = item['id']
            if type(pk) is not int or pk <= 0 or pk in expected:
                raise ValueError('Invalid or duplicate link selection.')
            expected[pk] = item['updated']
        with transaction.atomic():
            # Lock only LogicalLink rows, without joining nullable endpoints.
            locked = list(LogicalLink.objects.select_for_update().filter(pk__in=expected).order_by('pk'))
            if len(locked) != len(expected):
                raise ValueError('A link has changed or disappeared. Refresh and review again.')
            _, _, _, potential = inventory(request.user, load_snapshots=False)
            changed = 0
            for link in locked:
                if link.pk not in potential.links:
                    raise ValueError('A link is no longer visible, eligible or unambiguous. No changes saved.')
                if link.last_updated.isoformat() != expected[link.pk]:
                    raise ValueError('A link changed after preview. Refresh and review again.')
                value = action == 'enable'
                if link.allow_automation == value:
                    continue
                link.allow_automation = value
                link.clean()
                link.save(update_fields=['allow_automation', 'last_updated'])
                changed += 1
        messages.success(request, f'Automation {action}: {changed} logical links updated. No switch commands sent.')
    except (signing.BadSignature, KeyError, TypeError, ValueError, ValidationError):
        # Do not expose signed payloads or internal exception data.
        messages.error(request, 'Automation flags not changed. Check confirmation, link eligibility and freshness; refresh and review again.')
    return redirect(destination)
