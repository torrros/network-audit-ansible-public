"""Device tab and protected exports; no switch writes."""
import hashlib
import json
import re

import yaml
from django.core.exceptions import PermissionDenied
from django.http import HttpResponse, Http404
from django.shortcuts import get_object_or_404
from django.views.decorators.cache import never_cache
from django.utils.decorators import method_decorator
from dcim.models import Device
from netbox.views import generic
from utilities.views import ViewTab, register_model_view

from .models import ConfigSnapshot
from .config_display import build_display, diff_lines
from .network_display import port_panel, defaults_supported, effective_port
from .network_views import neighbors
from .collection_views import ADD, VIEW, supported
from .platform_registry import capable
from .models import CollectionRequest

PERM = 'netbox_l2_topology.view_configsnapshot'
RAW_PERM = 'netbox_l2_topology.view_raw_config'
SECTIONS = ('overview', 'vlans', 'ports', 'security', 'management', 'raw', 'json', 'yaml', 'backups', 'diff')


def verified_raw(snapshot):
    raw = snapshot.raw_config
    if not raw or hashlib.sha256(raw.encode('utf-8')).hexdigest() != snapshot.source_hash:
        raise ValueError('Original configuration missing or integrity check failed')
    return raw


@register_model_view(Device, name='actual_config', path='actual-config')
@method_decorator(never_cache, name='dispatch')
class DeviceActualConfig(generic.ObjectView):
    queryset = Device.objects.all()
    template_name = 'netbox_l2_topology/device_config.html'
    tab = ViewTab(label='Actual Config', permission=PERM)

    def _selection(self, request, device):
        rows = ConfigSnapshot.objects.filter(device=device).order_by('-collected_at', '-pk')
        version = request.GET.get('version')
        if version:
            if not version.isdigit():
                raise Http404()
            selected = get_object_or_404(rows, pk=int(version))
        else:
            selected = rows.first()
        return rows, selected

    def get(self, request, pk, *args, **kwargs):
        if not request.user.has_perm(PERM):
            raise PermissionDenied()
        device = get_object_or_404(Device.objects.restrict(request.user, 'view'), pk=pk)
        export = request.GET.get('download')
        if export:
            _, snap = self._selection(request, device)
            if snap is None or export not in ('raw', 'json', 'yaml'):
                raise Http404()
            if export == 'raw':
                if not request.user.has_perm(RAW_PERM):
                    raise PermissionDenied()
                if not snap.raw_config:
                    raise Http404()
                try:
                    content = verified_raw(snap)
                except ValueError:
                    return HttpResponse('Original configuration unavailable', status=503)
                suffix = 'cfg'
            elif export == 'json':
                content = json.dumps(snap.normalized, ensure_ascii=False, indent=2)
                suffix = 'json'
            else:
                content = yaml.safe_dump(snap.normalized, allow_unicode=True, sort_keys=False)
                suffix = 'yaml'
            response = HttpResponse(content, content_type='application/octet-stream')
            response['Content-Disposition'] = f'attachment; filename="device-{device.pk}-snapshot-{snap.pk}.{suffix}"'
            response['X-Content-Type-Options'] = 'nosniff'
            return response
        return super().get(request, pk=pk, *args, **kwargs)

    def get_extra_context(self, request, instance):
        rows, snap = self._selection(request, instance)
        section = request.GET.get('section', 'overview')
        if section not in SECTIONS:
            raise Http404()
        can_raw = request.user.has_perm(RAW_PERM)
        if section == 'raw' and not can_raw:
            raise PermissionDenied()
        history = list(rows.defer('normalized')[:3])
        context = dict(section=section, sections=[s for s in SECTIONS if s != 'raw' or can_raw],
                       versions=history, snapshot=snap, current_id=history[0].pk if history else None,
                       can_raw=can_raw)
        context['can_collect'] = request.user.has_perm(ADD) and supported(instance)
        context['can_plan_vlan'] = capable(instance, 'vlan_preview')
        if request.user.has_perm(VIEW) or context['can_collect']:
            context['collection_job'] = CollectionRequest.objects.filter(device=instance).first()
        if not snap:
            return context
        doc = snap.normalized
        display = build_display(doc)
        context.update(display)
        panel_mode = request.GET.get('panel', 'vlan')
        if panel_mode not in ('vlan', 'admin', 'dhcp', 'loop', 'security'):
            raise Http404()
        context['panel_mode'] = panel_mode
        raw_verified = bool(snap.raw_config and hashlib.sha256(snap.raw_config.encode('utf-8')).hexdigest() == snap.source_hash)
        use_defaults = defaults_supported(doc, instance.device_type.model,
                                         instance.device_type.manufacturer.slug, raw_verified)
        # Current parser stores one positive loop-protect port-list; if multiple
        # lists exist, do not infer absent ports until the parser is extended.
        loop_lists = re.findall(r'(?m)^\s*loop-protect\s+[0-9][^\r\n]*', snap.raw_config or '')
        for port in display['ports']:
            port['effective'] = effective_port(port, doc, use_defaults, len(loop_lists) <= 1)
        context['port_legend'] = port_panel(display['ports'], panel_mode)
        context['panel_ports'] = display['ports']
        peer_map = neighbors(request.user, instance) if section in ('overview', 'ports') else {}
        for port in display['ports']:
            port['neighbors'] = peer_map.get(port['port'], [])
        context['vlan_count'] = len(display['vlans'])
        context['port_count'] = len(display['ports'])
        vid = request.GET.get('vid', '')
        port_filter = request.GET.get('port', '').strip()
        if vid:
            if not vid.isascii() or not vid.isdigit() or not 1 <= int(vid) <= 4094:
                raise Http404()
            vid = str(int(vid))
        context.update(vid=vid, port_filter=port_filter)
        if section == 'vlans' and vid:
            context['vlans'] = [row for row in display['vlans'] if row['vid'] == vid]
        if section == 'ports':
            context['ports'] = [row for row in display['ports']
                                if (not vid or row['untagged'] == int(vid) or int(vid) in row['tagged'])
                                and (not port_filter or (row['port'] == port_filter if request.GET.get('exact') == '1'
                                     else port_filter.casefold() in row['port'].casefold()))]
        if section == 'raw':
            try:
                context['display_text'] = verified_raw(snap)
                context['download_available'] = True
            except ValueError:
                context['display_text'] = 'RAW unavailable: collect again or check integrity.'
        elif section == 'json':
            context['display_text'] = json.dumps(doc, ensure_ascii=False, indent=2)
            context['download_available'] = True
        elif section == 'yaml':
            context['display_text'] = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)
            context['download_available'] = True
        elif section == 'diff':
            mode = request.GET.get('format', 'json')
            if mode not in ('json', 'raw'):
                raise Http404()
            if mode == 'raw' and not can_raw:
                raise PermissionDenied()
            other = request.GET.get('compare')
            if other and not other.isdigit():
                raise Http404()
            candidates = rows.exclude(pk=snap.pk)
            previous = get_object_or_404(candidates, pk=int(other)) if other else (
                candidates.filter(collected_at__lt=snap.collected_at).first())
            context.update(compare_snapshot=previous, diff_format=mode,
                           compare_choices=[row for row in history if row.pk != snap.pk])
            if previous:
                try:
                    if mode == 'raw':
                        old, new = verified_raw(previous), verified_raw(snap)
                    else:
                        old = json.dumps(previous.normalized, sort_keys=True, indent=2, ensure_ascii=False)
                        new = json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False)
                    context['diff_lines'] = diff_lines(old, new, previous.pk, snap.pk)
                except ValueError:
                    context['diff_error'] = 'RAW comparison unavailable: one version lacks valid original text.'
        return context
