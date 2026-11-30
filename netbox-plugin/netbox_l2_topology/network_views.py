"""Latest snapshots only. No RAW exposure or changes to DCIM."""
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.db.models import OuterRef, Subquery, Q, Case, When, Value, BooleanField
from django.http import Http404
from django.views.generic import TemplateView
from dcim.models import Device, Interface
from .models import ConfigSnapshot, LogicalLink
from .network_display import vlan_id, incomplete, audit_states, STATE_LABELS
from .platform_registry import model_platform, PLATFORM_LABELS, platform_label
from .config_display import build_display, ranges
from .collection_views import ADD, VIEW, supported, latest_jobs, ACTIVE

PERM = 'netbox_l2_topology.view_configsnapshot'


def latest_snapshots(user, device_ids=None):
    devices = Device.objects.restrict(user, 'view')
    if device_ids is not None:
        devices = devices.filter(pk__in=device_ids)
    newest = ConfigSnapshot.objects.filter(device_id=OuterRef('device_id')).order_by('-collected_at', '-pk')
    return (ConfigSnapshot.objects.filter(device__in=devices, pk=Subquery(newest.values('pk')[:1]))
            .select_related('device__site', 'device__device_type__manufacturer', 'device__platform')
            .defer('raw_config').annotate(has_raw=Case(When(raw_config='', then=Value(False)),
                default=Value(True), output_field=BooleanField())).order_by('device__name', 'device_id'))


def neighbors(user, device):
    if not (user.has_perm('netbox_l2_topology.view_logicallink') and user.has_perm('dcim.view_interface')):
        return {}
    visible = Device.objects.restrict(user, 'view').values('pk')
    interfaces = Interface.objects.restrict(user, 'view').values('pk')
    qs = (LogicalLink.objects.filter(Q(local_interface__device=device) | Q(remote_interface__device=device))
          .filter(local_interface_id__in=interfaces, local_interface__device_id__in=visible)
          .filter(Q(remote_interface__isnull=True) |
                  Q(remote_interface_id__in=interfaces, remote_interface__device_id__in=visible))
          .select_related('local_interface__device', 'remote_interface__device', 'remote_endpoint'))
    result = {}
    for link in qs:
        local = link.local_interface.device_id == device.pk
        own = link.local_interface if local else link.remote_interface
        peer = link.remote_interface if local else link.local_interface
        if not peer and not user.has_perm('netbox_l2_topology.view_discoveredendpoint'):
            continue
        result.setdefault(own.name, []).append({
            'name': peer.device.name if peer else link.remote_endpoint.label,
            'port': peer.name if peer else link.remote_port,
            'url': peer.device.get_absolute_url() if peer else '',
            'status': link.status, 'protocol': link.protocol, 'last_seen': link.last_seen,
        })
    return result


class NetworkConfigs(LoginRequiredMixin, PermissionRequiredMixin, TemplateView):
    permission_required = PERM
    template_name = 'netbox_l2_topology/network_configs.html'
    explorer = False

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        q = self.request.GET
        raw_vid = q.get('vid', '').strip() if self.explorer else ''
        vid = vlan_id(raw_vid)
        if raw_vid and vid is None:
            raise Http404('Invalid VLAN ID')
        site = q.get('site', '')
        search = q.get('q', '').strip().casefold()
        devices = Device.objects.restrict(self.request.user, 'view')
        sites = list(devices.order_by('site__name').values('site__slug', 'site__name').distinct())
        qs = latest_snapshots(self.request.user)
        if site:
            qs = qs.filter(device__site__slug=site)
            devices = devices.filter(site__slug=site)
        if search:
            qs = qs.filter(device__name__icontains=search)
            devices = devices.filter(name__icontains=search)
        platform_filter = q.get('platform', '')
        if platform_filter and platform_filter not in PLATFORM_LABELS:
            raise Http404('Invalid platform filter')
        if platform_filter:
            ids = [d.pk for d in devices.select_related('device_type__manufacturer', 'platform')
                   if (model_platform(d) or 'other') == platform_filter]
            devices = devices.filter(pk__in=ids)
            qs = qs.filter(device_id__in=ids)
        model = q.get('model', '').strip().casefold()
        if model:
            devices = devices.filter(device_type__model__icontains=model)
            qs = qs.filter(device__device_type__model__icontains=model)
        firmware = q.get('firmware', '').strip().casefold()
        dhcp_filter = q.get('dhcp', '')
        if dhcp_filter not in ('', 'enabled', 'disabled', 'unknown'):
            raise Http404('Invalid DHCP filter')
        stp_filter = q.get('stp', '')
        if stp_filter not in ('', 'enabled', 'disabled', 'unknown'):
            raise Http404('Invalid STP filter')
        order = q.get('order', 'name')
        if order not in ('name', 'oldest', 'newest', 'unsupported'):
            raise Http404('Invalid sort')
        rows, vids, coverage, gaps = [], set(), 0, 0
        for snap in qs:
            coverage += 1
            doc = snap.normalized
            vids.update(v for v in doc.get('vlans', {}) if vlan_id(v) is not None)
            gaps += int(incomplete(doc))
            fw = doc.get('identity', {}).get('firmware') or ''
            states = audit_states(doc)
            if firmware and firmware not in fw.casefold():
                continue
            if dhcp_filter and dhcp_filter != states['dhcp']:
                continue
            if stp_filter and stp_filter != states['stp']:
                continue
            vlan = doc.get('vlans', {}).get(str(vid)) if vid else None
            if self.explorer and (vid is None or vlan is None):
                continue
            d = build_display(doc)
            rows.append({'snap': snap, 'vlan_count': len(d['vlans']), 'port_count': len(d['ports']),
                         'platform_label': platform_label(doc.get('platform')),
                         'ssh': STATE_LABELS[states['ssh']],
                         'unknown_membership': sum(p.get('membership_known') is False for p in d['ports']),
                         'dhcp': d['dhcp_status'], 'stp': d['stp_status'],
                         'loop': d['protected_count'], 'unsupported': d['unsupported'],
                         'firmware': doc.get('identity', {}).get('firmware'),
                         'vlan_name': vlan.get('name') if vlan else '',
                         'tagged': ranges(vlan.get('tagged_ports')) if vlan else '',
                         'untagged': ranges(vlan.get('untagged_ports')) if vlan else '',
                         'incomplete': incomplete(doc)})
        can_bulk = not self.explorer and self.request.user.has_perm(ADD)
        can_status = not self.explorer and (can_bulk or self.request.user.has_perm(VIEW))
        jobs = latest_jobs([row['snap'].device_id for row in rows]) if can_status else {}
        for row in rows:
            job = jobs.get(row['snap'].device_id)
            row['collection_job'] = job
            row['collect_eligible'] = can_bulk and supported(row['snap'].device)
            row['collect_active'] = bool(job and job.status in ACTIVE)
        ctx.update(can_bulk=can_bulk, can_status=can_status)
        if order in ('oldest', 'newest'):
            rows.sort(key=lambda row: row['snap'].collected_at, reverse=order == 'newest')
        elif order == 'unsupported':
            rows.sort(key=lambda row: (row['unsupported'] is None, row['unsupported'] or 0), reverse=True)
        ctx.update(rows=rows, explorer=self.explorer, vid=vid, vids=sorted(vids, key=lambda x: int(x)),
                   site=site, sites=sites, search=search, coverage=coverage, gaps=gaps,
                   inventory_count=devices.count(), model=model, firmware=firmware, dhcp_filter=dhcp_filter, order=order,
                   platform_filter=platform_filter, platform_options=PLATFORM_LABELS.items(), stp_filter=stp_filter)
        return ctx


class VLANExplorer(NetworkConfigs):
    explorer = True
