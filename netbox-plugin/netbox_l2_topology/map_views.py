"""Read-only logical topology map, in the database rather than dcim cables."""
from collections import defaultdict, deque
from urllib.parse import urlencode
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.views.generic import TemplateView
from django.shortcuts import get_object_or_404
from django.http import Http404
from django.core.exceptions import PermissionDenied
from .network_views import latest_snapshots
from .network_display import vlan_id, membership, link_state, LINK_COLORS, incomplete
from dcim.models import Device, Site, Interface
from .models import LogicalLink, TopologyNodePlacement, TopologyHiddenLink
from .site_filters import filter_site_links
from .planner_ui import can_plan, map_context, visible_ips


def _layout(nodes, links, preferred=None):
    """Deterministic radial layout. No fake spanning-tree edges or links via other nodes."""
    import math
    adjacent = {key: set() for key in nodes}
    for a, b in links:
        adjacent[a].add(b)
        adjacent[b].add(a)
    remaining = set(nodes)
    components = []
    while remaining:
        anchor = min(remaining)
        found, todo = set(), [anchor]
        while todo:
            k = todo.pop()
            if k in found:
                continue
            found.add(k)
            todo.extend(adjacent[k] - found)
        remaining -= found
        components.append(found)
    components.sort(key=lambda c: (preferred not in c, -len(c), sorted(c)[0]))
    positions = {}
    x_shift = 0
    max_h = 620
    for comp in components:
        hub = preferred if preferred in comp else min(comp, key=lambda n: (-len(adjacent[n]), nodes[n]['name']))
        parents, depth = {hub: None}, {hub: 0}
        queue = deque([hub])
        while queue:
            cur = queue.popleft()
            for nxt in sorted(adjacent[cur], key=lambda n: nodes[n]['name']):
                if nxt not in depth:
                    parents[nxt] = cur
                    depth[nxt] = depth[cur] + 1
                    queue.append(nxt)
        first = sorted((n for n in comp if depth[n] == 1), key=lambda n: nodes[n]['name'])
        count = len(first)
        # Each first-hop neighbor has its own radial sector. Downstream descendants
        # extend outside the ring, never draw a chain THROUGH unrelated boxes.
        radius = max(330, int(count * 31))
        if len(comp) == 1:
            positions[hub] = (x_shift + 210, 260)
            x_shift += 480
            continue
        cx, cy = x_shift + radius + 230, max(510, radius + 220)
        positions[hub] = (cx, cy)
        angle_by_node = {}
        for i, n in enumerate(first):
            angle = -math.pi / 2 + i * (2 * math.pi / max(1, count))
            angle_by_node[n] = angle
            positions[n] = (cx + radius*math.cos(angle), cy + radius*math.sin(angle))
        for n in sorted((n for n in comp if depth[n] > 1), key=lambda n:(depth[n], nodes[n]['name'])):
            par = parents[n]
            angle = angle_by_node[par]
            siblings = sorted(m for m in adjacent[par] if parents.get(m) == par)
            offset = (siblings.index(n) - (len(siblings)-1)/2) * .20
            angle_by_node[n] = angle + offset
            r = radius + 245*(depth[n]-1)
            positions[n] = (cx+r*math.cos(angle+offset),cy+r*math.sin(angle+offset))
        x_shift += 2*radius+540+max(depth.values())*230
        max_h = max(max_h, int(2*(radius+210+max(depth.values())*190)))
    min_x = min((v[0] for v in positions.values()), default=0)
    min_y = min((v[1] for v in positions.values()), default=0)
    # Shift for consistent padding around labels.
    positions = {n: (round(x-min_x+135), round(y-min_y+110)) for n,(x,y) in positions.items()}
    width = max(950, round(max((x for x,y in positions.values()), default=700)+165))
    height = max(660, round(max((y for x,y in positions.values()), default=500)+120))
    return positions, width, height


class TopologyMap(LoginRequiredMixin, PermissionRequiredMixin, TemplateView):
    permission_required = 'netbox_l2_topology.view_logicallink'
    template_name = 'netbox_l2_topology/map.html'

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        can_overlay = self.request.user.has_perm('netbox_l2_topology.view_configsnapshot')
        planner_mode = self.request.GET.get('planner') == '1'
        planner_allowed = can_plan(self.request.user)
        if planner_mode and not planner_allowed:
            raise PermissionDenied()
        raw_vid = self.request.GET.get('vid', '').strip()
        vid = vlan_id(raw_vid)
        if raw_vid and not can_overlay:
            raise PermissionDenied()
        if raw_vid and vid is None:
            raise Http404('Invalid VLAN ID')
        links = list(LogicalLink.objects.select_related(
            'local_interface__device__site',
            'remote_interface__device__site',
            'remote_endpoint',
        ).order_by('pk'))

        site_slug = self.request.GET.get('site', '').strip()
        selected_site = (
            get_object_or_404(Site, slug=site_slug)
            if site_slug else None
        )
        show_external = (
            bool(selected_site)
            and self.request.GET.get('external') == '1'
        )

        if selected_site:
            links = filter_site_links(
                links,
                selected_site.pk,
                include_external=show_external,
            )

        # Only expose links for visible NetBox devices.
        visible_ids = set(
            Device.objects.restrict(
                self.request.user, "view"
            ).values_list("pk", flat=True)
        )

        links = [
            link for link in links
            if link.local_interface.device_id in visible_ids
            and (
                not link.remote_interface_id
                or link.remote_interface.device_id in visible_ids
            )
        ]

        # Hidden links remain in LogicalLink and audit statistics.
        hidden_by_key = dict(
            TopologyHiddenLink.objects.values_list(
                "link_key", "pk"
            )
        )

        hidden_link_options = []
        visible_links = []

        for link in links:
            hidden_id = hidden_by_key.get(link.link_key)

            if hidden_id is None:
                visible_links.append(link)
                continue

            if link.remote_interface_id:
                remote_name = link.remote_interface.device.name
                remote_port = link.remote_interface.name
            else:
                remote_name = link.remote_endpoint.label
                remote_port = link.remote_port

            hidden_link_options.append({
                "id": hidden_id,
                "label": (
                    f"{link.local_interface.device.name} / "
                    f"{link.local_interface.name} ↔ "
                    f"{remote_name} / {remote_port}"
                ),
            })

        links = visible_links

        sites = list(
            Site.objects.order_by('name').values('slug', 'name')
        )

        scope = (
            f"site:{selected_site.pk}"
            if selected_site else "all"
        )

        placements = list(
            TopologyNodePlacement.objects.filter(
                scope=scope
            ).select_related('device__site')
        )

        hidden_ids = {
            item.device_id
            for item in placements
            if item.hidden
        }

        links = [
            link for link in links
            if link.local_interface.device_id not in hidden_ids
            and (
                not link.remote_interface_id
                or link.remote_interface.device_id not in hidden_ids
            )
        ]

        selected = '' if planner_mode else self.request.GET.get('device', '').strip()
        try: selected_id = int(selected) if selected else None
        except ValueError: selected_id = None
        if selected_id and any(l.local_interface.device_id == selected_id or
              (l.remote_interface_id and l.remote_interface.device_id == selected_id) for l in links):
            links = [l for l in links if l.local_interface.device_id == selected_id or
                (l.remote_interface_id and l.remote_interface.device_id == selected_id)]
        else: selected_id = None
        nodes, pairs = {}, []
        for link in links:
            left = link.local_interface.device
            a = 'd'+str(left.pk)
            nodes[a] = dict(name=left.name, url=left.get_absolute_url(), device_id=left.pk, unknown=False)
            if link.remote_interface_id:
                right = link.remote_interface.device
                b = 'd'+str(right.pk)
                nodes[b] = dict(name=right.name, url=right.get_absolute_url(), device_id=right.pk, unknown=False)
            else:
                ep = link.remote_endpoint
                b = 'e'+str(ep.pk)
                nodes[b] = dict(name=ep.label, url='', device_id=None, unknown=True)
            pairs.append((a,b))

        visible_device_ids = set(
            Device.objects.restrict(
                self.request.user, "view"
            ).values_list("pk", flat=True)
        )

        if not selected_id:
            for placement in placements:
                if (
                    not placement.pinned
                    or placement.hidden
                    or placement.device_id not in visible_device_ids
                ):
                    continue

                device = placement.device

                if (
                    selected_site
                    and not show_external
                    and device.site_id != selected_site.pk
                ):
                    continue

                key = "d" + str(device.pk)

                if key not in nodes:
                    nodes[key] = dict(
                        name=device.name,
                        url=device.get_absolute_url(),
                        device_id=device.pk,
                        unknown=False,
                    )

        preferred = 'd'+str(selected_id) if selected_id else None
        xy, width, height = _layout(nodes, pairs, preferred)

        scope = (
            f"site:{selected_site.pk}"
            if selected_site else "all"
        )

        saved_positions = TopologyNodePlacement.objects.filter(
            scope=scope,
            device_id__in=[
                node["device_id"]
                for node in nodes.values()
                if node["device_id"] is not None
            ],
        ).values("device_id", "x", "y")

        for position in saved_positions:
            key = "d" + str(position["device_id"])
            if key in xy:
                xy[key] = (
                    position["x"],
                    position["y"],
                )

        width = max(
            width,
            max((x + 165 for x, y in xy.values()), default=950),
        )
        height = max(
            height,
            max((y + 120 for x, y in xy.values()), default=660),
        )
        # Inventory primary IP, not an address inferred from a hostname or LLDP port.
        mapped = list(Device.objects.restrict(self.request.user, 'view').filter(
            pk__in=[n['device_id'] for n in nodes.values() if n['device_id']]))
        ips = visible_ips(self.request.user, mapped)
        ip_by_device = {d.pk: ips.get(d.primary_ip4_id) or ips.get(d.primary_ip6_id, '') for d in mapped}
        for value in nodes.values():
            value['ip'] = ip_by_device.get(value['device_id'], '')
        degrees = defaultdict(int)
        for a,b in pairs: degrees[a] += 1; degrees[b] += 1
        for key, value in nodes.items():
            value['key'] = key
            value['x'], value['y'] = xy[key]
            value['selected'] = key == preferred
            value['degree'] = degrees[key]
            params = {'device': value['device_id']}
            if vid:
                params['vid'] = vid
            if site_slug:
                params['site'] = site_slug
            if show_external:
                params['external'] = '1'
            value['map_url'] = (
                self.request.path + '?' + urlencode(params)
                if value['device_id'] else ''
            )
        edges=[]
        for link,(a,b) in zip(links,pairs):
            x1,y1=xy[a]; x2,y2=xy[b]
            dx,dy=x2-x1,y2-y1
            if dx or dy:
                scale=min(102/abs(dx) if dx else 9999, 26/abs(dy) if dy else 9999)
                x1,y1=x1+dx*scale, y1+dy*scale
                x2,y2=x2-dx*scale, y2-dy*scale
            edges.append(dict(id=link.pk, a_key=a, b_key=b, x1=x1,y1=y1,x2=x2,y2=y2,
                status=link.status, a_name=nodes[a]['name'], b_name=nodes[b]['name'],
                a_ip=nodes[a]['ip'], b_ip=nodes[b]['ip'],
                a_port=link.local_interface.name,
                b_port=link.remote_interface.name if link.remote_interface_id else link.remote_port,
                url=link.get_absolute_url(), locked=link.manual_lock, automation=link.allow_automation,
                parent_a=(link.parent_device_id == link.local_interface.device_id),
                parent_b=(link.remote_interface_id is not None and link.parent_device_id == link.remote_interface.device_id),
                directed=bool(link.parent_device_id)))
        if vid:
            configs = {s.device_id: s for s in latest_snapshots(self.request.user, [n['device_id'] for n in nodes.values() if n['device_id']])}
            for n in nodes.values():
                snap = configs.get(n['device_id'])
                doc = snap.normalized if snap else {}
                n['vlan_state'] = ('present' if str(vid) in doc.get('vlans', {}) else
                                   'unknown' if not snap or incomplete(doc) else 'not listed')
                n['vlan_date'] = snap.collected_at if snap else None
            for edge in edges:
                a = configs.get(nodes[edge['a_key']]['device_id'])
                b = configs.get(nodes[edge['b_key']]['device_id'])
                edge['vlan_a'] = membership(a.normalized if a else None, edge['a_port'], vid)
                edge['vlan_b'] = membership(b.normalized if b else None, edge['b_port'], vid)
                edge['vlan_state'] = link_state(edge['vlan_a'], edge['vlan_b'])
                edge['vlan_color'] = LINK_COLORS[edge['vlan_state']]
        overview_params = {}
        if vid:
            overview_params['vid'] = vid
        if site_slug:
            overview_params['site'] = site_slug
        if show_external:
            overview_params['external'] = '1'

        site_overview_url = self.request.path
        if overview_params:
            site_overview_url += '?' + urlencode(overview_params)

        addable_devices = []
        can_add_devices = (
            self.request.user.has_perm(
                "netbox_l2_topology.add_topologynodeplacement"
            )
            and self.request.user.has_perm(
                "netbox_l2_topology.change_topologynodeplacement"
            )
        )

        if can_add_devices:
            available = Device.objects.restrict(
                self.request.user, "view"
            ).select_related("site").order_by("name")

            if selected_site and not show_external:
                available = available.filter(
                    site_id=selected_site.pk
                )

            for device in available:
                if "d" + str(device.pk) not in nodes:
                    addable_devices.append({
                        "id": device.pk,
                        "label": (
                            f"{device.name} "
                            f"({device.site.name if device.site else 'No site'})"
                        ),
                    })

        can_manage_hidden_links = (
            self.request.user.has_perm(
                "netbox_l2_topology.add_topologyhiddenlink"
            )
            and self.request.user.has_perm(
                "netbox_l2_topology.delete_topologyhiddenlink"
            )
        )

        # Preload interface options for mapped devices.
        # Honor NetBox object-level view permissions.
        map_port_options = {}
        mapped_device_ids = {
            node["device_id"]
            for node in nodes.values()
            if node.get("device_id")
        }

        if (
            mapped_device_ids
            and self.request.user.has_perm("dcim.view_interface")
        ):
            interfaces = (
                Interface.objects.restrict(self.request.user, "view")
                .filter(device_id__in=mapped_device_ids)
                .order_by("device_id", "name")
                .values("id", "name", "device_id")
            )

            for iface in interfaces:
                map_port_options.setdefault(
                    str(iface["device_id"]), []
                ).append({
                    "id": iface["id"],
                    "name": iface["name"],
                })

        planner_params = {**overview_params, 'planner': '1'}
        if selected_id:
            planner_params['target'] = selected_id
        context.update(
            planner_allowed=planner_allowed, planner_mode=planner_mode,
            planner_entry_url=self.request.path + '?' + urlencode(planner_params),
            vlan_overlay=vid, can_overlay=can_overlay,
            map_port_options=map_port_options,
            hidden_link_options=hidden_link_options,
            can_manage_hidden_links=can_manage_hidden_links,
            addable_devices=addable_devices,
            map_nodes=sorted(nodes.values(),key=lambda n:n['name']),
            map_edges=edges,map_width=width,map_height=height,
            focused=selected_id,edge_count=len(links),
            sites=sites,selected_site_slug=site_slug,
            show_external=show_external,
            selected_site_name=selected_site.name if selected_site else '',
            site_overview_url=site_overview_url,
            can_edit_map=(
                not planner_mode and self.request.user.has_perm(
                    "netbox_l2_topology.add_topologynodeplacement"
                )
                and self.request.user.has_perm(
                    "netbox_l2_topology.change_topologynodeplacement"
                )
            ))
        if planner_mode:
            context.update(map_context(self.request, vid, site_slug, show_external,
                                       context['map_nodes'], edges))
        return context
