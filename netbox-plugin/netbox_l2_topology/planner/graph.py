"""Undirected graph of explicitly approved, unambiguous L2 adjacencies."""
from collections import Counter, defaultdict, deque
from .validation import physical_port, preview_port


def endpoint(link, side):
    return link.get(side + '_device'), link.get(side + '_port')


class Topology:
    def __init__(self, links, *, allow_off=False, allow_cx=False):
        self.allow_off = allow_off
        self.adj = defaultdict(list)
        self.occupied = set()
        self.excluded = Counter()
        self.links = {}
        endpoints = Counter()
        for link in links:
            for side in ('a', 'b'):
                pair = endpoint(link, side)
                if pair[0] is not None and pair[1]:
                    self.occupied.add(pair)
                    endpoints[pair] += 1
        for link in links:
            a, b = endpoint(link, 'a'), endpoint(link, 'b')
            if a[0] is None or b[0] is None or a[0] == b[0]:
                reason = 'unresolved/self-link'
            elif link.get('status') not in ('verified', 'manual') or (link['status'] == 'manual' and not link.get('manual_lock')):
                reason = 'not approved'
            elif not allow_off and not link.get('allow_automation'):
                reason = 'automation off'
            elif not (preview_port if allow_cx else physical_port)(a[1]) or not (preview_port if allow_cx else physical_port)(b[1]):
                reason = 'unsupported port identifier'
            elif link.get('ambiguous') or endpoints[a] != 1 or endpoints[b] != 1:
                reason = 'ambiguous endpoint'
            else:
                if link['id'] in self.links:
                    raise ValueError('Duplicate topology link ID')
                self.links[link['id']] = link
                self.adj[a[0]].append((b[0], link['id']))
                self.adj[b[0]].append((a[0], link['id']))
                continue
            self.excluded[reason] += 1
        for edges in self.adj.values():
            edges.sort()

    def hierarchy_cost(self, node, link_id):
        parent = self.links[link_id].get('parent_device')
        if parent == node:
            return (0, 0)
        if parent is None:
            return (0, 1)
        return (1, 0)

    def shortest_paths(self, source, target, limit=5):
        """BFS distance, rank equal-hop paths by reverse/unknown hierarchy edges."""
        if not 1 <= limit <= 20:
            raise ValueError('Invalid path limit')
        if source == target:
            return [[]], False
        distance = {target: 0}
        queue = deque([target])
        while queue:
            node = queue.popleft()
            for peer, _ in self.adj[node]:
                if peer not in distance:
                    distance[peer] = distance[node] + 1
                    queue.append(peer)
        if source not in distance:
            return [], False
        # Retain only the best limit+1 suffixes at each BFS layer.
        # Unlike truncating a DFS, a preferred path cannot be hidden by early enumeration.
        best = {target: [(0, 0, [])]}
        for node in sorted(distance, key=distance.get):
            if node == target or distance[node] > distance[source]:
                continue
            choices = []
            for peer, link_id in self.adj[node]:
                if distance[peer] != distance[node] - 1:
                    continue
                reverse, unknown = self.hierarchy_cost(node, link_id)
                for r, u, suffix in best[peer]:
                    choices.append((r + reverse, u + unknown, [link_id] + suffix))
            best[node] = sorted(choices)[:limit + 1]
        paths = best[source]
        return [row[2] for row in paths[:limit]], len(paths) > limit

    def route(self, source, target, path):
        """Resolve explicit link IDs in source-to-target order; reject loops."""
        devices, hops = [source], []
        for link_id in path:
            link = self.links.get(link_id)
            if not link:
                raise ValueError('Path uses an ineligible link')
            a, b = endpoint(link, 'a'), endpoint(link, 'b')
            if a[0] != devices[-1]:
                a, b = b, a
            if a[0] != devices[-1] or b[0] in devices:
                raise ValueError('Path is disconnected or cyclic')
            hops.append({'id': link_id, 'from': a[0], 'from_port': a[1],
                         'to': b[0], 'to_port': b[1], 'status': link['status'],
                         'parent_device': link.get('parent_device'),
                         'automation': bool(link.get('allow_automation')),
                         'direction': ('parent_to_child' if link.get('parent_device') == a[0] else
                                       'child_to_parent' if link.get('parent_device') == b[0] else 'undetermined'),
                         'last_updated': link.get('last_updated'), 'last_seen': link.get('last_seen')})
            devices.append(b[0])
        if devices[-1] != target:
            raise ValueError('Path does not reach destination')
        return devices, hops
