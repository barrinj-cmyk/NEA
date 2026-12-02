import math
import sys
from collections import deque
from dataclasses import dataclass, field
from typing import NamedTuple

from heap import MinHeap

V3_EXPLOITABILITY_MAX = 3.9
WEIGHT_DECIMALS = 1
COST_DECIMALS = 6
ENTRY_NODE = "attacker"


def _warn(message):
    print(f"WARNING: {message}", file=sys.stderr)


# ---------- data classes ----------
@dataclass(frozen=True)
class Service:
    product: str
    version: str
    port: int


@dataclass
class Host:
    ip: str
    services: list = field(default_factory=list)


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    cve_id: str
    service: str
    weight: float


class PathResult(NamedTuple):
    nodes: list   # node ids from start to target
    cost: float   # sum of edge weights
    edges: list   # Edge objects along the path


# ---------- weight transform ----------
def exploitability_to_weight(score):
    """Convert a CVSS v3 exploitability sub-score (0-3.9) to an edge weight.

    weight = 3.9 - score, so the easiest exploit (3.9) costs 0 and the
    hardest (0.0) costs 3.9. Raises ValueError for anything out of range.
    """
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError(f"exploitability must be a number, got {score!r}")
    if not 0 <= score <= V3_EXPLOITABILITY_MAX:
        raise ValueError(
            f"exploitability {score} outside 0-{V3_EXPLOITABILITY_MAX}"
        )
    return round(V3_EXPLOITABILITY_MAX - score, WEIGHT_DECIMALS)


# ---------- graph ----------
class Graph:
    """Directed weighted graph stored as an adjacency list.

    At most one edge per (source, target) pair: the lowest-weight one wins.
    """

    def __init__(self):
        self._adjacency = {}  # node -> {target node -> Edge}

    def add_node(self, node_id):
        self._adjacency.setdefault(node_id, {})

    def add_edge(self, edge):
        weight = edge.weight
        if isinstance(weight, bool) or not isinstance(weight, (int, float)):
            raise ValueError(f"edge weight must be a number, got {weight!r}")
        if not weight >= 0 or math.isinf(weight):
            raise ValueError(f"edge weight must be finite and >= 0, got {weight}")
        self.add_node(edge.source)
        self.add_node(edge.target)
        existing = self._adjacency[edge.source].get(edge.target)
        if existing is None or weight < existing.weight:
            self._adjacency[edge.source][edge.target] = edge

    def has_node(self, node_id):
        return node_id in self._adjacency

    def nodes(self):
        return list(self._adjacency)

    def neighbours(self, node_id):
        """Outgoing Edge objects from node_id."""
        if node_id not in self._adjacency:
            raise ValueError(f"unknown node {node_id!r}")
        return list(self._adjacency[node_id].values())

    def edge_count(self):
        return sum(len(targets) for targets in self._adjacency.values())


# ---------- builder ----------
def _best_vulnerability(host, vuln_db):
    """Return (weight, cve_id, service_label) for the host's easiest CVE,
    or None if it has no usable CVE."""
    best = None
    for service in host.services:
        for cve_id, exploitability in vuln_db.get_vulnerabilities(
            service.product, service.version
        ):
            try:
                weight = exploitability_to_weight(exploitability)
            except ValueError as error:
                _warn(f"skipping {cve_id} on {host.ip}: {error}")
                continue
            label = f"{service.product} {service.version} (port {service.port})"
            candidate = (weight, cve_id, label)
            if best is None or candidate < best:
                best = candidate
    return best


def _can_reach(source, target, reachability):
    if reachability is None:
        return True  # no topology given: assume a flat network
    return target in reachability.get(source, ())


def build_graph(hosts, vuln_db, entry_node=ENTRY_NODE, reachability=None):
    """Build the attack graph.

    hosts:        list of Host
    vuln_db:      object with get_vulnerabilities(product, version)
    entry_node:   the attacker's starting node (virtual, or a host IP)
    reachability: optional {source: iterable of targets it can connect to}.
                  Without it every node can reach every host, so the direct
                  edge is always cheapest and no multi-hop chain appears.
    """
    graph = Graph()
    graph.add_node(entry_node)
    for host in hosts:
        graph.add_node(host.ip)

    sources = [entry_node] + [h.ip for h in hosts if h.ip != entry_node]
    for host in hosts:
        best = _best_vulnerability(host, vuln_db)
        if best is None:
            continue
        weight, cve_id, label = best
        for source in sources:
            if source == host.ip:
                continue
            if _can_reach(source, host.ip, reachability):
                graph.add_edge(Edge(source, host.ip, cve_id, label, weight))
    return graph


# ---------- algorithms ----------
def _require_nodes(graph, start, target):
    for node in (start, target):
        if not graph.has_node(node):
            raise ValueError(f"unknown node {node!r}")


def _build_result(start, target, parent_edge):
    edges = []
    node = target
    while node != start:
        edge = parent_edge[node]
        edges.append(edge)
        node = edge.source
    edges.reverse()
    nodes = [start] + [edge.target for edge in edges]
    cost = round(sum(edge.weight for edge in edges), COST_DECIMALS)
    return PathResult(nodes, cost, edges)


def bfs_shortest_path(graph, start, target):
    """Fewest-hops path ignoring weights (baseline). None if unreachable."""
    _require_nodes(graph, start, target)
    parent_edge = {}
    visited = {start}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        if node == target:
            return _build_result(start, target, parent_edge)
        for edge in graph.neighbours(node):
            if edge.target not in visited:
                visited.add(edge.target)
                parent_edge[edge.target] = edge
                queue.append(edge.target)
    return None


def dijkstra_shortest_path(graph, start, target):
    """Lowest total-weight path using the custom MinHeap. None if unreachable."""
    _require_nodes(graph, start, target)
    distance = {node: math.inf for node in graph.nodes()}
    distance[start] = 0.0
    parent_edge = {}
    visited = set()
    heap = MinHeap()
    heap.push(0.0, start)

    while not heap.is_empty():
        current_distance, node = heap.pop_min()
        visited.add(node)
        if node == target:
            return _build_result(start, target, parent_edge)
        for edge in graph.neighbours(node):
            neighbour = edge.target
            if neighbour in visited:
                continue
            candidate = current_distance + edge.weight
            if candidate < distance[neighbour]:
                distance[neighbour] = candidate
                parent_edge[neighbour] = edge
                if neighbour in heap:
                    heap.decrease_key(neighbour, candidate)
                else:
                    heap.push(candidate, neighbour)
    return None