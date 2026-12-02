import random

import pytest

from graph import (
    ENTRY_NODE,
    Edge,
    Graph,
    Host,
    Service,
    bfs_shortest_path,
    build_graph,
    dijkstra_shortest_path,
    exploitability_to_weight,
)


# ---------- helpers ----------
def edge(source, target, weight, cve="CVE-TEST-0001"):
    return Edge(source, target, cve, "svc 1.0 (port 1)", weight)


def make_graph(triples):
    graph = Graph()
    for source, target, weight in triples:
        graph.add_edge(edge(source, target, weight))
    return graph


class FakeVulnDB:
    """Stands in for VulnDB: canned {(product, version): [(cve, score)]}."""

    def __init__(self, data):
        self._data = data
        self.calls = []

    def get_vulnerabilities(self, product, version):
        self.calls.append((product, version))
        return list(self._data.get((product, version), []))


def host(ip, *services):
    return Host(ip, [Service(p, v, port) for p, v, port in services])


# ---------- weight transform ----------
@pytest.mark.parametrize(
    "score, expected",
    [(3.9, 0.0), (0.0, 3.9), (2.8, 1.1), (1.0, 2.9), (2, 1.9)],
)
def test_weight_valid(score, expected):
    assert exploitability_to_weight(score) == pytest.approx(expected)


@pytest.mark.parametrize("score", [-0.1, 4.0, 10.0, float("nan"), "x", None, True])
def test_weight_invalid_rejected(score):
    with pytest.raises(ValueError):
        exploitability_to_weight(score)


# ---------- Graph class ----------
def test_add_edge_creates_nodes():
    graph = Graph()
    graph.add_edge(edge("A", "B", 1.0))
    assert graph.has_node("A") and graph.has_node("B")
    assert graph.edge_count() == 1


@pytest.mark.parametrize("weight", [-1.0, float("nan"), float("inf"), "1", None])
def test_add_edge_rejects_bad_weight(weight):
    with pytest.raises(ValueError):
        Graph().add_edge(edge("A", "B", weight))


def test_parallel_edges_keep_lowest_weight():
    graph = Graph()
    graph.add_edge(edge("A", "B", 2.0, "CVE-HIGH"))
    graph.add_edge(edge("A", "B", 0.5, "CVE-LOW"))
    graph.add_edge(edge("A", "B", 1.0, "CVE-MID"))
    (only,) = graph.neighbours("A")
    assert only.cve_id == "CVE-LOW" and only.weight == 0.5


def test_neighbours_unknown_node():
    with pytest.raises(ValueError):
        Graph().neighbours("ghost")


# ---------- TC-GRAPH-01 / TC-GRAPH-02 ----------
def test_tc_graph_01_linear_path():
    graph = make_graph([("A", "B", 1.5), ("B", "C", 2.0)])
    result = dijkstra_shortest_path(graph, "A", "C")
    assert result.nodes == ["A", "B", "C"]
    assert result.cost == pytest.approx(3.5)
    assert [e.target for e in result.edges] == ["B", "C"]


def test_tc_graph_02_disconnected_target():
    graph = make_graph([("A", "B", 1.0), ("B", "C", 1.0)])
    graph.add_node("D")
    assert dijkstra_shortest_path(graph, "A", "D") is None
    assert bfs_shortest_path(graph, "A", "D") is None


# ---------- Dijkstra vs BFS ----------
def test_dijkstra_and_bfs_differ():
    graph = make_graph(
        [("A", "D", 9.0), ("A", "B", 1.0), ("B", "C", 1.0), ("C", "D", 1.0)]
    )
    cheapest = dijkstra_shortest_path(graph, "A", "D")
    fewest = bfs_shortest_path(graph, "A", "D")
    assert cheapest.nodes == ["A", "B", "C", "D"]
    assert cheapest.cost == pytest.approx(3.0)
    assert fewest.nodes == ["A", "D"]
    assert fewest.cost == pytest.approx(9.0)


def test_dijkstra_uses_decrease_key():
    graph = make_graph(
        [("A", "B", 5.0), ("A", "C", 1.0), ("C", "B", 1.0), ("B", "D", 1.0)]
    )
    result = dijkstra_shortest_path(graph, "A", "D")
    assert result.nodes == ["A", "C", "B", "D"]
    assert result.cost == pytest.approx(3.0)


# ---------- boundary cases ----------
@pytest.mark.parametrize("algorithm", [dijkstra_shortest_path, bfs_shortest_path])
def test_start_equals_target(algorithm):
    graph = make_graph([("A", "B", 1.0)])
    result = algorithm(graph, "A", "A")
    assert result.nodes == ["A"] and result.cost == 0 and result.edges == []


@pytest.mark.parametrize("algorithm", [dijkstra_shortest_path, bfs_shortest_path])
def test_single_node_graph(algorithm):
    graph = Graph()
    graph.add_node("A")
    assert algorithm(graph, "A", "A").nodes == ["A"]


def test_equal_cost_tie_returns_a_shortest_path():
    graph = make_graph(
        [("A", "B", 1.0), ("B", "D", 1.0), ("A", "C", 1.0), ("C", "D", 1.0)]
    )
    result = dijkstra_shortest_path(graph, "A", "D")
    assert result.cost == pytest.approx(2.0)
    assert result.nodes in (["A", "B", "D"], ["A", "C", "D"])


def test_zero_weight_edges():
    graph = make_graph([("A", "B", 0.0), ("B", "C", 0.0)])
    result = dijkstra_shortest_path(graph, "A", "C")
    assert result.nodes == ["A", "B", "C"] and result.cost == 0


def test_maximum_weight_edges():
    graph = make_graph([("A", "B", 3.9), ("B", "C", 3.9)])
    assert dijkstra_shortest_path(graph, "A", "C").cost == pytest.approx(7.8)


def test_cycle_terminates():
    graph = make_graph([("A", "B", 1.0), ("B", "A", 1.0), ("B", "C", 1.0)])
    assert dijkstra_shortest_path(graph, "A", "C").nodes == ["A", "B", "C"]
    assert bfs_shortest_path(graph, "A", "C").nodes == ["A", "B", "C"]


def test_edges_are_directed():
    graph = make_graph([("A", "B", 1.0)])
    assert dijkstra_shortest_path(graph, "B", "A") is None


# ---------- erroneous input ----------
@pytest.mark.parametrize("algorithm", [dijkstra_shortest_path, bfs_shortest_path])
@pytest.mark.parametrize("start, target", [("ghost", "A"), ("A", "ghost")])
def test_unknown_nodes_raise(algorithm, start, target):
    graph = make_graph([("A", "B", 1.0)])
    with pytest.raises(ValueError):
        algorithm(graph, start, target)


# ---------- randomised check against brute force ----------
def brute_force(graph, start, target):
    """Return (min_cost, min_hops) over all simple paths, or (None, None)."""
    best = {"cost": None, "hops": None}

    def explore(node, visited, cost, hops):
        if node == target:
            if best["cost"] is None or cost < best["cost"]:
                best["cost"] = cost
            if best["hops"] is None or hops < best["hops"]:
                best["hops"] = hops
            return
        for e in graph.neighbours(node):
            if e.target not in visited:
                explore(e.target, visited | {e.target}, cost + e.weight, hops + 1)

    explore(start, {start}, 0.0, 0)
    return best["cost"], best["hops"]


def random_graph(rng, size=6, density=0.4):
    nodes = [f"n{i}" for i in range(size)]
    graph = Graph()
    for node in nodes:
        graph.add_node(node)
    for source in nodes:
        for target in nodes:
            if source != target and rng.random() < density:
                graph.add_edge(edge(source, target, rng.randrange(0, 40) / 10))
    return graph, nodes


@pytest.mark.parametrize("seed", range(25))
def test_matches_brute_force_on_random_graphs(seed):
    graph, nodes = random_graph(random.Random(seed))
    for start in nodes:
        for target in nodes:
            expected_cost, expected_hops = brute_force(graph, start, target)
            cheapest = dijkstra_shortest_path(graph, start, target)
            fewest = bfs_shortest_path(graph, start, target)
            if expected_cost is None:
                assert cheapest is None and fewest is None
                continue
            assert cheapest.cost == pytest.approx(expected_cost)
            assert len(fewest.nodes) - 1 == expected_hops
            assert cheapest.cost == pytest.approx(sum(e.weight for e in cheapest.edges))
            assert cheapest.nodes[0] == start and cheapest.nodes[-1] == target


# ---------- builder ----------
def test_builder_flat_network_edges():
    db = FakeVulnDB({("a", "1.0"): [("CVE-1", 2.0)], ("b", "1.0"): [("CVE-2", 3.9)]})
    graph = build_graph([host("H1", ("a", "1.0", 22)), host("H2", ("b", "1.0", 80))], db)
    assert graph.edge_count() == 4  # attacker->H1/H2 and H1<->H2, no self loops
    to_h2 = {e.source: e for e in graph.neighbours(ENTRY_NODE) if e.target == "H2"}
    assert to_h2[ENTRY_NODE].weight == pytest.approx(0.0)
    assert to_h2[ENTRY_NODE].cve_id == "CVE-2"


def test_builder_picks_lowest_weight_cve_across_services():
    db = FakeVulnDB(
        {
            ("a", "1.0"): [("CVE-1", 2.0), ("CVE-2", 3.1)],
            ("b", "2.0"): [("CVE-3", 2.5)],
        }
    )
    graph = build_graph([host("H", ("a", "1.0", 22), ("b", "2.0", 80))], db)
    (chosen,) = graph.neighbours(ENTRY_NODE)
    assert chosen.cve_id == "CVE-2"
    assert chosen.weight == pytest.approx(0.8)
    assert "a 1.0" in chosen.service and "22" in chosen.service


def test_builder_host_without_cves_has_no_incoming_edges():
    graph = build_graph([host("H", ("x", "1.0", 80))], FakeVulnDB({}))
    assert graph.has_node("H")
    assert graph.neighbours(ENTRY_NODE) == []


def test_builder_skips_out_of_range_score_and_warns(capsys):
    db = FakeVulnDB({("a", "1.0"): [("CVE-BAD", 10.0), ("CVE-OK", 1.0)]})
    graph = build_graph([host("H", ("a", "1.0", 22))], db)
    (chosen,) = graph.neighbours(ENTRY_NODE)
    assert chosen.cve_id == "CVE-OK"
    assert "WARNING" in capsys.readouterr().err


def test_builder_only_bad_scores_gives_no_edge():
    db = FakeVulnDB({("a", "1.0"): [("CVE-BAD", 10.0)]})
    graph = build_graph([host("H", ("a", "1.0", 22))], db)
    assert graph.edge_count() == 0


def test_builder_empty_host_list():
    graph = build_graph([], FakeVulnDB({}))
    assert graph.nodes() == [ENTRY_NODE]


def test_builder_queries_every_service():
    db = FakeVulnDB({})
    build_graph([host("H", ("a", "1.0", 1), ("b", "2.0", 2))], db)
    assert db.calls == [("a", "1.0"), ("b", "2.0")]


def test_builder_entry_node_can_be_a_host():
    db = FakeVulnDB({("a", "1.0"): [("CVE-1", 2.0)]})
    hosts = [host("H1", ("a", "1.0", 22)), host("H2", ("a", "1.0", 22))]
    graph = build_graph(hosts, db, entry_node="H1")
    assert not graph.has_node(ENTRY_NODE)
    assert graph.edge_count() == 2  # H1->H2 and H2->H1


def test_builder_reachability_restricts_edges():
    db = FakeVulnDB({("a", "1.0"): [("CVE-1", 2.0)]})
    hosts = [host("H1", ("a", "1.0", 22)), host("H2", ("a", "1.0", 22))]
    graph = build_graph(hosts, db, reachability={ENTRY_NODE: ["H1"], "H1": ["H2"]})
    assert {(e.source, e.target) for n in graph.nodes() for e in graph.neighbours(n)} == {
        (ENTRY_NODE, "H1"),
        ("H1", "H2"),
    }


def test_builder_reachability_ignores_unknown_names():
    db = FakeVulnDB({("a", "1.0"): [("CVE-1", 2.0)]})
    graph = build_graph(
        [host("H1", ("a", "1.0", 22))],
        db,
        reachability={ENTRY_NODE: ["ghost", "H1"], "ghost": ["H1"]},
    )
    assert graph.edge_count() == 1 and not graph.has_node("ghost")


# ---------- builder + algorithms end to end ----------
def test_chain_beats_hardest_direct_route():
    """BFS takes the 2-hop route through a hard host; Dijkstra prefers the
    3-hop route through two easy hosts."""
    db = FakeVulnDB(
        {
            ("hard", "1.0"): [("CVE-A", 0.1)],   # weight 3.8
            ("easy", "1.0"): [("CVE-B", 3.9)],   # weight 0.0
            ("easy2", "1.0"): [("CVE-C", 3.9)],  # weight 0.0
            ("mid", "1.0"): [("CVE-T", 2.0)],    # weight 1.9
        }
    )
    hosts = [
        host("A", ("hard", "1.0", 80)),
        host("B", ("easy", "1.0", 22)),
        host("C", ("easy2", "1.0", 21)),
        host("T", ("mid", "1.0", 445)),
    ]
    topology = {ENTRY_NODE: ["A", "B"], "A": ["T"], "B": ["C"], "C": ["T"]}
    graph = build_graph(hosts, db, reachability=topology)

    cheapest = dijkstra_shortest_path(graph, ENTRY_NODE, "T")
    fewest = bfs_shortest_path(graph, ENTRY_NODE, "T")
    assert cheapest.nodes == [ENTRY_NODE, "B", "C", "T"]
    assert cheapest.cost == pytest.approx(1.9)
    assert fewest.nodes == [ENTRY_NODE, "A", "T"]
    assert fewest.cost == pytest.approx(5.7)


def test_unreachable_target_in_segmented_network():
    db = FakeVulnDB({("a", "1.0"): [("CVE-1", 2.0)]})
    hosts = [host("H1", ("a", "1.0", 22)), host("H2", ("a", "1.0", 22))]
    graph = build_graph(hosts, db, reachability={ENTRY_NODE: ["H1"]})
    assert dijkstra_shortest_path(graph, ENTRY_NODE, "H2") is None