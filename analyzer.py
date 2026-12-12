"""AttackPath Analyzer - the analysis on top of the searches.

Three jobs:

  compare()          run BFS / Greedy / A* / DFS on the same network and put
                     the numbers side by side,
  check_heuristic()  prove that A*'s heuristic is admissible (and consistent),
  patch_ranking()    remove one host at a time, recompute the cheapest attack,
                     and rank hosts by how much the attack cost goes up.
"""

from __future__ import annotations

import math
from typing import Dict, List, Optional

import search
from net_model import Network


# ---------------------------------------------------------------------------
# 1. side by side comparison
# ---------------------------------------------------------------------------
def compare(net: Network, dfs_depth: int = 5) -> Dict[str, object]:
    runs = {
        "BFS": search.bfs(net),
        "Greedy": search.greedy(net),
        "A*": search.astar(net),
        "DFS": search.dfs_paths(net, max_depth=dfs_depth),
    }
    return runs


def run_median_ms(net: Network, which: str, repeats: int = 200) -> float:
    fn = {
        "BFS": lambda: search.bfs(net),
        "Greedy": lambda: search.greedy(net),
        "A*": lambda: search.astar(net),
        "DFS": lambda: search.dfs_paths(net, max_depth=5),
    }[which]
    return round(search.median_runtime(fn, repeats), 3)


# ---------------------------------------------------------------------------
# 2. is the heuristic admissible?
# ---------------------------------------------------------------------------
def check_heuristic(net: Network, mode: str = "refined") -> Dict[str, object]:
    """Three checks, all on the real network, no hand-waving.

    (a) admissible:   h(n) <= true cheapest cost from n to the goal, for every n.
        'true' comes from Dijkstra (A* with h=0) run backwards from the goal.
    (b) consistent:   h(n) <= cost(n -> m) + h(m) for every edge, which is the
        stronger property that lets A* skip re-expanding hosts.
    (c) the proof by result: A* with the heuristic and A* with h=0 (Dijkstra)
        must return the same path cost.  If the heuristic ever overestimated,
        A* would have returned something more expensive.
    """
    h = search.heuristic_fn(net, mode)

    # true remaining cost: Dijkstra on the reversed graph, from the goal
    rev = Network(list(net.hosts.values()),
                  [type(e)(e.dst, e.src, e.en, e.ar, e.difficulty, e.likelihood)
                   for e in net.edges], net.goal, net.start)
    true_cost: Dict[str, float] = {}
    for node in net.hosts:
        true_cost[node] = search.astar(rev, net.goal, node).cost

    violations: List[str] = []
    worst_ratio, worst_node = 0.0, None
    for node in net.hosts:
        hn, tn = h(node), true_cost[node]
        if math.isinf(tn):
            continue
        ratio = hn / tn if tn > 0 else 0.0
        if ratio > worst_ratio:
            worst_ratio, worst_node = ratio, node
        if hn > tn + 1e-9:
            violations.append(node)

    inconsistent = [f"{e.src}->{e.dst}" for e in net.edges
                    if not math.isinf(h(e.dst))
                    and h(e.src) > e.cost + h(e.dst) + 1e-9]

    with_h = search.astar(net, mode=mode)
    plain = search.astar(net, mode="plain")
    without_h = search.dijkstra(net)

    return {
        "mode": mode,
        "unit": round(net.min_edge_cost(), 2),
        "into_goal": round(min(e.cost for e in net.inc[net.goal]), 2),
        "worst_ratio": round(worst_ratio, 3),
        "worst_node": worst_node,
        "admissible": not violations,
        "violations": violations,
        "consistent": not inconsistent,
        "inconsistent_edges": inconsistent,
        "astar_cost": with_h.cost,
        "astar_expanded": with_h.nodes_expanded,
        "plain_cost": plain.cost,
        "plain_expanded": plain.nodes_expanded,
        "dijkstra_cost": without_h.cost,
        "dijkstra_expanded": without_h.nodes_expanded,
        "same_cost": abs(with_h.cost - without_h.cost) < 1e-9,
        "h_values": {n: round(h(n), 2) for n in net.hosts if not math.isinf(h(n))},
        "true_costs": {n: (round(c, 2) if not math.isinf(c) else None)
                       for n, c in true_cost.items()},
    }


# ---------------------------------------------------------------------------
# 3. what to patch: remove one host, recompute, rank
# ---------------------------------------------------------------------------
def patch_ranking(net: Network, limit: Optional[int] = None) -> List[Dict[str, object]]:
    base = search.astar(net)
    rows: List[Dict[str, object]] = []
    for hid in net.hosts:
        if hid in (net.start, net.goal):
            continue
        reduced = net.without([hid])
        r = search.astar(reduced)
        if not r.found:
            after = math.inf
        else:
            after = r.cost
        delta = (after - base.cost) if not math.isinf(after) else math.inf
        rows.append({
            "host": hid,
            "en": net.hosts[hid].en,
            "ar": net.hosts[hid].ar,
            "before": base.cost,
            "after": after,
            "delta": delta,
            "disconnects": math.isinf(after),
            "path": r.path,
        })
    rows.sort(key=lambda r: (-(r["delta"] if not math.isinf(r["delta"]) else 1e9), r["host"]))
    return rows[:limit] if limit else rows


# ---------------------------------------------------------------------------
# text report (used to fill the README and to sanity-check the build)
# ---------------------------------------------------------------------------
def report(net: Network) -> str:
    runs = compare(net)
    lines: List[str] = []
    lines.append(f"hosts={len(net.hosts)} steps={len(net.edges)} "
                 f"start={net.start} goal={net.goal}")
    for name in ("BFS", "Greedy", "A*", "DFS"):
        r = runs[name]
        lines.append(f"{name:7s} hops={r.hops:2d} cost={r.cost:6.2f} "
                     f"expanded={r.nodes_expanded:4d} dead={r.dead_ends} "
                     f"path={' > '.join(r.path)}")
        if name == "DFS":
            lines.append(f"        distinct paths (<= {r.extra['max_depth']} hops) = "
                         f"{r.extra['count']}, cheapest {r.extra['cheapest']:.2f}, "
                         f"dearest {r.extra['dearest']:.2f}")
    chk = check_heuristic(net)
    lines.append(f"heuristic unit={chk['unit']} into_goal={chk['into_goal']} "
                 f"admissible={chk['admissible']} consistent={chk['consistent']} "
                 f"worst_ratio={chk['worst_ratio']} ({chk['worst_node']})")
    lines.append(f"A*(h) cost={chk['astar_cost']} expanded={chk['astar_expanded']} | "
                 f"A*(plain h) cost={chk['plain_cost']} expanded={chk['plain_expanded']} | "
                 f"A*(h=0) cost={chk['dijkstra_cost']} expanded={chk['dijkstra_expanded']} "
                 f"| same={chk['same_cost']}")
    lines.append("patch ranking (cheapest attack after removing one host):")
    for row in patch_ranking(net):
        after = "no path" if row["disconnects"] else f"{row['after']:.2f}"
        delta = "inf" if row["disconnects"] else f"+{row['delta']:.2f}"
        lines.append(f"  {row['host']:9s} before={row['before']:.2f} after={after:>7s} "
                     f"delta={delta:>6s}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(report(__import__("net_model").build()))
