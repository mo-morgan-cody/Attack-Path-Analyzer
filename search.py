"""AttackPath Analyzer - the four searches, written by hand.

No networkx, no heapq-free library pathfinding: the algorithms are here, in
plain Python, so every expansion can be recorded and animated.

Every search returns a Run object with the path it found, its cost, its hop
count, the order in which it expanded hosts (that is what the interface
animates), and its own extra notes.
"""

from __future__ import annotations

import heapq
import math
from dataclasses import dataclass, field
from time import perf_counter
from typing import Callable, Dict, List, Optional, Tuple

from net_model import Network


@dataclass
class Run:
    algo: str
    path: List[str]
    cost: float
    expanded: List[str]                       # hosts expanded, in order
    runtime_ms: float
    dead_ends: List[str] = field(default_factory=list)
    extra: Dict[str, object] = field(default_factory=dict)

    @property
    def hops(self) -> int:
        return max(0, len(self.path) - 1)

    @property
    def nodes_expanded(self) -> int:
        return len(self.expanded)

    @property
    def found(self) -> bool:
        return bool(self.path)


def _path_from_parent(parent: Dict[str, Optional[str]], goal: str) -> List[str]:
    if goal not in parent:
        return []
    path = [goal]
    while parent[path[-1]] is not None:
        path.append(parent[path[-1]])          # type: ignore[arg-type]
    path.reverse()
    return path


def _timed(fn, *args, **kwargs) -> Tuple[object, float]:
    t0 = perf_counter()
    out = fn(*args, **kwargs)
    return out, (perf_counter() - t0) * 1000.0


# ---------------------------------------------------------------------------
# BFS: fewest hops.  The shallowest way in, blind to cost.
# ---------------------------------------------------------------------------
def bfs(net: Network, start: Optional[str] = None, goal: Optional[str] = None) -> Run:
    start = start or net.start
    goal = goal or net.goal
    expanded: List[str] = []
    parent: Dict[str, Optional[str]] = {start: None}
    queue: List[str] = [start]
    head = 0
    t0 = perf_counter()
    found = False
    while head < len(queue):
        u = queue[head]
        head += 1
        expanded.append(u)
        if u == goal:
            found = True
            break
        for e in net.out[u]:
            if e.dst not in parent:
                parent[e.dst] = u
                queue.append(e.dst)
    runtime = (perf_counter() - t0) * 1000.0
    path = _path_from_parent(parent, goal) if found else []
    return Run("BFS", path, net.cost_of_path(path) if path else math.inf,
               expanded, runtime,
               extra={"frontier_peak": len(queue) - head})


# ---------------------------------------------------------------------------
# DFS: enumerate every distinct simple path up to a depth limit.
# ---------------------------------------------------------------------------
def dfs_paths(net: Network, start: Optional[str] = None, goal: Optional[str] = None,
              max_depth: int = 5, cap: int = 200000) -> Run:
    """Depth-first enumeration of distinct attack paths.

    'Distinct' means distinct sequence of hosts with no host repeated inside one
    path (an attacker does not need to revisit a host it already owns).
    """
    start = start or net.start
    goal = goal or net.goal
    expanded: List[str] = []
    paths: List[List[str]] = []
    visit_count = 0

    t0 = perf_counter()

    def walk(u: str, path: List[str], depth: int) -> None:
        nonlocal visit_count
        visit_count += 1
        if len(expanded) < 4000:
            expanded.append(u)
        if u == goal:
            paths.append(list(path))
            return
        if depth >= max_depth:
            return
        for e in net.out[u]:
            if e.dst in path:
                continue
            path.append(e.dst)
            walk(e.dst, path, depth + 1)
            path.pop()
            if len(paths) > cap:
                return

    walk(start, [start], 0)
    runtime = (perf_counter() - t0) * 1000.0

    scored = [(net.cost_of_path(p), p) for p in paths]
    scored.sort(key=lambda cp: (cp[0], len(cp[1])))
    best_cost, best_path = (scored[0] if scored else (math.inf, []))
    return Run("DFS", best_path, best_cost, expanded, runtime,
               extra={"paths": paths, "count": len(paths),
                      "visits": visit_count, "max_depth": max_depth,
                      "cheapest": best_cost,
                      "dearest": scored[-1][0] if scored else math.inf})


# ---------------------------------------------------------------------------
# Greedy Best-First: expand whatever looks closest to the goal, cost-blind.
# The estimate here is straight-line distance to the crown jewel on the layout
# (the classic "as the crow flies" heuristic).  It knows nothing about how hard
# a step is, which is exactly why it walks into hosts that lead nowhere.
# ---------------------------------------------------------------------------
def greedy(net: Network, start: Optional[str] = None, goal: Optional[str] = None,
           heuristic: Optional[Callable[[str], float]] = None) -> Run:
    start = start or net.start
    goal = goal or net.goal
    pos = net.positions()
    gx, gy = pos[goal]

    if heuristic is None:
        def heuristic(node: str) -> float:      # noqa: F811
            x, y = pos[node]
            return math.hypot(x - gx, y - gy)

    expanded: List[str] = []
    dead_ends: List[str] = []
    parent: Dict[str, Optional[str]] = {start: None}
    closed: set = set()
    open_heap: List[Tuple[float, int, str]] = [(heuristic(start), 0, start)]
    counter = 1
    found = False

    t0 = perf_counter()
    while open_heap:
        _, _, u = heapq.heappop(open_heap)
        if u in closed:
            continue
        closed.add(u)
        expanded.append(u)
        if u == goal:
            found = True
            break
        successors = [e for e in net.out[u] if e.dst not in closed]
        if not successors:
            dead_ends.append(u)
            continue
        for e in successors:
            if e.dst not in parent:
                parent[e.dst] = u
            heapq.heappush(open_heap, (heuristic(e.dst), counter, e.dst))
            counter += 1
    runtime = (perf_counter() - t0) * 1000.0

    path = _path_from_parent(parent, goal) if found else []
    return Run("Greedy", path, net.cost_of_path(path) if path else math.inf,
               expanded, runtime, dead_ends=dead_ends,
               extra={"heuristic": "straight-line distance to the crown jewel"})


# ---------------------------------------------------------------------------
# A*: cheapest path by step cost.
#
# The heuristic is built from two facts about this graph:
#   * every remaining step costs at least the cheapest step anywhere (unit),
#   * every route to the ERP ends with one step that enters the ERP, and the
#     cheapest such step costs min_into_goal,
# so a host d hops away cannot be cheaper to finish than
#     h(n) = min_into_goal + unit * (d - 1)          (h(goal) = 0)
# which is the "cheapest step x hops to go" bound with the mandatory last step
# counted properly.  It never overestimates, so it is admissible, and it is
# consistent, so A* never has to re-open a host.  With mode="plain" the
# heuristic drops the last-step term (h = unit * d), and with mode="zero" the
# same code is plain Dijkstra - that is how the admissibility is checked.
# ---------------------------------------------------------------------------
def heuristic_fn(net: Network, mode: str = "refined") -> Callable[[str], float]:
    hops = net.hops_to_goal(net.goal)
    unit = net.min_edge_cost()
    into_goal = min((e.cost for e in net.inc.get(net.goal, [])), default=0.0)

    def h(node: str) -> float:
        if mode == "zero":
            return 0.0
        d = hops.get(node)
        if d is None:
            return math.inf
        if d == 0:
            return 0.0
        if mode == "plain":
            return unit * d
        return into_goal + unit * (d - 1)

    return h


def astar(net: Network, start: Optional[str] = None, goal: Optional[str] = None,
          mode: str = "refined") -> Run:
    start = start or net.start
    goal = goal or net.goal
    h = heuristic_fn(net, mode)
    label = "A*" if mode != "zero" else "Dijkstra"

    if math.isinf(h(start)):
        return Run(label, [], math.inf, [], 0.0, extra={"unreachable": True})

    g: Dict[str, float] = {start: 0.0}
    parent: Dict[str, Optional[str]] = {start: None}
    closed: set = set()
    expanded: List[str] = []
    open_heap: List[Tuple[float, float, int, str]] = [(h(start), 0.0, 0, start)]
    counter = 1
    found = False

    t0 = perf_counter()
    while open_heap:
        f, cost_so_far, _, u = heapq.heappop(open_heap)
        if u in closed:
            continue
        closed.add(u)
        expanded.append(u)
        if u == goal:
            found = True
            break
        for e in net.out[u]:
            v = e.dst
            ng = cost_so_far + e.cost
            if ng < g.get(v, math.inf) - 1e-12:
                g[v] = ng
                parent[v] = u
                hv = h(v)
                if math.isinf(hv):
                    continue
                heapq.heappush(open_heap, (ng + hv, ng, counter, v))
                counter += 1
    runtime = (perf_counter() - t0) * 1000.0

    path = _path_from_parent(parent, goal) if found else []
    return Run(label, path, round(g.get(goal, math.inf), 2) if found else math.inf,
               expanded, runtime,
               extra={"mode": mode,
                      "unit": round(net.min_edge_cost(), 2),
                      "heuristic": ("min step cost x hops, plus the cheapest step into the goal"
                                    if mode == "refined" else
                                    "min step cost x hops" if mode == "plain" else "0")})


def dijkstra(net: Network, start: Optional[str] = None, goal: Optional[str] = None) -> Run:
    """A* with h = 0.  Same code path, used for the admissibility check."""
    return astar(net, start, goal, mode="zero")


# ---------------------------------------------------------------------------
# helper used by the tables: median runtime over repeated runs
# ---------------------------------------------------------------------------
def median_runtime(fn: Callable[[], Run], repeats: int = 200) -> float:
    times = []
    for _ in range(repeats):
        times.append(fn().runtime_ms)
    times.sort()
    return times[len(times) // 2]
