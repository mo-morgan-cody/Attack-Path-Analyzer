"""AttackPath Analyzer - drawing.

Everything on screen is drawn here, so the interactive app (main.py) and the
recorded demo (demo.py) show exactly the same interface: same colours, same
panel, same counters.  draw(surface, view, net) is the single entry point.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

import pygame

from net_model import Host, Network
from text import TextRenderer

W, H = 1280, 720
TOPBAR_H = 56
CAPTION_H = 64
CAPTION_Y = H - CAPTION_H
PANEL_X = 946
PANEL_W = W - PANEL_X
GRAPH = pygame.Rect(0, TOPBAR_H, PANEL_X, CAPTION_Y - TOPBAR_H)

# --- palette ---------------------------------------------------------------
BG = (13, 16, 22)
BG_SOFT = (19, 23, 32)
PANEL_BG = (22, 27, 37)
LINE = (33, 39, 51)
TEXT = (232, 237, 246)
MUTED = (174, 185, 202)
DIM = (156, 169, 188)
ACCENT = (255, 197, 66)
DANGER = (255, 84, 96)
OK = (70, 214, 138)

ALGO_COLOR = {
    "BFS": (246, 168, 40),
    "Greedy": (186, 124, 255),
    "A*": (54, 212, 130),
    "DFS": (86, 198, 246),
    "Dijkstra": (150, 165, 190),
}

KIND_COLOR = {
    "internet": (232, 92, 66),
    "edge": (226, 166, 66),
    "dmz": (80, 158, 235),
    "ws": (128, 110, 240),
    "srv": (64, 194, 162),
    "iot": (158, 146, 216),
    "crown": (255, 62, 110),
}

SHORT = {
    "INTERNET": "NET", "EDGE": "FW", "WEB": "WEB", "MAIL": "MAIL", "GUEST": "WIFI",
    "LAP1": "LAP1", "LAP2": "LAP2", "LAP3": "LAP3", "DEV": "DEV", "JUMP": "JUMP",
    "FILES": "FILES", "DB": "DB", "DC": "DC", "BACKUP": "BKP", "WSUS": "WSUS",
    "IOT": "PRN", "NVR": "NVR", "CROWN": "ERP",
}

STEPS = [
    ("الشبكة", "network"), ("BFS", "bfs"), ("Greedy", "greedy"), ("A*", "astar"),
    ("مقارنة", "compare"), ("المسارات", "paths"), ("الترقيع", "patch"), ("النتيجة", "rank"),
]


def blend(c1: Sequence[int], c2: Sequence[int], t: float) -> Tuple[int, int, int]:
    return (int(c1[0] + (c2[0] - c1[0]) * t),
            int(c1[1] + (c2[1] - c1[1]) * t),
            int(c1[2] + (c2[2] - c1[2]) * t))


@dataclass
class View:
    """Everything the interface needs to know about the current moment."""

    caption_ar: str = ""
    caption_en: str = ""
    step: int = 0
    algo: Optional[str] = None
    lit: Set[str] = field(default_factory=set)
    current: Optional[str] = None
    path: List[str] = field(default_factory=list)
    dead: List[str] = field(default_factory=list)
    removed: Set[str] = field(default_factory=set)
    selected: Optional[str] = None
    badge: Optional[str] = None
    badge_color: Tuple[int, int, int] = DANGER
    show_costs: bool = False
    panel: str = "stats"                    # stats | compare | paths | rank | none
    stats: Dict[str, str] = field(default_factory=dict)
    path_steps: List[Tuple[str, str, str]] = field(default_factory=list)   # (from,to,technique)
    compare: Dict[str, Dict[str, str]] = field(default_factory=dict)
    paths_info: Dict[str, str] = field(default_factory=dict)
    rank: List[Dict[str, object]] = field(default_factory=list)
    rank_note: str = ""
    notes: List[str] = field(default_factory=list)
    marks: Dict[str, str] = field(default_factory=dict)
    proof: List[str] = field(default_factory=list)
    ghosts: Dict[str, object] = field(default_factory=dict)
    overlay: List[Tuple[List[str], Tuple[int, int, int]]] = field(default_factory=list)
    reveal: float = 1.0
    pulse: float = 0.0
    card: Optional[Dict[str, str]] = None
    flash: float = 0.0
    toast: Optional[str] = None
    toast_color: Tuple[int, int, int] = ACCENT


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _alpha_surface(size: Tuple[int, int]) -> pygame.Surface:
    return pygame.Surface(size, pygame.SRCALPHA)


def _pill(surf: pygame.Surface, rect: pygame.Rect, color, radius: int = 6, alpha: int = 255):
    if alpha >= 255:
        pygame.draw.rect(surf, color, rect, border_radius=radius)
        return
    tmp = _alpha_surface(rect.size)
    pygame.draw.rect(tmp, tuple(color) + (alpha,), tmp.get_rect(), border_radius=radius)
    surf.blit(tmp, rect.topleft)


def _dashed_circle(surf, color, center, radius, width=2, dash=6, gap=5):
    steps = 60
    for i in range(steps):
        if i % 2:
            continue
        a0 = 2 * math.pi * i / steps
        a1 = 2 * math.pi * (i + 1) / steps
        p0 = (center[0] + radius * math.cos(a0), center[1] + radius * math.sin(a0))
        p1 = (center[0] + radius * math.cos(a1), center[1] + radius * math.sin(a1))
        pygame.draw.line(surf, color, p0, p1, width)


def _arrow(surf, a, b, color, size=9):
    ang = math.atan2(b[1] - a[1], b[0] - a[0])
    tip = b
    left = (tip[0] - size * math.cos(ang - 0.42), tip[1] - size * math.sin(ang - 0.42))
    right = (tip[0] - size * math.cos(ang + 0.42), tip[1] - size * math.sin(ang + 0.42))
    pygame.draw.polygon(surf, color, [tip, left, right])


def _trim(a, b, ra, rb):
    dx, dy = b[0] - a[0], b[1] - a[1]
    d = math.hypot(dx, dy) or 1.0
    ux, uy = dx / d, dy / d
    return ((a[0] + ux * ra, a[1] + uy * ra), (b[0] - ux * rb, b[1] - uy * rb))


def _radius(host: Host) -> int:
    return 27 if host.kind == "crown" else 22


# ---------------------------------------------------------------------------
# graph
# ---------------------------------------------------------------------------
def draw_graph(surf: pygame.Surface, net: Network, view: View, R: TextRenderer) -> None:
    hosts = list(net.hosts.values())
    order = {h.id: i for i, h in enumerate(hosts)}
    visible = {h.id for h in hosts if view.reveal >= 1.0 or order[h.id] / len(hosts) < view.reveal}
    pos = net.positions()

    # faint dot grid
    for x in range(24, PANEL_X - 10, 32):
        for y in range(TOPBAR_H + 22, CAPTION_Y - 8, 32):
            surf.set_at((x, y), (26, 31, 41))

    path_edges = list(zip(view.path, view.path[1:])) if len(view.path) > 1 else []
    algo_col = ALGO_COLOR.get(view.algo or "", MUTED)

    # --- base edges
    for e in net.edges:
        if e.src not in visible or e.dst not in visible:
            continue
        if (e.src, e.dst) in path_edges:
            continue
        a, b = _trim(pos[e.src], pos[e.dst], _radius(net.hosts[e.src]) + 2,
                     _radius(net.hosts[e.dst]) + 2)
        col = (40, 47, 60)
        if e.src in view.lit and e.dst in view.lit:
            col = (56, 66, 84)
        pygame.draw.line(surf, col, a, b, 1)
        if view.show_costs and e.src == view.current:
            # the options the algorithm is looking at right now, with their cost
            mx, my = (a[0] + b[0]) / 2, (a[1] + b[1]) / 2
            txt = f"{e.cost:.1f}"
            w = R.width(txt, 10, 700) + 10
            rect = pygame.Rect(int(mx - w / 2), int(my - 8), w, 16)
            _pill(surf, rect, (17, 21, 28), 8, 235)
            pygame.draw.rect(surf, (72, 82, 100), rect, 1, border_radius=8)
            R.blit(surf, txt, (mx, my - 7), 10, (176, 186, 204), weight=700, align="center")

    # --- other routes, drawn thin behind the highlighted one
    for opath, ocol in view.overlay:
        for u, v in zip(opath, opath[1:]):
            if u not in visible or v not in visible:
                continue
            a, b = _trim(pos[u], pos[v], _radius(net.hosts[u]) + 2, _radius(net.hosts[v]) + 2)
            layer = _alpha_surface((PANEL_X, CAPTION_Y))
            pygame.draw.line(layer, tuple(ocol) + (110,), a, b, 4)
            pygame.draw.line(layer, tuple(ocol) + (200,), a, b, 2)
            surf.blit(layer, (0, 0))

    # --- path edges with a glow
    for i, (u, v) in enumerate(path_edges):
        if u not in visible or v not in visible:
            continue
        a, b = _trim(pos[u], pos[v], _radius(net.hosts[u]) + 2, _radius(net.hosts[v]) + 2)
        glow = _alpha_surface((PANEL_X, CAPTION_Y))
        for width, alpha in ((16, 26), (10, 48), (6, 90)):
            pygame.draw.line(glow, tuple(algo_col) + (alpha,), a, b, width)
        surf.blit(glow, (0, 0))
        pygame.draw.line(surf, algo_col, a, b, 3)
        _arrow(surf, (a[0] * 0.45 + b[0] * 0.55, a[1] * 0.45 + b[1] * 0.55),
               (a[0] * 0.30 + b[0] * 0.70, a[1] * 0.30 + b[1] * 0.70), algo_col, 8)
        e = net.edge(u, v)
        if e is not None:
            mx, my = (a[0] + b[0]) / 2, (a[1] + b[1]) / 2
            txt = f"{e.cost:.1f}"
            w = R.width(txt, 11, 700) + 12
            rect = pygame.Rect(int(mx - w / 2), int(my - 9), w, 18)
            _pill(surf, rect, (16, 20, 27), 9, 240)
            pygame.draw.rect(surf, blend(algo_col, BG, 0.35), rect, 1, border_radius=9)
            R.blit(surf, txt, (mx, my - 7), 11, algo_col, weight=700, align="center")

    # --- nodes
    for h in hosts:
        if h.id not in visible:
            continue
        cx, cy = pos[h.id]
        r = _radius(h)
        base = KIND_COLOR.get(h.kind, MUTED)
        removed = h.id in view.removed
        lit = h.id in view.lit
        fill = blend(BG_SOFT, base, 0.16 if not lit else 0.34)
        if removed:
            fill = (26, 28, 34)

        if h.kind == "crown" and not removed:
            halo = _alpha_surface((PANEL_X, CAPTION_Y))
            pygame.draw.circle(halo, tuple(base) + (26,), (cx, cy), r + 16)
            pygame.draw.circle(halo, tuple(base) + (40,), (cx, cy), r + 8)
            surf.blit(halo, (0, 0))

        pygame.draw.circle(surf, fill, (cx, cy), r)
        if removed:
            _dashed_circle(surf, (110, 100, 105), (cx, cy), r, 2)
        else:
            pygame.draw.circle(surf, base if not lit else blend(base, (255, 255, 255), 0.15),
                               (cx, cy), r, 3 if lit else 2)

        if lit and not removed:
            ring = _alpha_surface((PANEL_X, CAPTION_Y))
            pulse = 1.0 + 0.10 * math.sin(view.pulse * math.tau)
            pygame.draw.circle(ring, tuple(algo_col) + (150,), (cx, cy), int(r * pulse) + 5, 2)
            surf.blit(ring, (0, 0))

        if view.selected == h.id and not removed:
            pygame.draw.circle(surf, ACCENT, (cx, cy), r + 6, 2)

        R.blit(surf, SHORT.get(h.id, h.id), (cx, cy - 8), 12 if len(SHORT.get(h.id, "")) > 3 else 13,
               (250, 252, 255) if not removed else (120, 118, 124), weight=700, align="center")
        R.blit(surf, h.ar, (cx, cy + r + 3), 12, (190, 199, 214) if not removed else (135, 128, 136),
               align="center", alpha=255 if not removed else 150)

        if h.id in view.dead:
            pygame.draw.line(surf, DANGER, (cx - 9, cy - 9), (cx + 9, cy + 9), 3)
            pygame.draw.line(surf, DANGER, (cx - 9, cy + 9), (cx + 9, cy - 9), 3)
            R.blit(surf, "طريق مسدود", (cx, cy - r - 22), 11, DANGER, weight=700, align="center")

        if removed:
            pygame.draw.line(surf, DANGER, (cx - 9, cy - 9), (cx + 9, cy + 9), 2)
            pygame.draw.line(surf, DANGER, (cx - 9, cy + 9), (cx + 9, cy - 9), 2)
            R.blit(surf, "مقفول", (cx, cy + r + 3), 11, DANGER, weight=700, align="center")

    # --- hosts that were patched out: shown as a ghost where they used to be
    for gid, ghost in view.ghosts.items():
        cx, cy = ghost.x, ghost.y
        r = _radius(ghost)
        pygame.draw.circle(surf, (24, 26, 32), (cx, cy), r)
        _dashed_circle(surf, (128, 116, 120), (cx, cy), r, 2)
        bx, by = cx + int(r * 0.74), cy - int(r * 0.74)
        pygame.draw.circle(surf, BG, (bx, by), 9)
        pygame.draw.line(surf, DANGER, (bx - 6, by - 6), (bx + 6, by + 6), 2)
        pygame.draw.line(surf, DANGER, (bx - 6, by + 6), (bx + 6, by - 6), 2)
        R.blit(surf, SHORT.get(gid, gid), (cx, cy - 8), 12, (152, 148, 154),
               weight=700, align="center")
        R.blit(surf, "مقفول", (cx, cy + r + 3), 11, DANGER, weight=700, align="center")

    # --- patch-priority marks
    for hid, label in view.marks.items():
        if hid not in pos or hid not in visible:
            continue
        cx, cy = pos[hid]
        r = _radius(net.hosts[hid])
        pygame.draw.circle(surf, ACCENT, (cx, cy), r + 7, 2)
        bx, by = cx + r - 2, cy - r - 8
        pygame.draw.circle(surf, ACCENT, (bx, by), 10)
        R.blit(surf, label, (bx, by - 7), 12, (18, 20, 26), weight=700, align="center")

    # --- badge / toast
    if view.toast:
        w = R.width(view.toast, 15, 700) + 34
        rect = pygame.Rect(int(PANEL_X / 2 - w / 2), TOPBAR_H + 12, w, 34)
        _pill(surf, rect, (24, 28, 38), 10, 240)
        pygame.draw.rect(surf, view.toast_color, rect, 1, border_radius=10)
        R.blit(surf, view.toast, (rect.centerx, rect.y + 8), 15, view.toast_color,
               weight=700, align="center")


# ---------------------------------------------------------------------------
# right panel
# ---------------------------------------------------------------------------
def _panel_header(surf, R, title, sub=""):
    R.blit(surf, title, (PANEL_X + PANEL_W - 16, TOPBAR_H + 14), 14, MUTED, weight=600, align="right")
    if sub:
        R.blit(surf, sub, (PANEL_X + 16, TOPBAR_H + 15), 11, DIM)
    pygame.draw.line(surf, LINE, (PANEL_X + 14, TOPBAR_H + 38), (W - 14, TOPBAR_H + 38), 1)


def _kv(surf, R, label, value, y, color=TEXT, size=15, value_weight=700):
    R.blit(surf, label, (W - 18, y), 12, MUTED, align="right")
    R.blit(surf, value, (PANEL_X + 18, y - 2), size, color, weight=value_weight)


def draw_panel(surf: pygame.Surface, net: Network, view: View, R: TextRenderer) -> None:
    pygame.draw.rect(surf, PANEL_BG, pygame.Rect(PANEL_X, TOPBAR_H, PANEL_W, CAPTION_Y - TOPBAR_H))
    pygame.draw.line(surf, LINE, (PANEL_X, TOPBAR_H), (PANEL_X, CAPTION_Y), 1)
    if view.panel == "none":
        y = TOPBAR_H + 26
        R.blit(surf, "إزاي بنحسب التكلفة", (W - 16, y), 13, MUTED, weight=600, align="right")
        y += 30
        for note in view.notes:
            for ln in R.wrap(note, 12, PANEL_W - 34):
                R.blit(surf, ln, (W - 18, y), 12, (196, 206, 222), align="right")
                y += 20
            y += 8
        _legend(surf, R)
        return

    if view.panel == "stats":
        algo = view.algo or "—"
        col = ALGO_COLOR.get(view.algo or "", MUTED)
        _panel_header(surf, R, "القياسات", "")
        pygame.draw.circle(surf, col, (PANEL_X + 22, TOPBAR_H + 22), 6)
        R.blit(surf, algo, (PANEL_X + 34, TOPBAR_H + 12), 18, col, weight=700)

        y = TOPBAR_H + 52
        for label, key in (("العقد المفتوحة", "expanded"), ("التكلفة الكلية", "cost"),
                           ("عدد القفزات", "hops"), ("زمن التنفيذ", "runtime")):
            if key in view.stats:
                _kv(surf, R, label, view.stats[key], y, TEXT if key != "cost" else col)
                y += 27

        if view.path_steps:
            y += 8
            pygame.draw.line(surf, LINE, (PANEL_X + 14, y - 6), (W - 14, y - 6), 1)
            R.blit(surf, "المسار", (W - 18, y), 12, MUTED, weight=600, align="right")
            y += 20
            for i, (src, dst, tech) in enumerate(view.path_steps[:5]):
                R.blit(surf, f"{i + 1}. {SHORT.get(src, src)} -> {SHORT.get(dst, dst)}",
                       (W - 18, y), 11, col, weight=700, align="right")
                y += 14
                lines = R.wrap(tech, 10, PANEL_W - 40)
                for ln in lines[:2]:
                    R.blit(surf, ln, (W - 26, y), 10, MUTED, align="right")
                    y += 13
                y += 4

    elif view.panel == "compare":
        _panel_header(surf, R, "المقارنة على نفس الشبكة", "")
        cols = ["BFS", "Greedy", "A*"]
        xs = {c: PANEL_X + 118 + i * 66 for i, c in enumerate(cols)}
        y = TOPBAR_H + 50
        R.blit(surf, "الخوارزمية", (PANEL_X + 12, y), 10, DIM)
        for c in cols:
            R.blit(surf, c, (xs[c], y - 2), 12, ALGO_COLOR[c], weight=700, align="center")
        y += 22
        pygame.draw.line(surf, LINE, (PANEL_X + 12, y - 4), (W - 12, y - 4), 1)
        rows = [("العقد المفتوحة", "expanded"), ("التكلفة", "cost"),
                ("القفزات", "hops"), ("الزمن", "runtime")]
        for label, key in rows:
            R.blit(surf, label, (PANEL_X + 12, y + 1), 11, MUTED)
            for c in cols:
                v = view.compare.get(c, {}).get(key, "—")
                R.blit(surf, v, (xs[c], y - 2), 13, TEXT, weight=700, align="center")
            y += 26
        if view.paths_info:
            y += 10
            pygame.draw.line(surf, LINE, (PANEL_X + 12, y - 6), (W - 12, y - 6), 1)
            R.blit(surf, "DFS: مسارات الهجوم", (W - 16, y), 12, MUTED, weight=600, align="right")
            y += 22
            cw = R.blit(surf, view.paths_info.get("count", ""), (PANEL_X + 18, y - 6), 26,
                       ALGO_COLOR["DFS"], weight=700)
            R.blit(surf, "مسار مختلف", (PANEL_X + 26 + cw[0], y + 2), 12, MUTED)
            y += 34
            for k in ("cheap", "dear", "depth"):
                if k in view.paths_info:
                    R.blit(surf, view.paths_info[k], (W - 16, y), 11, (168, 178, 196), align="right")
                    y += 17
        if view.proof:
            y += 8
            pygame.draw.line(surf, LINE, (PANEL_X + 12, y), (W - 12, y), 1)
            y += 8
            R.blit(surf, "هل التقدير سليم؟", (W - 16, y), 12, OK, weight=600, align="right")
            y += 20
            for line in view.proof:
                for ln in R.wrap(line, 11, PANEL_W - 34):
                    R.blit(surf, ln, (W - 18, y), 11, (196, 206, 222), align="right")
                    y += 16
                y += 3

    elif view.panel == "paths":
        _panel_header(surf, R, "كل طرق الهجوم الممكنة", "")
        y = TOPBAR_H + 52
        R.blit(surf, view.paths_info.get("count", ""), (PANEL_X + 18, y - 8), 44,
               ALGO_COLOR["DFS"], weight=700)
        R.blit(surf, "مسار هجوم مختلف", (PANEL_X + 24, y + 44), 12, MUTED)
        y += 76
        for k, label in (("cheap", "أرخص مسار"), ("dear", "أغلى مسار"), ("depth", "أقصى عمق")):
            if k in view.paths_info:
                _kv(surf, R, label, view.paths_info[k], y, size=14)
                y += 24
        y += 8
        pygame.draw.line(surf, LINE, (PANEL_X + 12, y - 6), (W - 12, y - 6), 1)
        R.blit(surf, "ملاحظة", (W - 16, y), 12, MUTED, weight=600, align="right")
        y += 20
        for ln in R.wrap(view.paths_info.get("note", ""), 11, PANEL_W - 34)[:6]:
            R.blit(surf, ln, (W - 22, y), 11, DIM, align="right")
            y += 15

    elif view.panel == "rank":
        _panel_header(surf, R, "أجهزة تستاهل الترقيع", "")
        y = TOPBAR_H + 52
        R.blit(surf, "التكلفة قبل ← بعد", (W - 16, y), 10, DIM, align="right")
        y += 18
        max_delta = max([float(r["delta"]) for r in view.rank if not math.isinf(float(r["delta"]))] or [1.0])
        for row in view.rank:
            delta = float(row["delta"])
            dis = bool(row.get("disconnects"))
            after = "no path" if dis else f"{float(row['after']):.1f}"
            R.blit(surf, SHORT.get(str(row["host"]), str(row["host"])), (PANEL_X + 16, y), 13,
                   TEXT, weight=700)
            bar_w = int((PANEL_W - 150) * (1.0 if dis else min(1.0, delta / max(max_delta, 0.01))))
            bar = pygame.Rect(PANEL_X + 16, y + 19, max(3, bar_w), 6)
            pygame.draw.rect(surf, blend(PANEL_BG, DANGER, 0.85 if delta > 0.5 else 0.25), bar,
                             border_radius=3)
            R.blit(surf, f"{float(row['before']):.1f} -> {after}", (W - 16, y + 1), 12,
                   DANGER if delta > 0.5 else MUTED, weight=700, align="right")
            y += 40
        if view.rank_note:
            for ln in R.wrap(view.rank_note, 11, PANEL_W - 30)[:4]:
                R.blit(surf, ln, (W - 16, y + 4), 11, DIM, align="right")
                y += 15

    # legend at the bottom of the panel
    _legend(surf, R)


def _legend(surf: pygame.Surface, R: TextRenderer) -> None:
    y = CAPTION_Y - 96
    pygame.draw.line(surf, LINE, (PANEL_X + 12, y - 10), (W - 12, y - 10), 1)
    R.blit(surf, "دليل الألوان", (W - 16, y - 4), 10, DIM, align="right")
    items = [("خادم", KIND_COLOR["srv"]), ("جهاز موظف", KIND_COLOR["ws"]),
             ("DMZ", KIND_COLOR["dmz"]), ("IoT", KIND_COLOR["iot"]), ("الهدف", KIND_COLOR["crown"])]
    x = W - 16
    yy = y + 14
    for label, col in items:
        w, _ = R.blit(surf, label, (x, yy), 10, MUTED, align="right")
        pygame.draw.circle(surf, col, (x - w - 8, yy + 6), 4)
        x -= w + 26
        if x < PANEL_X + 40:
            break


# ---------------------------------------------------------------------------
# top bar, caption, title card
# ---------------------------------------------------------------------------
def draw_topbar(surf: pygame.Surface, view: View, R: TextRenderer) -> None:
    pygame.draw.rect(surf, BG_SOFT, pygame.Rect(0, 0, W, TOPBAR_H))
    pygame.draw.line(surf, LINE, (0, TOPBAR_H), (W, TOPBAR_H), 1)
    R.blit(surf, "AttackPath Analyzer", (20, 12), 19, TEXT, weight=700)
    R.blit(surf, "تحليل مسارات الهجوم", (22 + R.width("AttackPath Analyzer", 19, 700) + 12, 18),
           12, DIM)

    x = W - 20
    for i in range(len(STEPS)):
        label, _ = STEPS[i]
        active = i == view.step
        done = i < view.step
        w = R.width(label, 11, 700 if active else 400) + 20
        rect = pygame.Rect(x - w, 15, w, 26)
        if active:
            _pill(surf, rect, blend(BG_SOFT, ACCENT, 0.20), 13)
            pygame.draw.rect(surf, ACCENT, rect, 1, border_radius=13)
        elif done:
            _pill(surf, rect, (28, 34, 45), 13)
        R.blit(surf, label, (rect.centerx, 21), 11,
               ACCENT if active else (MUTED if done else DIM),
               weight=700 if active else 400, align="center")
        x = rect.x - 6


def draw_caption(surf: pygame.Surface, view: View, R: TextRenderer) -> None:
    pygame.draw.rect(surf, (16, 20, 28), pygame.Rect(0, CAPTION_Y, W, CAPTION_H))
    pygame.draw.line(surf, LINE, (0, CAPTION_Y), (W, CAPTION_Y), 1)
    if view.caption_ar:
        R.blit(surf, view.caption_ar, (W - 22, CAPTION_Y + 12), 18, TEXT, weight=600, align="right")
    if view.caption_en:
        R.blit(surf, view.caption_en, (22, CAPTION_Y + 20), 12, DIM)


def draw_card(surf: pygame.Surface, view: View, R: TextRenderer) -> None:
    card = view.card or {}
    surf.fill(BG)
    for x in range(0, W, 40):
        for y in range(0, H, 40):
            surf.set_at((x, y), (24, 29, 38))
    kind = card.get("kind", "title")
    title = card.get("title", "")
    sub = card.get("sub", "")
    kicker = card.get("kicker", "")
    lines = card.get("lines", "").split("\n") if card.get("lines") else []

    cy = 210
    if kicker:
        w = R.width(kicker, 13, 600) + 26
        rect = pygame.Rect(int(W / 2 - w / 2), cy - 56, w, 28)
        _pill(surf, rect, (26, 31, 42), 14)
        pygame.draw.rect(surf, blend(BG, ACCENT, 0.7), rect, 1, border_radius=14)
        R.blit(surf, kicker, (W / 2, cy - 49), 13, ACCENT, weight=600, align="center")

    R.blit(surf, title, (W / 2, cy), 46 if kind == "title" else 38, TEXT, weight=700, align="center")
    if sub:
        R.blit(surf, sub, (W / 2, cy + (58 if kind == "title" else 50)), 20, MUTED, align="center")

    y = cy + 120
    for ln in lines:
        R.blit(surf, ln, (W / 2, y), 15, (198, 208, 224), align="center")
        y += 28


def draw(surf: pygame.Surface, view: View, net: Network, R: TextRenderer) -> None:
    if view.card is not None:
        draw_card(surf, view, R)
        return
    surf.fill(BG)
    draw_graph(surf, net, view, R)
    draw_panel(surf, net, view, R)
    draw_topbar(surf, view, R)
    draw_caption(surf, view, R)
    if view.flash > 0:
        overlay = _alpha_surface((W, H))
        overlay.fill((255, 255, 255, int(60 * view.flash)))
        surf.blit(overlay, (0, 0))
