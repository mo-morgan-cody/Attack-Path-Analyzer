"""AttackPath Analyzer - the recorded demo.

Builds the timeline of the video: a title card, the network appearing, BFS,
Greedy, A*, the side-by-side comparison, the DFS path count, removing the
backup server and watching the attack reroute, and the patch ranking.

Every frame is a ui.View plus the network to draw it with, so the video and the
interactive app cannot drift apart.

    python demo.py            # writes /tmp/ap_frames/*.png and the mp4
"""

from __future__ import annotations

import math
import os
import shutil
import sys
from dataclasses import replace
from typing import List, Optional, Tuple

import pygame

import analyzer
import net_model
import search
import ui
from text import TextRenderer

FPS = 24
FONT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts", "Cairo.ttf")

Frame = Tuple[ui.View, net_model.Network]


class Timeline:
    def __init__(self, fps: int = FPS):
        self.fps = fps
        self.frames: List[Frame] = []
        self.marks: List[Tuple[str, float]] = []

    def mark(self, name: str) -> None:
        self.marks.append((name, round(len(self.frames) / self.fps, 2)))

    def hold(self, view: ui.View, net: net_model.Network, seconds: float) -> None:
        n = max(1, int(round(seconds * self.fps)))
        for i in range(n):
            self.frames.append((replace(view, pulse=(len(self.frames) / self.fps)), net))

    def seconds(self) -> float:
        return len(self.frames) / self.fps


def _steps(net, path) -> List[Tuple[str, str, str]]:
    out = []
    for a, b in zip(path, path[1:]):
        e = net.edge(a, b)
        out.append((a, b, e.ar if e else ""))
    return out


def _stats(run: search.Run, runtime_ms: float) -> dict:
    return {"expanded": str(run.nodes_expanded), "cost": f"{run.cost:.2f}",
            "hops": str(run.hops), "runtime": fmt_ms(runtime_ms)}


def fmt_ms(ms: float) -> str:
    """These graphs are tiny, so most runs are microseconds, not milliseconds."""
    return f"{ms * 1000:.0f} µs" if ms < 1.0 else f"{ms:.2f} ms"


# ---------------------------------------------------------------------------
def build_timeline() -> Timeline:
    net = net_model.build()
    runs = analyzer.compare(net)
    chk = analyzer.check_heuristic(net)
    ranks = analyzer.patch_ranking(net)
    times = {k: analyzer.run_median_ms(net, k, 60) for k in ("BFS", "Greedy", "A*")}
    tl = Timeline()
    tl.mark("title")

    # ---------------- 1. title --------------------------------------------
    tl.hold(ui.View(card={
        "kind": "title",
        "kicker": "Introduction to AI - مشروع المادة",
        "title": "AttackPath Analyzer",
        "sub": "تحليل مسارات الهجوم في شبكة الشركة",
        "lines": ("18 جهاز · 48 خطوة ممكنة للمهاجم · 4 خوارزميات\n"
                  "BFS  ·  DFS  ·  Greedy Best-First  ·  A*"),
    }), net, 1.6)

    # ---------------- 2. the network appears ------------------------------
    tl.mark("reveal")
    v = ui.View(step=0, panel="none", reveal=0.0,
                caption_ar="دي شبكة شركة صغيرة: 18 جهاز و 48 خطوة يقدر المهاجم يعملها",
                caption_en="A synthetic company network: 18 hosts, 48 attacker steps",
                notes=["كل خطوة ليها تكلفة: صعوبتها واحتمال نجاحها",
                       "التكلفة = 0.6 × الصعوبة + 0.4 × (10 − الاحتمالية)",
                       "الهدف: نظام الـERP في أقصى اليمين"])
    reveal_frames = int(1.8 * FPS)
    for i in range(reveal_frames):
        v.reveal = (i + 1) / reveal_frames
        tl.hold(v, net, 1.0 / FPS)
    v.reveal = 1.0
    tl.hold(v, net, 0.9)

    # ---------------- 3. BFS ----------------------------------------------
    tl.mark("bfs")
    bfs = runs["BFS"]
    _scene_search(tl, net, bfs, step=1,
                  cap_ar="BFS: بيدور على أقل عدد قفزات، ومن غير ما يبص على التكلفة",
                  cap_en="BFS: fewest hops, blind to cost",
                  total_s=4.4, runtime=times["BFS"])

    # ---------------- 4. Greedy -------------------------------------------
    tl.mark("greedy")
    greedy = runs["Greedy"]
    _scene_search(tl, net, greedy, step=2,
                  cap_ar="Greedy: بيختار اللي شكله أقرب للهدف، من غير ما يحسب التكلفة",
                  cap_en="Greedy Best-First: always the next step that looks closest",
                  total_s=5.0, runtime=times["Greedy"], dead_hold=1.0,
                  dead_text="طريق مسدود: مسجل الكاميرات مبيوصلش للهدف")

    # ---------------- 5. A* -----------------------------------------------
    tl.mark("astar")
    astar = runs["A*"]
    _scene_search(tl, net, astar, step=3,
                  cap_ar="A*: بيجمع التكلفة اللي دفعها مع تقدير الباقي، فبيوصل لأرخص طريق",
                  cap_en="A*: cost so far + an admissible estimate of what is left",
                  total_s=5.0, runtime=times["A*"], final_toast="أرخص مسار: 13.0")

    # ---------------- 6. comparison ---------------------------------------
    tl.mark("compare")
    v = ui.View(step=4, panel="compare", algo="A*", lit=set(astar.expanded),
                path=astar.path,
                overlay=[(bfs.path, ui.ALGO_COLOR["BFS"]), (greedy.path, ui.ALGO_COLOR["Greedy"])],
                caption_ar="نفس الشبكة: BFS جاب 3 قفزات بتكلفة 18.4، و A* جاب 4 قفزات بتكلفة 13.0",
                caption_en="Same network: BFS is 3 hops / cost 18.4, A* is 4 hops / cost 13.0",
                proof=[f"A* بالتقدير: {astar.cost:.1f} بعد {astar.nodes_expanded} عقدة",
                       f"A* بـ h=0 (Dijkstra): {chk['dijkstra_cost']:.1f} بعد "
                       f"{chk['dijkstra_expanded']} عقدة",
                       "نفس التكلفة بالظبط، يعني التقدير عمره ما كبر على الحقيقة"],
                paths_info={"count": str(runs["DFS"].extra["count"]),
                            "cheap": f"أرخص مسار: {runs['DFS'].extra['cheapest']:.1f}",
                            "dear": f"أغلى مسار: {runs['DFS'].extra['dearest']:.1f}",
                            "depth": f"أقصى عمق: {runs['DFS'].extra['max_depth']} قفزات"})
    rows = {
        "BFS": {"expanded": str(bfs.nodes_expanded), "cost": f"{bfs.cost:.1f}",
                "hops": str(bfs.hops), "runtime": fmt_ms(times['BFS'])},
        "Greedy": {"expanded": str(greedy.nodes_expanded), "cost": f"{greedy.cost:.1f}",
                   "hops": str(greedy.hops), "runtime": fmt_ms(times['Greedy'])},
        "A*": {"expanded": str(astar.nodes_expanded), "cost": f"{astar.cost:.1f}",
               "hops": str(astar.hops), "runtime": fmt_ms(times['A*'])},
    }
    v.compare = {}
    for algo in ("BFS", "Greedy", "A*"):
        v.compare[algo] = rows[algo]
        tl.hold(v, net, 0.8)
    tl.hold(v, net, 1.2)
    v.caption_ar = ("A* بالـheuristic و A* من غيرها (Dijkstra) طلعوا نفس التكلفة 13.0 "
                    "→ التقدير مش بيكبر على الحقيقة")
    v.caption_en = "Same cost with and without the heuristic: the estimate never overshoots"
    tl.hold(v, net, 1.6)

    # ---------------- 7. DFS: how many ways in ----------------------------
    tl.mark("dfs")
    paths = runs["DFS"].extra["paths"]
    sample = [p for p in paths if 3 <= len(p) - 1 <= 5]
    sample = sample[:: max(1, len(sample) // 7)][:7]
    v = ui.View(step=5, panel="paths", algo="DFS", lit=set(),
                paths_info={"count": str(len(paths)),
                            "cheap": f"{runs['DFS'].extra['cheapest']:.1f}",
                            "dear": f"{runs['DFS'].extra['dearest']:.1f}",
                            "depth": f"{runs['DFS'].extra['max_depth']} قفزات",
                            "note": "DFS سرد كل المسارات المختلفة لحد عمق 5، "
                                    "والفرق بين أرخص وأغلى مسار كبير جدًا."},
                caption_ar=f"DFS: لقى {len(paths)} مسار هجوم مختلف للهدف",
                caption_en=f"DFS enumerated {len(paths)} distinct attack paths (depth <= 5)")
    for i in range(int(1.9 * FPS)):
        v.overlay = [(sample[(i // 9) % len(sample)], ui.ALGO_COLOR["DFS"])]
        tl.hold(v, net, 1.0 / FPS)
    tl.hold(v, net, 0.9)

    # ---------------- 8. remove the backup server -------------------------
    tl.mark("patch")
    top = ranks[0]
    reduced = net.without([str(top["host"])])
    rerun = search.astar(reduced)
    v = ui.View(step=6, panel="stats", algo="A*", path=[], lit=set(),
                removed={str(top["host"])}, flash=1.0,
                ghosts={str(top["host"]): net.hosts[str(top["host"])]},
                caption_ar="نقفل سيرفر الباك أب... ونشوف الهجوم هيعمل إيه",
                caption_en="Patch the backup server - and recompute the cheapest attack")
    tl.hold(v, net, 0.5)
    v.flash = 0.0
    v.toast = "اتقفل: سيرفر الباك أب"
    tl.hold(v, net, 0.7)

    expand_frames = int(2.4 * FPS)
    step_n = max(1, len(rerun.expanded) // max(1, expand_frames))
    shown: List[str] = []
    for i, node in enumerate(rerun.expanded):
        shown.append(node)
        v.lit = set(shown)
        v.current = node
        v.show_costs = True
        v.stats = {"expanded": str(len(shown)), "cost": "—", "hops": "—", "runtime": "—"}
        tl.hold(v, reduced, step_n / FPS)
    v.show_costs = False
    for k in range(1, len(rerun.path)):
        v.path = rerun.path[: k + 1]
        v.path_steps = _steps(reduced, v.path)
        tl.hold(v, reduced, 0.28)
    v.path = list(rerun.path)
    v.path_steps = _steps(reduced, v.path)
    v.stats = _stats(rerun, times["A*"])
    v.toast = f"التكلفة: {top['before']:.1f} ← {rerun.cost:.1f}"
    v.toast_color = ui.DANGER
    v.caption_ar = (f"أرخص هجوم بقى {rerun.cost:.1f} بدل {top['before']:.1f} "
                    f"(+{100 * (rerun.cost / float(top['before']) - 1):.0f}%)")
    v.caption_en = f"Cheapest attack: {top['before']:.1f} -> {rerun.cost:.1f}"
    tl.hold(v, reduced, 1.8)

    # ---------------- 9. ranking ------------------------------------------
    tl.mark("rank")
    v = ui.View(step=7, panel="rank", algo=None, lit=set(),
                rank=ranks[:5],
                rank_note=(f"{sum(1 for r in ranks if float(r['delta']) == 0)} جهاز تاني "
                           "مفيش فرق لو اتقفل: المهاجم بيلف من طريق تاني."),
                marks={str(ranks[0]["host"]): "1", str(ranks[1]["host"]): "2",
                       str(ranks[2]["host"]): "3"},
                caption_ar="مين يستاهل الترقيع؟ سيرفر الباك أب ثم سيرفر الملفات",
                caption_en="Patch order by how much the cheapest attack gets more expensive")
    for i in range(len(ranks[:5])):
        v.rank = ranks[: i + 1]
        tl.hold(v, net, 0.45)
    tl.hold(v, net, 1.3)

    # ---------------- 10. outro -------------------------------------------
    tl.mark("outro")
    tl.hold(ui.View(card={
        "kind": "outro",
        "kicker": "النتيجة",
        "title": "الخلاصة",
        "lines": (f"BFS: {bfs.hops} قفزات، تكلفة {bfs.cost:.1f} — أسرع طريق مش أرخص طريق\n"
                  f"A*: {astar.hops} قفزات، تكلفة {astar.cost:.1f} — أرخص طريق فعلي\n"
                  f"Greedy: {greedy.nodes_expanded} عقد بس، بس دخل طريق مسدود\n"
                  f"DFS: {len(paths)} مسار هجوم مختلف لحد عمق 5\n"
                  f"أهم جهازين للترقيع: BKP ثم FILES"),
    }), net, 2.2)
    return tl


# ---------------------------------------------------------------------------
def _scene_search(tl: Timeline, net: net_model.Network, run: search.Run, step: int,
                  cap_ar: str, cap_en: str, total_s: float, runtime: float,
                  dead_hold: float = 0.0, dead_text: str = "",
                  final_toast: Optional[str] = None) -> None:
    """Animate one search: expansion, then the path, then hold the result."""
    hold_s = 1.5
    path_s = 0.35 * max(1, run.hops)
    expand_s = max(1.0, total_s - hold_s - path_s)

    v = ui.View(step=step, panel="stats", algo=run.algo, caption_ar=cap_ar,
                caption_en=cap_en, show_costs=True)
    tl.hold(v, net, 0.45)

    per = expand_s / max(1, len(run.expanded))
    frames_per_node = max(2, int(round(per * FPS)))
    shown: List[str] = []
    for node in run.expanded:
        shown.append(node)
        v.lit = set(shown)
        v.current = node
        v.stats = {"expanded": str(len(shown)), "cost": "—", "hops": "—", "runtime": "—"}
        tl.hold(v, net, frames_per_node / FPS)
        if dead_hold and node in run.dead_ends:
            v.dead = [node]
            v.toast = dead_text or "طريق مسدود"
            v.toast_color = ui.DANGER
            v.caption_ar = "هنا Greedy وقع: أقرب جهاز في الصورة مبيوصلش للهدف خالص"
            v.caption_en = "Greedy walked into a host that leads nowhere - and has to backtrack"
            tl.hold(v, net, dead_hold)
            v.toast = None
            v.caption_ar, v.caption_en = cap_ar, cap_en

    v.show_costs = False
    v.current = None
    for k in range(1, len(run.path)):
        v.path = run.path[: k + 1]
        v.path_steps = _steps(net, v.path)
        tl.hold(v, net, path_s / max(1, run.hops))

    v.path = list(run.path)
    v.path_steps = _steps(net, v.path)
    v.stats = _stats(run, runtime)
    if final_toast:
        v.toast = final_toast
        v.toast_color = ui.ALGO_COLOR.get(run.algo, ui.ACCENT)
    tl.hold(v, net, hold_s)


# ---------------------------------------------------------------------------
def main(out_mp4: str = "/downloads/attackpath_demo.mp4", keep_frames: bool = False) -> str:
    os.environ.setdefault("SDL_VIDEODRIVER", "dummy")
    os.environ.setdefault("SDL_AUDIODRIVER", "dummy")
    pygame.display.init()
    pygame.font.init()
    pygame.display.set_mode((64, 64))

    import renderer  # local import so --help style runs stay cheap

    tl = build_timeline()
    print(f"timeline: {len(tl.frames)} frames = {tl.seconds():.1f}s at {FPS} fps")
    print("  scenes: " + "  ".join(f"{n}@{t}s" for n, t in tl.marks))
    frames_dir = "/tmp/ap_frames"
    if os.path.isdir(frames_dir):
        shutil.rmtree(frames_dir)
    os.makedirs(frames_dir, exist_ok=True)

    surf = pygame.Surface((ui.W, ui.H))
    R = TextRenderer(FONT)
    for i, (view, net) in enumerate(tl.frames):
        ui.draw(surf, view, net, R)
        pygame.image.save(surf, os.path.join(frames_dir, f"f{i:05d}.png"))
        if i % 100 == 0:
            print(f"  frame {i}/{len(tl.frames)}", flush=True)

    out = renderer.encode(frames_dir, out_mp4, fps=FPS)
    if not keep_frames:
        shutil.rmtree(frames_dir, ignore_errors=True)
    print(f"video: {out} ({os.path.getsize(out) / 1e6:.2f} MB)")
    return out


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/downloads/attackpath_demo.mp4")
