"""AttackPath Analyzer - the interactive app.

    python main.py

Click a host to select it, then R to patch it (remove it) or put it back.
1 / 2 / 3 / 4 run BFS, Greedy, A* and DFS on whatever network is on screen,
A shows every route found so far, C puts all hosts back, ESC quits.
"""

from __future__ import annotations

import math
import os
import sys
from dataclasses import replace

import pygame

import analyzer
import net_model
import search
import ui
from text import TextRenderer

FONT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts", "Cairo.ttf")
FPS = 60


class App:
    def __init__(self) -> None:
        pygame.init()
        self.screen = pygame.display.set_mode((ui.W, ui.H))
        pygame.display.set_caption("AttackPath Analyzer")
        self.R = TextRenderer(FONT)
        self.clock = pygame.time.Clock()
        self.net = net_model.build()
        self.full = net_model.build()
        self.removed: set = set()
        self.selected = None
        self.algo = None
        self.run = None
        self.anim_i = 0
        self.anim_clock = 0.0
        self.path_edges = 0
        self.path_clock = 0.0
        self.overlay = []
        self.note = ""
        self.dead = []

    # -- actions ------------------------------------------------------------
    def start(self, algo: str) -> None:
        self.algo = algo
        self.dead = []
        if algo == "DFS":
            self.run = search.dfs_paths(self.net, max_depth=5)
            self.note = f"{self.run.extra['count']} مسار هجوم مختلف"
        elif algo == "BFS":
            self.run = search.bfs(self.net)
            self.note = ""
        elif algo == "Greedy":
            self.run = search.greedy(self.net)
            self.note = "طريق مسدود" if self.run.dead_ends else ""
        else:
            self.run = search.astar(self.net)
            self.note = ""
        self.anim_i = 0
        self.anim_clock = 0.0
        self.path_edges = 0
        self.path_clock = 0.0
        self.overlay = []

    def toggle_host(self, hid: str) -> None:
        if hid in (self.net.start, self.net.goal):
            return
        if hid in self.removed:
            self.removed.discard(hid)
        else:
            self.removed.add(hid)
        self.net = self.full.without(self.removed) if self.removed else net_model.build()
        if self.algo:
            self.start(self.algo)

    # -- per-frame state ----------------------------------------------------
    def view(self) -> ui.View:
        v = ui.View(caption_ar=self.caption_ar(), caption_en=self.caption_en(),
                    selected=self.selected, removed=self.removed, algo=self.algo)
        if self.run:
            done = self.anim_i >= len(self.run.expanded)
            v.lit = set(self.run.expanded[: self.anim_i])
            v.current = self.run.expanded[self.anim_i - 1] if 0 < self.anim_i <= len(self.run.expanded) else None
            if done:
                v.path = self.run.path[: self.path_edges + 1] if self.path_edges + 1 <= len(self.run.path) else list(self.run.path)
                v.path_steps = [(a, b, self.net.edge(a, b).ar)
                                for a, b in zip(v.path, v.path[1:])]
                v.stats = {"expanded": str(self.run.nodes_expanded), "cost": f"{self.run.cost:.2f}",
                           "hops": str(self.run.hops), "runtime": f"{self.run.runtime_ms:.2f} ms"}
                if self.run.dead_ends and self.algo == "Greedy":
                    v.dead = list(self.run.dead_ends)
                    v.toast = "طريق مسدود"
                    v.toast_color = ui.DANGER
            else:
                v.stats = {"expanded": str(self.anim_i), "cost": "—", "hops": "—", "runtime": "—"}
            v.show_costs = not done
            if self.algo == "DFS":
                v.panel = "paths"
                v.paths_info = {
                    "count": str(self.run.extra["count"]),
                    "cheap": f"{self.run.extra['cheapest']:.1f}",
                    "dear": f"{self.run.extra['dearest']:.1f}",
                    "depth": f"{self.run.extra['max_depth']} قفزات",
                    "note": "كل مسار مختلف بين الإنترنت والهدف لحد العمق المحدد.",
                }
        if self.overlay:
            v.overlay = self.overlay
        if self.note and not v.toast:
            v.toast = self.note
            v.toast_color = ui.ALGO_COLOR.get(self.algo or "", ui.ACCENT)
        return v

    def caption_ar(self) -> str:
        if not self.algo:
            return "اختار جهاز بالماوس واقفله بـ R، أو شغّل خوارزمية بـ 1 / 2 / 3 / 4"
        if self.algo == "A*":
            return "A*: أرخص طريق للهدف حسب تكلفة كل خطوة"
        if self.algo == "BFS":
            return "BFS: أقل عدد قفزات، من غير اعتبار للتكلفة"
        if self.algo == "Greedy":
            return "Greedy: أسهل خطوة ظاهريًا، وغالبًا طريق مسدود"
        return "DFS: سرد كل مسارات الهجوم الممكنة"

    def caption_en(self) -> str:
        return ("click a host, R = patch / restore, 1 BFS  2 Greedy  3 A*  4 DFS  "
                "A = all routes  C = reset  ESC = quit")

    # -- loop ---------------------------------------------------------------
    def run_loop(self) -> None:
        running = True
        while running:
            dt = self.clock.tick(FPS) / 1000.0
            for event in pygame.event.get():
                if event.type == pygame.QUIT:
                    running = False
                elif event.type == pygame.KEYDOWN:
                    if event.key == pygame.K_ESCAPE:
                        running = False
                    elif event.key in (pygame.K_1, pygame.K_2, pygame.K_3, pygame.K_4):
                        self.start({pygame.K_1: "BFS", pygame.K_2: "Greedy",
                                    pygame.K_3: "A*", pygame.K_4: "DFS"}[event.key])
                    elif event.key in (pygame.K_r, pygame.K_RETURN) and self.selected:
                        self.toggle_host(self.selected)
                    elif event.key == pygame.K_c:
                        self.removed.clear()
                        self.net = net_model.build()
                        self.algo = None
                        self.run = None
                    elif event.key == pygame.K_a:
                        self.overlay = []
                        for name in ("BFS", "Greedy", "A*"):
                            r = {"BFS": search.bfs, "Greedy": search.greedy,
                                 "A*": search.astar}[name](self.net)
                            if r.found:
                                self.overlay.append((r.path, ui.ALGO_COLOR[name]))
                elif event.type == pygame.MOUSEBUTTONDOWN and event.button == 1:
                    self.selected = self.hit(event.pos)

            # animation clock
            if self.run:
                if self.anim_i < len(self.run.expanded):
                    self.anim_clock += dt
                    while self.anim_clock > 0.06 and self.anim_i < len(self.run.expanded):
                        self.anim_clock -= 0.06
                        self.anim_i += 1
                else:
                    self.path_clock += dt
                    if self.path_clock > 0.18 and self.path_edges < len(self.run.path) - 1:
                        self.path_clock = 0.0
                        self.path_edges += 1

            ui.draw(self.screen, self.view(), self.net, self.R)
            pygame.display.flip()

    def hit(self, pos):
        best, best_d = None, 34
        for h in self.net.hosts.values():
            d = math.hypot(h.x - pos[0], h.y - pos[1])
            if d < best_d:
                best, best_d = h.id, d
        return best


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        os.environ.setdefault("SDL_VIDEODRIVER", "dummy")
        app = App()
        for algo in ("BFS", "Greedy", "A*", "DFS"):
            app.start(algo)
            assert app.run is not None
            print(algo, "ok", app.run.hops, round(app.run.cost, 2))
        app.selected = "BACKUP"
        app.toggle_host("BACKUP")
        print("after patch:", round(app.run.cost, 2))
        print("self-test passed")
    else:
        App().run_loop()
