"""AttackPath Analyzer - data model.

The company network is a directed graph.

  * every node is a host,
  * every edge is ONE step an attacker can take from one host to another,
  * every edge carries the technique that step uses and a cost.

Cost is not distance and not time here, it is *attacker effort*: how hard the
step is (difficulty) weighted with how likely the weakness is to work
(likelihood).  Both are 1..10 and are set per technique in this file.

    cost = 0.6 * difficulty + 0.4 * (10 - likelihood)

so a hard step that rarely works is expensive and a trivial step that always
works is almost free.  Range is 0.6 .. 9.4.

The whole network lives in HOSTS and EDGES below.  Nothing in search.py knows
about these particular hosts: a real network (or a bigger synthetic one) can be
swapped in with Network.from_json(), and every algorithm keeps working.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

W_DIFFICULTY = 0.6
W_LIKELIHOOD = 0.4


def step_cost(difficulty: float, likelihood: float) -> float:
    """Attacker effort of one step, in 'effort points'."""
    return round(W_DIFFICULTY * difficulty + W_LIKELIHOOD * (10.0 - likelihood), 2)


@dataclass(frozen=True)
class Host:
    id: str
    en: str          # short English name, drawn on the graph
    ar: str          # Arabic name, drawn under the node
    kind: str        # internet / edge / dmz / ws / srv / iot / crown
    x: int           # drawing coordinates; also the basis of the greedy estimate
    y: int

    @property
    def code(self) -> str:
        return self.en.split("(")[0].strip()


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    en: str
    ar: str
    difficulty: float
    likelihood: float

    @property
    def cost(self) -> float:
        return step_cost(self.difficulty, self.likelihood)

    @property
    def key(self) -> Tuple[str, str]:
        return (self.src, self.dst)


# ---------------------------------------------------------------------------
# The network: 18 hosts, 48 attacker steps.  Synthetic but shaped like a real
# small company: internet -> perimeter/DMZ -> endpoints -> servers -> ERP.
# ---------------------------------------------------------------------------

HOSTS: List[Host] = [
    Host("INTERNET", "Internet", "الإنترنت (المهاجم)", "internet", 70, 340),
    Host("EDGE", "Firewall/VPN", "جدار الحماية و VPN", "edge", 240, 130),
    Host("WEB", "Web server", "سيرفر الويب العام", "dmz", 240, 300),
    Host("MAIL", "Mail gateway", "بوابة البريد", "dmz", 240, 450),
    Host("GUEST", "Guest Wi-Fi", "شبكة الزوار", "dmz", 240, 590),
    Host("LAP1", "Sales laptop", "لابتوب المبيعات", "ws", 430, 130),
    Host("LAP2", "Finance laptop", "لابتوب الحسابات", "ws", 430, 240),
    Host("LAP3", "HR laptop", "لابتوب الموارد البشرية", "ws", 430, 350),
    Host("DEV", "Developer PC", "جهاز المطوّر", "ws", 430, 460),
    Host("JUMP", "Jump host", "سيرفر القفز (IT)", "ws", 430, 580),
    Host("FILES", "File server", "سيرفر الملفات", "srv", 630, 120),
    Host("DB", "Database", "قاعدة البيانات", "srv", 630, 230),
    Host("DC", "Domain controller", "كنترولر الدومين", "srv", 630, 340),
    Host("BACKUP", "Backup server", "سيرفر الباك أب", "srv", 630, 450),
    Host("WSUS", "Patch server", "سيرفر التحديثات", "srv", 630, 560),
    Host("IOT", "Printer", "الطابعة (IoT)", "iot", 790, 610),
    Host("NVR", "CCTV recorder", "مسجل الكاميرات", "iot", 830, 480),
    Host("CROWN", "ERP (crown)", "الهدف: نظام ERP", "crown", 830, 340),
]

# (src, dst, technique_en, technique_ar, difficulty, likelihood)
EDGES_RAW: List[Tuple[str, str, str, str, float, float]] = [
    # --- from the internet -------------------------------------------------
    ("INTERNET", "EDGE", "VPN appliance RCE (CVE-2023-46805)", "استغلال ثغرة RCE في جهاز VPN", 9, 6),
    ("INTERNET", "WEB", "SQL injection in public portal", "SQL injection في بوابة عامة", 6, 7),
    ("INTERNET", "MAIL", "Credential stuffing on webmail", "باسوردات مسرّبة على الويب ميل", 5, 7),
    ("INTERNET", "LAP1", "Phishing mail with macro attachment", "فيشينج بمرفق ماكرو", 3, 8),
    ("INTERNET", "LAP2", "Phishing mail with fake invoice", "فيشينج بفاتورة مزيفة", 4, 8),
    ("INTERNET", "LAP3", "Phishing mail with fake CV", "فيشينج بسيرة ذاتية مزيفة", 3, 9),
    ("INTERNET", "IOT", "Printer admin page exposed, default password", "صفحة إدارة الطابعة مكشوفة بباسورد افتراضي", 2, 10),
    ("INTERNET", "GUEST", "Open guest Wi-Fi, no captive portal", "واي فاي الزوار مفتوح بدون تسجيل", 1, 10),
    # --- perimeter ---------------------------------------------------------
    ("EDGE", "WEB", "DMZ route reachable from the edge device", "مسار للـDMZ من جهاز الجدار", 3, 7),
    ("EDGE", "JUMP", "Password reuse from an old VPN config", "باسورد معاد استخدامه من إعداد VPN قديم", 5, 5),
    ("EDGE", "IOT", "Default printer admin password", "باسورد افتراضي لإدارة الطابعة", 2, 8),
    ("GUEST", "IOT", "Guest VLAN can reach the printer", "شبكة الزوار توصل للطابعة", 4, 6),
    ("GUEST", "LAP1", "Wireless client-isolation bypass", "تجاوز عزل الأجهزة على الواي فاي", 6, 4),
    # --- public web server -------------------------------------------------
    ("WEB", "DB", "SQL injection pivots into the DB trust", "SQLi تفتح طريق لقاعدة البيانات", 7, 4),
    ("WEB", "IOT", "SSRF into the printer admin page", "SSRF على صفحة إدارة الطابعة", 4, 6),
    ("WEB", "FILES", "Webshell upload onto an SMB share", "رفع webshell على شير SMB", 6, 5),
    # --- mail gateway ------------------------------------------------------
    ("MAIL", "LAP1", "Reply-chain phishing from a real thread", "فيشينج بسلسلة ردود حقيقية", 4, 7),
    ("MAIL", "LAP2", "Mailbox rule steals an OWA session", "قاعدة بريد تسرق جلسة OWA", 5, 6),
    # --- IoT / printer / camera -------------------------------------------
    ("IOT", "FILES", "Misconfigured scan-to-SMB share", "إعداد scan-to-SMB مفتوح", 7, 4),
    ("IOT", "NVR", "Shared credentials on the IoT VLAN", "باسورد مشترك على شبكة الـIoT", 3, 8),
    ("IOT", "LAP2", "Printer admin reveals saved print credentials", "إدارة الطابعة تكشف باسورد محفوظ", 4, 6),
    # --- workstations ------------------------------------------------------
    ("LAP1", "FILES", "Saved SMB credentials in the credential store", "باسورد SMB محفوظ", 2, 9),
    ("LAP1", "JUMP", "Unprotected SSH key on the laptop", "SSH key من غير باسورد", 4, 6),
    ("LAP1", "DEV", "Shared build script with a token", "سكريبت build مشترك فيه token", 4, 6),
    ("LAP2", "FILES", "Finance share credentials", "باسورد شير الحسابات", 2, 9),
    ("LAP2", "DB", "Hardcoded DB password inside a macro", "باسورد قاعدة البيانات جوّه ماكرو", 7, 3),
    ("LAP3", "FILES", "HR share credentials", "باسورد شير الموارد البشرية", 3, 8),
    ("LAP3", "DC", "Password spray from the HR employee list", "password spray بقائمة الموظفين", 10, 3),
    ("DEV", "JUMP", "Developer SSH key trusted on the jump host", "SSH key للمطوّر موثوق في سيرفر القفز", 4, 7),
    ("DEV", "FILES", "Credentials committed to a git repo", "باسوردات متسجلة في git repo", 3, 7),
    ("DEV", "DB", "Database password in a .env file", "باسورد قاعدة البيانات في .env", 4, 7),
    ("DEV", "WSUS", "Deploy rights on the patch server", "صلاحية نشر على سيرفر التحديثات", 5, 5),
    # --- servers -----------------------------------------------------------
    ("JUMP", "DC", "Admin session hijacked on the jump host", "اختطاف جلسة أدمن على سيرفر القفز", 6, 5),
    ("JUMP", "DB", "Trusted link from the jump host to the DB", "trust من سيرفر القفز للداتابيز", 4, 6),
    ("JUMP", "BACKUP", "Backup agent credentials", "باسورد agent الباك أب", 4, 6),
    ("JUMP", "FILES", "Admin share mounted on the jump host", "شير إداري متوصل بسيرفر القفز", 3, 7),
    ("JUMP", "WSUS", "Patch console left open to IT staff", "كونسول التحديثات مفتوح لفريق IT", 4, 6),
    ("FILES", "DB", "Service account stored on the share", "service account متسجل على الشير", 5, 6),
    ("FILES", "BACKUP", "Backup share mounted read-write", "شير الباك أب متوصل read-write", 4, 7),
    ("FILES", "WSUS", "Scripts share on the patch server", "شير سكريبتات على سيرفر التحديثات", 4, 6),
    ("WSUS", "LAP1", "Poisoned update package", "تحديث مسموم على اللابتوب", 5, 6),
    ("WSUS", "DC", "WSUS admin writes a GPO on the DC", "أدمن التحديثات يكتب GPO على الدومين", 7, 4),
    ("DB", "DC", "DCSync with the DB service account", "DCSync بحساب خدمة الداتابيز", 8, 4),
    ("DB", "CROWN", "Linked-server trust into the ERP database", "linked server trust على قاعدة الـERP", 9, 3),
    ("DC", "CROWN", "Domain admin on the ERP console", "دومين أدمن على كونسول الـERP", 7, 5),
    ("DC", "BACKUP", "Backup operator rights on the DC", "صلاحيات backup operator", 3, 7),
    ("BACKUP", "CROWN", "Restore the ERP backup onto a rogue host", "restore لباك أب الـERP على جهاز تاني", 6, 6),
    ("BACKUP", "DC", "NTDS.dit pulled out of a backup", "سحب NTDS.dit من الباك أب", 6, 6),
]

EDGES: List[Edge] = [Edge(*row) for row in EDGES_RAW]

START = "INTERNET"
GOAL = "CROWN"


class Network:
    """A directed attack graph plus the queries the algorithms need."""

    def __init__(self, hosts: Iterable[Host], edges: Iterable[Edge],
                 start: str = START, goal: str = GOAL):
        self.hosts: Dict[str, Host] = {h.id: h for h in hosts}
        self.edges: List[Edge] = list(edges)
        self.start = start
        self.goal = goal
        self._build()

    # -- construction -------------------------------------------------------
    def _build(self) -> None:
        self.out: Dict[str, List[Edge]] = {k: [] for k in self.hosts}
        self.inc: Dict[str, List[Edge]] = {k: [] for k in self.hosts}
        for e in self.edges:
            if e.src not in self.hosts or e.dst not in self.hosts:
                raise ValueError(f"edge {e.src}->{e.dst} uses an unknown host")
            self.out[e.src].append(e)
            self.inc[e.dst].append(e)
        # deterministic order so every run of a search gives the same answer
        for k in self.out:
            self.out[k].sort(key=lambda e: (e.dst, e.en))
        for k in self.inc:
            self.inc[k].sort(key=lambda e: (e.src, e.en))
        self._edge: Dict[Tuple[str, str], Edge] = {e.key: e for e in self.edges}

    def without(self, removed: Iterable[str]) -> "Network":
        """A copy of the network with some hosts taken out (patching them)."""
        removed = set(removed)
        hosts = [h for h in self.hosts.values() if h.id not in removed]
        edges = [e for e in self.edges if e.src not in removed and e.dst not in removed]
        return Network(hosts, edges, self.start, self.goal)

    # -- queries ------------------------------------------------------------
    def edge(self, a: str, b: str) -> Optional[Edge]:
        return self._edge.get((a, b))

    def cost_of_path(self, path: List[str]) -> float:
        total = 0.0
        for a, b in zip(path, path[1:]):
            e = self.edge(a, b)
            if e is None:
                return math.inf
            total += e.cost
        return round(total, 2)

    def min_edge_cost(self) -> float:
        return min((e.cost for e in self.edges), default=0.0)

    def hops_to_goal(self, goal: Optional[str] = None) -> Dict[str, int]:
        """Unweighted hop distance from every host to the goal (reverse BFS).

        Used by A* as the multiplier of its heuristic, and by greedy as the
        'how far am I' part of its estimate.
        """
        goal = goal or self.goal
        dist: Dict[str, int] = {goal: 0}
        queue = [goal]
        head = 0
        while head < len(queue):
            u = queue[head]
            head += 1
            for e in self.inc[u]:
                if e.src not in dist:
                    dist[e.src] = dist[u] + 1
                    queue.append(e.src)
        return dist

    def positions(self) -> Dict[str, Tuple[int, int]]:
        return {h.id: (h.x, h.y) for h in self.hosts.values()}

    # -- (de)serialisation --------------------------------------------------
    def to_json(self) -> str:
        return json.dumps({
            "start": self.start,
            "goal": self.goal,
            "hosts": [h.__dict__ for h in self.hosts.values()],
            "edges": [{"src": e.src, "dst": e.dst, "en": e.en, "ar": e.ar,
                       "difficulty": e.difficulty, "likelihood": e.likelihood}
                      for e in self.edges],
        }, ensure_ascii=False, indent=2)

    @classmethod
    def from_json(cls, path: str) -> "Network":
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        hosts = [Host(**h) for h in data["hosts"]]
        edges = [Edge(**e) for e in data["edges"]]
        return cls(hosts, edges, data.get("start", START), data.get("goal", GOAL))


def build() -> Network:
    """The network this project ships with."""
    return Network(HOSTS, EDGES)
