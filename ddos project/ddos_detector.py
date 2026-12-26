#!/usr/bin/env python3
"""
ddos_detector.py - dual-layer sliding-window DDoS detector with a CLI.

Layer 1 (per source):  one IP sending too many packets / SYNs in the window.
Layer 2 (aggregate):   total packet rate spikes (absolute limit or vs. a learned
                       baseline), then classified as SYN / UDP / ICMP flood or
                       a distributed flood (many sources, none dominant).

Commands:
    sniff      live capture on an interface (needs root / CAP_NET_RAW)
    pcap FILE  replay a capture file through the detector
    simulate   synthetic traffic demo (no packets are sent or captured)
    web        export / serve the portfolio page for this project (index.html)

Install:  pip install -r requirements.txt   (Python 3.10+)

Author:   SOHAIB CHERGUI
License:  MIT
"""
from __future__ import annotations

import json
import random
import threading
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass
from datetime import datetime
from ipaddress import ip_address, ip_network
from pathlib import Path
import shutil

import click
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

console = Console()

__author__ = "SOHAIB CHERGUI"
__version__ = "1.0.0"


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class Event:
    ts: float
    src: str
    proto: str  # TCP / UDP / ICMP / OTHER
    syn: bool   # TCP SYN without ACK (connection attempt)
    size: int


@dataclass(slots=True)
class Alert:
    ts: float
    kind: str
    target: str
    detail: str
    severity: str  # high / medium


@dataclass
class Config:
    window: float = 10.0          # sliding window length (seconds)
    per_ip_pps: float = 100.0     # layer 1: packets/s from a single source
    syn_pps: float = 50.0         # layer 1: SYNs/s from a single source
    global_pps: float = 1000.0    # layer 2: hard limit on total packets/s
    min_pps: float = 100.0        # layer 2: ignore baseline spikes below this
    baseline_mult: float = 4.0    # layer 2: spike = pps > baseline * mult
    min_sources: int = 50         # distributed flood: distinct sources needed
    cooldown: float = 10.0        # seconds between repeat alerts per (kind, target)
    whitelist: tuple = ()         # IPs / CIDRs to ignore


# --------------------------------------------------------------------------- #
# Detector (no scapy dependency, so it is easy to test)
# --------------------------------------------------------------------------- #
class Detector:
    PER_SOURCE_KINDS = {"HIGH_RATE_SOURCE", "SYN_FLOOD_SOURCE"}

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.nets = [ip_network(n, strict=False) for n in cfg.whitelist]
        self.lock = threading.Lock()
        self.win: deque[Event] = deque()
        self.src: Counter = Counter()
        self.syn_src: Counter = Counter()
        self.proto: Counter = Counter()
        self.syn_total = 0
        self.total_packets = 0
        self.first_ts: float | None = None
        self.last_tick: float | None = None
        self.baseline: float | None = None
        self.last_global_attack = float("-inf")
        self.last_src_alert = float("-inf")
        self._cool: dict[tuple, float] = {}
        self._wl: dict[str, bool] = {}

    # -- helpers ----------------------------------------------------------- #
    def _whitelisted(self, src: str) -> bool:
        if not self.nets:
            return False
        hit = self._wl.get(src)
        if hit is None:
            try:
                a = ip_address(src)
                hit = any(a in n for n in self.nets)
            except ValueError:
                hit = False
            if len(self._wl) < 100_000:
                self._wl[src] = hit
        return hit

    @staticmethod
    def _dec(counter: Counter, key: str) -> None:
        counter[key] -= 1
        if counter[key] <= 0:
            del counter[key]

    def _evict(self, now: float) -> None:
        cutoff = now - self.cfg.window
        while self.win and self.win[0].ts < cutoff:
            e = self.win.popleft()
            self._dec(self.src, e.src)
            self._dec(self.proto, e.proto)
            if e.syn:
                self._dec(self.syn_src, e.src)
                self.syn_total -= 1

    def _emit(self, ts, kind, target, detail, sev="high") -> Alert | None:
        key = (kind, target)
        if ts - self._cool.get(key, float("-inf")) < self.cfg.cooldown:
            return None
        self._cool[key] = ts
        if len(self._cool) > 10_000:  # spoofed-source floods must not grow memory forever
            self._cool = {k: t for k, t in self._cool.items() if ts - t < self.cfg.cooldown}
        if kind in self.PER_SOURCE_KINDS:
            self.last_src_alert = ts
        return Alert(ts, kind, target, detail, sev)

    # -- main entry point ---------------------------------------------------- #
    def process(self, ev: Event) -> list[Alert]:
        if self._whitelisted(ev.src):
            return []
        c, w = self.cfg, self.cfg.window
        with self.lock:
            self.total_packets += 1
            if self.first_ts is None:
                self.first_ts = self.last_tick = ev.ts
            self._evict(ev.ts)
            self.win.append(ev)
            self.src[ev.src] += 1
            self.proto[ev.proto] += 1
            if ev.syn:
                self.syn_src[ev.src] += 1
                self.syn_total += 1

            out: list[Alert | None] = []

            # Layer 1: per-source rates
            pps = self.src[ev.src] / w
            if pps > c.per_ip_pps:
                out.append(self._emit(ev.ts, "HIGH_RATE_SOURCE", ev.src,
                                      f"{pps:.0f} pps (limit {c.per_ip_pps:.0f})"))
            if ev.syn:
                spps = self.syn_src[ev.src] / w
                if spps > c.syn_pps:
                    out.append(self._emit(ev.ts, "SYN_FLOOD_SOURCE", ev.src,
                                          f"{spps:.0f} SYN/s (limit {c.syn_pps:.0f})"))

            # Layer 2: aggregate check once per second of traffic time
            if ev.ts - self.last_tick >= 1.0:
                self.last_tick = ev.ts
                out.extend(self._tick(ev.ts))
            return [a for a in out if a]

    def _tick(self, ts: float) -> list[Alert | None]:
        c = self.cfg
        n = len(self.win)
        if n == 0:
            return []
        pps = n / c.window
        warm = ts - self.first_ts >= c.window
        base = self.baseline
        attack = pps >= c.global_pps or (
            warm and base is not None and pps >= c.min_pps and pps > base * c.baseline_mult
        )
        if not attack:
            if warm:  # learn the baseline only from non-attack traffic
                self.baseline = pps if base is None else 0.9 * base + 0.1 * pps
            return []

        self.last_global_attack = ts
        out = [self._emit(ts, "VOLUMETRIC_SPIKE", "global",
                          f"{pps:.0f} pps" + (f" vs baseline {base:.0f}" if base else ""))]
        n_src = len(self.src)
        top_ip, top_n = self.src.most_common(1)[0]
        if n_src >= c.min_sources and top_n / n < 0.2:
            out.append(self._emit(ts, "DISTRIBUTED_FLOOD", "global",
                                  f"{n_src} sources, busiest only {top_n / n:.0%} of traffic"))
        if self.syn_total / n > 0.6:
            out.append(self._emit(ts, "SYN_FLOOD", "global",
                                  f"{self.syn_total / n:.0%} of packets are bare SYNs"))
        if self.proto["UDP"] / n > 0.7:
            out.append(self._emit(ts, "UDP_FLOOD", "global",
                                  f"{self.proto['UDP'] / n:.0%} UDP, top source {top_ip}"))
        if self.proto["ICMP"] / n > 0.5:
            out.append(self._emit(ts, "ICMP_FLOOD", "global",
                                  f"{self.proto['ICMP'] / n:.0%} ICMP, top source {top_ip}"))
        return out

    def snapshot(self, now: float) -> dict:
        with self.lock:
            self._evict(now)
            n = len(self.win)
            if now - self.last_global_attack < 5:
                status = "UNDER ATTACK"
            elif now - self.last_src_alert < 5:
                status = "SUSPICIOUS"
            else:
                status = "NORMAL"
            return {
                "status": status,
                "pps": n / self.cfg.window,
                "sources": len(self.src),
                "top": self.src.most_common(5),
                "syn_ratio": (self.syn_total / n) if n else 0.0,
                "proto": dict(self.proto),
                "baseline": self.baseline,
                "total": self.total_packets,
            }


# --------------------------------------------------------------------------- #
# Alert sink + dashboard
# --------------------------------------------------------------------------- #
def _hhmmss(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


class Sink:
    def __init__(self, log_path: str | None, echo: bool):
        self.recent: deque[Alert] = deque(maxlen=8)
        self.counts: Counter = Counter()
        self.echo = echo
        self.fh = open(log_path, "a", encoding="utf-8") if log_path else None

    def handle(self, alerts: list[Alert]) -> None:
        for a in alerts:
            self.recent.append(a)
            self.counts[a.kind] += 1
            if self.fh:
                self.fh.write(json.dumps(asdict(a)) + "\n")
                self.fh.flush()
            if self.echo:
                console.print(f"[red]{_hhmmss(a.ts)}  {a.kind:<18}[/] {a.target:<18} {a.detail}")

    def close(self) -> None:
        if self.fh:
            self.fh.close()


def render(det: Detector, sink: Sink, now: float, title: str) -> Group:
    s = det.snapshot(now)
    color = {"NORMAL": "green", "SUSPICIOUS": "yellow", "UNDER ATTACK": "bold red"}[s["status"]]
    base = f"{s['baseline']:.0f} pps" if s["baseline"] is not None else "learning..."
    head = Table.grid(padding=(0, 3))
    head.add_row(f"[{color}]● {s['status']}[/]", f"{s['pps']:.0f} pps", f"{s['sources']} sources",
                 f"SYN {s['syn_ratio']:.0%}", f"baseline {base}", f"{s['total']} pkts total")

    top = Table(title="Top sources (current window)", expand=True)
    top.add_column("Source")
    top.add_column("Packets", justify="right")
    top.add_column("pps", justify="right")
    for ip, cnt in s["top"]:
        top.add_row(ip, str(cnt), f"{cnt / det.cfg.window:.0f}")

    alerts = Table(title="Recent alerts", expand=True)
    alerts.add_column("Time")
    alerts.add_column("Type")
    alerts.add_column("Target")
    alerts.add_column("Detail")
    for a in reversed(list(sink.recent)):
        alerts.add_row(_hhmmss(a.ts), f"[red]{a.kind}[/]", a.target, a.detail)

    return Group(Panel(head, title=title), top, alerts)


def print_summary(det: Detector, sink: Sink) -> None:
    console.print(f"\n[bold]Processed {det.total_packets} packets, {sum(sink.counts.values())} alerts[/]")
    for kind, n in sink.counts.most_common():
        console.print(f"  {kind:<20} {n}")
    console.print("[dim]ddos-detector - by SOHAIB CHERGUI[/]")


# --------------------------------------------------------------------------- #
# Packet parsing (scapy imported lazily so `simulate` works without it)
# --------------------------------------------------------------------------- #
def packet_to_event(pkt, ts: float | None = None) -> Event | None:
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    if IP in pkt:
        src = pkt[IP].src
    elif IPv6 in pkt:
        src = pkt[IPv6].src
    else:
        return None
    syn = False
    if TCP in pkt:
        proto, flags = "TCP", int(pkt[TCP].flags)
        syn = bool(flags & 0x02) and not flags & 0x10  # SYN set, ACK clear
    elif UDP in pkt:
        proto = "UDP"
    elif ICMP in pkt:
        proto = "ICMP"
    else:
        proto = "OTHER"
    return Event(ts if ts is not None else float(pkt.time), src, proto, syn, len(pkt))


# --------------------------------------------------------------------------- #
# Synthetic traffic for `simulate`
# --------------------------------------------------------------------------- #
NORMAL_HOSTS = [f"192.0.2.{i}" for i in range(1, 26)]
BOTNET = [f"203.0.113.{i}" for i in range(1, 255)] + [f"198.51.100.{i}" for i in range(1, 255)]


def synth(scenario: str, attacking: bool, step: float, rng: random.Random, now: float) -> list[Event]:
    evs = [Event(now, rng.choice(NORMAL_HOSTS), rng.choices(["TCP", "UDP"], [0.8, 0.2])[0], False, 600)
           for _ in range(int(40 * step))]
    if attacking:
        k = int(1500 * step)
        if scenario == "syn":          # one noisy host: layer 1 + layer 2 both fire
            evs += [Event(now, "198.51.100.77", "TCP", True, 60) for _ in range(k)]
        elif scenario == "udp":        # three hosts: layer 1 + UDP_FLOOD
            hosts = ("198.51.100.10", "198.51.100.11", "198.51.100.12")
            evs += [Event(now, rng.choice(hosts), "UDP", False, 1200) for _ in range(k)]
        elif scenario == "distributed":  # ~500 hosts at ~3 pps each: only layer 2 can see it
            evs += [Event(now, rng.choice(BOTNET), "TCP", True, 60) for _ in range(k)]
    return evs


# --------------------------------------------------------------------------- #
# Portfolio page (embedded so the whole project lives in this single file)
# --------------------------------------------------------------------------- #
SITE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dual-Layer DDoS Detector — SOHAIB CHERGUI</title>
<meta name="author" content="SOHAIB CHERGUI">
<meta name="description" content="A Python DDoS detector with sliding-window analysis, per-source and aggregate detection layers, and a CLI dashboard. Includes an in-browser live simulator.">
<meta property="og:title" content="Dual-Layer DDoS Detector">
<meta property="og:description" content="Sliding-window DDoS detection in Python (scapy, click, rich) with a live in-browser simulator.">
<style>
:root{--bg:#070b10;--panel:#0d141c;--line:#1b2733;--txt:#cdd9e5;--mut:#7d8fa3;--g:#3ddc97;--c:#4cc9f0;--r:#ff5d5d;--a:#ffb454;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--txt);font:16px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background-image:radial-gradient(circle at 20% -10%,#0f2a3a 0,transparent 45%),linear-gradient(var(--bg),var(--bg))}
a{color:var(--c);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1080px;margin:0 auto;padding:0 22px}
nav{position:sticky;top:0;z-index:5;background:#070b10e6;backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
nav .wrap{display:flex;align-items:center;justify-content:space-between;height:56px}
.logo{font:600 15px var(--mono);color:var(--g)}.logo i{color:var(--mut);font-style:normal}
nav ul{display:flex;gap:22px;list-style:none;margin:0;padding:0;font-size:14px}
nav ul a{color:var(--mut)}nav ul a:hover{color:var(--txt);text-decoration:none}
.btn{display:inline-block;padding:10px 18px;border-radius:8px;border:1px solid var(--line);font-weight:600;font-size:14px;color:var(--txt)}
.btn.p{background:var(--g);color:#04130c;border-color:var(--g)}.btn:hover{text-decoration:none;filter:brightness(1.12)}
header.hero{padding:84px 0 56px}
.eyebrow{font:13px var(--mono);color:var(--g);letter-spacing:.08em;text-transform:uppercase}
h1{font-size:clamp(34px,6vw,58px);line-height:1.08;margin:14px 0 18px;letter-spacing:-.02em}
h1 span{color:var(--c)}
.lead{max-width:640px;color:var(--mut);font-size:18px}
.cta{display:flex;gap:12px;flex-wrap:wrap;margin:28px 0}
.chips{display:flex;gap:10px;flex-wrap:wrap}
.chip{font:12.5px var(--mono);padding:5px 11px;border:1px solid var(--line);border-radius:999px;color:var(--mut);background:var(--panel)}
section{padding:56px 0;border-top:1px solid var(--line)}
h2{font-size:28px;margin:0 0 8px;letter-spacing:-.01em}h2::before{content:"// ";color:var(--g);font-family:var(--mono)}
.sub{color:var(--mut);max-width:700px;margin:0 0 28px}
.grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(250px,1fr))}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px}
.card h3{margin:0 0 6px;font-size:17px}.card p{margin:0;color:var(--mut);font-size:15px}
.tag{font:11.5px var(--mono);color:var(--c);display:block;margin-bottom:8px}
svg.arch{width:100%;height:auto;background:var(--panel);border:1px solid var(--line);border-radius:12px}
svg text{font:13px var(--mono);fill:var(--txt)}svg .s{fill:var(--mut);font-size:11px}
svg rect.b{fill:#0a1118;stroke:var(--line);stroke-width:1.5}svg rect.l1{stroke:var(--a)}svg rect.l2{stroke:var(--c)}svg rect.al{stroke:var(--r)}
svg line{stroke:var(--mut);stroke-width:1.5}
.dash{background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden}
.dtop{display:flex;flex-wrap:wrap;gap:14px 28px;align-items:center;padding:14px 18px;border-bottom:1px solid var(--line);font:13px var(--mono)}
.st{font-weight:700;padding:3px 10px;border-radius:6px}
.st.NORMAL{background:#12331f;color:var(--g)}.st.SUSPICIOUS{background:#3a2c10;color:var(--a)}.st.ATTACK{background:#3b1414;color:var(--r)}
.dtop b{color:var(--txt)}.dtop span{color:var(--mut)}
canvas{display:block;width:100%;height:230px}
.ctl{display:flex;flex-wrap:wrap;gap:8px;padding:14px 18px;border-top:1px solid var(--line)}
.ctl button{cursor:pointer;background:#0a1118;color:var(--txt);border:1px solid var(--line);padding:8px 14px;border-radius:8px;font:13px var(--mono)}
.ctl button:hover{border-color:var(--c)}.ctl button.on{border-color:var(--g);color:var(--g)}
.ctl button[data-m]:not([data-m=none]).on{border-color:var(--r);color:var(--r)}
#log{height:170px;overflow:auto;padding:12px 18px;border-top:1px solid var(--line);font:12.5px/1.7 var(--mono);background:#080d13}
#log div{white-space:nowrap}#log .t{color:var(--mut)}#log .k{color:var(--r)}#log .i{color:var(--mut)}
.note{font-size:13px;color:var(--mut);margin-top:10px}
pre{margin:0;background:#080d13;border:1px solid var(--line);border-radius:12px;padding:18px;overflow:auto;font:13px/1.7 var(--mono)}
pre .c{color:#5d7186}pre .k{color:var(--c)}pre .g{color:var(--g)}pre .r{color:var(--r)}pre .y{color:var(--a)}
.two{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(320px,1fr))}
ul.l{margin:0;padding-left:20px;color:var(--mut)}ul.l li{margin:6px 0}ul.l b{color:var(--txt)}
footer{border-top:1px solid var(--line);padding:30px 0;color:var(--mut);font-size:14px}
@media(max-width:640px){nav ul{display:none}header.hero{padding-top:56px}}
</style>
</head>
<body>
<nav><div class="wrap">
  <a class="logo" href="#top">sohaib<i>/</i>ddos-detector</a>
  <ul><li><a href="#overview">Overview</a></li><li><a href="#architecture">Architecture</a></li><li><a href="#demo">Live demo</a></li><li><a href="#usage">Usage</a></li><li><a href="#code">Code</a></li></ul>
</div></nav>

<header class="hero" id="top"><div class="wrap">
  <div class="eyebrow">Network security · Python · by SOHAIB CHERGUI</div>
  <h1>Dual-Layer <span>DDoS Detector</span></h1>
  <p class="lead">A packet-level detector that watches live traffic through a sliding window, catches both single noisy hosts and distributed floods, and reports through a real-time terminal dashboard.</p>
  <div class="cta"><a class="btn p" href="#demo">Try the live simulator</a><a class="btn" href="ddos_detector.py" download>Download ddos_detector.py</a></div>
  <div class="chips"><span class="chip">O(1) per packet</span><span class="chip">scapy</span><span class="chip">click</span><span class="chip">rich</span><span class="chip">pcap replay</span><span class="chip">JSONL alerts</span></div>
</div></header>

<section id="overview"><div class="wrap">
  <h2>Overview</h2>
  <p class="sub">Volumetric attacks come in two shapes: one host hammering a target, or thousands of hosts each sending a little. A single rate limit catches only the first. This detector uses two cooperating layers.</p>
  <div class="grid">
    <div class="card"><span class="tag">LAYER 1 · PER SOURCE</span><h3>Noisy-host detection</h3><p>Tracks packets and bare SYNs per source IP over the window. Flags <code>HIGH_RATE_SOURCE</code> and <code>SYN_FLOOD_SOURCE</code> the moment a single address crosses its limit.</p></div>
    <div class="card"><span class="tag">LAYER 2 · AGGREGATE</span><h3>Distributed-flood detection</h3><p>Watches total packets per second against a hard limit and a learned baseline, then classifies the spike: SYN, UDP, ICMP, or distributed when many sources share the load evenly.</p></div>
    <div class="card"><span class="tag">ADAPTIVE</span><h3>Baseline that can’t be poisoned</h3><p>An exponential moving average learns normal traffic, but only updates while no attack is active, so a long flood never becomes the new normal.</p></div>
  </div>
</div></section>

<section id="architecture"><div class="wrap">
  <h2>Architecture</h2>
  <p class="sub">One shared sliding window feeds both layers. Counters are updated as packets enter and leave it, so each packet costs constant time.</p>
  <svg class="arch" viewBox="0 0 900 250" role="img" aria-label="Pipeline: packet, event, sliding window, two detection layers, alerts">
    <rect class="b" x="20" y="95" width="120" height="60" rx="8"/><text x="80" y="123" text-anchor="middle">Packet</text><text class="s" x="80" y="141" text-anchor="middle">scapy / pcap</text>
    <rect class="b" x="190" y="95" width="150" height="60" rx="8"/><text x="265" y="123" text-anchor="middle">Event</text><text class="s" x="265" y="141" text-anchor="middle">ts · src · proto · SYN</text>
    <rect class="b" x="390" y="85" width="150" height="80" rx="8"/><text x="465" y="118" text-anchor="middle">Sliding window</text><text class="s" x="465" y="137" text-anchor="middle">deque + Counters</text><text class="s" x="465" y="152" text-anchor="middle">evict on arrival</text>
    <rect class="b l1" x="600" y="28" width="150" height="64" rx="8"/><text x="675" y="56" text-anchor="middle">Layer 1</text><text class="s" x="675" y="74" text-anchor="middle">per-source pps / SYN/s</text>
    <rect class="b l2" x="600" y="158" width="150" height="64" rx="8"/><text x="675" y="186" text-anchor="middle">Layer 2</text><text class="s" x="675" y="204" text-anchor="middle">total pps + baseline</text>
    <rect class="b al" x="790" y="95" width="95" height="60" rx="8"/><text x="837" y="123" text-anchor="middle">Alerts</text><text class="s" x="837" y="141" text-anchor="middle">CLI · JSONL</text>
    <line x1="140" y1="125" x2="190" y2="125"/><line x1="340" y1="125" x2="390" y2="125"/>
    <line x1="540" y1="110" x2="600" y2="62"/><line x1="540" y1="140" x2="600" y2="188"/>
    <line x1="750" y1="62" x2="790" y2="110"/><line x1="750" y1="188" x2="790" y2="140"/>
  </svg>
</div></section>

<section id="demo"><div class="wrap">
  <h2>Live simulator</h2>
  <p class="sub">The same detection logic running in your browser against synthetic traffic. Start an attack and watch which layer reacts. Nothing is sent over the network.</p>
  <div class="dash" id="dash">
    <div class="dtop"><span class="st NORMAL" id="status">NORMAL</span><span><b id="pps">0</b> pps</span><span><b id="srcs">0</b> sources</span><span>SYN <b id="synr">0%</b></span><span>baseline <b id="base">learning…</b></span></div>
    <canvas id="chart"></canvas>
    <div class="ctl" id="ctl">
      <button data-m="none" class="on">Normal traffic</button>
      <button data-m="syn">SYN flood (1 host)</button>
      <button data-m="udp">UDP flood (3 hosts)</button>
      <button data-m="dist">Distributed SYN flood (~500 hosts)</button>
    </div>
    <div id="log"></div>
  </div>
  <p class="note">Thresholds match the CLI defaults: 10 s window, 100 pps per source, 50 SYN/s per source, 1000 pps global, baseline ×4. The simulator runs faster than real time and the baseline needs about one window to warm up. Try the distributed flood: layer 1 stays silent because no single host is loud, while layer 2 catches it.</p>
</div></section>

<section id="usage"><div class="wrap">
  <h2>Usage</h2>
  <p class="sub">Three commands: live capture, pcap replay for tuning thresholds, and a safe simulator.</p>
  <div class="two">
<pre><span class="c"># install (Python 3.10+)</span>
<span class="g">$</span> pip install scapy click rich

<span class="c"># live capture (needs root)</span>
<span class="g">$</span> sudo python ddos_detector.py sniff -i eth0 \
    --log alerts.jsonl

<span class="c"># replay a capture to tune thresholds</span>
<span class="g">$</span> python ddos_detector.py pcap capture.pcap \
    --per-ip-pps 200 -W 10.0.0.0/8

<span class="c"># no network needed</span>
<span class="g">$</span> python ddos_detector.py simulate \
    --scenario distributed

<span class="c"># this page, exported from the same file</span>
<span class="g">$</span> python ddos_detector.py web --serve</pre>
<pre><span class="c"># real output, distributed scenario</span>
<span class="r">16:56:33  VOLUMETRIC_SPIKE   </span>global  <span class="y">190 pps vs baseline 40</span>
<span class="r">16:56:33  DISTRIBUTED_FLOOD  </span>global  <span class="y">513 sources, busiest only 1%</span>
<span class="r">16:56:33  SYN_FLOOD          </span>global  <span class="y">79% of packets are bare SYNs</span>

<span class="c"># real output, single-host SYN flood</span>
<span class="r">16:56:00  SYN_FLOOD_SOURCE   </span>198.51.100.77  <span class="y">50 SYN/s (limit 50)</span>
<span class="r">16:56:01  HIGH_RATE_SOURCE   </span>198.51.100.77  <span class="y">100 pps (limit 100)</span>
<span class="r">16:56:01  VOLUMETRIC_SPIKE   </span>global  <span class="y">190 pps vs baseline 40</span></pre>
  </div>
</div></section>

<section id="code"><div class="wrap">
  <h2>Core logic</h2>
  <p class="sub">The window is a single deque. Per-source, per-protocol and SYN counters are updated on the way in and out, so no packet is ever rescanned.</p>
<pre><span class="k">def</span> process(self, ev):
    self._evict(ev.ts)                    <span class="c"># drop packets older than the window</span>
    self.win.append(ev)
    self.src[ev.src] += <span class="y">1</span>; self.proto[ev.proto] += <span class="y">1</span>
    <span class="k">if</span> ev.syn: self.syn_src[ev.src] += <span class="y">1</span>; self.syn_total += <span class="y">1</span>

    <span class="c"># Layer 1: per-source rates</span>
    <span class="k">if</span> self.src[ev.src] / w > cfg.per_ip_pps:   emit(<span class="g">"HIGH_RATE_SOURCE"</span>, ev.src)
    <span class="k">if</span> ev.syn <span class="k">and</span> self.syn_src[ev.src] / w > cfg.syn_pps: emit(<span class="g">"SYN_FLOOD_SOURCE"</span>, ev.src)

    <span class="c"># Layer 2: once per second of traffic time</span>
    <span class="k">if</span> ev.ts - self.last_tick >= <span class="y">1.0</span>: self._tick(ev.ts)

<span class="k">def</span> _tick(self, ts):
    pps = len(self.win) / cfg.window
    attack = pps >= cfg.global_pps <span class="k">or</span> (warm <span class="k">and</span> pps > self.baseline * cfg.baseline_mult)
    <span class="k">if not</span> attack:
        self.baseline = <span class="y">0.9</span> * self.baseline + <span class="y">0.1</span> * pps   <span class="c"># learn only from clean traffic</span>
        <span class="k">return</span>
    <span class="c"># classify: distributed / SYN / UDP / ICMP flood</span></pre>
</div></section>

<section id="notes"><div class="wrap">
  <h2>Design notes</h2>
  <div class="two">
    <div class="card"><h3>Decisions</h3><ul class="l"><li><b>Detector is I/O-free.</b> It consumes plain events, so it runs on live capture, pcap replay or synthetic traffic unchanged.</li><li><b>Thread-safe.</b> The sniffer thread and dashboard share one lock.</li><li><b>Bounded memory.</b> Cooldown tables are pruned so spoofed-source floods can’t grow them forever.</li></ul></div>
    <div class="card"><h3>Known limits</h3><ul class="l"><li><b>Detects, doesn’t block.</b> Mitigation is left to the firewall.</li><li><b>Saturated links.</b> A flood that fills the uplink never reaches the sniffer; that needs upstream scrubbing.</li><li><b>Layer 7.</b> HTTP floods and Slowloris need request-level analysis.</li></ul></div>
  </div>
</div></section>

<footer><div class="wrap">© 2026 <b style="color:var(--txt)">SOHAIB CHERGUI</b> · Computer Science, Université Batna 2</div></footer>

<script>
(function(){
const C={w:10,perIp:100,syn:50,glob:1000,minPps:100,mult:4,minSrc:50,cool:10};
const $=s=>document.querySelector(s);
let tick=0,mode='none',bk=[],base=null,hist=[],cool={},lastAtk=-99,lastSrc=-99,running=true;
const rnd=n=>1+Math.floor(Math.random()*n);
function gen(){
  const b={n:0,syn:0,udp:0,src:new Map(),ss:new Map()};
  const add=(ip,udp,syn)=>{b.n++;if(udp)b.udp++;if(syn){b.syn++;b.ss.set(ip,(b.ss.get(ip)||0)+1)}b.src.set(ip,(b.src.get(ip)||0)+1)};
  for(let i=0;i<40;i++)add('192.0.2.'+rnd(25),Math.random()<.2,false);
  if(mode==='syn')for(let i=0;i<1500;i++)add('198.51.100.77',false,true);
  if(mode==='udp')for(let i=0;i<1500;i++)add('198.51.100.'+(10+rnd(3)),true,false);
  if(mode==='dist')for(let i=0;i<1500;i++)add((Math.random()<.5?'203.0.113.':'198.51.100.')+rnd(254),false,true);
  return b;
}
function emit(kind,target,detail){
  const k=kind+target;if(tick-(cool[k]??-99)<C.cool)return;cool[k]=tick;
  if(kind.endsWith('_SOURCE'))lastSrc=tick;
  const d=document.createElement('div');
  d.innerHTML='<span class="t">T+'+String(tick).padStart(3,'0')+'s</span>  <span class="k">'+kind.padEnd(18,' ').replace(/ /g,'&nbsp;')+'</span> '+target.padEnd(18,' ').replace(/ /g,'&nbsp;')+' <span class="i">'+detail+'</span>';
  const L=$('#log');L.prepend(d);while(L.children.length>40)L.lastChild.remove();
}
function step(){
  tick++;bk.push(gen());if(bk.length>C.w)bk.shift();
  let n=0,syn=0,udp=0;const src=new Map(),ss=new Map();
  for(const b of bk){n+=b.n;syn+=b.syn;udp+=b.udp;
    b.src.forEach((v,k)=>src.set(k,(src.get(k)||0)+v));b.ss.forEach((v,k)=>ss.set(k,(ss.get(k)||0)+v));}
  const pps=n/C.w,warm=tick>=C.w;
  src.forEach((v,k)=>{if(v/C.w>C.perIp)emit('HIGH_RATE_SOURCE',k,Math.round(v/C.w)+' pps (limit '+C.perIp+')')});
  ss.forEach((v,k)=>{if(v/C.w>C.syn)emit('SYN_FLOOD_SOURCE',k,Math.round(v/C.w)+' SYN/s (limit '+C.syn+')')});
  const atk=pps>=C.glob||(warm&&base!=null&&pps>=C.minPps&&pps>base*C.mult);
  if(atk){
    lastAtk=tick;
    emit('VOLUMETRIC_SPIKE','global',Math.round(pps)+' pps'+(base?' vs baseline '+Math.round(base):''));
    let top=0,topIp='';src.forEach((v,k)=>{if(v>top){top=v;topIp=k}});
    if(src.size>=C.minSrc&&top/n<.2)emit('DISTRIBUTED_FLOOD','global',src.size+' sources, busiest only '+Math.round(top/n*100)+'%');
    if(syn/n>.6)emit('SYN_FLOOD','global',Math.round(syn/n*100)+'% of packets are bare SYNs');
    if(udp/n>.7)emit('UDP_FLOOD','global',Math.round(udp/n*100)+'% UDP, top source '+topIp);
  }else if(warm)base=base==null?pps:.9*base+.1*pps;
  const s=tick-lastAtk<5?'ATTACK':tick-lastSrc<5?'SUSPICIOUS':'NORMAL';
  const st=$('#status');st.className='st '+s;st.textContent=s==='ATTACK'?'UNDER ATTACK':s;
  $('#pps').textContent=Math.round(pps);$('#srcs').textContent=src.size;
  $('#synr').textContent=Math.round(n?syn/n*100:0)+'%';
  $('#base').textContent=base==null?'learning…':Math.round(base)+' pps';
  hist.push({p:pps,b:base,a:s==='ATTACK'});if(hist.length>60)hist.shift();
  draw();
}
const cv=$('#chart'),cx=cv.getContext('2d');
function draw(){
  const dpr=window.devicePixelRatio||1,W=cv.clientWidth,H=cv.clientHeight;
  if(cv.width!==W*dpr){cv.width=W*dpr;cv.height=H*dpr}
  cx.setTransform(dpr,0,0,dpr,0,0);cx.clearRect(0,0,W,H);
  const ymax=Math.max(1800,...hist.map(h=>h.p))*1.1,pad=28;
  const X=i=>pad+i*(W-pad-10)/59,Y=v=>H-22-(v/ymax)*(H-40);
  cx.font='11px ui-monospace,monospace';cx.strokeStyle='#1b2733';cx.fillStyle='#7d8fa3';cx.lineWidth=1;
  [0,.5,1].forEach(f=>{const y=Y(ymax/1.1*f);cx.beginPath();cx.moveTo(pad,y);cx.lineTo(W-10,y);cx.stroke();cx.fillText(Math.round(ymax/1.1*f),0,y+4)});
  cx.setLineDash([5,4]);cx.strokeStyle='#ffb454';cx.beginPath();cx.moveTo(pad,Y(C.glob));cx.lineTo(W-10,Y(C.glob));cx.stroke();
  cx.fillStyle='#ffb454';cx.fillText('global limit '+C.glob,pad+6,Y(C.glob)-6);
  if(base!=null){cx.strokeStyle='#3ddc97';cx.beginPath();cx.moveTo(pad,Y(base));cx.lineTo(W-10,Y(base));cx.stroke();cx.fillStyle='#3ddc97';cx.fillText('baseline',W-62,Y(base)-6)}
  cx.setLineDash([]);cx.lineWidth=2;
  for(let i=1;i<hist.length;i++){cx.strokeStyle=hist[i].a?'#ff5d5d':'#4cc9f0';cx.beginPath();cx.moveTo(X(i-1),Y(hist[i-1].p));cx.lineTo(X(i),Y(hist[i].p));cx.stroke()}
}
$('#ctl').addEventListener('click',e=>{const m=e.target.dataset.m;if(!m)return;mode=m;
  document.querySelectorAll('#ctl button').forEach(b=>b.classList.toggle('on',b===e.target))});
new IntersectionObserver(e=>{running=e[0].isIntersecting}).observe($('#dash'));
window.addEventListener('resize',draw);
setInterval(()=>{if(running)step()},400);
step();
})();
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def common(f):
    opts = [
        click.option("-w", "--window", type=float, default=10.0, show_default=True,
                     help="Sliding window in seconds."),
        click.option("--per-ip-pps", type=float, default=100.0, show_default=True,
                     help="Alert when one source exceeds this many packets/s."),
        click.option("--syn-pps", type=float, default=50.0, show_default=True,
                     help="Alert when one source exceeds this many SYNs/s."),
        click.option("--global-pps", type=float, default=1000.0, show_default=True,
                     help="Hard limit on total packets/s."),
        click.option("--min-pps", type=float, default=100.0, show_default=True,
                     help="Minimum total pps before a baseline spike counts."),
        click.option("--baseline-mult", type=float, default=4.0, show_default=True,
                     help="Spike = pps above learned baseline x this."),
        click.option("--min-sources", type=int, default=50, show_default=True,
                     help="Distinct sources needed to call a flood distributed."),
        click.option("--cooldown", type=float, default=10.0, show_default=True,
                     help="Seconds between repeat alerts for the same (type, target)."),
        click.option("-W", "--whitelist", multiple=True, help="IP/CIDR to ignore (repeatable)."),
        click.option("--log", type=click.Path(dir_okay=False, writable=True),
                     help="Append alerts to this file as JSON lines."),
    ]
    for o in reversed(opts):
        f = o(f)
    return f


def split_cfg(kw: dict) -> tuple[Config, str | None]:
    log = kw.pop("log", None)
    fields = Config.__dataclass_fields__
    cfg = Config(**{k: (tuple(v) if k == "whitelist" else v) for k, v in kw.items() if k in fields})
    return cfg, log


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="ddos-detector",
                      message="%(prog)s %(version)s - by SOHAIB CHERGUI")
def cli():
    """Dual-layer sliding-window DDoS detector.

    Author: SOHAIB CHERGUI"""


@cli.command()
@click.option("-i", "--iface", default=None, help="Interface to sniff (default: scapy's default).")
@click.option("--bpf", default="ip or ip6", show_default=True, help="BPF capture filter.")
@click.option("--no-dashboard", is_flag=True, help="Print alerts only, no live dashboard.")
@common
def sniff(iface, bpf, no_dashboard, **kw):
    """Live detection on a network interface (run as root)."""
    from scapy.sendrecv import AsyncSniffer

    cfg, log = split_cfg(kw)
    det, sink = Detector(cfg), Sink(log, echo=no_dashboard)

    def on_pkt(pkt):
        ev = packet_to_event(pkt, time.time())
        if ev:
            sink.handle(det.process(ev))

    sniffer = AsyncSniffer(iface=iface, filter=bpf, prn=on_pkt, store=False)
    sniffer.start()
    time.sleep(0.5)
    if not getattr(sniffer, "running", False):
        raise click.ClickException(
            f"Sniffer failed to start ({getattr(sniffer, 'exception', None) or 'need root / CAP_NET_RAW?'})")

    title = f"DDoS detector by SOHAIB CHERGUI - {iface or 'default interface'}"
    try:
        if no_dashboard:
            console.print(f"Listening on {iface or 'default interface'} (Ctrl+C to stop)...")
            while True:
                time.sleep(1)
        else:
            with Live(render(det, sink, time.time(), title), console=console, refresh_per_second=4) as live:
                while True:
                    live.update(render(det, sink, time.time(), title))
                    time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if getattr(sniffer, "running", False):
            sniffer.stop()
        sink.close()
        print_summary(det, sink)


@cli.command()
@click.argument("file", type=click.Path(exists=True, dir_okay=False))
@common
def pcap(file, **kw):
    """Replay a .pcap/.pcapng file through the detector (uses packet timestamps)."""
    from scapy.utils import PcapReader

    cfg, log = split_cfg(kw)
    det, sink = Detector(cfg), Sink(log, echo=True)
    with PcapReader(file) as reader:
        for pkt in reader:
            ev = packet_to_event(pkt)
            if ev:
                sink.handle(det.process(ev))
    sink.close()
    print_summary(det, sink)


@cli.command()
@click.option("--scenario", type=click.Choice(["syn", "udp", "distributed", "none"]),
              default="distributed", show_default=True)
@click.option("--duration", type=float, default=40.0, show_default=True, help="Total run time (s).")
@click.option("--attack-start", type=float, default=15.0, show_default=True,
              help="Attack begins this many seconds in (baseline needs one window to warm up).")
@click.option("--attack-len", type=float, default=15.0, show_default=True)
@click.option("--no-dashboard", is_flag=True)
@common
def simulate(scenario, duration, attack_start, attack_len, no_dashboard, **kw):
    """Run against synthetic traffic - nothing is sent on the network."""
    cfg, log = split_cfg(kw)
    det, sink = Detector(cfg), Sink(log, echo=no_dashboard)
    rng, step, t0 = random.Random(), 0.1, time.time()
    title = f"DDoS detector by SOHAIB CHERGUI - simulation: {scenario}"

    def run(live=None):
        while (t := time.time() - t0) < duration:
            now = time.time()
            attacking = scenario != "none" and attack_start <= t < attack_start + attack_len
            for e in synth(scenario, attacking, step, rng, now):
                sink.handle(det.process(e))
            if live:
                live.update(render(det, sink, now, title))
            time.sleep(step)

    try:
        if no_dashboard:
            run()
        else:
            with Live(render(det, sink, time.time(), title), console=console, refresh_per_second=8) as live:
                run(live)
    except KeyboardInterrupt:
        pass
    finally:
        sink.close()
        print_summary(det, sink)


@cli.command()
@click.option("--out", type=click.Path(file_okay=False), default="site", show_default=True,
              help="Folder to write index.html (plus a copy of this script) into.")
@click.option("--serve", is_flag=True, help="Serve the page locally after writing it.")
@click.option("--port", type=int, default=8000, show_default=True)
def web(out, serve, port):
    """Export (and optionally serve) the portfolio page for this project."""
    import functools
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

    folder = Path(out)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "index.html").write_text(SITE_HTML, encoding="utf-8")
    shutil.copy(Path(__file__).resolve(), folder / "ddos_detector.py")
    console.print(f"[green]Wrote[/] {folder / 'index.html'} and {folder / 'ddos_detector.py'}")
    if serve:
        handler = functools.partial(SimpleHTTPRequestHandler, directory=str(folder))
        with ThreadingHTTPServer(("127.0.0.1", port), handler) as httpd:
            console.print(f"Serving on [cyan]http://127.0.0.1:{port}[/]  (Ctrl+C to stop)")
            try:
                httpd.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    cli()