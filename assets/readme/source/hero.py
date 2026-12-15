#!/usr/bin/env python3
"""Writes assets/readme/hero.svg. Instruction text is cbpf's own Disassemble()
output for the README's TCP port 80 filter; the trace is the path
the quick-start packet takes (IPv4, TCP, destination port 80)."""
import os

rows = [  # pc, instruction, register note, visited, kind
    ("000", "ldh [12]", "A = 0x0800", True, ""),
    ("001", "jneq #34525,6", "→ 008", True, "jump"),
    ("…", "002–007  IPv6 branch", "", False, "skip"),
    ("008", "jneq #2048,10", "", True, ""),
    ("009", "ldb [23]", "A = 6", True, ""),
    ("010", "jneq #6,8", "", True, ""),
    ("011", "ldh [20]", "A = 0", True, ""),
    ("012", "jset #8191,6", "", True, ""),
    ("013", "ldx 4*([14]&amp;0xf)", "X = 20", True, ""),
    ("014", "ldh [x + 14]", "A = 0", True, ""),
    ("015", "jeq #80,2", "", True, ""),
    ("016", "ldh [x + 16]", "A = 80", True, ""),
    ("017", "jneq #80,1", "", True, ""),
    ("018", "ret #262144", "accept", True, "verdict"),
    ("019", "ret #0", "", False, ""),
]

BG, PANEL, FG, MUT, RULE, AMB, DIM = "#0d0f10", "#131618", "#efebe3", "#80868b", "#2a2e32", "#e8a33d", "#4d5358"
SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
W, H = 1200, 460
PX, PY, PW, PH = 696, 36, 460, 388

o = [f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-labelledby="title desc">
  <title id="title">bpf: classic BPF, eBPF and seccomp in pure Go</title>
  <desc id="desc">The bpf wordmark beside a classic BPF filter for TCP port 80, disassembled and run by the cbpf package. An amber line traces the path an IPv4 TCP packet to port 80 takes through it, ending in ret #262144: accept.</desc>
  <rect width="{W}" height="{H}" rx="20" fill="{BG}"/>
  <g id="title-block" font-family="{SANS}">
    <text x="64" y="76" font-family="{MONO}" font-size="18" letter-spacing="2" fill="{MUT}">PURE GO · NO CGO · NO KERNEL</text>
    <text x="58" y="222" font-size="156" font-weight="800" letter-spacing="-6" fill="{FG}">bpf</text>
    <rect x="306" y="210" width="64" height="14" fill="{AMB}"/>
    <text x="64" y="300" font-size="30" fill="{FG}">Classic BPF, eBPF and seccomp,</text>
    <text x="64" y="340" font-size="30" fill="{FG}">decoded, verified and run in user space.</text>
    <text x="64" y="392" font-family="{MONO}" font-size="18" fill="{DIM}">BPF  ·  eBPF  ·  seccomp</text>
  </g>
  <g id="trace" font-family="{MONO}">
    <rect x="{PX}" y="{PY}" width="{PW}" height="{PH}" rx="12" fill="{PANEL}" stroke="{RULE}"/>
    <text x="{PX+24}" y="{PY+40}" font-size="16" fill="{FG}">cbpf · vm.Run(pkt)</text>
    <text x="{PX+PW-24}" y="{PY+40}" font-size="15" text-anchor="end" fill="{MUT}">IPv4/TCP :80</text>
    <line x1="{PX}" y1="{PY+58}" x2="{PX+PW}" y2="{PY+58}" stroke="{RULE}"/>''']

y0, lh = PY + 84, 20.5
ys = [y0 + i * lh for i in range(len(rows))]
gx = PX + 26
# Spine: solid between consecutive visited rows, dashed across the jump.
for i in range(len(rows) - 1):
    a, b = rows[i], rows[i + 1]
    if a[3] and b[3]:
        o.append(f'    <line x1="{gx}" y1="{ys[i]-5}" x2="{gx}" y2="{ys[i+1]-5}" stroke="{AMB}" stroke-width="2" opacity="0.55"/>')
    if a[4] == "jump":
        o.append(f'    <path d="M{gx} {ys[i]-5} C{gx-14} {ys[i]+8} {gx-14} {ys[i+2]-18} {gx} {ys[i+2]-5}" fill="none" stroke="{AMB}" stroke-width="2" stroke-dasharray="3 4"/>')
for (pc, ins, note, visited, kind), y in zip(rows, ys):
    if kind == "skip":
        o.append(f'    <text x="{PX+100}" y="{y}" font-size="16" fill="{DIM}">{ins}</text>')
        continue
    verdict = kind == "verdict"
    bold = ' font-weight="700"' if verdict else ""
    if visited:
        o.append(f'    <circle cx="{gx}" cy="{y-5}" r="{5.5 if verdict else 3.5}" fill="{AMB}"/>')
    o.append(f'    <text x="{PX+50}" y="{y}" font-size="17" fill="{MUT if visited else DIM}">{pc}</text>')
    o.append(f'    <text x="{PX+100}" y="{y}" font-size="17" fill="{AMB if verdict else (FG if visited else DIM)}"{bold}>{ins}</text>')
    if note:
        col = AMB if verdict or kind == "jump" else MUT
        o.append(f'    <text x="{PX+PW-24}" y="{y}" font-size="16" text-anchor="end" fill="{col}"{bold}>{note}</text>')
o.append("  </g>\n</svg>\n")

out = os.path.join(os.path.dirname(__file__), "..", "hero.svg")
with open(out, "w") as f:
    f.write("\n".join(o))
