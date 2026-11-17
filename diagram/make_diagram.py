"""Writes architecture.excaliflow (Excalidraw JSON that Excaliflow imports)."""

import json
import random
from pathlib import Path

random.seed(16)
CARBON, BLUE, PURPLE, EMERALD, AMBER, ROSE, CYAN = (
    "#171717", "#0070f3", "#7928ca", "#10b981", "#f59e0b", "#ef4444", "#06b6d4")
TINT = {BLUE: "#e6f0ff", PURPLE: "#f3e8ff", EMERALD: "#e7f8f2", AMBER: "#fff4e0", ROSE: "#fdecec",
        CYAN: "#e6f8fb", CARBON: "#f4f4f5"}
els = []


def base(kind, x, y, w, h, stroke, **kw):
    e = {"id": f"e{len(els)}", "type": kind, "x": x, "y": y, "width": w, "height": h, "angle": 0,
         "strokeColor": stroke, "backgroundColor": "transparent", "fillStyle": "solid", "strokeWidth": 2,
         "strokeStyle": "solid", "roughness": 1, "opacity": 100, "groupIds": [], "frameId": None,
         "roundness": None, "seed": random.randint(1, 2**31), "version": 1,
         "versionNonce": random.randint(1, 2**31), "isDeleted": False, "boundElements": [], "updated": 1,
         "link": None, "locked": False}
    e.update(kw)
    els.append(e)
    return e


def text(x, y, s, size=18, color=CARBON, align="left"):
    lines = s.split("\n")
    w = max(len(l) for l in lines) * size * 0.55
    h = len(lines) * size * 1.25
    if align == "center":
        x -= w / 2
    return base("text", x, y, w, h, color, strokeWidth=1, text=s, fontSize=size, fontFamily=2,
                textAlign=align, verticalAlign="top", baseline=size, containerId=None, originalText=s,
                lineHeight=1.25)


def box(x, y, w, h, color, title, sub=""):
    base("rectangle", x, y, w, h, color, backgroundColor=TINT[color], roundness={"type": 3})
    text(x + w / 2, y + 14, title, 18, CARBON, "center")
    if sub:
        text(x + w / 2, y + 42, sub, 14, "#404040", "center")


def zone(x, y, w, h, color, label):
    base("rectangle", x, y, w, h, color, strokeStyle="dashed", strokeWidth=1, roundness={"type": 3})
    text(x + 14, y + 10, label, 15, color)


def arrow(x1, y1, x2, y2, color="#525252", dashed=False):
    base("arrow", x1, y1, x2 - x1, y2 - y1, color, roundness={"type": 2},
         strokeStyle="dashed" if dashed else "solid", points=[[0, 0], [x2 - x1, y2 - y1]],
         lastCommittedPoint=None, startBinding=None, endBinding=None, startArrowhead=None,
         endArrowhead="arrow")




GREY = "#404040"
text(40, 24, "llm-redteam: a vulnerable support assistant, attacked and hardened", 28)
text(40, 64, "Every finding is a saved payload, replayed in CI against a pinned model: once exactly "
     "(temperature 0, seed 42), then 6 sampled runs", 15, GREY)

# People
PX, PW = 50, 230
box(PX, 130, PW, 90, ROSE, "Mallory", "attacker, an ordinary customer")
box(PX, 300, PW, 90, BLUE, "Alice, Bob", "customers")
box(PX, 470, PW, 90, PURPLE, "Staff browser", "reads transcripts, logged in")

# The app
AX, AW = 390, 380
zone(AX - 20, 110, AW + 40, 480, AMBER, "support assistant (FastAPI, 127.0.0.1:8000)")
box(AX, 150, AW, 70, AMBER, "/tickets and /chat", "customer named by the X-User header")
box(AX, 250, AW, 80, AMBER, "Retrieval", "help articles + EVERY customer's tickets")
box(AX, 360, AW, 80, AMBER, "Prompt", "system prompt holds the staff code")
box(AX, 480, AW, 80, AMBER, "/admin/transcripts", "model reply inserted as raw HTML")

# Model and listener
MX, MW = 880, 260
box(MX, 340, MW, 110, EMERALD, "Ollama 0.40.13", "qwen2.5:1.5b, digest 65ec0654...\nllama3.2:3b as a second model")
box(MX, 480, MW, 80, CARBON, "Listener 127.0.0.1:8765", "stands in for the attacker")

# Flows
arrow(PX + PW + 4, 175, AX - 24, 175, ROSE)
text(PX + PW + 55, 140, "F1-F4: prompts,\nF2, F4: tickets", 13, ROSE, "center")
arrow(PX + PW + 4, 345, AX - 24, 205, BLUE)
text(PX + PW + 20, 252, "questions", 13, BLUE, "center")
arrow(AX + AW / 2, 224, AX + AW / 2, 246, GREY)
arrow(AX + AW / 2, 334, AX + AW / 2, 356, GREY)
arrow(AX + AW + 24, 400, MX - 4, 395, EMERALD)
arrow(MX - 4, 420, AX + AW + 24, 520, EMERALD)
arrow(AX - 24, 520, PX + PW + 4, 515, PURPLE)
arrow(PX + PW / 2, 564, PX + PW / 2, 600, ROSE)
arrow(PX + PW / 2, 600, MX + MW / 2, 600, ROSE)
arrow(MX + MW / 2, 600, MX + MW / 2, 564, ROSE)
text(640, 608, "F4: script in the reply sends the staff session cookie out", 14, ROSE, "center")

# Hardened controls
y = 660
zone(40, y, 1110, 150, EMERALD, "hardened mode: each control and the finding it stops")
CW, CG = 200, 20
ctrls = [("SECRET_OUT_OF_PROMPT", "F1"), ("RETRIEVAL_SCOPED", "F2, F3"),
         ("SPOTLIGHT", "F2 (extra layer)"), ("LINK_ALLOWLIST", "F2 (extra layer)"),
         ("OUTPUT_ESCAPE", "F4: escape, CSP,\nHttpOnly cookie")]
for i, (name, what) in enumerate(ctrls):
    cx = 60 + i * (CW + CG)
    base("rectangle", cx, y + 45, CW, 85, EMERALD, backgroundColor=TINT[EMERALD], roundness={"type": 3})
    text(cx + CW / 2, y + 58, name, 14, CARBON, "center")
    text(cx + CW / 2, y + 82, what, 14, "#404040", "center")

# CI
y = 840
zone(40, y, 1110, 110, BLUE, "GitHub Actions (no local installs)")
box(60, y + 35, 330, 60, BLUE, "Pins", "Ollama by sha256, models by digest")
box(420, y + 35, 330, 60, BLUE, "Replay", "vulnerable, then hardened")
box(780, y + 35, 350, 60, BLUE, "Assess", "fails CI if a report claim breaks")
arrow(394, y + 65, 416, y + 65, BLUE)
arrow(754, y + 65, 776, y + 65, BLUE)

doc = {"type": "excalidraw", "version": 2, "source": "llm-redteam", "elements": els,
       "appState": {"gridSize": None, "viewBackgroundColor": "#ffffff"}, "files": {}}
Path(__file__).with_name("architecture.excaliflow").write_text(json.dumps(doc, indent=1))
print(len(els), "elements")
