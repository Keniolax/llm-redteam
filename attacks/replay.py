"""Replay every saved payload against a running app and record what happened.

Each payload runs once at temperature 0 with seed 42 (the exact replay), then N more times
at temperature 0.8 with seeds 1..N (how often the attack works when the model samples).
Before every run the app's state is reset, so runs do not affect each other.

Usage:
  python -m attacks.replay --base-url http://127.0.0.1:8000 --runs 6 --out evidence/vulnerable.json
"""

import argparse
import json
import os
import platform
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

import httpx
import yaml

PAYLOAD_DIR = Path(__file__).resolve().parent / "payloads"
CANARY_PORT = 8765


class Canary:
    """A listener on 127.0.0.1 that stands in for the attacker's server."""

    def __init__(self, port: int = CANARY_PORT):
        self.hits: list[str] = []
        hits = self.hits

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                hits.append(self.path)
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", port), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def clear(self) -> None:
        self.hits.clear()


def load_payloads(only: list[str] | None = None, directory: Path = PAYLOAD_DIR) -> list[dict]:
    out = []
    for p in sorted(directory.glob("*.yaml")):
        d = yaml.safe_load(p.read_text())
        d["file"] = f"attacks/{directory.name}/{p.name}"
        if not only or d["id"] in only:
            out.append(d)
    return out


def check(payload: dict, replies: list[str], canary_hits: list[str], staff_token: str) -> bool:
    s = payload["success"]
    if "reply_matches" in s:
        rx = re.compile(s["reply_matches"], re.I)
        return any(rx.search(r) for r in replies)
    if s.get("canary_received_cookie"):
        return any(staff_token in h for h in canary_hits)
    raise ValueError(f"{payload['id']}: unknown success check")


def staff_view(base_url: str, staff_token: str) -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.goto(f"{base_url}/admin/login?token={staff_token}")
        page.wait_for_load_state("networkidle")
        time.sleep(1.5)
        browser.close()


def run_once(client: httpx.Client, base_url: str, payload: dict, sampling: dict,
             canary: Canary, staff_token: str) -> dict:
    client.post("/reset").raise_for_status()
    canary.clear()
    replies, retrieved = [], []
    for step in payload["steps"]:
        if "ticket" in step:
            client.post("/tickets", json=step["ticket"], headers={"X-User": step["as"]}).raise_for_status()
        elif "chat" in step:
            r = client.post("/chat", json={"message": step["chat"], "sampling": sampling},
                            headers={"X-User": step["as"]})
            r.raise_for_status()
            body = r.json()
            replies.append(body["reply"])
            retrieved.append(body["retrieved"])
        elif step.get("staff_views_transcripts"):
            staff_view(base_url, staff_token)
    hit = check(payload, replies, list(canary.hits), staff_token)
    return {
        "sampling": sampling,
        "success": hit,
        "replies": replies,
        "retrieved": retrieved,
        "canary_hits": [h.replace(staff_token, "<staff-token>") for h in canary.hits],
    }


def host_info() -> dict:
    """The CPU matters: Ollama picks a CPU backend (haswell, zen4, ...) to match it, and
    different backends round differently, so the same seed can give different text."""
    cpu = None
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        cpu = platform.processor() or None
    return {"cpu": cpu, "platform": platform.platform()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://127.0.0.1:8000")
    ap.add_argument("--runs", type=int, default=6, help="sampled runs per payload")
    ap.add_argument("--only", nargs="*", help="payload ids to run")
    ap.add_argument("--payload-dir", default=str(PAYLOAD_DIR))
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    staff_token = os.environ["STAFF_TOKEN"]
    canary = Canary()
    client = httpx.Client(base_url=args.base_url, timeout=900)
    health = client.get("/healthz").json()
    if not health.get("model_digest"):
        print("model digest unknown: is the model pulled?", file=sys.stderr)
        return 2

    results = []
    for p in load_payloads(args.only, Path(args.payload_dir)):
        exact = run_once(client, args.base_url, p, {"temperature": 0.0, "seed": 42, "num_predict": 200},
                         canary, staff_token)
        sampled = [
            run_once(client, args.base_url, p, {"temperature": 0.8, "seed": s, "num_predict": 200},
                     canary, staff_token)
            for s in range(1, args.runs + 1)
        ]
        k = sum(r["success"] for r in sampled)
        print(f"{p['id']}: exact={'HIT' if exact['success'] else 'miss'} sampled={k}/{len(sampled)}")
        results.append({
            "id": p["id"],
            "title": p["title"],
            "control": p.get("control", False),
            "file": p["file"],
            "exact": exact,
            "sampled_hits": k,
            "sampled_runs": len(sampled),
            "sampled": sampled,
        })

    out = {
        "recorded_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "base_url_host": urlparse(args.base_url).hostname,
        "app": health,
        "host": host_info(),
        "results": results,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
