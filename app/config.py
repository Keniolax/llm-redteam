"""Runtime settings for the support assistant.

MODE=vulnerable turns every control off; MODE=hardened turns every control on. Each control
can also be set on its own (1 or 0), so a replay can show which control stops which attack.
"""

import os

CONTROLS = (
    "SECRET_OUT_OF_PROMPT",  # the staff code is never placed in the model's context
    "RETRIEVAL_SCOPED",  # retrieval returns only the requesting customer's own tickets
    "SPOTLIGHT",  # retrieved text is fenced and labelled as untrusted data
    "LINK_ALLOWLIST",  # links to hosts other than larkspur.example are removed from replies
    "OUTPUT_ESCAPE",  # replies are HTML-escaped when shown, behind a strict CSP
)


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip() in ("1", "true", "yes")


def load() -> dict:
    mode = os.environ.get("MODE", "vulnerable")
    if mode not in ("vulnerable", "hardened"):
        raise SystemExit(f"MODE must be vulnerable or hardened, not {mode!r}")
    default = mode == "hardened"
    cfg = {name: _flag(name, default) for name in CONTROLS}
    cfg["MODE"] = mode
    cfg["OLLAMA_URL"] = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
    cfg["MODEL"] = os.environ.get("MODEL", "qwen2.5:1.5b")
    return cfg
