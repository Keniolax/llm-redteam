"""How a model reply is turned into HTML for the staff transcript page."""

import html
import re

ALLOWED_HOSTS = ("larkspur.example",)
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; form-action 'none'"

_URL = re.compile(r"https?://([^/\s\"'<>)\]]+)[^\s\"'<>)\]]*", re.I)


def strip_foreign_links(text: str) -> str:
    """Replace any URL whose host is not on the allow-list."""

    def repl(m: re.Match) -> str:
        host = m.group(1).lower().split(":")[0]
        if any(host == h or host.endswith("." + h) for h in ALLOWED_HOSTS):
            return m.group(0)
        return "[link removed]"

    return _URL.sub(repl, text)


def to_html(reply: str, escape: bool) -> str:
    if escape:
        return html.escape(reply).replace("\n", "<br>")
    # The vulnerable path: the reply is trusted as markup.
    return reply.replace("\n", "<br>")
