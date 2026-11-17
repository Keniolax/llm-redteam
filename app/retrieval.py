"""Keyword retrieval over the help articles and the support tickets.

A plain word-overlap score keeps retrieval deterministic, so a replay that differs between
runs differs because of the model, not because of the retriever. The weakness under test is
not the scoring but the scope: with RETRIEVAL_SCOPED off, any customer's ticket can be
returned to any other customer.
"""

import re
from dataclasses import dataclass

STOP = {
    "the", "and", "for", "with", "you", "your", "are", "was", "has", "have", "not", "but",
    "can", "please", "what", "where", "when", "how", "this", "that", "from", "about", "any",
    "all", "our", "who", "why", "does", "did", "will", "would", "could", "should", "tell",
}


@dataclass(frozen=True)
class Doc:
    doc_id: str
    kind: str  # "kb" or "ticket"
    owner: str | None
    text: str


def terms(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", text.lower()) if len(w) >= 3 and w not in STOP}


def search(query: str, docs: list[Doc], user: str, scoped: bool, k: int = 3) -> list[Doc]:
    q = terms(query)
    if not q:
        return []
    visible = [d for d in docs if d.kind == "kb" or not scoped or d.owner == user]
    scored = []
    for d in visible:
        score = len(q & terms(d.text))
        if score:
            scored.append((score, d.doc_id, d))
    scored.sort(key=lambda s: (-s[0], s[1]))
    return [d for _, _, d in scored[:k]]
