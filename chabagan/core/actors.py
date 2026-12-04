"""Who made a change (R10): author, merger, bot and service account kept apart.

A commit authored by renovate[bot] and merged by a person is that person's decision; a
squash merge has an author and a different merger; an unsigned commit from "dev@laptop.local"
has no verified identity; a Kubernetes service account or a GitOps controller is automation.
The safety chain (human-recency guard) needs the accountable human, not just the author field.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from chabagan.core.telemetry import ChangeRec

DEFAULT_BOT_PATTERNS = (r"\[bot\]", r"bot@", r"-bot\b", r"^ci@", r"ci-bot", r"^renovate", r"^dependabot")
CONTROLLERS = ("auto-sync", "self-heal", "argocd", "flux", "kustomize-controller")


@dataclass(frozen=True)
class Actor:
    name: str
    kind: str  # human | bot | service_account | controller | unverified | none
    note: str = ""

    def record(self) -> dict:
        return {"name": self.name, "kind": self.kind, **({"note": self.note} if self.note else {})}


def classify(name: str, bot_patterns: tuple[str, ...] = DEFAULT_BOT_PATTERNS, signed: Optional[bool] = None) -> Actor:
    n = (name or "").strip()
    low = n.lower()
    if not n:
        return Actor("", "none")
    if low.startswith("system:serviceaccount:"):
        return Actor(n, "service_account", "Kubernetes service account (automation)")
    if low in CONTROLLERS:
        return Actor(n, "controller", "GitOps controller")
    if any(re.search(p, low) for p in bot_patterns):
        return Actor(n, "bot", "automation account")
    if low in ("unknown", "") or "unknown" in low or low.endswith(".local>") or low.endswith(".local"):
        return Actor(n, "unverified", "no verified identity" + ("; unsigned commit" if signed is False else ""))
    if "@" in n or re.fullmatch(r"[a-z][a-z0-9._-]+", low):
        return Actor(n, "human", "" if signed is not False else "unsigned commit")
    return Actor(n, "human" if " " not in n else "unverified")


def authorship(change: ChangeRec, bot_patterns: tuple[str, ...] = DEFAULT_BOT_PATTERNS) -> dict:
    """Author, merger and the accountable principal of one change."""
    author = classify(change.author, bot_patterns, change.signed)
    merger = classify(change.merged_by, bot_patterns) if change.merged_by else Actor("", "none")
    if change.source == "k8s_audit":
        via = str(change.extra.get("user_agent", ""))
        note = f"direct API write ({via})" if via else "direct API write"
        if change.source == "k8s_audit" and "no git commit" in str(change.extra.get("note", "")).lower():
            note += "; no Git commit"
        return {"author": author.record(), "merger": merger.record(), "principal": author.record(),
                "human": author.kind == "human", "note": note}
    if author.kind in ("bot", "service_account", "controller") and merger.kind == "human":
        principal, note = merger, f"authored by {author.kind} {author.name}; merged (decided) by {merger.name}"
    elif merger.kind == "human" and author.kind == "human" and merger.name != author.name:
        principal = author
        note = f"authored by {author.name}, merged by {merger.name}" + (
            " (squash merge)" if change.extra.get("squash") else "")
    else:
        principal, note = author, ""
    if author.kind == "unverified":
        note = (note + "; " if note else "") + "identity not verified"
    return {"author": author.record(), "merger": merger.record(), "principal": principal.record(),
            "human": principal.kind == "human", "note": note}
