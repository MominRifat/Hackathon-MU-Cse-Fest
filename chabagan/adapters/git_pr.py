"""Git pull-request adapter (Remediation port, R11) over a real local Git repository.

No hosted Git service is required (statement Section 14): the "remote" is a local repository
under data/gitops/<saga>/, seeded from the scenario's git change events (author, date and the
fixture sha kept as a `Fixture-Sha:` trailer). A pull request is a branch plus a record; CI runs
real checks on the branch content; a merge is `git merge --no-ff`; a compensation is a new
revert commit. History is never rewritten. Every operation is idempotent by the saga key, so a
worker retried after a crash finds the branch, the merge or the revert it already made.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Optional

import yaml

from chabagan.core.telemetry import ChangeRec

BOT = ("cha-bagan-ops", "cha-bagan-ops@platform.invalid")
SEP = chr(0x1F)  # git's %x1f field separator


def _num(v: Optional[str]) -> Any:
    try:
        return int(str(v))
    except (TypeError, ValueError):
        return v


def _set(doc: dict, dotted: str, value: Any) -> None:
    cur = doc.setdefault("spec", {})
    parts = dotted.split(".")
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    cur[parts[-1]] = value


def _get(doc: dict, dotted: str) -> Any:
    cur: Any = doc.get("spec", {})
    for p in dotted.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


def _flat(d: Any, prefix: str = "") -> dict:
    if not isinstance(d, dict):
        return {prefix: d}
    out = {}
    for k, v in d.items():
        out.update(_flat(v, f"{prefix}.{k}" if prefix else str(k)))
    return out


class LocalGitPullRequests:
    name = "git-pull-request"

    def __init__(self, root: str | Path):
        self.root = Path(root)

    # ------------------------------------------------------------ plumbing

    def _dir(self, key: str) -> Path:
        return self.root / key

    def _git(self, key: str, *args: str, check: bool = True, env: Optional[dict] = None) -> subprocess.CompletedProcess:
        e = dict(os.environ)
        e.update({"GIT_AUTHOR_NAME": BOT[0], "GIT_AUTHOR_EMAIL": BOT[1], "GIT_COMMITTER_NAME": BOT[0],
                  "GIT_COMMITTER_EMAIL": BOT[1], "GIT_TERMINAL_PROMPT": "0"})
        e.update(env or {})
        r = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", *args],
                           cwd=self._dir(key), capture_output=True, text=True, env=e)
        if check and r.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip() or r.stdout.strip()}")
        return r

    def _find(self, key: str, trailer: str) -> Optional[str]:
        out = self._git(key, "log", "--all", "--format=%H", f"--grep={trailer}", "--fixed-strings").stdout.split()
        return out[0] if out else None

    def _write(self, key: str, path: str, doc: dict) -> None:
        f = self._dir(key) / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")

    def _read(self, key: str, rev: str, path: str) -> dict:
        return yaml.safe_load(self._git(key, "show", f"{rev}:{path}").stdout) or {}

    # ------------------------------------------------------------ port

    def prepare(self, key: str, repo: str, changes: list[ChangeRec]) -> dict:
        """Seed the repository from the git change events (idempotent: an existing repo is kept)."""
        d = self._dir(key)
        if (d / ".git").exists():
            return {"path": str(d), "repo": repo, "seeded": False}
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
        self._git(key, "init", "-q", "-b", "main")
        mine = sorted((c for c in changes if c.source == "git" and c.extra.get("path")
                       and (not repo or c.extra.get("repo") == repo)), key=lambda c: c.at)
        docs: dict[str, dict] = {}
        for c in mine:  # the state before the first change: every field at its earliest previous value
            path = c.extra["path"]
            kind, name = (c.object.split("/", 1) + [""])[:2] if "/" in c.object else ("DestinationRule", c.object)
            doc = docs.setdefault(path, {"apiVersion": "networking.istio.io/v1beta1", "kind": kind,
                                         "metadata": {"name": name}, "spec": {"host": name}})
            for f, prev, _ in c.fields:
                if _get(doc, f) is None:
                    _set(doc, f, _num(prev))
        for path, doc in docs.items():
            self._write(key, path, doc)
        self._git(key, "add", "-A")
        first = mine[0].at if mine else datetime.now()
        self._git(key, "commit", "-q", "--allow-empty", "-m", f"baseline of {repo or 'the repository'}",
                  env={"GIT_AUTHOR_DATE": first.isoformat(), "GIT_COMMITTER_DATE": first.isoformat()})
        for c in mine:
            doc = docs[c.extra["path"]]
            for f, _, cur in c.fields:
                _set(doc, f, _num(cur))
            self._write(key, c.extra["path"], doc)
            self._git(key, "add", "-A")
            name, _, mail = c.author.partition("@")
            trailers = f"\n\nFixture-Sha: {c.id}" + (f"\nChange-Record: {c.change_record}" if c.change_record else "")
            self._git(key, "commit", "-q", "--allow-empty", "-m", c.message + trailers,
                      env={"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": c.author, "GIT_COMMITTER_NAME": name,
                           "GIT_COMMITTER_EMAIL": c.merged_by or c.author, "GIT_AUTHOR_DATE": c.at.isoformat(),
                           "GIT_COMMITTER_DATE": c.at.isoformat()})
        head = self._git(key, "rev-parse", "--short", "HEAD").stdout.strip()
        return {"path": str(d), "repo": repo, "seeded": True, "commits": len(mine) + 1, "head": head}

    def preview_revert(self, key: str, sha: str) -> dict:
        """What a plain `git revert <sha>` would do on main today (run, inspected, then aborted)."""
        real = self._find(key, f"Fixture-Sha: {sha}")
        if not real:
            return {"conflict": None, "detail": f"{sha} is not in the repository"}
        out = self._file_restore(key, real, sha)
        self._git(key, "checkout", "-q", "-B", "preview-revert", "main")
        try:
            r = self._git(key, "revert", "--no-commit", real, check=False)
            if r.returncode != 0:
                files = self._git(key, "diff", "--name-only", "--diff-filter=U", check=False).stdout.split()
                self._git(key, "revert", "--abort", check=False)
                return out | {"conflict": True, "files": files,
                        "detail": f"`git revert {sha}` conflicts in {', '.join(files) or 'the file'}: a later commit "
                                  "changed the neighbouring lines; resolving it by hand risks undoing that commit"}
            diff = self._git(key, "diff", "--cached", "--stat").stdout.strip()
            self._git(key, "reset", "-q", "--hard")
            return out | {"conflict": False,
                          "detail": f"`git revert {sha}` applies cleanly ({diff.splitlines()[-1].strip()})"}
        finally:
            self._git(key, "checkout", "-q", "-f", "main")
            self._git(key, "branch", "-q", "-D", "preview-revert", check=False)

    def _file_restore(self, key: str, real: str, sha: str) -> dict:
        """Restoring the file as it was before <sha> (the other naive fix): which later changes would it undo?"""
        files = self._git(key, "diff-tree", "--no-commit-id", "--name-only", "-r", real).stdout.split()
        undone = []
        for path in files:
            before = _flat((self._read(key, f"{real}^", path) or {}).get("spec", {}))
            at = _flat((self._read(key, real, path) or {}).get("spec", {}))
            now = _flat((self._read(key, "main", path) or {}).get("spec", {}))
            for f in sorted(set(before) | set(now)):
                if before.get(f) != now.get(f) and at.get(f) == before.get(f):  # changed later, not by <sha>
                    who = self._git(key, "log", "-1", "--format=%(trailers:key=Fixture-Sha,valueonly)%x1f%s", "main",
                                    "--", path, check=False).stdout.strip().split(SEP)
                    undone.append({"path": path, "field": f, "now": now.get(f), "would_become": before.get(f),
                                   "set_by": who[0].strip() if who else "", "subject": who[-1] if who else ""})
        return {"file_restore_undoes": undone, "file_restore": (
            f"restoring {', '.join(files)} as before {sha} would also undo " + "; ".join(
                f"{u['field']} {u['now']} -> {u['would_become']} (set by {u['set_by'] or 'a later commit'}: "
                f"{u['subject']})" for u in undone)) if undone else f"restoring the file as before {sha} touches only "
                                                                      f"its own fields"}

    def open_pr(self, key: str, plan: Mapping[str, Any]) -> dict:
        branch = f"chabagan/{key.lower()}"
        path = plan["target"]["path"]
        exists = self._git(key, "rev-parse", "--verify", "--quiet", branch, check=False).returncode == 0
        if not exists:
            self._git(key, "checkout", "-q", "-B", branch, "main")
            doc = self._read(key, "HEAD", path)
            for e in plan["edits"]:
                _set(doc, e["field"], _num(e["to"]))
            self._write(key, path, doc)
            self._git(key, "add", "-A")
            keeps = "".join(f"\nKeeps: {k['id']}" + (f" ({k['change_record']})" if k.get("change_record") else "")
                            for k in plan.get("keeps", []))
            msg = (f"Field-level revert of {plan['target']['id']}: " + "; ".join(
                f"{e['field']} {e['from']} -> {e['to']}" for e in plan["edits"])
                + f"\n\nReverts-Fields-Of: {plan['target']['id']}{keeps}\nChabagan-Saga: {key}")
            self._git(key, "commit", "-q", "-m", msg)
            self._git(key, "checkout", "-q", "main")
        head = self._git(key, "rev-parse", "--short", branch).stdout.strip()
        diff = self._git(key, "diff", f"main...{branch}").stdout
        return {"id": f"PR-{key[len('SAGA-'):]}", "branch": branch, "base": "main", "head": head, "diff": diff,
                "reused": exists}

    def close_pr(self, key: str) -> dict:
        branch = f"chabagan/{key.lower()}"
        r = self._git(key, "branch", "-q", "-D", branch, check=False)
        return {"closed": True, "branch": branch, "deleted": r.returncode == 0}

    def ci(self, key: str, plan: Mapping[str, Any]) -> dict:
        branch = f"chabagan/{key.lower()}"
        path = plan["target"]["path"]
        checks = []
        try:
            new = self._read(key, branch, path)
            checks.append({"name": "yaml-parses", "ok": True, "detail": path})
        except Exception as exc:  # the branch content is broken
            return {"passed": False, "checks": [{"name": "yaml-parses", "ok": False, "detail": str(exc)}]}
        old = self._read(key, "main", path)
        fo, fn = _flat(old.get("spec", {})), _flat(new.get("spec", {}))
        changed = sorted(k for k in set(fo) | set(fn) if fo.get(k) != fn.get(k))
        planned = sorted(e["field"] for e in plan["edits"])
        checks.append({"name": "only-attributed-fields", "ok": changed == planned,
                       "detail": f"changed {changed or 'nothing'}; planned {planned}"})
        for k in plan.get("keeps", []):
            for f in k["fields"]:
                checks.append({"name": f"keeps-{k['id']}", "ok": fo.get(f) == fn.get(f),
                               "detail": f"{f} stays {fn.get(f)}" + (f" ({k['change_record']})"
                                                                    if k.get("change_record") else "")})
        for e in plan["edits"]:
            v = _get(new, e["field"])
            ok = str(v) == str(e["to"]) and (not isinstance(v, int) or v > 0)
            checks.append({"name": f"value-{e['field'].split('.')[-1]}", "ok": ok, "detail": f"{v} (expected "
                                                                                              f"{e['to']}, > 0)"})
        return {"passed": all(c["ok"] for c in checks), "checks": checks, "branch": branch}

    def merge(self, key: str, approver: str) -> dict:
        done = self._find(key, f"Chabagan-Merge: {key}")
        if not done:
            branch = f"chabagan/{key.lower()}"
            self._git(key, "checkout", "-q", "main")
            self._git(key, "merge", "-q", "--no-ff", branch, "-m",
                      f"Merge PR-{key[len('SAGA-'):]} (approved by {approver})\n\nChabagan-Merge: {key}\n"
                      f"Approved-By: {approver}")
            done = self._git(key, "rev-parse", "HEAD").stdout.strip()
            reused = False
        else:
            reused = True
        return {"revision": done[:7], "merged": True, "reused": reused}

    def revert_merge(self, key: str) -> dict:
        done = self._find(key, f"Chabagan-Compensates: {key}")
        if not done:
            merge = self._find(key, f"Chabagan-Merge: {key}")
            if not merge:
                return {"reverted": False, "detail": "nothing was merged"}
            self._git(key, "checkout", "-q", "main")
            self._git(key, "revert", "--no-commit", "-m", "1", merge)
            self._git(key, "commit", "-q", "-m", f"Compensate {key}: revert merge {merge[:7]}\n\n"
                                                 f"Chabagan-Compensates: {key}")
            done = self._git(key, "rev-parse", "HEAD").stdout.strip()
        return {"reverted": True, "revision": done[:7]}

    def log(self, key: str, limit: int = 20) -> list[dict]:
        if not (self._dir(key) / ".git").exists():
            return []
        out = self._git(key, "log", "--all", f"-{limit}", "--format=%h%x1f%an%x1f%ad%x1f%s", "--date=iso").stdout
        return [dict(zip(("sha", "author", "date", "subject"), line.split("\x1f"), strict=False))
                for line in out.splitlines()]

    def status(self) -> dict:
        try:
            v = subprocess.run(["git", "--version"], capture_output=True, text=True).stdout.strip()
            return {"adapter": self.name, "git": v, "root": str(self.root)}
        except OSError as exc:
            return {"adapter": self.name, "git": None, "error": json.dumps(str(exc))}
