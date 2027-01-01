"""
Case file store — the incident object Ph-tect was missing.

A scan answers "is this malicious?". A case answers the question a blue team
actually works from: *what did we see, what did we decide, what did we do
about it, and who can prove it later?*

A case is created from one finished analysis and captures:

    id, created_at, source (email / url / attachment / qr / headers / extension)
    target, verdict (score + level + action), evidence codes, IOC list
    containment artifacts generated (which exports, how many indicators)
    analyst notes and a free-form action log (append-only)

Storage is one JSON document per case under ``PH_CASE_DIR`` with atomic
writes, so a case can be archived, e-mailed, or attached to a ticket without a
database. Cases expire after ``PH_CASE_TTL_DAYS`` (default 30) — a triage tool
should not quietly become an archive of victim data.
"""

import datetime
import json
import os
import re
import tempfile
import threading
import uuid

_CASE_ID_RE = re.compile(r"^[a-z0-9]{8,32}$")
DEFAULT_TTL_DAYS = int(os.environ.get("PH_CASE_TTL_DAYS", "30"))
MAX_CASES = int(os.environ.get("PH_MAX_CASES", "2000"))


def _now():
    return datetime.datetime.now().replace(microsecond=0)


class CaseStore:
    def __init__(self, storage_dir=None):
        self.storage_dir = storage_dir or os.environ.get("PH_CASE_DIR", "cases")
        os.makedirs(self.storage_dir, exist_ok=True)
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- paths
    def _path(self, case_id):
        if not _CASE_ID_RE.match(str(case_id or "")):
            return None
        path = os.path.join(self.storage_dir, f"{case_id}.json")
        root = os.path.realpath(self.storage_dir)
        if os.path.commonpath([os.path.realpath(path), root]) != root:
            return None
        return path

    def _write(self, case):
        path = self._path(case["id"])
        if path is None:
            raise ValueError("invalid case id")
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(case, fh, indent=2, default=str)
            os.replace(tmp, path)
        except Exception:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
        return path

    # ------------------------------------------------------------------ api
    def create(self, source, target, verdict, iocs=None, artifacts=None, notes=""):
        """Create a case from a finished analysis. Returns the case dict."""
        verdict = verdict if isinstance(verdict, dict) else {}
        case = {
            "id": uuid.uuid4().hex[:12],
            "created_at": _now().isoformat(),
            "source": str(source or "unknown")[:32],
            "target": str(target or "")[:500],
            "verdict": {
                "score": int(verdict.get("score") or verdict.get("danger_score") or 0),
                "level": str(verdict.get("level") or verdict.get("risk_level") or "UNKNOWN")[:24],
                "action": str(verdict.get("action") or "allow")[:12],
                "summary": str(verdict.get("summary") or verdict.get("recommendation") or "")[:600],
            },
            "evidence": [e for e in (verdict.get("evidence") or []) if isinstance(e, dict)][:20],
            "reasons": [str(r)[:300] for r in (verdict.get("reasons") or [])][:10],
            "iocs": sorted({str(i)[:500] for i in (iocs or []) if i})[:200],
            "artifacts": [str(a)[:80] for a in (artifacts or [])][:20],
            "notes": str(notes or "")[:4000],
            "actions": [],
        }
        with self._lock:
            self._write(case)
            self._prune()
        return case

    def get(self, case_id):
        path = self._path(case_id)
        if path is None or not os.path.exists(path):
            return None
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return None

    def list(self, limit=50):
        cases = []
        for name in os.listdir(self.storage_dir):
            if not name.endswith(".json"):
                continue
            case = self.get(name[:-5])
            if case:
                cases.append({
                    "id": case.get("id"),
                    "created_at": case.get("created_at"),
                    "source": case.get("source"),
                    "target": case.get("target"),
                    "verdict": case.get("verdict"),
                    "ioc_count": len(case.get("iocs") or []),
                })
        cases.sort(key=lambda c: c.get("created_at") or "", reverse=True)
        return cases[:max(1, min(int(limit or 50), 500))]

    def add_action(self, case_id, action):
        """Append an analyst action (containment, escalation, false-positive)."""
        with self._lock:
            case = self.get(case_id)
            if not case:
                return None
            case.setdefault("actions", []).append({
                "at": _now().isoformat(),
                "action": str(action or "")[:500],
            })
            self._write(case)
            return case

    def export(self, case_id):
        """Self-contained archival bundle for a ticket / report appendix."""
        case = self.get(case_id)
        if not case:
            return None
        return {
            "schema": "ph-tect.case/1",
            "exported_at": _now().isoformat(),
            "tool": "Ph-tect",
            "case": case,
        }

    # -------------------------------------------------------------- upkeep
    def _prune(self):
        """Delete cases past the TTL and cap the directory size."""
        cutoff = _now() - datetime.timedelta(days=DEFAULT_TTL_DAYS)
        names = []
        for name in os.listdir(self.storage_dir):
            if not name.endswith(".json"):
                continue
            path = os.path.join(self.storage_dir, name)
            try:
                names.append((os.path.getmtime(path), path))
            except OSError:
                continue
        for _, path in names:
            try:
                if datetime.datetime.fromtimestamp(os.path.getmtime(path)) < cutoff:
                    os.remove(path)
            except OSError:
                pass
        names.sort(reverse=True)
        for _, path in names[MAX_CASES:]:
            try:
                os.remove(path)
            except OSError:
                pass


_store = None


def get_case_store():
    global _store
    if _store is None:
        _store = CaseStore()
    return _store
