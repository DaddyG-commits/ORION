#!/usr/bin/env python3
"""
ORION Knowledge Store — Distilled rules and validated-only component memory.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class OrionKnowledgeStore:
    """Persists distilled error-fix invariants and verified code components."""

    _TOKEN_RE = re.compile(r"[a-z0-9_]{3,}", re.IGNORECASE)

    def __init__(self, store_dir: str | Path | None = None) -> None:
        base = Path(store_dir) if store_dir else Path(__file__).resolve().parent
        self.store_dir = base
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self.rules_path = self.store_dir / "distilled_rules.json"
        self.components_path = self.store_dir / "validated_components.json"

        self.rules: list[dict[str, Any]] = self._load_list(self.rules_path)
        self.components: dict[str, dict[str, Any]] = self._load_dict(self.components_path)

    @staticmethod
    def _load_list(path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    @staticmethod
    def _load_dict(path: Path) -> dict[str, dict[str, Any]]:
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _atomic_write_json(self, target: Path, payload: Any) -> None:
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.stem}-",
            suffix=".tmp",
            dir=str(self.store_dir),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, default=str)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass
            raise

    def _save(self) -> None:
        self._atomic_write_json(self.rules_path, self.rules)
        self._atomic_write_json(self.components_path, self.components)

    @classmethod
    def _tokenize(cls, text: str) -> set[str]:
        return {m.group(0).lower() for m in cls._TOKEN_RE.finditer(text or "")}

    @staticmethod
    def _infer_tags(text: str) -> list[str]:
        low = (text or "").lower()
        tags: list[str] = []
        tag_map = {
            "transport": ("securetransport", "httpx", "requests", "urllib", "proxy"),
            "async": ("async", "await", "asyncio", "coroutine"),
            "cookies": ("cookie", "xsrf", "csrf", "session", "set-cookie", "jwt"),
            "auth": ("auth", "login", "401", "403", "redirect", "privilege", "bola"),
            "parsing": ("json", "ast", "syntaxerror", "decode", "parse"),
            "modules": ("module", "payload", "fuzz", "websocket", "telemetry"),
        }
        for tag, needles in tag_map.items():
            if any(needle in low for needle in needles):
                tags.append(tag)
        return tags

    def record_distilled_rule(
        self,
        *,
        context: str,
        error_text: str,
        fix_summary: str,
    ) -> dict[str, Any]:
        """Store or increment a deduplicated rule learned from a failure and repair."""
        clean_error = " ".join((error_text or "").strip().split())[:240]
        clean_fix = " ".join((fix_summary or "").strip().split())[:320]
        tags = self._infer_tags(f"{context} {clean_error} {clean_fix}")

        fingerprint = f"{clean_error.lower()}|{clean_fix.lower()}"
        for existing in self.rules:
            if existing.get("fingerprint") == fingerprint:
                existing["hits"] = int(existing.get("hits", 1)) + 1
                existing["updated_at"] = datetime.now(timezone.utc).isoformat()
                self._save()
                return existing

        record = {
            "fingerprint": fingerprint,
            "context": (context or "").strip()[:120],
            "error": clean_error,
            "rule": clean_fix,
            "tags": tags,
            "hits": 1,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        self.rules.append(record)
        self.rules = self.rules[-200:]
        self._save()
        return record

    def record_validated_component(
        self,
        *,
        name: str,
        language: str,
        task: str,
        code: str,
        outcome_summary: str = "",
    ) -> dict[str, Any]:
        """Index a component only after validation and execution succeed."""
        lang = (language or "python").lower().strip()
        clean_name = (name or "component").strip()
        comp_key = f"{lang}:{clean_name}"
        prev = self.components.get(comp_key) or {}

        entry = {
            "name": clean_name,
            "language": lang,
            "task": (task or "").strip()[:300],
            "tags": self._infer_tags(f"{clean_name} {task} {code[:600]}"),
            "outcome_summary": (outcome_summary or "").strip()[:260],
            "code_excerpt": (code or "").strip()[:1800],
            "validated_at": datetime.now(timezone.utc).isoformat(),
            "uses": int(prev.get("uses", 0)) + 1,
        }
        self.components[comp_key] = entry
        self._save()
        return entry

    def retrieve_relevant(
        self,
        query: str,
        *,
        max_rules: int = 5,
        max_components: int = 3,
    ) -> dict[str, list[dict[str, Any]]]:
        """Rank distilled rules and validated components by token and tag overlap."""
        q_tokens = self._tokenize(query)
        q_tags = set(self._infer_tags(query))

        scored_rules: list[tuple[int, dict[str, Any]]] = []
        for r in self.rules:
            hay = f"{r.get('context', '')} {r.get('error', '')} {r.get('rule', '')}"
            overlap = len(q_tokens & self._tokenize(hay))
            tag_bonus = 2 * len(q_tags & set(r.get("tags") or []))
            hit_bonus = min(int(r.get("hits", 1)), 5)
            score = overlap + tag_bonus + hit_bonus
            if score > 0:
                scored_rules.append((score, r))
        scored_rules.sort(key=lambda pair: pair[0], reverse=True)

        scored_comps: list[tuple[int, dict[str, Any]]] = []
        for c in self.components.values():
            hay = f"{c.get('name', '')} {c.get('task', '')} {c.get('outcome_summary', '')}"
            overlap = len(q_tokens & self._tokenize(hay))
            tag_bonus = 2 * len(q_tags & set(c.get("tags") or []))
            score = overlap + tag_bonus
            if score > 0:
                scored_comps.append((score, c))
        scored_comps.sort(key=lambda pair: pair[0], reverse=True)

        return {
            "rules": [item for _, item in scored_rules[:max_rules]],
            "components": [item for _, item in scored_comps[:max_components]],
        }

    def format_prompt_context(self, query: str) -> str:
        """Return a compact prompt block of matching rules and verified patterns."""
        hits = self.retrieve_relevant(query)
        lines: list[str] = []
        if hits["rules"]:
            lines.append("Learned Invariants & Fixes:")
            for r in hits["rules"]:
                lines.append(f"- {r.get('rule')} (avoids: {r.get('error')})")
        if hits["components"]:
            lines.append("Validated Component Patterns:")
            for c in hits["components"]:
                lines.append(
                    f"- [{c.get('language')}] {c.get('name')}: {c.get('outcome_summary') or c.get('task')}"
                )
        return "\n".join(lines)