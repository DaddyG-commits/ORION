#!/usr/bin/env python3
"""
ORION Intelligent Knowledge Store
=================================

An adaptive, persistent experience-learning engine.

Features:
- Weighted relevance ranking with inverse document frequency.
- Tag, keyword, and phrase matching.
- Success/failure-based reinforcement.
- Adaptive rule confidence.
- Validated component memory with bounded LRU/oldest eviction.
- Line-indexed project source chunk/symbol memory support.
- Recency-aware retrieval.
- Duplicate detection.
- Feedback-driven learning.
- Thread-safe persistence.
- Atomic JSON writes with fsync + os.replace.
- Versioned storage with legacy migration.
- Compact AI prompt-context generation.

Python 3.10+
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import tempfile
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_TOKEN_RE = re.compile(r"[a-z0-9_]{2,}", re.IGNORECASE)


class OrionKnowledgeStore:
    """
    Persistent adaptive knowledge engine.

    ORION learns from:
      1. Errors encountered.
      2. Repairs that resolve those errors.
      3. Components that pass validation.
      4. Feedback about retrieved knowledge.
      5. Line-indexed project source snapshots (optional).

    The caller is responsible for determining whether a
    component actually passed validation.
    """

    VERSION = 2
    MAX_RULES = 1000
    MAX_COMPONENTS = 500
    MAX_SOURCE_CHUNKS = 2000
    MAX_CODE_EXCERPT = 4000

    TOKEN_RE = _TOKEN_RE

    STOPWORDS = {
        "the", "and", "for", "with", "this", "that",
        "from", "into", "when", "where", "what",
        "how", "why", "are", "was", "were", "has",
        "have", "had", "its", "not", "but", "then",
        "than", "you", "your", "our", "can", "will",
        "should", "could", "would", "does", "did",
        "use", "using", "used", "also", "all",
    }

    TAG_MAP = {
        "transport": (
            "http", "https", "requests", "httpx",
            "urllib", "proxy", "ssl", "tls",
        ),
        "async": (
            "async", "await", "asyncio", "coroutine",
        ),
        "cookies": (
            "cookie", "xsrf", "csrf", "session",
            "set-cookie", "jwt",
        ),
        "auth": (
            "auth", "login", "401", "403",
            "redirect", "privilege", "permission",
        ),
        "parsing": (
            "json", "ast", "syntaxerror",
            "decode", "parse", "serialization",
        ),
        "modules": (
            "module", "package", "import",
            "websocket", "telemetry",
        ),
        "database": (
            "database", "sqlite", "postgres",
            "query", "transaction", "sql",
        ),
        "security": (
            "security", "validation", "sanitize",
            "injection", "encryption",
        ),
        "performance": (
            "performance", "memory", "cache",
            "optimization", "latency",
        ),
        "testing": (
            "test", "pytest", "unittest",
            "assert", "mock", "validation",
        ),
        "files": (
            "file", "filesystem", "path",
            "directory", "permission",
        ),
    }

    _TAG_TOKEN_MAP: dict[str, set[str]] = {
        tag: {
            token
            for kw in keywords
            for token in _TOKEN_RE.findall(kw.lower())
        }
        for tag, keywords in TAG_MAP.items()
    }

    def __init__(self, store_dir: str | Path | None = None) -> None:
        self.lock = threading.RLock()

        base = Path(store_dir) if store_dir else Path(__file__).resolve().parent
        self.store_dir = base
        self.store_dir.mkdir(parents=True, exist_ok=True)

        self.rules_path = self.store_dir / "distilled_rules.json"
        self.components_path = self.store_dir / "validated_components.json"
        self.source_chunks_path = self.store_dir / "project_source_chunks.json"

        self.rules = self._load_rules(self.rules_path)
        self.components = self._load_components(self.components_path)
        self.source_chunks = self._load_source_chunks(self.source_chunks_path)

        self._migrate()

    # --------------------------------------------------
    # TIME AND NORMALIZATION
    # --------------------------------------------------

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _timestamp(value: Any) -> datetime:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except (ValueError, TypeError):
            return datetime.now(timezone.utc)

    @classmethod
    def _normalize(cls, text: str) -> str:
        return " ".join(str(text or "").lower().split())

    @classmethod
    def _tokenize(cls, text: str) -> list[str]:
        return [
            token
            for token in cls.TOKEN_RE.findall(cls._normalize(text))
            if token not in cls.STOPWORDS
        ]

    @classmethod
    def _infer_tags(cls, text: str) -> list[str]:
        low = cls._normalize(text)
        tokens = set(cls.TOKEN_RE.findall(low))
        matched: list[str] = []

        for tag, keywords in cls.TAG_MAP.items():
            tag_tokens = cls._TAG_TOKEN_MAP.get(tag, set())
            if tokens & tag_tokens or any(
                "-" in kw and kw in low for kw in keywords
            ):
                matched.append(tag)

        return matched

    @staticmethod
    def _fingerprint(*parts: str) -> str:
        content = "|".join(OrionKnowledgeStore._normalize(p) for p in parts)
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    # --------------------------------------------------
    # STORAGE
    # --------------------------------------------------

    @staticmethod
    def _load_rules(path: Path) -> list[dict[str, Any]]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data = data.get("rules", [])
            if isinstance(data, list):
                return [item for item in data if isinstance(item, dict)]
        except (OSError, json.JSONDecodeError):
            pass
        return []

    @staticmethod
    def _load_components(path: Path) -> dict[str, dict[str, Any]]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if (
                isinstance(data, dict)
                and "components" in data
                and isinstance(data["components"], dict)
            ):
                data = data["components"]
            if isinstance(data, dict):
                return {
                    str(key): value
                    for key, value in data.items()
                    if isinstance(value, dict)
                }
        except (OSError, json.JSONDecodeError):
            pass
        return {}

    @staticmethod
    def _load_source_chunks(path: Path) -> dict[str, dict[str, Any]]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if (
                isinstance(data, dict)
                and "chunks" in data
                and isinstance(data["chunks"], dict)
            ):
                data = data["chunks"]
            if isinstance(data, dict):
                return {
                    str(key): value
                    for key, value in data.items()
                    if isinstance(value, dict)
                }
        except (OSError, json.JSONDecodeError):
            pass
        return {}

    def _atomic_write(self, target: Path, payload: Any) -> None:
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.stem}-",
            suffix=".tmp",
            dir=str(self.store_dir),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, ensure_ascii=False)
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

    def _evict_components_if_needed(self) -> None:
        max_allowed = max(0, int(self.MAX_COMPONENTS))
        if len(self.components) <= max_allowed:
            return
        if max_allowed == 0:
            self.components.clear()
            return

        ranked_keys = sorted(
            self.components.keys(),
            key=lambda k: (
                int(self.components[k].get("uses", 0)),
                self._timestamp(
                    self.components[k].get("validated_at")
                    or self.components[k].get("updated_at")
                    or self.components[k].get("created_at")
                ).timestamp(),
            ),
        )
        overflow = len(self.components) - max_allowed
        for key in ranked_keys[:overflow]:
            self.components.pop(key, None)

    def _evict_source_chunks_if_needed(self) -> None:
        max_allowed = max(0, int(self.MAX_SOURCE_CHUNKS))
        if len(self.source_chunks) <= max_allowed:
            return
        if max_allowed == 0:
            self.source_chunks.clear()
            return

        ranked_keys = sorted(
            self.source_chunks.keys(),
            key=lambda k: self._timestamp(
                self.source_chunks[k].get("indexed_at")
            ).timestamp(),
        )
        overflow = len(self.source_chunks) - max_allowed
        for key in ranked_keys[:overflow]:
            self.source_chunks.pop(key, None)

    def _save(self) -> None:
        with self.lock:
            self.rules = self.rules[-max(0, int(self.MAX_RULES)):]
            self._evict_components_if_needed()
            self._evict_source_chunks_if_needed()

            self._atomic_write(
                self.rules_path,
                {"version": self.VERSION, "rules": self.rules},
            )
            self._atomic_write(
                self.components_path,
                {"version": self.VERSION, "components": self.components},
            )
            if self.source_chunks or self.source_chunks_path.exists():
                self._atomic_write(
                    self.source_chunks_path,
                    {"version": self.VERSION, "chunks": self.source_chunks},
                )

    def _migrate(self) -> None:
        """Accept both legacy list/dict files and versioned v2 files."""
        with self.lock:
            if isinstance(self.rules, dict):
                self.rules = list(self.rules.get("rules", []))
            if isinstance(self.components, dict) and "components" in self.components:
                nested = self.components.get("components")
                if isinstance(nested, dict):
                    self.components = nested
            if isinstance(self.source_chunks, dict) and "chunks" in self.source_chunks:
                nested_chunks = self.source_chunks.get("chunks")
                if isinstance(nested_chunks, dict):
                    self.source_chunks = nested_chunks

            for rule in self.rules:
                rule.setdefault("hits", 1)
                rule.setdefault("successes", 0)
                rule.setdefault("failures", 0)
                rule.setdefault("tags", [])
                rule.setdefault("feedback", 0)

            for component in self.components.values():
                component.setdefault("uses", 1)
                component.setdefault("successes", 0)
                component.setdefault("failures", 0)
                component.setdefault("tags", [])

    # --------------------------------------------------
    # LEARNING: DISTILLED RULES
    # --------------------------------------------------

    def record_distilled_rule(
        self,
        *,
        context: str,
        error_text: str,
        fix_summary: str,
    ) -> dict[str, Any]:
        error = self._normalize(error_text)[:500]
        fix = self._normalize(fix_summary)[:600]
        context = str(context or "").strip()[:300]

        if not error or not fix:
            raise ValueError("Both error_text and fix_summary are required.")

        fingerprint = self._fingerprint(error, fix)

        with self.lock:
            for rule in self.rules:
                if rule.get("fingerprint") == fingerprint:
                    rule["hits"] = int(rule.get("hits", 1)) + 1
                    rule["updated_at"] = self._now()
                    self._save()
                    return rule

            combined = f"{context} {error} {fix}"
            record = {
                "fingerprint": fingerprint,
                "context": context,
                "error": error,
                "rule": fix,
                "tags": self._infer_tags(combined),
                "hits": 1,
                "successes": 0,
                "failures": 0,
                "feedback": 0,
                "created_at": self._now(),
                "updated_at": self._now(),
            }

            self.rules.append(record)
            self.rules = self.rules[-self.MAX_RULES:]
            self._save()
            return record

    # --------------------------------------------------
    # LEARNING: VALIDATED COMPONENTS
    # --------------------------------------------------

    def record_validated_component(
        self,
        *,
        name: str,
        language: str,
        task: str,
        code: str,
        validation_passed: bool = True,
        outcome_summary: str = "",
    ) -> dict[str, Any]:
        """
        Store a component only when validation succeeded.

        Defaults to True for backward compatibility with existing
        callers; pass validation_passed=False explicitly to reject.
        """
        if validation_passed is not True:
            raise ValueError(
                "Component rejected: successful validation "
                "must be explicitly confirmed."
            )

        lang = str(language or "python").strip().lower()
        clean_name = str(name or "component").strip()[:150]
        if not code or not code.strip():
            raise ValueError("Component code cannot be empty.")

        key = f"{lang}:{clean_name}"
        combined = f"{clean_name} {task} {code[:1000]}"

        with self.lock:
            previous = self.components.get(key, {})
            entry = {
                "name": clean_name,
                "language": lang,
                "task": str(task or "").strip()[:500],
                "tags": self._infer_tags(combined),
                "outcome_summary": str(outcome_summary or "").strip()[:400],
                "code_excerpt": code.strip()[:self.MAX_CODE_EXCERPT],
                "code_hash": self._fingerprint(code),
                "validated_at": self._now(),
                "uses": int(previous.get("uses", 0)) + 1,
                "successes": int(previous.get("successes", 0)) + 1,
                "failures": int(previous.get("failures", 0)),
            }

            self.components[key] = entry
            self._save()
            return entry

    # --------------------------------------------------
    # LEARNING: LINE-INDEXED PROJECT SOURCE CHUNKS
    # --------------------------------------------------

    def record_source_chunk(
        self,
        *,
        path: str,
        start_line: int,
        end_line: int,
        content: str,
        sha256: str = "",
    ) -> dict[str, Any]:
        """Store a line-numbered project source chunk for fast recall."""
        rel_path = str(path or "").strip().replace("\\", "/")
        if not rel_path:
            raise ValueError("Source chunk path is required.")

        s_line = max(1, int(start_line))
        e_line = max(s_line, int(end_line))
        digest = str(sha256 or "").strip() or hashlib.sha256(
            (content or "").encode("utf-8")
        ).hexdigest()
        key = f"{rel_path}:{s_line}-{e_line}"

        with self.lock:
            entry = {
                "path": rel_path,
                "start_line": s_line,
                "end_line": e_line,
                "sha256": digest,
                "tags": self._infer_tags(f"{rel_path} {(content or '')[:1000]}"),
                "content": str(content or "")[:self.MAX_CODE_EXCERPT],
                "indexed_at": self._now(),
            }
            self.source_chunks[key] = entry
            self._save()
            return entry

    def prune_stale_source_chunks(self, active_paths: set[str]) -> int:
        """Remove indexed chunks whose relative file paths no longer exist."""
        normalized = {p.replace("\\", "/") for p in active_paths}
        removed = 0
        with self.lock:
            stale_keys = [
                k for k, v in self.source_chunks.items()
                if str(v.get("path", "")).replace("\\", "/") not in normalized
            ]
            for key in stale_keys:
                self.source_chunks.pop(key, None)
                removed += 1
            if removed:
                self._save()
        return removed

    # --------------------------------------------------
    # ADAPTIVE FEEDBACK
    # --------------------------------------------------

    def record_feedback(
        self,
        *,
        fingerprint: str,
        success: bool,
        component: bool = False,
    ) -> bool:
        """
        Reinforce or penalize retrieved knowledge.

        Pass the rule fingerprint, or the component key
        when component=True.
        """
        with self.lock:
            if component:
                item = self.components.get(fingerprint)
            else:
                item = next(
                    (r for r in self.rules if r.get("fingerprint") == fingerprint),
                    None,
                )

            if item is None:
                return False

            field = "successes" if success else "failures"
            item[field] = int(item.get(field, 0)) + 1
            item["feedback"] = int(item.get("feedback", 0)) + 1
            item["updated_at"] = self._now()
            self._save()
            return True

    @staticmethod
    def _success_rate(item: dict[str, Any]) -> float:
        """Bayesian-smoothed success estimate with a neutral prior."""
        successes = max(0, int(item.get("successes", 0)))
        failures = max(0, int(item.get("failures", 0)))
        return (successes + 2.0) / (successes + failures + 4.0)

    # --------------------------------------------------
    # INTELLIGENT RETRIEVAL
    # --------------------------------------------------

    @staticmethod
    def _idf_from_sets(token: str, doc_token_sets: list[set[str]]) -> float:
        total = len(doc_token_sets)
        if total == 0:
            return 0.0
        count = sum(1 for doc_tokens in doc_token_sets if token in doc_tokens)
        return math.log(1.0 + (total + 1.0) / (count + 1.0))

    def _relevance_score(
        self,
        query: str,
        normalized_query: str,
        query_tokens: list[str],
        query_tags: set[str],
        item: dict[str, Any],
        doc_token_sets: list[set[str]],
        *,
        component: bool = False,
    ) -> float:
        if not query_tokens:
            return 0.0

        if component:
            text = " ".join([
                str(item.get("name", "")),
                str(item.get("task", "")),
                str(item.get("outcome_summary", "")),
                str(item.get("code_excerpt", "")),
            ])
        else:
            text = " ".join([
                str(item.get("context", "")),
                str(item.get("error", "")),
                str(item.get("rule", "")),
            ])

        item_tokens = self._tokenize(text)
        query_counts = Counter(query_tokens)
        item_counts = Counter(item_tokens)

        lexical_score = 0.0
        for token, frequency in query_counts.items():
            if token not in item_counts:
                continue
            idf = self._idf_from_sets(token, doc_token_sets)
            lexical_score += idf * min(frequency, item_counts[token], 3)

        item_tags = set(item.get("tags", []))
        tag_score = len(query_tags & item_tags) * 2.5

        phrase_score = (
            3.0
            if len(normalized_query) >= 5
            and normalized_query in self._normalize(text)
            else 0.0
        )

        confidence = self._success_rate(item)
        confidence_score = 2.0 * confidence if item.get("feedback", 0) > 0 else 0.5

        updated = self._timestamp(
            item.get(
                "updated_at",
                item.get("validated_at", item.get("created_at")),
            )
        )
        age_days = max(
            0.0,
            (datetime.now(timezone.utc) - updated).total_seconds() / 86400.0,
        )
        recency_score = 1.0 / (1.0 + age_days / 180.0)

        experience_bonus = min(
            math.log1p(max(0, int(item.get("hits", item.get("uses", 0))))),
            2.0,
        )

        return (
            lexical_score
            + tag_score
            + phrase_score
            + confidence_score
            + recency_score
            + experience_bonus
        )

    def retrieve_relevant(
        self,
        query: str,
        *,
        max_rules: int = 5,
        max_components: int = 3,
    ) -> dict[str, list[dict[str, Any]]]:
        if not query or not query.strip():
            return {"rules": [], "components": []}

        normalized_query = self._normalize(query)
        query_tokens = self._tokenize(query)
        query_tags = set(self._infer_tags(query))

        with self.lock:
            rule_doc_sets = [
                set(
                    self._tokenize(
                        " ".join([
                            str(r.get("context", "")),
                            str(r.get("error", "")),
                            str(r.get("rule", "")),
                        ])
                    )
                )
                for r in self.rules
            ]
            component_doc_sets = [
                set(
                    self._tokenize(
                        " ".join([
                            str(c.get("name", "")),
                            str(c.get("task", "")),
                            str(c.get("outcome_summary", "")),
                            str(c.get("code_excerpt", "")),
                        ])
                    )
                )
                for c in self.components.values()
            ]

            scored_rules = []
            for rule in self.rules:
                score = self._relevance_score(
                    query,
                    normalized_query,
                    query_tokens,
                    query_tags,
                    rule,
                    rule_doc_sets,
                )
                if score > 0:
                    scored_rules.append((score, rule))

            scored_components = []
            for component in self.components.values():
                score = self._relevance_score(
                    query,
                    normalized_query,
                    query_tokens,
                    query_tags,
                    component,
                    component_doc_sets,
                    component=True,
                )
                if score > 0:
                    scored_components.append((score, component))

            scored_rules.sort(key=lambda x: x[0], reverse=True)
            scored_components.sort(key=lambda x: x[0], reverse=True)

            return {
                "rules": [item for _, item in scored_rules[:max(0, max_rules)]],
                "components": [
                    item for _, item in scored_components[:max(0, max_components)]
                ],
            }

    # --------------------------------------------------
    # AI PROMPT CONTEXT
    # --------------------------------------------------

    def format_prompt_context(
        self,
        query: str,
        *,
        max_rules: int = 5,
        max_components: int = 3,
    ) -> str:
        hits = self.retrieve_relevant(
            query,
            max_rules=max_rules,
            max_components=max_components,
        )

        lines = [
            "ORION LEARNED KNOWLEDGE",
            "Use relevant experience as guidance.",
            "Verify applicability before reusing a solution.",
        ]

        if hits["rules"]:
            lines.append("")
            lines.append("LEARNED ERROR-FIX INVARIANTS:")
            for rule in hits["rules"]:
                rate = self._success_rate(rule)
                lines.append(f"- Rule: {rule.get('rule', '')}")
                lines.append(f"  Previous error: {rule.get('error', '')}")
                lines.append(f"  Confidence: {rate:.0%}")
                lines.append(f"  Tags: {', '.join(rule.get('tags', []))}")

        if hits["components"]:
            lines.append("")
            lines.append("VALIDATED COMPONENT PATTERNS:")
            for component in hits["components"]:
                lines.append(f"- Name: {component.get('name', '')}")
                lines.append(f"  Language: {component.get('language', '')}")
                lines.append(f"  Task: {component.get('task', '')}")
                lines.append(f"  Outcome: {component.get('outcome_summary', '')}")
                lines.append(f"  Success rate: {self._success_rate(component):.0%}")
                lines.append(f"  Code:\n{component.get('code_excerpt', '')}")

        if not hits["rules"] and not hits["components"]:
            lines.append("")
            lines.append("No directly relevant stored experience.")

        return "\n".join(lines)

    # --------------------------------------------------
    # KNOWLEDGE STATISTICS
    # --------------------------------------------------

    def get_statistics(self) -> dict[str, Any]:
        with self.lock:
            total_rule_successes = sum(int(r.get("successes", 0)) for r in self.rules)
            total_rule_failures = sum(int(r.get("failures", 0)) for r in self.rules)

            return {
                "version": self.VERSION,
                "total_rules": len(self.rules),
                "total_components": len(self.components),
                "total_source_chunks": len(self.source_chunks),
                "total_rule_hits": sum(int(r.get("hits", 0)) for r in self.rules),
                "rule_feedback": {
                    "successes": total_rule_successes,
                    "failures": total_rule_failures,
                },
                "component_uses": sum(
                    int(c.get("uses", 0)) for c in self.components.values()
                ),
                "storage_directory": str(self.store_dir),
            }

    # --------------------------------------------------
    # EXPORT
    # --------------------------------------------------

    def export_knowledge(self) -> dict[str, Any]:
        with self.lock:
            return {
                "version": self.VERSION,
                "exported_at": self._now(),
                "rules": copy.deepcopy(self.rules),
                "components": copy.deepcopy(self.components),
                "source_chunks": copy.deepcopy(self.source_chunks),
            }