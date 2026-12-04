from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


class ScopePolicy:
    """Enforce operator-maintained client ID and exact domain records."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

        if not self.path.exists():
            try:
                with self.path.open("x", encoding="utf-8") as fh:
                    fh.write("{}\n")
            except FileExistsError:
                pass

    def _records(self) -> dict[str, Any]:
        raw = self.path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in authorization file: {self.path}") from exc

        if not isinstance(data, dict):
            raise ValueError("Authorization records must be a JSON object.")
        return data

    @staticmethod
    def _normalize_domain(value: Any) -> str | None:
        if not isinstance(value, str):
            return None

        cleaned = value.strip()
        if not cleaned:
            return None

        candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
        parsed = urlparse(candidate)
        if not parsed.hostname:
            return None

        return parsed.hostname.lower().rstrip(".")

    @classmethod
    def _extract_domains(cls, entry: Any) -> set[str]:
        raw_domains: list[Any]
        if isinstance(entry, list):
            raw_domains = entry
        elif isinstance(entry, dict) and isinstance(entry.get("domains"), list):
            raw_domains = entry["domains"]
        else:
            return set()

        domains: set[str] = set()
        for item in raw_domains:
            normalized = cls._normalize_domain(item)
            if normalized:
                domains.add(normalized)
        return domains

    def authorize(self, client_id: str, target: str) -> bool:
        if not isinstance(client_id, str):
            return False

        client_key = client_id.strip()
        if not client_key:
            return False

        domain = self._normalize_domain(target)
        if not domain:
            return False

        records = self._records()
        entry = records.get(client_key)
        if entry is None:
            return False

        allowed_domains = self._extract_domains(entry)
        return domain in allowed_domains
