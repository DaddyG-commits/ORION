from __future__ import annotations

import hashlib
import os
import re
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.registry import ModuleRegistry


class ModuleIntegrator:
    """Integrates validated source artifacts into ORION's module directory."""

    _NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

    def __init__(self, root: Path | str, registry: ModuleRegistry) -> None:
        self.root = Path(root).resolve()
        self.generated_dir = (self.root / "generated").resolve()
        self.modules_dir = (self.root / "modules").resolve()
        self.backup_dir = (self.root / "backups" / "modules").resolve()
        self.registry = registry

        self.modules_dir.mkdir(parents=True, exist_ok=True)
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _file_sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @classmethod
    def _normalize_component_name(cls, name: str, suffix: str) -> str:
        if not isinstance(name, str):
            raise ValueError("Invalid component name.")
        cleaned = name.strip()
        if "\n" in cleaned or "\r" in cleaned or len(cleaned) > 128:
            raise ValueError("Component name must be a valid identifier.")
        if cleaned.endswith(suffix):
            cleaned = cleaned[: -len(suffix)]
        if not cls._NAME_RE.fullmatch(cleaned):
            raise ValueError("Invalid component name.")
        return cleaned

    def integrate(
        self,
        artifact: Path | str,
        name: str,
        language: str,
        metadata: dict[str, Any] | None = None,
    ) -> Path:
        if not isinstance(language, str):
            raise ValueError("Unsupported component language.")

        lang = language.lower().strip()
        if lang not in {"python", "go"}:
            raise ValueError("Unsupported component language.")

        expected_suffix = ".py" if lang == "python" else ".go"
        clean_name = self._normalize_component_name(name, expected_suffix)

        if isinstance(artifact, str) and ("\n" in artifact or "\r" in artifact):
            raise ValueError("Artifact must be a file path, not source code.")

        source_path = Path(artifact).resolve()

        if source_path.suffix != expected_suffix:
            raise ValueError("Artifact extension does not match its language.")

        if not source_path.is_file():
            raise FileNotFoundError(source_path)

        if source_path.parent != self.generated_dir:
            raise ValueError(f"Artifact must be inside {self.generated_dir}.")

        destination = self.modules_dir / f"{clean_name}{expected_suffix}"
        backup_rel: str | None = None

        if destination.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")
            backup = self.backup_dir / f"{stamp}-{destination.name}"
            shutil.copy2(destination, backup)
            backup_rel = str(backup.relative_to(self.root))

        temp_name = f".{destination.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        temporary = self.modules_dir / temp_name

        try:
            shutil.copy2(source_path, temporary)
            temporary.replace(destination)
        finally:
            if temporary.exists():
                try:
                    temporary.unlink()
                except OSError:
                    pass

        file_hash = self._file_sha256(destination)
        merged_metadata: dict[str, Any] = {
            **(metadata or {}),
            "language": lang,
            "integration": "isolated_worker",
            "sha256": file_hash,
        }
        if backup_rel is not None:
            merged_metadata["previous_backup"] = backup_rel

        self.registry.register(
            clean_name,
            str(destination.relative_to(self.root)),
            approved=True,
            metadata=merged_metadata,
            language=lang,
            sha256=file_hash,
        )

        if hasattr(self.registry, "update_status"):
            self.registry.update_status(clean_name, "integrated")
        return destination
