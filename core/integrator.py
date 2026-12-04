from __future__ import annotations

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

    def __init__(self, root: Path | str, registry: ModuleRegistry) -> None:
        self.root = Path(root).resolve()
        self.generated_dir = (self.root / "generated").resolve()
        self.modules_dir = (self.root / "modules").resolve()
        self.backup_dir = (self.root / "backups" / "modules").resolve()
        self.registry = registry

        self.modules_dir.mkdir(parents=True, exist_ok=True)
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def integrate(
        self,
        artifact: Path | str,
        name: str,
        language: str,
        metadata: dict[str, Any] | None = None,
    ) -> Path:
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ValueError("Invalid component name.")

        if not isinstance(language, str):
            raise ValueError("Unsupported component language.")

        lang = language.lower().strip()
        if lang not in {"python", "go"}:
            raise ValueError("Unsupported component language.")

        source_path = Path(artifact).resolve()
        expected_suffix = ".py" if lang == "python" else ".go"

        if source_path.suffix != expected_suffix:
            raise ValueError("Artifact extension does not match its language.")

        if not source_path.is_file():
            raise FileNotFoundError(source_path)

        if source_path.parent != self.generated_dir:
            raise ValueError(f"Artifact must be inside {self.generated_dir}.")

        destination = self.modules_dir / source_path.name
        backup_rel: str | None = None

        if destination.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")
            backup = self.backup_dir / f"{stamp}-{source_path.name}"
            shutil.copy2(destination, backup)
            backup_rel = str(backup.relative_to(self.root))

        temp_name = f".{source_path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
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

        merged_metadata: dict[str, Any] = {
            **(metadata or {}),
            "language": lang,
            "integration": "isolated_worker",
        }
        if backup_rel is not None:
            merged_metadata["previous_backup"] = backup_rel

        self.registry.register(
            name,
            str(destination.relative_to(self.root)),
            approved=True,
            metadata=merged_metadata,
        )

        self.registry.update_status(name, "integrated")
        return destination
