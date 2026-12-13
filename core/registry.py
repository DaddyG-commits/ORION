import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ModuleRegistry:
    """Persistent registry for ORION-generated and reviewed components."""

    ALLOWED_STATUSES = {
        "generated",
        "validated",
        "tested",
        "approved",
        "integrated",
        "rejected",
        "rolled_back",
    }

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

        if not self.path.exists():
            self._write({})

    def _read(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Registry JSON is corrupted: {self.path}"
            ) from exc

        if not isinstance(data, dict):
            raise RuntimeError("Module registry must contain a JSON object.")

        return data

    def _write(self, data: dict[str, Any]) -> None:
        """Atomically replace the registry file."""
        fd, temporary_name = tempfile.mkstemp(
            prefix=".registry-",
            suffix=".tmp",
            dir=str(self.path.parent),
        )

        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())

            os.replace(temporary_name, self.path)

        except Exception:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
            raise

    def list_modules(self) -> list[dict[str, Any]]:
        return [
            {"name": name, **record}
            for name, record in self._read().items()
        ]

    def get(self, name: str) -> dict[str, Any] | None:
        return self._read().get(name)

    def register(
        self,
        name: str,
        source: str,
        approved: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        data = self._read()
        previous = data.get(name) or {}
        prev_meta = previous.get("metadata") if isinstance(previous.get("metadata"), dict) else {}
        merged_meta = {**prev_meta, **(metadata or {})}

        record = {
            "source": source,
            "approved": approved,
            "status": "approved" if approved else "generated",
            "language": merged_meta.get("language", previous.get("language")),
            "version": int(previous.get("version", 0)) + 1,
            "created_at": previous.get(
                "created_at",
                datetime.now(timezone.utc).isoformat(),
            ),
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "metadata": merged_meta,
        }

        data[name] = record
        self._write(data)

    def approve(self, name: str) -> None:
        if self.get(name) is None:
            return
        self.update_status(name, "approved")

    def unregister(self, name: str) -> bool:
        data = self._read()
        if name not in data:
            return False
        del data[name]
        self._write(data)
        return True

    def update_status(self, name: str, status: str) -> None:
        if status not in self.ALLOWED_STATUSES:
            raise ValueError(f"Unsupported component status: {status}")

        data = self._read()
        if name not in data:
            raise KeyError(f"Unknown component: {name}")

        data[name]["status"] = status
        data[name]["approved"] = status in {"approved", "integrated"}
        data[name]["updated_at"] = datetime.now(timezone.utc).isoformat()
        self._write(data)
