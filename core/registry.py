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

    @staticmethod
    def _normalize_record(record: Any) -> dict[str, Any] | None:
        if not isinstance(record, dict):
            return None
        out = dict(record)
        meta = out.get("metadata") if isinstance(out.get("metadata"), dict) else {}
        sha = out.get("sha256") or meta.get("sha256")
        if sha and "sha256" not in out:
            out["sha256"] = sha
        return out

    def list_modules(self) -> list[dict[str, Any]]:
        modules: list[dict[str, Any]] = []
        for name, record in self._read().items():
            rec = self._normalize_record(record)
            if rec is None:
                continue
            modules.append({"name": name, **rec})
        return modules

    def get(self, name: str) -> dict[str, Any] | None:
        return self._normalize_record(self._read().get(name))

    def register(
        self,
        name: str,
        source: str,
        approved: bool = False,
        metadata: dict[str, Any] | None = None,
        *,
        language: str | None = None,
        version: int | None = None,
        sha256: str | None = None,
    ) -> None:
        data = self._read()
        previous = data.get(name) if isinstance(data.get(name), dict) else {}
        prev_meta = previous.get("metadata") if isinstance(previous.get("metadata"), dict) else {}
        merged_meta = {**prev_meta, **(metadata or {})}

        resolved_sha = sha256 or merged_meta.get("sha256") or previous.get("sha256")
        if resolved_sha:
            merged_meta["sha256"] = resolved_sha

        prev_version_raw = previous.get("version", 0)
        try:
            prev_version = int(prev_version_raw)
        except (TypeError, ValueError):
            prev_version = 0

        if version is not None and int(version) > 0:
            resolved_version = int(version)
        elif prev_version > 0:
            prev_sha = previous.get("sha256") or prev_meta.get("sha256")
            if resolved_sha and prev_sha and resolved_sha == prev_sha:
                resolved_version = prev_version
            else:
                resolved_version = prev_version + 1
        else:
            resolved_version = 1

        prev_status = previous.get("status")
        is_approved = bool(approved or prev_status == "integrated")
        if is_approved:
            resolved_status = "integrated" if prev_status == "integrated" else "approved"
        else:
            resolved_status = prev_status if prev_status in self.ALLOWED_STATUSES else "generated"

        resolved_language = (
            language
            or merged_meta.get("language")
            or previous.get("language")
            or "python"
        )

        now_iso = datetime.now(timezone.utc).isoformat()
        record: dict[str, Any] = {
            "source": str(source),
            "approved": is_approved,
            "status": resolved_status,
            "language": resolved_language,
            "version": resolved_version,
            "created_at": previous.get("created_at") or now_iso,
            "updated_at": now_iso,
            "metadata": merged_meta,
        }
        if resolved_sha:
            record["sha256"] = resolved_sha

        data[name] = record
        self._write(data)

    def approve(self, name: str) -> None:
        data = self._read()
        current = data.get(name)
        if not isinstance(current, dict):
            return
        if current.get("status") == "integrated":
            return
        current["status"] = "approved"
        current["approved"] = True
        current["updated_at"] = datetime.now(timezone.utc).isoformat()
        self._write(data)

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
        if name not in data or not isinstance(data[name], dict):
            raise KeyError(f"Unknown component: {name}")

        data[name]["status"] = status
        data[name]["approved"] = status in {"approved", "integrated"}
        data[name]["updated_at"] = datetime.now(timezone.utc).isoformat()
        self._write(data)
