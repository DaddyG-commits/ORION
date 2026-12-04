
import json
from pathlib import Path
from urllib.parse import urlparse


class ScopePolicy:
    """Checks operator-maintained client authorization records."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

        if not self.path.exists():
            self.path.write_text("{}\n", encoding="utf-8")

    def _records(self) -> dict:
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Authorization records must be a JSON object.")
        return data

    @staticmethod
    def _host(value: str) -> str:
        parsed = urlparse(
            value if "://" in value else f"https://{value}"
        )
        if not parsed.hostname:
            raise ValueError("A valid target hostname is required.")
        return parsed.hostname.lower().rstrip(".")

    def authorize(
        self,
        client_id: str,
        target: str,
        capability: str,
    ) -> bool:
        records = self._records()
        record = records.get(client_id)

        if not record or record.get("status") != "active":
            raise PermissionError("Client authorization is not active.")

        if record.get("manually_verified") is not True:
            raise PermissionError(
                "Client has no recorded manual verification."
            )

        requested_host = self._host(target)
        allowed_hosts = {
            self._host(item)
            for item in record.get("authorized_targets", [])
        }

        if requested_host not in allowed_hosts:
            raise PermissionError(
                f"Target {requested_host} is outside the recorded scope."
            )

        capabilities = record.get("capabilities", [])
        if capability not in capabilities:
            raise PermissionError(
                f"Capability '{capability}' is not authorized."
            )

        return True
