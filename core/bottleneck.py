from datetime import datetime, timezone
from typing import Any


class BottleneckDetector:
    """Classifies errors and missing capabilities during task execution."""

    def inspect(
        self,
        *,
        stage: str,
        error: str,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        message = (error or "").strip() or "Unspecified execution failure."
        lower = message.lower()

        if "timeout" in lower or "timed out" in lower:
            category = "timeout"
            impact = "high"
        elif "file name too long" in lower or "enametoolong" in lower:
            category = "path_argument"
            impact = "high"
        elif "not found" in lower or "no such file" in lower:
            category = "missing_dependency"
            impact = "medium"
        elif "permission" in lower or "denied" in lower:
            category = "permission"
            impact = "high"
        elif "syntax" in lower or "invalid" in lower:
            category = "validation"
            impact = "medium"
        else:
            category = "execution"
            impact = "medium"

        now = datetime.now(timezone.utc)
        return {
            "id": now.strftime("%Y%m%d%H%M%S%f"),
            "stage": stage,
            "category": category,
            "impact": impact,
            "message": message,
            "context": dict(context or {}),
            "timestamp": now.isoformat(),
            "resolved": False,
        }
