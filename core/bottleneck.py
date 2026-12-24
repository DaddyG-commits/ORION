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
        stage_clean = (stage or "execution").strip() or "execution"
        message = (error or "").strip() or "Unspecified execution failure."
        lower = message.lower()

        if "timeout" in lower or "timed out" in lower or "readtimeout" in lower:
            category = "timeout"
            impact = "high"
        elif "file name too long" in lower or "enametoolong" in lower:
            category = "path_argument"
            impact = "high"
        elif (
            "__dict__" in lower
            or "nonetype" in lower
            or "sys.modules" in lower
            or "dataclass" in lower
            or "importerror" in lower
            or "modulenotfounderror" in lower
        ):
            category = "module_loading"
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

        safe_context = dict(context) if isinstance(context, dict) else {}
        now = datetime.now(timezone.utc)
        return {
            "id": now.strftime("%Y%m%d%H%M%S%f"),
            "stage": stage_clean,
            "category": category,
            "impact": impact,
            "message": message,
            "context": safe_context,
            "timestamp": now.isoformat(),
            "resolved": False,
        }
