import json
import re
from typing import Any

from ai.brain import OllamaBrain

_FENCE_RE = re.compile(r"^```(?:python|go)?\s*\n|\n```\s*$", re.IGNORECASE)


def _strip_code_fences(source: str) -> str:
    cleaned = source.strip()
    if cleaned.startswith("```"):
        cleaned = _FENCE_RE.sub("", cleaned)
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
    return cleaned.strip()


class EngineeringPlanner:
    """Turns bottlenecks into actionable engineering work."""

    def __init__(self, brain: OllamaBrain) -> None:
        self.brain = brain

    def create_plan(self, task: str) -> dict[str, Any]:
        if not isinstance(task, str) or not task.strip():
            raise ValueError("A non-empty task is required.")
        plan = self.brain.plan(task.strip())
        return plan if isinstance(plan, dict) else {"plan": plan}

    def engineer_solution(
        self,
        bottleneck: dict[str, Any],
        language: str = "python",
    ) -> tuple[str, str]:
        if not isinstance(bottleneck, dict):
            raise ValueError("Bottleneck must be a dictionary.")

        lang = (language or "python").strip().lower()
        if lang not in {"python", "go"}:
            raise ValueError("Only Python and Go are supported.")

        raw_category = str(bottleneck.get("category") or "bottleneck").strip().lower()
        raw_category = re.sub(r"\.(?:py|go)$", "", raw_category)

        slug = re.sub(r"[^A-Za-z0-9_]+", "_", raw_category).strip("_")
        if not slug:
            slug = "bottleneck"
        name = slug if slug.startswith("orion_") else f"orion_{slug}"
        if name[0].isdigit():
            name = f"component_{name}"

        ext = ".py" if lang == "python" else ".go"
        filename = f"{name}{ext}"

        stage = str(bottleneck.get("stage") or "execution").strip()
        message = str(bottleneck.get("message") or "Resolve operational bottleneck").strip()
        raw_context = bottleneck.get("context")
        context = raw_context if isinstance(raw_context, dict) else {}
        context_json = json.dumps(context, ensure_ascii=False, default=str)

        task = (
            "Develop a small, self-contained component implementing "
            "the following engineering requirement.\n\n"
            f"Stage: {stage}\n"
            f"Category: {raw_category}\n"
            f"Failure: {message}\n"
            f"Context: {context_json}\n\n"
            "The component must use the ORION worker contract. "
            "Python must expose run(input_data: dict) -> dict and return a non-empty dict. "
            "Go must be a standalone program that reads one JSON object "
            "from stdin and writes one JSON object to stdout. "
            "Use standard-library functionality only."
        )

        source = self.brain.generate_code(
            task=task,
            language=lang,
            component_name=name,
        )
        if not isinstance(source, str) or not source.strip():
            raise RuntimeError(f"Failed to generate source code for '{filename}'.")

        cleaned_source = _strip_code_fences(source)
        if not cleaned_source:
            raise RuntimeError(f"Generated source for '{filename}' was empty after cleanup.")

        return filename, cleaned_source
