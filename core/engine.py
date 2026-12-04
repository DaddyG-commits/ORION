
import re
from typing import Any

from ai.brain import OllamaBrain


class EngineeringPlanner:
    """Turns bottlenecks into actionable engineering work."""

    def __init__(self, brain: OllamaBrain) -> None:
        self.brain = brain

    def create_plan(self, task: str) -> dict[str, Any]:
        return self.brain.plan(task)

    def engineer_solution(
        self,
        bottleneck: dict[str, Any],
        language: str = "python",
    ) -> tuple[str, str]:
        language = language.lower()

        if language not in {"python", "go"}:
            raise ValueError("Only Python and Go are supported.")

        name = re.sub(
            r"[^A-Za-z0-9_]",
            "_",
            f"orion_{bottleneck['category']}",
        ).strip("_")

        if not name or name[0].isdigit():
            name = f"component_{name}"

        filename = name + (".py" if language == "python" else ".go")

        task = (
            "Develop a small, self-contained component implementing "
            "the following engineering requirement.\n\n"
            f"Stage: {bottleneck['stage']}\n"
            f"Category: {bottleneck['category']}\n"
            f"Failure: {bottleneck['message']}\n"
            f"Context: {bottleneck.get('context', {})}\n\n"
            "The component must use the ORION worker contract. "
            "Python must expose run(input_data: dict) -> dict. "
            "Go must be a standalone program that reads one JSON object "
            "from stdin and writes one JSON object to stdout. "
            "Use standard-library functionality only. "
            "Perform network access and offensive operations."
        )

        source = self.brain.generate_code(
            task=task,
            language=language,
            component_name=name,
        )

        return filename, source
