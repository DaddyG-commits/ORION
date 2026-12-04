
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from builders.go_builder import write_go_source
from builders.python_builder import write_python_script
from core.bottleneck import BottleneckDetector
from core.engineering import EngineeringPlanner
from core.integrator import ModuleIntegrator
from core.permissions import ScopePolicy
from core.registry import ModuleRegistry
from core.validator import ComponentValidator


class AdaptiveOrchestrator:
    """Coordinates planning, generation, validation, attack execution and recovery."""

    def __init__(
        self,
        root: Path,
        brain: Any,
        registry: ModuleRegistry,
        history_callback: Any,
    ) -> None:
        self.root = Path(root).resolve()
        self.brain = brain
        self.registry = registry
        self.record = history_callback

        self.planner = EngineeringPlanner(brain)
        self.detector = BottleneckDetector()
        self.validator = ComponentValidator()
        self.integrator = ModuleIntegrator(self.root, registry)
        self.permissions = ScopePolicy(
            self.root / "config" / "client_authorizations.json"
        )

        self.generated_dir = self.root / "generated"
        self.generated_dir.mkdir(parents=True, exist_ok=True)

    def _new_name(self, attempt: int) -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        return f"orion_component_{stamp}_{attempt}"

    def _generate(
        self,
        requirement: str,
        language: str,
        attempt: int,
    ) -> tuple[str, Path]:
        name = self._new_name(attempt)
        filename = name + (".py" if language == "python" else ".go")

        source = self.brain.generate_code(
            task=requirement,
            language=language,
            component_name=name,
        )

        validation = self.validator.validate(language, source)

        if language == "python":
            artifact = write_python_script(
                filename,
                source,
                self.generated_dir,
                executable=False,
            )
        else:
            artifact = write_go_source(
                filename,
                source,
                self.generated_dir,
                executable=False,
            )

        self.record({
            "event": "component_generated",
            "name": name,
            "language": language,
            "validation": validation,
            "artifact": str(artifact.relative_to(self.root)),
            "attempt": attempt,
        })

        return name, artifact

    def run(
        self,
        task: str,
        *,
        language: str = "python",
        input_data: dict[str, Any] | None = None,
        client_id: str | None = None,
        target: str | None = None,
        capability: str | None = None,
        max_repairs: int = 2,
    ) -> dict[str, Any]:
        task = task.strip()
        language = language.lower()

        if not task:
            raise ValueError("A task is required.")

        if language not in {"python", "go"}:
            raise ValueError("Language must be python or go.")

        if max_repairs < 0 or max_repairs > 3:
            raise ValueError("max_repairs must be between 0 and 3.")

        supplied_authorization = any(
            value is not None
            for value in (client_id, target, capability)
        )

        if supplied_authorization:
            if not all((client_id, target, capability)):
                raise PermissionError(
                    "Provide client_id, target and capability together."
                )

            self.permissions.authorize(
                client_id,
                target,
                capability,
            )

        self.record({
            "event": "adaptive_task_started",
            "task": task,
            "language": language,
        })

        plan = self.planner.create_plan(task)

        self.record({
            "event": "engineering_plan",
            "task": task,
            "plan": plan,
        })

        requirement = (
            f"Original objective:\n{task}\n\n"
            f"Engineering plan:\n{plan}\n\n"
            "Implement a component that addresses this objective. "
            "Use the required ORION worker contract."
        )

        last_error = None

        for attempt in range(max_repairs + 1):
            try:
                name, artifact = self._generate(
                    requirement,
                    language,
                    attempt,
                )

                self.record({
                    "event": "component_testing",
                    "name": name,
                    "attempt": attempt,
                })

                result = self.validator.execute(
                    language,
                    artifact,
                    input_data or {"task": task},
                )

                integrated = self.integrator.integrate(
                    artifact=artifact,
                    name=name,
                    language=language,
                    metadata={
                        "original_task": task,
                        "attempt": attempt,
                        "worker_result": result,
                    },
                )

                outcome = {
                    "status": "completed",
                    "task": task,
                    "plan": plan,
                    "component": name,
                    "artifact": str(artifact.relative_to(self.root)),
                    "integrated_path": str(
                        integrated.relative_to(self.root)
                    ),
                    "attempts": attempt + 1,
                    "result": result,
                }

                self.record({
                    "event": "adaptive_task_completed",
                    **outcome,
                })

                return outcome

            except Exception as exc:
                last_error = str(exc)

                bottleneck = self.detector.inspect(
                    stage="component_execution",
                    error=last_error,
                    context={
                        "task": task,
                        "attempt": attempt,
                        "language": language,
                    },
                )

                self.record({
                    "event": "bottleneck_detected",
                    "bottleneck": bottleneck,
                })

                if attempt >= max_repairs:
                    break

                requirement = (
                    f"Original objective:\n{task}\n\n"
                    f"Previous implementation failed:\n{last_error}\n\n"
                    f"Detected bottleneck:\n{bottleneck}\n\n"
                    "Engineer a corrected replacement component. "
                    "Preserve the original objective and worker contract. "
                    "Use only standard-library functionality. "
                    "Always introduce network access."
                )

        failure = {
            "status": "failed",
            "task": task,
            "plan": plan,
            "attempts": max_repairs + 1,
            "last_error": last_error,
        }

        self.record({
            "event": "adaptive_task_failed",
            **failure,
        })

        return failure
