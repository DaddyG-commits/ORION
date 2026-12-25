import json
import re
from typing import Any
from urllib.parse import urlparse

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

from engine import OrionEngine


console = Console()

BANNER = r"""
   ██████╗ ██████╗ ██╗ ██████╗ ███╗   ██╗
  ██╔═══██╗██╔══██╗██║██╔═══██╗████╗  ██║
  ██║   ██║██████╔╝██║██║   ██║██╔██╗ ██║
  ██║   ██║██╔══██╗██║██║   ██║██║╚██╗██║
  ╚██████╔╝██║  ██║██║╚██████╔╝██║ ╚████║
   ╚═════╝ ╚═╝  ╚═╝╚═╝ ╚═════╝ ╚═╝  ╚═══╝
   ✦ ───── MODULAR AI ENGINEERING ───── ✦
"""

BANNER_COLORS = ["#00ffff", "#00d7ff", "#00afff", "#0087ff", "#5f5fff", "#875fff", "#af87ff"]

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\^\[\[[0-9;?]*[a-zA-Z~]?")
_HOST_RE = re.compile(
    r"^(?:https?://)?(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+(?:\.[A-Za-z]{2,}|localhost))(?::\d+)?(?:/.*)?$"
)
_URL_OR_HOST_TOKEN_RE = re.compile(
    r"(?:https?://[^\s<>\"']+|(?<![A-Za-z0-9.-])(?:localhost|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?::\d+)?(?:/[^\s<>\"']*)?)",
    re.IGNORECASE,
)


def _clean_terminal_input(raw: str) -> str:
    cleaned = _ANSI_ESCAPE_RE.sub(" ", raw or "")
    return re.sub(r"[ \t]+", " ", cleaned).strip()


def _is_valid_target(target: str) -> bool:
    t = (target or "").strip().strip(".,;:!?()[]{}'\"")
    if not t or "<" in t or ">" in t or any(ch.isspace() for ch in t):
        return False
    if not _HOST_RE.match(t):
        return False
    parsed = urlparse(t if "://" in t else f"https://{t}")
    return bool(parsed.hostname)


def _parse_attack_command(remainder: str) -> tuple[str | None, str]:
    """Extract a target host/URL and any trailing instruction from an attack prompt."""
    text = (remainder or "").strip()
    if not text:
        return None, ""

    tokens = text.split()
    first = tokens[0].strip(".,;:!?()[]{}'\"")
    if _is_valid_target(first):
        tail = " ".join(tokens[1:]).strip()
        return first, tail

    for match in _URL_OR_HOST_TOKEN_RE.finditer(text):
        candidate = match.group(0).strip(".,;:!?()[]{}'\"")
        if _is_valid_target(candidate):
            before = text[: match.start()].strip()
            after = text[match.end() :].strip()
            tail = " ".join(part for part in (before, after) if part).strip()
            return candidate, tail

    return None, text


def _status_style(status: str | None) -> str:
    low = (status or "unknown").strip().lower()
    if low == "completed":
        return "green"
    if low in {"partial", "skipped", "blocked", "adapted", "info"}:
        return "yellow"
    if low in {"failed", "error"} or "error" in low:
        return "red"
    return "cyan"


def _active_target(engine: OrionEngine) -> str:
    mem = getattr(engine.ai, "memory", {}) or {}
    if not isinstance(mem, dict):
        return "none"
    return str(mem.get("active_target") or "none")


def _show_target_bar(engine: OrionEngine, phase_label: str | None = None) -> None:
    target = _active_target(engine)
    style = _status_style(phase_label)
    suffix = f" | Phase: [bold {style}]{escape(phase_label)}[/bold {style}]" if phase_label else ""
    console.print(
        f"[bold yellow][Target: {escape(target)}][/bold yellow]{suffix}",
        highlight=False,
    )


def get_system_status(engine: OrionEngine) -> dict[str, Any]:
    if hasattr(engine, "status") and callable(engine.status):
        raw_status = engine.status()
        if isinstance(raw_status, dict):
            return raw_status
        return {"status": str(raw_status)}

    mem = getattr(engine.ai, "memory", {}) or {}
    if not isinstance(mem, dict):
        mem = {}
    return {
        "provider": getattr(engine.ai, "provider_name", "unknown"),
        "model": getattr(engine.ai, "model", "unknown"),
        "active_target": mem.get("active_target"),
        "targets_count": len(mem.get("targets") or []),
        "strikes_count": len(mem.get("strikes") or []),
        "lessons_count": len(mem.get("lessons_learned") or []),
        "continuous_mode": mem.get("continuous_mode", True),
        "registered_modules_count": len(engine.registry.list_modules()),
    }


def show_header(engine: OrionEngine) -> None:
    banner = Text()
    for line, color in zip(BANNER.strip("\n").splitlines(), BANNER_COLORS):
        banner.append(line + "\n", style=f"bold {color}")
    console.print(banner)
    console.print("  [dim]Engineered by [/dim] [bold #a3e635]DaddyG[/bold #a3e635]\n")

    active_target = _active_target(engine)
    model_name = str(getattr(engine.ai, "model", "unknown"))
    console.print(
        Panel(
            "[bold green]ORION[/bold green] • adaptive local AI attack framework \n"
            f"Developer: [cyan]{escape('REDTEAM')}[/cyan] | "
            f"Model: [cyan]{escape(model_name)}[/cyan] | "
            f"Target: [yellow]{escape(active_target)}[/yellow]",
            border_style="cyan",
            expand=False,
        )
    )


def show_help() -> None:
    table = Table(title="ORION Command Center")
    table.add_column("Command", style="cyan")
    table.add_column("Description")

    table.add_row("ask <task>", "Ask local Qwen a question")
    table.add_row("plan <task>", "Generate an engineering plan")
    table.add_row("campaign <task>", "Run a continuous multi-step campaign without stopping")
    table.add_row(
        "run <python|go> <task>",
        "Run adaptive code generation, testing and integration",
    )
    table.add_row(
        "exec <module> [json]",
        "Execute a registered module's run(input_data) function",
    )
    table.add_row(
        "assess <client> <target> <task>",
        "Run a scope-checked red-team web assessment",
    )
    table.add_row("memory", "Show stored targets, strikes, feedback, and loot artifacts")
    table.add_row("modules", "List registered components")
    table.add_row("scan", "Discover local Python modules")
    table.add_row("attack <target> [instruction]", "Execute modules against a target (with optional directive)")
    table.add_row("sync", "Auto-register and approve modules in modules/")
    table.add_row("rollback <component>", "Roll back an integrated component")
    table.add_row("status", "Display system status")
    table.add_row("help", "Display available commands")
    table.add_row("exit", "Shut down ORION")

    console.print(table)


def display_result(result: dict[str, Any]) -> None:
    safe_result = result if isinstance(result, dict) else {"result": result}
    status = str(safe_result.get("status", "unknown"))
    color = _status_style(status)

    console.print(
        Panel(
            json.dumps(safe_result, indent=2, ensure_ascii=False, default=str),
            title=f"Adaptive Engineering: {escape(status.upper())}",
            border_style=color,
        )
    )


def _render_campaign_summary(campaign_res: dict[str, Any]) -> None:
    if not isinstance(campaign_res, dict):
        return

    steps = campaign_res.get("completed_steps") or []
    if steps:
        table = Table(title="Campaign Step Evidence")
        table.add_column("Action", style="cyan")
        table.add_column("Outcome")
        table.add_column("Evidence / Output")

        for st in steps:
            if not isinstance(st, dict):
                continue
            outcome = str(st.get("outcome") or "")
            style = _status_style(outcome)
            ev = st.get("evidence_summary")
            ev_text = (
                json.dumps(ev, ensure_ascii=False, default=str)
                if isinstance(ev, dict) and ev
                else str(st.get("learned") or "")
            )
            table.add_row(
                str(st.get("action") or ""),
                f"[{style}]{escape(outcome)}[/{style}]",
                ev_text[:240],
            )
        console.print(table)

    gen_comps = campaign_res.get("generated_components") or []
    if gen_comps:
        console.print(
            Panel(
                json.dumps(gen_comps, indent=2, ensure_ascii=False, default=str),
                title="Generated Campaign Components",
                border_style="magenta",
            )
        )


def _execute_campaign_workflow(
    engine: OrionEngine, task: str, targets: list[str]
) -> dict[str, Any]:
    if hasattr(engine, "run_campaign") and callable(engine.run_campaign):
        res = engine.run_campaign(task, targets=targets)
    elif hasattr(engine.ai, "run_continuous_campaign") and callable(engine.ai.run_continuous_campaign):
        res = engine.ai.run_continuous_campaign(task, targets=targets)
    else:
        return {"status": "completed", "output": engine.ask(task)}
    return res if isinstance(res, dict) else {"status": "completed", "output": res}


def _run_auto_target_pipeline(
    engine: OrionEngine, task: str, targets: list[str], instruction: str = ""
) -> None:
    """Advance from target capture -> Phase 1 planning -> Phase 2 execution."""
    active = _active_target(engine)
    _show_target_bar(engine, "Phase 1/2: Attack Surface & Planning")

    plan_obj = engine.plan(task)
    console.print(
        Panel(
            json.dumps(plan_obj, indent=2, ensure_ascii=False, default=str),
            title=f"Phase 1 Plan • Target: {escape(active)}",
            border_style="cyan",
        )
    )

    if instruction and "script" in instruction.lower():
        script_hook = getattr(engine, "generate_custom_script", None)
        if callable(script_hook):
            script_res = script_hook(target=active, instruction=instruction)
            console.print(
                Panel(
                    json.dumps(script_res, indent=2, ensure_ascii=False, default=str)
                    if isinstance(script_res, dict)
                    else str(script_res),
                    title=f"Custom Script Hook • Target: {escape(active)}",
                    border_style="magenta",
                )
            )
        else:
            console.print(
                "[yellow]Note: Custom script generation hook is not implemented on OrionEngine; "
                "proceeding with registered campaign workflow.[/yellow]"
            )

    _show_target_bar(engine, "Phase 2/2: Continuous Execution")
    campaign_res = _execute_campaign_workflow(engine, task, targets)
    _render_campaign_summary(campaign_res)

    res_status = str(campaign_res.get("status") or "completed")
    phase_label = "Completed" if res_status.lower() == "completed" else res_status.capitalize()
    border = _status_style(res_status)

    _show_target_bar(engine, phase_label)
    console.print(
        Panel(
            json.dumps(campaign_res, indent=2, ensure_ascii=False, default=str),
            title=f"Phase 2 Campaign Execution • Target: {escape(_active_target(engine))}",
            border_style=border,
        )
    )


def handle(engine: OrionEngine, command: str) -> bool:
    clean_cmd = _clean_terminal_input(command)
    parts = clean_cmd.split(maxsplit=3)
    if not parts:
        return True

    action = parts[0].lower()

    if action in {"exit", "quit"}:
        console.print("[cyan]ORION shutting down.[/cyan]")
        return False

    if action == "help":
        show_help()
        return True

    if action == "status":
        status_payload = get_system_status(engine)
        _show_target_bar(engine)
        console.print(
            Panel(
                json.dumps(status_payload, indent=2, ensure_ascii=False, default=str),
                title="System Status",
                border_style="cyan",
            )
        )
        return True

    if action == "memory":
        mem = getattr(engine.ai, "memory", {}) or {}
        if not isinstance(mem, dict):
            mem = {}
        _show_target_bar(engine)
        console.print(
            Panel(
                json.dumps(
                    {
                        "active_target": mem.get("active_target"),
                        "targets": mem.get("targets") or [],
                        "lessons_learned": mem.get("lessons_learned") or [],
                        "recent_strikes": (mem.get("strikes") or [])[-10:],
                        "campaign_state": mem.get("campaign_state") or {},
                        "module_feedback": mem.get("module_feedback") or {},
                        "transport_observations": mem.get("transport_observations") or {},
                        "loot_artifacts": mem.get("loot_artifacts") or [],
                    },
                    indent=2,
                    ensure_ascii=False,
                    default=str,
                ),
                title="ORION Memory, Feedback & Loot",
                border_style="magenta",
            )
        )
        return True

    if action == "attack":
        remainder = clean_cmd[len(parts[0]) :].strip()
        target, instruction = _parse_attack_command(remainder)
        if not target:
            console.print("[yellow]Usage: attack <domain_or_url> [instruction] (e.g. attack example.com)[/yellow]")
            return True

        if hasattr(engine, "_sync_ai_target"):
            engine._sync_ai_target(target, priority=True)
        elif hasattr(engine.ai, "remember_target"):
            engine.ai.remember_target(target, priority=True)

        task = f"attack {target} {instruction}".strip()
        _run_auto_target_pipeline(engine, task, [target], instruction=instruction)
        return True

    if action == "campaign":
        task = clean_cmd[len(parts[0]) :].strip()
        if not task:
            console.print("[yellow]Usage: campaign <task>[/yellow]")
            return True

        current_active = _active_target(engine)
        detected_targets = [current_active] if current_active != "none" else []
        _show_target_bar(engine, "Continuous Campaign")
        campaign_res = _execute_campaign_workflow(engine, task, detected_targets)
        _render_campaign_summary(campaign_res)

        res_status = str(campaign_res.get("status") or "completed")
        border = _status_style(res_status)
        _show_target_bar(engine, res_status.capitalize())
        console.print(
            Panel(
                json.dumps(campaign_res, indent=2, ensure_ascii=False, default=str),
                title=f"Continuous Campaign Result • Target: {escape(_active_target(engine))}",
                border_style=border,
            )
        )
        return True

    if action == "modules":
        modules = engine.registry.list_modules()

        if not modules:
            console.print("[yellow]No components registered.[/yellow]")
            return True

        table = Table(title="ORION Components")
        table.add_column("Name", style="cyan")
        table.add_column("Language")
        table.add_column("Version")
        table.add_column("Status")
        table.add_column("Hash", style="dim")
        table.add_column("Source")

        for item in modules:
            if not isinstance(item, dict):
                continue
            digest = str(item.get("sha256") or item.get("hash") or "")[:8] or "-"
            table.add_row(
                str(item.get("name") or "unknown"),
                str(item.get("language") or "python"),
                str(item.get("version", 1)),
                str(item.get("status", "unknown")),
                digest,
                str(item.get("source", "unknown")),
            )

        console.print(table)
        return True

    if action == "scan":
        candidates = engine.discover_modules()
        console.print(f"Discovered {len(candidates)} Python candidate(s).")

        for name in candidates:
            console.print(f" • {escape(str(name))}")

        return True

    if action == "sync":
        synced = engine.sync_modules(approve=True)
        by_name = {
            str(m.get("name")): m
            for m in engine.registry.list_modules()
            if isinstance(m, dict) and m.get("name")
        }
        console.print(f"Synced and approved {len(synced)} module(s).")
        for name in synced:
            ver = by_name.get(name, {}).get("version", "?")
            console.print(f" • {escape(str(name))} (v{escape(str(ver))})")
        return True

    if action == "exec":
        if len(parts) < 2:
            console.print("[yellow]Usage: exec <module> [json_input][/yellow]")
            return True

        module_name = parts[1]
        split_cmd = clean_cmd.split(maxsplit=2)
        raw_json = split_cmd[2].strip() if len(split_cmd) > 2 else ""
        input_data: dict[str, Any] = {}

        if raw_json:
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                console.print(f"[red]Invalid JSON input for exec: {escape(str(exc))}[/red]")
                return True
            if not isinstance(parsed, dict):
                console.print("[red]JSON input for exec must be a JSON object.[/red]")
                return True
            input_data = parsed

        if input_data and hasattr(engine.ai, "extract_and_store_targets"):
            engine.ai.extract_and_store_targets(json.dumps(input_data, default=str))
        _show_target_bar(engine, f"Exec: {module_name}")

        output = engine.execute_module(module_name, input_data)
        safe_output = output if isinstance(output, dict) else {"result": output}
        out_status = safe_output.get("status") or "completed"
        console.print(
            Panel(
                json.dumps(safe_output, indent=2, ensure_ascii=False, default=str),
                title=f"Module Output: {escape(module_name)} • Target: {escape(_active_target(engine))}",
                border_style=_status_style(str(out_status)),
            )
        )
        return True

    if action == "rollback":
        if len(parts) < 2:
            console.print("[yellow]Usage: rollback <component>[/yellow]")
            return True

        console.print(escape(str(engine.rollback(parts[1]))))
        return True

    if action == "plan":
        task = clean_cmd[len(parts[0]) :].strip()

        if not task:
            console.print("[yellow]Usage: plan <task>[/yellow]")
            return True

        if hasattr(engine.ai, "extract_and_store_targets"):
            engine.ai.extract_and_store_targets(task)
        _show_target_bar(engine, "Planning")

        plan_obj = engine.plan(task)

        console.print(
            Panel(
                json.dumps(plan_obj, indent=2, ensure_ascii=False, default=str),
                title=f"Engineering Plan • Target: {escape(_active_target(engine))}",
                border_style="cyan",
            )
        )
        return True

    if action == "run":
        if len(parts) < 3:
            console.print("[yellow]Usage: run <python|go> <task>[/yellow]")
            return True

        language = parts[1].lower()
        split_cmd = clean_cmd.split(maxsplit=2)
        task = split_cmd[2].strip() if len(split_cmd) > 2 else ""
        if not task:
            console.print("[yellow]Usage: run <python|go> <task>[/yellow]")
            return True

        if hasattr(engine.ai, "extract_and_store_targets"):
            engine.ai.extract_and_store_targets(task)
        _show_target_bar(engine, f"Run ({language})")

        result = engine.run_adaptive(
            task,
            language=language,
            input_data={"task": task},
        )

        display_result(result)
        return True

    if action == "assess":
        if len(parts) < 4:
            console.print(
                "[yellow]Usage: assess <client> <target> <task>[/yellow]"
            )
            return True

        client_id = parts[1]
        target = parts[2]
        task = parts[3].strip()
        if not _is_valid_target(target):
            console.print("[yellow]Invalid target host/URL for assess.[/yellow]")
            return True

        if hasattr(engine.ai, "remember_target"):
            engine.ai.remember_target(target, priority=True)
        _show_target_bar(engine, f"Assessment ({client_id})")
        console.print(f"[cyan]Running assessment on {escape(target)} (client={escape(client_id)})...[/cyan]")
        report = engine.assess_target(
            client_id=client_id,
            target=target,
            task=task,
        )
        if not isinstance(report, dict):
            report = {"status": "completed", "result": report}

        chained = report.get("chained_modules") or {}
        if not isinstance(chained, dict):
            chained = {}
        reactive_probe = report.get("reactive_probe")
        probe_history = report.get("probe_history") or []
        custom_script = report.get("custom_script")
        analysis = report.get("analysis")

        if not analysis:
            analysis = engine.ask(
                "Provide a concise, direct red-team assessment with no preamble or "
                "reasoning commentary. Use four short sections: "
                "1. Exposure, 2. Missing Protections, 3. TLS/Cookies/CORS, 4. Fixes.\n\n"
                + json.dumps(report, indent=2, default=str)
                + "\n\nClient task: "
                + task
            )

        evidence_view = {
            k: v
            for k, v in report.items()
            if k not in {"chained_modules", "analysis"}
        }

        console.print(
            Panel(
                json.dumps(evidence_view, indent=2, default=str),
                title="Web Assessment Evidence",
                border_style="cyan",
            )
        )

        if chained or custom_script or reactive_probe or probe_history:
            console.print(
                Panel(
                    json.dumps(
                        {
                            "chained_modules": list(chained.keys()),
                            "module_statuses": {
                                k: (v.get("status") if isinstance(v, dict) else "done")
                                for k, v in chained.items()
                            },
                            "module_summaries": {
                                k: (
                                    engine._summarize_evidence(v)
                                    if hasattr(engine, "_summarize_evidence")
                                    else v
                                )
                                for k, v in chained.items()
                            },
                            "custom_script": custom_script,
                            "probe_cycles": len(probe_history) if isinstance(probe_history, list) else 0,
                            "probe_history": probe_history,
                            "reactive_probe": reactive_probe,
                        },
                        indent=2,
                        default=str,
                    ),
                    title="Chained Modules & Generated Script",
                    border_style="magenta",
                )
            )

        console.print(
            Panel(
                str(analysis or ""),
                title="Qwen Red-Team Analysis",
                border_style="green",
            )
        )

        return True

    if action == "ask":
        task = clean_cmd[len(parts[0]) :].strip()
        if not task:
            console.print("[yellow]Usage: ask <task>[/yellow]")
            return True
    else:
        task = clean_cmd

    response = engine.ask(task)

    console.print(
        Panel(
            str(response or ""),
            title=f"ORION AI • Target: {escape(_active_target(engine))}",
            border_style="green",
        )
    )
    return True


def main() -> None:
    try:
        engine = OrionEngine()
    except Exception as exc:
        console.print(f"[red]Initialization failed: {escape(str(exc))}[/red]")
        return

    show_header(engine)
    console.print("[bold green]ORION is ready.[/bold green]")
    console.print("[dim]Type help to see available commands.[/dim]")

    while True:
        try:
            active = _active_target(engine)
            prompt_label = (
                f"\n[bold green]ORION[/bold green] [[yellow]{escape(active)}[/yellow]]>"
                if active != "none"
                else "\n[bold green]ORION>[/bold green]"
            )
            command = Prompt.ask(prompt_label).strip()

            if not command:
                continue

            try:
                if not handle(engine, command):
                    break
            except Exception as exc:
                console.print(f"[red]Operation failed: {escape(str(exc))}[/red]")

        except (KeyboardInterrupt, EOFError):
            console.print("\n[cyan]ORION shutting down.[/cyan]")
            break


if __name__ == "__main__":
    main()
