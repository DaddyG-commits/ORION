import json

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

from engine import OrionEngine


console = Console()

BANNER = r'''
   ██████╗ ██████╗ ██╗ ██████╗ ███╗   ██╗
  ██╔═══██╗██╔══██╗██║██╔═══██╗████╗  ██║
  ██║   ██║██████╔╝██║██║   ██║██╔██╗ ██║
  ██║   ██║██╔══██╗██║██║   ██║██║╚██╗██║
  ╚██████╔╝██║  ██║██║╚██████╔╝██║ ╚████║
   ╚═════╝ ╚═╝  ╚═╝╚═╝ ╚═════╝ ╚═╝  ╚═══╝
   ✦ ───── MODULAR AI ENGINEERING ───── ✦
'''

BANNER_COLORS = ["#00ffff", "#00d7ff", "#00afff", "#0087ff", "#5f5fff", "#875fff", "#af87ff"]


def show_header(engine: OrionEngine) -> None:
    banner = Text()
    for line, color in zip(BANNER.strip("\n").splitlines(), BANNER_COLORS):
        banner.append(line + "\n", style=f"bold {color}")
    console.print(banner)

    console.print(
        Panel(
            "[bold green]ORION[/bold green] • adaptive local AI engineering\n"
            f"Provider: [cyan]{escape(str(engine.ai.provider_name))}[/cyan] | "
            f"Model: [cyan]{escape(str(engine.ai.model))}[/cyan]",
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
    table.add_row("modules", "List registered components")
    table.add_row("scan", "Discover local Python modules")
    table.add_row("sync", "Auto-register and approve modules in modules/")
    table.add_row("rollback <component>", "Roll back an integrated component")
    table.add_row("status", "Display system status")
    table.add_row("help", "Display available commands")
    table.add_row("exit", "Shut down ORION")

    console.print(table)


def display_result(result: dict) -> None:
    status = result.get("status", "unknown")
    color = "green" if status == "completed" else "red"

    console.print(
        Panel(
            json.dumps(result, indent=2, ensure_ascii=False, default=str),
            title=f"Adaptive Engineering: {status.upper()}",
            border_style=color,
        )
    )


def handle(engine: OrionEngine, command: str) -> bool:
    parts = command.split(maxsplit=3)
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
        console.print(Panel(engine.status(), title="System Status"))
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
        table.add_column("Source")

        for item in modules:
            table.add_row(
                item["name"],
                str(item.get("language") or "unknown"),
                str(item.get("version", 1)),
                str(item.get("status", "unknown")),
                str(item.get("source", "unknown")),
            )

        console.print(table)
        return True

    if action == "scan":
        candidates = engine.discover_modules()
        console.print(f"Discovered {len(candidates)} Python candidate(s).")

        for name in candidates:
            console.print(f" • {name}")

        return True

    if action == "sync":
        synced = engine.sync_modules(approve=True)
        console.print(f"Synced and approved {len(synced)} module(s).")
        for name in synced:
            console.print(f" • {name}")
        return True

    if action == "exec":
        if len(parts) < 2:
            console.print("[yellow]Usage: exec <module> [json_input][/yellow]")
            return True

        module_name = parts[1]
        raw_json = command.split(maxsplit=2)[2].strip() if len(command.split(maxsplit=2)) > 2 else ""
        input_data: dict = {}

        if raw_json:
            parsed = json.loads(raw_json)
            if not isinstance(parsed, dict):
                raise ValueError("JSON input for exec must be a JSON object.")
            input_data = parsed

        output = engine.execute_module(module_name, input_data)
        console.print(
            Panel(
                json.dumps(output, indent=2, ensure_ascii=False, default=str),
                title=f"Module Output: {module_name}",
                border_style="green",
            )
        )
        return True

    if action == "rollback":
        if len(parts) < 2:
            console.print("[yellow]Usage: rollback <component>[/yellow]")
            return True

        console.print(engine.rollback(parts[1]))
        return True

    if action == "plan":
        task = command[len(parts[0]):].strip()

        if not task:
            console.print("[yellow]Usage: plan <task>[/yellow]")
            return True

        plan = engine.plan(task)

        console.print(
            Panel(
                json.dumps(plan, indent=2, ensure_ascii=False),
                title="Engineering Plan",
                border_style="cyan",
            )
        )
        return True

    if action == "run":
        if len(parts) < 3:
            console.print("[yellow]Usage: run <python|go> <task>[/yellow]")
            return True

        language = parts[1].lower()
        task = command.split(maxsplit=2)[2]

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
        task = parts[3]

        report = engine.assess_target(
            client_id=client_id,
            target=target,
            task=task,
        )

        chained = report.get("chained_modules") or {}
        reactive_probe = report.get("reactive_probe")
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

        if chained or custom_script or reactive_probe:
            console.print(
                Panel(
                    json.dumps(
                        {
                            "chained_modules": list(chained.keys()),
                            "module_statuses": {
                                k: (v.get("status") if isinstance(v, dict) else "done")
                                for k, v in chained.items()
                            },
                            "custom_script": custom_script,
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
                analysis,
                title="Qwen Red-Team Analysis",
                border_style="green",
            )
        )

        return True

    if action == "ask":
        task = command[len(parts[0]):].strip()

        if not task:
            console.print("[yellow]Usage: ask <task>[/yellow]")
            return True
    else:
        task = command

    response = engine.ask(task)

    console.print(
        Panel(response, title="ORION AI", border_style="green")
    )
    return True


def main() -> None:
    try:
        engine = OrionEngine()
    except Exception as exc:
        console.print(f"[red]Initialization failed: {exc}[/red]")
        return

    show_header(engine)
    console.print("[bold green]ORION is ready.[/bold green]")
    console.print("[dim]Type help to see available commands.[/dim]")

    while True:
        try:
            command = Prompt.ask(
                "\n[bold green]ORION>[/bold green]"
            ).strip()

            if not command:
                continue

            try:
                if not handle(engine, command):
                    break
            except Exception as exc:
                console.print(f"[red]Operation failed: {exc}[/red]")

        except (KeyboardInterrupt, EOFError):
            console.print("\n[cyan]ORION shutting down.[/cyan]")
            break


if __name__ == "__main__":
    main()
