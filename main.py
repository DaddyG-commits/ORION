import json

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from engine import OrionEngine


console = Console()

BANNER = r'''
   ____  ____  ___ ___  _   _
  / __ \/ __ \/  _/ _ \| \ | |
 | |  | |  _/ / /| | | |  \| |
 | |__| | |  | | | |_| | |\  |
  \____/|_|  |___\___/|_| \_|
       MODULAR AI ENGINEERING
'''


def render_header(engine: OrionEngine) -> None:
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    console.print(
        Panel(
            f"[bold green]ORION[/bold green] • adaptive local AI engineering\n"
            f"AI provider: [cyan]{engine.ai.provider_name}[/cyan] | "
            f"Model: [cyan]{engine.ai.model}[/cyan] | "
            f"Components: [cyan]{len(engine.registry.list_modules())}[/cyan]",
            border_style="cyan",
        )
    )


def show_help() -> None:
    table = Table(title="ORION Command Center")
    table.add_column("Command", style="cyan")
    table.add_column("Description")

    table.add_row("ask <task>", "Send a task to local Ollama")
    table.add_row("plan <task>", "Create a structured engineering plan")
    table.add_row(
        "build <python|go> <filename> <task>",
        "Generate a component and save it for review",
    )
    table.add_row("modules", "List registered components")
    table.add_row("scan", "Discover local Python modules")
    table.add_row("status", "Show runtime and engineering status")
    table.add_row("help", "Display available commands")
    table.add_row("exit", "Shut down ORION")

    console.print(table)
    console.print(
        "[dim]You can also enter a natural-language task directly.[/dim]"
    )


def print_plan(plan: dict) -> None:
    console.print(
        Panel(
            plan.get("summary", "Engineering plan"),
            title="Engineering Assessment",
            border_style="cyan",
        )
    )

    for section in ("bottlenecks", "steps", "components_needed", "validation", "assumptions"):
        items = plan.get(section, [])

        if not items:
            continue

        console.print(f"\n[bold cyan]{section.replace('_', ' ').title()}[/bold cyan]")

        for item in items:
            if isinstance(item, dict):
                console.print(
                    " • " + json.dumps(item, ensure_ascii=False)
                )
            else:
                console.print(f" • {item}")


def handle_command(engine: OrionEngine, command: str) -> bool:
    parts = command.split(maxsplit=3)
    action = parts[0].lower()

    if action in {"exit", "quit"}:
        console.print("[cyan]ORION shutting down.[/cyan]")
        return False

    if action == "help":
        show_help()
        return True

    if action == "status":
        console.print(Panel(engine.status(), title="Runtime Status"))
        return True

    if action == "modules":
        modules = engine.registry.list_modules()

        if not modules:
            console.print("[yellow]No components registered yet.[/yellow]")
            return True

        table = Table(title="Registered Components")
        table.add_column("Name", style="cyan")
        table.add_column("Language")
        table.add_column("Status")
        table.add_column("Source")

        for item in modules:
            table.add_row(
                item["name"],
                str(item.get("language") or "unknown"),
                str(item.get("status", "unknown")),
                str(item.get("source", "unknown")),
            )

        console.print(table)
        return True

    if action == "scan":
        found = engine.discover_modules()
        console.print(
            f"[green]Discovered {len(found)} local module candidate(s).[/green]"
        )

        for name in found:
            console.print(f" • {name}")

        return True

    if action == "plan":
        task = command[len(parts[0]):].strip()

        if not task:
            console.print("[yellow]Usage: plan <task>[/yellow]")
            return True

        plan = engine.plan(task)
        print_plan(plan)
        return True

    if action == "build":
        if len(parts) < 4:
            console.print(
                "[yellow]Usage: build <python|go> <filename> <task>[/yellow]"
            )
            return True

        language, filename, task = parts[1], parts[2], parts[3]

        output_path = engine.build_component(
            language=language,
            filename=filename,
            task=task,
        )

        console.print(
            Panel(
                f"Generated component: [cyan]{filename}[/cyan]\n"
                f"Saved at: [green]{output_path}[/green]\n"
                "Status: generated; not executed",
                title="Component Created",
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
        console.print(f"[red]ORION initialization failed: {exc}[/red]")
        return

    render_header(engine)
    console.print("[bold green]ORION is ready.[/bold green]")
    console.print(
        "[dim]Enter a task or type help to see available commands.[/dim]"
    )

    while True:
        try:
            command = Prompt.ask(
                "\n[bold green]ORION>[/bold green]"
            ).strip()

            if not command:
                continue

            try:
                if not handle_command(engine, command):
                    break
            except Exception as exc:
                console.print(f"[red]Operation failed: {exc}[/red]")

        except (KeyboardInterrupt, EOFError):
            console.print("\n[cyan]ORION shutting down.[/cyan]")
            break


if __name__ == "__main__":
    main()
