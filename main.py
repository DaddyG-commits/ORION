
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt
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
    console.print(Panel(
        f"[bold green]ORION[/bold green] • local-first modular assistant\n"
        f"AI provider: [cyan]{engine.ai.provider_name}[/cyan] | "
        f"Model: [cyan]{engine.ai.model or 'not configured'}[/cyan] | "
        f"Modules: [cyan]{len(engine.registry.list_modules())}[/cyan]",
        border_style="cyan"
    ))


def show_help() -> None:
    table = Table(title="ORION Command Center")
    table.add_column("Command", style="cyan")
    table.add_column("Description")

    table.add_row("ask <task>", "Send a task to the local Ollama model")
    table.add_row("modules", "List registered modules")
    table.add_row("scan", "Discover local ORION modules")
    table.add_row("status", "Show runtime configuration")
    table.add_row("help", "Display available commands")
    table.add_row("exit", "Shut down ORION")

    console.print(table)
    console.print(
        "[dim]You can also enter any question or task directly.[/dim]"
    )


def main() -> None:
    engine = OrionEngine()

    render_header(engine)
    console.print("[bold green]ORION is ready.[/bold green]")
    console.print(
        "[dim]Enter a question or task directly. Type help for commands.[/dim]"
    )

    while True:
        try:
            command = Prompt.ask(
                "\n[bold green]ORION>[/bold green]"
            ).strip()

            if not command:
                continue

            parts = command.split(maxsplit=1)
            action = parts[0].lower()
            argument = parts[1].strip() if len(parts) > 1 else ""

            if action in {"exit", "quit"}:
                console.print("[cyan]ORION shutting down.[/cyan]")
                break

            elif action == "help":
                show_help()
                continue

            elif action == "modules":
                if argument:
                    console.print("[yellow]Usage: modules[/yellow]")
                    continue

                modules = engine.registry.list_modules()

                if not modules:
                    console.print(
                        "[yellow]No approved modules registered.[/yellow]"
                    )

                for item in modules:
                    console.print(
                        f" • {item['name']} "
                        f"[{item.get('source', 'unknown')}]"
                    )
                continue

            elif action == "scan":
                if argument:
                    console.print(
                        "[yellow]Module discovery does not perform "
                        "website assessments. That is a separate capability."
                        "[/yellow]"
                    )
                    continue

                found = engine.discover_modules()
                console.print(
                    f"[green]Discovered {len(found)} candidate module(s).[/green]"
                )

                for item in found:
                    console.print(f" • {item}")
                continue

            elif action == "status":
                console.print(
                    Panel(engine.status(), title="Runtime Status")
                )
                continue

            elif action == "ask":
                if not argument:
                    console.print(
                        "[yellow]Please provide a task after 'ask'.[/yellow]"
                    )
                    continue

                task = argument

            else:
                # Ordinary text becomes a natural-language AI request.
                task = command

            try:
                response = engine.ask(task)
                console.print(
                    Panel(
                        response,
                        title="ORION AI",
                        border_style="green"
                    )
                )
            except Exception as exc:
                console.print(
                    f"[red]AI request failed: {exc}[/red]"
                )

        except (KeyboardInterrupt, EOFError):
            console.print("\n[cyan]ORION shutting down.[/cyan]")
            break


if __name__ == "__main__":
    main()
