from __future__ import annotations
from typing import Optional
from types import TracebackType
from rich.console import Console
from rich.status import Status

console = Console()


class Loader:
    """Generic CLI loading spinner and status reporter using Rich."""

    def __init__(
        self,
        title: str,
        spinner: str = "dots",
        custom_console: Optional[Console] = None,
    ) -> None:
        self.title: str = title
        self.spinner: str = spinner
        self.console: Console = custom_console or console
        self._status: Status = Status(
            f"[bold cyan]{self.title}[/bold cyan]",
            console=self.console,
            spinner=self.spinner,
        )

    def __enter__(self) -> Loader:
        """Support usage as a context manager: with Loader(...) as loader:"""
        self.start()
        return self

    def __exit__(
        self,
        exc_type: Optional[type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> None:
        """Guarantee that the spinner is stopped on exit, even on error."""
        self.stop()
        if exc_type is not None:
            self.fail(f"Interrupted: {exc_val}")

    def start(self) -> None:
        """Start the spinner animation."""
        if self.console.is_terminal:
            self._status.start()
        else:
            self.console.print(f"[cyan]... {self.title}[/cyan]")

    def stop(self) -> None:
        """Stop the spinner animation cleanly."""
        self._status.stop()

    def update(self, message: str) -> None:
        """Update current loader message while keeping the animation moving."""
        self.title = message
        if self.console.is_terminal:
            self._status.update(f"[bold cyan]{message}[/bold cyan]")
        else:
            self.console.print(f"[cyan]... {message}[/cyan]")

    def ok(self, message: str) -> None:
        """Print a success checkpoint."""
        self.console.print(f"[bold green]✔[/bold green] {message}")
        self.stop()


    def warn(self, message: str) -> None:
        """Print a warning checkpoint."""
        self.console.print(f"[bold yellow]⚠[/bold yellow] {message}")
        self.stop()

    def fail(self, message: str) -> None:
        """Print a failure checkpoint."""
        self.console.print(f"[bold red]✖[/bold red] {message}")
        self.stop()
