from __future__ import annotations

from contextlib import contextmanager

try:
    from rich.console import Console as RichConsole

    RICH_AVAILABLE = True
except ImportError:
    RichConsole = None
    RICH_AVAILABLE = False


class PlainConsole:
    def print(self, *objects, **_kwargs) -> None:
        print(" ".join(str(item) for item in objects))

    def rule(self, title: str = "", **_kwargs) -> None:
        line = "-" * 60
        if title:
            print(f"-- {title} " + "-" * max(0, 56 - len(title)))
        else:
            print(line)

    @contextmanager
    def status(self, message: str, **_kwargs):
        print(message)
        yield


def build_console(no_color: bool = False):
    if RICH_AVAILABLE:
        return RichConsole(highlight=False, no_color=no_color)
    return PlainConsole()
