"""What each caller sees of the library: what `LanternApp(view=…)` asks.

A rating cap (SPEC.md § 5.6) hides games by their age. A server may have other reasons to show a part of its library
to one account and not to another: games lent to one person, a shelf of the adults, a server that reads this one and is
given a choice of its games. `view` says it, for a caller:

    @dataclass(frozen=True)
    class Lent:
        titles: frozenset[str]
        def app(self, app: App) -> bool: return app.title_id in self.titles
        def title(self, platform: str, title_id: str) -> bool: return title_id in self.titles
        def homebrew(self, entry: Homebrew) -> bool: return False
        def app_gone(self, app_id: str) -> bool: return False
        def title_gone(self, platform: str, title_id: str) -> bool: return title_id in self.titles

    def view(account: Account) -> View | None:      # None: all there is
        return Lent(frozenset(lent[account.name])) if account.name in lent else None

    app = LanternApp(library, uid=…, name=…, view=view)
    app.view_changed(["lou"])       # Lou sees more, or less, from now on

What a view hides does not exist for its caller, as what a rating cap hides: it is in no list, no shelf, no event and no
change, and its sheet, its images, its files, their grants, their chunk indexes and its permits answer 404 as those of a
game the server does not have. The cap still holds: a caller gets what both let through.

- It is asked with each request, for each app of a list: it answers from memory.
- Two callers with equal views are worked out once where that is long (the permits, § 27): make a view a value, such as
  a frozen dataclass.
- What an account did itself (its activity, its telemetry, its own requests) stays its own, within its cap.
- `view_changed()` is how the clients learn that a view is not the same any more: nothing in the library changed. The
  tokens those callers hold of /v1/changes and /v1/titles/changes are then too old (410, § 6.4), so they read all again,
  and a long poll that waits answers at once. It needs the family events.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from lantern._generated.models import App, Homebrew
from lantern.server.library import Account


class View(Protocol):
    """What one caller sees. True: it is shown."""

    def app(self, app: App) -> bool: ...

    def title(self, platform: str, title_id: str) -> bool:
        """The sheet of a title, its images and its cheats: one of the library, or not."""
        ...

    def homebrew(self, entry: Homebrew) -> bool: ...

    def app_gone(self, app_id: str) -> bool:
        """An app that is not in the library any more: whether its caller is told that it left."""
        ...

    def title_gone(self, platform: str, title_id: str) -> bool:
        """The same of a title."""
        ...


#: What a caller sees; None: all there is, within its rating cap.
Viewer = Callable[[Account], View | None]
