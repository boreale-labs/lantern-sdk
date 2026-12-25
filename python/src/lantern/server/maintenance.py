"""A maintenance, on the server's side (SPEC.md § 4.4): what the server's owner plans, and when it ends by itself.

    app = LanternApp(library, uid=…, name=…)
    app.maintenance.plan(end=time.time() + 3600, text={"en": "The shelf moves to a larger disk."})
    …
    app.maintenance.stop()

`app.maintenance.planned` is what the host keeps, to give it back to `plan()` when it starts again: a restart neither
ends a maintenance nor makes it longer (L-4.4-11).

    kept = json.dumps(dataclasses.asdict(app.maintenance.planned))   # once planned; nothing once it is None
    app.maintenance.plan(**json.loads(kept))                         # at the next start

Each process of a server has a `Maintenance` of its own: plan it in every one, with the same `start`."""

from __future__ import annotations

import math
import secrets
import threading
import time
import traceback
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from lantern._base import JSONObject
from lantern.limits import NAME, printable
from lantern.server.about import Text
from lantern.vocabulary import FAMILIES

__all__ = ["Maintenance", "Planned"]

#: How many readings of files are remembered, to let those begun before a maintenance end.
READINGS = 20_000
#: A file read in ranges is still being read this long after the last one was sent, at SLOWEST bytes per second.
BETWEEN_RANGES, SLOWEST = 600.0, 1_000_000
#: The longest `retry` and `spread` (SPEC.md § 4.4, § 18.2), in seconds.
LONGEST_RETRY = 3600


@dataclass(frozen=True)
class Planned:
    """A maintenance as planned: what `Maintenance.plan()` takes, times in Unix seconds."""

    start: float
    end: float | None = None
    text: Text | None = None
    open: tuple[str, ...] = ("events",)
    grace: float = 900
    spread: int = 60
    longest: float = 86400
    admin: bool = True
    accounts: bool = True

    @property
    def ends(self) -> float:
        """When it ends by itself."""
        return self.end if self.end is not None else self.start + self.longest

    def under_way(self, now: float) -> bool | None:
        """True while it lasts, False before, None once it is over."""
        return None if now >= self.ends else now >= self.start


class Maintenance:
    """The maintenance of a server: none, planned, or under way. Every method may be called from any thread, while the
    server runs."""

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._changed = threading.Condition(threading.RLock())
        self._planned: Planned | None = None
        self._told: tuple[Planned, bool] | None = None
        self._spread = 60
        self._listeners: list[Callable[[bool, int], object]] = []
        self._watcher: threading.Thread | None = None
        self._readings: OrderedDict[tuple[str, str], float] = OrderedDict()  # until when each is being read

    def plan(
        self,
        start: float | None = None,
        end: float | None = None,
        text: Text | None = None,
        open: Iterable[str] = ("events",),
        *,
        grace: float = 900,
        spread: int = 60,
        longest: float = 86400,
        admin: bool = True,
        accounts: bool = True,
    ) -> Planned:
        """Plans a maintenance, or changes it: from `start` (now without one) to `end`, in Unix seconds. Without an
        `end` it ends `longest` seconds after its start.

        - `text`: a few words for the server's people, 512 bytes at most; one text, or one by language.
        - `open`: the families that go on (`peers` leaves the grants, and so the mirrors).
        - `grace`: for how many seconds after the start the files begun before it still go on.
        - `spread`: over how many seconds the consoles come back, 60 to 3600: 60 suits a few, 900 a thousand.
        - `admin`: everything goes on for the scope admin, so that the owner looks before the others come back.
        - `accounts`: False while the accounts cannot be read (they are being restored): a token is then answered
          503, never 401, on the handshake too, and nobody is known to be an administrator (L-4.4-5)."""
        start = self._clock() if start is None else start
        if end is not None and end <= start:
            raise ValueError("a maintenance ends after its start")
        if not (grace >= 0 and longest > 0 and 60 <= spread <= LONGEST_RETRY):
            raise ValueError("grace is 0 or more, longest above 0, and spread 60 to 3600 seconds (SPEC.md § 4.4)")
        families = tuple(dict.fromkeys(open))
        if unknown := sorted(set(families) - set(FAMILIES)):
            raise ValueError(f"open names families of the handshake's features, not {unknown[0]!r}")
        if text is not None:
            texts = [text] if isinstance(text, str) else list(text.values())
            if not texts or any(not t.strip() or printable(t, NAME) != t for t in texts):
                raise ValueError(f"text: {NAME} bytes at most in each language, without control characters")
            text = text if isinstance(text, str) else dict(text)
        planned = Planned(start, end, text, families, grace, spread, longest, admin, accounts)
        with self._changed:
            self._planned = planned if planned.under_way(self._clock()) is not None else None
            self._spread = spread
            self.follow()
            self._watch()
        return planned

    def stop(self) -> None:
        """It is over, or called off."""
        with self._changed:
            self._planned = None
            self.follow()
            self._changed.notify_all()

    @property
    def planned(self) -> Planned | None:
        """The maintenance planned or under way; None without one."""
        with self._changed:
            self.follow()
            return self._planned

    @property
    def active(self) -> bool:
        """Whether one is under way."""
        planned = self.planned
        return planned is not None and planned.under_way(self._clock()) is True

    def listen(self, told: Callable[[bool, int], object]) -> None:
        """Calls `told(active, spread)` when a maintenance is planned, changed, begun, ended or called off (L-4.4-13),
        before any answer says so. It is called with the maintenance held: it returns at once."""
        with self._changed:
            self._listeners.append(told)
            self._watch()

    def follow(self) -> None:
        """Tells what began, ended or changed since it was last told. The server does it at each request, and a thread
        at the time planned."""
        with self._changed:
            state = self._planned.under_way(self._clock()) if self._planned is not None else None
            if state is None:
                self._planned = None
            now = (self._planned, state) if self._planned is not None and state is not None else None
            if now == self._told:
                return
            self._told = now
            for told in self._listeners:
                try:
                    told(bool(state), self._spread)
                except Exception as e:  # noqa: BLE001 - a listener that fails neither ends nor keeps a maintenance
                    traceback.print_exception(e)

    def _watch(self) -> None:
        """Has a thread tell the start and the end at their time, whoever asks something of the server."""
        if self._watcher is not None:
            self._changed.notify_all()
        elif self._planned is not None and self._listeners:
            self._watcher = threading.Thread(target=self._run, name="lantern-maintenance", daemon=True)
            self._watcher.start()

    def _run(self) -> None:
        with self._changed:
            while True:
                self.follow()
                if self._planned is None:
                    self._watcher = None
                    return
                now = self._clock()
                if self._told is not None and self._planned.under_way(now) != self._told[1]:
                    continue  # it came since the listeners were told
                due = self._planned.start if now < self._planned.start else self._planned.ends
                self._changed.wait(min(max(due - now, 0.01), 30.0))  # the clock may be set meanwhile

    def document(self) -> JSONObject | None:
        """`maintenance` for one answer, without its text and what is open; its `retry` is drawn anew (L-4.4-9)."""
        planned = self.planned
        now = self._clock()
        state = planned.under_way(now) if planned is not None else None
        if planned is None or state is None:
            return None
        doc: JSONObject = {"active": state, "start": _utc(planned.start)}
        if planned.end is not None and int(planned.end) > max(now, int(planned.start)):
            doc["end"] = _utc(planned.end)
        if state:
            left = math.ceil(planned.ends - now)
            if left > 900:  # often enough to find a server that is back early
                doc["retry"] = _draw(300, 300 + max(600, planned.spread))
            else:
                doc["retry"] = _draw(left + 1, left + planned.spread)
        return doc

    def reads(self, caller: str, file: str, length: int) -> None:
        """Notes that `length` bytes of `file` are sent to `caller`: it had begun it, if a maintenance starts."""
        until = self._clock() + BETWEEN_RANGES + length / SLOWEST
        with self._changed:
            self._readings[caller, file] = max(until, self._readings.pop((caller, file), 0.0))
            if len(self._readings) > READINGS:
                self._readings.popitem(last=False)

    def begun(self, caller: str, file: str) -> bool:
        """Whether `caller` was reading `file` when the maintenance under way started, and may go on: within its
        `grace` (L-4.4-10)."""
        with self._changed:
            planned = self._planned
            if planned is None or self._clock() >= planned.start + planned.grace:
                return False
            return self._readings.get((caller, file), 0.0) > planned.start


def _draw(least: int, most: int) -> int:
    return least + secrets.randbelow(min(most, LONGEST_RETRY) - least + 1)


def _utc(when: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(when)))
