"""What a client knows of its place in a server's line (SPEC.md § 25.5): when it may ask for a file again, and which of
the downloads that wait does it for all. No I/O; any thread may call it."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from lantern._generated.models import QueuePlace
from lantern.line import RETRY, may_take

#: How long a download that waits sleeps before it looks again, while another one asks for all.
LOOK = 1.0


class Line:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        #: Where this device stands, as the server last said; None when nothing makes it wait.
        self.place: QueuePlace | None = None
        #: How many times it was read: a download sees that another one read it since.
        self.reads = 0
        self._lock = threading.Lock()
        self._again = 0.0
        self._told = False
        self._asker: object | None = None
        self._waiting = 0

    def said(self, place: QueuePlace | None) -> None:
        """What the server just said."""
        with self._lock:
            self.place, self._told = place, False
            self.reads += 1
            if place is not None and place.state == "waiting":
                self._again, self._asker = self.clock() + (place.retry or RETRY), None
            elif place is None or place.state != "full":  # one asks first when all would wait again
                self._asker = None

    def turn_came(self) -> None:
        """The event `turn`: a file may be asked for now."""
        with self._lock:
            self._told = True

    def told(self) -> bool:
        with self._lock:
            return self._told

    def left(self, who: object) -> float | None:
        """Before `who` asks for a file: None when it may, else the seconds until it looks again; 0 when it is the one
        that asks now, for all that wait (L-25.5-3), until said(), served() or release()."""
        with self._lock:
            if self._asker is not None and self._asker is not who:
                return LOOK
            if self.place is None or self.place.state != "waiting":
                if self.place is not None and self.place.state == "full":
                    self._asker = who
                return None
            left = self._again - self.clock()
            if not may_take(self.place, 0.0, told=self._told or left <= 0):
                return left
            self._asker = who
            return 0.0

    def served(self, who: object) -> None:
        """The server sends `who` a file: nobody waits any more."""
        with self._lock:
            if self._asker is who or (self.place is not None and self.place.state != "waiting"):
                self.place, self._told, self._asker = None, False, None
                self.reads += 1

    def put_off(self, seconds: float) -> None:
        """The server did not answer who asked for all: later, another time."""
        with self._lock:
            self._again, self._told, self._asker = self.clock() + seconds, False, None

    def release(self, who: object) -> None:
        """`who` has done asking, whatever came of it."""
        with self._lock:
            if self._asker is who:
                self._asker = None

    @contextmanager
    def waits(self) -> Iterator[None]:
        with self._lock:
            self._waiting += 1
        try:
            yield
        finally:
            with self._lock:
                self._waiting -= 1

    def alone(self) -> bool:
        """Whether a single download waits."""
        with self._lock:
            return self._waiting <= 1
