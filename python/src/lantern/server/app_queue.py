"""The line for files (SPEC.md § 25): the routes `LanternApp` mounts for it. A file's own is in `app_base`."""

from __future__ import annotations

from collections.abc import Sequence

from lantern._base import SCHEMA, JSONObject
from lantern._generated.models import QueuePlace
from lantern.server.app_base import AppBase
from lantern.server.events import EVENT_SCOPES, NewEvent
from lantern.server.http import ProblemError, ServerRequest, ServerResponse, caching_headers, json_response
from lantern.server.library import Account
from lantern.server.line import place_document, turn_event


class QueueRoutes(AppBase):
    """Where a device stands, giving its place back, and its passes: the caller's alone (L-25.1-9)."""

    def turn_came(self, key: str, hold: int = 60) -> None:
        """A turn has come for a device, the `key` of its LineCaller, and waits `hold` seconds for it (10 to 600): it
        learns it by the event `turn` (SPEC.md § 18.2), when it listens, and asks for its file again without waiting."""
        self.emit_all([NewEvent("turn", turn_event(key, hold), EVENT_SCOPES["turn"])])

    @staticmethod
    def _place(request: ServerRequest, place: QueuePlace) -> ServerResponse:
        doc: JSONObject = {"schema": SCHEMA, **place_document(place)}
        response = json_response(request, doc)
        response.headers["Cache-Control"] = "no-store"  # it is of the moment (L-25.2-4)
        return response

    def h_queue(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.queue is not None
        caller = self._line_caller(request, account)
        if request.method == "DELETE":
            self.queue.leave(caller)
            headers = caching_headers(request)
            headers["Cache-Control"] = "no-store"
            return ServerResponse(204, headers)
        return self._place(request, self.queue.look(caller))

    def h_queue_pass(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.queue is not None
        place = self.queue.use_pass(self._line_caller(request, account))
        if place is None:
            raise ProblemError(409, "conflict", "This device has no place to put forward, or no pass is left.")
        return self._place(request, place)
