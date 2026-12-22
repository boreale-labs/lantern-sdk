"""Telemetry (SPEC.md § 5.10): the routes `LanternApp` mounts for it."""

from __future__ import annotations

from collections.abc import Sequence

from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern.server.app_base import AppBase
from lantern.server.app_common import _no_content
from lantern.server.http import (
    ServerRequest,
    ServerResponse,
    bad_request,
    json_response,
    not_found,
    platform_of,
    read_document,
)
from lantern.server.library import Account
from lantern.server.telemetry import TelemetryRecords
from lantern.telemetry import CONSOLE_ID, SECTIONS, USES, read
from lantern.vocabulary import HOMEBREW_ID


class TelemetryRoutes(AppBase):
    """The routes of telemetry: the caller's account's, and nobody else's (L-5.10-25). A platform named keeps nothing
    out of what they list, give or erase: a person stops from any of their devices."""

    def _records(self) -> TelemetryRecords:
        assert self.telemetry is not None
        return self.telemetry

    @staticmethod
    def _telemetry_ids(args: Sequence[str]) -> tuple[str, str]:
        console, homebrew = args[0], args[1]
        if not (CONSOLE_ID.match(console) and HOMEBREW_ID.match(homebrew)):
            raise bad_request(
                "A console's id is 22 to 64 letters, digits, _ and -, and an app's is a homebrew's (SPEC.md § 5.10)."
            )
        return console, homebrew

    def h_telemetry(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        records, user = self._records(), self.owner(account)
        if request.method == "DELETE":
            records.stop(user)
            return _no_content(request)
        page = self.cursors.page(
            records.entries(user),
            lambda e: (-e.seq,),
            size=self._size(request),
            cursor=request.query.get("cursor"),
            scope=self.cursors.scope("telemetry", user),
        )
        items: list[JSONValue] = [records.entry_json(e) for e in page.items]
        return json_response(request, {"schema": SCHEMA, "items": items, "total": page.total, "next": page.next})

    def h_telemetry_one(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        console, homebrew = self._telemetry_ids(args)
        records, user = self._records(), self.owner(account)
        if request.method == "DELETE":
            records.stop(user, console, homebrew)
            return _no_content(request)
        if request.method == "PUT":
            return self._telemetry_put(request, account, console, homebrew)
        entry = records.entry(user, console, homebrew)
        document = records.document(user, console, homebrew)
        if entry is None or document is None:
            raise not_found("Nothing is kept of this console for this app.")
        if account.rating_cap is not None:  # as the account's activity (L-5.10-26)
            self._hide_games(account, entry.platform, document)
        return json_response(
            request,
            {"schema": SCHEMA, **records.entry_json(entry), "telemetry": {"schema": SCHEMA, **document}},
        )

    def _telemetry_put(self, request: ServerRequest, account: Account, console: str, homebrew: str) -> ServerResponse:
        platform, records = platform_of(request, required=True), self._records()
        assert platform is not None
        assert account.device is not None
        raw = read_document(request, limit=records.settings.size)
        try:
            doc = read(raw)
        except DocumentError as e:  # says which field, and nothing of what it held
            raise bad_request(f"Not a telemetry document: {e}.") from None
        entry, new = records.put(
            self.owner(account),
            console,
            homebrew,
            doc,
            platform=platform,
            device=account.device_name or account.device,
            device_id=account.device,
        )
        return json_response(request, {"schema": SCHEMA, **records.entry_json(entry)}, 201 if new else 200)

    def _hide_games(self, account: Account, platform: str, document: JSONObject) -> None:
        """Leaves out of a document the games that the caller's rating cap hides, in `apps` and in `play`."""
        hide, play = self.hides(account), document.get("play")

        def shown(games: JSONValue) -> list[JSONValue]:
            listed = games if isinstance(games, list) else []
            return [g for g in listed if isinstance(g, dict) and not hide(platform, str(g.get("title_id")))]

        if "apps" in document:
            document["apps"] = shown(document["apps"])
        if isinstance(play, dict):
            document["play"] = {**play, "titles": shown(play.get("titles"))}

    def h_telemetry_choice(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        console, homebrew = self._telemetry_ids(args)
        if args[2] not in (*USES, *SECTIONS):
            raise not_found("Neither a use nor a section of telemetry.")
        if not self._records().stop_choice(self.owner(account), console, homebrew, args[2]):
            raise not_found("Nothing is kept of this console for this app.")
        return _no_content(request)
