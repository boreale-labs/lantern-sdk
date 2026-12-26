"""A server's companions (SPEC.md § 26): the routes `LanternApp` mounts for them."""

from __future__ import annotations

from collections.abc import Sequence

from lantern._base import SCHEMA, JSONObject, JSONValue
from lantern.server.app_base import AppBase
from lantern.server.companions import RETRY, CompanionAsk, CompanionAway, CompanionCode, expires_soon
from lantern.server.http import ProblemError, ServerRequest, ServerResponse, json_response, not_found
from lantern.server.library import Account
from lantern.server.pairing import slow_down
from lantern.vocabulary import INVITATION_CODE


class CompanionRoutes(AppBase):
    """The list, and an invitation for the device that asks: for a token bound to a key, and nobody else (L-26-3)."""

    def h_companions(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        items: list[JSONValue] = [c.to_json() for c in self.companions_of(account, request.remote)]
        return json_response(request, {"schema": SCHEMA, "items": items})

    def h_companion_invitation(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.companions is not None
        assert account.device is not None
        there = next((c for c in self.companions_of(account, request.remote) if c.uid == args[0]), None)
        if there is None:  # L-26.2-7
            raise not_found("No such companion.")
        scopes = tuple(sorted(account.scopes - {"admin"}))  # L-26.2-2
        wait = self.companion_limiter.hit(account.device)
        if wait > 0:  # L-26.2-5
            raise slow_down(wait, "This device asked for many invitations already.")
        ask = CompanionAsk(there, self.owner(account), account.device, account.device_name, scopes, account.rating_cap)
        try:
            made: CompanionCode | None = self.companions.invite(ask)
            retry = RETRY
        except CompanionAway as e:
            made, retry = None, e.retry_after
            self.on_error(e)
        except ProblemError:
            raise
        except Exception as e:  # noqa: BLE001 - the application's code, and another machine
            made, retry = None, RETRY
            self.on_error(e)
        if made is not None and not (INVITATION_CODE.fullmatch(made.code) and expires_soon(made.expires)):
            self.on_error(ValueError("a companion's invitation is not of § 26.2's form: it is not given"))
            made = None
        if made is None:  # L-26.2-8
            raise ProblemError(
                503,
                "unavailable",
                f"{there.name} gives no invitation for now.",
                headers={"Retry-After": str(retry), "Cache-Control": "no-store"},
            )
        doc: JSONObject = {"schema": SCHEMA, "uid": there.uid, "code": made.code, "scopes": [*scopes]}
        if account.rating_cap is not None:  # L-26.2-3
            doc["rating_cap"] = account.rating_cap.to_json()
        doc["expires"] = made.expires
        response = json_response(request, doc, 201)
        response.headers["Cache-Control"] = "no-store"  # L-26.2-6
        return response
