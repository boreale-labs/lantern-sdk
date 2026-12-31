"""One's own account and its activity (SPEC.md § 5.8), and the server's icon (§ 4.2): the routes `LanternApp` mounts
for them."""

from __future__ import annotations

from collections.abc import Sequence

from lantern import ratings
from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._generated.models import AccountDeviceUpdate, AccountUpdate
from lantern.http import Headers
from lantern.server.accounts import AccountError, Device, User, ordered_scopes
from lantern.server.app_base import AppBase
from lantern.server.app_common import IMMUTABLE, _client_app, _device_name, _epoch, _no_content
from lantern.server.files import file_response
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    json_response,
    not_found,
    read_document,
    unauthorized,
)
from lantern.server.library import Account


class AccountRoutes(AppBase):
    """The routes of one's own account (SPEC.md § 5.8)."""

    def h_server_icon(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """The server's icon, for whoever reaches it (L-4.2-14): its address holds its SHA-256, and never changes."""
        icon = self.about.icon_file if self.about is not None else None
        if self.about is None or icon is None or args[0] != self.about.icon_name():
            raise not_found("No such image.")
        if icon.etag in [t.strip().removeprefix("W/") for t in (request.header("If-None-Match") or "").split(",")]:
            response = ServerResponse(304, Headers({"ETag": icon.etag}))
        else:
            response = file_response(request, icon)
            del response.headers["Vary"]  # the same for every caller
        response.headers["Cache-Control"] = "public, " + IMMUTABLE
        return response

    def _me(self, account: Account) -> tuple[User, Device]:
        """The caller's account and device, as they are now."""
        assert self.accounts is not None
        user = self.accounts.user(account.name or "")
        device = next((d for d in self.accounts.devices(account.name) if d.id == account.device), None)
        if user is None or device is None:
            raise unauthorized("Unknown, revoked or expired token.", invalid_token=True)
        return user, device

    @staticmethod
    def _own_device(account: Account, user: User, device: Device) -> JSONObject:
        """A device of the caller's account, for its user: no key, no address (L-5.8-4)."""
        doc: JSONObject = {
            "id": device.id,
            "device": device.device,
            "scopes": [s for s in device.scopes if s in user.scopes],
            "bound": device.bound,
            "created": device.created,
        }
        if device.id == account.device:
            doc["current"] = True
        if device.app is not None:
            doc["app"] = device.app.to_json()
        if device.last_used is not None:
            doc["last_used"] = device.last_used
        if device.expires is not None:
            doc["expires"] = device.expires
        cap = ratings.stricter(device.rating_cap, user.rating_cap)
        if cap is not None:
            doc["rating_cap"] = cap.to_json()
        return doc

    def h_account(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """The account and the calling device; only the counts of what the token may list (L-5.8-2)."""
        assert self.accounts is not None
        user, device = self._me(account)
        owner = self.owner(account)
        doc: JSONObject = {"schema": SCHEMA, "name": user.name, "state": account.state, "created": user.created}
        totals: JSONObject = {}
        if self._may(account, "account.read"):
            doc["scopes"] = [*ordered_scopes(user.scopes)]
            totals["devices"] = len(self.accounts.devices(user.name))
        if self.saves is not None and self._may(account, "saves"):
            with self._saves_lock:
                totals["saves"] = len(self.saves.saves(owner))
        if self.requests is not None and self._may(account, "requests"):
            with self._requests_lock:
                totals["requests"] = len(self.requests.requests(owner))
        if self.app_backups is not None and self._may(account, "app_backups"):
            with self._app_backups_lock:
                totals["app_backups"] = len(self.app_backups.backups(owner))
        if self.telemetry is not None and self._may(account, "telemetry"):
            totals["telemetry"] = len(self.telemetry.entries(owner))
        if self._may(account, "messages"):
            totals["messages"], totals["unread"], quiet = self._message_totals(user.name)
            if quiet is not None:
                totals["unread_quiet"] = quiet
            if self.message_parts.views:
                doc["views"] = self._message_store().shares_views(user.name)
        doc["device"] = self._own_device(account, user, device)
        doc["totals"] = totals
        return json_response(request, doc)

    def h_account_update(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """`views`: whether the account says which messages it saw (SPEC.md § 5.9), which it alone sets (L-5.9-53)."""
        try:
            views = AccountUpdate.from_json(read_document(request), "the body").views
        except DocumentError as e:
            raise bad_request(f"views is true or false: {e}") from None
        with self._messages_lock:
            if views and not self.message_parts.views:
                raise ProblemError(403, "forbidden", "This server does not keep which messages were seen.")
            self._message_store().share_views(self.owner(account), views)
        return self.h_account(request, account, args)

    def h_account_devices(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        user, _ = self._me(account)
        docs = [self._own_device(account, user, d) for d in self.accounts.devices(user.name)]
        return self._admin_page(
            request,
            docs,
            self.cursors.scope("account-devices", user.name),
            lambda d: (-(_epoch(str(d["created"])) or 0), str(d["id"])),  # the last paired first
        )

    def h_account_device_update(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        try:
            doc = AccountDeviceUpdate.from_json(read_document(request), "the body")
        except DocumentError as e:
            raise bad_request(f"A change is {{schema, device?, app?}}: {e}") from None
        name = _device_name(doc.device) if doc.device is not None else None
        app = _client_app(doc.app)
        if name is None and app is None:
            raise bad_request("Give device (the device's new name), app, or both.")
        user, device = self._me(account)
        try:
            device = self.accounts.update_device(device.id, device=name, app=app)
        except AccountError:
            raise unauthorized("Unknown, revoked or expired token.", invalid_token=True) from None
        return json_response(request, {"schema": SCHEMA, **self._own_device(account, user, device)})

    def h_account_sign_out(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """Revokes the caller's own token (L-5.8-6), a frozen account's too (L-5.8-7); nothing else goes."""
        assert self.accounts is not None
        # A suspended device leaves its key behind, so that pairing again does not lift the suspension (L-5.11-11).
        hold = getattr(self.accounts, "hold", None)
        if hold is not None:
            _, device = self._me(account)
            if device.suspended:
                hold(device)
        self.revoke_device(account.device or "")
        return _no_content(request)

    def h_account_activity(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        user = self.owner(account)
        if request.method == "DELETE":
            if self.activity is not None:
                self.activity.forget(user)
            return _no_content(request)
        hide, cap = self.caps(account), account.rating_cap
        rated = {}
        if cap is not None and "homebrew" in self.library.families:
            rated = {(e.platform, e.id): e.ratings for e in self.library.homebrew(())}
        found = [
            i
            for i in self.activity_of(user)
            # within the token's rating cap (L-5.8-13)
            if not (i.title_id is not None and hide(i.platform or "", i.title_id))
            and not (i.homebrew is not None and ratings.hidden(rated.get((i.platform or "", i.homebrew)), cap))
        ]
        page = self.cursors.page(
            found,
            lambda i: (-i.seq,),
            size=self._size(request),
            cursor=request.query.get("cursor"),
            scope=self.cursors.scope("account-activity", user),
        )
        items: list[JSONValue] = [i.to_json() for i in page.items]
        return json_response(request, {"schema": SCHEMA, "items": items, "total": page.total, "next": page.next})
