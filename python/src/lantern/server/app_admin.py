"""Pairing and administration (SPEC.md § 5): the routes `LanternApp` mounts for them."""

from __future__ import annotations

import inspect
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from lantern import signatures as sig
from lantern._base import SCHEMA, DocumentError, JSONObject
from lantern._generated.models import (
    AdminPairingDecision,
    AdminUserCreate,
    AdminUserUpdate,
    InvitationCreate,
    PairingRequest,
)
from lantern.limits import NOTE, printable
from lantern.server.accounts import (
    ACCOUNT_NAME,
    SCOPES,
    AccountError,
    Device,
    Invitation,
    Suspension,
    key_suspended,
    ordered_scopes,
    parse_time,
    utc,
)
from lantern.server.app_base import AppBase
from lantern.server.app_common import (
    INVITATION_DAYS,
    INVITATIONS_LIMIT,
    _cap,
    _client_app,
    _device_key,
    _device_name,
    _no_content,
    suspension_doc,
    suspension_given,
)
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    json_response,
    not_found,
    read_document,
)
from lantern.server.library import Account
from lantern.server.pairing import SuspendedKey, slow_down


class AdminRoutes(AppBase):
    """The routes of Pairing and administration (SPEC.md § 5)."""

    # Pairing (SPEC.md § 5.2, § 5.4, § 5.5).

    def verify_url(self, request: ServerRequest) -> str:
        if "://" in self.verify:
            return self.verify
        try:
            return request.origin(self.scheme) + self.verify
        except ValueError:
            raise bad_request("No Host this server can read.") from None

    def h_pair_start(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.desk is not None
        assert self.accounts is not None
        raw = read_document(request)
        try:
            doc = PairingRequest.from_json(raw, "the body")
        except DocumentError as e:
            raise bad_request(
                "A pairing request is {schema, device, scopes, key?, invitation?, app?, agreed?, "
                f"agreed_services?}}: {e}"
            ) from None
        device, app = _device_name(doc.device), _client_app(doc.app)
        known = ordered_scopes(doc.scopes)
        if not known:
            raise bad_request("scopes names none of " + ", ".join(SCOPES) + ".")
        key = None
        if doc.key is not None:
            key = _device_key(doc.key.alg, doc.key.public_key)
        elif self.binds(request):
            raise ProblemError(
                400,
                "key_required",
                "This server binds every token to a device key: send one (key: {alg: ed25519, public_key}).",
                title="Device key required",
            )
        wait = self.pair_limiter.hit(request.remote)
        if wait:
            raise slow_down(wait, "Too many pairing requests from this address.")
        required = self.telemetry.settings.required if self.telemetry is not None else ()
        if self.telemetry is not None and self.telemetry.lacking(doc.agreed):
            # Before an invitation is spent, and without a code (L-5.10-73); never for a section (L-5.10-74).
            raise self.agreement_required("This server only pairs a device whose user agreed to what it requires.")
        agreed = tuple(c for c in required if c in (doc.agreed or ()))
        services = self.services_asked()[0]
        if any(s in known and s not in (doc.agreed_services or ()) for s in services):
            # Likewise before an invitation is spent (L-5.12-9).
            raise self.agreement_required(
                "This server only pairs a device whose user agreed to the services it requires."
            )
        agreed_services = tuple(s for s in services if s in (doc.agreed_services or ()))
        if doc.invitation is not None and key is not None and key_suspended(self.accounts, key):
            # Before the invitation is spent (L-5.11-11)
            raise ProblemError(403, "account_frozen", "This device is suspended.", title="Account frozen")
        invitation: Invitation | None = None
        if doc.invitation is not None:
            wait = self.attempts.wait(request.remote)
            if wait:
                raise slow_down(wait, "Too many attempts at invitations from this address.")
            invitation = self.accounts.redeem(doc.invitation)
            if invitation is None:
                self.attempts.record(request.remote)
                raise ProblemError(
                    410, "gone", "This invitation is unknown, expired, revoked or used up.", title="Invitation gone"
                )
        entry = self.desk.start(
            device,
            known,
            key,
            waiting=invitation is None,
            app=app,
            agreed=agreed,
            agreed_services=agreed_services,
        )
        if invitation is not None:  # approved at once, as the invitation says (SPEC.md § 5.5)
            self.desk.approve(entry, invitation.user, invitation.scopes, invitation.rating_cap, invitation.id)
        verify = self.verify_url(request)
        complete = verify + ("&" if "?" in verify else "?") + "code=" + entry.code
        response = json_response(
            request,
            {
                "schema": SCHEMA,
                "code": entry.code,
                "verify": verify,
                "verify_complete": complete,
                "poll": f"{self.base}/v1/pairing/{entry.poll}",
                "interval": entry.interval,
                "expires": self.desk.expires,
            },
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    def h_pair_poll(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.desk is not None
        entry = self.desk.peek(args[0])
        if entry is not None and entry.key is not None:  # a pairing with a key polls signed by it (SPEC.md § 5.4)
            self.verify_signature(request, entry.key, with_token=False)
        doc = self.desk.answer(args[0])
        # While it waits, 202: where it stands, and the seconds left (L-5.2-19).
        response = json_response(request, doc, 200 if "token" in doc else 202)
        response.headers["Cache-Control"] = "no-store"
        return response

    # Administration (SPEC.md § 5.7).

    def _user_doc(self, name: str) -> JSONObject:
        assert self.accounts is not None
        user = self.accounts.user(name)
        if user is None:
            raise not_found("No such account.")
        doc: JSONObject = {
            "name": user.name,
            "state": "frozen" if user.frozen else "active",
            "scopes": list(user.scopes),
            "devices": len(self.accounts.devices(user.name)),
            "created": user.created,
        }
        if user.frozen:
            kept = user.suspension or Suspension()
            doc["suspension"] = {**suspension_doc(kept), "messages": kept.messages}
        return doc

    @staticmethod
    def _scopes(values: Sequence[str] | None, what: str = "scopes") -> tuple[str, ...]:
        if values is None or any(v not in SCOPES for v in values) or len(set(values)) != len(values):
            raise bad_request(f"{what} is a list of scopes: " + ", ".join(SCOPES) + ".")
        return ordered_scopes(values)

    def h_admin_users(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        if request.method != "POST":
            docs = [self._user_doc(u.name) for u in self.accounts.users()]
            return self._admin_page(request, docs, self.cursors.scope("admin-users"), lambda d: (str(d["name"]),))
        raw = read_document(request)
        if "password" in raw:
            raise bad_request("An account made here has no password (SPEC.md § 5.7).")
        try:
            doc = AdminUserCreate.from_json(raw, "the body")
        except DocumentError as e:
            raise bad_request(f"An account is {{schema, name, scopes, state?}}: {e}") from None
        state = doc.state or "active"
        if not ACCOUNT_NAME.match(doc.name) or state not in ("active", "frozen"):
            raise bad_request("name is 1 to 64 letters, digits, '.', '_' and '-'; state is active or frozen.")
        try:
            self.accounts.create_user(doc.name, self._scopes(doc.scopes), state)
        except AccountError as e:
            raise ProblemError(e.status, e.code, e.detail) from None
        return json_response(request, {"schema": SCHEMA, **self._user_doc(doc.name)}, 201)

    def h_admin_user(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        if request.method == "DELETE":
            return self.delete_user(request, account, args[0])
        raw = read_document(request)
        try:
            doc = AdminUserUpdate.from_json(raw, "the body")
        except DocumentError as e:
            raise bad_request(f"A change is {{schema, state?, scopes?}}: {e}") from None
        if doc.state is None and doc.scopes is None:
            raise bad_request("Give state (active or frozen), scopes, or both.")
        if doc.state is not None and doc.state not in ("active", "frozen"):
            raise bad_request("state is active or frozen.")
        scopes = None if doc.scopes is None else self._scopes(doc.scopes)
        suspension = None
        if "suspension" in raw:
            if doc.state != "frozen":
                raise bad_request("suspension comes with state: frozen (SPEC.md § 5.11).")
            suspension = suspension_given(raw["suspension"])
            # A store written before suspensions still serves: a plain freeze says nothing it would lose.
            if "suspension" not in inspect.signature(self.accounts.update_user).parameters:
                if suspension != Suspension():
                    raise bad_request("This server keeps no reason for a suspension.")
                suspension = None
        try:
            if suspension is None:
                self.accounts.update_user(args[0], state=doc.state, scopes=scopes)
            else:
                self.accounts.update_user(args[0], state=doc.state, scopes=scopes, suspension=suspension)
        except AccountError as e:
            raise ProblemError(e.status, e.code, e.detail) from None
        if self.hub is not None:
            self.hub.wake()  # a frozen account's streams and long polls end
        return json_response(request, {"schema": SCHEMA, **self._user_doc(args[0])})

    def delete_account(self, name: str) -> None:
        """Deletes an account and what is kept for it (SPEC.md § 5.7): its devices, invitations, pairings not yet
        collected, save backups, its apps' backups (whatever their mode), telemetry, requests, pickups, activity,
        messages, sync data and events; its permits are withdrawn (§ 27.3). Its tokens end at once, the rest goes when
        the requests under way have ended, which this waits for, and its streams end at their next wake. For a server's
        own pages; the administration API's DELETE does the same after its checks. AccountError 404 for an unknown
        account, 409 for one the store will not delete."""
        assert self.accounts is not None
        self.accounts.delete_user(name)
        self._underway.settle()  # a request that had read its token may still write for it
        if self.desk is not None:
            self.desk.forget_user(name)
        if self.sync is not None:
            self.sync.forget(name)
        if self.saves is not None:
            with self._saves_lock:
                self.saves.forget(name)
        if self.app_backups is not None:
            with self._app_backups_lock:
                self.app_backups.forget(name)
        if self.telemetry is not None:
            self.telemetry.forget(name)
        if self.requests is not None:
            with self._requests_lock:
                self.requests.forget(name)
        if self.pickups is not None:
            with self._pickups_lock:
                self.pickups.forget(name)
        if self.groups is not None:
            with self._groups_lock:
                self.groups.erase(name)
        if self.permits is not None:
            self.permits.forget(name)
        if self.activity is not None:
            self.activity.forget(name)
        if self.messages is not None:
            with self._messages_lock:
                self.messages.forget(name)
                self._sweep_message_images()
        if self.hub is not None:
            self.hub.forget(name)
            self.hub.wake()

    def delete_user(self, request: ServerRequest, account: Account, name: str) -> ServerResponse:
        """DELETE an account (SPEC.md § 5.7): confirmed by its name (400 otherwise), never the caller's own
        (409); its devices, invitations, pairings not yet collected, save backups, its apps' backups, telemetry,
        requests, pickups, activity, messages, sync data and events go at once, and its streams end at their next wake
        (L-5.7-6, L-5.7-7, L-18.1-8)."""
        assert self.accounts is not None
        if self.accounts.user(name) is None:
            raise not_found("No such account.")
        if request.query.get("confirm") != name:
            raise bad_request("confirm repeats the account's name: ?confirm=<name> (SPEC.md § 5.7).")
        if name == account.name:
            raise ProblemError(409, "conflict", "An admin does not delete the account they use.")
        try:
            self.delete_account(name)
        except AccountError as e:
            raise ProblemError(e.status, e.code, e.detail) from None
        return _no_content(request)

    @staticmethod
    def device_doc(device: Device) -> JSONObject:
        """A device as the administration API shows it: never its token, nor the token's hash."""
        doc: JSONObject = {
            "id": device.id,
            "user": device.user,
            "device": device.device,
            "scopes": list(device.scopes),
            "created": device.created,
            "bound": device.bound,
        }
        if device.key is not None:
            doc["key"] = sig.short_fingerprint(device.key)
        if device.rating_cap is not None:
            doc["rating_cap"] = device.rating_cap.to_json()
        if device.app is not None:
            doc["app"] = device.app.to_json()
        for k, v in (("invitation", device.invitation), ("expires", device.expires), ("last_used", device.last_used)):
            if v is not None:
                doc[k] = v
        return doc

    def h_admin_devices(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        user = request.query.get("user")
        docs = [self.device_doc(d) for d in self.accounts.devices(user)]
        return self._admin_page(
            request,
            docs,
            self.cursors.scope("admin-devices", user),
            lambda d: (str(d["user"]), str(d["created"]), str(d["id"])),
        )

    def h_admin_device(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        if not self.revoke_device(args[0]):
            raise not_found("No such device.")
        return _no_content(request)

    def h_admin_pairings(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.desk is not None
        docs: list[JSONObject] = []
        for e in self.desk.waiting():
            doc: JSONObject = {
                "id": e.id,
                "code": e.code,
                "device": e.device,
                "scopes": list(e.scopes),
                "created": e.created,
                "expires": e.expires,
            }
            if e.key is not None:
                doc["key"] = sig.short_fingerprint(e.key)
            if e.app is not None:
                doc["app"] = e.app.to_json()
            if e.agreed:
                doc["agreed"] = [*e.agreed]
            if e.agreed_services:
                doc["agreed_services"] = [*e.agreed_services]
            docs.append(doc)
        return self._admin_page(
            request, docs, self.cursors.scope("admin-pairings"), lambda d: (str(d["created"]), str(d["id"]))
        )

    def h_admin_pairing(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.desk is not None
        assert self.accounts is not None
        try:
            doc = AdminPairingDecision.from_json(read_document(request), "the body")
        except DocumentError as e:
            raise bad_request(f"A decision is {{schema, decision, user?, scopes?, rating_cap?}}: {e}") from None
        entry = self.desk.by_id(args[0])
        if entry is None:
            raise not_found("No such pairing waiting: approved, refused or expired.")
        if doc.decision == "refuse":
            self.desk.refuse(entry)
            return _no_content(request)
        if doc.decision != "approve":
            raise bad_request("decision is approve or refuse.")
        name = doc.user or account.name
        if name is None or self.accounts.user(name) is None:
            raise bad_request(f"No account named {str(name)[:64]}.")
        scopes = None if doc.scopes is None else self._scopes(doc.scopes)
        try:
            self.desk.approve(entry, name, scopes, _cap(doc.rating_cap))
        except SuspendedKey as e:
            raise ProblemError(409, "conflict", str(e)) from None
        return _no_content(request)

    def invitation_doc(self, request: ServerRequest, inv: Invitation) -> JSONObject:
        verify = self.verify_url(request)
        query = f"invitation={inv.code}" + (f"&spki={self.spki.lower()}" if self.spki else "")
        doc: JSONObject = {
            "id": inv.id,
            "code": inv.code,
            "link": verify + ("&" if "?" in verify else "?") + query,
            "user": inv.user,
            "scopes": list(inv.scopes),
            "expires": inv.expires,
            "devices": inv.devices,
            "used": inv.used,
            "created": inv.created,
        }
        if inv.rating_cap is not None:
            doc["rating_cap"] = inv.rating_cap.to_json()
        if inv.note is not None:
            doc["note"] = inv.note
        return doc

    def h_admin_invitations(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        if request.method != "POST":
            docs = [self.invitation_doc(request, i) for i in self.accounts.invitations()]
            return self._admin_page(
                request, docs, self.cursors.scope("admin-invitations"), lambda d: (str(d["created"]), str(d["id"]))
            )
        try:
            doc = InvitationCreate.from_json(read_document(request), "the body")
        except DocumentError as e:
            raise bad_request(f"An invitation is {{schema, user, scopes, expires, devices, …}}: {e}") from None
        user = self.accounts.user(doc.user)
        if user is None:
            raise bad_request("user is the account the devices join, which exists.")
        scopes = self._scopes(doc.scopes)
        if not scopes or any(x not in user.scopes for x in scopes):
            raise bad_request("scopes are some of the account's own (SPEC.md § 5.5).")
        expires = parse_time(doc.expires)
        now = datetime.now(UTC)
        if expires is None or not now < expires <= now + timedelta(days=INVITATION_DAYS):
            raise bad_request(f"expires is an RFC 3339 time in the next {INVITATION_DAYS} days (SPEC.md § 5.5).")
        if not 1 <= doc.devices <= 100:
            raise bad_request("devices is how many devices may redeem it, 1 to 100.")
        if doc.note is not None and (printable(doc.note, NOTE) != doc.note or "\n" in doc.note):
            raise bad_request("note: 120 bytes at most, without control characters.")
        if len(self.accounts.invitations()) >= INVITATIONS_LIMIT:
            raise slow_down(3600, f"At most {INVITATIONS_LIMIT} invitations at once.")
        inv = self.accounts.create_invitation(
            user.name, scopes, utc(expires), doc.devices, rating_cap=_cap(doc.rating_cap), note=doc.note
        )
        return json_response(request, {"schema": SCHEMA, **self.invitation_doc(request, inv)}, 201)

    def h_admin_invitation(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        if not self.accounts.revoke_invitation(args[0]):
            raise not_found("No such invitation.")
        return _no_content(request)
