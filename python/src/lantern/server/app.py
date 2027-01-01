"""The reference routes of Lantern, over a Library: what a server author
mounts in an existing app (lantern.server.flask, lantern.server.fastapi) to
serve Lantern.

    app = LanternApp(library, uid="6f1c2a8e-…", name="Living room shelf", accounts=MemoryAccounts(…))
    response = app.handle(ServerRequest("GET", "/api/lantern/v1/apps", …))

It answers the handshake (at /.well-known/lantern and <base>/v1/), the
families library (apps, what is missing, files), changes (with a journal),
sections (with a library that curates them), titles, homebrew and cheats
(reading them, and writing them with the scope cheats.write); save backups
(with a save store, § 9: in one request and by resumable upload), and
encrypted ones kept as sent (§ 9.4); requests (with a request store, § 11);
messages (with a message store, § 5.9); the apps' own backups, always encrypted
on the device (with their store, once the server's owner turns them on, § 9.5);
what the consoles say of themselves once their user agreed (telemetry, with its
store and the uses its owner makes of it, § 5.10); games left for a console (with
their store, § 23); the line of those who wait for a file (with the
application's own, § 25); the other servers of its owner, with an invitation
there for a device that asks (with the application's own, § 26); permits, for
when the server is away (with their store, § 27);
events (a stream and long polling, § 18), grants for peers (with a grant
key, § 19.3), sync (with a sync store, § 20) and chunk indexes (with a library
that cuts files, § 22); answers a browser's page of the origins it allows
(§ 2.5); and refuses the others with 404 (their features are 0).
A library whose `families` lack `library` makes a server with no library (§ 6):
it still serves the files of its homebrew, with their line, grants and permits.

Who calls is decided one of two ways:

- with `accounts` (an Accounts store, such as MemoryAccounts), LanternApp
  issues the tokens itself: pairing (§ 5.2) with or without a device key,
  signed requests checked with a replay cache and a skew (§ 5.4),
  invitations (§ 5.5), rating caps (§ 5.6) and the administration API
  (§ 5.7), and one's own account (§ 5.8). The server's approval page is its own (`approval_page()` is a
  start): it calls `desk.by_code()` and `desk.approve()`;
- with an `authenticate` hook, the server resolves its own tokens to an
  Account; one with a `key` is still checked for its signature.
"""

from __future__ import annotations

from lantern.server.app_account import AccountRoutes
from lantern.server.app_admin import AdminRoutes
from lantern.server.app_app_backups import AppBackupRoutes
from lantern.server.app_base import AppBase
from lantern.server.app_cheats import CheatRoutes
from lantern.server.app_common import ROUTES, SCOPE_OF, Route, check_content_digest
from lantern.server.app_companions import CompanionRoutes
from lantern.server.app_groups import GroupRoutes
from lantern.server.app_messages import MessageRoutes
from lantern.server.app_offline import OfflineRoutes
from lantern.server.app_pickups import PickupRoutes
from lantern.server.app_queue import QueueRoutes
from lantern.server.app_requests import RequestRoutes
from lantern.server.app_saves import SaveRoutes
from lantern.server.app_sync import SyncRoutes
from lantern.server.app_telemetry import TelemetryRoutes
from lantern.server.app_titles import TitleRoutes

__all__ = ["ROUTES", "SCOPE_OF", "LanternApp", "Route", "check_content_digest"]


class LanternApp(
    TitleRoutes,
    CheatRoutes,
    SaveRoutes,
    SyncRoutes,
    RequestRoutes,
    AccountRoutes,
    MessageRoutes,
    AppBackupRoutes,
    TelemetryRoutes,
    PickupRoutes,
    QueueRoutes,
    CompanionRoutes,
    OfflineRoutes,
    GroupRoutes,
    AdminRoutes,
    AppBase,
):
    """Lantern's read routes over a `library`.

    - `uid`: the server's UUID, which never changes; `name`: what clients show.
    - `accounts`: the server's accounts, devices and invitations; with it,
      LanternApp pairs devices and issues, checks and revokes their tokens
      (features pairing, signatures and admin). `bound_only`: issue and take
      only tokens bound to a device key (SPEC.md § 5.4). `skew`: auth.skew,
      60 to 900 seconds. `nonce_limit`: how many signed requests are remembered
      over twice the skew, so that none is taken twice (past it, 429); one
      device holds a tenth of it at most, and one network `nonce_network_limit`,
      a quarter unless told: raise it, or name the proxies, where many devices
      come by one address. `verify`: the server's approval page (a path on its
      origin, or an absolute URL), `/pair` by default. `spki`: the SHA-256 of
      the server's TLS key, which invitation links carry when no CA vouches
      for it (§ 5.5). `token_lifetime`: seconds a new token lives (none: until
      revoked). `scheme`: the scheme clients reach the server by, when a proxy
      in front of it changes it (a signature covers it). `pair_page`: the
      server's approval page at `verify` (signing the user in, then
      `desk.approve()`); without it, LanternApp serves a page that shows the
      code and the key's fingerprint and approves nothing (approval then goes
      through the administration API).
    - `authenticate`: without `accounts`, resolves a request's
      `Authorization` to an Account, or None when it is not a valid one (401).
      A request without credentials is anonymous: it gets `anonymous_scopes`
      on a `public` server, nothing on a private one.
    - `secret`: seals cursors and since tokens; give the same one to every
      process of the server, and keep it across restarts, or the tokens they
      gave are refused.
    - `events`: offer the family events (SPEC.md § 18): a stream at
      <base>/v1/events, and long polls with changes?wait=; `heartbeat`,
      `event_streams` and `wait_limit` are the handshake's limits.heartbeat,
      .event_streams and .wait. An open stream is held by the process that
      answers it. The events are kept in memory, in this process: with several processes, give them all one
      `SqliteEventHub` (and the same `secret`) as `events`, and an event emitted by one reaches the streams and
      long polls of the others. `stream_probe`: how often an idle
      stream writes a blank line, to learn that its client left.
      `library_changed()` and `emit()` send events of the server's own.
    - `grant_seed`: the 32-byte seed of the server's grant key (SPEC.md
      § 19.3), which offers the family peers: grants for the files of the
      library, valid `grant_lifetime` seconds. Keep it, and keep it for
      grants alone: peers know its public key from the handshake.
    - `sources`: names the mirrors that serve a file to the holder of its
      grant (SPEC.md § 19.7), for the caller a SourceQuery describes; see
      lantern.server.sources. The server still serves every file itself.
    - `pace`: says of the bytes a caller gets that the server holds them back, is busy or reads them from a slower
      place (Lantern-Pace, SPEC.md § 6.7), for the caller a PaceQuery describes; see lantern.server.pace.
    - `sync`: a SyncStore (MemorySync is one), which offers the family sync
      (SPEC.md § 20) to the accounts with sync.read and sync.write.
    - `saves`: a SaveStore (MemorySaveStore, FileSaveStore), which offers
      save backups (SPEC.md § 9) to the accounts with the scope saves, within
      `save_limits`; a LineageSaveStore, as both are, also keeps what each backup was made from (§ 9.6);
      `encrypted_saves`: keep backups encrypted on the device
      as they come (§ 9.4), which the server never decrypts.
      `saves_new=False` takes no new save and keeps those there are (§ 9.1).
    - `services`: what the owner requires or proposes of `app_backups` and `saves` (SPEC.md § 5.12), as
      {"saves": "proposed"}: said in the handshake's `asks`, and a required one is agreed to at pairing.
    - `requests`: a RequestStore (MemoryRequests), which offers requests
      (SPEC.md § 11) to the accounts with the scope requests;
      `answer_request()` decides one, `answer_requests()` many at once: done or declined.
    - `motd`: a line for the users of the server, and `about`: what it says of itself (a ServerAbout, SPEC.md
      § 4.2), its icon served without a token. Both are given in `language`, or in the best the caller accepts of
      those they have when they are given by language (`{"en": …, "fr": …}`).
    - `activity`: an ActivityStore (MemoryActivity, SqliteActivity), where each account's devices leave what they did
      (SPEC.md § 5.8) for `activity_days` days, 0 to 90. Without one nothing is kept, and the account's own list is
      empty: the family account comes with `accounts` anyway. `revoke_device()` signs a device out.
    - `messages`: a MessageStore (MemoryMessages, SqliteMessages), which offers messages (SPEC.md § 5.9) between the
      accounts with the scope messages and those with the scope admin, within `message_limits`; `write_message()`
      writes as the administrators do, from a server's own pages. `message_parts`, a MessageParts, says what they may
      put beyond the text (levels, displays, blocks, an image, buttons, who saw it): without one, nothing. With
      `telemetry`, `write_to_consoles()` writes to the accounts of the consoles chosen by it.
    - `app_backups`: an AppBackupStore (MemoryAppBackups, FileAppBackups) for the apps' own backups (SPEC.md § 9.5),
      which this server cannot read: it takes none in clear, and asks for no key. They are offered to the accounts
      with the scope app_backups only once the server's owner says so: `app_backups_mode` is "off" by default,
      "open", or "closed" (no new one; those kept are still given and erased), and may be set while the server
      runs. `app_backup_limits`: their size, how many are kept, and an account's bytes in all.
    - `telemetry`: a TelemetryStore (MemoryTelemetry, SqliteTelemetry) for what the accounts' consoles say of
      themselves, once their user agreed (SPEC.md § 5.10), which this server reads. `telemetry_settings`, a
      TelemetrySettings: the sections it wants, every use it makes of them (none by default: telemetry is then off),
      its size and how long it is kept. `app.telemetry` gives them to this server's own pages, and
      `app.telemetry.settings` changes them while it runs. With the use `rankings`, /v1/sections gives the accounts
      the week's rankings (SPEC.md § 6.5), and `app.rankings()` gives them to this server's own pages;
      `ranking_titles` names them by kind, each a text or one by language, that says neither who nor how many.
    - `pickups`: a PickupStore (MemoryPickups, SqlitePickups), which offers games left for a console (SPEC.md § 23) to
      the accounts with the scopes pickups and library, within `pickup_limits`: a game chosen on a phone waits for a
      console of the same account, which comes for it and has the last word. `pickups_on` turns the family off and on
      while the server runs; what is kept stays. This server's own pages leave games with `leave_pickups()`, and read
      `pickup_consoles()` and `pickups_of()`.
    - `offline`: an OfflineStore (SqliteOffline; MemoryOffline for tests), which offers permits (SPEC.md § 27) to the
      devices whose token is bound to a key: with one, a mirror or a console nearby goes on giving them the games they
      could read while this server is away. It needs `accounts` and `grant_seed`. `offline_settings`, an
      OfflineSettings, may be changed while the server runs: `on`, `lifetime` (7 days; the longest that a right taken
      back can last at a holder cut off from the server: say so where the owner sets it, L-27.7-1) and `peers`,
      whether consoles give files too, off by default. `offline_mirrors` names the mirrors that take permits, for the
      caller a MirrorQuery describes. What a device may no longer read is withdrawn at the family's next request,
      whatever took it away. `offline_away` gives the SHA-256 of the files that are away for a moment, on a disk that
      was unplugged, which are not withdrawn, or None while the library is not whole, as during a scan: the family
      then answers 503, rather than withdraw what is only not found yet.
    - `view`: what each caller sees of the library beyond its rating cap (a Viewer, lantern.server.views): a part of it
      for one account, all of it for another. What it hides does not exist for that caller. `view_changed()` says that
      it is not the same any more. It needs `events`.
    - `pages`: the pages a web site may link to (SPEC.md § 24) that this server has at its origin's root, "title" and
      "share", for the handshake: they are its own site's, and lantern.links reads their addresses.
    - `maintenance`: what the server's owner plans, starts and ends (SPEC.md § 4.4), `app.maintenance` in any case: see
      lantern.server.maintenance. While it lasts, the handshake says so, the routes it closes answer 503 `maintenance`,
      and the files begun go on for a while; every stream hears when it begins, changes and ends. A host that adds
      routes of its own asks `check_open()` first.
    - `queue`: the line of the application (a FileLine, SPEC.md § 25), asked before the bytes of a file are sent: who
      waits is told its place with a 503 `queued`, and asks again at the time it is given. `turn_came()` tells a device
      that its turn has come. LanternApp decides nothing: see lantern.server.line. It may be set while the server runs.
    - `companions`: the other servers of the same owner (a CompanionBook, SPEC.md § 26), named to the devices whose
      token is bound to a key, with an invitation there for each that asks: see lantern.server.companions.
    - `cheat_writes`: with a library that writes cheat sets (a CheatWriter,
      as MemoryLibrary is), take them from the accounts with cheats.write
      (SPEC.md § 10); without, writing answers 405.
    - `cors_origins`: the origins whose pages may read this server (SPEC.md § 2.5: "https://app.example.org"),
      or "*" for every one; none by default. An allowed origin gets Access-Control-Allow-Origin (with Vary:
      Origin) and Access-Control-Expose-Headers on every answer, errors included, and its preflights are
      answered 204 without a token. No cookie is ever read or set, and Access-Control-Allow-Credentials is
      never sent.
    - `deprecated`: routes going away, by path below the base (`/v1/...`) and `Deprecated(since, sunset, link)`: their
      answers, errors included, carry `Deprecation`, `Sunset` and `Link` (SPEC.md § 3.4, L-3.4-1, L-3.4-2).
    - `hsts`, `hsts_max_age`: Strict-Transport-Security (SPEC.md § 2, L-2-11) is sent on every answer that came over
      HTTPS (the request's scheme); `hsts=True` sends it also when TLS ends before the app (a proxy), `hsts_max_age`
      being 15552000 seconds or more (a year by default). Never over plain HTTP otherwise.
    - `uid` must be a random UUID of version 4 or 7 in lower case (§ 4.2, L-4.2-9); anything else is a ValueError.
    - A library that offers "deltas" (a ChunkSource, as MemoryLibrary(deltas=…) is) gives the chunk indexes
      of its files (SPEC.md § 22) at <base>/v1/chunks/sha256/{hex}.
    """
