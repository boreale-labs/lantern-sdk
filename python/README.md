# lantern-protocol

The Python library of the [Lantern protocol](https://github.com/boreale-labs/lantern),
the open REST/JSON protocol between console homebrews and the library
servers people run at home for their own games
([lantern.boreale.dev](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme)):
a client, a toolkit to add Lantern to an existing server, the checks both
sides share, a minimal peer, the generator of static libraries, and a
malicious test server for clients. It follows the specification's **draft
0.11**.

**Status: early, complete for draft 0.11's client and server toolkit.** The client speaks every
route of the protocol: pairing with a device key, requests signed by it
(RFC 9421), the writes, LAN discovery; event streams and long polls, files
from mirrors and peers, newer versions put together from older ones by
their chunks (differential updates), sync with its user's consent, backups
encrypted on the device, the apps' own backups, telemetry once its user
agreed, games left for a console, static libraries, and the files of a server that is away, on a
permit it signed in advance. The server toolkit offers nearly every family
of the draft: it pairs devices, checks signed requests, serves the read
routes and sections, takes cheat sets written, keeps save backups (by
resumable upload too, and encrypted ones as sent) and requests, answers
invitations, rating caps and the administration API, shows each account
its devices and what they did, carries messages between accounts and
administrators, has a line for its files, keeps the telemetry its users agreed to and the games left
for a console, sends events, makes grants, keeps
sync, chunk indexes for differential updates, permits for when it is away, and the answers a browser's
page needs (CORS); it reaches **Lantern Core +titles +homebrew +saves
+cheats +requests +admin +events +peers +sync +encrypted_saves
+app_backups +deltas +account +messages +telemetry +pickups +offline +groups**, every level of
the specification's conformance suite, whose checks of the line for files (§ 25) and of companions (§ 26) it passes too, its peer passes the suite's
`--peer`, and what its generator writes, **Lantern Static**. See
[What is not there yet](#what-is-not-there-yet). The versions are
on [the releases page](https://github.com/boreale-labs/lantern-sdk/releases), and not on PyPI yet.

## Families

The families of the specification (SPEC.md § 4.2) this library reads as a client, and serves:
✓ yes, ◐ in part, – not yet. CI checks the table
([`tools/check_matrix.py`](../tools/check_matrix.py)).

<!-- families:start -->
| Family | Client | Server |
|---|---|---|
| `library` | ✓ | ✓ |
| `titles` | ✓ | ✓ |
| `changes` | ✓ | ✓ |
| `sections` | ✓ | ✓ |
| `homebrew` | ✓ | ✓ |
| `saves` | ✓ | ✓ |
| `cheats` | ✓ | ✓ |
| `requests` | ✓ | ✓ |
| `pairing` | ✓ | ✓ |
| `signatures` | ✓ | ✓ |
| `admin` | ✓ | ✓ |
| `events` | ✓ | ✓ |
| `peers` | ✓ | ✓ |
| `sync` | ✓ | ✓ |
| `encrypted_saves` | ✓ | ✓ |
| `deltas` | ✓ | ✓ |
| `account` | ✓ | ✓ |
| `messages` | ✓ | ✓ |
| `app_backups` | ✓ | ✓ |
| `telemetry` | ✓ | ✓ |
| `pickups` | ✓ | ✓ |
| `queue` | ✓ | ✓ |
| `companions` | ✓ | ✓ |
| `offline` | ✓ | ✓ |
| `groups` | ✓ | ✓ |
<!-- families:end -->

A server may have no library of games (SPEC.md § 6), and keep saves or serve homebrew: leave `library` out of your library's `families`. `library`, `changes` and `sections` are then at 0, and the files of its homebrew are still served.

## Installing

Python 3.11 or later. The core needs nothing but the standard library;
extras add what they say. It is not on PyPI yet: take
`lantern_protocol-<version>-py3-none-any.whl` from
[the releases page](https://github.com/boreale-labs/lantern-sdk/releases).

```sh
WHEEL="./lantern_protocol-<version>-py3-none-any.whl"
pip install "$WHEEL"            # the core: models, checks, a stdlib client
pip install "$WHEEL[httpx]"     # an httpx transport, and the async client
pip install "$WHEEL[flask]"     # the Flask adapter
pip install "$WHEEL[fastapi]"   # the FastAPI adapter
pip install "$WHEEL[crypto]"    # ed25519 by `cryptography`, and encrypted saves (XChaCha20-Poly1305)
pip install "$WHEEL[dnssd]"     # DNS-SD discovery and advertising (zeroconf)
pip install "$WHEEL[keyring]"   # the device key in the system's keyring
pip install "$WHEEL[zstd]"      # zstd before Python 3.14 (3.14 has it already)
```

A device that signs its requests should install `crypto`: the pure-Python
Ed25519 works everywhere but is not constant-time, which matters for a
secret key on a device someone else can time. Encrypted saves (§ 9.4) need
it: their XChaCha20-Poly1305 is the RFC 8439 ChaCha20-Poly1305 of
`cryptography` (OpenSSL's), after HChaCha20, written here (the ARX rounds of
draft-irtf-cfrg-xchacha, no table and no branch on the key) and checked
against the draft's vector and the specification's. One audited dependency
the library already offers, rather than a second binding (PyNaCl) for one
function; the key ids, phrases and QR codes need nothing but the standard
library.

The distribution is `lantern-protocol`; the package is `lantern`.

## A client

```python
import lantern
from lantern import homebrew

with lantern.LanternClient(
    "https://shelf.example.org/", platform="switch", user_agent="MyShelf/1.0", token=TOKEN
) as client:
    hello = client.handshake()  # the server, the account, the families offered
    for app in client.iter_apps(type="base"):  # every page, cursor by cursor
        print(app.name, app.version_code)

    # What the device is missing (SPEC.md § 6.3)
    for app in client.iter_missing([("0100ABCD00010000", 0)], ["update", "dlc"]):
        client.download_app(app, f"downloads/{app.app_id}.{app.format}")

    titles = client.titles(["0100ABCD00010000", "0100EFEF00020000"])  # by 100 per request

    entry = client.homebrew_entry("org.example.frostline")
    if homebrew.verify_signature(entry) is False:
        raise SystemExit("a signature that does not verify")
    plan = homebrew.install_plan(entry)  # paths free to write, and those that need consent
    package = homebrew.pick_package(entry, "aarch64")
```

- `platform` is sent as `Lantern-Platform` on every call; `platform=` on a
  call overrides it with `?platform=`.
- `token` sets `Authorization: Bearer`, sent to the server's origin only,
  never to another host a document points at.
- Plain HTTP is refused unless the server is on a loopback address
  (SPEC.md § 2).
- `download()` writes through a `.part` file, resumes it with a `Range`,
  checks `Repr-Digest` against the document's SHA-256, hashes the bytes as
  they arrive, and renames the file only when its size and SHA-256 are
  right. A file that is not raises `IntegrityError`, and its part is
  deleted.

The async client takes the same calls (the `httpx` extra):

```python
async with lantern.AsyncLanternClient("https://shelf.example.org/", platform="switch") as client:
    async for entry in client.iter_homebrew(kind="port"):
        ...
```

### Pairing, and signed requests

A device gets its token by pairing (SPEC.md § 5.2): it makes an Ed25519 key
for the server, shows a code, the server's address and the short
fingerprint of the server's key, and polls until the user approves it on
the server's side. Its token is then bound to the key, and every request is
signed by it (§ 5.4).

```python
from lantern.pinning import FileServerStore

store = FileServerStore("servers.json")  # its owner's alone; or KeyringServerStore(), below
client = lantern.LanternClient("https://192.0.2.10:8443/", verify=False, platform="switch")
pairing = client.pair("Lea's console", ["library", "saves"])
show(pairing.code, pairing.verify, pairing.fingerprint)  # and pairing.verify_complete as a QR code
record = client.wait_for_pairing(pairing, store=store)  # the token, its key, the pinned SPKI

# Later, from what was kept:
with lantern.LanternClient.paired(store.server(record.uid)) as client:
    client.handshake().account.bound  # True: signed with the device key
```

- `verify=False` is for a LAN server whose certificate no CA vouches for:
  the client reads its key's fingerprint (`pairing.fingerprint`) for the
  user to compare, pins it as soon as the pairing starts, and from then on
  talks only over that key (`pin=`). Another key raises `PinMismatch`
  before a byte of the request is sent: an alarm, not an error to retry
  (show both fingerprints, pair again only when the user asks).
- `pair(key=False)` asks for a bearer-only token; a server may refuse it
  (`key_required`). The private key never leaves the device: a
  `ServerStore` keeps it with the token: `FileServerStore` (a file, 0600), or
  `lantern.keyring_store.KeyringServerStore()`, over the system's keyring
  (Keychain, Credential Manager, Secret Service; the `keyring` extra, SPEC.md
  § 5.4, L-5.4-5). A machine with no keyring raises `StoreUnavailable`: nothing
  falls back to a file without being asked. A file that is there but cannot be read (corrupt, or a newer
  `schema`) is never written over: the file stores raise `store.NewerOnDisk`
  (`UnreadableOnDisk` for the first), and a pins file that cannot be read does not
  answer "nothing pinned".
- The clock: the client takes the offset of the server's `Date` from the
  handshake when it is off by half the server's `auth.skew` or more, and
  signs again once, with the server's `Date`, after `signature_expired`;
  once, with a new nonce, after `signature_replayed`. Any other signature
  refusal (`SignatureRequired`, `SignatureInvalid`, with the server's
  `Accept-Signature` read in `e.accept_signature`) means pairing again.
- An invitation's link (§ 5.5) pairs at once, and pins the key it names:
  `LanternClient.from_invitation(link, "Ines's console", ["library"])`.
- The handshake shows the token's rating cap (§ 5.6): `client.rating_cap`.

#### What a server asks for, and where a pairing stands

A server's owner may **propose** a choice of telemetry, or **require** it (§ 5.10): its handshake says so to every
caller in `asks`, before any token. `lantern.asks` holds what a client does with it, and does no input or output:

```python
from lantern import NotAgreed, asks

READS = ("system", "play")  # the sections this app can read on its console
plan = asks.pairing_plan_of(client.handshake(), READS)
if plan.why == "older":  # the server requires a choice that this version does not know: no pairing
    say("This app is older than what this server asks: update it.")
elif plan.screen is not None:  # the server requires something: ask before the code
    accepted = show(plan.screen)  # the choices accepted; () when its user refused
    plan = asks.pairing_plan_of(client.hello, READS, accepted)
if plan.pair:
    pairing = client.pair("Lea's console", ["library", "account"], agreed=plan.agreed)
    record = client.wait_for_pairing(pairing, store=store, on_progress=draw)  # draw(progress): state and seconds left
```

- `plan.screen` names the lines: `required`, marked and locked, under words that say that to refuse one is not to use
  this server and that refusing sends nothing; `unread`, the required sections that this app does not read, which are
  not asked and are no refusal; `proposed`, which may start at "Yes" and say that the server proposes them;
  `optional`, which start at "No" as before; `history_days` (`None`: without a limit) and `rankings_accounts`, to say
  on the lines of `history` and `rankings`. Nothing is agreed to before the act that closes the screen.
- Where the server requires nothing, `plan.screen` is `None` and the app asks once paired, as before
  ([Telemetry](#telemetry)); what the server only proposes is then read with `asks.read_asks(hello.asks).proposed`.
- `pair(agreed=...)` sends `agreed` only to a server that requires something. It raises `NotAgreed`, and sends
  nothing, when a required use is not in it (`why` is `refused`) or when the server requires a choice that this
  version does not know (`older`): no code is asked for.
- `AgreementRequired` (403 `agreement_required`) is a server's own refusal, at the pairing or later on any route when
  the device no longer shares what is required; `e.asks` is what it asks for. The app then calls nothing of that
  server but the handshake, the account's routes and telemetry, says which choice is required and where to agree
  again, and does not ask by itself. Before a required choice is stopped, say that the server requires it and that
  the app will no longer use that server.
- `pairing.progress` is what to show under the code: `state` (`waiting`; `seen` once someone gave the code on the
  server's page; then `paired`, `refused`, `expired`, or `ended` when the server did not say which) and `left`, the
  seconds left to the code, counted by a clock that does not jump from the last time the server said. An older
  server says neither: the state stays `waiting`, and the count starts from the code's own `expires`. At the end,
  stop, say which end it was and offer a new code: ask for none without that press.

#### Services

A server may propose or require a **service** (§ 5.12), `app_backups` or `saves`, in `asks.services`; it may also
propose `groups`, never require it. Before it asks
for a code, a client asks its user about the required ones that its app offers, and sends what they accepted in
`agreed_services`, beside `agreed`:

```python
services = asks.services_plan_of(client.hello, offers=("app_backups", "saves"), answer=accepted)
if services.why is not None:
    say("Pair without this server, or update the app.")  # "refused" or "older": no code is asked for
elif services.pair:
    client.pair("Lea's Switch", scopes, agreed=plan.agreed, agreed_services=services.agreed_services)
```

`pair()` raises `NotAgreed`, and sends nothing, where a required service whose scope it asks is not in
`agreed_services`. A requirement is for pairing alone: nothing holds a paired device. Send nothing for `saves` or
`app_backups` before an act of the user for this server, proposed or required. No new save is sent to a server
closed to them (`client.saves_open()`, `limits.saves_new`).

### Writing

```python
client.save("0100ABCD00010000", archive, kind="account", profile="Lea")  # one request, Content-Digest
client.upload_save("0100ABCD00010000", "big.zip")  # resumable: chunks, HEAD, resume=
client.download_save(save, "back.zip")  # checked against its sha256
client.create_cheat("switch", "0100ABCD00010000", text, build_id="4A1B…", source="Lea")
request = client.request_title("0100FFFF00090000")
client.withdraw_request(request.id)
```

With the scope `admin`, the administration API (§ 5.7): `iter_admin_users()`,
`create_user()`, `update_user()`, `delete_user(name, confirm=…)` (the name
typed again: a slip deletes nothing; never one's own account),
`iter_admin_devices()`, `revoke_device()`, `iter_admin_pairings()` (show
each code next to the server's fingerprint), `approve_pairing(…,
rating_cap=…)`, `refuse_pairing()`, `create_invitation()`,
`revoke_invitation()`.

Each call that writes is in `AsyncLanternClient` too, awaited.

### The account, its devices and its messages

Any active device reads its own account (§ 5.8); the devices of the account and what they did ask for the scope
`account`, messages with the administrators (§ 5.9) for the scope `messages`.

```python
from lantern.client import new_client_id
from lantern.models import ClientApp, MessageSubject

pairing = client.pair("Lea's console", ["library", "account", "messages"], app=ClientApp("Paper Shelf", "2.1.0"))
...
me = client.account()  # its name, its state, this device, and the counts its scopes let it read
client.update_current_device(device="Living room", app=ClientApp("Paper Shelf", "2.2.0"))
for device in client.iter_account_devices():  # `current` is true on this one
    ...
for item in client.iter_account_activity():  # downloads, backups, requests, sign-ins; client.erase_activity()
    ...
if not client.sign_out():  # the token and the key are forgotten here whatever the answer (L-5.8-8)
    warn("This device may still have access: remove it from the server's page")  # L-5.8-9
store.forget(record.uid)  # the store keeps the device key, and only it, for the next pairing with this server
client.pair("Living room", ["library"], store=store)  # the same key: a suspension is not lifted by pairing again

draft_id = new_client_id()  # kept with the draft: after a cut, the same one again gives one message (L-5.9-8)
client.send_message("Is it coming?", client_id=draft_id, subject=MessageSubject("title", "switch", title_id))
page = client.messages()  # the newest first, with `unread`; client.iter_messages() for all of them
client.mark_messages_read(page.items[0].id)  # it and every older one, on every device
client.remove_message(message_id)  # from the account's view alone
```

A message's size is counted in bytes of UTF-8 (`hello.limits.message_size`), not in characters. Show `body` and
`author` as plain text, open no address found in them unless the user asks, and do nothing because of what they
say (L-5.9-21 to L-5.9-23). With the scope `admin`, `iter_admin_messages(user=…)` reads the conversations and
`send_admin_message(body, client_id=…, user="lea")` (or `everyone=True`) answers; the event `message` says when to
read again, and never holds the text.

A message of the server may hold more than its text (§ 5.9): a level, a display, blocks, an image, buttons. Say what
your app can do, and `shown` says what to draw; a part it does not know is never an error, and the text is always
enough to read the message:

```python
from lantern.messages import Abilities, link_host, shown

able = Abilities(actions=("open_title", "link", "answer"), screens=(), most="poster", opening=True)
for message in page.items:
    s = shown(message, able)  # .level, .badge, .display ("list" … "poster"), .text ("rich" or "body"), .actions, .stop
    picture = client.message_image(message.image) if message.image else None  # checked; None: show it without
    ...  # a link: ask first, with link_host(url), and open nothing by yourself (L-5.9-44)
client.answer_message(message.id, "yes")  # one of the choices of its action "answer"; the last one counts

client.share_views(True)  # only when the user says so: the administrators then see when a message was seen
client.say_seen([message.id])  # sends nothing, and gives False, while the account did not agree (L-5.9-56)
```

`playing=True` while a game runs keeps a message out of its way. An administrator's app writes the same parts, with the
models. What the server does not announce in `hello.limits` raises `LanternError` before anything is sent, since an
older server would drop it in silence (L-5.9-27):

```python
from lantern.messages import plain_rich
from lantern.models import MessageAction, MessageBlock

blocks = [MessageBlock.from_json({"kind": "heading", "runs": [{"text": "Moon Garden is here"}]})]
choices = [{"id": "yes", "label": "Thanks"}, {"id": "no", "label": "Not mine"}]
ask = MessageAction.from_json({"kind": "answer", "choices": choices})
image = client.keep_message_image(Path("poster.jpg").read_bytes())  # PNG or JPEG; its SHA-256
sent = client.send_admin_message(
    plain_rich(blocks),
    client_id=new_client_id(),
    everyone=True,
    level="important",
    display="poster",
    expires="2027-01-10T00:00:00Z",
    rich=blocks,
    image=image,
    actions=[ask],
)  # `body` is the plain text of `rich` (L-5.9-34)
for who in client.iter_admin_message_recipients(sent.id):  # `answer`, and `seen` for those who agreed
    ...
```

What a server says of itself is `hello.about` (§ 4.2: `provider`, `text`, `website`, `account_url`), and
`client.server_icon()` gives its icon's bytes once checked, or `None`: then show something of your own. It proves
nothing of who the server is.

### One account's devices together

A household's consoles can tell each other what they know, such as the day's play time, through the server
(§ 28, feature and scope `groups`). The server keeps the latest **sealed** document of each device and reads none:
the key is made from the save key of § 9.4, which the user carries between consoles by its recovery phrase. Ask for
the scope `groups` when pairing, and send nothing before the user turned the service on for that server.

```python
from lantern import groups

key = groups.GroupKey.from_save_key(save_key, "org.example.frostline")  # a background process gets this alone
answer = client.group_exchange(key.homebrew, since=since)  # the first device listed is this one
device_id = answer.devices[0].device_id
seq = groups.next_seq(last, int(time.time()))
answer = client.group_exchange(
    key.homebrew, [key.seal(device_id, "presence", seq, groups.presence("5a0c3e11", every=60))], since=since
)
for device in answer.devices[1:]:
    for entry in device.documents:
        plain = key.open_text(device.device_id, entry.name, entry.seq, entry.sealed)  # drop what does not open
        said = groups.read_plaintext(entry.name, plain)  # None: newer or of another form, as absent
```

`lantern.groups` holds the rules every app shares: `next_seq()`, `takes()`, `is_away()`, `to_resend()`,
`judge_member()`, `day_count()` and `read_answer()`, which tells a service withdrawn from a server out of reach.
The library keeps nothing between runs: what `takes()` and `judge_member()` are given is the app's to keep.
`group_leave()` erases what this device keeps there, and `group_erase()` what every device of the account keeps.

### Games left for a console

A game chosen on a phone, or on the server's page, waits there for a console of the same account (§ 23). It is no order:
the console, and whoever holds it, has the last word. Ask for the scope `pickups` beside `library` when pairing.

```python
from lantern.client import new_client_id
from lantern.pickups import pickup_action

# On the phone. Say that a console takes the game at its next visit, and show `last_used` (L-23.2-6).
consoles = [c for c in phone.iter_pickup_consoles() if c.accept != "none"]
left = phone.leave_pickups("switch", ["0100ABCD00010000"], [consoles[0].id], client_id=new_client_id())
for no in left.refused:  # `title`, `console`, `rating_cap`, `waiting` or `full`: nothing is raised for them
    print(no.title_id, no.reason)

# On the console, once its user chose, told that the server learns what becomes of each game (L-23.1-3).
me = console.say_what_pickups_do("ask")  # where a client starts; "auto" is its user's choice alone, made there
for p in console.iter_pickups(console="current", state="open"):  # at the start, on waking, at the event `pickup`
    does = pickup_action(p, me.id, accept="ask", capped=capped, held=installed_title_ids)
    if does == "ask" and screen.asks(p.name or p.title_id, by=p.by):  # what was left, and by whom
        does = "queue"
    if does == "queue":
        queue.add(p.title_id)  # then as if its user had asked for it there: every setting, cap and question (L-23.4-3)
        console.say_pickup(p.id, "queued")  # later "installed", or "failed" with a reason such as "space"
```

- `leave_pickups()` without consoles is for all of them; after a cut, send it again with the same `client_id`.
- `pickup_action()` says `skip` for what is not this console's, or not understood, `decline` once its user takes
  none, `installed` for a game already there. `accept` is what is kept on the console, never what a server says.
- `say_pickup()` raises `Conflict` for a step the state does not allow, `NotFound` once the game is withdrawn
  (`withdraw_pickup()`, from any device of the account): drop it if it had not begun.
- Delete, move, launch or replace nothing because of one; without room, say `failed` with `space` (L-23.4-4).

### Events

```python
for event in client.events():  # Server-Sent Events (§ 18.1); one stream per server
    if event.event == "request":
        notify(event.data)  # {"id", "platform", "title_id", "status"}; read the document itself
    keep(event.id)  # a token of /v1/changes: resume from it after a restart

found, since = client.poll_events(last_id, wait=60)  # long polling (§ 18.3), for a console that sleeps
```

The stream reads its lines within § 13's bounds (an event's data is 4 KiB
at most: a longer one raises DocumentError and closes the stream), skips
an event it does not know or of a newer schema, connects again after a cut,
after twice `limits.heartbeat` of silence or after `shutdown`, waiting the
server's `retry` at least and longer while connecting fails, and resumes
with `Last-Event-ID`. A server that no longer knows that id raises `Gone`:
read again what the app shows, and iterate again. `AsyncLanternClient`
has the same, `async for event in client.events()`.

### A maintenance of the server

A server may say that it is in maintenance (§ 4.4): it still answers, and closes some families for a while.

```python
import lantern
from lantern.models import Maintenance

hello = client.handshake()  # never an error, even during one
if (m := client.maintenance) is not None:  # Maintenance(active, start, end, text, open, retry)
    screen.banner(m.text, active=m.active, end=m.end)  # plain text; `end` is a hope, not a promise

try:
    apps = list(client.iter_apps())
except lantern.InMaintenance as e:  # neither ServerError nor Unauthorized: keep the catalogue, the token, the files
    screen.pause(e.maintenance, retry=e.retry_after)
```

- What is closed is not asked for: after a first refusal the calls of those families raise `InMaintenance` at once,
  and those of the families in `m.open` go on.
- Once `retry` seconds have passed, the next call reads the handshake first, once for all that waits (threads or
  tasks). An app that shows the maintenance does it by itself: `client.handshake_due` says in how many seconds (0: now,
  `None`: nothing asks for it). The event `maintenance` of `client.events()` sets it at random over the time the server
  gives, so that a thousand consoles do not come back together.
- A user who presses "try again" is never held back: call `client.handshake()`.
- A file keeps its `.part` file. `on_maintenance` has downloads wait for the end and go on where they stopped, however
  long it takes (`patience` does not count here); without it, they raise `InMaintenance`, and the next call resumes:

```python
def wait(m: Maintenance) -> bool:  # each time the maintenance is still there; the waits also go to `on_pace`
    screen.pause(m, retry=m.retry)
    return not screen.cancelled


client = LanternClient(url, on_maintenance=wait)
```

A mirror's `503` is never the server's maintenance, and mirrors go on with the grants already given.

### Waiting one's turn

A server whose bytes are too few for all may serve some while the others wait in a line (§ 25). A file that waits has
not failed: it begins by itself when its turn comes. An app that shows it gives `on_queue`:

```python
from lantern.models import QueuePlace


def waiting(place: QueuePlace) -> bool:  # each time the server says where this device stands
    screen.waiting(place.position, place.wait, priority=place.priority)  # "4th in line, about 6 minutes"
    return not screen.cancelled


client = LanternClient(url, on_queue=waiting)
client.download_app(app, "game.nsp")  # waits however long: `patience` does not count here
```

- `position` and `wait`, in seconds, are hints: either may be None, and both may grow. `client.place` holds the last
  one, None when nothing waits.
- The server is asked again after `place.retry` seconds, or at once when the event `turn` comes to `client.events()`;
  once for all the downloads of this client (threads or tasks). Only files wait: the catalogue goes on.
- False gives the place back and raises `Queued`, neither a `ServerError` nor an `Unavailable`; the `.part` file is
  kept. A task that is cancelled does not say so to the server: call `client.leave_queue()`.
- **Without `on_queue`** the server is not told that this client can wait: it sends the bytes, slowly while others wait.

`client.queue_place()` says where this device stands before it downloads, on a server that offers `queue`: `free`,
`full` (a file asked now would wait, about `wait` seconds), `waiting` or `turn`; it takes no place.
`client.use_queue_pass()` has it go before the others for one of the account's `place.passes`: only when the user
presses the button, for this wait. `Conflict` says that there is no place, or no pass left.

### The server's companions

A person who runs several servers may have one name the others to its devices (§ 26), each with an invitation: the user
says yes once, types nothing, and the console goes on from one when the other is down.

```python
from lantern.companions import may_redeem, to_offer

if client.hello.features["companions"]:  # a token bound to a device key, and a companion where this account has a place
    for there in to_offer(client.companions(), known=my_uids, refused=said_no_to):  # once a day at most, and kept
        if not screen.ask(there.name, there.urls[0], named_by=client.hello.name):  # before anything is asked
            said_no_to.add(there.uid)  # not asked again by itself
            continue
        invitation = client.companion_invitation(there.uid)  # for this device, an hour at most: use it at once
        # connect to one of there.urls, pinned to there.spki when it has one, and read its handshake
        if may_redeem(there, its_hello.uid, its_key, vouched=a_ca_does):
            pair(there, invitation.code)  # as with any invitation, with a new key
```

- Where `may_redeem()` says no, stop there and say so: there is no way to go on anyway (L-26.3-6).
- `by_companion=True` when the server that names them is itself known only as a companion: none is offered.
- What was agreed to on one server (telemetry, sync, the games it accepts) is not on the other, and a companion that
  leaves the list stays on the device.
- A server that no longer answers may be in a companion's list at another address: `at_new_address()` says whether to
  `use` it, to `ask` first (no key was pinned), or to `stop`. Send it nothing of that server's before.
- `companion_invitation()` raises `Unavailable`, with `retry_after`, when the companion is away.

### Mirrors and peers

```python
from lantern.discovery import PeerFinder, discover_peers

peers = PeerFinder().peers(client.hello.uid)  # discovery with "peers": true, once a minute at most
client.download_from(app, "frostline.nsz", peers=peers)  # mirrors, then peers, then the server
```

`AsyncLanternClient.download_from()` is the same, awaited. Whatever gave the
bytes, they are checked by the size and SHA-256 of the server's document
before they are kept; a source that gives more than the
size or bytes that fail is left for the next, and the server's file comes
last (§ 19.1). No token, signature or cookie goes to a mirror or a peer: a
peer gets a grant, asked for once (`client.grant()`, checked against the
handshake's `peers.key` before it leaves), and plain HTTP goes only to a
private network's address. `browse_dnssd_peers()` finds `_lantern-peer._tcp`
with the `dnssd` extra.

A server may name, in the answer to a file's grant, mirrors of its own that
serve it to the holder of that grant (`sources`, § 19.7). After the
handshake of a server that gives grants, `download_from()`,
`download_delta()` and `read_checked()` ask for one and try those first, in
the server's order; `sources=False` leaves them out:

- a source whose address or `spki` is not of its form is skipped (L-19.7-5).
  Over HTTPS the certificate of the connection is checked before the grant is
  sent: by its `spki`, which stands in for the CA store, or by that store
  (L-19.7-6). It gets the grant and nothing else, and no redirect is
  followed;
- the file is read as ranges of 64 MiB, and each chunk is checked by the
  server's index before it is kept, when the file has one; without an index,
  the whole file is checked at its end;
- a mirror that lies is left at once, and for an hour for other files; one
  that refuses, does not hold the file, stops, stays silent for 10 seconds or
  slows down is left for this file. The next one goes on from the last chunk
  checked, and the server comes last: nothing is raised but what the server
  itself answers. A grant is asked for again before it expires, and once
  after a `403`;
- for a file of 100 MB or more with an index, the first three sources are
  measured, each with 4 MiB the file needs anyway, and the first is kept
  unless another is twice as fast and not under a high load (L-19.7-20,
  L-19.7-21). `client.mirror_memory` (a `MirrorMemory`, which several
  clients of one server may share) keeps the rates and who lied for an hour,
  and tells nobody.

A server or a mirror that answers `429`, or `503` with `Retry-After`, asks to come back later, which is no failure
(Annex B.2): a mirror is passed by until then and asked again, the server serving meanwhile, and the server itself is
waited for, the time it says or longer. When it asks for more than `patience` seconds (600) without having given a
byte, its error is raised, with its `retry_after`, for your app to say when to try again.

What a server says of its own pace (`Lantern-Pace`, § 6.7), and those waits, go to `on_pace`:

```python
from lantern.transfers import Heard


def heard(h: Heard) -> None:  # sha256, source ("server", "mirror", "peer"), pace, wait
    if h.wait:
        screen.later(h.wait)  # called each second of a wait; raise here to stop it
    else:
        screen.pace = h.pace  # Pace("limited", on="account", ends_in=3600), "busy", "cold", or None


client = LanternClient(url, on_pace=heard)
```

It is a hint for people: show it only once your app saw that the download waits for the network.

An installer that takes a file as it comes (§ 22.5) uses `read_checked()`,
which gives whole chunks, each already checked by the server's index. It
raises `UnusableIndex` at once for a file without one, and `IntegrityError`
at the end if the whole file is not its document's: undo what was installed,
and make nothing final before the loop ends.

```python
for chunk in client.read_checked(app):
    installer.write(chunk)
installer.commit()  # the whole file was checked too
```

A peer's certificate is its own, so a client pins it per peer `uid` (§ 19.6),
before any grant goes to it, over the connection it then uses. A peer that
speaks HTTPS announces `spki` in its reply and its TXT record (`Peer(...,
spki=...)`; the command line reads it from `--tls-cert` and shows its short
form). The states `known` and `first sight` go on (the latter pins); the
others (`unpinnable`, `changed`, `downgraded`, `unprotected`) ask the user
through `peer_chooser`, which answers `"trust-once"`, `"pin"` or `"refuse"`
(`lantern.peer_trust`: the question carries the reason in words and the short
fingerprints). With no `peer_chooser` (a transfer in the background) such a
peer is refused and the file comes from the server. Pins live in `peer_pins`
(`MemoryPeerPins`, or `FilePeerPins` for a JSON file; `all()` lists them,
`forget(uid)` drops one):

```python
from lantern.peer_trust import FilePeerPins

client = LanternClient(url, peer_pins=FilePeerPins("peers.json"), peer_chooser=ask_the_user)
```

Two consoles can join each other by a radio link of their own, with no router (§ 19.8). Its addresses
(`169.254.0.0/16`) are among a device's networks over HTTPS alone, and only while the app says that its user
opened or joined one: `LanternClient(…, peer_links=True)` (or `client.peer_links = True` for the time of the
transfer) lets the client ask the link's peers, and `Peer(…, links=True)` (`--links`) lets a peer answer them;
both are off by default (L-19.8-3). A peer that answers plain HTTP there is refused without a question, whatever
`peer_links` says, and a `plain` pin is neither used nor kept for it (L-19.8-2); a `Peer` without a certificate
neither starts on such an address nor answers one (L-19.8-1). `lantern.grants.peer_address()` says where an
address stands (`"loopback"`, `"private"`, `"link"`, `"elsewhere"`), `peer_over_link()` what a client does of a
peer there (test vectors: `vectors/peer-links.json`). Opening the link itself, on its user's request, is the
app's.

A peer's `uid` is the one it says itself: its reply's, or the `uid=` of its DNS-SD record
(`Peer.advertise_dnssd()` gives it), never the instance name, `name` or the address (§ 19.5, L-19.5-4 to 6).
A record whose `uid` is not a lower-case UUID, or that a reply from the same address contradicts, leaves
`FoundPeer.uid` at `None` (`lantern.discovery.peer_identity()`, which also takes the `uid` of a reply you asked an
older peer for: `peer_from_txt(…, reply_uid=…)`); so does a UDP reply whose `uid` is not a UUID, and the peer is
kept. A peer with no `uid` has no pin: the client looks none up and keeps none, it is `unpinnable` (HTTPS) or
`unprotected` (plain HTTP) whatever it announces, and `peer_chooser` is offered `"trust-once"` and `"refuse"`
only (`question.choices`; a `"pin"` answer is a refusal) (L-19.6-10). `peer_sources()` takes its pins by the
peer's `url`.

An app may say the oldest system it asks of the device, `min_system` (`{version, exact}`, § 6.1): a warning
that comes before the download, never a `requires` token. Give the device's system version, in the profile's
numbering, and the client says so before it reads a byte, and refuses only a version the package states itself
(`exact`), never a floor the server worked out:

```python
client.download_app(
    app,
    "frostline.nsp",
    system="17.0.2",
    on_system=lambda check: confirm(check.says),  # "system 18.1.0 or later; this device has 17.0.2"; False stops
)  # SystemTooOld when it stops, or for an exact version nobody said to go on with
check_min_system(app, "17.0.2")  # SystemCheck("ok" | "warn" | "refusable", says), with no network
system_version_from_packed(1209008128)  # "18.1.0": a Switch RequiredSystemVersion
```

Without `system` (or with one that is not dotted) nothing is checked, as without the field; a `min_system` that is
not of its form is read as absent. With `system` and no `on_system`, an exact version is refused (`SystemTooOld`)
and a floor goes on. `download_from()` and `download_delta()` take the same two arguments (`download_delta()` asks
before it reads the chunk index), and `AsyncLanternClient` too (`on_system` may be a coroutine function).
(`from lantern.system import check_min_system, system_version_from_packed`.)

### While the server is away

A server may sign in advance what a device may read (`features.offline`, § 27): with this *permit*, mirrors, and
consoles nearby when its owner allows it, go on giving games while it is unreachable. Only a token bound to a device
key has one.

```python
from lantern.offline import KeptPermit, erases

# At each refresh of the catalogue; it asks the server once a day at most, and gives back what is kept otherwise.
kept = KeptPermit.from_json(store.get("permit"))  # None when it is absent, altered, or of a later schema
try:
    kept = client.permit(kept)  # None: this server gives none any more, so erase it
except LanternError as e:
    if erases(e):  # the token was revoked, or the account frozen (L-27.6-2)
        kept = None
store.save(catalogue, permit=kept.to_json() if kept else None)  # both in one write, where the token is kept

# A file of the catalogue kept, whether the server answers or not.
client.download_without_server(app, "frostline.nsz", kept, peers=found_peers)
```

- the server is asked first, always. The permit serves when it cannot be reached, says nothing for 10 seconds, or
  answers `5xx` other than a waiting line; an answer such as `404` or `401` is raised as usual. While a holder gives,
  the server is tried again each minute, and goes on with the file from where it stands;
- the permit's mirrors come first, then two consoles at most, of a private network, over HTTPS. One that drips, or
  asks to wait for longer than `patience`, is left; a slow one alone is cut now and then to try the server. A mirror is known by
  its `spki`, or by the CA store (`holder_context=` for one of your own); a console by the card its server signed for
  its certificate, so it asks the user nothing and changes no pin (L-27.5-7). Until then it is sent no permit;
- each request is signed by the device key for the certificate the holder shows, so what a holder receives opens
  nothing elsewhere. It holds no name, token or server address;
- sizes, hashes and chunk indexes are the server's own, from the catalogue kept: a holder that lies is left, and the next
  one goes on from the last chunk checked. A clock that drifted is put right by the holder's `Date`, once, for these
  requests alone (L-27.6-5);
- without anyone to give the file, the server's own error is raised. `read_without_server()` is the same for an
  installer, as `read_checked()`.

A console that shares gives its server's *card* (`client.share_card(peer_uid, spki)`, `drop_card()` once it stops),
and asks each minute what was withdrawn: see [A peer](#a-peer).

### Differential updates

```python
old = "downloads/frostline-1.1.0.nsz"  # what the device holds: the older version's bytes, or its path
client.download_delta(app, "downloads/frostline-1.2.0.nsz", seeds=[old], peers=peers)
print(client.last_delta)  # DeltaReport(used=True, reused=…, read=…, ranges=2, resumed=0) or why the whole file was read
index = client.chunk_index(app)  # the index `app.chunks` points at, checked; chunk_index_of(sha256, size) by hash
```

A newer file is cut into chunks by `lantern-cdc-1` (§ 22.2), or by
`lantern-fixed-1` (§ 22.4), which finds little to share, and its index
(`GET <base>/v1/chunks/sha256/{hex}`, or `app.chunks.url`) lists each by its
size and SHA-256. `download_delta()` checks the index before it uses it
(its bytes against `chunks.size` and `chunks.sha256`, its schema, its
chunker, its file, its chunks: `UnusableIndex`, `lantern.chunks.read_index`),
cuts each seed the same way, takes the chunks it finds there, and reads the
others as ranges from the grant's sources, the mirrors, the peers and then
the server (§ 19), without a credential for any but the last. Each chunk is checked by its SHA-256
as it comes, the whole file by the document's before `dest` exists, never
more is written than the file's size, and never more is read of a source than
the range asked. Whatever fails (no index, a seed that changed, a source
that answers 200 to a range or sends too many or too few bytes, a chunk that
is not the one named), the whole file is read as `download_from()` does
(L-22.3-4), and `last_delta.reason` says why. A call that is killed or cut
hard (an exception the function does not catch) leaves `<dest>.part`, a
verified prefix: the next call keeps it as `<dest>.seed`, one more seed even
when you pass none, so what is there is not read again (`last_delta.resumed`
bytes); a stale or foreign part shares nothing and is harmless.
`AsyncLanternClient` has the same, awaited. The pieces are in `lantern.chunks` (the chunker, `size_for()`,
`build_index()`, `plan()`, `assemble()`; standard library only): cut at a few
megabytes a second, which is why a server cuts a file once.

A resumed upload (`upload_save(…, resume=address)`) asks HEAD for the
upload's `Lantern-Chunk-Size` and goes on in chunks of that size
(`upload_state()` gives it).

### Variants, and packages a device cannot use

```python
from lantern.variants import install_decision, prefer_variant

formats = {"nsp", "nsz"}  # the package formats this client reads
satisfies = {"fs-compression"}  # the `requires` tokens it knows and the device provides
page = client.missing(installed_ids, ["base", "update"], formats=formats, satisfies=satisfies)
for app in client.iter_apps(format="nsz"):  # an unknown format gives an empty list, never an error
    verdict, why = install_decision(app, formats, satisfies, installed=on_device)
    if verdict == "unavailable":
        print(app.name, "cannot be installed:", "; ".join(why))
best = prefer_variant(variants)  # Annex B.15: the fewest requires, then the smallest size, then the smaller id
```

A `nup` is a package a launcher runs from the SD card (Annex A.1): the client places it, it never installs it. Its
app always says `requires` `sd-launcher`, a token the client cannot check and the user gives in its settings.
`nup_files()` says where to write it and in which parts:

```python
from lantern.variants import nup_files

for path, size in nup_files(app.name, app.app_id, app.version_code, app.size, fat32=True):
    ...  # /Games/<name> [<app_id>][v<version_code>].nup, then .nup.001, .nup.002 on FAT32 (L-A.1-2, L-A.1-4)
```

Write each file as `<path>.part` first, check the SHA-256 of the whole, and only then rename (L-A.1-3). With
`as_folder=True` the parts are `….nup/00`, `01` in a folder (that folder then takes `.part`), for a launcher that
reads no `.001`.

A client that cannot install may also place an `nsp`, `nsz`, `xci` or `xcz` of the first Switch with no `requires` in
a launcher's folder (L-A.1-7 to L-A.1-11). `launcher_placeable()` says whether, `launcher_files()` where:

```python
from lantern.variants import launcher_files, launcher_placeable

if launcher_placeable(app, can_install=False):
    for path, size in launcher_files(
        folder, base_game_title, app.app_id, app.version_code, fmt=app.format, size=app.size, fat32=True
    ):
        ...  # <folder>/<title> [<app_id>][v<version_code>].<format>, in parts above 4 GiB
```

An app lists the `format` it is in, the `requires` tokens a device must
provide (on the Switch `fs-compression`, `sigpatch`, `ncz-sparse`,
`ncz-lz4`), and the versions it `includes`. One game may be listed in
several variants (the same `app_id` and `version_code`). Three rules are the
client's to keep, and `lantern.variants` applies them: it MUST NOT install a
format or a `requires` token it does not know or cannot satisfy (L-6.1-3,
L-6.1-4; list it as unavailable and say why), and MUST NOT install an
update that an installed app `includes` at its version or above (L-6.1-5).
`formats` and `satisfies` of `missing()` ask the server to leave such apps
out (None sends nothing; an empty list filters everything that needs one),
but the client checks anyway. `included(app, installed)` is the L-6.1-5
test alone.

### Which console a package is for

An app, and a homebrew's package, may say the consoles they are made for (`consoles`, § 6.1: `switch1`, `switch2`).
Absent, it is not known, never the first one; a name the client does not know is another console. What the file
itself states holds over the field.

```python
from lantern.consoles import console_check, pick_for_console, program_console

package = pick_for_console(entry, "switch2")  # of `package` and `console_packages`, the one for this console
if console_check(package, "switch2") == "other":  # "listed", or "unsaid": nothing to say
    ...  # say so before the download, then refuse or let the user choose
stated = program_console(head)  # the first bytes of the .nro received: a console, or None
console_check(package, "switch2", stated)  # again, after it
```

`prefer_variant(variants, console="switch2")` puts first the variants of an app made for this console.

### Sync

```python
from lantern.sync import Item, SyncConsent, ms

client.sync_consent = SyncConsent(server_uid, wishes=True)  # after asking the user, per profile and server
client.sync_write(
    "wishes", [Item("switch/0100ABCD00010000", ms(now), {"platform": "switch", "title_id": "0100ABCD00010000"})]
)
items, rev = client.sync_items("wishes")  # since=rev later: the changes, deletions included
client.delete_sync()  # when the user turns sync off
```

No call of `/v1/sync` leaves without a consent for that server
(`ConsentRequired`), and `installed` needs its own, by name (§ 20.1). A
read of another `generation` than the one kept means the data was deleted
since: the client drops the consent and raises `SyncReset`, and writes
nothing back (§ 20.3). `sync_write(…, if_match=True)` writes all or nothing
against the revision last read (`PreconditionFailed`, 412, otherwise).
`lantern.sync.merge()` is § 20.4's rule, for a client's own copy.

### Encrypted saves

```python
from lantern.e2e import SaveKey

key = SaveKey.generate()  # once; kept where the system keeps keys
show_once(key.phrase())  # 14 groups of 4 symbols, to write down; key.qr() for a camera
key = SaveKey.from_phrase(typed)  # BadPhrase when its check does not match
save = client.upload_encrypted_save("0100ABCD00010000", "save.zip", key)  # resumable: last_upload, last_header
client.download_encrypted_save(save, key, "back.zip")  # RefusedBackup: nothing kept
```

`lantern-save-e2e-1` (§ 9.4): a new file key and nonce for each backup,
64 KiB chunks sealed with their index and whether they are the last, so
that a chunk cut, moved, dropped or added never opens. Only the key's id
leaves the device. A resumed upload encrypts again to the same bytes from
the archive and its header, without an encrypted copy on disk. The archive is
read for the digest, then to send, then again to resume: it must be the same,
byte for byte, each time (a snapshot, or a file nothing writes), as a chunk's
nonce is its index alone (L-9.4-10). The client keeps each chunk's 16-byte tag
(`last_tags`, with `last_header`) and `e2e.ArchiveChanged` stops an upload whose
archive changed (L-9.4-11); `iter_encrypted(…, tags=)` does the same for your own loop.
`save_encrypted()` sends a small one in one request.

### Saves between consoles

A backup says what it was made from (`parents`, save ids in clear) and, encrypted, whose it is and what it holds
(`sealed`, § 9.6). Every way of sending a save takes both: `parents=None` says nothing of its line, `parents=[]`
starts one. The sealed block names the SHA-256 of the encrypted bytes, so the encrypted methods take a function of it.

```python
from lantern.e2e import SaveBlock, conclude, content_sha256, new_person_id, read_block, seal_block

person = new_person_id()  # once for each person, the same on every console where they play
holds = content_sha256((path, size, sha256) for path, size, sha256 in files)  # large files hashed as they are read
client.upload_encrypted_save(
    title_id,
    "save.zip",
    key,
    platform="switch",
    kind="account",
    parents=[base],
    sealed=lambda sha256: seal_block(key, "switch", title_id, SaveBlock(sha256, [base], person, "Lea", holds)),
)
mine = [s for s in client.saves(title_id=title_id).saves if (b := read_block(key, s)) and b.person == person]
found = conclude(mine, base)  # one person's, kind's and slot's, newest first: "same", "newer" or "ask"
```

Write a backup into a console only when its user asks. After a choice, the next backup names every head shown,
newest first, 8 at most: `parents=list(found.heads[:8])`. `read_block()` gives `None` for a block to ignore and never
stops a listing. `limits.save_lineage` says the server keeps both; a full account gets `413 too_large`.

A block can also name the copy itself (`copy` and `copy_parents`, 32 lower-case hex digits each, drawn at random when a copy is made), so that it stays the same from one console or server to another. After writing a copy into a console, name it in the next one's `copy_parents`. Sealing keeps the 8 newest and drops the oldest, then the field, rather than pass 1,024 bytes.

### An app's own backups

What an app holds of its user and is no game's save (a play history, settings,
lists), kept on a server that cannot read it (§ 9.5): the same save key and
phrase as the saves', under a wrapping key of each homebrew's own.

```python
from lantern import e2e

APP = "org.example.frostline"  # the app's own homebrew id
if client.app_backups_open():  # offered to this account, and not closed to new ones
    sealed = e2e.encrypt(key, content, homebrew=APP)
    client.send_app_backup(APP, sealed)  # after a cut, the same `sealed` again: one backup is kept

for backup in client.iter_app_backups(APP):  # the newest first
    if backup.encryption.key_id == key.key_id:  # otherwise, ask for the phrase of that key
        content = client.open_app_backup(APP, backup, key)  # RefusedBackup: nothing given
        break
client.delete_app_backup(backup)
client.delete_app_backups(APP)  # all of them, from every device
```

- `send_app_backup()` takes bytes already encrypted, never the content nor the
  key: it refuses, before anything leaves, what does not begin as a backup of
  this scheme, is above `limits.app_backup_size`, or goes to a server that does
  not offer the family (L-9.5-2) or is closed to new ones (L-9.5-23). It tells
  the server the scheme and the key's id, and nothing else (L-9.5-3).
- A closed server still gives and erases what it has:
  `client.offers("app_backups")` is `True` there, and `app_backups_open()`
  `False`.
- `open_app_backup()` compares the key's id before it downloads anything
  (L-9.5-15). A backup of another homebrew, or a save's, does not open.
- **What a backup holds** is said only once the user agreed, for this server:
  `client.app_backup_parts()` is how it asks (`"optional"`, `"proposed"`,
  `"required"`, or `None`: offer nothing). Where it asks, say that the server
  will read the kinds of data and the app's version, name them (L-9.5-27), and
  ask again once it asks more than when the user answered (L-9.5-29). Then
  `send_app_backup(APP, sealed, parts=["activity", "settings"],
  app_version="1.5.0")`: ids of kinds of data, never a name, a count or a size.
  At `"required"` nothing leaves without them.
- **One part at a time.** `reader = client.app_backup_reader(APP, backup, key)`
  opens the header and the last chunk; `reader.read(offset, length)` then
  fetches only the chunks that hold those bytes, `reader.size` being all of
  them. Where the parts are is the app's format: restore one only once its
  digest, read from inside the backup, matches (L-9.5-25).
- What only the app can do is the app's: ask before the first backup, naming
  the server (L-9.5-12), and before a restored one replaces what the device
  holds (L-9.5-18); show the phrase of a key it made before the first backup
  (L-9.5-16); ask for the phrase before it makes a new key when backups are
  already there (L-9.5-15); put no token and no key in the content (L-9.5-13).
- The scope is `app_backups`; `saves` does not give it, so a device paired
  before asks for it by pairing again.

### Telemetry

What a console says of itself (its system, its installed apps, its homebrew, its play time), to a server that asks for
it and once its user agreed, each section and each use on its own (§ 5.10). `lantern.telemetry` holds the rules, and
does no input or output; the client sends nothing outside of them.

```python
from datetime import date
from lantern import Gone, telemetry
from lantern.models import ClientApp, TelemetryPlay, TelemetryPlayTitles, TelemetrySystem

APP = "org.example.shelf"  # the app's own homebrew id
console = kept.console or telemetry.new_console_id()  # drawn at random, never from the hardware: keep it
agreed = telemetry.Agreement.from_json(kept.agreement) if kept.agreement else None
plan = client.plan_telemetry(agreed)
if plan.ask:  # name the server, each section, each use, how long a history is kept, from how many accounts a game is
    # ranked; nothing is ticked beforehand
    agreed = plan.answered(*my_screen(plan.ask))  # (sections, uses) they accepted; both empty: refused, for good
    kept.agreement = agreed.to_json()
    plan = client.plan_telemetry(agreed)

if plan.send:  # once a day at most
    week = telemetry.week_of(date(2026, 12, 14))
    document = telemetry.document(
        plan,
        ClientApp("Paper Shelf", "2.7.0"),
        system=TelemetrySystem(model="switch-oled", version="23.0.1"),  # leaves only if its user agreed to it
        play=TelemetryPlay(
            first_week=week, last_week=week, titles=[TelemetryPlayTitles(title_id="0100ABCD00010000", weeks={week: 95})]
        ),
    )
    try:
        agreed = agreed.taking(client.send_telemetry(console, APP, document, agreed))
    except Gone:  # stopped from elsewhere: their choice here too, and nothing asks again
        agreed = agreed.ended()
    kept.agreement = agreed.to_json()

client.stop_telemetry(console, APP, "play")  # one section or use; without it, all of the app's; without any, everything
agreed = agreed.without("play")
```

- `plan_telemetry()` asks for what is new only: a refused section is not asked again, and a longer history than the
  one agreed to is asked once, as are rankings from fewer accounts. A server that does not announce telemetry gets
  nothing: `ask` and `send` are `None`.
- With the use `rankings`, the screen gives `plan.ask.rankings_accounts`, and says so when it is 1: a game that one
  person plays may then show in a list. The rankings themselves are sections (§ 6.5): `telemetry.ranking_of(section)`
  says which one a shelf is, to title it in the user's language, and nothing for a kind it does not know.
- `document()` leaves out what was not agreed to, says what was refused, and raises `DocumentError` for what a server
  would not take. A section not given is not known, which is not the same as an empty one.
- All of it asks for the scope `account`, sending included: ask for it when pairing. `iter_telemetry()` and
  `telemetry_entry(console, homebrew)` give back what the server keeps.
- What only the app can do is the app's: the screen (L-5.10-6 to L-5.10-8), forgetting the agreement at sign-out, and
  keeping telemetry out of its own backups.

The section `transfers` says how fast the console downloads from this server and what slows it, without a game, a
network or a day. The app measures its downloads; `lantern.transfers` picks the cause of each and makes the section:

```python
from lantern import transfers

done = transfers.Download(
    bytes=4_200_000_000,  # what this server and its mirrors gave, never a peer (Heard.source says which)
    seconds=512,  # without the pauses, the console's sleep and the waits the server asked for
    spent={"limited": 430, "storage": 60},  # by transfers.CAUSES; waiting for bytes is "network" when no pace was said
    week=transfers.week_of(date.today()),
    link="wifi",
    bars=2,
    storage="card",
)
done.slowed_by()  # "limited": 70 % of the time or more
if done.counts():  # 200 MB and 60 s at least
    kept.downloads.append(done)  # four weeks of them, on the device
telemetry.document(plan, client_app, transfers=transfers.section(kept.downloads, date.today()))
```

### Static libraries

```python
from lantern.static import StaticLibrary

with StaticLibrary("https://lea.example.org/library/") as lib:  # or file:///…, or a folder
    todo = lib.missing([("0100ABCD00010000", 0)], ["update", "dlc"], platform="switch")
    lib.download(todo[0], "update.nsz")
```

A static library (§ 21) is read as files, as JSON whatever their type,
each file a document points at by a path relative to the root and checked
by its size and SHA-256; what is missing and the homebrew to update are
computed from the pages, by the server's rules.

Given an address that may be a server or a static library, `find_library()`
looks in § 21.3's order (L-21.3-3): the origin's `/.well-known/lantern` first,
where a handshake without `static` is a server, then `<address>/lantern.json`.
It gives a `FoundServer(root, handshake)`, a `FoundStatic(root, library)` or
`None`; an error or a document it cannot read is passed over.

### On the LAN

```python
from lantern.discovery import directed_broadcast, discover, browse_dnssd

for found in discover():  # UDP 47115 (SPEC.md § 4.1)
    print(found.name, found.url)

discover([directed_broadcast("10.0.3.7", 16)])  # a network that is not a /24
```

With no address, `discover()` and `discover_peers()` send to `255.255.255.255`
and to the broadcast address of this machine's /24.

A reply is a hint, never a proof: the client then reads the handshake over
TLS and pairs. DNS-SD (`_lantern._tcp`) needs an mDNS stack, which the
standard library has not: `browse_dnssd()` comes with the `dnssd` extra. It
looks on IPv4 and IPv6 (`ip_version="all"`, `"v4"` or `"v6"`; a host with no IPv6
stack falls back to IPv4), and a link-local address comes with its zone
(`fe80::1%eth0`, which `Found.url` writes `[fe80::1%25eth0]`).

### Transports and the request pipeline

A request is built, then given its credentials and its signer (both for the
server's origin only), then sent by a transport: `StdlibTransport`
(`http.client`, the default), `HttpxTransport` or `AsyncHttpxTransport`, or
any object with the same `send()`. `LanternClient(token=…, key=…)` sets a
`BearerToken` and a `DeviceSigner`; `signer=` takes any object with
`sign(request)`. Each transport takes `verify` and `pin` (a LAN server's
key, SPEC.md § 5.3). The standard library's checks the key once the TLS
handshake is done and before it sends; httpx's, which cannot, reads the
certificate on a connection of its own, checks its key, and trusts that
certificate alone.

The client asks for compressed JSON (`Accept-Encoding: zstd, gzip` on Python
3.14 or with the `zstd` extra, `gzip` otherwise; § 2.1) and a response decodes it as it is read, in
`lantern.client.coding`, whichever transport brought it: a transport gives
the body as it came, httpx's included. The limits of § 13 apply to the
document once decompressed, so a body that expands without end stops at its
limit. Files and event streams are asked for as they are (`identity`). A
transport of your own gives the body undecoded.

The client records what a server deprecates (`Deprecation`, `Sunset`, §
3.4) in `client.core.deprecations` and the log `lantern`, and
`lantern.client.what_fits(apps, free)` says which apps fit in the device's
free space (`installed_size`, § 6.3).

## Examples

[`examples/`](examples/) holds files run as they are, in CI, against the demo server or from their command line (`tests/test_examples.py`): [`read_library.py`](examples/read_library.py) (handshake, apps, `missing`, a verified download), [`serve_flask.py`](examples/serve_flask.py) and [`serve_fastapi.py`](examples/serve_fastapi.py) (a server in a dozen lines), [`static_library.py`](examples/static_library.py) (written, then read).

## What both sides check

- `lantern.models`: every document of `spec/schemas/v1`, as dataclasses
  generated by `tools/generate.py`. `from_json()` keeps the fields it does
  not know (`extra`), and `to_json()` gives them back.
- `lantern.documents.read()`: the `schema` rule. A document of a newer
  `schema` is absent (`None`; the client raises `NewerSchema`), never an
  error and never written back. An unknown `kind` reads as `app`
  (`entry.effective_kind`), an unknown `assets` as `user_owned`, an unknown
  genre as `other`.
- `lantern.schema.validate(name, doc)`: the strict check against the JSON
  Schemas, without a dependency.
- `lantern.limits`: SPEC.md § 13 (document size and depth, string lengths,
  manifests, tags…), which `load_json()` keeps to.
- `lantern.digest`: streamed SHA-256, `Repr-Digest` and `Content-Digest`.
- `lantern.homebrew`: manifest paths, the canonical bytes of § 8.2 and § 8.4,
  signatures, install plans, architectures, ports' data (`launch_check()`)
  and requirements (`offer()`: offer, warn or refuse).
- `lantern.profiles`: Annex A, per platform: id forms, `version_code`,
  roots, architectures, cheat paths. Only the Switch's profile is complete.
- `lantern.pinning`: the key pinned per homebrew id (`KeyPins`), and the
  servers a client paired with (`ServerStore`), each an interface with a
  memory and a file implementation.
- `lantern.signatures`: device keys, and requests signed and checked as
  SPEC.md § 5.4 says; `lantern.spki`: a certificate's key fingerprint
  (§ 5.3); `lantern.ratings`: rating caps (§ 5.6). The specification's
  vectors (`signatures`, `ed25519-refused`, `spki`, `rating-caps`) pass byte
  for byte.
- `lantern.consoles`: the console a package is made for (§ 6.1), and what a
  program states of it; `lantern.icon`: a server's icon checked before it is
  decoded (§ 4.2). The vectors `consoles` and `server-icon` pass.
- `lantern.store`: files kept by the `schema` rule (a newer file is never
  written over; unknown keys are kept).
- `lantern.events`: the Server-Sent Events parser, bounded, and the reading
  rule of § 18.1; `lantern.grants`: grants made and checked (§ 19.3), and
  the addresses plain HTTP may reach (§ 19.2); `lantern.sync`: the merge
  rule (§ 20.4) and consent; `lantern.canonical`: canonical JSON (§ 2.3, RFC
8785: members sorted by UTF-16 code units, numbers as ECMAScript writes
them); `lantern.chunks`: differential updates (§ 22); `lantern.e2e`:
encrypted saves (§ 9.4);
  `lantern.missing`: what a device is missing, for a server and for a
  static library's reader. The vectors `encrypted-saves`, `app-backups`, `grants`,
  `sync-merge`, `static-layout`, `canonical-json` and `chunks` pass byte
  for byte.
- Nothing is served of the platform `web` (Annex A.7): a browser installs
  nothing. `MemoryLibrary` and `LanternApp(platforms=…)` refuse it, and the
  handshake never lists it.

## Adding Lantern to a Flask app

The app implements a `Library`: its apps, titles, homebrew, cheat sets and
files (`MemoryLibrary` is one, in memory). `LanternApp` answers the routes
over it; `init_app()` mounts them.

```python
from flask import Flask
from lantern.server import Account, LanternApp, MemoryLibrary
from lantern.server.flask import init_app

library = MemoryLibrary(base="/api/lantern")
library.add_app_file(
    "games/frostline.nsp",
    platform="switch",
    title_id="0100ABCD00010000",
    app_id="0100ABCD00010000",
    type="base",
    version_code=0,
    name="Frostline Tales",
    format="nsp",
)


def authenticate(request):  # Authorization: Bearer <token>
    account = my_accounts.by_token(request.header("Authorization"))
    return Account(scopes=frozenset(account.scopes), name=account.name) if account else None


app = Flask(__name__)
init_app(app, LanternApp(library, uid=SERVER_UID, name="Living room shelf", authenticate=authenticate, secret=SECRET))
```

FastAPI is the same with `lantern.server.fastapi.include(app, lantern_app)`.

Behind a reverse proxy, name it: `init_app(app, lantern_app, trusted_proxies=["10.0.0.0/8"])` (and `include(…,
trusted_proxies=[…])`). The limiters of pairing and of event streams then key a client by its `X-Forwarded-For`
address, as far as these proxies vouch for it; by default none is trusted and the socket's address is the key,
so without this every client shares the proxy's allowance, and a client's own header never picks its key.

### What the server says of itself

```python
from lantern.server import LanternApp, ServerAbout

about = ServerAbout(
    provider="Lea",
    text={"en": "The games I lend.", "fr": "Les jeux que je prête."},
    icon=Path("shelf.png").read_bytes(),  # a square PNG or JPEG, not animated, 64 to 512 pixels, 256 KiB at most
    website="https://lea.example.org/",
    account_url="https://lea.example.org/account",
)
app = LanternApp(library, uid=SERVER_UID, name="Living room shelf", about=about, motd={"en": "Closed on Sunday."})
```

It is in the handshake of every caller, with or without a token (§ 4.2): put in it only what may be public. The
icon is served at an address that holds its SHA-256, without a token. `motd` and `text` are one text, in `language`,
or one per language, given in the best the caller accepts.

### A maintenance

```python
import dataclasses, json, time

app.maintenance.plan(
    start=time.time() + 3600,  # now without it; planned, it is announced and closes nothing yet
    end=time.time() + 3 * 3600,  # without it, it ends by itself after `longest` (a day)
    text={"en": "The shelf moves to a larger disk.", "fr": "Les jeux changent de disque."},
    open=("events", "saves"),  # the families that go on; `peers` leaves the grants, and so the mirrors
    spread=900,  # over how many seconds the consoles come back: 60 for a few, 900 for a thousand
)
app.maintenance.stop()  # over, or called off
```

The handshake says it, the streams of events hear of it, and what is closed answers `503` with the code `maintenance`
and a `Retry-After` drawn for each answer (§ 4.4). It begins and ends by itself, and:

- **the owner is never locked out**: everything goes on for the scope `admin` (`admin=False` changes it), and
  `plan()` and `stop()` are calls of your program, which needs no token;
- **the files begun before it go on** for `grace` seconds (900);
- **`accounts=False`** says that the accounts cannot be read, while they are restored: a token gets `503`, never a
  `401` that would have the consoles forget it. Nobody is known as an administrator then;
- **a restart forgets it, unless you keep it**, and one kept ends at the time it had:

```python
planned = app.maintenance.planned  # None without one, or once it is over
Path("maintenance.json").write_text(json.dumps(planned and dataclasses.asdict(planned)))

if kept := json.loads(Path("maintenance.json").read_text()):  # at the next start
    app.maintenance.plan(**kept)
```

Each process of a server has its own `Maintenance`: plan it in every one, with the same `start`. A host that adds
routes, or serves the files itself, calls `app.check_open(request, account, "library", file=app_id, length=size)` once
it knows the caller: it raises the `503` when the family is closed.

### A line for the files

A server that cannot send its files to everyone at a good speed serves some while the others wait (§ 25). The line is
yours, and the toolkit decides nothing: it asks before the bytes of an app or of a homebrew, and says what it was told.

```python
from lantern.models import QueuePlace
from lantern.server import LineCaller, LineFile


class Line:
    def place(self, caller: LineCaller, file: LineFile) -> QueuePlace | None:
        if slots.take(caller.key):  # None: it is served now
            return None
        position, wait = slots.standing(caller.key)
        return QueuePlace(state="waiting", position=position, wait=wait, retry=30, keep=900)

    def look(self, caller: LineCaller) -> QueuePlace: ...  # GET /v1/queue: free, full, waiting or turn; takes no place

    def leave(self, caller: LineCaller) -> None: ...  # it gives its place, or its turn, back

    def use_pass(self, caller: LineCaller) -> QueuePlace | None: ...  # None: no place, or no pass left (409)


app = LanternApp(library, uid=SERVER_UID, name="Fleet shelf", queue=Line())
app.turn_came(caller_key, hold=60)  # a turn has come: its device hears the event `turn`, and need not ask often
```

- `caller.key` names the device, whatever it opens, and holds no address nor token; `caller.user` is whose places are
  served in turn. A device has one place.
- `file.can_wait` is False for a client older than the line: it takes its place like another, but its bytes are sent,
  with `Lantern-Pace: busy`. Holding them back until its turn is your server's, around the answer's body, as for the
  pace; so is knowing when an answer ends, which frees a turn.
- What is refused anyway takes no place, a maintenance included; its time does not count in `keep`:
  `app.maintenance.active` says when there is one.
- A line that fails is logged, and the file is sent. `app.queue` may be set, or removed, while the server runs.

### The other servers of the same owner

`companions` names them to the paired devices of the accounts that have a place there (§ 26). Which ones, and how one
of them makes an invitation, are your application's:

```python
from lantern.models import Companion
from lantern.server import CompanionAsk, CompanionAway, CompanionCode


class Mine:
    def companions(self, user: str, device: str) -> list[Companion]:  # from memory: it is asked at each handshake
        return [Companion(uid=c.uid, name=c.name, urls=c.urls, spki=c.spki) for c in linked if c.has(user)]

    def invite(self, ask: CompanionAsk) -> CompanionCode:  # made over there: ask.scopes, ask.rating_cap, one device
        made = links[ask.companion.uid].invite(ask.user, ask.scopes, ask.rating_cap)
        if made is None:
            raise CompanionAway("no answer", retry_after=300)  # 503 for the device
        return CompanionCode(made.code, made.expires)  # an hour at most


app = LanternApp(library, uid=SERVER_UID, name="Living room shelf", accounts=accounts, companions=Mine())
```

- Only a server that your owner added is named, with the agreement of the other's; `uid` and `spki` are what it showed
  itself over a connection that was checked (L-26-1, L-26-2, L-26.1-3).
- The toolkit names them to tokens bound to a device key alone, never this server itself, and an address of a private
  network only to a caller on one; it takes `admin` out of the scopes, gives a device ten invitations an hour, and
  refuses one that lives longer than an hour.
- A token of one opens nothing on the other: when you revoke a device or freeze an account, do it there too, or tell
  whoever does it (L-26.2-9).

### Tokens issued by the toolkit

Rather than an `authenticate` hook over tokens of its own, a server can let
the toolkit pair devices and issue their tokens: give it an `Accounts`
store: `MemoryAccounts` for tests and demos, `SqliteAccounts` for a server
that must remember its pairings across a restart (one SQLite file, the
standard library only, readable by its owner alone, of a versioned
`schema`: a file of a newer one is not opened, nor written to), or your own
implementation of the interface over your database.

An account can carry a `rating_cap` of its own (`update_user(name, rating_cap=…)`, `None` removes it): it holds
for every device of the account, at once, and where a device has a cap too the stricter of the two applies
(`ratings.stricter`). `update_device()` renames a device, cuts its scopes back, changes its own cap or suspends it
(`suspended=True`): the device stays paired and is answered as a frozen account until it is lifted. On the wire a suspended
device reads as `frozen` (SPEC.md § 5.11). Its key is not paired again while the suspension lasts, by an approval
(`409`) or by an invitation (`403`), even after it signed out: the store then holds the key (`holds()`,
`release_hold()`; a store of your own adds `hold()`, `holds()`, `release_hold()` and `key_suspended()`). Deleting
the account, or the administrator revoking a device still paired, ends it.

A suspension may say why (§ 5.11): `update_user(name, state="frozen", suspension=Suspension(reason="Back on Monday.",
language="en", until="2026-12-07T00:00:00Z"))`, and the same on `update_device()` with `suspended=True`. The handshake
gives it to the one suspended (`account.suspension`, `of` `account` or `device`), the reason is also the `detail` of
their `account_frozen` errors, and the suspension ends by itself at `until` (ask `user.frozen` and `device.frozen`
rather than `state` and `suspended`). Their messages stay open (`Suspension(messages=False)` closes them), with no
button but `answer` and `link`; nothing else does. Write in `reason` only what that person may read. The
administration API takes and gives the same `suspension`.

```python
from lantern.server import LanternApp, SqliteAccounts

accounts = SqliteAccounts("accounts.sqlite3")
for name, scopes in (("lea", ("library", "saves")), ("ada", ("library", "admin"))):
    if accounts.user(name) is None:
        accounts.create_user(name, scopes)
app = LanternApp(
    library,
    uid=SERVER_UID,
    name="Living room shelf",
    accounts=accounts,
    public=False,
    spki=MY_TLS_KEY_SHA256,
    secret=SECRET,
)
```

A store of your own is checked against the contract the toolkit's stores pass,
`lantern.server.contracts` (`ACCOUNTS_CONTRACT`, `ACTIVITY_CONTRACT`,
`MESSAGES_CONTRACT`, `APP_BACKUPS_CONTRACT`, `TELEMETRY_CONTRACT`, `REQUESTS_CONTRACT`,
`CHANGELOG_CONTRACT`, `SYNC_CONTRACT`, `INDEX_CONTRACT`): each
check takes a fresh, empty store and raises `AssertionError` when it behaves
otherwise.

```python
@pytest.mark.parametrize("check", ACCOUNTS_CONTRACT, ids=lambda c: c.__name__)
def test_my_accounts(check, tmp_path):
    check(MyAccounts(tmp_path / "db"))
```

It then offers `pairing` and `signatures` to every caller, and `admin` to
the accounts that hold it:

- pairing (§ 5.2): codes of the unambiguous alphabet that expire within 10
  minutes, unguessable poll addresses, `verify_complete`, limits per
  address (`429 slow_down`); a device key that is not canonical or of small
  order is refused; `bound_only=True` refuses tokens without a key
  (`key_required`). A server that also takes plain HTTP of a local network
  (§ 2.6) overrides `is_plain_lan(request)` to get the same for those requests
  alone; refusing the others (`403 https_required`) is its own to do;
- signed requests (§ 5.4): every request of a bound token is checked
  (components, parameters, the token's key, the window `skew`, a replay
  cache of nonces kept twice the window, `nonce_limit` of them, 200 000 unless told (some 300 bytes each), of which one key may
  hold a tenth and one network, an IPv6 /64 or an IPv4 address, a quarter or `nonce_network_limit`), then its body against its
  `Content-Digest`; a refusal carries `Accept-Signature`;
- the approval: the server's own page at `verify` (`pair_page=`, which
  signs the user in and calls `app.desk.approve()`); without it, LanternApp
  serves a page that shows the code and the server's fingerprint and
  approves nothing, and approval goes through the administration API;
- where a pairing stands (§ 5.2): a poll that waits answers `202` with `{state, expires}`. A `pair_page` calls
  `app.desk.saw(entry)` once a signed-in user has given the code, which turns the state to `seen`, shows
  `entry.agreed` (what the device's user agreed to of what the server requires) next to the device's name, and
  `app.desk.left(entry)`, the seconds left to the code, to count down the same time as the device. A pairing that
  was refused or that expired answers `410` with `pairing: refused` or `expired` for ten minutes; one that was
  collected says nothing. `desk.poll()` is as before (`None` while waiting), and `desk.answer()` gives the state;
- invitations (§ 5.5), redeemed at pairing and approved at once, counted
  so that devices redeeming one together never pass its `devices`; a link
  that carries the server's `spki` when no CA vouches for its key;
- rating caps (§ 5.6): what is above a token's cap is left out of every
  listing and answers `404`, as if the server had none;
- the administration API (§ 5.7): accounts, devices (never their token or
  its hash), waiting pairings, invitations; deleting an account, confirmed
  by its name, whose devices, invitations, pairings, save backups, requests,
  sync data and events go at once: one made again with the name reads none.

Draft 0.5's families, each an option of `LanternApp`:

- events (§ 18), on by default: `<base>/v1/events` (Server-Sent Events:
  `retry`, `ready`, heartbeats, `Last-Event-ID`), and long polls with
  `changes?since=&wait=`; event ids are `changes` tokens. Each caller gets
  only what it could read (scope, account, platform, rating cap); a token
  holds `event_streams` streams, and as many waiting long polls; a revoked token's stream ends at its next
  wake, and `app.shutdown()` sends `shutdown` to every stream. A
  MemoryLibrary tells it of its changes (`library`); a server sends its own
  with `app.emit()` or `app.library_changed()`. The Flask and FastAPI
  adapters send a stream as it comes, and free its slot once the client
  left. With FastAPI, streams and long polls wait in the event loop: hundreds
  of them hold no thread. With Flask, each holds the thread that answers it. An adapter
  of your own that waits by itself sets `ServerRequest.waits`, and gets a
  `WaitingResponse` for a long poll with nothing to say yet; it reads a stream
  by `EventStreamBody.astream()`;
- grants (§ 19.3), with `grant_seed` (the server's grant key, kept): the
  handshake's `peers`, and `<base>/v1/grants/sha256/{hex}` for the files a
  caller may read; with `sources`, the mirrors that serve them (below);
- sync (§ 20), with `sync=MemorySync()` (or a store of the server's own,
  `SyncStore`): collections merged by § 20.4's rule, If-Match, generations,
  deletions kept 30 days, `limits.sync_items`; a device writes its own item
  of `installed` only (`d_` and 16 hex digits, the ids MemoryAccounts
  gives).

### What each caller sees

A rating cap hides games by their age. For any other reason to show a part of
the library to one account and all of it to another, give `view`: a function
that says what a caller sees, or `None` for all there is.

```python
from lantern.server import Account, LanternApp, View


def view(account: Account) -> View | None:
    return Lent(frozenset(lent[account.name])) if account.name in lent else None


app = LanternApp(library, uid=SERVER_UID, name="Fleet shelf", accounts=accounts, view=view)
app.view_changed(["lou"])  # Lou sees more, or less, from now on
```

A `View` answers for an app, a title and a homebrew, and for those that left
(`lantern.server.views` has a whole one). What it hides is, for its caller, a
game the server does not have: in no list, shelf, change, event or permit, and
`404` for its sheet, its images, its files, their grants and their chunk
indexes. The rating cap still holds. After `view_changed()`, the tokens those
accounts hold of `/v1/changes` are too old (`410`): their clients read the
library again.

### Mirrors that ask for a grant

```python
from lantern.models import GrantSource
from lantern.server import LanternApp, SourceQuery, spread


def sources(query: SourceQuery) -> list[GrantSource]:  # sha256, size, platform, address, account
    held = [m for m in mirrors if query.sha256 in m.checked]  # what each mirror said it checked
    return spread([GrantSource(url=m.url(query.sha256), spki=m.spki, load=m.load) for m in held], query)


app = LanternApp(library, uid=SERVER_UID, name="Fleet shelf", grant_seed=SEED, sources=sources)
```

The server names them in a grant's answer (§ 19.7), in the order you give:
name only a mirror that holds the file and checked it. `spread()` puts the
least busy first, and those as busy in an order of each caller's own, so that
a thousand devices do not all go to the same one. The toolkit leaves out an
address or an `spki` that is not of its form, gives a private address to a
caller of a private network alone, names 8 at most, and sends the grant
without any when your function raises. The server goes on serving every file.

`Peer(..., mirror=True)`, or `python -m lantern.peer --mirror`, is such a
mirror: what a peer serves, to any network, up to 256 at once.

So that clients check a file as it comes, give it an index by
`lantern-fixed-1` (§ 22.4), made in the read its SHA-256 needs anyway:
`MemoryLibrary(deltas=(…), chunker=chunks.FIXED)`,
`chunks.index_file(path, alg=chunks.FIXED)`, or
`hash_pending(index, roots, on_index=keep)` for a library of your own, which
hands `keep(sha256, index_bytes)` before the hash is recorded.

### Saying what slows a file

```python
from lantern.server import LanternApp, Pace, PaceQuery


def pace(query: PaceQuery) -> Pace | None:  # sha256, size, address, account
    if limits.slows(query.account):  # only what is true of these bytes: a limit not reached slows nobody
        return Pace("limited", on="account", ends_in=limits.seconds_left(query.account))
    return Pace("busy") if downloads.many() else None


app = LanternApp(library, uid=SERVER_UID, name="Fleet shelf", pace=pace)
```

The toolkit sends it as `Lantern-Pace` (§ 6.7) with the bytes of a file, never with a `HEAD`, shows it to the pages of
`cors_origins`, and tells whose limit it is to a caller with a token alone. It holds nothing back: the limit is your
server's. Slow the bytes rather than refuse them; to have a client come back later all the same, raise
`ProblemError(429, "slow_down", headers={"Retry-After": "30"})` in the function.

### Differential updates, and browsers

```python
library = MemoryLibrary(base="/api/lantern", deltas=(128 << 10, 64 << 20))  # the sizes of the files it cuts
app = LanternApp(library, uid=SERVER_UID, name="Living room shelf", cors_origins=["https://app.example.org"])
```

- `deltas` (§ 22): each app and package of those sizes carries `chunks`,
  its index is cut once per SHA-256 by `lantern-cdc-1` (or the `chunker`
  given) and kept in canonical JSON, `GET <base>/v1/chunks/sha256/{hex}` serves its bytes to whoever may
  read the file (`404` otherwise, rating caps included), and the handshake
  offers `features.deltas`. A library of the server's own sets the family
  `"deltas"` in its `families`, `chunks` on its apps (`lantern.chunks.ref()`)
  and gives the bytes by `chunk_index(sha256)` (a `ChunkSource`). The
  static generator writes them at `v1/chunks/sha256/<hex>.json`.
- Images of the server's own origin (§ 7.1): `MemoryLibrary.add_media(FileRef, "png")` returns the name
  `<sha256>.png` of `<base>/v1/media/<name>`, which a title's `icon`, `banner` or `screenshots` gives as
  its `url` (with `sha256`). The toolkit serves it for a year, immutable, to whoever may see a title that
  shows it (a library of the server's own gives `media(name)`, a `MediaSource`).
- `cors_origins` (§ 2.5): the origins whose pages may read the server, or
  `"*"`; none by default. An allowed origin gets `Access-Control-Allow-Origin`
  (with `Vary: Origin`) and the headers a page reads on every answer, errors
  included, and its preflights (`OPTIONS` on any route of the text, without a
  token) are answered `204` with the methods and headers asked, kept ten
  minutes. `Access-Control-Allow-Credentials` is never sent and no cookie is
  ever read or set. The Flask and FastAPI adapters pass `OPTIONS` to the
  toolkit.
- An upload's `HEAD` says its `Lantern-Chunk-Size` (§ 9.3).

### Variants

```python
library.add_app_file(
    "games/frostline.nsz",
    platform="switch",
    title_id="0100ABCD00010000",
    app_id="0100ABCD00010000",
    type="base",
    version_code=0,
    name="Frostline Tales",
    format="nsz",
    requires=["fs-compression"],  # at most 8 tokens, a-z, 0-9 and -, listed once
    includes=[("0100ABCD00010800", 65536)],  # at most 16 (app_id, version_code)
)
```

The same game may be added several times as variants (the same `app_id`
and `version_code`, another `format` or `requires`): all are listed.
`GET /v1/apps?format=` keeps one format (an unknown one gives an empty list),
and `POST /v1/apps/missing` takes `formats` and `satisfies` (an array of at
most 16 words, `400` otherwise; absent is no filter, empty filters
everything), applied last. An installed app also installs what it
`includes`, so its update is not offered again (L-6.3-4). The cursors and
ETags depend on the filters. `lantern.missing.missing()` and the static
generator (`requires` and `includes` in `lantern-static.json`) follow the
same rules.

### Each account's devices, activity and messages

```python
from lantern.server import LanternApp, MessageLimits, MessageParts, SqliteActivity, SqliteMessages

app = LanternApp(
    library,
    uid=SERVER_UID,
    name="Living room shelf",
    accounts=accounts,
    activity=SqliteActivity("activity.sqlite3"),  # or MemoryActivity(), or an ActivityStore of the server's own
    activity_days=30,
    messages=SqliteMessages("messages.sqlite3"),  # or MemoryMessages(), or a MessageStore of the server's own
    message_limits=MessageLimits(size=2048, per_minute=10, per_day=100, kept=500, days=90),
    message_parts=MessageParts(),  # everything beyond a text; without it, text alone
)
app.write_message("It arrives on Friday.", user="lea", author="Ada")  # from the server's own pages
```

- the account (§ 5.8) comes with `accounts`: `GET /account` for any active token, its devices and its activity for
  the scope `account`, the device's new name, and signing out, a frozen account's device too. When each device last
  came is kept to the minute; its key and its address are never shown;
- activity is kept only with an `activity` store: pairings, sign-outs, files read (once a day per device and
  title), backups and requests, for `activity_days` days (0 to 90), erased by its account at any time. Without a
  store the list is empty and `limits.activity_days` is 0;
- messages (§ 5.9), with `messages`, between the accounts with the scope `messages` and those with the scope
  `admin`: the same `client_id` sent again gives the message already kept, `429 slow_down` past the limits, what is
  old or expired erased, an announcement seen by the accounts there are when it is written. The event `message`
  gives each account its own count of unread ones, and never the text. `every_message()`, `write_message()` and
  `message_counts()` are for the server's own pages;
- what the administrators may put beyond the text is `message_parts`: `MessageParts(quiet, displays, rich, image,
  actions, views)` offers everything by default, and `limits` announces each part. A part turned off, which may be
  done while the server runs, is refused, and left out of the messages written before; turning `views` off erases what
  was seen. `write_message()` takes the same parts, with the SHA-256 `keep_message_image(data)` gives, and
  `message_recipients(id)` says who answered, and who saw it among those who agreed. An image is given to those who
  see a message with it, and erased with the last one. An account with a rating cap gets no button to a game
  (L-5.9-20). `SqliteMessages` keeps all this in tables of its own, added to a file made before, which an older
  version still opens;
- give both scopes to the accounts that should have them: `accounts.update_user("lea", scopes=[…, "account",
  "messages"])`; a device paired before asks for them by pairing again.

`revoke_device(device_id)` signs a device out from the server's side and notes it. Deleting an account erases its
activity and its messages with the rest.

### Games left for a console, and links from a web site

```python
from lantern.server import LanternApp, PickupLimits, SqlitePickups

app = LanternApp(
    library,
    uid=SERVER_UID,
    name="Living room shelf",
    accounts=accounts,
    pickups=SqlitePickups("pickups.sqlite3"),  # or MemoryPickups(), or a PickupStore of the server's own
    pickup_limits=PickupLimits(days=30, per_console=50, per_account=200),
    pages=("title",),  # the pages a web site may link to, when the server's own site has them (§ 24)
)
app.pickups_on = False  # its owner's switch: the family goes, what was left stays
```

- it needs the scopes `pickups` and `library`: give the first to the accounts that should have it, and a device
  paired before asks for it by pairing again. Each account sees its own consoles and pickups alone, and no
  administrator's route shows them;
- the toolkit decides each game and console on its own and says why not, applies the rating caps (a hidden game is one
  the library does not have; `auto` becomes `ask`), keeps one pickup per game and console, holds each state to its
  steps, answers a request sent again with what it had left, and sends the event `pickup` at each change;
- what is open expires `days` after its last change, what is over is erased then, and what was left for a device goes
  when it is revoked or signs out;
- the server's own pages use the same rules: `app.pickup_consoles(user)`, `app.leave_pickups(user, "switch", title_ids,
  consoles, client_id=…)`, `app.pickups_of(user)` and `app.withdraw_pickup(user, id)`. They raise `ProblemError` as the
  routes answer (the family off, an account frozen or without the scopes), and `ValueError` for what is of no form.

`lantern.links` reads and writes the addresses of the two pages, for a server and for a site; the pages are the
server's own, with what § 24.1 and § 24.2 ask of them:

```python
from lantern import links

asked = links.read_title_link(request.query_string)  # the query as received: TitleLink(platform, title_ids)
if asked is None:
    abort(400)  # and repeat nothing of it (L-24.1-1)

shared = links.read_share_link(request.query_string)  # ShareLink(platform, origin, state)
if shared is not None and shared.origin in origins_the_owner_allows:  # each one checked with links.site_origin_ok()
    message = links.shared_titles(shared, title_ids_this_person_sees)  # for postMessage(message, shared.origin)

# A site: what a person typed, the address to open on a click, and what is taken of the window's message.
server = links.server_address("shelf.example.org")  # "https://shelf.example.org", or None
links.title_link(server, "switch", ["0100ABCD00010000"])
links.read_shared_titles(data, origin, from_window, server=server, platform="switch", state=state)  # or None: drop it
```

### One account's devices together

```python
app = LanternApp(library, ..., accounts=accounts, saves=saves, groups=SqliteGroups("groups.sqlite3"))
```

With `groups` (a `GroupStore`: `SqliteGroups`, `MemoryGroups` or the server's own), accounts with the scope
`groups` and a token bound to a key leave sealed documents for their other devices (§ 28). The server has no key.
It is offered only with `encrypted_saves`, and is a service: `services={"groups": "proposed"}` proposes it, and it
is never required. `groups_new=False` closes it to devices that keep nothing yet; `app.groups_on = False` turns it
off and erases everything. What a device left goes when it signs out or is revoked, and with its account.

### Permits, for when the server is away

```python
from lantern.offline import OfflineSource
from lantern.server import LanternApp, OfflineSettings, SqliteOffline

app = LanternApp(
    library,
    uid=SERVER_UID,
    name="Living room shelf",
    accounts=accounts,
    grant_seed=GRANT_SEED,  # signs the permits too
    offline=SqliteOffline("offline.sqlite3"),  # what it signed, to take it back: never in memory on a real server
    offline_settings=OfflineSettings(lifetime=7 * 86400, peers=False),
    offline_mirrors=lambda q: [OfflineSource("https://north.example.org/lantern", spki=NORTH_SPKI)],
)
app.offline_settings.peers = True  # its owner's switches, while it runs
```

- a permit cannot be called back from a holder that is cut off too: `lifetime` (an hour to 30 days) is the longest that
  a right taken away can last there. Say so where the owner sets it (L-27.7-1);
- what is withdrawn needs no call of yours. At each request of the family, the lists it signed are compared with what
  each device may read now: a device revoked, an account frozen or deleted, a scope or a rating cap, a file hidden or
  removed are found there, and mirrors learn of them within a minute;
- `offline_away` gives the SHA-256 of the files that are away for a moment (a disk unplugged), which are not withdrawn
  for that; `None` while the library is being read, which answers `503` rather than withdraw everything;
- `offline_mirrors` is asked at each permit with a `MirrorQuery`: only HTTPS mirrors are named, and one of a private
  address to a caller of a private network alone;
- an `OfflineStore` of your own keeps the promises of `OFFLINE_CONTRACT` (`lantern.server.contracts`).

### Save backups, requests, cheat sets written, sections

```python
from lantern.server import FileSaveStore, LanternApp, MemoryRequests, SaveLimits

app = LanternApp(
    library,
    uid=SERVER_UID,
    name="Living room shelf",
    accounts=accounts,
    saves=FileSaveStore("/var/lib/shelf/saves"),  # or MemorySaveStore(), or a SaveStore of the server's own
    save_limits=SaveLimits(body=8 << 20, size=1 << 30, kept=10, chunk=1 << 20, uploads=8),
    requests=MemoryRequests(),  # or a RequestStore of the server's own
)
app.answer_request(request_id, "done")  # or "declined": the account's devices get the event
said = app.answer_requests(request_ids, "declined", "Not this year")  # many at once: .answered, .final, .missing
```

- save backups (§ 9), with `saves`, to the accounts with the scope `saves`:
  the listing, newest first per title; a save in one request, with its
  `Content-Digest` checked (`400` without, `422 digest_mismatch`), its
  `kind`, `slot`, game version, `profile` and `note` from the headers;
  resumable uploads (`POST …/uploads`, at most `SaveLimits.uploads` open per account, `429 slow_down` past them; `PATCH` with `Upload-Offset`, `409`
  with the server's offset, `HEAD`, `DELETE`, the whole archive's SHA-256
  checked at the end, gone after `upload_hours`); downloads with ranges;
  deletion; the oldest dropped beyond `saves_kept_per_title`; the
  handshake's `save_body`, `save_size` and `saves_kept_per_title`. A save
  needs a platform and a title id of its form, and is a zip; the event
  `save` tells the account's devices of each one kept. `FileSaveStore`
  keeps an `index.json` with its `schema` (one of a newer schema is read
  as empty and never written over), the archives and the uploads' parts;
- saves between consoles (§ 9.6): with a `LineageSaveStore` (`MemorySaveStore` and `FileSaveStore` are),
  `parents` and `sealed` are checked and kept, `limits.save_lineage` is `true`, and no head nor any device's newest
  backup is dropped to make room. A `SaveStore` of your own without `keep_device()` and `devices()` keeps working as
  before; `lantern.server.contracts.SAVE_LINEAGE_CONTRACT` checks one that has them. An account's backups take
  `SaveLimits.total` bytes at most (2 GiB, `limits.saves_total_size`), `413` beyond;
- encrypted backups (§ 9.4), on by default with `saves`
  (`encrypted_saves=False` refuses them with `400`): kept as sent, listed
  with their `encryption`; the server checks only that they begin with
  `LTNE2E01` and their key id, and never decrypts them;
- requests (§ 11), with `requests`, to the accounts with the scope
  `requests`: one open request per title (asked again, the same one,
  `200`), withdrawn by its account, `done` when an app of its title
  arrives in a MemoryLibrary, `done` or `declined` by `answer_request()`
  (the draft 0.5 has no route for it: the server's own pages call it), and
  the event `request` on each change; `all_requests()` lists everyone's.
  `answer_requests()` decides many in one write, all or none, then sends
  their events in one go: 1,000 answers take some 20 ms, whatever the
  number kept. A request decided already stays as it was and gets no
  event, so the same call can be made again. Every answer goes through it,
  `answer_request()`'s too: override that one to add to what an answer
  does. A `RequestStore` of the server's own has the single write once it
  has `decide()` (a `RequestDecider`); a subclass of `SqliteRequests` that
  overrides `set_status()` overrides `decide()` as well;
- cheat sets written (§ 10), on a library that writes them (a
  `CheatWriter`, as MemoryLibrary is), to the accounts with `cheats.write`:
  `POST` (`409` for a set of the same platform, title, build and source),
  `PUT` of its text and note, `DELETE`; the platform's title id, build id
  and format (Atmosphère's and Luma3DS's codes, JSON for GoldHEN), 1 MiB at
  most. `cheat_writes=False` answers `405`;
- sections (§ 6.5), on a library that curates them (a `SectionSource`;
  `MemoryLibrary.add_section("new", "New this month", app_ids)`): each
  caller sees the apps of its platform and within its rating cap, and no
  shelf left empty. The rankings (below) come after them.

Deleting an account erases its backups, those of its apps, uploads and
requests with the rest. The Flask and FastAPI adapters read bodies up to `app.body_limit`: a
save sent in one request, a chunk, an app's backup, a cheat set's document.

### Services, and saves closed to new ones

```python
app = LanternApp(
    library,
    ...,
    services={"app_backups": "required", "saves": "proposed"},  # "optional" by default
)
app.saves_new = False  # no new save; those kept are listed, given and erased
```

`services` is said to every caller in the handshake's `asks`, only for a service that is offered and takes new ones.
A pairing that asks the scope of a required service without naming it in `agreed_services` gets `403`
`agreement_required`, an invitation's too, and the invitation is not spent. Show `Pending.agreed_services` on your
approval page; `/v1/admin/pairings` lists it. A paired device is never held for a service (§ 5.12).

### The apps' own backups

```python
from lantern.server import AppBackupLimits, FileAppBackups, LanternApp

app = LanternApp(
    library,
    uid=SERVER_UID,
    name="Living room shelf",
    accounts=accounts,
    app_backups=FileAppBackups("/var/lib/shelf/app-backups"),  # or MemoryAppBackups(), or an AppBackupStore
    app_backups_mode="open",  # "off" by default: the server's owner decides
    app_backup_limits=AppBackupLimits(size=8 << 20, kept=10, total=256 << 20),
)
app.app_backups_mode = "closed"  # later, from the server's own settings
```

What a homebrew keeps of its user (§ 9.5), for the accounts with the scope
`app_backups`, which `saves` does not give:

- the server cannot read them. It takes none in clear: `400` without
  `Lantern-Save-Encryption: lantern-app-e2e-1; key_id=…`, or for bytes that do
  not begin with `LTNAPP01` and that key id, and nothing of them is kept, said
  back or logged. It never asks for the key nor the phrase, and has no field for
  them;
- `app_backups_mode` is the owner's switch, and may change while the server
  runs: `"off"` (the family is at 0 and its routes answer `404`; what was kept
  stays on the disk, given to nobody), `"open"`, or `"closed"` (every new backup
  gives `403`, `limits.app_backups_new` is `false`, and those kept are still
  listed, given and erased);
- `kept` per homebrew, platform and device: beyond it, the oldest of those goes,
  and no other's; `total` bounds an account (`413`, and nothing is dropped). The
  same bytes sent again by the same device give the backup already kept (`200`);
- an account sees its own, from all its devices, and nobody sees another's, an
  administrator included. They are in no activity and no event. Deleting the
  account erases them, whatever the mode;
- `FileAppBackups` keeps an `index.json` with its `schema` (one of a newer
  schema is read as empty and never written over) and the bytes as sent;
  `lantern.server.contracts.APP_BACKUPS_CONTRACT` checks a store of your own.

`app_backup_parts="optional"` (or `"proposed"`, `"required"`) asks what each
backup holds, and may be set while the server runs; without it, the server
takes none of it and erases what its store kept, at start too. A store of your
own now has `forget_parts()`.

### Telemetry

```python
from lantern.server import LanternApp, SqliteTelemetry, TelemetrySettings

app = LanternApp(
    library,
    uid=SERVER_UID,
    name="Living room shelf",
    accounts=accounts,
    telemetry=SqliteTelemetry("telemetry.sqlite3"),  # or MemoryTelemetry(), or a TelemetryStore of the server's own
    telemetry_settings=TelemetrySettings(
        uses=("view", "statistics", "history"),  # none by default: telemetry is off until the owner says what it is for
        days=180,
        history_days=None,  # a history without a limit; 365 by default
    ),
)
for entry in app.telemetry.entries(use="statistics"):  # of the accounts that agreed to that use, and no other
    document = app.telemetry.document(entry.user, entry.console, entry.homebrew, use="statistics")
app.telemetry.settings = TelemetrySettings(uses=("view",))  # later, from the server's own settings
app.telemetry.sweep()  # once a day
```

What consoles say of themselves (§ 5.10), for the accounts that agreed:

- a document is kept only for the uses and the sections both announced and agreed to; one entry by account, console
  and app, the last document in place of the one before. The server's own pages read it with `use=`, which gives
  nothing to a use that is not in effect;
- the section `transfers` (what slows a console's downloads) is asked for with the others unless `sections=` leaves it
  out, and no history holds it (L-5.10-64);
- `history` keeps what changed from a document to the next, and the play time of the weeks that are over, for the
  shorter of the owner's days and the days its user agreed to (`None`: no limit); `StoredTelemetry.history_size` says
  what it weighs;
- stopping erases, at once: one use, one section, one app of a console, or everything, from any device of the
  account. A document sent later under an agreement that ended gets `410`. So do a device's sign-out for what it sent
  last, an account's deletion, and the owner's withdrawing of a use or a section. `SqliteTelemetry` overwrites what it
  erases, in its file and in its journal;
- what is older than `days` goes when something is read or sent, and at `sweep()`;
- nothing of a document is logged, or said in an error. An entry past `entries` for one account gets `413`, and none
  is dropped;
- turned off, the family stays above 0 while something is kept, so that its owner can still read it and erase it;
- **what the server asks for**: `required=` names the sections and uses without which no device uses the server, and
  `proposed=` those an app may show as already chosen, saying that the server proposes them. Both are empty by
  default, so every choice is optional and nothing is ticked, until the owner sets them:

  ```python
  app.telemetry.settings = TelemetrySettings(
      uses=("view", "statistics", "history"),
      required=("system", "view"),  # with one of view, statistics, messages and rankings at least
      proposed=("play", "statistics"),
      held_from=datetime(2027, 1, 12, tzinfo=UTC),  # the devices paired by then keep their access until then
  )
  app.held_devices()  # the devices that no longer share what is required, for the server's own pages
  ```

  The handshake then gives `asks` to every caller. A pairing request whose `agreed` lacks a required use gets `403`
  `agreement_required` and no code, before an invitation is spent, and never for a section, which an app may not
  read. A device that sent an entry without what is required, or none within a day of its pairing, is **held**: the
  same `403` on every route but the handshake, the account's and telemetry's, until it sends a document that meets
  it; nothing is erased nor revoked, a token without the scope `account` is never held, and what is only proposed
  holds no one. An app that does not know `asks` cannot pair with a server that requires something: say so next to
  the setting. A box ticked in advance is no consent in European law, nor is access that depends on one: these two
  settings are the owner's to decide;
- with the use `messages`, the server's own pages may choose by it whom to write to (§ 5.9), and by nothing else:

  ```python
  records = app.telemetry
  chosen = records.entries(use="messages")
  old = [e for e in chosen if runs_an_old_system(records.document(*e.key, use="messages"))]  # your own condition
  sent = app.write_to_consoles("System 23.0.1 is out.", old, client_id=kept_with_the_draft)  # one an account
  ```

  Each message says that it was chosen, and for which consoles of its account. A console that stopped since it was
  chosen, or agreed anew, is left out: compare what was sent with what was asked. Whenever the use stops, by its user,
  by a sign-out, by its age or by the owner, the messages kept name the console no more (L-5.9-51). A message posted
  to the route with `targeted` or `targets` is refused (L-5.9-49).

### Rankings

The most played, rising, most installed and most downloaded games, as sections of the library (§ 5.10, § 6.5):

```python
app = LanternApp(
    library,
    uid=SERVER_UID,
    name="Living room shelf",
    accounts=accounts,
    activity=SqliteActivity("activity.sqlite3"),  # for the most downloaded; without it, the three others
    telemetry=SqliteTelemetry("telemetry.sqlite3"),
    telemetry_settings=TelemetrySettings(
        uses=("view", "rankings"),
        rankings_accounts=5,  # from how many accounts a game is ranked: 1 or more, 5 by default
        rankings=("most-played", "rising", "most-installed", "most-downloaded"),  # those the owner wants
        unranked=(("switch", "0100ABCD00010000"),),  # games the owner leaves out: (platform, title id)
    ),
    ranking_titles={"most-played": "Les plus joués"},  # in English by default
)
app.rankings()  # every Monday (UTC), and for the server's own pages: the lists, whole
```

- a game counts the accounts that agreed to `rankings`, one each whatever their consoles, over the four weeks that are
  over; it is ranked from `rankings_accounts` of them. No list, page or log says how many, or who;
- the count is kept with the telemetry and made once a week, by whoever asks first: call `app.rankings()` on Mondays,
  or the activity, kept for `activity_days`, may no longer hold what the most downloaded need. Raising the number
  counts again at once; lowering it asks the users again, and counts only those who agreed to it;
- a list has 3 to 20 games of the library, and a caller gets those it may see; under 3, it has none. Only accounts get
  them, even where the library is public;
- turning the use off erases the lists. What a person stops is out of the next count;
- `lantern.server.rankings.count()` is the rule alone, without a store.

### A peer

`lantern.peer` is a paired console's sharing (§ 19.4): the files of a
folder whose size and SHA-256 are its server's apps' and packages', served
to the holders of a grant, on its own networks only, with `slots` downloads
at once and a few requests a second per address; discovery's `"peers":
true` and `_lantern-peer._tcp` (the `dnssd` extra).

```sh
python -m lantern.peer --folder /media/games --server https://shelf.example.org/ --token … --key-file device.key \
    --host 192.168.1.20 --discovery
```

Discovery listens on the LAN interface by default; `--discovery-host 0.0.0.0`
makes it hear every interface.

With `--offline`, it also serves on the permits of a server that is away (§ 27):

```sh
python -m lantern.peer --folder /media/games --server https://shelf.example.org/ --token … --key-file device.key \
    --host 192.168.1.20 --discovery --tls-cert peer.crt --tls-key peer.key --offline own --state peer.json
```

- `own` gives to the devices of its own account alone, `all` to every device of the server, `mirror` is a mirror that
  the server names in `offline_mirrors`. A console needs HTTPS, and a card, which it asks for each day; it stops
  when its server refuses one, or says in its handshake that consoles give no more (L-27.5-9);
- each minute it asks what was withdrawn. `--state` keeps the answer, the key, the list of files and their chunk
  indexes, so that it starts again while its server is away. The token is not in it;
- a mirror behind a proxy of the same device that holds the certificate listens on loopback, with `--proxied-host
  north.example.org`.

In a program: `Peer(..., holder=Holder(uid, key, link.ask), card=link.card, indexes=...)`, with an `OfflineLink` over a
`LanternClient`. `Holder.watch(stop)` asks in the background. To start again while the server is away, `Holder(...,
save=, kept=)` keeps what it learnt; keep `link.card()` with it, for `OfflineLink(..., card=)`, without which no client
sends it a permit (L-27.5-10), and the server's `uid` and key, the peer's `uid` and its certificate. One refusal, `403 forbidden`, answers every permit that
is stolen, altered, expired, withdrawn, signed for another holder or used twice, and never says which.

### The generator of static libraries

```sh
lantern-static ./shelf --out ./site     # or python -m lantern.static; reads ./shelf/lantern-static.json
```

builds a static library (§ 21) from a folder of files and a metadata file
(its form is in `lantern/static.py`), or, in a program, from any `Library`
(`lantern.static.export(library, out, uid=…, name=…)`): the handshake with
`static`, `about` (the metadata's, or `about=`) with its icon among the files, the pages of apps, titles and homebrew per platform, each title,
entry and cheat set, every file by its SHA-256, and the chunk index of each
file the library cut (`features.deltas`). It never writes over a
`lantern.json` of a newer schema and keeps the keys it does not know of
the one it replaces; the suite's `--static` checks what it writes.

`LanternApp.handle()` needs the request's `scheme`, `target` (as sent) and
`remote` address, which the Flask and FastAPI adapters fill; behind a proxy
that ends TLS, give `scheme="https"`.

`lantern.server.discovery`: `DiscoveryResponder(app, https_port).start()`
answers LAN discovery on UDP 47115 (local networks only, a few times a
second per address). It listens on the machine's LAN interface only: on its
address, on its network's broadcast address and on `255.255.255.255`, where
it hears that network alone (`prefix=24` unless the network is another
size); `host="0.0.0.0"` hears every interface, `host="127.0.0.1"` this machine
alone. `Peer.discovery(port, host)` and
`python -m lantern.peer --discovery-host` choose the same way; `advertise_dnssd()` advertises with DNS-SD (the
`dnssd` extra; one address or a list, IPv4 and IPv6 alike, so a dual-stack server
is found on both). Multicast is not testable in CI: the tests cover the logic
(addresses, zones, versions, the IPv4 fallback), and IPv4 on loopback.

What `LanternApp` serves, besides what the previous section says:

- the handshake, at `/.well-known/lantern` and `<base>/v1/`, with each
  caller's features and the server's platforms;
- `library`: apps with filters, sorts and cursors, what a device is missing,
  files with `ETag`, `Repr-Digest` and ranges; `changes` with a journal;
- `titles`: one, many, and their changes;
- `homebrew`: listing (without manifests), entries, updates;
- `cheats`: sets and their text, and writing them (above);
- `sections`, `saves`, `encrypted_saves` and `requests` (above);
- problem+json for every error, `400` for a platform name that is not one,
  `422` for a request document of a newer schema, `ETag` and `304`,
  `Cache-Control` and `Vary`.

The families it does not offer (sections without a library that curates
them, nor rankings; saves and encrypted saves, requests, sync, telemetry and the apps' own
backups without their store;
pairing, signatures and admin without `accounts`; peers without a grant
key) are at 0 in the handshake, and their routes answer `404`; those that
keep an account's own data (saves, requests, sync, the apps' backups, admin) answer `401`
without a token. JSON is compressed as `Accept-Encoding` asks
(zstd on Python 3.14 or with the `zstd` extra, gzip otherwise), problems say their `language`, and a
body above the adapter's limit is read and answered `413`. Each piece is usable on
its own: `json_response()`, `problem_response()`, `file_response()`,
`platform_of()`, `read_document()`, `Cursors` and `SinceTokens` (sealed with
the server's secret, nothing kept), `check_homebrew()` (what a server checks
before serving an entry), `make_package()` and `zip_manifest()`.

`authenticate(request) → Account | None` is called when a request carries
`Authorization`; `None` answers `401`. Without credentials, a caller is
anonymous: it gets `anonymous_scopes` on a `public` server, nothing on a
private one.

### Routes going away

`LanternApp(..., deprecated={"/v1/apps": Deprecated(since, sunset, link)})` puts `Deprecation`, `Sunset` and
`Link: <...>; rel="deprecation"` on every answer of that route and of what lies under it, errors included (SPEC.md
§ 3.4, L-3.4-1, L-3.4-2); the longest key that covers a path wins. `since` and `sunset` are aware datetimes, `link`
an https URL. Answering until the `Sunset` (L-3.4-3) is the server's own duty.

### TLS floor, HSTS, `uid` and immutable answers (draft 0.11)

- The client offers nothing older than TLS 1.2 on any context it builds (the standard-library and httpx
  transports, pinned and unverified contexts); a context handed to `StdlibTransport` is raised to it. A `Peer`
  given a TLS context, and the one `lantern-peer --tls-cert` builds, never negotiate below TLS 1.2 either.
- `LanternApp(..., hsts=True, hsts_max_age=31536000)` sends `Strict-Transport-Security` also when TLS ends before
  the app (a reverse proxy). Without it the header goes out when the request itself came over HTTPS, and never over
  plain HTTP. `hsts_max_age` is six months (15552000 s) or more.
- `uid` must be a random lower-case UUID of version 4 or 7 (`lantern.uid.check_uid`, `new_uid`); `LanternApp`,
  `static.export` and `Peer` raise `ValueError` on anything else, and what the toolkit generates is a version 4.
- Chunk indexes (`/v1/chunks/sha256/{hex}`) and a peer's blobs carry `Cache-Control: public|private,
  max-age=31536000, immutable` (`private` when the caller is authenticated); the ETag and 304 stay.

## Errors

A server's error answer raises the `lantern.ProblemError` of its status:
`BadRequest` (400, 405, 416), `Unauthorized` and its signature refusals
(`SignatureRequired`, `SignatureInvalid`, `SignatureExpired`,
`SignatureReplayed`), `Forbidden`, `AccountFrozen` and `AgreementRequired` ([what a server
requires](#what-a-server-asks-for-and-where-a-pairing-stands)), `NotFound`, `Conflict`, `Gone` (an expired cursor or token:
read again from the start), `TooLarge`, `Unprocessable`, `SlowDown`,
`ServerError` and `Unavailable`, `InMaintenance` (a `503` that says so, [apart from the
others](#a-maintenance-of-the-server)), `Queued` ([a file that waits](#waiting-ones-turn)), and `PreconditionFailed` (412, a sync
write against a revision gone). `e.status` is always there; `e.code` is
the code when this library knows it, `None` otherwise (act on the status
alone, SPEC.md § 12); `e.detail` is bounded and without control characters;
`e.retry_after` is in seconds.

The client's own errors: `DocumentError` (a malformed document, or one
beyond § 13), `NewerSchema` (treat as absent), `IntegrityError` (a download
that is not its document's), `TransportError` and `InsecureTransport`, and
`UnexpectedResponse` (a redirect, an unexpected status or content type),
`PinMismatch` (a server's key that is not the one pinned), `ConsentRequired`
and `SyncReset` (sync, § 20), `RefusedBackup` (an encrypted backup that
does not open), `NotAgreed` (a pairing that the server's requirements rule
out, before anything is sent). All derive from `lantern.LanternError`.

## The malicious test server

`tools/hostile_server.py` serves a server that breaks one rule per
scenario, and says what a client must do: a wrong or changed TLS key,
hostile manifests (`..`, relative paths, outside the roots), a newer
`schema`, documents beyond SPEC.md § 13, a bad digest, a truncated
download, a wrong `Content-Range`, extra bytes, a forged signature of a
small-order key, signature refusals that never end, a pairing code that
points elsewhere, a redirect; and draft 0.5's: a forged or expired grant,
an event of 64 KiB, a mirror that serves other bytes, a static library of
a newer schema; messages whose image is not the one said; and a grant whose
sources lie, stop or lead elsewhere; and a file to come back for in
thirty years; a maintenance, and a place in a line, that are wrong everywhere. `tests/test_hostile.py` proves this client
refuses each one. It is shared: any language's CI starts it from the
command line.

```sh
python tools/hostile_server.py --list                  # every scenario, and what a client must do (JSON)
python tools/hostile_server.py --list --all            # those some libraries have no test for yet too
python tools/hostile_server.py bad-digest --port 8099  # prints {"url", "token", "pin", "expect", …}, then serves
```

Every request it reads is logged on standard error, one JSON line each, so
that a harness checks what its client sent. The TLS scenarios need the
`cryptography` package.

## What is not there yet

- Event streams, a maintenance, and the locks of saves, requests and pickups, live in one process:
  a server of several processes gives them one `SqliteEventHub` as `events`
  (and the same `secret`), next to the stores on disk, `SqliteAccounts`,
  `SqliteActivity`, `SqliteMessages`, `SqliteTelemetry`, `SqliteRequests`,
  `SqliteJournal`, `SqliteSyncStore`, `SqliteOffline`, which processes share (each counts an account's messages
  a minute and a day on its own).
- Drawing the QR code of `verify_complete`: the client gives its text; an
  app draws it with its own toolkit (SPEC.md § 5.2 wants no image from the
  server, and the library takes no drawing dependency for it).
- Installing: the library says what to write and where, and checks it; it
  writes nothing on a device.

## Developing

From `python/`, with the specification's submodule checked out
(`git submodule update --init`):

```sh
python -m pip install -e . --group dev
python tools/generate.py --check     # the models are those of spec/schemas/v1
ruff check . && ruff format --check .
mypy                                 # strict
python -m pytest --cov -n auto       # unit, integration and conformance tests, on every core
```

The CI installs the same environment with [uv](https://docs.astral.sh/uv/),
exactly as `uv.lock` pins it: `uv sync`, then `uv run pytest -n auto` and
the others the same way. A new dependency goes in `pyproject.toml`, then
`uv lock`.

`pytest -m integration` runs the client against the specification's
reference server (`spec/server`): over plain HTTP on loopback and over TLS
with a self-signed key, pairing, a token bound to its key, every write and
the administration API; its event stream, its peer (`spec/server/peer.py`),
sync, encrypted saves sent and read back, and its static export read from
a folder and over HTTP; and DNS-SD on loopback. `pytest -m conformance`
runs the specification's conformance suite against the demo server
(`tests/demo.py`), through Flask and FastAPI, anonymously and with a token
bound to its key, with a peer of the toolkit and LAN discovery: it reaches
Lantern Core +titles +homebrew +saves +cheats +requests +admin +events
+peers +sync +encrypted_saves +app_backups +deltas +account +messages +telemetry +pickups +offline, the
origin of a page being allowed for the browser checks (`--origin`); and
against the static library the generator writes (`--static`): Lantern
Static. `tests/test_hostile.py` runs the client against the malicious test
server.
Examples and tests use made-up games and names.

## Licence

[MIT](LICENSE).
