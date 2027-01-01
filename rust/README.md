# lantern-protocol (Rust)

The Rust library of the [Lantern protocol](https://lantern.boreale.dev/), the
open protocol between console homebrews and the library servers people run at
home. Draft 0.11: the API changes until 1.0. The versions are on
[the releases page](https://github.com/boreale-labs/lantern-sdk/releases), since
0.5.0, and not on crates.io yet: name the tag of one in `Cargo.toml`.

```toml
lantern-protocol = { git = "https://github.com/boreale-labs/lantern-sdk", tag = "v<version>" }
```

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
| `pickups` | – | – |
| `queue` | ✓ | ✓ |
| `companions` | – | – |
| `offline` | ✓ | ✓ |
| `groups` | ✓ | ✓ |
<!-- families:end -->

A server may have no library of games (SPEC.md § 6), and keep saves or serve homebrew: return `false` from `Library::has_library` (`MemoryLibrary::without_library`). `library`, `changes` and `sections` are then at 0, and the files of its homebrew are still served.

## What is there

- **The documents** as typed structs, generated from the specification's JSON
  Schemas (`spec/schemas/v1`) by `tools/generate.py`: a struct per object,
  every field it does not know kept in `extra` and written back (SPEC.md
  § 3.2), a `null` kept as `null`. `generated::round_trip(name, value)` reads a
  document by its schema's name and writes it back. The vocabularies the
  schemas enumerate (genres, scopes, error codes…) are constants.
- Every example of the specification reads and writes back unchanged
  (`tests/examples.rs`).
- **The core, without input or output**: canonical JSON (RFC 8785), SHA-256
  digests, key fingerprints (SPKI), hex and base64; the limits of SPEC.md § 13
  and the I-JSON checks a reader applies; the `schema` rule (an unknown field
  kept, a newer `schema` read as absent); the server's problem+json answers as
  errors by status; the vocabulary, the variants (with `nup_files`, where a client places a `nup`;
  `nup_folder_files`, its parts as a folder; `launcher_placeable` and
  `launcher_files`, a package placed for a launcher) and the platform profiles
  (title ids, paths, version codes); UUID v4 and v7 from bytes the caller
  draws and a clock the caller reads. The specification's vectors pass
  (`tests/vectors.rs`, `tests/rules.rs`, `tests/profiles.rs`).
- The readers are fuzzed (`fuzz/`, cargo-fuzz): `cargo +nightly fuzz run
  documents` (or `answers`, `fields`), run for 30 seconds each in CI.

- **Signed requests** (SPEC.md § 5.4, RFC 9421): `DeviceKey` (an Ed25519 key
  from a seed the caller draws), `sign_request` and, for a server,
  `verify_request` with its `NonceCache`; the strict Ed25519 equation that
  refuses small-order keys (`tests/signatures.rs`, the specification's
  `signatures` and `ed25519-refused` vectors).
- **The client** over a `Transport` trait that the caller implements (the
  library does no input or output, draws no random bytes and reads no clock
  but the ones it is given): the handshake, the apps list and `missing`, `changes`, `sections` and
  the titles (one, many, changes),
  pairing with a bound key, credentials and signature for the server's origin
  alone, a clock mended after `signature_expired`, downloads resumed with a
  `Range` and committed only once size and SHA-256 are right
  (`tests/client.rs`, against a scripted server). The `os-entropy` feature
  gives `OsEntropy`.

- **An HTTP transport** (feature `http`: `reqwest` blocking, `rustls` with
  `aws-lc-rs`, which offers the hybrid post-quantum key exchange `X25519MLKEM768`; it needs a C compiler and CMake to build): the server's key pinned as the TLS handshake ends, so that a key
  other than the pinned one fails with `PinMismatch` before a byte of the
  request is written (SPEC.md § 5.3); a server no CA vouches for gives the key
  it showed, to pin at pairing; no redirect is followed; plain HTTP only to
  loopback. Tested against local TLS servers (`tests/http.rs`). The timeout
  bounds connecting (and a TCP keep-alive); `reqwest`'s blocking client has no
  timeout between two reads of a body.

- **LAN discovery** (SPEC.md § 4.1): the datagram on UDP 47115, the replies
  read as hints (`read_reply`, fuzzed), the directed broadcast address, and
  `discover()` over a `Datagram` socket the caller can supply (`UdpDatagram`
  is the standard library's).

- **Homebrew** (SPEC.md § 8): `homebrew_list`, `homebrew`, `homebrew_updates`;
  and `lantern_protocol::homebrew`: device paths and manifests checked by the
  vectors (canonical caseless match for two paths, via `caseless`), the digest
  of a manifest, the bytes an author signs and their strict Ed25519 check,
  the packages for an architecture, and the key pinned at the first install
  (`check_pin`) with both short fingerprints to show on a change.

- **Cheats and requests** (SPEC.md §§ 10, 11): the sets of a build, their text
  checked against `size` and `sha256` (1 MiB at most), adding, replacing and
  deleting a set (scope `cheats.write`), and the account's requests: list,
  ask, withdraw.

- **Encrypted backups** (SPEC.md § 9.4, feature `e2e`, `lantern-save-e2e-1`):
  `e2e::SaveKey` (made from the caller's `Entropy`, its id, its recovery
  phrase and QR text, read back with the check of L-9.4-7), `encrypt` and
  `decrypt` in chunks of 64 KiB sealed by XChaCha20-Poly1305, and on the client
  `save_upload_encrypted`, `save_upload_encrypted_resumable` and
  `save_download_encrypted` (nothing is returned of a backup that does not
  open: `Error::RefusedBackup`). For a large backup, `save_upload_encrypted_resumable_from`
  (a seekable source, sealed one chunk at a time) and `save_download_encrypted_to`
  (a `FileSink` for the encrypted bytes, the archive written to a `Write` a chunk
  at a time) hold neither the archive nor the backup whole; the one-request
  upload keeps its body in memory. The seekable source is read for the digest, then
  to send: its content must stay the same, byte for byte (L-9.4-10), as a chunk's
  nonce is its index alone; `SealedSource` keeps each chunk's tag from its first
  sealing and `read_at` fails with `Error::Integrity` when a chunk seals to another
  (L-9.4-11). Checked byte for byte against
  `vectors/encrypted-saves.json`.

- **An app's own backups** (SPEC.md § 9.5, `lantern-app-e2e-1`, scope
  `app_backups`): what an app holds of its user and no game's save does (a play
  history, settings, lists), kept on a server and encrypted on the device under
  the same `SaveKey` and recovery phrase as the saves. There is no form in
  clear. The scope `saves` does not give it: a device that paired without
  `app_backups` pairs again.

  ```rust
  const APP: &str = "org.example.shelf"; // the app's own homebrew id
  // Offered to this account, and not closed to new ones; asked for this server alone (L-9.5-12).
  if client.app_backups_open()? && they_agreed(&server_name) {
      let header = e2e::new_app_header(&key, APP, &entropy)?; // one for each backup
      let sealed = e2e::encrypt_app(&key, APP, &content, &header)?;
      client.send_app_backup(APP, &sealed, None)?; // after a cut, the same `sealed` again
  }
  let mine = AppBackupsOptions { homebrew: Some(APP.to_owned()), ..Default::default() };
  for backup in client.all_app_backups(&mine)? { // the newest first, from every device
      if backup.encryption.key_id != key.key_id() {
          continue; // ask for that key's recovery phrase before making a new key (L-9.5-15)
      }
      let content = client.open_app_backup(APP, &backup, &key)?; // whole, or `Error::RefusedBackup`
      break;
  }
  client.delete_app_backups(APP, None)?; // all of them; `delete_app_backup` erases one
  ```

  `send_app_backup` takes bytes already encrypted, never the content nor the
  key, and refuses before anything leaves what is not an app's encrypted
  backup, what is above `limits.app_backup_size`, and any where the family is
  absent or closed. Where the server takes no new one, `offers("app_backups")`
  is still true: offer to restore and to erase those it has. `open_app_backup`
  compares the homebrew, the scheme and the key's id before it downloads; a
  backup opens for its own homebrew alone. Showing the phrase before the first
  backup (L-9.5-16), asking before a restored one replaces anything (L-9.5-18)
  and putting no token and no key in the content (L-9.5-13) are the app's to do.
  Checked byte for byte against `vectors/app-backups.json`, and with the Python
  library both ways (`tests/app_backups_cross.rs`).
  - **What a backup holds** is said only once the user agreed, for this server:
    `client.app_backup_parts()` is how it asks (`AppBackupPartsAsk::Optional`,
    `Proposed`, `Required`, or `None`: offer nothing). Where it asks, say that
    the server will read the kinds of data and the app's version, name them
    (L-9.5-27), and ask again once it asks more than when the user answered
    (L-9.5-29). Then `client.send_app_backup_with(APP, &sealed, None,
    &AppBackupHolds { parts: &["activity", "settings"], app_version: "1.5.0" })`:
    ids of kinds of data, never a name, a count or a size. At `Required`
    nothing leaves without them.
  - **One part at a time.** `let mut reader = client.app_backup_reader(APP,
    &backup, &key)?` opens the header and the last chunk;
    `reader.read(offset, length)` then fetches only the chunks that hold those
    bytes, `reader.size()` being all of them. Where the parts are is the app's
    format: restore one only once its digest, read from inside the backup,
    matches (L-9.5-25).

- **Services** (SPEC.md § 5.12): a server may propose or require
  `app_backups` or `saves` in `asks.services` (it may also propose `groups`,
  never require it). Before it asks for a code, a
  client asks its user about the required ones that its app offers, and sends
  what they accepted in `agreed_services`, beside `agreed`:

  ```rust
  let services = asks::services_plan_of(&hello, &["app_backups", "saves"], Some(&accepted[..]));
  if services.why.is_some() {
      say("Pair without this server, or update the app."); // `Refused` or `Older`: no code
  } else if services.pair {
      let required = services.agreed_services.unwrap_or_default();
      client.pair_agreed_services("Lea's console", &scopes, key, None, None, &agreed, &required)?;
  }
  ```

  `pair` and `pair_agreed` give `Error::NotAgreed`, and send nothing, where a
  required service has its scope asked for. A requirement is for pairing
  alone: nothing holds a paired device. Send nothing for `saves` or
  `app_backups` before an act of the user for this server, proposed or
  required. No new save is sent to a server closed to them
  (`client.saves_open()`, `limits.saves_new`).

- **One account's devices together** (SPEC.md § 28, feature and scope
  `groups`): a household's consoles tell each other what they know, such as the
  day's play time, through the server, which keeps the latest **sealed**
  document of each device and reads none. The group key is made from the save
  key (§ 9.4), which the user carries between consoles by its recovery phrase
  (`groups::GroupKey`, feature `e2e`; a background process is given the key and
  its id alone, `GroupKey::new`). Ask for the scope `groups` when pairing, and
  send nothing before the user turned the service on for that server.

  ```rust
  let key = GroupKey::from_save_key(&save_key, "org.example.frostline")?;
  let answer = client.group_exchange(key.homebrew(), &[], since)?; // this device is listed first
  let device_id = &answer.devices[0].device_id;
  let seq = groups::next_seq(last, now);
  let presence = groups::presence("5a0c3e11", 60)?;
  let sent = [key.seal(device_id, "presence", seq, &presence, &entropy)?];
  let answer = client.group_exchange(key.homebrew(), &sent, since)?;
  for device in &answer.devices[1..] {
      for entry in &device.documents {
          let sealed = entry.sealed.as_deref().unwrap_or_default();
          let Ok(plain) = key.open_text(&device.device_id, &entry.name, entry.seq, sealed) else {
              continue; // take nothing of what does not open
          };
          let said = groups::read_plaintext(&entry.name, &plain); // `None`: newer or of another form
      }
  }
  ```

  `groups` holds the rules every app shares: `next_seq`, `takes`, `is_away`,
  `to_resend`, `judge_member`, `day_count` and `read_answer`, which tells a
  service withdrawn from a server out of reach. The library keeps nothing
  between runs: what `takes` and `judge_member` are given is the app's to keep.
  `Client::group_leave` erases what this device keeps there, `group_erase` what
  every device of the account keeps, and `groups_open` says whether a new
  device is taken.

- **What a server asks for, and where a pairing stands** (SPEC.md § 5.2,
  § 5.10; module `asks`): a server's owner may **propose** a choice of
  telemetry, or **require** it, and its handshake says so to every caller in
  `asks`, before any token. The module does no input or output:

  ```rust
  use lantern_protocol::asks::{self, PairingStage, Why};

  let reads = ["system", "play"]; // the sections this app can read on its console
  let hello = client.handshake()?;
  let mut plan = asks::pairing_plan_of(&hello, &reads, None::<&[&str]>);
  if plan.why == Some(Why::Older) {
      say("This app is older than what this server asks: update it."); // no pairing
  } else if let Some(screen) = &plan.screen {
      let accepted = show(screen); // the choices accepted; empty when its user refused
      plan = asks::pairing_plan_of(&hello, &reads, Some(&accepted[..]));
  }
  if plan.pair {
      let agreed = plan.agreed.unwrap_or_default();
      let mut pairing = client.pair_agreed("Lea's console", &["library", "account"], key, None, None, &agreed)?;
      while client.follow_pairing(&mut pairing)?.is_none() {
          draw(pairing.progress(now())); // the state and the seconds left
          wait(pairing.document.interval);
      }
  }
  ```

  - `plan.screen` names the lines: `required`, marked and locked, under words
    that say that to refuse one is not to use this server and that refusing
    sends nothing; `unread`, the required sections that this app does not
    read, which are not asked and are no refusal; `proposed`, which may start
    at "Yes" and say that the server proposes them; `optional`, which start at
    "No" as before; `history_days` (`None`: without a limit) and
    `rankings_accounts`, to say on the lines of `history` and `rankings`.
    Nothing is agreed to before the act that closes the screen.
  - Where the server requires nothing, `plan.screen` is `None` and the app
    asks once paired, as before; what the server only proposes is then read
    with `asks::read_asks_of(hello.asks.as_ref()).proposed`.
  - `pair_agreed` sends `agreed` only to a server that requires something
    (`pair` sends none). Both give `Error::NotAgreed`, and send nothing, when
    a required use is not agreed to (`why` is `Why::Refused`) or when the
    server requires a choice that this version does not know (`Why::Older`):
    no code is asked for.
  - `ProblemKind::AgreementRequired` (403 `agreement_required`) is a server's
    own refusal, at the pairing or later on any route when the device no
    longer shares what is required; `ProblemError::asks()` is what it asks
    for. The app then calls nothing of that server but the handshake, the
    account's routes and telemetry, says which choice is required and where
    to agree again, and does not ask by itself. Before a required choice is
    stopped, say that the server requires it and that the app will no longer
    use that server.
  - `follow_pairing` is `poll_pairing` that also keeps in the `Pairing` where
    it stands; `Pairing::progress(now)` is then what to show under the code:
    `state` (`Waiting`; `Seen` once someone gave the code on the server's
    page; then `Paired`, `Refused`, `Expired`, or `Ended` when the server did
    not say which) and `left`, the seconds left to the code, counted by the
    client's own clock (`ClientOptions::clock`, one that does not jump) from
    the last time the server said. An older server says neither: the state
    stays `Waiting`, and the count starts from the code's own `expires`. At
    the end, stop, say which end it was and offer a new code: ask for none
    without that press. Checked against `vectors/asks.json`
    (`tests/asks.rs`).

- **Administration** (SPEC.md § 5.7, scope `admin`): accounts (list, make,
  freeze or change scopes, delete with `confirm`), devices (list, revoke),
  waiting pairings (list, approve with its grant, refuse), invitations (list,
  make, revoke) and every account's requests (filter, decline, done). Every
  list has its `all_admin_*` that follows the pages. What the specification
  refuses (a name, a scope, a state, a limit) is refused before it is sent.

- **One's own account** (SPEC.md § 5.8): `account` (who this device is signed
  in as, for any token), `account_devices`, `update_current_device` (its name,
  the `ClientApp` it runs, also told at pairing: `pair`'s last argument),
  `account_activity` and `erase_activity` (scope `account`).
  `all_account_activity` skips the kinds this version does not know.
  `sign_out` asks the server to revoke the token, then forgets the token and
  the key here whatever the answer; it gives `false` when the access may still
  exist on the server: tell the user, and where to remove it
  (`about.account_url`). Erasing what the application stored is its own, but
  for the device key: the library keeps no store, so keep the key
  (`DeviceKey::seed_base64`) with the server's `uid`, address and pinned key,
  and give it (`DeviceKey::from_base64`) to the next `pair` with that server, so
  that a suspension is not lifted by pairing again (SPEC.md § 5.4). Never give
  it to another server: the same `uid`, at the same origin or with the pinned
  key.

- **Messages** (SPEC.md § 5.9, scope `messages`): `messages`, `send_message`,
  `mark_messages_read`, `remove_message`, and for the administrators
  `admin_messages` and `send_admin_message`. A message is the document
  `MessageCreate::new(text, client_id)` (`AdminMessageCreate::to` or
  `::to_everyone`) and its optional fields. Draw its `client_id` once with
  `new_client_id`, keep it with the draft, and send the same document again
  after a cut: the server keeps one message. The size is in bytes of UTF-8,
  checked against `limits.message_size` before it is sent. Show a message as
  plain text and open no address it holds by yourself.

  A message of the server may hold more than its text: a level, a display,
  blocks, an image, buttons. `lantern_protocol::messages::shown` says what to
  show of it from what your app can do (`Abilities`): the level, whether it
  counts in the badge, the display, its blocks or its `body`, the buttons. A part
  it does not know is never an error, and the text is always enough:

  ```rust
  use lantern_protocol::messages::{Abilities, shown};

  let able = Abilities { actions: &["open_title", "link", "answer"], ..Abilities::default() };
  for message in client.messages(&AdminList::default())?.items {
      let seen = shown(&message, &able);
      // Checked before anything decodes it; `None`: show the message without it.
      let picture = message.image.as_ref().map(|i| client.message_image(i)).transpose()?.flatten();
  }
  client.answer_message(&id, "yes")?; // one of the choices of its button `answer`
  ```

  Before a link opens, ask, with its host (`link_host`). `share_views(true)`,
  only when the user says so, lets the administrators see when a message was
  seen; `say_seen` then says it, and sends nothing while the account did not
  agree. An administrator's app writes the same parts
  (`AdminMessageCreate::with_rich`, which writes `body` too, `MessageBlock` and
  `MessageAction`; `keep_message_image` sends an image first): they are refused
  before they are sent when the server does not announce them in `limits`.
  `admin_message_recipients` gives whom a message went to and their answers: an
  account whose `views` is false does not share what it saw, never show it as
  "not seen".

- **Telemetry** (SPEC.md § 5.10, scope `account`): what a console says of
  itself (its system, its installed apps, its homebrew, its play time), to a
  server that asks for it and once its user agreed, each section and each use
  on its own. `lantern_protocol::telemetry` holds the rules, without input or
  output; the client sends nothing outside of them.

  ```rust
  use lantern_protocol::telemetry::{Agreement, Readings, document};

  let mut plan = client.plan_telemetry(agreed.as_ref())?;
  if let Some(ask) = &plan.ask {
      // Name the server, each section, each use, how long a history is kept; nothing ticked beforehand.
      let (sections, uses) = my_screen(ask); // both empty: refused, for good
      let answered = plan.answered(&sections, &uses, &OsEntropy)?;
      keep(&answered.to_json()); // `Agreement::from_json` reads it back
      plan = client.plan_telemetry(Some(&answered))?;
      agreed = Some(answered);
  }
  // Once a day at most. `None`: nothing may leave.
  if let (Some(made), Some(under)) = (document(&plan, &app, readings)?, &agreed) {
      // `console`: drawn once with `new_console_id`, never from the hardware, and kept.
      let entry = client.send_telemetry(&console, APP, &made, under, None)?;
      agreed = Some(under.taking(&entry)); // what its user stopped from elsewhere
  }
  client.stop_telemetry(&console, APP, Some("play"))?; // `None`: all of this app's
  ```

  `plan_telemetry` asks for what is new only: a refused section is not asked
  again, and a longer history is asked once. `document` leaves out what was not
  agreed to and says what was refused; a section left `None` in `Readings` is
  not known, which is not the same as an empty one. A `410` (`ProblemKind::Gone`)
  means that its user stopped it from elsewhere: `Agreement::ended`, and nothing
  asks again. `telemetry`, `all_telemetry` and `telemetry_entry` give back what
  the server keeps, `stop_all_telemetry` erases it for every console, and
  `week_of` and `minutes_played` count the weeks of play. The screen, forgetting
  the agreement at sign-out and keeping telemetry out of backups are the app's.

- **Rankings** (SPEC.md § 5.10, § 6.5): the use `rankings` puts games in lists
  that every user of the server sees. The screen of the agreement says so, and
  that a game needs `ask.rankings_accounts` accounts to be in one, the server
  owner's own number; at 1 or 2, that others may guess who plays (L-5.10-58).
  Lowered since, it is asked again, once. Agreed to without `view`,
  `statistics` nor `messages`, only the play time and the installed apps leave.
  To read them, the scope `library` is enough: they come with the other
  sections, and `ranking_of` tells which is one, and which.

  ```rust
  use lantern_protocol::telemetry::ranking_of;

  for section in client.sections()?.sections {
      match ranking_of(&section) {
          // Your own words, or `section.title`; the first of `apps` is the first of the list.
          Some("most-played") => show_numbered("The most played", &section.apps),
          _ => show_shelf(&section.title, &section.apps), // a shelf like another
      }
  }
  ```

- **What a server says of itself** (SPEC.md § 4.2): `about` in the handshake,
  and `server_icon`, the icon read without the token, on the server's origin
  alone, and checked before anything decodes it (`icon::icon_problem`: size,
  SHA-256, a still PNG or JPEG, its sides); `None` when there is none or it
  fails, never an error. A name and an icon prove nothing: show them as no
  verification.

- **The console a package is for** (SPEC.md §§ 6.1, 8.2):
  `consoles::console_check` says, before a download and again from the file's
  first bytes (`program_console`), whether a package is for this console,
  another, or does not say; `pick_for_console` takes the package of an entry
  with `console_packages`, `homebrew::packages_of` gives all of them, and
  `variants::prefer_variant` takes the console too.

- **Events** (SPEC.md § 18): `Client::events` is the stream (an iterator),
  resumed with `Last-Event-ID` after a cut, waiting the server's `retry`
  and backing off while connecting fails, `410` and `429` and `shutdown`
  handled, ended from another thread by its `StopHandle`; `poll_events` is
  the long poll of `changes`. The parser (`events::SseParser`) is pure, bounded
  (a line, an event's `data`) and fuzzed; an event of a type this library does
  not know, or of a newer `schema`, is skipped.

- **Save backups** (SPEC.md § 9):
  the account's backups, download checked against `size` and `sha256`,
  deletion, a backup in one request with its `Content-Digest`, and a
  resumable upload (`save_upload_resumable`) that asks the server where it
  stands after a conflict or a cut connection. An upload address on another
  host is refused.

- **Saves between consoles** (SPEC.md § 9.6): `SaveMeta::parents` says what a
  backup was made from (`None` says nothing, an empty list starts a line), and
  the listed `Save` gives `parents` and `sealed` back where the server's
  `limits.save_lineage` is true. The encrypted sends seal
  `SaveMeta::details` (person, name, `content_sha256`) with the backup's
  `sha256` and parents; `e2e::seal_block` and `e2e::read_block` do the same by
  hand (a block that does not match its entry reads as `None`).
  `lineage::content_sha256` takes each file's path, size and SHA-256,
  `lineage::new_person_id` draws a person's id, and `lineage::conclude` says
  `Same`, `Newer` or `Ask`. After a choice, send the backup with every head
  shown in `parents`, 8 at most, the newest first. Write into a console only
  when its user asks. A full account is `413 too_large`.

  A block can also name the copy itself (`copy` and `copy_parents`, 32 lower-case hex digits each, drawn at random when a copy is made), so that it stays the same from one console or server to another. After writing a copy into a console, name it in the next one's `copy_parents`. Sealing keeps the 8 newest and drops the oldest, then the field, rather than pass 1,024 bytes.

  ```rust
  use lantern_protocol::client::{SaveDetails, SaveMeta};
  use lantern_protocol::lineage::{Conclusion, conclude};

  let listed = client.saves(Some("0100ABCD00010000"), None)?.saves;
  // Keep those of one person (`e2e::read_block`), kind and slot, then:
  if let Conclusion::Ask(heads) = conclude(&listed, base.as_deref()) {
      show_choices(&heads); // the console's own save among them
      let meta = SaveMeta {
          parents: Some(heads.into_iter().take(8).collect()),
          details: Some(SaveDetails { name: Some("Lea".into()), ..SaveDetails::default() }),
          ..SaveMeta::default()
      };
      client.save_upload_encrypted("0100ABCD00010000", &archive, &key, &meta, None)?;
  }
  ```

  Checked against `vectors/save-lineage.json` (`tests/lineage.rs`).

- **A server that means harm** (`tests/hostile.rs`): a body that never ends,
  a document nested without end, something that is not JSON, a listing that
  never stops (a client follows at most 10 000 pages), a download that never
  ends. Each ends in an error, none hangs or exhausts memory.

- **Mirrors and peers** (SPEC.md § 19): `Client::download_via` reads a file
  from the peers of the network first, then from the file's mirrors, and from
  the server when none gives it; `Sources` says which ones. A source is
  untrusted: its bytes are checked against the server's document as the
  server's own are (size and SHA-256, nothing kept before), a source that
  fails or serves the wrong bytes is passed by, a half-done copy is resumed
  from the next one, and no token, signature or cookie of the server goes to
  it (a peer gets a grant, `Client::grant`, which is checked against the
  server's grant key before it is used; nothing goes over plain HTTP outside a
  private network). Mirrors and peers are reached through transports of their
  own, not the one that pins the server's key. `peers` has the grant's
  payload, signature and verification (against `vectors/grants.json`) and
  the address rules; `discovery` finds peers (`discover_peers`, `PeerFinder`
  looking at most once a minute) and reads DNS-SD records the application's
  mDNS library browses (`from_txt`, `peer_from_txt`; `from_txt_zone` and
  `peer_from_txt_zone` keep the zone of an IPv6 link-local address in the URL,
  `%25eth0`, RFC 6874). A peer's `uid` is the one it says itself, its reply's
  or the `uid=` of its record, never the instance name, `name` or the address
  (§ 19.5, L-19.5-4 to 6): `Peer::uid` is `None` for a record with none, a
  `uid` that is not a UUID in lower case, or one that a reply contradicts
  (`peers::peer_identity`; `peer_from_txt_reply` takes the `uid` of a reply
  you asked an older peer for), and a reply whose `uid` is not a UUID is
  passed by.

- **The mirrors a grant names** (SPEC.md § 19.7): a server may name, in the
  answer to a file's grant, mirrors that serve it to the holder of that grant
  (`Grant::sources`). `Sources::with_grant_sources` has `download_via` and
  `download_app_via` try them first, in the server's order, then the peers, the
  public mirrors and the server:

  ```rust
  let mirrors = HttpMirrors::default();          // http_transport, feature `http`
  let memory = MirrorMemory::new();              // one per server, kept while the app runs
  let sources = Sources::new().with_grant_sources(&mirrors, &memory);
  client.download_app_via(&app, &mut FileSink::new("frostline.nsz"), &sources)?;
  ```

  Nothing is taken on a mirror's word. It gets the grant and nothing else, over
  a connection checked first: by the `spki` the server gave, else by the CA
  store, and nobody is asked (L-19.7-6, L-19.7-18). The file is read as ranges
  of 64 MiB; with the server's chunk index (the app's `chunks`,
  `Sources::with_chunks` for another file) each chunk is checked before it is
  kept, so that a source that lies, refuses, redirects, is silent for 10
  seconds or slows down costs the chunk it was sending, and the next one goes on
  from there. One that asks to come back later (`429`, or `503` with
  `Retry-After`) is passed by until then, while the next one serves, and is
  asked again (Annex B.2). Without an index the file is checked at its end, and read again
  without who gave it when it is wrong. The server's own failure is the only
  error; what was checked by then stays in the sink for the next call.
  `MirrorMemory` leaves a mirror that lied alone for an hour (L-19.7-10) and
  keeps how fast each one was: for a file of 100 MB or more with an index, the
  first three are measured with 4 MiB each of the file itself (L-19.7-20).
  `sources` has what a client decides, checked against `vectors/sources.json`
  (`usable_sources`, `source_trusted`, `after_source`, `choose_source`); a
  transport of your own implements `SourceTransport`.

- **What slows a download** (SPEC.md § 6.7, § 5.10; `transfers`):
  `ClientOptions::pace` hears what the server and its mirrors say of their own
  pace (`Lantern-Pace`), as the bytes of each request begin. With it, a download
  also waits for a server that asks to come back later (`429`, or `503` with
  `Retry-After`: Annex B.2), the time it says or longer, `longest_wait` in all
  without a byte (ten minutes). Without it, or past that, the call fails with
  the server's error, its `retry_after` and its `pace`: nobody could stop the
  wait.

  ```rust
  impl PaceWatch for Screen { // on the thread that downloads
      fn heard(&self, heard: &Heard<'_>) {
          if !heard.wait.is_zero() {
              self.later(heard.wait); // once a second while it waits
          } else if heard.source != Source::Peer {
              self.pace(heard.pace); // limited, busy, cold; `None` when it says nothing
          }
      }
      fn pause(&self, time: Duration) -> bool { // 200 ms at most
          std::thread::sleep(time);
          !self.cancelled() // `false`: `Error::Stopped`
      }
  }
  options.pace = Some(screen.clone());
  ```

  It is a hint for people: show it only once the app saw for itself that it
  waits for the network, and not its own work or the storage. In WebAssembly,
  where a thread cannot sleep, `pause` is the application's to write.

  An app that measures its downloads has the cause of each, for its own advice,
  and the section `transfers` of telemetry, for a user who agreed to it:

  ```rust
  let mut done = Download {
      bytes: received,  // from this server and its mirrors, never from a peer
      lasted,           // without the pauses, the sleep and the waits asked for
      week: week_of(2026, 12, 24).unwrap_or_default(), // the console's own time zone
      link: Some(Link::Wifi),
      bars: Some(2),
      storage: Some(Storage::Card),
      ..Download::default()
  };
  done.spend(SlowCause::from(pace), waiting_for_bytes);
  done.spend(SlowCause::Processing, decrypting);
  done.spend(SlowCause::Storage, writing);
  if done.slowed_by() == Some(SlowCause::Storage) {
      advise_another_card(); // 70 % of the time or more
  }
  if done.counts() {
      kept.push(done); // 200 MB and 60 s at least; four weeks of them, on the device
  }
  readings.transfers = transfers::section(&kept, &this_week); // then `telemetry::document`
  ```

- **A maintenance of the server** (SPEC.md § 4.4): the server still answers, and
  closes some families for a while. Their calls fail with
  `ProblemKind::InMaintenance`, which is neither `ServerError` nor a refused
  token: keep the catalogue, the token and the files.

  ```rust
  match client.apps(&query) {
      Err(Error::Problem(p)) if p.kind == ProblemKind::InMaintenance => {
          screen.later(p.maintenance.as_ref(), p.retry_after); // always there
      }
      other => show(other?),
  }
  if let Some(now) = client.maintenance() { // planned or under way, as last said
      screen.banner(now); // `text` is plain text; `end` is a hope, not a promise
  }
  ```

  What is closed is not asked for: after a first refusal the calls of those
  families fail at once, and those of the families in `open` go on. Once
  `retry` seconds have passed, the next call reads the handshake first, once
  for all that waits. An app that shows the maintenance does it by itself:
  `Client::handshake_due` says when. The event `maintenance`, on the stream or
  in a long poll, sets it at random over the time the server gives, so that a
  thousand consoles do not come back together; a stream that a maintenance
  closes waits for its end. A user who presses "try again" is never held back:
  call `handshake`.

  A file keeps what arrived of it. `PaceWatch::maintenance` has downloads wait
  for the end when it gives `true`, and go on where they stopped, however long
  it takes (`longest_wait` does not count here); `heard` is told the time left
  every second. Without it they fail with the maintenance, and the next call
  resumes. A mirror's `503` is never the server's maintenance, and mirrors go
  on with the grants already given.

  ```rust
  fn maintenance(&self, now: &Maintenance) -> bool { // in `impl PaceWatch for Screen`
      self.banner(now); // each time it is still there
      !self.cancelled()
  }
  ```

- **Waiting one's turn** (SPEC.md § 25): a server whose bytes are too few for
  all may serve some while the others wait in a line. A file that waits has not
  failed: it begins by itself when its turn comes. An app that shows it says so
  in its `PaceWatch`:

  ```rust
  // in `impl PaceWatch for Screen`
  fn can_wait(&self) -> bool {
      true
  }
  fn queue(&self, place: &QueuePlace) -> bool { // waits however long: `longest_wait` does not count here
      self.waiting(place.position, place.wait, place.priority); // "4th in line, about 6 minutes"
      !self.cancelled()
  }
  ```

  - `position` and `wait`, in seconds, are hints: either may be `None`, and both
    may grow. `Client::place` gives the last one, `None` when nothing waits.
  - The server is asked again after `retry` seconds, or at once when the event
    `turn` comes to this client's stream or long poll. A client that downloads
    hears no event: have the one that listens call `came` on the handle that
    `Client::turn` gave. Only files wait: the catalogue goes on.
  - `false` gives the place back, and the error is a `ProblemKind::Queued`,
    neither `ServerError` nor `Unavailable`, with the place in `queue`; what
    arrived of the file is kept. A download stopped by `pause` keeps its place:
    `leave_queue` gives it back.
  - **Without `can_wait`** the server is not told that this client can wait: it
    sends the bytes, slowly while others wait.

  `Client::queue_place` says where this device stands before it downloads, on a
  server that offers `queue` (`None` on another): `line::FREE`, `line::FULL` (a
  file asked now would wait, about `wait` seconds), `line::WAITING` or
  `line::TURN`; it takes no place. `Client::use_queue_pass` has it go before the
  others for one of the account's `passes`: only when the user presses the
  button, for this wait. `ProblemKind::Conflict` says that there is no place, or
  no pass left.

- **While the server is away** (SPEC.md § 27): a server may sign in advance what
  a device may read. With this _permit_, mirrors, and consoles nearby when its
  owner allows it, go on giving games while it is unreachable. Only a token bound
  to a device key (`set_token` with a `DeviceKey`) has one.

  ```rust
  // At each refresh of the catalogue; it asks the server once a day at most.
  match client.permit(kept.as_ref(), Some("switch")) {
      Ok(PermitNow::Kept) => {}
      Ok(PermitNow::New(permit)) => kept = Some(*permit),
      Ok(PermitNow::None) => kept = None, // this server gives none any more
      Err(e) if erases_permit(&e) => kept = None, // the token was revoked, or the account frozen
      Err(_) => {} // keep it: the server is only away
  }
  store.save(&catalogue, kept.as_ref().map(KeptPermit::to_json).transpose()?)?; // in one write, where the token is

  // A file of the catalogue kept, whether the server answers or not.
  let sources = Sources::new()
      .with_grant_sources(&mirrors, &memory) // `HttpMirrors`, and the `MirrorMemory` of this server
      .with_peers(&found, &peers, &pins); // the consoles found, `HttpPeers`
  let source = client.download_without_server(&app, kept.as_ref(), &mut sink, &sources)?;
  ```

  - `KeptPermit::from_json` reads what was kept, checked again whole: start from
    `None` when it fails.
  - The server is asked first, always. The permit serves when it cannot be
    reached, says nothing for ten seconds, or answers `5xx` other than a waiting
    line; an answer such as `404` or `401` is the error as usual. While a holder
    gives, the server is tried again each minute, and goes on with the file from
    where it stands.
  - The permit's mirrors come first, then two consoles at most, of a private
    network, over HTTPS. One that drips, or asks to wait for longer than
    `ClientOptions::longest_wait`, is left; a slow one alone is cut now and then
    to try the server. A mirror is known by its `spki`, or by the CA store; a
    console by the card its server signed for its certificate, so the user is
    asked nothing and no pin changes (L-27.5-7). Until then it is sent no permit.
  - Each request is signed by the device key for the certificate the holder
    shows, so what a holder receives opens nothing elsewhere. It holds no name,
    token or server address.
  - Sizes, hashes and chunk indexes are the server's own, from the catalogue
    kept: a holder that lies is left, and the next one goes on from the last
    chunk checked. A clock that drifted is put right by the holder's `Date`,
    once, for these requests alone (L-27.6-5).
  - Without anyone to give the file, the error is the server's own.
    `Client::read_without_server` is the same for an installer, as
    `read_app_checked`.

- **Installing as it reads** (SPEC.md § 22.5): `Client::read_app_checked` (and
  `read_checked`) hands an installer the file a chunk at a time, from the same
  sources, each chunk held whole and checked by the server's index first. It
  refuses a file without an index before it reads a byte, and only its `Ok`
  makes the installation final: the whole file was checked too (L-22.5-3).

- **Pinning peers** (SPEC.md § 19.6): a peer's certificate is its own, so the
  client pins it per peer `uid`, as it pins its server's. A peer that speaks
  HTTPS announces `spki` in its reply and DNS-SD record (`Peer::spki`), and
  `peer_trust::peer_state` puts it in one of six states (known, first sight,
  unpinnable, changed, downgraded, unprotected, against
  `vectors/peer-pinning.json`). `Sources::with_peers` takes a `PeerTransport`
  (`HttpPeers`, which reads the key by a handshake stopped before a byte is
  written, then sends over a connection that must present it) and the
  `PeerPins` the application keeps per console profile (`MemoryPeerPins`
  lists and forgets them). In a state that asks, the grant is not sent until
  the user chose, through a `PeerAsker`: trust once, pin, or refuse, which is
  the default and what a client with no one to ask does. A peer with no `uid`
  has no pin: the client looks none up and keeps none, it is Unpinnable
  (HTTPS) or Unprotected (plain HTTP) whatever it announces
  (`peer_state_unidentified`), and the user is offered `PEER_CHOICES_UNIDENTIFIED`
  (trust once, refuse); a `Pin` answer is a refusal (L-19.6-10).

- **A link between two devices** (SPEC.md § 19.8): two consoles can join each
  other by a radio link of their own, with no router. Its addresses
  (`169.254.0.0/16`) are among a device's networks over HTTPS alone, and only
  while the application says that its user opened or joined one:
  `Sources::with_peer_links(true)`, for the time of the transfer, lets the
  client ask the link's peers, with a grant (`download_via`) or on a permit
  (`download_without_server`, `read_without_server`); it is off by default (L-19.8-3). A peer that
  answers plain HTTP there is refused without a question, whatever
  `with_peer_links` says, and a `Plain` pin is neither used nor kept for it
  (L-19.8-2): its reply is not read (`read_peer_reply`), no key is read and no
  grant leaves. `peers::peer_address` says where an address stands
  (`PeerAddress`: loopback, private, link, elsewhere), `peer_over_link` what a
  client does of a peer there (`OverLink`), `near_peer` whether it is one of
  the device's networks, and `is_private_address` stays false for a link's
  address (test vectors: `vectors/peer-links.json`). The crate has no peer
  server: answering a link over HTTPS alone (L-19.8-1), and opening the link
  itself on its user's request, are the application's.

- **System version** (SPEC.md § 6.1, L-6.1-8, L-6.1-9): an app may say the
  oldest system it asks of the device, `min_system` (`{ version, exact }`), a
  warning that comes before the download and never a `requires` token.
  `system::check_min_system` compares it with the device's version, in the
  profile's numbering, with no network (`vectors/min-system.json`);
  `system_version_from_packed` reads a Switch `RequiredSystemVersion`. Give the
  device's version as a `DeviceSystem` to `Client::download_app_for` (`download_app_with_seeds_for` for a differential download), or to
  `Sources::with_system` for `download_app_via`: the client says so, through a
  `SystemNotice`, before it reads a byte, and refuses only a version the
  package states itself (`exact`, `Error::SystemTooOld`), never a floor the
  server worked out. A `min_system` that is not of its form (a version that is not dotted, an `exact` that is not a boolean) is read as absent and the app is still read. Without a notice an exact version is refused and a floor
  goes on; without a device version, or with one that is not dotted, nothing
  is checked.

- **Sync** (SPEC.md § 20, scopes `sync.read` and `sync.write`): `Client::syncer`
  works on a profile's `SyncState`, which the application keeps and which
  reads by the schema rule (absent, newer or not a state is `None`; unknown
  fields are kept). Nothing of `/v1/sync` goes before the user agreed to the
  collection by name (`Error::ConsentRequired`); `info` and `pull` (the changes
  since the revision read, deletions included, or the whole collection after
  a `410`, over every page), `push` (checked before it is sent; all or nothing
  with `If-Match` when written from the whole collection; `SYNC_WRITE_LIMIT`
  items a request) and `delete` (no consent needed, L-20.1-3). Another
  generation than the one kept turns sync off and drops the state's copy
  (`Error::GenerationChanged`, L-20.3-2), also when a write is answered `409`.
  `sync::sync_merge` is the merge rule of § 20.4, checked against
  `vectors/sync-merge.json`, with the times of items (`parse_sync_time`,
  `format_sync_time`).

- **Differential updates** (SPEC.md § 22, feature `deltas`): `chunks` is the
  chunkers `lantern-cdc-1` (`cut_file`, `gear`, `chunk_bounds`) and
  `lantern-fixed-1` (`Chunker::Fixed`, § 22.4), a file's chunk
  index (`build_chunk_index`, `chunks_ref_for`, `chunk_size_for`, and
  `index_file`, which hashes and cuts a file in one read), the checks a
  client makes before it uses one (`read_chunk_index`: bytes of the size and
  SHA-256 `chunks` gives, `schema` 1, a chunker it knows, its file's `sha256` and
  `size`, chunks of 1 byte to the chunker's most, 100,000 at most, their sizes
  adding up to the file's: L-22.3-1), the plan of what to take from the bytes
  the client holds (`delta_plan`, `ranges_of`) and `assemble`, which checks each
  chunk and then the whole file as it goes and writes nothing past the file's
  size (L-22.3-2, L-22.3-3). All of it is checked against
  `vectors/chunks.json`. `Client::download_with_seeds` (and
  `download_app_with_seeds`, `download_package_with_seeds`, which first checks
  the package as `check_package` does) takes each chunk it finds in the seeds
  and reads the rest as `Range` requests of the server, each answer checked
  (`206`, the `Content-Range` asked for, no encoding, no byte more); the sink
  commits only once the file's `sha256` is right. It reads the whole file
  instead, and gives `None`, when the app has no index, the server withdrew
  the family, the index cannot be used, no chunk is in the seeds, or a range or
  a chunk fails (L-22.3-4). These read from the server alone:
  `download_app_via_with_seeds`, and `download_via_with_seeds` for another file,
  take the ranges, or the whole file, from the sources of `download_app_via`,
  each chunk checked before it is kept, and from the server last.

- **Static libraries, read** (SPEC.md § 21): `static_library::StaticLibrary`
  reads a library served as files, over a `StaticSource` it is given: a folder
  (`FolderSource`, which refuses a path or a link leading out of its root) or
  a web host (`TransportSource`, over the caller's `Transport`: HTTPS or
  loopback, no credential, no redirect followed, any `Content-Type` read as
  JSON). Its pages are read in their chain (`apps`, `titles`, `homebrew`), a
  title, an entry, cheat sets and their text, every `file` a document names
  must be a path below the root (`relative_ok`, the vectors' paths), and every
  file is checked by its size and SHA-256 as it arrives (nothing is kept
  otherwise). What a static library cannot answer is computed from its pages:
  `missing` by § 6.3's rules (the function `missing::missing` is the server's
  too) and `homebrew_updates` by `build`. Differential updates read its chunk
  indexes and ranges (`download_with_seeds`, the whole file on any failure).
  `find_library(address, transport)` tells a server from a static library in
  the order of L-21.3-3. A newer `schema` is `Error::NewerSchema`. Tested
  against a library written to a folder and read from it and over a scripted
  web host, with the layout vectors (`tests/static_library.rs`). Writing one
  is the server's (`server::static_export`, below).

- **The server** (feature `server`, SPEC.md § 4 to § 6; tokens, pairing and
  signed requests, § 5): a
  `Server` over a `Library` the application implements (or the `MemoryLibrary`
  for demos and small servers) answers a `Request` with a `Reply`, without
  input or output of its own, random bytes or clock but the ones it is given
  (`Options`). It serves the family `library` anonymously: the handshake (at
  `/.well-known/lantern` and under its base), the platforms, the apps with
  their filters, search and sorts, the pages by sealed keyset cursor
  (a cursor of another list, a forged one and an expired one are refused),
  what a device is missing (`missing`, also a function of its own), and the
  files with `Range`, `If-Range`, `ETag` and `Repr-Digest`; br, zstd or gzip as the client weighs them (pure-Rust `brotli` and `ruzstd`), `ETag` and
  `304`, CORS for the origins named and a browser's preflight, `HSTS`,
  problem+json for every error, `Date` on every answer, and `Discovery`, the
  answer to LAN discovery (only to a local address, five a second at most).
  With the feature `axum`, `server::axum_adapter::router` gives a `Router` to
  serve or to nest, files read in blocks on tokio's blocking threads. A
  stream of events or a long poll holds no thread while it waits: thousands
  may be open at once. The runtime needs its timers (`enable_all`, as
  `#[tokio::main]` does).
  `examples/demo.rs` serves a fictional library; the specification's
  conformance suite runs against it in CI, in the tests and as a program
  (`tests/server_conformance.rs`, `Lantern Core +titles +homebrew +cheats`).
  - **Without `Options::auth`**, the library is served to everyone and a token
    is a 401, as before.
  - **With it** (`Auth`: the `Accounts` and `Tokens` the application keeps,
    `MemoryAccounts` and `MemoryTokens` for tests and small servers, and the
    entropy that makes tokens), the server pairs devices (SPEC.md § 5.2): the
    code (8 symbols, 40 bits), the poll address (192 bits) that gives the
    token once, `verify` and `verify_complete`, `202` while waiting, `410`
    for a refusal, an expiry or a second collection, `slow_down` with a
    `Retry-After` counted from the last poll answered, limits per address on
    pairing requests and on wrong codes, and a page at `/pair` that shows the
    device and the short fingerprint of the server's key. A GET never
    approves (L-5.2-11). With an `Approver` (`Auth::approver`: the
    application's own sign-in, which names the account from a request; no
    password goes through the server's routes) the page holds a form to
    approve, with the scopes to keep, or to refuse; the form carries a token
    sealed over the pairing, the account and the time, good as long as the
    code, and the page sends `form-action 'self'`. Without one, or when the
    application would rather draw its own page, its sign-in calls `Server::pairings`,
    `pairing_by_code` (a typed code read as L-5.2-14 says, its misses
    counted), `approve_pairing` (the scopes are those asked, approved and the
    account's) and `refuse_pairing`. A poll that waits answers `202` with
    `{state, expires}` (L-5.2-19): the page turns the state to `seen` once a
    signed-in account has given the code, shows the time left and what the
    device's user agreed to of what the server requires; your own page calls
    `Server::pairing_seen(id)` and reads `PendingPairing::agreed`, `seen` and
    `left`, the seconds left to the code, to count down the same time as the
    device. A pairing that was refused or that expired answers `410` with
    `pairing: refused` or `expired` for ten minutes; one that was collected
    says nothing. Tokens are kept as SHA-256 hashes
    (L-5.1-3), bound to the device key at pairing, which is refused when it is
    not a canonical key or is of small order; a request that carries a bound
    token is checked as § 5.4 orders it (`signature_required`,
    `signature_invalid`, `signature_expired`, `signature_replayed`, a body
    that does not match its `Content-Digest` is a 422, `Accept-Signature` on
    each 401); the poll of a pairing with a key is signed by it; an
    anonymous call is the `library` scope or a 401 as `Auth::public` says; a
    frozen account is a 403 `account_frozen` with every feature at 0 but
    `pairing` and `signatures`; a token never holds a scope its account lost.
    `Request::remote` (the address; `axum_adapter` reads it when the router is
    served with `into_make_service_with_connect_info`) keys the limits, an
    IPv6 address by its /64. Of the signed requests remembered against a replay
    (`Auth::nonce_limit`, 200,000), one device holds a tenth and one network a
    quarter, or `Auth::nonce_network_limit`: past any, `429 slow_down`.
    Tested without a network (`tests/server_auth.rs`, the Rust client pairing
    with a key and reading signed included) and by the conformance suite with
    the token and the key of a device the test pairs and approves.
  - **Behind a reverse proxy**, name it in `Options::trusted_proxies`
    (`10.0.0.0/8`): the limits of pairing, of event streams and of remembered
    signatures then count a client by its `X-Forwarded-For` address, as far as
    these proxies vouch for it. By default none is trusted: every client shares
    the proxy's allowance, and a client's own header never picks its address.
    Two cases have no limit of signatures by network: a proxy you did not name,
    when its address is local and it sends `X-Forwarded-For` or `Forwarded`,
    and a named one that does not say who its client is.
  - **The other families of the library** (`server::Library`'s optional
    methods, each a default that offers nothing): `titles` (one, many up to
    the limit, `titles/changes` and `media/{name}` kept a year), `changes`
    and `titles/changes` over a `Journal` (epoch and position, sealed `since`
    tokens: `400` for a forged one, `410` for another epoch), `sections`,
    `homebrew` (entries, pages, filters, the update check, packages whose
    manifest and root the profile checks) and `cheats` (sets listed and read
    as files; `POST`, `PUT` and `DELETE` with the scope `cheats.write`, only
    on a server that pairs and a library that writes them, `405` otherwise;
    the profile's build id, source, note, 1 MiB and line format are checked).
    `MemoryLibrary` holds all of them for tests and small servers
    (`tests/server_families.rs`); the conformance suite reaches Lantern Core
    +titles +homebrew +cheats.
  - **DNS-SD** (`server::mdns::Responder`, SPEC.md § 4.1, L-4.1-4): the
    service `_lantern._tcp` with the keys `uid`, `path` and `v` (`Responder::for_peer`
    does the same for a peer's `_lantern-peer._tcp`, with `uid`, `servers`, `path`,
    `v`, `tls` and `spki`, § 19.5), answered to
    the questions for the type, the instance, the host and the list of
    services, by multicast or by unicast to a one-shot query, silent beyond
    the local networks; `reply` is without input or output, `serve` reads the
    socket the application bound to port 5353. IPv4 (`224.0.0.251`, A records)
    and IPv6 (`ff02::fb`, AAAA records): the application binds a socket of
    each family and runs `serve` on each; the records take a list of
    addresses. The suite's `--dns-sd` check passes against it; the multicast
    of IPv6 is tried on loopback only, never on a dual-stack LAN.

  - **Invitations and rating caps** (SPEC.md §§ 5.5, 5.6): an invitation's
    code is redeemed at pairing and approves the device at once, with what the
    invitation and the account hold, counted per device and limited per
    address; a cap (`ratings`: the age of each rating, `stricter_cap`) hides
    what is above it everywhere (titles, apps, cheats, homebrew, files).
  - **The administration** (`AccountAdmin`, `MemoryAccounts`; scope `admin`,
    SPEC.md § 5.7): accounts, devices, waiting pairings, invitations and every
    account's requests. Deleting an account revokes its tokens and invitations
    and erases its backups and requests.
  - **What it says of itself** (`Options::about`, `ServerAbout`; SPEC.md
    § 4.2): who runs it, a text, its icon (a square PNG or JPEG of 64 to 512
    pixels, 256 KiB at most, checked when the server is made), a website, the
    page of the accounts. The text, as `Options::motd`, is one `Text` or one
    by language (`Text::by_language`), given in the caller's.
  - **Each account's devices and activity** (SPEC.md § 5.8): with `auth`, a
    device reads its account, renames itself and signs out, even frozen, which
    ends its streams at once. `Tokens` keeps the app a device says it runs and
    when it last came, to the minute (`update_device`, `used`). With
    `Options::activity` (`ActivityStore`, `MemoryActivity`), the server keeps
    `activity_days` days (30 by default, 90 at most) of what the devices did:
    signed in or out, a download (once a day for a file and a device), a
    backup, a request; the account reads and erases it, the administrators do
    not see it. `Server::revoke_device` is for the application's own pages.
  - **Messages with the administrators** (`Options::messages`,
    `MessageStore`, `MemoryMessages`, `message_limits`; SPEC.md § 5.9): a
    conversation for each account and announcements to those that exist when
    they are written; one message for a `client_id`, `409` for the same with
    another content, `429` past the limits by minute and by day, erased in
    number and in time and with the account. `Server::write_message` writes
    from the application's own pages. Announcements need `Auth::with_admin`,
    which lists the accounts. `Options::message_parts` says what the
    administrators may put beyond a text: `MessageParts::default()` is
    everything (the level `quiet`, displays, text in blocks, an image, buttons,
    who saw it), `MessageParts::none()`, the default, a text alone.
    `Server::set_message_parts` changes it while the server runs: a part turned
    off leaves every message, those written before included, and turning
    `views` off erases what was seen. `Server::keep_message_image` and
    `Server::message_recipients` are for the application's own pages. A
    `MessageStore` of your own has these methods to add (`answer`, `saw`,
    `recipients`, `keep_image`, `targets`, `untarget`…).
  - **Telemetry of the consoles** (`Options::telemetry`, `TelemetryStore`,
    `MemoryTelemetry`, `Options::telemetry_settings`; SPEC.md § 5.10), for the
    accounts that agreed. It is off until the owner names a use:
    `TelemetrySettings::new(&["view", "statistics", "history"])`, whose fields
    say the sections, the days an entry is kept (180), those of its history
    (365; `None`: no limit), the size of a document and the entries of one
    account. A document is kept only for the uses and the sections both
    announced and agreed to, the last in place of the one before. Stopping
    erases at once: one use, one section, one app of a console, or everything;
    so do a sign-out, the end of the account and the owner's withdrawing of a
    use or a section. `Server::telemetry` is for the application's own pages:
    `entries(None, Some("statistics"))` and `document(&key, Some("statistics"))`
    give nothing to a use that is not in effect; `set_settings` changes the
    settings while the server runs, and `sweep`, called once a day, erases what
    is too old. Nothing of a document is said in an error. An expired token, or
    one your `Tokens` no longer lists, is a device gone: what it sent is erased,
    so `Tokens::list` must not answer an empty list when it only failed.

    **What the server asks for**: `required` names the sections and uses
    without which no device uses the server, and `proposed` those an app may
    show as already chosen, saying that the server proposes them. Both are
    empty by default, so every choice is optional and nothing is ticked, until
    the owner sets them:

    ```rust
    let mut settings = TelemetrySettings::new(&["view", "statistics", "history"]);
    settings.required = vec!["system".into(), "view".into()]; // with one of view, statistics, messages and rankings at least
    settings.proposed = vec!["play".into(), "statistics".into()];
    settings.held_from = Some(1_799_712_000); // the devices paired by then keep their access until then
    options.telemetry_settings = settings;

    let held = server.held_devices(None)?; // the devices that no longer share what is required, for your own pages
    ```

    The handshake then gives `asks` to every caller (`Server::asks`). A
    pairing request whose `agreed` lacks a required use gets `403`
    `agreement_required` and no code, before an invitation is spent, and never
    for a section, which an app may not read. A device that sent an entry
    without what is required, or none within a day of its pairing (`GRACE`),
    is **held**: the same `403` on every route but the handshake, the
    account's and telemetry's, until it sends a document that meets it;
    nothing is erased nor revoked, a token without the scope `account` is
    never held, and what is only proposed holds no one. An app that does not
    know `asks` cannot pair with a server that requires something: say so
    next to the setting. A box ticked in advance is no consent in European
    law, nor is access that depends on one: these two settings are the
    owner's to decide. Checked against `vectors/asks.json`
    (`tests/server_asks.rs`).

    The section `transfers` (what slows a console's downloads) is asked for
    with the others unless `sections` leaves it out, and no history holds it
    (L-5.10-64).

    With the use `messages`, the application's own pages may choose by it whom
    to write to (§ 5.9), and by nothing else:

    ```rust
    let records = server.telemetry().ok_or("no telemetry")?;
    let mut old = records.entries(None, Some("messages"))?;
    old.retain(|e| {
        let document = records.document(&e.key, Some("messages"));
        matches!(document, Ok(Some(d)) if runs_an_old_system(&d)) // your own condition
    });
    let message = AdminMessageCreate::to_consoles("System 23.0.1 is out.", kept_with_the_draft);
    let sent = server.write_to_consoles(&message, &old, "ada")?; // one an account
    ```

    Each message says that it was chosen, and for which consoles of its account.
    A console that stopped since it was chosen, or agreed anew, is left out:
    compare what was sent with what was asked. After an error, the same
    `client_id` finishes the send without a second message. Whenever the use
    stops, by its user, by a sign-out, by its age or by the owner, the messages
    kept name the console no more (L-5.9-51). A message posted to the route with
    `targeted` or `targets` is refused (L-5.9-49).
  - **Rankings** (`Server::rankings`, `Options::ranking_titles`; SPEC.md
    § 5.10, § 6.5): the most played, rising, most installed and most downloaded
    games, as sections of the library, once the telemetry has the use
    `rankings`:

    ```rust
    let mut settings = TelemetrySettings::new(&["view", "rankings"]);
    settings.rankings_accounts = 5; // from how many accounts a game is ranked: 1 or more
    settings.rankings = vec!["most-played".into(), "rising".into()]; // all by default
    settings.unranked = vec![Game::new("switch", "0100ABCD00010000")]; // left out by the owner
    options.telemetry_settings = settings;
    let titles = [("en", "Most played"), ("fr", "Les plus joués")]; // in English by default
    options.ranking_titles.insert("most-played".into(), Text::by_language(titles));

    let week = server.rankings()?; // every Monday (UTC)
    ```

    A game counts the accounts that agreed to it, one each whatever their
    consoles, over the four weeks that are over, and is ranked from
    `rankings_accounts` of them (5 by default). No list says how many, or who.
    The count is kept with the telemetry and made once a week, by whoever asks
    first: call `Server::rankings` on Mondays, since the activity, kept for
    `Options::activity_days`, may no longer hold what the most downloaded need
    (they also ask for the use `downloads`). Raising the number counts again at
    once; lowering it asks the users again, and counts only those who agreed to
    it. A list has 3 to 20 games of the library, of which a caller gets those it
    may see; under 3, it has none. Only accounts get them, even where the
    library is public, and a ranking that the library gives by itself is left
    out. Turning the use off erases the lists; what a person stops is out of the
    next count. `server::rankings::count` is the rule alone, without a store. A
    `TelemetryStore` of your own has `rankings` and `keep_rankings` to add, and
    keeps the number each user was told, `StoredTelemetry::rankings_accounts`.
  - **What survives a restart.** The stores named `Memory…` forget everything,
    and are what a server has unless told otherwise. These keep it, in the same
    files as the Python library's, so that a server may be written again in the
    other language and keep its own:

    | Store | What it keeps | Where |
    |---|---|---|
    | `SqliteAccounts` | the accounts, their devices (a token's hash, never the token) and their invitations | a SQLite file |
    | `SqliteRequests` | the requests for games | a SQLite file |
    | `SqliteSync` | the sync data | a SQLite file |
    | `SqliteActivity` | what the devices did | a SQLite file |
    | `SqliteMessages` | the messages | a SQLite file |
    | `SqliteTelemetry` | the telemetry | a SQLite file |
    | `SqliteOffline` | the permits it signed, and what it took back | a SQLite file |
    | `SqliteGroups` | the sealed documents of one account's devices | a SQLite file |
    | `SqliteEvents` | the events of the streams and the long polls, the last `EventOptions::keep` | a SQLite file |
    | `SqliteJournal` | the changes of a `MemoryLibrary`, for `changes` | a SQLite file |
    | `FileSaves` | the save backups, and the uploads under way, which go on after the restart | a folder |
    | `FileAppBackups` | the apps' own backups | a folder |

    ```rust
    let accounts = Arc::new(SqliteAccounts::open("accounts.sqlite3")?);
    let journal = Arc::new(SqliteJournal::open("journal.sqlite3")?);
    let library = MemoryLibrary::new("/api/lantern", entropy.clone()).with_change_log(journal);
    let mut events = EventOptions::new(&*entropy);
    events.store = Some(Arc::new(SqliteEvents::open("events.sqlite3")?));

    let mut options = Options::new(uid, "My shelf", &*entropy);
    options.secret = secret; // 32 random bytes that you keep: another one refuses the ids given before
    options.auth = Some(Auth::new(accounts.clone(), accounts.clone(), entropy).with_admin(accounts));
    options.requests = Some(Arc::new(SqliteRequests::open("requests.sqlite3")?));
    options.sync = Some(Arc::new(SqliteSync::open("sync.sqlite3")?));
    options.saves = Some(SaveOptions::new(Arc::new(FileSaves::open("saves")?)));
    options.events = Some(events);
    ```

    - The files in SQLite ask for the feature `sqlite`, which builds SQLite
      with the crate, so a C compiler is needed; the folders do not.
    - A SQLite file is readable by its owner alone (on Unix). A link in its
      place is refused, and so is a file written by a newer version
      (`StoreSchemaError`), which is left as it is. Several processes may open
      the same one. A folder is for one process at a time; an `index.json` of a
      newer schema is read as empty and never written over: every write then
      gets `503`.
    - A file of an earlier version gains what it lacks when it is opened: one of
      accounts of schema 1 becomes one of schema 2; those of messages from before
      their parts, and of telemetry from before the rankings, keep their schema.
    - With `SqliteEvents` and `SqliteJournal`, a client goes on after a restart
      from the last id or `since` it has, in place of a `410` and a full read.
      Processes may share the events' file, with the same `Options::secret`: a
      stream of one sends the events of the others, within
      `EventOptions::poll` (200 ms). A `MemoryLibrary` is filled anew at each
      start: give each app the `id` it had, or a client takes it for another
      one, and record in the journal (`ChangeLog::record`, `ChangeKind::Removed`)
      what went while the server was stopped.
    - When a store cannot be read or written, the answer is a `500`, told to
      `Options::on_error`: never a `401`, which would have a device forget its
      token. An event or a change that a full disk refused waits in memory until
      the file takes it.
    - Deleting an account erases what it had in every store, and its name from
      the events told to several accounts; an account made again under the same
      name finds nothing of it. The SQLite files overwrite what is erased, their
      write-ahead logs too.
    - `SqliteAccounts` also gives an account a rating cap (`set_rating_cap`) and
      holds one device back without unpairing it (`set_suspended`: `403`
      `account_frozen`). Cutting an account's scopes back cuts its devices', for
      good.
    - The key of a suspended device is not paired again while the suspension
      lasts, by an approval (`409`) or by an invitation (`403`), even after it
      signed out: `Tokens` then holds the key (`holds`, `release_hold`; a store
      of your own adds `hold`, `holds`, `release_hold` and `key_suspended`, or
      only the devices it lists count). Deleting the account, or revoking a
      device still paired, ends it.
    - A suspension may say why (SPEC.md § 5.11): `suspend_user(name, None, &suspension)`,
      with a `Suspension`'s `reason`, `language`, `until` (Unix seconds) and `messages`,
      and `suspend_device` on `MemoryTokens` and `SqliteAccounts`. The handshake gives it
      to the one suspended (`account.suspension`, `of` `account` or `device`), the reason
      is also the `detail` of their `account_frozen` errors, and the suspension ends by
      itself at `until` (ask `frozen_at` and `suspended_at` rather than `frozen` and
      `suspended`). Their messages stay open (`messages: false` closes them), with no
      button but `answer` and `link`; nothing else does. Write in `reason` only what that
      person may read. The administration API takes and gives the same `suspension`.
      A store of your own keeps the `suspension` of `AccountInfo` and `TokenRecord` and
      the `until` of a `Hold`, and adds `suspend_user`; without it, a suspension that says
      something is refused (400).
    - The TypeScript library's file of events has another layout: only Python's
      is read here.

    A store of the application's own implements the same traits (`Accounts`,
    `Tokens`, `AccountAdmin`, `RequestStore`, `SaveStore`, `AppBackupStore`,
    `SyncStore`, `EventStore`, `ChangeLog`…), each method giving a `StoreError`
    when it fails. `TokenRecord::new`, `StoredRequest::new`,
    `UploadSession::new`, `StoredAppBackup::new`, `Invitation::new`,
    `StoredEvent::new` and `LoggedChange::new` build again what it reads.
  - **Saves** (`Options::saves`, `SaveStore`, `MemorySaves`, `FileSaves`; SPEC.md § 9): one
    request, or a resumable upload with the offset and the final digest, the
    most recent backups kept per title, and encrypted ones (§ 9.4) kept as
    they come. `SaveLimits::total` (2 GiB, never below `size`) bounds an
    account: `413`, and nothing is dropped for it. `MemorySaves` and
    `FileSaves` also keep each backup's `parents` and `sealed` (§ 9.6,
    `limits.save_lineage`): beyond the limit per title, neither a head nor a
    device's newest is dropped. A `SaveStore` of your own keeps working
    without that; to offer it, keep each `Save` whole and the sending device,
    and override `keeps_lineage`, `keep_from` and `senders` (and keep
    `UploadSession::device_id`).
  - **Services** (SPEC.md § 5.12): `Options::service_levels`
    (`ServiceLevels` of `app_backups` and `saves`: `ServiceLevel::Optional`,
    the default, `Proposed` or `Required`), then `Server::set_service_levels`.
    A level is said in the handshake's `asks` only while its service is
    offered and takes new ones; one without its store does not stand. A pairing
    that asks the scope of a required service without naming it in
    `agreed_services` gets `403` `agreement_required`, an invitation's too,
    which is not spent. Show `PendingPairing::agreed_services` on your own
    approval page; `/pair` and `/v1/admin/pairings` do. A paired device is
    never held for a service. `Options::saves_new: false`, or
    `Server::set_saves_new(false)`, closes the saves to new ones (`403`,
    `limits.saves_new: false`) and still lists, gives and erases the others.
  - **The apps' own backups** (`Options::app_backups`, `AppBackupStore`,
    `MemoryAppBackups`, `Options::app_backup_limits`; SPEC.md § 9.5), which the
    server cannot read. They are off until the owner says so:
    `Options::app_backups_mode`, then `Server::set_app_backups_mode` from the
    server's own settings. `AppBackupsMode::Off` puts the family at 0 and gives
    nothing of what is kept, `Closed` refuses new ones (`403`,
    `limits.app_backups_new: false`) and still lists, gives and erases the
    others. One that is not encrypted is a `400`, and nothing of it is kept or
    said back. Beyond `kept` (10) for a homebrew, a platform and a device, the
    oldest of those goes, and no other's; `total` (256 MiB) bounds an account,
    `413`, and nothing is dropped. The same bytes sent again by the same device
    are the backup already kept (`200`). An account sees its own alone, an
    administrator nobody's, and deleting the account erases them, whatever the
    mode. `FileAppBackups` keeps them across a restart.

    `Options::app_backup_parts` (`AppBackupPartsAsk::Optional`, `Proposed` or
    `Required`) asks what each backup holds, and
    `Server::set_app_backup_parts` changes it while the server runs; without it,
    the server takes none of it and erases what its store kept, at start too. A
    store of your own now has `forget_parts()`.
  - **Requests** (`Options::requests`, `RequestStore`, `MemoryRequests`,
    `SqliteRequests`;
    SPEC.md § 11): the table of states, and a request done when its title
    arrives in the library.

  - **Events** (`Options::events`, `EventOptions`; SPEC.md § 18): the stream
    at `<base>/v1/events` (`Body::Stream`: a reader that waits, read by a
    thread of its own; `axum_adapter` waits in the event loop instead; `retry`, `ready`, `id`s that
    are tokens of `changes`, as those of `changes` start a stream, `Last-Event-ID` or `?since=`, a heartbeat, an end
    at the lifetime or when the token is revoked or the account frozen) and
    the long poll (`changes?since=&wait=`). `library` events come from the
    library (`Library::on_change`, which `MemoryLibrary` calls; a library that
    does not calls `Server::library_changed`), `request`, `save`,
    `message` (ids, level and counts, never the text) and `pairing` events from the server itself, each told only to the callers
    that may see it (scope, account, platform, rating cap).
    `Server::shutdown` tells the streams and ends them. A client that is gone
    frees its slot at once (`Body::Stream::close`). The event `sync` tells
    an account's streams of a collection that changed. The last
    `EventOptions::keep` events are kept in memory, or by `EventOptions::store`.
  - **Peers** (`Options::peers`, `PeersOptions`; SPEC.md § 19.3): the grant
    key (an Ed25519 key of its own, never a device's), its public part in the
    handshake's `peers.key`, the same for every caller, and
    `GET <base>/v1/grants/sha256/{hex}`: a grant, `peers.lifetime` seconds
    long (300 by default, 900 at most), for an app or a homebrew package the
    caller may read (its platform, its rating cap), `404` for any other file.
    The library names its public mirrors itself, in `mirrors`; those that ask
    for a grant (§ 19.7) are named by `PeersOptions::with_sources`, a function
    asked for each grant (`SourceQuery`: the file, its size, the platform, the
    caller's address and account). Name only a mirror that holds the file and
    checked it (L-19.7-2), and go on serving the file: a mirror is a hint.
    `spread` puts those that would do as well in an order that differs from one
    caller to the next, the least busy first (L-19.7-19). An address or an
    `spki` that is not one is left out, a private address is named to callers of
    a private network alone (L-19.7-4), 8 at most, and a function that fails
    costs no grant (`Options::on_error` is told).
  - **A maintenance** (`Server::maintenance`, `PlannedMaintenance`; SPEC.md
    § 4.4), planned or at once:

    ```rust
    let mut plan = PlannedMaintenance::default();
    plan.start = Some(in_an_hour); // Unix seconds; now without it. Planned, it closes nothing yet
    plan.end = Some(in_three_hours); // without it, it ends by itself after `longest` (a day)
    plan.text = Text::from("The shelf moves to a larger disk."); // or one in each language
    plan.open = vec!["events".into(), "saves".into()]; // the families that go on
    plan.spread = 900; // over how long the consoles come back: 60 s for a few, 900 for a thousand
    let planned = server.maintenance().plan(plan)?;
    server.maintenance().stop(); // over, or called off
    ```

    The handshake says it, the streams of events hear of it, and what is closed
    answers `503` with the code `maintenance` and a `Retry-After` drawn for each
    answer. `peers` in `open` leaves the grants, and so the mirrors. It begins
    and ends by itself, and:

    - **the owner is never locked out**: everything goes on for the scope
      `admin` (`admin: false` changes it), and `plan` and `stop` are calls of
      your program, which needs no token;
    - **the files begun before it go on** for `grace` (15 minutes; 0 for none);
    - **`accounts: false`** says that the accounts cannot be read, while they are
      restored: a token gets `503`, never a `401` that would have the consoles
      forget it. Nobody is known as an administrator then;
    - **a restart forgets it, unless you keep it**: `planned()` gives what to
      write with `serde` (`None` once it is over), and `plan` takes it back at
      the next start, with the end it had.

    Each process of a server has a `Maintenance` of its own
    (`Options::maintenance` takes one you made): plan it in every one, with the
    same `start`. The library starts no thread: the time planned is looked at
    with each request, and while a stream or a long poll is open; a host whose
    own listener (`listen`) must hear of it with nobody there calls `follow`
    from a timer. A host that adds routes, or serves the files itself, calls
    `check_open(&request, "library", Some((sha256, size)))` and answers with
    `problem_reply` when it gives a `Problem`.
  - **What slows a file** (`Options::pace`, `Pacer`; SPEC.md § 6.7): a
    function asked for each file (`PaceQuery`: its SHA-256, its size, the
    caller's address and account) says what is true of these bytes, or nothing:

    ```rust
    options.pace = Some(Arc::new(move |query| {
        Ok(if limits.slows(query.account.as_deref()) {
            Some(Pace::Limited { on: Some(PaceOn::Account), ends_in: Some(limits.seconds_left()) })
        } else {
            downloads.many().then_some(Pace::Busy)
        })
    }));
    ```

    It is sent as `Lantern-Pace` with the bytes of a file, never with a `HEAD`,
    is shown to the pages of `cors_origins`, and tells whose limit it is to a
    caller with a token alone (L-6.7-3). It holds nothing back: the limit is
    your server's. Slow the bytes rather than refuse them; to have a client come
    back later all the same, answer `Problem::new(429, "slow_down", …)` with a
    `Retry-After` in its `headers`.
  - **A line for the files** (`Options::queue`, `FileLine`; SPEC.md § 25): the
    crate decides nothing. It asks yours before the bytes of an app or of a
    homebrew, and says what it was told:

    ```rust
    impl FileLine for Queue {
        /// `None` when it is served now.
        fn place(&self, caller: &LineCaller, file: &LineFile) -> Result<Option<QueuePlace>, StoreError> {
            if self.take(&caller.key) {
                return Ok(None);
            }
            Ok(Some(self.standing(&caller.key))) // its `state`: `line::WAITING`; `position`, `wait`, `retry`, `keep`
        }
        // …
    }

    options.queue = Some(Arc::new(queue));
    server.turn_came(&key, 60)?; // a turn has come: its device hears the event `turn`, and need not ask often
    ```

    - `look` answers `GET /v1/queue` and takes no place, `leave` gives a place or
      a turn back, and `use_pass` gives `None` when there is no place, or no pass
      left (`409`).
    - `LineCaller::key` names the device, whatever it opens, and holds no address
      nor token; `account` is whose places are served in turn. A device has one
      place.
    - `LineFile::can_wait` is false for a client older than the line: it takes
      its place like another, but its bytes are sent, with `Lantern-Pace: busy`.
      Holding them back until its turn is your server's, around the answer's
      body, as for the pace; so is knowing when an answer ends, which frees a
      turn.
    - What is refused anyway takes no place, a maintenance included; its time
      does not count in `keep`: `Server::maintenance` says when there is one.
    - A line that fails goes to `Options::on_error`, and the file is sent.
      `Server::set_queue` sets it, or removes it, while the server runs.
  - **Permits for when the server is away** (`Options::offline`, `OfflineStore`,
    `MemoryOffline`, `SqliteOffline`; SPEC.md § 27): they need accounts
    (`Options::auth`) and `Options::peers`, whose key signs them too.

    ```rust
    // What it signed, to take it back: never in memory on a real server
    let mut offline = OfflineOptions::new(Arc::new(SqliteOffline::open("offline.sqlite3")?));
    offline.settings.lifetime = 7 * 86_400;
    offline.mirrors = Some(Arc::new(|asked| Ok(north(asked)))); // the mirrors that take permits, each with its spki
    options.offline = Some(offline);

    let mut settings = server.offline_settings(); // its owner's switches, while it runs
    settings.peers = true;
    server.set_offline(settings)?;
    ```

    - A permit cannot be called back from a holder that is cut off too:
      `lifetime` (an hour to 30 days) is the longest that a right taken away can
      last there. Say so where the owner sets it (L-27.7-1).
    - What is withdrawn needs no call of yours. At each request of the family,
      the lists it signed are compared with what each device may read now: a
      device revoked, an account frozen or deleted, a scope or a rating cap, a
      file hidden or removed are found there, and mirrors learn of them within a
      minute.
    - `OfflineOptions::away` gives the SHA-256 of the files that are away for a
      moment (a disk unplugged), which are not withdrawn for that; it fails while
      the library is being read, rather than withdraw everything.
    - Who gives on permits, a mirror or a console that shares, asks a
      `server::Holder` before each file. The crate has no peer server: the route
      is yours.

      ```rust
      let mut options = HolderOptions::new(&hello.uid, &grant_key, Arc::new(move || client.lock().unwrap().ask_withdrawn()));
      options.spki = Some(spki);
      options.account = Some(kept.says().account.clone()); // a console: the devices of its own account alone
      (options.kept, options.save) = (state, Some(keep_state)); // to start again while its server is away
      let holder = Holder::new(options)?;
      holder.watch(); // asks each minute what was withdrawn

      // GET <base>/v1/blobs/sha256/{sha}, with `Lantern-Permit`
      match holder.admit(&request, sha) {
          Ok(()) => give(sha, holder.date()), // this `Date`, for a client whose clock is wrong
          Err(refused) => refused, // 403, the same whatever the reason
      }
      ```

    - A console that shares needs HTTPS and its server's card
      (`Client::share_card`, asked each day: hand it to `Holder::set_card`, and
      give `Holder::card` at `/v1/offline/cards/{uid}`); it stops when its server refuses one, or says in its handshake that
      consoles give no more (L-27.5-9), and says so with `Client::drop_card`.
    - `save` hears what the holder must keep, and `kept` gives it back: started
      again while its server is away, it serves as before, never takes an older
      list and still gives its card (L-27.4-7, L-27.5-10). The server's `uid`
      and grant key, and the console's own `uid` and certificate, are yours to
      keep too.
    - A mirror behind a proxy of the same device that holds the certificate
      listens on loopback, with its name in `HolderOptions::hosts`.
  - **One account's devices together** (`Options::groups`, `GroupStore`,
    `MemoryGroups`, `SqliteGroups`; SPEC.md § 28, scope `groups`): accounts
    leave sealed documents for their other devices, with a token bound to a key.
    The server has no key. It is offered only with `encrypted_saves`, and is a
    service: `ServiceLevels::groups` proposes it, and it is never required.
    `Server::set_groups_new(false)` closes it to devices that keep nothing yet;
    `Server::set_groups_on(false)` turns it off and erases everything. What a
    device left goes when it signs out or is revoked, and with its account.
  - **Sync** (`Options::sync`, `SyncStore`, `MemorySync`, `SqliteSync`; SPEC.md § 20,
    scopes `sync.read` and `sync.write`): `wishes` and `installed`, read by
    pages and since a revision (`410` when the deletions that far back are
    gone), written by § 20.4's rule (`sync::sync_merge`, the one the client
    uses), with `If-Match`, the generation, the device's own item of
    `installed` (its `d_…` id from the administration), `limits.sync_items`,
    deletions kept 30 days at least, the data erased with a collection, with
    all of them, or with the account that is deleted. The store keeps the
    items and merges; the server checks them.
  - **Differential updates** (SPEC.md § 22, `Library::chunk_index`,
    `MemoryLibrary::with_deltas`): `GET <base>/v1/chunks/sha256/{hex}` gives
    the index of a file that an app or a package the caller may read gives
    `chunks` for (its platform, its rating cap), `404` for any other, in the
    bytes `chunks` gives the size and SHA-256 of, cached for good. A
    `MemoryLibrary` that is asked for `with_deltas` cuts each file as it takes
    it (`lantern-cdc-1`, at the size given or the one the file's length
    suits, or `lantern-fixed-1` of 4 MiB `with_chunker(Chunker::Fixed)`, for
    files that mirrors serve and no update shares; none for a file shorter than a chunk), sets the app's or package's
    `chunks` and drops the index with the app. The handshake's `deltas` is
    the index's `schema`.
  - **The generator of static libraries** (`server::static_export`; SPEC.md
    § 21): `export_static_library(&library, &mut sink, &options)` writes a
    `Library` as `lantern.json` and `v1/` into a `StaticSink` (`FolderSink` is
    a folder, written under another name and renamed): pages of
    `page_size`, sorted as a server sorts, every file at
    `v1/blobs/sha256/<hex>` checked once copied, the chunk indexes, the
    cheat sets' texts, `about` with its icon when `options` has one,
    `lantern.json` last. It replaces the files of an earlier
    export and nothing else, writes nothing over a `lantern.json` of a newer
    `schema` or beside a `v1/` no export wrote, and keeps the members of the
    earlier `lantern.json` it does not know. Checked by the suite's `--static`
    (`tests/server_conformance.rs`) and read back by `StaticLibrary`
    (`tests/static_export.rs`).

The table of families in the repository's README says where each stands.

## Checks

```sh
python3 tools/generate.py --check   # the generated files are those of the pinned specification
cargo fmt --check
cargo clippy --locked --all-targets --all-features
cargo test --locked --all-features
LANTERN_PYTHON=python cargo test --locked --all-features --test server_conformance  # the conformance suite (needs jsonschema, referencing: spec/tools/requirements.txt)
cargo doc --locked --no-deps
cargo deny check                     # licences and advisories (cargo install cargo-deny)
```

The library forbids `unsafe`, and denies `unwrap`, `expect`, indexing and
`panic!` outside the tests: what comes from the network never panics.

Rust 1.90 or later (`rust-version`); CI also runs the newest stable
(`rust-toolchain.toml`) and builds for `wasm32-unknown-unknown`.
