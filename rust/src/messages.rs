//! Messages between an account and the administrators of its server (SPEC.md
//! § 5.9): the documents a client or a server's own page writes, and what a
//! message of the server may hold beyond its text, for the client that shows
//! it: how much to show, its text in blocks, its image, its buttons. Nothing
//! here draws or opens anything. Test vectors: `vectors/messages.json`.
//!
//! A `client_id` is drawn for each message, and sent again with it when no
//! answer came: the server then keeps one message (L-5.9-8). A client draws it
//! with [`Client::new_client_id`](crate::client::Client::new_client_id), and
//! keeps it with the message until it is sent.
//!
//! ```
//! use lantern_protocol::generated::models::Message;
//! use lantern_protocol::messages::{Abilities, shown};
//!
//! let message: Message = serde_json::from_str(
//!     r#"{"id": "m_1", "from": "server", "created": "2026-12-22T18:00:00Z", "read": false,
//!         "body": "Frostline Tales 1.3.0", "display": "banner", "expires": "2027-01-05T18:00:00Z",
//!         "actions": [{"kind": "open_screen", "screen": "downloads"}]}"#,
//! )?;
//! let abilities = Abilities {
//!     actions: &["open_title", "open_screen", "answer", "link"],
//!     screens: &["downloads"],
//!     ..Abilities::default()
//! };
//! let seen = shown(&message, &abilities);
//! assert_eq!((seen.display, seen.actions), ("banner", vec![0]));
//! # Ok::<(), serde_json::Error>(())
//! ```
//!
//! `body` is always the whole text: a part that is not known, not wanted or not
//! well formed is left out, never the text (L-5.9-28). Show `body`, `author` and
//! every text of `rich` as plain text (L-5.9-21).

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};

use crate::documents::SCHEMA;
use crate::generated::models::{
    AdminMessageCreate, AdminMessageCreateImage, Message, MessageAction, MessageBlock,
    MessageCreate, MessageImage, MessageSubject,
};
use crate::icon::{IconProblem, Said, picture_problem};
use crate::vocabulary::pattern;

/// The levels of a server's message: `quiet` counts in no badge.
pub const LEVELS: [&str; 3] = ["quiet", "info", "important"];
/// The ways to be shown, from the least to the most.
pub const DISPLAYS: [&str; 4] = ["list", "brief", "banner", "poster"];
/// The kinds of buttons.
pub const ACTION_KINDS: [&str; 6] = [
    "open_title",
    "open_homebrew",
    "get_title",
    "open_screen",
    "answer",
    "link",
];
/// The screens the button `open_screen` opens.
pub const SCREENS: [&str; 5] = ["updates", "downloads", "requests", "account", "telemetry"];
/// The largest image, in bytes.
pub const IMAGE_LIMIT: usize = 512 * 1024;
/// An image's smallest and largest width, then height, in pixels.
pub const IMAGE_SIDES: ((u32, u32), (u32, u32)) = ((64, 1280), (64, 720));
/// The most ids one request says were seen.
pub const SEEN_AT_ONCE: usize = 100;
/// The longest address of a link, in bytes.
pub const LINK_LIMIT: usize = 512;

/// HTTPS, in ASCII, no user or password, a host that is a name or an address (L-5.9-45).
static LINK: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"\Ahttps://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(?:[/?#][!-\[\]-~]*)?\z",
    )
});

/// The host of a link, in lower case and with its port when it has one, to show
/// beside its label before anything opens (L-5.9-44). `None` for an address of
/// another form: show no button for it (L-5.9-45).
#[must_use]
pub fn link_host(url: &str) -> Option<String> {
    if url.len() > LINK_LIMIT {
        return None;
    }
    let found = LINK.captures(url)?;
    let port = found.get(2).map_or("", |port| port.as_str());
    Some(found.get(1)?.as_str().to_ascii_lowercase() + port)
}

/// The texts of a block's runs, one after another; `None` when they are not runs.
fn runs(holder: Option<&Value>) -> Option<String> {
    holder?
        .as_array()?
        .iter()
        .map(|run| run.get("text").and_then(Value::as_str))
        .collect()
}

/// The plain text of a message's blocks (L-5.9-34): what an administrator's app
/// writes as `body`. `None` when a block is of a kind that is not known, or not
/// well formed: show `body` in place of them all (L-5.9-35).
#[must_use]
pub fn plain_rich(rich: &[MessageBlock]) -> Option<String> {
    let blocks: Option<Vec<String>> = rich
        .iter()
        .map(|block| match block.kind.as_str() {
            "heading" | "paragraph" => runs(block.extra.get("runs")),
            "list" => {
                let items = block.extra.get("items")?.as_array()?;
                let lines: Option<Vec<String>> = items
                    .iter()
                    .map(|item| runs(item.get("runs")).map(|text| format!("- {text}")))
                    .collect();
                lines.map(|lines| lines.join("\n"))
            }
            _ => None,
        })
        .collect();
    blocks.map(|blocks| blocks.join("\n\n"))
}

/// The first thing wrong with the bytes `data` of a message's image, before
/// anything decodes them (L-5.9-38); `None` when a client may show it. With a
/// problem it shows the message without it, and no error.
/// [`Client::message_image`](crate::client::Client::message_image) reads and
/// checks it.
#[must_use]
pub fn message_image_problem(image: &MessageImage, data: &[u8]) -> Option<IconProblem> {
    let said = Said {
        size: image.size,
        sha256: &image.sha256,
        media_type: &image.r#type,
    };
    let shape = match picture_problem(&said, data, IMAGE_LIMIT) {
        Ok(shape) => shape,
        Err(problem) => return Some(problem),
    };
    let same = (i64::from(shape.width), i64::from(shape.height)) == (image.width, image.height);
    (!same || !sides_ok(shape.width, shape.height)).then_some(IconProblem::Dimensions)
}

/// Whether an image of these dimensions may be a message's.
pub(crate) fn sides_ok(width: u32, height: u32) -> bool {
    let ((narrow, wide), (low, high)) = IMAGE_SIDES;
    (narrow..=wide).contains(&width) && (low..=high).contains(&height)
}

/// What an app can do with a message, now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Abilities<'a> {
    /// The kinds of buttons it has, without `get_title` when it downloads nothing.
    pub actions: &'a [&'a str],
    /// The screens it has, for this device and this user.
    pub screens: &'a [&'a str],
    /// The most its user lets this server show, `banner` until they allow a
    /// poster for it (L-5.9-30).
    pub most: &'a str,
    /// Whether the app is opening, the only moment for a poster.
    pub opening: bool,
    /// Whether a game runs, and nothing is shown over it (L-5.9-32).
    pub playing: bool,
}

impl Default for Abilities<'_> {
    fn default() -> Self {
        Self {
            actions: &[],
            screens: &[],
            most: "banner",
            opening: false,
            playing: false,
        }
    }
}

/// What to show of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Shown {
    /// One of [`LEVELS`]: `info` for one that is not known.
    pub level: &'static str,
    /// Whether it counts among the unread ones.
    pub badge: bool,
    /// How to show it, at most: one of [`DISPLAYS`].
    pub display: &'static str,
    /// Whether to show its blocks (`rich`), and not its `body`.
    pub rich: bool,
    /// The places in `message.actions` of the buttons to show.
    pub actions: Vec<usize>,
    /// Whether to say that telemetry chose it, and lead to stopping that (L-5.9-50).
    pub stop: bool,
}

/// The place of a display in [`DISPLAYS`]; `None` for one that is not known.
fn rank(display: &str) -> Option<usize> {
    DISPLAYS.iter().position(|d| *d == display)
}

/// What an app shows of a message of the server: never more than the message
/// asks, nor than its user allows (L-5.9-29).
#[must_use]
pub fn shown(message: &Message, abilities: &Abilities<'_>) -> Shown {
    const LIST: usize = 0;
    const BRIEF: usize = 1;
    const BANNER: usize = 2;
    let level = LEVELS
        .into_iter()
        .find(|level| message.level.as_deref() == Some(level))
        .unwrap_or("info");
    let unread = message.read != Some(true);
    let mut display = if level == "quiet" || !unread || abilities.playing {
        LIST
    } else {
        let asked = message.display.as_deref().and_then(rank).unwrap_or(BRIEF);
        asked.min(rank(abilities.most).unwrap_or(BANNER))
    };
    if !abilities.opening {
        display = display.min(BANNER);
    }
    if message.expires.is_none() {
        display = display.min(BRIEF);
    }
    let actions = message.actions.as_deref().unwrap_or(&[]);
    Shown {
        level,
        badge: unread && level != "quiet",
        display: DISPLAYS.get(display).copied().unwrap_or("list"),
        rich: message.rich.as_deref().and_then(plain_rich).is_some(),
        actions: (0..)
            .zip(actions)
            .filter(|(_, action)| usable(action, abilities))
            .map(|(at, _)| at)
            .collect(),
        stop: message.targeted == Some(true),
    }
}

/// Whether to show a button (L-5.9-42, L-5.9-45).
fn usable(action: &MessageAction, abilities: &Abilities<'_>) -> bool {
    let kind = action.kind.as_str();
    let text = |key: &str| action.extra.get(key).and_then(Value::as_str);
    if !ACTION_KINDS.contains(&kind) || !abilities.actions.contains(&kind) {
        return false;
    }
    match kind {
        "open_screen" => {
            text("screen").is_some_and(|s| SCREENS.contains(&s) && abilities.screens.contains(&s))
        }
        "link" => text("url").and_then(link_host).is_some(),
        _ => true,
    }
}

fn runs_value(runs: &[(&str, bool)]) -> Value {
    runs.iter()
        .map(|(text, bold)| {
            if *bold {
                json!({"text": text, "bold": true})
            } else {
                json!({"text": text})
            }
        })
        .collect()
}

impl MessageBlock {
    fn of(kind: &str, key: &str, value: Value) -> Self {
        Self {
            kind: kind.to_owned(),
            extra: Map::from_iter([(key.to_owned(), value)]),
        }
    }

    /// A heading, of runs of text: each with whether it is bold.
    #[must_use]
    pub fn heading(runs: &[(&str, bool)]) -> Self {
        Self::of("heading", "runs", runs_value(runs))
    }

    /// A paragraph, whose runs may hold line feeds.
    #[must_use]
    pub fn paragraph(runs: &[(&str, bool)]) -> Self {
        Self::of("paragraph", "runs", runs_value(runs))
    }

    /// A list, of items of runs.
    #[must_use]
    pub fn list(items: &[&[(&str, bool)]]) -> Self {
        let items = items.iter().map(|i| json!({"runs": runs_value(i)}));
        Self::of("list", "items", items.collect())
    }
}

impl MessageAction {
    fn of(kind: &str, fields: &[(&str, &str)]) -> Self {
        Self {
            kind: kind.to_owned(),
            name: None,
            extra: fields
                .iter()
                .map(|(key, value)| ((*key).to_owned(), Value::from(*value)))
                .collect(),
        }
    }

    /// Opens a title's page.
    #[must_use]
    pub fn open_title(platform: &str, title_id: &str) -> Self {
        Self::of(
            "open_title",
            &[("platform", platform), ("title_id", title_id)],
        )
    }

    /// Opens a homebrew's page.
    #[must_use]
    pub fn open_homebrew(platform: &str, id: &str) -> Self {
        Self::of("open_homebrew", &[("platform", platform), ("homebrew", id)])
    }

    /// Offers to download a title, or one of its apps (`app_id`).
    #[must_use]
    pub fn get_title(platform: &str, title_id: &str, app_id: Option<&str>) -> Self {
        let mut action = Self::of(
            "get_title",
            &[("platform", platform), ("title_id", title_id)],
        );
        if let Some(id) = app_id {
            action.extra.insert("app_id".to_owned(), Value::from(id));
        }
        action
    }

    /// Opens one of the app's [`SCREENS`].
    #[must_use]
    pub fn open_screen(screen: &str) -> Self {
        Self::of("open_screen", &[("screen", screen)])
    }

    /// Asks for one of 2 to 4 choices, each an id and a label.
    #[must_use]
    pub fn answer(choices: &[(&str, &str)]) -> Self {
        let mut action = Self::of("answer", &[]);
        let choices = choices
            .iter()
            .map(|(id, label)| json!({"id": id, "label": label}));
        action.extra.insert("choices".to_owned(), choices.collect());
        action
    }

    /// Opens an HTTPS address elsewhere, whose host the app shows ([`link_host`]).
    #[must_use]
    pub fn link(url: &str, label: Option<&str>) -> Self {
        let mut action = Self::of("link", &[("url", url)]);
        if let Some(label) = label {
            action.extra.insert("label".to_owned(), Value::from(label));
        }
        action
    }
}

impl AdminMessageCreateImage {
    /// The image sent before whose SHA-256 this is.
    #[must_use]
    pub fn new(sha256: &str) -> Self {
        Self {
            sha256: sha256.to_owned(),
            extra: Map::new(),
        }
    }
}

impl MessageCreate {
    /// A message of the account, with its text and the id drawn for it; the
    /// other fields are the caller's to set.
    #[must_use]
    pub fn new(body: &str, client_id: &str) -> Self {
        Self {
            schema: SCHEMA,
            client_id: client_id.to_owned(),
            body: body.to_owned(),
            ..Self::default()
        }
    }
}

impl AdminMessageCreate {
    /// This message with its text in blocks: `body` becomes their plain text
    /// (L-5.9-34), unless [`plain_rich`] knows none.
    #[must_use]
    pub fn with_rich(mut self, rich: Vec<MessageBlock>) -> Self {
        if let Some(body) = plain_rich(&rich) {
            self.body = body;
        }
        self.rich = Some(rich);
        self
    }

    /// An administrator's message to the account `user`.
    #[must_use]
    pub fn to(user: &str, body: &str, client_id: &str) -> Self {
        Self {
            schema: SCHEMA,
            client_id: client_id.to_owned(),
            body: body.to_owned(),
            user: Some(user.to_owned()),
            ..Self::default()
        }
    }

    /// An announcement to every account there is.
    #[must_use]
    pub fn to_everyone(body: &str, client_id: &str) -> Self {
        Self {
            schema: SCHEMA,
            client_id: client_id.to_owned(),
            body: body.to_owned(),
            everyone: Some(true),
            ..Self::default()
        }
    }

    /// A message to the accounts of consoles chosen by their telemetry, which a
    /// server's own pages alone write (`Server::write_to_consoles`).
    #[must_use]
    pub fn to_consoles(body: &str, client_id: &str) -> Self {
        Self {
            schema: SCHEMA,
            client_id: client_id.to_owned(),
            body: body.to_owned(),
            ..Self::default()
        }
    }
}

impl MessageSubject {
    /// A message about a title, which the library need not have.
    #[must_use]
    pub fn title(platform: &str, title_id: &str) -> Self {
        Self {
            kind: "title".to_owned(),
            platform: Some(platform.to_owned()),
            title_id: Some(title_id.to_owned()),
            ..Self::default()
        }
    }

    /// A message about a homebrew.
    #[must_use]
    pub fn homebrew(platform: &str, id: &str) -> Self {
        Self {
            kind: "homebrew".to_owned(),
            platform: Some(platform.to_owned()),
            homebrew: Some(id.to_owned()),
            ..Self::default()
        }
    }
}
