//! What an administrator's message may hold beyond a text (SPEC.md § 5.9), on
//! the server's side: what the server's owner offers of it, and its readers.
//! Each reader gives back what the text defines, without the rest, or says why
//! not: a part is refused, never dropped in silence (L-5.9-26).

use std::collections::HashSet;
use std::sync::LazyLock;

use flate2::Crc;
use regex::Regex;
use serde_json::{Map, Value};

use crate::generated::models::{AdminMessageCreate, MessageAction, MessageBlock};
use crate::messages::{
    ACTION_KINDS, DISPLAYS, IMAGE_LIMIT, IMAGE_SIDES, LEVELS, LINK_LIMIT, SCREENS, link_host,
    plain_rich, sides_ok,
};
use crate::profiles::{app_id_ok, title_id_ok};
use crate::vocabulary::{is_homebrew_id, is_platform, is_sha256_hex, pattern};

const BUTTONS: usize = 3;
const RUNS: usize = 64;
const ITEMS: usize = 32;
/// The most bytes of a label.
const LABEL: usize = 80;
static CHOICE: LazyLock<Regex> = LazyLock::new(|| pattern(r"\A[a-z0-9_-]{1,32}\z"));
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

/// What a server takes in its administrators' messages beyond a text, each part
/// of which its owner may turn off (L-5.9-24): what the handshake's `limits`
/// announce. All of it by default; [`MessageParts::none`] is a text alone.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MessageParts {
    /// The level `quiet` (`message_levels`).
    pub quiet: bool,
    /// The ways to be shown, among [`DISPLAYS`].
    pub displays: Vec<String>,
    /// The most blocks of a text in blocks, 1 to 64, or 0 for none (32 by default).
    pub rich: usize,
    /// The most bytes of an image, 65536 to 524288, or 0 for none (524288 by default).
    pub image: usize,
    /// The kinds of buttons, among [`ACTION_KINDS`].
    pub actions: Vec<String>,
    /// Whether the accounts that agree may say which messages they saw.
    pub views: bool,
}

fn owned(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_owned()).collect()
}

impl Default for MessageParts {
    fn default() -> Self {
        Self {
            quiet: true,
            displays: owned(&DISPLAYS),
            rich: 32,
            image: IMAGE_LIMIT,
            actions: owned(&ACTION_KINDS),
            views: true,
        }
    }
}

impl MessageParts {
    /// A text alone, with the levels `info` and `important`.
    #[must_use]
    pub fn none() -> Self {
        Self {
            quiet: false,
            displays: Vec::new(),
            rich: 0,
            image: 0,
            actions: Vec::new(),
            views: false,
        }
    }

    /// The levels it takes.
    #[must_use]
    pub fn levels(&self) -> Vec<&'static str> {
        LEVELS
            .into_iter()
            .filter(|level| self.quiet || *level != "quiet")
            .collect()
    }

    pub(super) fn valid(&self) -> Result<(), (&'static str, &'static str)> {
        let among = |values: &[String], known: &[&str]| {
            values.iter().collect::<HashSet<_>>().len() == values.len()
                && values.iter().all(|v| known.contains(&v.as_str()))
        };
        if !among(&self.displays, &DISPLAYS) {
            return Err((
                "message_parts.displays",
                "among list, brief, banner and poster, each once (SPEC.md § 5.9)",
            ));
        }
        if !among(&self.actions, &ACTION_KINDS) {
            return Err((
                "message_parts.actions",
                "among open_title, open_homebrew, get_title, open_screen, answer and link, each once (SPEC.md § 5.9)",
            ));
        }
        if self.rich > 64 {
            return Err(("message_parts.rich", "1 to 64 blocks, or 0 (SPEC.md § 5.9)"));
        }
        if self.image != 0 && !(65_536..=IMAGE_LIMIT).contains(&self.image) {
            return Err((
                "message_parts.image",
                "65536 to 524288 bytes, or 0 (SPEC.md § 5.9)",
            ));
        }
        Ok(())
    }

    pub(super) fn displays(&self, display: &str) -> bool {
        self.displays.iter().any(|d| d == display)
    }

    pub(super) fn takes(&self, kind: &str) -> bool {
        self.actions.iter().any(|a| a == kind)
    }
}

type Read<T> = Result<T, String>;

fn no<T>(why: impl Into<String>) -> Read<T> {
    Err(why.into())
}

/// Whether a text has no control character, but for line feeds with `lines`.
fn clean(text: &str, lines: bool) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() && !(lines && c == '\n'))
}

fn objects<'a>(
    value: Option<&'a Value>,
    what: &str,
    least: usize,
    most: usize,
) -> Read<Vec<&'a Map<String, Value>>> {
    let list = value
        .and_then(Value::as_array)
        .filter(|list| (least..=most).contains(&list.len()));
    let Some(list) = list else {
        return no(format!("{what} is a list of {least} to {most}."));
    };
    let found: Vec<_> = list.iter().filter_map(Value::as_object).collect();
    if found.len() != list.len() {
        return no(format!("{what} is a list of objects."));
    }
    Ok(found)
}

fn read_runs(holder: &Map<String, Value>, lines: bool) -> Read<Value> {
    let mut out = Vec::new();
    let mut blank = true;
    for run in objects(holder.get("runs"), "runs", 1, RUNS)? {
        let text = run
            .get("text")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty() && clean(text, lines));
        let Some(text) = text else {
            return no(
                "A run has a text, not empty, without control characters; a line feed is for a paragraph.",
            );
        };
        let bold = match run.get("bold") {
            None => false,
            Some(Value::Bool(bold)) => *bold,
            Some(_) => return no("bold is true or false."),
        };
        blank &= text.trim().is_empty();
        let mut kept = Map::new();
        kept.insert("text".to_owned(), text.into());
        if bold {
            kept.insert("bold".to_owned(), true.into());
        }
        out.push(Value::Object(kept));
    }
    if blank {
        return no("The runs are blank together.");
    }
    Ok(Value::Array(out))
}

/// One field of a document kept.
fn field(key: &str, value: Value) -> Map<String, Value> {
    Map::from_iter([(key.to_owned(), value)])
}

/// The blocks of `rich`, `blocks` at most, whose plain text is `body` (L-5.9-34).
pub(super) fn read_rich(
    rich: &[MessageBlock],
    blocks: usize,
    body: &str,
) -> Read<Vec<MessageBlock>> {
    if !(1..=blocks).contains(&rich.len()) {
        return no(format!("rich is a list of 1 to {blocks}."));
    }
    let mut out = Vec::new();
    for block in rich {
        let extra = match block.kind.as_str() {
            kind @ ("heading" | "paragraph") => {
                field("runs", read_runs(&block.extra, kind == "paragraph")?)
            }
            "list" => {
                let items = objects(block.extra.get("items"), "items", 1, ITEMS)?
                    .into_iter()
                    .map(|item| Ok(Value::Object(field("runs", read_runs(item, false)?))))
                    .collect::<Read<Vec<_>>>()?;
                field("items", Value::Array(items))
            }
            _ => return no("A block is a heading, a paragraph or a list."),
        };
        out.push(MessageBlock {
            kind: block.kind.clone(),
            extra,
        });
    }
    if plain_rich(&out).as_deref() != Some(body) {
        return no("The plain text of rich is not body.");
    }
    Ok(out)
}

fn read_label(value: Option<&Value>) -> Read<Value> {
    match value.and_then(Value::as_str) {
        Some(label) if clean(label, false) && !label.trim().is_empty() && label.len() <= LABEL => {
            Ok(label.into())
        }
        _ => no(format!(
            "A label is one line of {LABEL} bytes at most, not blank."
        )),
    }
}

fn read_choices(value: Option<&Value>) -> Read<Value> {
    let mut ids = HashSet::new();
    let mut out = Vec::new();
    for choice in objects(value, "choices", 2, 4)? {
        let id = choice.get("id").and_then(Value::as_str);
        let Some(id) = id.filter(|id| CHOICE.is_match(id) && ids.insert(*id)) else {
            return no(
                "Each choice has an id of its own: 1 to 32 lower-case letters, digits, _ and -.",
            );
        };
        let mut kept = field("id", id.into());
        kept.insert("label".to_owned(), read_label(choice.get("label"))?);
        out.push(Value::Object(kept));
    }
    Ok(Value::Array(out))
}

fn read_action(action: &MessageAction) -> Read<MessageAction> {
    let text = |key: &str| action.extra.get(key).and_then(Value::as_str);
    let given = |key: &str| action.extra.get(key).filter(|v| !v.is_null());
    let platform = text("platform").filter(|p| is_platform(p));
    let kind = action.kind.as_str();
    let mut extra = Map::new();
    let mut keep = |key: &str, value: Value| {
        extra.insert(key.to_owned(), value);
    };
    match kind {
        "open_title" | "get_title" => {
            let title = platform
                .zip(text("title_id"))
                .filter(|(p, id)| title_id_ok(p, id));
            let Some((platform, title_id)) = title else {
                return no(format!("{kind} needs a platform and a title_id."));
            };
            keep("platform", platform.into());
            keep("title_id", title_id.into());
            if kind == "get_title" && given("app_id").is_some() {
                let Some(id) = text("app_id").filter(|id| app_id_ok(platform, id, None)) else {
                    return no("app_id is an app's id.");
                };
                keep("app_id", id.into());
            }
        }
        "open_homebrew" => {
            let homebrew = platform.zip(text("homebrew").filter(|id| is_homebrew_id(id)));
            let Some((platform, id)) = homebrew else {
                return no("open_homebrew needs a platform and a homebrew's id.");
            };
            keep("platform", platform.into());
            keep("homebrew", id.into());
        }
        "open_screen" => {
            let Some(screen) = text("screen").filter(|s| SCREENS.contains(s)) else {
                return no(format!("screen is one of {}.", SCREENS.join(", ")));
            };
            keep("screen", screen.into());
        }
        "answer" => keep("choices", read_choices(action.extra.get("choices"))?),
        "link" => {
            let Some(url) = text("url").filter(|url| link_host(url).is_some()) else {
                return no(format!(
                    "url is an HTTPS address, in ASCII, of {LINK_LIMIT} bytes at most, without a user or a password."
                ));
            };
            keep("url", url.into());
            if let Some(label) = given("label") {
                keep("label", read_label(Some(label))?);
            }
        }
        _ => return no("This button is of no kind known here."),
    }
    Ok(MessageAction {
        kind: kind.to_owned(),
        name: None,
        extra,
    })
}

/// 1 to 3 buttons of `kinds`, an answer once at most (L-5.9-46).
pub(super) fn read_actions(
    actions: &[MessageAction],
    kinds: &[String],
) -> Read<Vec<MessageAction>> {
    if !(1..=BUTTONS).contains(&actions.len()) {
        return no(format!("actions is a list of 1 to {BUTTONS}."));
    }
    if actions.iter().any(|a| !kinds.contains(&a.kind)) {
        return no(format!(
            "This server takes these buttons: {}.",
            kinds.join(", ")
        ));
    }
    if actions.iter().filter(|a| a.kind == "answer").count() > 1 {
        return no("A message asks for one answer at most.");
    }
    actions.iter().map(read_action).collect()
}

/// The parts of a message, read.
#[derive(Debug, Default)]
pub(super) struct ReadParts {
    pub display: Option<String>,
    pub rich: Option<Vec<MessageBlock>>,
    pub image: Option<String>,
    pub actions: Option<Vec<MessageAction>>,
}

/// What an administrator's message holds beyond its text, of what this server
/// offers; why not for the rest.
pub(super) fn read_parts(
    message: &AdminMessageCreate,
    offered: &MessageParts,
    level: &str,
) -> Read<ReadParts> {
    for (part, given, on) in [
        (
            "display",
            message.display.is_some(),
            !offered.displays.is_empty(),
        ),
        ("rich", message.rich.is_some(), offered.rich > 0),
        ("image", message.image.is_some(), offered.image > 0),
        (
            "actions",
            message.actions.is_some(),
            !offered.actions.is_empty(),
        ),
    ] {
        if given && !on {
            return no(format!("This server takes no {part} in a message."));
        }
    }
    if let Some(display) = &message.display {
        if !offered.displays(display) {
            return no(format!(
                "display is one of {}.",
                offered.displays.join(", ")
            ));
        }
        if matches!(display.as_str(), "banner" | "poster") && message.expires.is_none() {
            return no("A banner or a poster needs expires."); // L-5.9-33
        }
        if level == "quiet" && display != "list" {
            return no("A quiet message stays in the list.");
        }
    }
    let image = message.image.as_ref().map(|image| &image.sha256);
    if image.is_some_and(|sha256| !is_sha256_hex(sha256)) {
        return no("image is {sha256}, that of an image sent before.");
    }
    Ok(ReadParts {
        display: message.display.clone(),
        rich: message
            .rich
            .as_ref()
            .map(|rich| read_rich(rich, offered.rich, &message.body))
            .transpose()?,
        image: image.cloned(),
        actions: message
            .actions
            .as_ref()
            .map(|actions| read_actions(actions, &offered.actions))
            .transpose()?,
    })
}

// An image, read from its structure without decoding a pixel.

fn long(data: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(..4)?.try_into().ok()?))
}

fn short(data: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(..2)?.try_into().ok()?))
}

/// (width, height) of a whole, still PNG: its chunks, their CRC, IEND last.
fn png_size(data: &[u8]) -> Result<(u32, u32), &'static str> {
    const SHORT: &str = "a PNG cut short";
    let mut rest = data.get(PNG.len()..).ok_or(SHORT)?;
    let (mut size, mut pixels) = (None, false);
    loop {
        let length = long(rest)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(SHORT)?;
        let end = length.checked_add(8).ok_or(SHORT)?;
        let whole = rest.get(4..end).ok_or(SHORT)?; // its name and its data
        let said = rest.get(end..).and_then(long).ok_or(SHORT)?;
        let (name, body) = whole.split_at_checked(4).ok_or(SHORT)?;
        let mut crc = Crc::new();
        crc.update(whole);
        if crc.sum() != said {
            return Err("a PNG chunk whose CRC is wrong");
        }
        if size.is_none() != (name == b"IHDR") {
            return Err("a PNG has one IHDR, its first chunk");
        }
        match name {
            b"IHDR" => {
                if length != 13 {
                    return Err("an IHDR is 13 bytes");
                }
                size = long(body).zip(body.get(4..).and_then(long));
            }
            b"acTL" => return Err("an animated PNG"),
            b"IDAT" => pixels = true,
            b"IEND" => return size.filter(|_| pixels).ok_or("a PNG without pixels"),
            _ => {}
        }
        rest = rest.get(end + 4..).ok_or(SHORT)?;
    }
}

/// (width, height) of a JPEG, from its frame header; its scan and its end marker
/// must be there.
fn jpeg_size(data: &[u8]) -> Result<(u32, u32), &'static str> {
    const SHORT: &str = "a JPEG cut short";
    let mut rest = data.get(2..).ok_or(SHORT)?;
    let mut size = None;
    loop {
        if rest.first() != Some(&0xff) {
            return Err("a JPEG cut short, or not one");
        }
        while rest.get(1) == Some(&0xff) {
            rest = rest.get(1..).ok_or(SHORT)?; // fill bytes
        }
        let marker = *rest.get(1).ok_or(SHORT)?;
        let segment = rest.get(2..).ok_or(SHORT)?;
        let length = usize::from(short(segment).ok_or(SHORT)?);
        let (body, next) = segment.split_at_checked(length).ok_or(SHORT)?;
        if length < 2 {
            return Err(SHORT);
        }
        // DHT, JPG and DAC are no frame headers
        if (0xc0..=0xcf).contains(&marker) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
            let pixels = |at: usize| body.get(at..).and_then(short).map(u32::from);
            let found = pixels(5).zip(pixels(3));
            if length < 8 || size.is_some() || found.is_none() {
                return Err("a JPEG has one frame header");
            }
            size = found;
        }
        if marker == 0xda {
            // The scan: what follows is pixels, up to the end marker
            return size
                .filter(|_| next.windows(2).any(|two| two == b"\xff\xd9"))
                .ok_or(SHORT);
        }
        rest = next;
    }
}

/// The type, the width and the height of an image a message may hold (L-5.9-36):
/// a whole PNG or JPEG, not animated, 64x64 to 1280x720 pixels; why not for another.
pub(super) fn read_image(data: &[u8]) -> Read<(&'static str, u32, u32)> {
    let (media_type, (width, height)) = if data.starts_with(PNG) {
        ("image/png", png_size(data)?)
    } else if data.starts_with(b"\xff\xd8\xff") {
        ("image/jpeg", jpeg_size(data)?)
    } else {
        return no("neither a PNG nor a JPEG");
    };
    if !sides_ok(width, height) {
        let ((narrow, wide), (low, high)) = IMAGE_SIDES;
        return no(format!(
            "{width}x{height}: a message's image is {narrow}x{low} to {wide}x{high} pixels"
        ));
    }
    Ok((media_type, width, height))
}
