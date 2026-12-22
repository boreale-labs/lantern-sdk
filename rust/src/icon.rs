//! A server's icon (SPEC.md § 4.2, `about.icon`), checked from its bytes
//! without decoding it, by the server that gives it (L-4.2-13) and by the
//! client that shows it (L-4.2-15). Test vectors: `vectors/server-icon.json`.
//!
//! [`Client::server_icon`](crate::client::Client::server_icon) reads and checks
//! it. An icon proves nothing about the server: a client never shows it as a
//! verification (L-4.2-16).

use crate::digest::sha256_hex;
use crate::generated::models::ServerIcon;

/// The largest icon, in bytes.
pub const ICON_LIMIT: usize = 256 * 1024;
/// An icon's smallest and largest side, in pixels.
pub const ICON_SIDES: (u32, u32) = (64, 512);

/// The first thing wrong with an icon, in the order a client looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IconProblem {
    /// Not the size said, or above [`ICON_LIMIT`].
    Size,
    /// Not the SHA-256 said.
    Sha256,
    /// Neither a PNG nor a JPEG, or not the one said.
    Type,
    /// An animated image.
    Animated,
    /// Not a square of the width said, or outside [`ICON_SIDES`].
    Dimensions,
}

impl IconProblem {
    /// The problem's word: `size`, `sha256`, `type`, `animated` or `dimensions`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Sha256 => "sha256",
            Self::Type => "type",
            Self::Animated => "animated",
            Self::Dimensions => "dimensions",
        }
    }
}

/// What an image's first bytes say of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageShape {
    /// Its media type: `image/png` or `image/jpeg`.
    pub media_type: &'static str,
    /// Its width, in pixels.
    pub width: u32,
    /// Its height, in pixels.
    pub height: u32,
    /// Whether it moves.
    pub animated: bool,
}

fn long(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

fn short(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes(bytes.try_into().ok()?))
}

fn png(data: &[u8]) -> Option<ImageShape> {
    if data.get(8..16)? != b"\0\0\0\rIHDR" {
        return None;
    }
    let (width, height) = (long(data, 16)?, long(data, 20)?);
    // An APNG's acTL comes before its pixels
    let (mut at, mut animated) = (8usize, false);
    while let Some(name) = data.get(at + 4..at + 8) {
        if name == b"IDAT" || name == b"IEND" {
            break;
        }
        animated |= name == b"acTL";
        let length = usize::try_from(long(data, at)?).ok()?;
        at = match at.checked_add(12).and_then(|a| a.checked_add(length)) {
            Some(next) if next < data.len() => next,
            _ => break,
        };
    }
    Some(ImageShape {
        media_type: "image/png",
        width,
        height,
        animated,
    })
}

fn jpeg(data: &[u8]) -> Option<ImageShape> {
    let mut at = 2usize;
    while data.len() >= at.checked_add(9)? && data.get(at) == Some(&0xff) {
        let marker = *data.get(at + 1)?;
        if marker == 0xff {
            at += 1; // a fill byte
            continue;
        }
        if (0xc0..=0xcf).contains(&marker) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
            // The frame's header
            return Some(ImageShape {
                media_type: "image/jpeg",
                width: u32::from(short(data, at + 7)?),
                height: u32::from(short(data, at + 5)?),
                animated: false,
            });
        }
        at += 2 + usize::from(short(data, at + 2)?);
    }
    None
}

/// The type and size of an image, read from its headers; `None` when it is
/// neither a PNG nor a JPEG.
#[must_use]
pub fn image_shape(data: &[u8]) -> Option<ImageShape> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        png(data)
    } else if data.starts_with(b"\xff\xd8\xff") {
        jpeg(data)
    } else {
        None
    }
}

/// The first thing wrong with the bytes `data` an icon's address gave, before
/// anything decodes them; `None` when a client may show it. With a problem it
/// shows something of its own, and no error.
#[must_use]
pub fn icon_problem(icon: &ServerIcon, data: &[u8]) -> Option<IconProblem> {
    if usize::try_from(icon.size) != Ok(data.len()) || data.len() > ICON_LIMIT {
        return Some(IconProblem::Size);
    }
    if sha256_hex(data) != icon.sha256 {
        return Some(IconProblem::Sha256);
    }
    let Some(shape) = image_shape(data).filter(|s| s.media_type == icon.r#type) else {
        return Some(IconProblem::Type);
    };
    if shape.animated {
        return Some(IconProblem::Animated);
    }
    let square = shape.width == shape.height && i64::from(shape.width) == icon.width;
    if !square || !(ICON_SIDES.0..=ICON_SIDES.1).contains(&shape.width) {
        return Some(IconProblem::Dimensions);
    }
    None
}
