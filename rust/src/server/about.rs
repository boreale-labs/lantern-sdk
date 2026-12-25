//! What a server says of itself in its handshake (SPEC.md § 4.2, `about`): its
//! provider, a text, an icon, its website and the page where a person signs in
//! to their account ([`Options::about`](super::Options::about)).
//!
//! It is public, with or without a token (L-4.2-11): put in it only what the
//! server's owner chose to publish (L-4.2-12).

use serde::{Deserialize, Serialize};
use serde_json::Map;

use super::respond::etag_matches;
use super::{Body, File, Problem, Reply, Request, Server};
use crate::generated::models::{About, ServerIcon, Website};
use crate::icon::{ICON_LIMIT, ICON_SIDES, icon_problem, image_shape};
use crate::limits::{NAME, STRING, printable};
use crate::transport::Headers;

/// A text of the server's for people: one, in the server's language
/// ([`Options::language`](super::Options::language)), or one for each language.
///
/// ```
/// use lantern_protocol::server::Text;
///
/// let one: Text = "The family's shelf.".into();
/// let each = Text::by_language([("en", "The family's shelf."), ("fr", "L'étagère familiale.")]);
/// assert!(!one.is_empty() && !each.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum Text {
    /// The same for everyone.
    One(String),
    /// By language tag (`fr`, `pt-BR`): the first is given when no other fits.
    ByLanguage(Vec<(String, String)>),
}

impl Default for Text {
    /// No text.
    fn default() -> Self {
        Self::One(String::new())
    }
}

impl From<&str> for Text {
    fn from(text: &str) -> Self {
        Self::One(text.to_owned())
    }
}

impl From<String> for Text {
    fn from(text: String) -> Self {
        Self::One(text)
    }
}

impl Text {
    /// A text for each language.
    #[must_use]
    pub fn by_language<L: Into<String>, T: Into<String>>(
        texts: impl IntoIterator<Item = (L, T)>,
    ) -> Self {
        Self::ByLanguage(
            texts
                .into_iter()
                .map(|(language, text)| (language.into(), text.into()))
                .collect(),
        )
    }

    /// Whether there is nothing to say.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        match self {
            Self::One(text) => text.is_empty(),
            Self::ByLanguage(texts) => texts.is_empty(),
        }
    }

    /// The language it is given in to a caller that accepts `wanted`, the best
    /// first (L-2.2-1): one it has, the same tag or the same first part (`fr`
    /// for `fr-CA`), else English, else `default`, else its first.
    pub(crate) fn language_for(&self, wanted: &[String], default: &str) -> String {
        let Self::ByLanguage(texts) = self else {
            return default.to_owned();
        };
        let first = |tag: &str| tag.split('-').next().unwrap_or("").to_ascii_lowercase();
        for tag in wanted {
            let found = texts
                .iter()
                .find(|(have, _)| have.eq_ignore_ascii_case(tag))
                .or_else(|| texts.iter().find(|(have, _)| first(have) == first(tag)));
            if let Some((have, _)) = found {
                return have.clone();
            }
        }
        ["en", default]
            .iter()
            .find(|tag| texts.iter().any(|(have, _)| have == *tag))
            .map(|tag| (*tag).to_owned())
            .or_else(|| texts.first().map(|(have, _)| have.clone()))
            .unwrap_or_else(|| default.to_owned())
    }

    /// The text in `language`, or the first when it lacks it.
    pub(crate) fn in_language(&self, language: &str) -> &str {
        match self {
            Self::One(text) => text,
            Self::ByLanguage(texts) => texts
                .iter()
                .find(|(have, _)| have == language)
                .or_else(|| texts.first())
                .map_or("", |(_, text)| text),
        }
    }

    pub(super) fn texts(&self) -> Vec<&str> {
        match self {
            Self::One(text) => vec![text],
            Self::ByLanguage(texts) => texts.iter().map(|(_, text)| text.as_str()).collect(),
        }
    }
}

/// A server's `about` (SPEC.md § 4.2): every field is optional.
/// [`Server::new`](super::Server::new) refuses one that is not as § 4.2 asks.
///
/// ```
/// use lantern_protocol::server::ServerAbout;
///
/// let mut about = ServerAbout::default();
/// about.provider = Some("Camille".to_owned());
/// about.text = "The family's shelf.".into();
/// about.website = Some("https://shelf.example.org/".to_owned());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerAbout {
    /// Who runs the server, on one line of 512 bytes at most.
    pub provider: Option<String>,
    /// What it is, in 4096 bytes at most in each language; empty is none.
    pub text: Text,
    /// Its icon's bytes: a PNG or a JPEG, not animated, square, of 64 to 512
    /// pixels a side and 256 KiB at most (L-4.2-13). The server serves it.
    pub icon: Option<Vec<u8>>,
    /// Its website, in HTTPS.
    pub website: Option<String>,
    /// The page where a person signs in to manage their account, in HTTPS.
    pub account_url: Option<String>,
}

fn https(address: &str) -> bool {
    address.len() <= STRING
        && url::Url::parse(address).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some_and(|host| !host.is_empty())
                && url.username().is_empty()
                && url.password().is_none()
        })
}

/// An `about` that was checked, with its icon as it is served.
pub(crate) struct Presented {
    about: ServerAbout,
    icon: Option<Icon>,
}

pub(crate) struct Icon {
    /// Its name in its address: its SHA-256 and its extension (L-4.2-14).
    pub(crate) name: String,
    /// `about.icon`, its `url` to be set.
    document: ServerIcon,
    pub(crate) file: File,
}

fn icon_of(data: &[u8]) -> Option<Icon> {
    let shape = image_shape(data)?;
    let mut file = File::from_bytes(data.to_vec());
    shape.media_type.clone_into(&mut file.content_type);
    let document = ServerIcon {
        url: String::new(),
        sha256: file.sha256.clone(),
        r#type: shape.media_type.to_owned(),
        width: i64::from(shape.width),
        size: i64::try_from(file.size).ok()?,
        extra: Map::new(),
    };
    if icon_problem(&document, data).is_some() {
        return None;
    }
    let extension = if shape.media_type == "image/png" {
        "png"
    } else {
        "jpg"
    };
    Some(Icon {
        name: format!("{}.{extension}", file.sha256),
        document,
        file,
    })
}

impl Presented {
    /// `about`, checked; the field that is not as SPEC.md § 4.2 asks, and what it is.
    pub(crate) fn new(about: ServerAbout) -> Result<Self, (&'static str, String)> {
        if let Some(provider) = &about.provider
            && (provider.trim().is_empty()
                || provider.contains('\n')
                || printable(provider, NAME) != *provider)
        {
            return Err((
                "about.provider",
                format!("{NAME} bytes at most, without control characters"),
            ));
        }
        if !about.text.is_empty()
            && about
                .text
                .texts()
                .iter()
                .any(|text| text.is_empty() || printable(text, STRING) != **text)
        {
            return Err((
                "about.text",
                format!("{STRING} bytes at most in each language, without control characters"),
            ));
        }
        for (field, address) in [
            ("about.website", &about.website),
            ("about.account_url", &about.account_url),
        ] {
            if address.as_deref().is_some_and(|a| !https(a)) {
                return Err((field, "an HTTPS address".to_owned()));
            }
        }
        let icon = match &about.icon {
            None => None,
            Some(data) => Some(icon_of(data).ok_or_else(|| {
                (
                    "about.icon",
                    format!(
                        "a PNG or a JPEG, not animated, square, of {} to {} pixels a side and {ICON_LIMIT} bytes at most",
                        ICON_SIDES.0, ICON_SIDES.1
                    ),
                )
            })?),
        };
        Ok(Self { about, icon })
    }

    pub(crate) fn text(&self) -> &Text {
        &self.about.text
    }

    pub(crate) fn icon(&self) -> Option<&Icon> {
        self.icon.as_ref()
    }

    /// The handshake's `about`, its text in `language`, its icon at the address `icon_url` makes.
    pub(crate) fn document(&self, language: &str, icon_url: impl Fn(&Icon) -> String) -> About {
        About {
            provider: self.about.provider.clone(),
            text: (!self.about.text.is_empty())
                .then(|| self.about.text.in_language(language).to_owned()),
            icon: self.icon.as_ref().map(|icon| ServerIcon {
                url: icon_url(icon),
                ..icon.document.clone()
            }),
            website: self.about.website.as_ref().map(|url| Website {
                url: url.clone(),
                external: true,
                extra: Map::new(),
            }),
            account_url: self.about.account_url.clone(),
            extra: Map::new(),
        }
    }
}

impl Server {
    /// `GET <base>/v1/server/icon/{name}`: the server's icon, for whoever
    /// reaches it (L-4.2-14). Its address holds its SHA-256, and never changes.
    pub(super) fn handle_server_icon(
        &self,
        request: &Request,
        name: &str,
    ) -> Result<Reply, Problem> {
        let icon = self
            .about
            .as_ref()
            .and_then(Presented::icon)
            .filter(|icon| icon.name == name)
            .ok_or_else(|| Problem::not_found("No such image."))?;
        let etag = icon.file.etag();
        let known = request.headers.get("If-None-Match").unwrap_or("");
        let mut reply = if etag_matches(known, &etag) {
            let mut headers = Headers::new();
            headers.set("ETag", etag);
            headers.set("Content-Length", "0");
            Reply {
                status: 304,
                headers,
                body: Body::Empty,
            }
        } else {
            self.serve_file(request, &icon.file)?
        };
        reply.headers.remove("Vary"); // the same for every caller
        reply
            .headers
            .set("Cache-Control", "public, max-age=31536000, immutable");
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wanted(tags: &[&str]) -> Vec<String> {
        tags.iter().map(|t| (*t).to_owned()).collect()
    }

    #[test]
    fn a_text_is_given_in_the_callers_language() {
        // [L-2.2-1]
        let text = Text::by_language([("de", "Regal"), ("en", "Shelf"), ("fr", "Étagère")]);
        for (asked, given) in [
            (&["fr-CA", "en"][..], "fr"),
            (&["FR"][..], "fr"),
            (&["ja", "de"][..], "de"),
            (&["ja"][..], "en"),
            (&[][..], "en"),
        ] {
            assert_eq!(text.language_for(&wanted(asked), "fr"), given, "{asked:?}");
        }
        let few = Text::by_language([("de", "Regal"), ("fr", "Étagère")]);
        assert_eq!(few.language_for(&wanted(&["ja"]), "fr"), "fr");
        assert_eq!(few.language_for(&wanted(&["ja"]), "it"), "de");
        assert_eq!(few.in_language("ja"), "Regal");
        assert_eq!(
            Text::from("Shelf").language_for(&wanted(&["fr"]), "en"),
            "en"
        );
    }
}
