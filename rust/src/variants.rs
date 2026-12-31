//! Packages a device cannot use, and variants of one game (SPEC.md § 6.1,
//! Annex A.1 and B.15): whether a client installs an app, the update an
//! installed app already includes, which variant it prefers by default, and
//! the `requires` of a Switch `.nsp` stored with the firmware's compression layer.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::consoles::console_check;
use crate::generated::models::App;
use crate::vocabulary::pattern;

/// At most this many tokens in an app's `requires` (§ 6.1).
pub const REQUIRES_MAX: usize = 8;
/// At most this many entries in an app's `includes` (§ 6.1).
pub const INCLUDES_MAX: usize = 16;
/// At most this many words in a missing request's `formats` or `satisfies` (§ 6.3).
pub const WORDS_MAX: usize = 16;
/// What a Switch `.nsp` stored with the firmware's compression layer takes (Annex A.1).
pub const SWITCH_LZ4_REQUIRES: &[&str] = &["fs-compression", "sigpatch"];

/// A package format (SPEC.md § 6.1): the words of `formats`, and of the listing's `format` filter.
pub static FORMAT_WORD: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[a-z0-9]{1,16}$"));
/// A token of an app's `requires` (SPEC.md § 6.1), and of a request's `satisfies`.
pub static REQUIRES_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^[a-z0-9][a-z0-9-]{0,31}$"));

/// Whether a client installs an app, and if not why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallDecision {
    /// The client installs it.
    Install,
    /// The client cannot: the reasons are those of the reference client.
    Unavailable(Vec<String>),
}

/// Whether an update that an installed app `includes`, at its version or
/// above, is `app` (L-6.1-5): only an app of type `update` is ever one.
#[must_use]
pub fn included(app: &App, installed: &[App]) -> bool {
    app.r#type == "update"
        && installed.iter().any(|other| {
            other
                .includes
                .iter()
                .flatten()
                .any(|i| i.app_id == app.app_id && i.version_code >= app.version_code)
        })
}

/// Whether a client installs `app` (SPEC.md § 6.1). `formats`: the package
/// formats the client knows; `satisfies`: the `requires` tokens it knows and
/// the device provides; `installed`: the apps the device has installed. A
/// format or a token the client does not know is refused as one it cannot
/// satisfy (L-6.1-3, L-6.1-4), and so is an update that an installed app
/// includes (L-6.1-5).
#[must_use]
pub fn install_decision(
    app: &App,
    formats: &[&str],
    satisfies: &[&str],
    installed: &[App],
) -> InstallDecision {
    let known: HashSet<&str> = formats.iter().copied().collect();
    let provided: HashSet<&str> = satisfies.iter().copied().collect();
    let mut reasons = Vec::new();
    if !known.contains(app.format.as_str()) {
        reasons.push(format!("format '{}'", app.format));
    }
    for token in app.requires.iter().flatten() {
        if !provided.contains(token.as_str()) {
            reasons.push(format!("requires '{token}'"));
        }
    }
    if included(app, installed) {
        reasons.push("already included by an installed app".to_owned());
    }
    if reasons.is_empty() {
        InstallDecision::Install
    } else {
        InstallDecision::Unavailable(reasons)
    }
}

/// The variant a client installs by default among apps that share an
/// `app_id` and a `version_code` (Annex B.15): on the device's `console`
/// (`switch2`; `None` when the client cannot tell), one whose `consoles` lists
/// it, then one without `consoles`, then the others (which
/// [`console_check`] warns of); among those, the fewest `requires`, then the
/// smallest `size`, then the smaller `id`, so that two clients agree. `None`
/// for no variant.
#[must_use]
pub fn prefer_variant<'a>(variants: &'a [App], console: Option<&str>) -> Option<&'a App> {
    variants.iter().min_by(|a, b| {
        let key = |app: &App| {
            (
                console_check(app, console, None),
                app.requires.as_ref().map_or(0, Vec::len),
                app.size,
            )
        };
        key(a).cmp(&key(b)).then_with(|| a.id.cmp(&b.id))
    })
}

/// The `requires` of a package a toolkit finds by its file name (Annex A.1):
/// a Switch `.nsp` whose name holds `[LZ4]` (any case) is stored with the
/// firmware's compression layer and takes fs-compression and sigpatch; `None`
/// for any other file.
#[must_use]
pub fn requires_of_name(platform: &str, file_name: &str) -> Option<Vec<String>> {
    let name = file_name
        .rsplit('/')
        .next()
        .unwrap_or(file_name)
        .to_ascii_lowercase();
    (platform == "switch"
        && std::path::Path::new(&name)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("nsp"))
        && name.contains("[lz4]"))
    .then(|| {
        SWITCH_LZ4_REQUIRES
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    })
}

/// `requires` without duplicates, in order (§ 6.1).
#[must_use]
pub fn unique_tokens(tokens: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    tokens
        .iter()
        .filter(|t| seen.insert(t.as_str()))
        .cloned()
        .collect()
}

/// A file on FAT32 holds 4 GiB - 1 bytes at most (Annex A.1, L-A.1-4).
pub const NUP_PART: u64 = 4_294_967_295;

/// A file a client writes for a `nup`: its path on the card and its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NupFile {
    /// Where the file goes on the card.
    pub path: String,
    /// How many bytes it holds.
    pub size: u64,
}

/// `title` as a file name of `budget` bytes at most (L-A.1-2): `game` when
/// nothing is left.
fn file_name(title: &str, budget: usize) -> String {
    let kept: String = title
        .chars()
        .filter(|c| {
            !matches!(c, '/' | '\\' | ':' | '"' | '*' | '?' | '<' | '>' | '|') && !c.is_control()
        })
        .collect();
    let mut name: String = kept.trim_matches([' ', '.']).to_owned();
    while name.len() > budget {
        name.pop();
    }
    let name = name.trim_end_matches([' ', '.']);
    if name.is_empty() {
        "game".to_owned()
    } else {
        name.to_owned()
    }
}

/// `base`, or with `split` its parts: `base.001`, `.002`…, or `base/00`, `01`…
/// (`as_folder`).
fn placed(base: String, size: u64, split: bool, as_folder: bool) -> Vec<NupFile> {
    if !split {
        return vec![NupFile { path: base, size }];
    }
    (0..size.div_ceil(NUP_PART))
        .map(|n| NupFile {
            path: if as_folder {
                format!("{base}/{n:02}")
            } else {
                format!("{base}.{:03}", n + 1)
            },
            size: (size - n * NUP_PART).min(NUP_PART),
        })
        .collect()
}

/// Where a client writes a `nup` and in which parts (Annex A.1): one file
/// `/Games/<name> [<app_id>][v<version_code>].nup`, or on FAT32 (`fat32`) a file
/// over [`NUP_PART`] bytes in parts of at most that many bytes, `….nup.001`,
/// `….nup.002` and so on, in order (L-A.1-2, L-A.1-4). `<name>` is `title`
/// without the characters the file systems forbid (`/ \ : " * ? < > |` and
/// control characters), the spaces and dots at its ends trimmed, and cut so
/// that every name stays under 255 bytes (`game` when nothing is left). The
/// file is written as `<path>.part` first and renamed once its SHA-256 is
/// checked (L-A.1-3, not in this list). [`nup_folder_files`] gives the other
/// form of the parts.
#[must_use]
pub fn nup_files(
    title: &str,
    app_id: &str,
    version_code: u64,
    size: u64,
    fat32: bool,
) -> Vec<NupFile> {
    nup_parts(title, app_id, version_code, size, fat32, false)
}

/// [`nup_files`] for a launcher that reads no `.001`: the parts are `….nup/00`,
/// `01` and so on, in a folder of that name (L-A.1-4), which keeps `.part` until
/// the whole is checked.
#[must_use]
pub fn nup_folder_files(
    title: &str,
    app_id: &str,
    version_code: u64,
    size: u64,
    fat32: bool,
) -> Vec<NupFile> {
    nup_parts(title, app_id, version_code, size, fat32, true)
}

fn nup_parts(
    title: &str,
    app_id: &str,
    version_code: u64,
    size: u64,
    fat32: bool,
    as_folder: bool,
) -> Vec<NupFile> {
    let suffix = format!(" [{app_id}][v{version_code}].nup");
    let split = fat32 && size > NUP_PART;
    let extra = match (split, as_folder) {
        (false, _) => 0,
        (true, false) => ".001".len(),
        (true, true) => ".part".len(),
    };
    let name = file_name(title, 255 - suffix.len() - extra);
    placed(format!("/Games/{name}{suffix}"), size, split, as_folder)
}

/// The formats a client may place for a launcher (L-A.1-7).
pub const LAUNCHER_FORMATS: &[&str] = &["nsp", "nsz", "xci", "xcz"];

/// Whether a client may place `app` in a launcher's folder instead of
/// installing it (Annex A.1, L-A.1-7): only where it cannot install
/// (`can_install` false), an `nsp`, `nsz`, `xci` or `xcz` of the first Switch
/// with no `requires`.
#[must_use]
pub fn launcher_placeable(app: &App, can_install: bool) -> bool {
    !can_install
        && LAUNCHER_FORMATS.contains(&app.format.as_str())
        && app.requires.as_ref().is_none_or(Vec::is_empty)
        && app.app_id.starts_with("01")
        && app
            .consoles
            .as_ref()
            .is_none_or(|c| c.is_empty() || c.iter().any(|c| c == "switch1"))
}

/// What [`launcher_files`] places, and where.
#[derive(Debug, Clone, Copy)]
pub struct LauncherPackage<'a> {
    /// The folder the launcher reads, which the user agreed to (L-A.1-8).
    pub folder: &'a str,
    /// The title of the base game, for its updates and add-ons too (L-A.1-9).
    pub title: &'a str,
    /// The package's `app_id`.
    pub app_id: &'a str,
    /// Its `version_code`.
    pub version_code: u64,
    /// Its `format`.
    pub format: &'a str,
    /// Its size in bytes.
    pub size: u64,
    /// Whether the card is in FAT32.
    pub fat32: bool,
    /// Whether the launcher reads a folder of parts (`00`, `01`…) rather than
    /// `.001`, `.002`…
    pub as_folder: bool,
}

/// Where a client places a package for a launcher (Annex A.1, L-A.1-8 to
/// L-A.1-11): one file `<folder>/<name> [<app_id>][v<version_code>].<format>`,
/// or on FAT32 a file over [`NUP_PART`] bytes in parts. What is written keeps
/// `.part` until the SHA-256 of the whole file is checked, which these paths do
/// not show.
#[must_use]
pub fn launcher_files(package: &LauncherPackage<'_>) -> Vec<NupFile> {
    let LauncherPackage {
        folder,
        title,
        app_id,
        version_code,
        format,
        size,
        fat32,
        as_folder,
    } = *package;
    let suffix = format!(" [{app_id}][v{version_code}].{format}");
    let split = fat32 && size > NUP_PART;
    let numbered = if split && !as_folder { ".001".len() } else { 0 };
    let name = file_name(title, 255 - suffix.len() - ".part".len() - numbered);
    let base = format!("{}/{name}{suffix}", folder.trim_end_matches('/'));
    placed(base, size, split, as_folder)
}
