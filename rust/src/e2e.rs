//! End-to-end encrypted save backups (SPEC.md § 9.4), scheme
//! `lantern-save-e2e-1`: a backup encrypted on the device with a key its
//! user's devices alone hold, so that the server keeps bytes it cannot read.
//!
//! - The save key's **id** and **wrapping key** come from it by HKDF-SHA-256
//!   (RFC 5869); only the id leaves the device (L-9.4-2).
//! - A backup is an 88-byte header (`LTNE2E01`, the key id, the wrap's nonce,
//!   a random file key sealed by the wrapping key), then the archive in
//!   chunks of 64 KiB, each sealed by the file key with XChaCha20-Poly1305:
//!   its index and whether it is the last in its nonce, the header as
//!   additional data (age's STREAM). A chunk cut, moved, dropped or added
//!   never opens.
//! - The key travels as a **recovery phrase** in the pairing alphabet (56
//!   symbols with a 24-bit check, `7KQ2-MZ4P-…`) or a **QR code**'s text
//!   (`LANTERN-SAVE-KEY-1:` and the 56 symbols).
//!
//! An app's own backup (SPEC.md § 9.5), scheme `lantern-app-e2e-1`, is the
//! same construction under the same save key, but for its first 8 bytes
//! (`LTNAPP01`) and its wrapping key, which is of one homebrew: a backup of
//! one app never opens as another's, nor as a save. Its functions are those
//! with `app` in their name, which take the homebrew's id.
//!
//! Between consoles (SPEC.md § 9.6), an encrypted save also carries a sealed
//! block, scheme `lantern-save-seal-1`, that says whose it is and what it
//! holds: [`seal_block`] and [`read_block`].
//!
//! Every function is checked byte for byte against the specification's
//! vectors (`vectors/encrypted-saves.json`, `vectors/app-backups.json`).

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Seek, SeekFrom, Write};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::bytes::to_hex;
use crate::client::Entropy;
use crate::error::{Error, Result};
use crate::generated::models::Save;

/// The scheme's name, in `Lantern-Save-Encryption` and in a save's `encryption`.
pub const SCHEME: &str = crate::documents::E2E_SCHEME;
/// A backup's first 8 bytes.
pub const MAGIC: &[u8; 8] = b"LTNE2E01";
/// The scheme of the apps' own backups (SPEC.md § 9.5), in
/// `Lantern-Save-Encryption` and in a backup's `encryption`.
pub const APP_SCHEME: &str = crate::documents::APP_E2E_SCHEME;
/// The first 8 bytes of an app's own backup.
pub const APP_MAGIC: &[u8; 8] = crate::documents::APP_MAGIC;
/// The header: magic 8, key id 8, wrap nonce 24, the wrapped file key 32 and its tag 16.
pub const HEADER: usize = 88;
/// The archive's bytes in a chunk.
pub const CHUNK: usize = 65536;
/// A chunk's authentication tag.
pub const TAG: usize = 16;
/// A key's bytes.
pub const KEY: usize = 32;
/// An `XChaCha20` nonce's bytes.
pub const NONCE: usize = 24;
/// The pairing alphabet (SPEC.md § 5.2): 5 bits a symbol, no 0, O, 1 or I.
pub const ALPHABET: &str = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
/// What a save key's QR code begins with.
pub const QR_PREFIX: &str = "LANTERN-SAVE-KEY-1:";
/// The symbols of a recovery phrase.
pub const SYMBOLS: usize = 56;

const INFO_ID: &[u8] = b"lantern-save-e2e-1 key id";
const INFO_WRAP: &[u8] = b"lantern-save-e2e-1 wrap";
const APP_INFO_WRAP: &[u8] = b"lantern-app-e2e-1 wrap ";
const CHECK: &[u8] = b"lantern-save-key";

/// The scheme of a save backup's sealed block (SPEC.md § 9.6).
pub const SEAL_SCHEME: &str = "lantern-save-seal-1";
/// A sealed block's first 8 bytes.
pub const SEAL_MAGIC: &[u8; 8] = b"LTNSEAL1";
/// The most bytes of the JSON a sealed block holds.
pub const BLOCK_MAX: usize = 1024;
/// A sealed block in Base64 at most, in characters.
pub(crate) const SEALED_CHARS: usize = 1536;
const SEAL_INFO_WRAP: &[u8] = b"lantern-save-seal-1 wrap ";

fn refused(message: impl Into<String>) -> Error {
    Error::RefusedBackup(message.into())
}

/// What is sealed: a game's save (§ 9.4), a homebrew's own backup (§ 9.5), or
/// the block of a save of one platform's title (§ 9.6).
#[derive(Clone, Copy)]
enum Form<'a> {
    Save,
    App(&'a str),
    Block(&'a str, &'a str),
}

impl<'a> Form<'a> {
    fn app(homebrew: &'a str) -> Result<Self> {
        if crate::vocabulary::is_homebrew_id(homebrew) {
            Ok(Self::App(homebrew))
        } else {
            Err(Error::field("a homebrew's id (SPEC.md § 8.1)", "homebrew"))
        }
    }

    fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::Save => MAGIC,
            Self::App(_) => APP_MAGIC,
            Self::Block(..) => SEAL_MAGIC,
        }
    }

    /// The wrapping key of what is sealed, from the save key.
    fn wrapping_key(self, key: &SaveKey) -> [u8; KEY] {
        let mut out = [0u8; KEY];
        let hkdf = Hkdf::<Sha256>::new(None, &key.raw);
        // 32 bytes is within HKDF's range: the expansion cannot fail.
        let _ = match self {
            Self::Save => hkdf.expand(INFO_WRAP, &mut out),
            Self::App(homebrew) => {
                hkdf.expand_multi_info(&[APP_INFO_WRAP, homebrew.as_bytes()], &mut out)
            }
            Self::Block(platform, title_id) => hkdf.expand_multi_info(
                &[
                    SEAL_INFO_WRAP,
                    platform.as_bytes(),
                    b" ",
                    title_id.as_bytes(),
                ],
                &mut out,
            ),
        };
        out
    }
}

/// HKDF-SHA-256 (RFC 5869), an empty salt being `HashLen` zero bytes.
///
/// # Errors
///
/// When `length` is 0 or over 8160.
pub fn hkdf_sha256(ikm: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; length];
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, &mut out)
        .map_err(|_| Error::document("HKDF-SHA-256 gives 1 to 8160 bytes"))?;
    if out.is_empty() {
        return Err(Error::document("HKDF-SHA-256 gives 1 to 8160 bytes"));
    }
    Ok(out)
}

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305> {
    if key.len() != KEY {
        return Err(Error::document("XChaCha20-Poly1305 takes a 32-byte key"));
    }
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::document("XChaCha20-Poly1305 takes a 32-byte key"))
}

fn nonce(nonce: &[u8]) -> Result<&XNonce> {
    if nonce.len() != NONCE {
        return Err(Error::document("XChaCha20-Poly1305 takes a 24-byte nonce"));
    }
    <&XNonce>::try_from(nonce)
        .map_err(|_| Error::document("XChaCha20-Poly1305 takes a 24-byte nonce"))
}

/// The ciphertext, then its 16-byte tag.
///
/// # Errors
///
/// When the key or the nonce is not the right length.
pub fn xchacha20poly1305_seal(
    key: &[u8],
    nonce_bytes: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    cipher(key)?
        .encrypt(
            nonce(nonce_bytes)?,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::document("the data cannot be sealed"))
}

/// The plaintext; `None` when the tag does not match.
///
/// # Errors
///
/// When the key or the nonce is not the right length.
pub fn xchacha20poly1305_open(
    key: &[u8],
    nonce_bytes: &[u8],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    Ok(cipher(key)?
        .decrypt(nonce(nonce_bytes)?, Payload { msg: sealed, aad })
        .ok())
}

fn check_bytes(raw: &[u8]) -> [u8; 3] {
    let mut hasher = Sha256::new();
    hasher.update(CHECK);
    hasher.update(raw);
    let digest = hasher.finalize();
    let mut out = [0u8; 3];
    for (slot, byte) in out.iter_mut().zip(digest.iter()) {
        *slot = *byte;
    }
    out
}

/// A user's save key: 32 random bytes, made once by their first device that
/// encrypts, carried to the others by its phrase or QR code, never sent to a
/// server or a peer (L-9.4-2).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SaveKey {
    raw: [u8; KEY],
}

impl PartialEq for SaveKey {
    fn eq(&self, other: &Self) -> bool {
        self.raw.ct_eq(&other.raw).into()
    }
}

impl Eq for SaveKey {}

impl fmt::Debug for SaveKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SaveKey(id={})", self.key_id())
    }
}

impl SaveKey {
    /// A key from its 32 bytes.
    ///
    /// # Errors
    ///
    /// When `raw` is not 32 bytes.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let raw: [u8; KEY] = raw
            .try_into()
            .map_err(|_| Error::document("a save key is 32 bytes"))?;
        Ok(Self { raw })
    }

    /// A new key, from the caller's random bytes.
    #[must_use]
    pub fn generate(entropy: &dyn Entropy) -> Self {
        let mut raw = [0u8; KEY];
        entropy.fill(&mut raw);
        Self { raw }
    }

    /// The key's 32 bytes: for the system's key store, never for a server.
    #[must_use]
    pub fn raw(&self) -> &[u8; KEY] {
        &self.raw
    }

    /// Which key a backup needs, in clear: the first 8 bytes of HKDF (info
    /// `lantern-save-e2e-1 key id`), 16 lower-case hex digits.
    #[must_use]
    pub fn key_id(&self) -> String {
        let mut out = [0u8; 8];
        // 8 bytes is within HKDF's range: the expansion cannot fail.
        let _ = Hkdf::<Sha256>::new(None, &self.raw).expand(INFO_ID, &mut out);
        to_hex(&out)
    }

    /// The wrapping key, from which the file key of each backup is sealed.
    #[must_use]
    pub fn wrapping_key(&self) -> [u8; KEY] {
        Form::Save.wrapping_key(self)
    }

    /// The wrapping key of one homebrew's own backups (SPEC.md § 9.5): HKDF
    /// (info `lantern-app-e2e-1 wrap `, then the homebrew's id).
    ///
    /// # Errors
    ///
    /// When `homebrew` is not a homebrew's id (SPEC.md § 8.1).
    pub fn app_wrapping_key(&self, homebrew: &str) -> Result<[u8; KEY]> {
        Ok(Form::app(homebrew)?.wrapping_key(self))
    }

    /// The recovery phrase: the key and 3 bytes of check, 56 symbols in 14
    /// groups of 4. Show it only when the user asks, on the device's own
    /// screen (L-9.4-8).
    #[must_use]
    pub fn phrase(&self) -> String {
        let mut data = Zeroizing::new([0u8; KEY + 3]);
        for (slot, byte) in data
            .iter_mut()
            .zip(self.raw.iter().chain(&check_bytes(&self.raw)))
        {
            *slot = *byte;
        }
        let alphabet = ALPHABET.as_bytes();
        let mut out = String::with_capacity(SYMBOLS + SYMBOLS / 4);
        for symbol in 0..SYMBOLS {
            let mut value = 0usize;
            for bit in 0..5 {
                let at = symbol * 5 + bit;
                let byte = data.get(at / 8).copied().unwrap_or(0);
                value = value << 1 | usize::from((byte >> (7 - at % 8)) & 1);
            }
            if symbol > 0 && symbol % 4 == 0 {
                out.push('-');
            }
            out.push(char::from(alphabet.get(value).copied().unwrap_or(b'2')));
        }
        out
    }

    /// The QR code's text, which its alphanumeric mode holds as it is.
    #[must_use]
    pub fn qr(&self) -> String {
        format!("{QR_PREFIX}{}", self.phrase().replace('-', ""))
    }

    /// The key a phrase gives, case, spaces and dashes ignored.
    ///
    /// # Errors
    ///
    /// When it is not 56 symbols of the alphabet or its check does not match
    /// (L-9.4-7): say so before anything else.
    pub fn from_phrase(text: &str) -> Result<Self> {
        let symbols: Zeroizing<Vec<char>> = Zeroizing::new(
            text.chars()
                .filter(|c| !matches!(c, ' ' | '-' | '\t' | '\r' | '\n'))
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        let bad = || {
            Error::field(
                format!("a recovery phrase is {SYMBOLS} symbols of {ALPHABET}"),
                "phrase",
            )
        };
        if symbols.len() != SYMBOLS {
            return Err(bad());
        }
        let mut data = Zeroizing::new([0u8; KEY + 3]);
        for (symbol, c) in symbols.iter().enumerate() {
            let value = ALPHABET.find(*c).ok_or_else(bad)?;
            for bit in 0..5 {
                let at = symbol * 5 + bit;
                if (value >> (4 - bit)) & 1 == 1
                    && let Some(byte) = data.get_mut(at / 8)
                {
                    *byte |= 1 << (7 - at % 8);
                }
            }
        }
        let (raw, check) = data.split_at(KEY);
        if check != check_bytes(raw) {
            return Err(Error::field(
                "the phrase's check does not match: a symbol is mistyped",
                "phrase",
            ));
        }
        Self::from_bytes(raw)
    }

    /// The key a QR code's text gives.
    ///
    /// # Errors
    ///
    /// As [`from_phrase`](Self::from_phrase), or when the text does not begin
    /// with `LANTERN-SAVE-KEY-1:`.
    pub fn from_qr(text: &str) -> Result<Self> {
        let rest = text.strip_prefix(QR_PREFIX).ok_or_else(|| {
            Error::field(
                format!("a save key's QR code begins with {QR_PREFIX}"),
                "qr",
            )
        })?;
        Self::from_phrase(rest)
    }
}

/// The bytes of the encrypted backup of an archive of `size` bytes: 88 + size
/// + 16 per chunk.
#[must_use]
pub fn encrypted_size(size: u64) -> u64 {
    let chunks = size.div_ceil(CHUNK as u64).max(1);
    HEADER as u64 + size + TAG as u64 * chunks
}

/// Chunk `index`'s nonce: 16 zero bytes, the index on 7 bytes big-endian, then
/// `01` for the last chunk.
#[must_use]
pub fn chunk_nonce(index: u64, last: bool) -> [u8; NONCE] {
    let mut out = [0u8; NONCE];
    let index = index.to_be_bytes();
    if let (Some(slot), Some(tail)) = (out.get_mut(16..23), index.get(1..)) {
        slot.copy_from_slice(tail);
    }
    if let Some(slot) = out.last_mut() {
        *slot = u8::from(last);
    }
    out
}

/// A header from the file key and wrap nonce given: for the vectors; a backup
/// has a new file key and nonce from the secure random source (L-9.4-3), as
/// [`new_header`] draws them.
///
/// # Errors
///
/// When the file key is not 32 bytes or the nonce 24.
pub fn make_header(key: &SaveKey, file_key: &[u8], wrap_nonce: &[u8]) -> Result<Vec<u8>> {
    seal_header(Form::Save, key, file_key, wrap_nonce)
}

/// As [`make_header`], of an app's own backup (SPEC.md § 9.5): for the
/// vectors; a backup has its header from [`new_app_header`].
///
/// # Errors
///
/// As [`make_header`], or when `homebrew` is not a homebrew's id.
pub fn make_app_header(
    key: &SaveKey,
    homebrew: &str,
    file_key: &[u8],
    wrap_nonce: &[u8],
) -> Result<Vec<u8>> {
    seal_header(Form::app(homebrew)?, key, file_key, wrap_nonce)
}

fn seal_header(
    form: Form<'_>,
    key: &SaveKey,
    file_key: &[u8],
    wrap_nonce: &[u8],
) -> Result<Vec<u8>> {
    if file_key.len() != KEY || wrap_nonce.len() != NONCE {
        return Err(Error::document("a file key is 32 bytes, a wrap nonce 24"));
    }
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(form.magic());
    header.extend_from_slice(&hex_id(&key.key_id())?);
    let start = header.clone();
    header.extend_from_slice(wrap_nonce);
    header.extend(xchacha20poly1305_seal(
        &*Zeroizing::new(form.wrapping_key(key)),
        wrap_nonce,
        file_key,
        &start,
    )?);
    Ok(header)
}

fn hex_id(id: &str) -> Result<Vec<u8>> {
    crate::bytes::from_hex(id).ok_or_else(|| Error::document("a key id is hexadecimal"))
}

/// A new backup's header: a new file key and wrap nonce from `entropy`.
///
/// # Errors
///
/// Never in practice (the lengths are fixed).
pub fn new_header(key: &SaveKey, entropy: &dyn Entropy) -> Result<Vec<u8>> {
    draw_header(Form::Save, key, entropy)
}

/// The header of a new backup of `homebrew`'s own (SPEC.md § 9.5): a new file
/// key and wrap nonce from `entropy`. One header seals one content, once: a
/// backup whose answer was lost is sent again as it is, not sealed again.
///
/// # Errors
///
/// When `homebrew` is not a homebrew's id.
pub fn new_app_header(key: &SaveKey, homebrew: &str, entropy: &dyn Entropy) -> Result<Vec<u8>> {
    draw_header(Form::app(homebrew)?, key, entropy)
}

fn draw_header(form: Form<'_>, key: &SaveKey, entropy: &dyn Entropy) -> Result<Vec<u8>> {
    let mut file_key = Zeroizing::new([0u8; KEY]);
    let mut wrap_nonce = [0u8; NONCE];
    entropy.fill(&mut *file_key);
    entropy.fill(&mut wrap_nonce);
    seal_header(form, key, &*file_key, &wrap_nonce)
}

/// The key id a backup names.
///
/// # Errors
///
/// [`Error::RefusedBackup`] when its bytes do not begin as a backup's.
pub fn key_id_of(header: &[u8]) -> Result<String> {
    named_key(Form::Save, header)
}

/// The key id an app's own backup names (SPEC.md § 9.5).
///
/// # Errors
///
/// [`Error::RefusedBackup`] when its bytes do not begin as such a backup's.
pub fn app_key_id_of(header: &[u8]) -> Result<String> {
    named_key(Form::App(""), header)
}

fn named_key(form: Form<'_>, header: &[u8]) -> Result<String> {
    match (header.get(..8), header.get(8..16)) {
        (Some(magic), Some(id)) if magic == form.magic() => Ok(to_hex(id)),
        _ => Err(refused(match form {
            Form::Save => "not a lantern-save-e2e-1 backup: no LTNE2E01 header",
            Form::App(_) => "not a lantern-app-e2e-1 backup: no LTNAPP01 header",
            Form::Block(..) => "not a lantern-save-seal-1 block: no LTNSEAL1 header",
        })),
    }
}

/// The file key a header wraps.
///
/// # Errors
///
/// [`Error::RefusedBackup`] for another key's backup or a header changed.
pub fn open_header(key: &SaveKey, header: &[u8]) -> Result<Vec<u8>> {
    unwrap_header(Form::Save, key, header)
}

/// The file key the header of `homebrew`'s own backup wraps (SPEC.md § 9.5).
///
/// # Errors
///
/// [`Error::RefusedBackup`] for another key's backup, another homebrew's or a
/// header changed; or when `homebrew` is not a homebrew's id.
pub fn open_app_header(key: &SaveKey, homebrew: &str, header: &[u8]) -> Result<Vec<u8>> {
    unwrap_header(Form::app(homebrew)?, key, header)
}

fn unwrap_header(form: Form<'_>, key: &SaveKey, header: &[u8]) -> Result<Vec<u8>> {
    let found = named_key(form, header)?;
    if header.len() < HEADER {
        return Err(refused("the header is cut"));
    }
    if found != key.key_id() {
        return Err(refused(format!(
            "a backup of the key {found}, not of {}",
            key.key_id()
        )));
    }
    let (Some(wrap_nonce), Some(wrapped), Some(aad)) =
        (header.get(16..40), header.get(40..HEADER), header.get(..16))
    else {
        return Err(refused("the header is cut"));
    };
    let wrapping_key = Zeroizing::new(form.wrapping_key(key));
    xchacha20poly1305_open(&*wrapping_key, wrap_nonce, wrapped, aad)?.ok_or_else(|| {
        refused(match form {
            Form::Save => "the file key does not open: another key, or a header changed",
            Form::Block(..) => {
                "the file key does not open: another key, another title, or a header changed"
            }
            Form::App(_) => {
                "the file key does not open: another key, another homebrew's backup, or a header changed"
            }
        })
    })
}

/// Reads into `buffer` until it is full or the source ends; how many bytes.
fn fill(reader: &mut dyn Read, buffer: &mut [u8]) -> Result<usize> {
    let mut have = 0;
    while have < buffer.len() {
        let Some(rest) = buffer.get_mut(have..) else {
            break;
        };
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => have += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::Io(error.to_string())),
        }
    }
    Ok(have)
}

fn write_all(writer: &mut dyn Write, bytes: &[u8]) -> Result<()> {
    writer
        .write_all(bytes)
        .map_err(|error| Error::Io(error.to_string()))
}

/// The encrypted backup of what `reader` yields, under `header` (from
/// [`new_header`]), written to `writer` one chunk at a time: the archive and
/// the backup are never both held whole. Returns the bytes written.
///
/// # Errors
///
/// [`Error::RefusedBackup`] when the header is not `key`'s; [`Error::Io`] when
/// reading or writing fails.
pub fn encrypt_stream(
    key: &SaveKey,
    header: &[u8],
    reader: &mut dyn Read,
    writer: &mut dyn Write,
) -> Result<u64> {
    seal_stream(Form::Save, key, header, reader, writer)
}

/// As [`encrypt_stream`], for what `homebrew` keeps of its own (SPEC.md
/// § 9.5), under a header from [`new_app_header`].
///
/// # Errors
///
/// As [`encrypt_stream`], and [`Error::RefusedBackup`] when the header is not
/// `homebrew`'s.
pub fn encrypt_app_stream(
    key: &SaveKey,
    homebrew: &str,
    header: &[u8],
    reader: &mut dyn Read,
    writer: &mut dyn Write,
) -> Result<u64> {
    seal_stream(Form::app(homebrew)?, key, header, reader, writer)
}

fn seal_stream(
    form: Form<'_>,
    key: &SaveKey,
    header: &[u8],
    reader: &mut dyn Read,
    writer: &mut dyn Write,
) -> Result<u64> {
    let head = header
        .get(..HEADER)
        .ok_or_else(|| refused("the header is cut"))?;
    let file_key = Zeroizing::new(unwrap_header(form, key, head)?);
    write_all(writer, head)?;
    let mut written = HEADER as u64;
    let mut current = vec![0_u8; CHUNK];
    let mut next = vec![0_u8; CHUNK];
    let mut have = fill(reader, &mut current)?;
    let mut index = 0_u64;
    loop {
        // A full chunk is last only when nothing follows it: look one ahead.
        let ahead = if have == CHUNK {
            fill(reader, &mut next)?
        } else {
            0
        };
        let piece = current.get(..have).unwrap_or_default();
        let sealed =
            xchacha20poly1305_seal(&file_key, &chunk_nonce(index, ahead == 0), piece, head)?;
        write_all(writer, &sealed)?;
        written += sealed.len() as u64;
        if ahead == 0 {
            return Ok(written);
        }
        std::mem::swap(&mut current, &mut next);
        have = ahead;
        index += 1;
    }
}

/// A backup sealed on demand from a seekable archive: its size, its SHA-256
/// and any range of its bytes, one chunk sealed at a time. The same header
/// always gives the same bytes (the nonces come from the chunk index), so a
/// resumed upload sends what the first try would have.
pub struct SealedSource<R: Read + Seek> {
    file_key: Zeroizing<Vec<u8>>,
    head: Vec<u8>,
    reader: R,
    plain: u64,
    /// Each chunk's tag from the first time it was sealed: a chunk's nonce is
    /// its index alone, so the archive must not change (L-9.4-10, L-9.4-11).
    tags: HashMap<u64, [u8; TAG]>,
}

impl<R: Read + Seek> SealedSource<R> {
    /// The source of `reader` sealed under `header` (from [`new_header`]).
    ///
    /// # Errors
    ///
    /// [`Error::RefusedBackup`] when the header is not `key`'s; [`Error::Io`]
    /// when the archive's size cannot be read.
    pub fn new(key: &SaveKey, header: &[u8], mut reader: R) -> Result<Self> {
        let head = header
            .get(..HEADER)
            .ok_or_else(|| refused("the header is cut"))?
            .to_vec();
        let file_key = Zeroizing::new(open_header(key, &head)?);
        let plain = reader
            .seek(SeekFrom::End(0))
            .map_err(|error| Error::Io(error.to_string()))?;
        Ok(Self {
            file_key,
            head,
            reader,
            plain,
            tags: HashMap::new(),
        })
    }

    /// The backup's size.
    #[must_use]
    pub fn size(&self) -> u64 {
        encrypted_size(self.plain)
    }

    /// The backup's SHA-256, hex, in one pass.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the archive cannot be read.
    pub fn sha256_hex(&mut self) -> Result<String> {
        let mut hash = Sha256::new();
        let mut offset = 0;
        loop {
            let part = self.read_at(offset, CHUNK + TAG)?;
            if part.is_empty() {
                return Ok(to_hex(&hash.finalize()));
            }
            hash.update(&part);
            offset += part.len() as u64;
        }
    }

    /// Up to `max` bytes of the backup from `offset`; empty at its end. Holds
    /// at most the range and one chunk.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the archive cannot be read.
    pub fn read_at(&mut self, offset: u64, max: usize) -> Result<Vec<u8>> {
        let total = self.size();
        let mut out = Vec::with_capacity(max.min(CHUNK + TAG + HEADER));
        let mut at = offset;
        if at < HEADER as u64 {
            let from = usize::try_from(at).unwrap_or(HEADER);
            let part = self.head.get(from..).unwrap_or_default();
            out.extend_from_slice(part.get(..part.len().min(max)).unwrap_or_default());
            at += out.len() as u64;
        }
        let span = (CHUNK + TAG) as u64;
        let chunks = self.plain.div_ceil(CHUNK as u64).max(1);
        while out.len() < max && at < total {
            let index = (at - HEADER as u64) / span;
            let skip = usize::try_from((at - HEADER as u64) % span).unwrap_or(0);
            self.reader
                .seek(SeekFrom::Start(index * CHUNK as u64))
                .map_err(|error| Error::Io(error.to_string()))?;
            let mut piece = vec![0_u8; CHUNK];
            let have = fill(&mut self.reader, &mut piece)?;
            piece.truncate(have);
            let sealed = xchacha20poly1305_seal(
                &self.file_key,
                &chunk_nonce(index, index + 1 == chunks),
                &piece,
                &self.head,
            )?;
            self.check_tag(index, &sealed)?;
            let rest = sealed.get(skip..).unwrap_or_default();
            let take = rest.len().min(max - out.len());
            out.extend_from_slice(rest.get(..take).unwrap_or_default());
            at += take as u64;
        }
        Ok(out)
    }

    /// Keeps the tag of a chunk sealed for the first time, and refuses one
    /// sealed again from other bytes: two plaintexts under one key and one
    /// nonce (L-9.4-10, L-9.4-11). Stop the upload and start another backup.
    fn check_tag(&mut self, index: u64, sealed: &[u8]) -> Result<()> {
        let mut tag = [0_u8; TAG];
        tag.copy_from_slice(
            sealed
                .get(sealed.len().saturating_sub(TAG)..)
                .unwrap_or_default(),
        );
        match self.tags.insert(index, tag) {
            Some(first) if first != tag => Err(Error::Integrity(format!(
                "the archive changed since chunk {index} was first sealed"
            ))),
            _ => Ok(()),
        }
    }
}

/// The encrypted backup of `archive`, under `header` (from [`new_header`]).
///
/// # Errors
///
/// [`Error::RefusedBackup`] when the header is not `key`'s.
pub fn encrypt(key: &SaveKey, archive: &[u8], header: &[u8]) -> Result<Vec<u8>> {
    let mut out =
        Vec::with_capacity(usize::try_from(encrypted_size(archive.len() as u64)).unwrap_or(0));
    let mut source = archive;
    encrypt_stream(key, header, &mut source, &mut out)?;
    Ok(out)
}

/// `homebrew`'s own backup of `content`, whatever the app writes (SPEC.md
/// § 9.5), under `header` (from [`new_app_header`]). Put no token, no device
/// key and no save key in it (L-9.5-13).
///
/// # Errors
///
/// [`Error::RefusedBackup`] when the header is not `key`'s and `homebrew`'s;
/// or when `homebrew` is not a homebrew's id.
pub fn encrypt_app(
    key: &SaveKey,
    homebrew: &str,
    content: &[u8],
    header: &[u8],
) -> Result<Vec<u8>> {
    let mut out =
        Vec::with_capacity(usize::try_from(encrypted_size(content.len() as u64)).unwrap_or(0));
    let mut source = content;
    encrypt_app_stream(key, homebrew, header, &mut source, &mut out)?;
    Ok(out)
}

/// Opens one chunk, or says why it does not (§ 9.4).
fn open_chunk(
    file_key: &[u8],
    head: &[u8],
    index: u64,
    last: bool,
    sealed: &[u8],
) -> Result<Vec<u8>> {
    if sealed.len() < TAG {
        return Err(refused(format!(
            "chunk {index} is cut, or missing: no last chunk"
        )));
    }
    if let Some(piece) = xchacha20poly1305_open(file_key, &chunk_nonce(index, last), sealed, head)?
    {
        return Ok(piece);
    }
    let marked_otherwise =
        xchacha20poly1305_open(file_key, &chunk_nonce(index, !last), sealed, head)?.is_some();
    Err(refused(match (marked_otherwise, last) {
        (true, true) => {
            format!("chunk {index} ends the backup but is not marked last: chunks were dropped")
        }
        (true, false) => format!("chunk {index} is marked last, but more follows"),
        (false, _) => format!("chunk {index} does not open: changed, moved, or of another backup"),
    }))
}

/// The archive of the encrypted backup `reader` yields, written to `writer`
/// one chunk at a time. Returns the bytes written.
///
/// A chunk is written once it opens: when this fails, what was already written
/// is not an archive. Restore nothing of it (L-9.4-1): write to a temporary
/// file and keep it only on success.
///
/// # Errors
///
/// [`Error::RefusedBackup`] for anything § 9.4 refuses; [`Error::Io`] when
/// reading or writing fails.
pub fn decrypt_stream(key: &SaveKey, reader: &mut dyn Read, writer: &mut dyn Write) -> Result<u64> {
    open_stream(Form::Save, key, reader, writer)
}

/// As [`decrypt_stream`], for `homebrew`'s own backup (SPEC.md § 9.5).
///
/// # Errors
///
/// As [`decrypt_stream`], and [`Error::RefusedBackup`] for another homebrew's.
pub fn decrypt_app_stream(
    key: &SaveKey,
    homebrew: &str,
    reader: &mut dyn Read,
    writer: &mut dyn Write,
) -> Result<u64> {
    open_stream(Form::app(homebrew)?, key, reader, writer)
}

fn open_stream(
    form: Form<'_>,
    key: &SaveKey,
    reader: &mut dyn Read,
    writer: &mut dyn Write,
) -> Result<u64> {
    let mut head = Vec::with_capacity(HEADER);
    (&mut *reader)
        .take(HEADER as u64)
        .read_to_end(&mut head)
        .map_err(|error| Error::Io(error.to_string()))?;
    let got = head.len();
    let head = head.as_slice();
    if got < HEADER {
        named_key(form, head)?;
        return Err(refused("the header is cut"));
    }
    let file_key = Zeroizing::new(unwrap_header(form, key, head)?);
    let size = CHUNK + TAG;
    let mut current = vec![0_u8; size];
    let mut next = vec![0_u8; size];
    let mut have = fill(reader, &mut current)?;
    let mut index = 0_u64;
    let mut written = 0_u64;
    loop {
        let ahead = if have == size {
            fill(reader, &mut next)?
        } else {
            0
        };
        let sealed = current.get(..have).unwrap_or_default();
        let piece = open_chunk(&file_key, head, index, ahead == 0, sealed)?;
        write_all(writer, &piece)?;
        written += piece.len() as u64;
        if ahead == 0 {
            return Ok(written);
        }
        std::mem::swap(&mut current, &mut next);
        have = ahead;
        index += 1;
    }
}

/// The archive of an encrypted backup.
///
/// # Errors
///
/// [`Error::RefusedBackup`] for anything § 9.4 refuses: another key, a header
/// or a chunk that does not open, a last chunk not marked last, bytes after
/// it. Restore nothing of it (L-9.4-1).
pub fn decrypt(key: &SaveKey, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut source = data;
    decrypt_stream(key, &mut source, &mut out)?;
    Ok(out)
}

/// What `homebrew`'s own backup holds (SPEC.md § 9.5).
///
/// # Errors
///
/// [`Error::RefusedBackup`] for anything § 9.5 refuses: another key, another
/// homebrew's, a header or a chunk that does not open, a last chunk not marked
/// last, bytes after it. Restore nothing of it (L-9.4-1).
pub fn decrypt_app(key: &SaveKey, homebrew: &str, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut source = data;
    decrypt_app_stream(key, homebrew, &mut source, &mut out)?;
    Ok(out)
}

/// The chunks of an app's encrypted backup of `size` bytes (SPEC.md § 9.5).
///
/// # Errors
///
/// [`Error::RefusedBackup`] when no backup has that size.
pub fn app_chunk_count(size: u64) -> Result<u64> {
    let sealed = (CHUNK + TAG) as u64;
    let tag = TAG as u64;
    if let Some(body) = size.checked_sub(HEADER as u64)
        && body >= tag
    {
        let count = body.div_ceil(sealed);
        if body - (count - 1) * sealed >= tag {
            return Ok(count);
        }
    }
    Err(refused(format!("no backup is {size} bytes long")))
}

/// The first and last byte of chunk `index`, from 0, of an app's backup of
/// `size` bytes, as a `Range` asks for them (SPEC.md § 9.5).
///
/// # Errors
///
/// As [`app_chunk_count`], and [`Error::Document`] when it has no such chunk.
pub fn app_chunk_range(size: u64, index: u64) -> Result<(u64, u64)> {
    if index >= app_chunk_count(size)? {
        return Err(Error::field(
            format!("no chunk {index} in a backup of {size} bytes"),
            "index",
        ));
    }
    let sealed = (CHUNK + TAG) as u64;
    let start = HEADER as u64 + index * sealed;
    Ok((start, size.min(start + sealed) - 1))
}

/// An app's backup opened in part (SPEC.md § 9.5): made of its header, its
/// entry's `size` and its last chunk, which opens as the one marked last, so
/// that a backup cut short, or longer than it was, is refused like a whole one
/// (L-9.5-24). Once a chunk did not open, nothing more is given.
///
/// A part is restored only once it is known to be whole, by a digest read from
/// inside the backup (L-9.5-25): that is the app's format.
pub struct AppBackupChunks {
    size: u64,
    count: u64,
    head: Vec<u8>,
    file_key: Zeroizing<Vec<u8>>,
    last: Vec<u8>,
    refused: bool,
}

impl fmt::Debug for AppBackupChunks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppBackupChunks")
            .field("size", &self.size)
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

impl AppBackupChunks {
    /// Opens the header and the last chunk of `homebrew`'s backup of `size`
    /// bytes. `header` is its first [`HEADER`] bytes (more is ignored).
    ///
    /// # Errors
    ///
    /// [`Error::RefusedBackup`] for another key's or homebrew's backup, a
    /// header or a last chunk that does not open, or a size no backup has.
    pub fn new(
        key: &SaveKey,
        homebrew: &str,
        header: &[u8],
        size: u64,
        last: &[u8],
    ) -> Result<Self> {
        let count = app_chunk_count(size)?;
        let head = header.get(..HEADER).unwrap_or(header).to_vec();
        let file_key = Zeroizing::new(open_app_header(key, homebrew, &head)?);
        let mut chunks = Self {
            size,
            count,
            head,
            file_key,
            last: Vec::new(),
            refused: false,
        };
        chunks.last = chunks.chunk(count - 1, last)?;
        Ok(chunks)
    }

    /// The size of the encrypted backup.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Its chunks.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The bytes the backup holds, decrypted.
    #[must_use]
    pub fn content_size(&self) -> u64 {
        self.size - HEADER as u64 - self.count * TAG as u64
    }

    /// The last chunk, opened.
    #[must_use]
    pub fn last(&self) -> &[u8] {
        &self.last
    }

    /// Whether a chunk did not open: nothing of the backup is then restored.
    #[must_use]
    pub fn is_refused(&self) -> bool {
        self.refused
    }

    /// Chunk `index`, from 0, opened.
    ///
    /// # Errors
    ///
    /// [`Error::RefusedBackup`] when it is not of its size or does not open,
    /// and from then on; [`Error::Document`] when there is no such chunk.
    pub fn chunk(&mut self, index: u64, sealed: &[u8]) -> Result<Vec<u8>> {
        if self.refused {
            return Err(refused(
                "a chunk of this backup did not open: nothing of it is restored",
            ));
        }
        let (start, end) = app_chunk_range(self.size, index)?;
        let piece = if sealed.len() as u64 == end - start + 1 {
            let nonce = chunk_nonce(index, index == self.count - 1);
            xchacha20poly1305_open(&self.file_key, &nonce, sealed, &self.head)?
        } else {
            None
        };
        piece.ok_or_else(|| {
            self.refused = true;
            refused(format!(
                "chunk {index} does not open: cut, changed, moved, or of another backup"
            ))
        })
    }
}

/// `Lantern-Save-Encryption` of a backup sent in one request (SPEC.md § 9.4).
#[must_use]
pub fn encryption_header(key_id: &str) -> String {
    format!("{SCHEME}; key_id={key_id}")
}

/// `Lantern-Save-Encryption` of an app's own backup (SPEC.md § 9.5).
#[must_use]
pub fn app_encryption_header(key_id: &str) -> String {
    format!("{APP_SCHEME}; key_id={key_id}")
}

/// The most copies a block says its copy was made from (SPEC.md § 9.6).
pub const COPY_PARENTS_MAX: usize = 8;

fn is_copy_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A `copy` of another form is absent, the rest of the block read (L-9.6-13).
fn copy_of_form<'de, D: serde::Deserializer<'de>>(
    from: D,
) -> std::result::Result<Option<String>, D::Error> {
    Ok(match Value::deserialize(from)? {
        Value::String(id) if is_copy_id(&id) => Some(id),
        _ => None,
    })
}

/// The same for `copy_parents`.
fn copy_parents_of_form<'de, D: serde::Deserializer<'de>>(
    from: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    let Value::Array(items) = Value::deserialize(from)? else {
        return Ok(None);
    };
    if items.len() > COPY_PARENTS_MAX {
        return Ok(None);
    }
    Ok(items
        .into_iter()
        .map(|item| match item {
            Value::String(id) if is_copy_id(&id) => Some(id),
            _ => None,
        })
        .collect())
}

/// What a save backup's sealed block says (SPEC.md § 9.6): at most
/// [`BLOCK_MAX`] bytes of JSON, encrypted.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SaveBlock {
    /// 1.
    pub schema: i64,
    /// Of the backup's bytes as sent: the entry's.
    pub sha256: String,
    /// The entry's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parents: Option<Vec<String>>,
    /// For a save of kind `account`: the person's id
    /// ([`new_person_id`](crate::lineage::new_person_id)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    /// The profile's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The digest of what the save holds
    /// ([`content_sha256`](crate::lineage::content_sha256)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    /// The copy the backup is: 32 lower-case hex digits drawn at random when
    /// the copy is made, kept wherever it goes and given to no other
    /// (L-9.6-11).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "copy_of_form"
    )]
    pub copy: Option<String>,
    /// The `copy` of each copy it was made from, the newest first. After a
    /// copy is written into a console, the next one made of that save names it
    /// (L-9.6-14). Sealing keeps the [`COPY_PARENTS_MAX`] newest, and drops
    /// the oldest, then the field, rather than pass [`BLOCK_MAX`] bytes
    /// (L-9.6-12).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "copy_parents_of_form"
    )]
    pub copy_parents: Option<Vec<String>>,
    /// The fields this version does not know, kept (SPEC.md § 3.2).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SaveBlock {
    /// The block of the backup whose bytes have this `sha256`, made from `parents`.
    #[must_use]
    pub fn new(sha256: &str, parents: Option<Vec<String>>) -> Self {
        Self {
            schema: 1,
            sha256: sha256.to_owned(),
            parents,
            ..Self::default()
        }
    }
}

/// The sealed block of `block`, in Base64, for a backup of `title_id` on
/// `platform`: a new file key and wrap nonce from `entropy` for each.
///
/// # Errors
///
/// When `copy` or `copy_parents` is not of its form, or the block is over
/// [`BLOCK_MAX`] bytes once `copy_parents` is dropped.
pub fn seal_block(
    key: &SaveKey,
    platform: &str,
    title_id: &str,
    block: &SaveBlock,
    entropy: &dyn Entropy,
) -> Result<String> {
    if block.copy.as_deref().is_some_and(|id| !is_copy_id(id)) {
        return Err(Error::field("a copy is 32 lower-case hex digits", "copy"));
    }
    if block
        .copy_parents
        .iter()
        .flatten()
        .any(|id| !is_copy_id(id))
    {
        return Err(Error::field(
            "copy_parents are 32 lower-case hex digits each",
            "copy_parents",
        ));
    }
    let mut block = block.clone();
    if let Some(line) = &mut block.copy_parents {
        line.truncate(COPY_PARENTS_MAX);
    }
    let document =
        |block: &SaveBlock| serde_json::to_vec(block).map_err(|e| Error::document(e.to_string()));
    let mut json = document(&block)?;
    // The oldest go first, then the field (L-9.6-12).
    while json.len() > BLOCK_MAX && block.copy_parents.is_some() {
        match &mut block.copy_parents {
            Some(line) if line.len() > 1 => {
                line.pop();
            }
            line => *line = None,
        }
        json = document(&block)?;
    }
    let mut file_key = Zeroizing::new([0u8; KEY]);
    let mut wrap_nonce = [0u8; NONCE];
    entropy.fill(&mut *file_key);
    entropy.fill(&mut wrap_nonce);
    make_sealed_block(key, platform, title_id, &json, &*file_key, &wrap_nonce)
}

/// The sealed block of these bytes under a given file key and wrap nonce: for
/// the vectors; a backup has its block from [`seal_block`].
///
/// # Errors
///
/// When the block is over [`BLOCK_MAX`] bytes, or a length is not the right one.
pub fn make_sealed_block(
    key: &SaveKey,
    platform: &str,
    title_id: &str,
    block: &[u8],
    file_key: &[u8],
    wrap_nonce: &[u8],
) -> Result<String> {
    if block.len() > BLOCK_MAX {
        return Err(Error::field(
            "a sealed block holds 1,024 bytes at most",
            "sealed",
        ));
    }
    let mut out = seal_header(Form::Block(platform, title_id), key, file_key, wrap_nonce)?;
    let chunk = xchacha20poly1305_seal(file_key, &chunk_nonce(0, true), block, &out)?;
    out.extend(chunk);
    Ok(crate::bytes::to_base64(&out))
}

/// What a listed entry's sealed block says; `None` when it has none or a
/// reader ignores it (L-9.6-7): it does not open with this key for this
/// platform and title, is of another schema or malformed, or its `sha256` or
/// `parents` are not the entry's. It never stops a listing.
#[must_use]
pub fn read_block(key: &SaveKey, entry: &Save) -> Option<SaveBlock> {
    let sealed = entry.sealed.as_deref()?;
    if sealed.len() > SEALED_CHARS {
        return None;
    }
    let data = crate::bytes::from_base64(sealed)?;
    if data.len() > HEADER + BLOCK_MAX + TAG {
        return None;
    }
    let (head, chunk) = data.split_at_checked(HEADER)?;
    let form = Form::Block(&entry.platform, &entry.title_id);
    let file_key = Zeroizing::new(unwrap_header(form, key, head).ok()?);
    let json = xchacha20poly1305_open(&file_key, &chunk_nonce(0, true), chunk, head).ok()??;
    let block: SaveBlock = serde_json::from_slice(&json).ok()?;
    (block.schema == 1 && block.sha256 == entry.sha256 && block.parents == entry.parents)
        .then_some(block)
}
