//! Saves between consoles (SPEC.md § 9.6), without input or output: what a
//! save holds ([`content_sha256`]), what a client concludes of a person's
//! backups ([`conclude`]) and a new person's id ([`new_person_id`]). The sealed
//! block that says whose a backup is stays with the encrypted backups
//! (`e2e::seal_block` and `e2e::read_block`, feature `e2e`).

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::bytes::to_hex;
use crate::client::Entropy;
use crate::generated::models::Save;

/// The most backups one names in its `parents`.
pub const PARENTS_MAX: usize = 8;

/// What a client says of an encrypted backup in its sealed block, besides the
/// backup's `sha256` and `parents`, which the block takes from what is sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SaveDetails {
    /// For a save of kind `account`: the person's id ([`new_person_id`]), the
    /// same on every console where they play.
    pub person: Option<String>,
    /// The profile's name.
    pub name: Option<String>,
    /// The digest of what the save holds ([`content_sha256`]).
    pub content_sha256: Option<String>,
    /// The copy the backup is: 32 lower-case hex digits drawn at random when
    /// the copy is made, kept wherever it goes and given to no other
    /// (L-9.6-11).
    pub copy: Option<String>,
    /// The `copy` of each copy it was made from, the newest first. After a
    /// copy is written into a console, the next one made of that save names it
    /// (L-9.6-14). The 8 newest are kept (`e2e::seal_block`).
    pub copy_parents: Option<Vec<String>>,
}

/// One file of a save, for [`content_sha256`]: a caller hashes a large file as
/// it reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveFile {
    /// Its path from the save's root, names joined by `/`.
    pub path: String,
    /// Its size in bytes.
    pub size: u64,
    /// Its SHA-256.
    pub sha256: [u8; 32],
}

/// The digest of what a save holds, the same on any console whatever the zip
/// or the encryption: lower-case hex. The files come in any order; folders
/// count for nothing.
#[must_use]
pub fn content_sha256(files: impl IntoIterator<Item = SaveFile>) -> String {
    let mut files: Vec<SaveFile> = files.into_iter().collect();
    // A `String` orders by its UTF-8 bytes.
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut hash = Sha256::new();
    for file in files {
        hash.update(file.path.as_bytes());
        hash.update([0]);
        hash.update(file.size.to_string().as_bytes());
        hash.update([0]);
        hash.update(file.sha256);
    }
    to_hex(&hash.finalize())
}

/// A new person's id: 32 lower-case hex digits from `entropy`, which must be a
/// secure random source, never an account or hardware identifier (L-9.6-6).
#[must_use]
pub fn new_person_id(entropy: &dyn Entropy) -> String {
    let mut raw = [0u8; 16];
    entropy.fill(&mut raw);
    to_hex(&raw)
}

/// What a client concludes of a console's save (SPEC.md § 9.6). It writes
/// nothing into a console unless its user asks (L-9.6-8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conclusion {
    /// The only head is the base: there is nothing newer.
    Same(String),
    /// The only head was made from the base: the newer backup's `save_id`,
    /// which the client may offer.
    Newer(String),
    /// It cannot know which the person wants: the heads, newest first, to show
    /// (L-9.6-9). The backup sent after the choice names them in `parents`,
    /// [`PARENTS_MAX`] at most, the newest first (L-9.6-10).
    Ask(Vec<String>),
}

/// What to conclude of one person's, kind's and slot's backups of a title,
/// `entries` newest first as a server lists them, given the `base` of the
/// console's save: the backup last sent from it or written into it. Every
/// backup that no other names is a head, one without `parents` too.
#[must_use]
pub fn conclude(entries: &[Save], base: Option<&str>) -> Conclusion {
    let by_id: HashMap<&str, &Save> = entries.iter().map(|e| (e.save_id.as_str(), e)).collect();
    let named: HashSet<&str> = entries
        .iter()
        .flat_map(|e| e.parents.iter().flatten().map(String::as_str))
        .collect();
    let heads: Vec<&str> = entries
        .iter()
        .map(|e| e.save_id.as_str())
        .filter(|id| !named.contains(id))
        .collect();
    if let ([head], Some(base)) = (heads.as_slice(), base) {
        if *head == base {
            return Conclusion::Same(base.to_owned());
        }
        let mut seen = HashSet::new();
        let mut todo = vec![*head];
        while let Some(id) = todo.pop() {
            let parents = by_id.get(id).and_then(|e| e.parents.as_deref());
            for parent in parents.unwrap_or_default() {
                if parent == base {
                    return Conclusion::Newer((*head).to_owned());
                }
                if seen.insert(parent.as_str()) {
                    todo.push(parent);
                }
            }
        }
    }
    Conclusion::Ask(heads.into_iter().map(str::to_owned).collect())
}
