//! Where a [`MemoryLibrary`](super::MemoryLibrary) records its changes
//! (SPEC.md § 6.4, § 7.3): a [`ChangeLog`], and one in memory.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::auth::StoreError;
use super::library::random_id;
use crate::client::Entropy;

/// What a change is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeKind {
    /// An app was added.
    Added,
    /// An app was removed.
    Removed,
    /// A title was added, changed or removed.
    Title,
}

/// A change of a library, as its journal records it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoggedChange {
    /// What it is.
    pub kind: ChangeKind,
    /// The app's id, or the title's `platform/title_id`.
    pub key: String,
    /// The platform's name.
    pub platform: String,
}

impl LoggedChange {
    /// A change of the app `key`, or of the title `platform/title_id`.
    #[must_use]
    pub fn new(kind: ChangeKind, key: &str, platform: &str) -> Self {
        Self {
            kind,
            key: key.to_owned(),
            platform: platform.to_owned(),
        }
    }
}

/// Where a [`MemoryLibrary`](super::MemoryLibrary) records its changes
/// ([`MemoryLibrary::with_change_log`](super::MemoryLibrary::with_change_log)).
/// [`MemoryJournal`] holds them in memory; `SqliteJournal` (feature `sqlite`) in a file.
pub trait ChangeLog: Send + Sync {
    /// The name of this sequence of changes, which never changes: a position of another one is
    /// too old.
    fn epoch(&self) -> String;

    /// The position of the last change, 0 before the first, and the oldest one the journal
    /// still answers from.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn state(&self) -> Result<(u64, u64), StoreError>;

    /// Records a change, and gives its position.
    ///
    /// # Errors
    ///
    /// When the store fails: the library keeps the change in memory and gives it again later.
    fn record(&self, change: &LoggedChange) -> Result<u64, StoreError>;

    /// The changes of these kinds after a position, of `platform` or of every one, the oldest
    /// first.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn since(
        &self,
        after: u64,
        kinds: &[ChangeKind],
        platform: Option<&str>,
    ) -> Result<Vec<LoggedChange>, StoreError>;
}

/// How many changes a journal keeps.
pub(super) const JOURNAL_KEPT: usize = 10_000;

/// A [`ChangeLog`] in memory, which a library uses by default: it keeps the last 10,000
/// changes, and a client's `since` does not outlive it.
#[derive(Debug)]
pub struct MemoryJournal {
    epoch: String,
    state: Mutex<Kept>,
}

#[derive(Debug, Default)]
struct Kept {
    last: u64,
    changes: VecDeque<LoggedChange>,
}

impl Kept {
    /// The position of the change before the first one kept.
    fn floor(&self) -> u64 {
        self.last - self.changes.len() as u64
    }
}

impl MemoryJournal {
    /// No change yet, under an epoch drawn from `entropy`.
    #[must_use]
    pub fn new(entropy: &dyn Entropy) -> Self {
        Self {
            epoch: random_id(entropy, "", 4),
            state: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Kept> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ChangeLog for MemoryJournal {
    fn epoch(&self) -> String {
        self.epoch.clone()
    }

    fn state(&self) -> Result<(u64, u64), StoreError> {
        let kept = self.lock();
        Ok((kept.last, kept.floor()))
    }

    fn record(&self, change: &LoggedChange) -> Result<u64, StoreError> {
        let mut kept = self.lock();
        kept.last += 1;
        kept.changes.push_back(change.clone());
        if kept.changes.len() > JOURNAL_KEPT {
            kept.changes.pop_front();
        }
        Ok(kept.last)
    }

    fn since(
        &self,
        after: u64,
        kinds: &[ChangeKind],
        platform: Option<&str>,
    ) -> Result<Vec<LoggedChange>, StoreError> {
        let kept = self.lock();
        let from = usize::try_from(after.saturating_sub(kept.floor())).unwrap_or(usize::MAX);
        Ok(kept
            .changes
            .iter()
            .skip(from)
            .filter(|c| kinds.contains(&c.kind) && platform.is_none_or(|p| c.platform == p))
            .cloned()
            .collect())
    }
}
