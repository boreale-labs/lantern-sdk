//! Where a server keeps its events (SPEC.md § 18): an [`EventStore`], and one
//! in memory.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{Map, Value};

use super::auth::StoreError;
use super::events::LibraryChange;
use crate::client::Entropy;

/// An event as a server keeps it (SPEC.md § 18): what happened, and who may be told of it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct StoredEvent {
    /// Its number, one more for each: the store gives it.
    pub seq: u64,
    /// Its id on a stream, a token of `changes` made from its number (L-18.1-1).
    pub id: String,
    /// Its type: `library`, `request`, `save`…
    pub event: String,
    /// Its data. The `unread` and the `unread_quiet` of a `message` hold each account's own
    /// count, by the account's name, and each is told its own alone.
    pub data: Map<String, Value>,
    /// The scope it asks for.
    pub scope: Option<String>,
    /// The account it is about.
    pub user: Option<String>,
    /// The platform it is about.
    pub platform: Option<String>,
    /// The title it is about.
    pub title_id: Option<String>,
    /// What changed in the library, for the event `library`.
    pub changes: Vec<LibraryChange>,
}

impl StoredEvent {
    /// An event of a type, with its data: for an [`EventStore`] of the application's own to
    /// build again what it kept, its other fields then set one by one. All of them count: a
    /// `user` left out tells every account.
    #[must_use]
    pub fn new(event: &str, data: Map<String, Value>) -> Self {
        Self {
            seq: 0,
            id: String::new(),
            event: event.to_owned(),
            data,
            scope: None,
            user: None,
            platform: None,
            title_id: None,
            changes: Vec::new(),
        }
    }

    /// The account it is about, its platform and its title.
    pub(super) fn about(
        mut self,
        user: Option<&str>,
        platform: Option<&str>,
        title_id: Option<&str>,
    ) -> Self {
        self.user = user.map(str::to_owned);
        self.platform = platform.map(str::to_owned);
        self.title_id = title_id.map(str::to_owned);
        self
    }

    /// Takes away what an event told to several accounts says of `user`, and says whether it
    /// said anything: for [`EventStore::forget`].
    pub fn forget(&mut self, user: &str) -> bool {
        if self.event != "message" {
            return false;
        }
        let mut held = false;
        for count in ["unread", "unread_quiet"] {
            if let Some(counts) = self.data.get_mut(count).and_then(Value::as_object_mut) {
                held |= counts.remove(user).is_some();
            }
        }
        held
    }
}

/// Where a server keeps its events ([`EventOptions::store`](super::EventOptions::store)).
/// [`MemoryEvents`] holds them in memory; `SqliteEvents` (feature `sqlite`) in a file.
pub trait EventStore: Send + Sync {
    /// The name of this sequence of events, which never changes: an id given in another one
    /// is too old.
    fn epoch(&self) -> String;

    /// The number of the last event, 0 before the first, and the one up to which they were
    /// dropped.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn state(&self) -> Result<(u64, u64), StoreError>;

    /// Keeps an event under the next number, with the id that `id` makes of it, and drops all
    /// but the last `keep`.
    ///
    /// # Errors
    ///
    /// When the store fails: the server keeps the event in memory and gives it again later.
    fn add(
        &self,
        event: StoredEvent,
        keep: usize,
        id: &dyn Fn(u64) -> String,
    ) -> Result<(), StoreError>;

    /// The events after the number `seq`, the oldest first; `None` when some of them were
    /// dropped.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn after(&self, seq: u64) -> Result<Option<Vec<Arc<StoredEvent>>>, StoreError>;

    /// Erases what is kept about an account that is deleted (SPEC.md § 5.7, L-5.7-7): its
    /// events, and what the others say of it ([`StoredEvent::forget`]). No number changes, and
    /// none is given again.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn forget(&self, user: &str) -> Result<(), StoreError>;

    /// Whether other processes may write to it: a stream that waits then looks at it every
    /// [`EventOptions::poll`](super::EventOptions::poll). It may, unless told otherwise.
    fn shared(&self) -> bool {
        true
    }
}

/// An [`EventStore`] in memory, which a server uses by default: an id does not outlive it.
#[derive(Debug)]
pub struct MemoryEvents {
    epoch: String,
    state: Mutex<Kept>,
}

#[derive(Debug, Default)]
struct Kept {
    seq: u64,
    floor: u64,
    events: VecDeque<Arc<StoredEvent>>,
}

impl MemoryEvents {
    /// No event yet, under an epoch drawn from `entropy`.
    #[must_use]
    pub fn new(entropy: &dyn Entropy) -> Self {
        let mut raw = [0u8; 4];
        entropy.fill(&mut raw);
        Self::of(crate::bytes::to_hex(&raw))
    }

    pub(super) fn of(epoch: String) -> Self {
        Self {
            epoch,
            state: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Kept> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl EventStore for MemoryEvents {
    fn epoch(&self) -> String {
        self.epoch.clone()
    }

    fn state(&self) -> Result<(u64, u64), StoreError> {
        let kept = self.lock();
        Ok((kept.seq, kept.floor))
    }

    fn add(
        &self,
        mut event: StoredEvent,
        keep: usize,
        id: &dyn Fn(u64) -> String,
    ) -> Result<(), StoreError> {
        let mut kept = self.lock();
        kept.seq += 1;
        event.seq = kept.seq;
        event.id = id(kept.seq);
        kept.events.push_back(Arc::new(event));
        kept.floor = kept.floor.max(kept.seq.saturating_sub(keep as u64));
        while kept.events.front().is_some_and(|e| e.seq <= kept.floor) {
            kept.events.pop_front();
        }
        Ok(())
    }

    fn after(&self, seq: u64) -> Result<Option<Vec<Arc<StoredEvent>>>, StoreError> {
        let kept = self.lock();
        if seq < kept.floor {
            return Ok(None);
        }
        let from = kept.events.partition_point(|e| e.seq <= seq);
        Ok(Some(kept.events.iter().skip(from).cloned().collect()))
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.lock().events.retain_mut(|event| {
            let mut left = StoredEvent::clone(event);
            if left.forget(user) {
                *event = Arc::new(left);
            }
            event.user.as_deref() != Some(user)
        });
        Ok(())
    }

    fn shared(&self) -> bool {
        false
    }
}
