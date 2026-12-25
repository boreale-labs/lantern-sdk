//! What is being done with what the accounts have, so that what a deleted account leaves is erased
//! after it.
//!
//! A request reads its token, then writes. An account deleted in between would leave what the
//! request writes to whoever is given its name next (L-5.7-7). So the account goes first, which no
//! request that starts later passes; then [`Underway::settle`] waits for those that had started,
//! and only then is what is kept of it erased.

use std::collections::BTreeSet;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

#[derive(Default)]
pub(super) struct Underway {
    open: Mutex<Open>,
    changed: Condvar,
}

#[derive(Default)]
struct Open {
    next: u64,
    numbers: BTreeSet<u64>,
}

/// Something that reads whether an account is there, then writes for it, until it is dropped.
/// Nothing holds it back.
pub(super) struct Work<'a> {
    of: &'a Underway,
    number: u64,
}

impl Underway {
    fn lock(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn begin(&self) -> Work<'_> {
        let mut open = self.lock();
        let number = open.next;
        open.next += 1;
        open.numbers.insert(number);
        Work { of: self, number }
    }

    /// Returns once all the work open now has ended; what starts meanwhile is let be.
    pub(super) fn settle(&self) {
        let open = self.lock();
        let end = open.next;
        let waited = self
            .changed
            .wait_while(open, |open| open.numbers.range(..end).next().is_some());
        drop(waited.unwrap_or_else(PoisonError::into_inner));
    }
}

impl Drop for Work<'_> {
    fn drop(&mut self) {
        self.of.lock().numbers.remove(&self.number);
        self.of.changed.notify_all();
    }
}
