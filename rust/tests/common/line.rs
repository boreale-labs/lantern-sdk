#![allow(dead_code, clippy::unwrap_used)]

//! A line for files in memory: what an application writes behind
//! `Options::queue`, after the reference server's (`spec/server/line.py`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use lantern_protocol::generated::models::QueuePlace;
use lantern_protocol::line::{FREE, FULL, TURN, WAITING};
use lantern_protocol::server::{FileLine, LineCaller, LineFile, Server, StoreError};

/// A turn when others wait, a turn nobody uses, a turn that waits for its device, a place kept.
const TURN_LASTS: i64 = 1200;
const IDLE: i64 = 15;
const HOLD: u32 = 60;
const KEEP: i64 = 900;

struct Place {
    account: String,
    /// The order of arrival.
    number: u64,
    heard: i64,
    priority: bool,
    /// Until when a turn waits for it.
    held: Option<i64>,
}

struct Slot {
    began: i64,
    used: i64,
    open: bool,
}

#[derive(Default)]
struct State {
    count: u64,
    places: BTreeMap<String, Place>,
    turns: BTreeMap<String, Slot>,
    spent: BTreeMap<String, i64>,
    asked: Vec<(String, LineFile)>,
}

/// A line of so many turns, whose accounts have so many passes each.
pub struct Line {
    slots: usize,
    passes: i64,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
    state: Mutex<State>,
    server: Mutex<Weak<Server>>,
}

impl State {
    /// Those that wait, the first to be served first.
    fn order(&self, now: i64) -> Vec<String> {
        let mut keys: Vec<_> = (self.places.iter())
            .filter(|(_, p)| p.held.is_none_or(|held| held < now))
            .map(|(key, p)| (!p.priority, p.number, key.clone()))
            .collect();
        keys.sort();
        keys.into_iter().map(|(_, _, key)| key).collect()
    }

    fn has(&self, key: &str, now: i64) -> bool {
        let held = self.places.get(key).and_then(|p| p.held);
        held.is_some_and(|held| held >= now)
    }

    fn room(&self, slots: usize, now: i64) -> bool {
        let held = self.places.len() - self.order(now).len();
        self.turns.len() + held < slots
    }
}

impl Line {
    pub fn new(slots: usize, passes: i64, now: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Self {
            slots,
            passes,
            now,
            state: Mutex::default(),
            server: Mutex::default(),
        }
    }

    /// With room for everyone: nobody waits.
    pub fn wide() -> Self {
        let now = || {
            let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            i64::try_from(since.as_secs()).unwrap()
        };
        Self::new(1000, 0, Arc::new(now))
    }

    /// Whom the turns are told to.
    pub fn joins(&self, server: &Arc<Server>) {
        *self.server.lock().unwrap() = Arc::downgrade(server);
    }

    /// Somebody else takes a turn.
    pub fn hold(&self) {
        let now = (self.now)();
        let slot = Slot {
            began: now,
            used: now,
            open: true,
        };
        let mut state = self.state.lock().unwrap();
        state.turns.insert("somebody".to_owned(), slot);
    }

    /// They give it back.
    pub fn free(&self) {
        let mut state = self.state.lock().unwrap();
        state.turns.remove("somebody");
        self.settle(&mut state, "");
    }

    /// What the devices asked.
    pub fn asked(&self) -> Vec<(String, LineFile)> {
        self.state.lock().unwrap().asked.clone()
    }

    /// How many devices have a place.
    pub fn places(&self) -> usize {
        self.state.lock().unwrap().places.len()
    }

    /// Ends the turns and the places that are over, and gives what is free to the
    /// next ones; `asking` is not told.
    fn settle(&self, state: &mut State, asking: &str) {
        let now = (self.now)();
        let others = !state.places.is_empty();
        state.turns.retain(|_, turn| {
            (turn.open || now - turn.used <= IDLE) && !(others && now - turn.began > TURN_LASTS)
        });
        state.places.retain(|_, p| now - p.heard <= KEEP);
        for key in state.order(now) {
            if !state.room(self.slots, now) {
                break;
            }
            if let Some(place) = state.places.get_mut(&key) {
                place.held = Some(now + i64::from(HOLD));
            }
            if key != asking
                && let Some(server) = self.server.lock().unwrap().upgrade()
            {
                server.turn_came(&key, HOLD).unwrap();
            }
        }
    }

    fn said(&self, state: &State, caller: &LineCaller) -> QueuePlace {
        let now = (self.now)();
        let count = |n: usize| i64::try_from(n + 1).ok();
        let mut out = QueuePlace::default();
        out.state = TURN.into();
        if let Some(account) = caller.account.as_ref().filter(|_| self.passes > 0) {
            out.passes = Some(self.passes - state.spent.get(account).copied().unwrap_or(0));
        }
        let waiting = state.order(now);
        if state.turns.contains_key(&caller.key) || state.has(&caller.key, now) {
        } else if let Some(place) = state.places.get(&caller.key) {
            out.state = WAITING.into();
            let at = waiting.iter().position(|key| *key == caller.key);
            out.position = at.and_then(count);
            (out.retry, out.keep) = (Some(10), Some(KEEP));
            out.priority = Some(place.priority);
        } else if state.room(self.slots, now) {
            out.state = FREE.into();
        } else {
            out.state = FULL.into();
            out.position = count(waiting.len());
        }
        out
    }
}

impl FileLine for Line {
    fn place(
        &self,
        caller: &LineCaller,
        file: &LineFile,
    ) -> Result<Option<QueuePlace>, StoreError> {
        let (key, now) = (&caller.key, (self.now)());
        let state = &mut *self.state.lock().unwrap();
        state.asked.push((key.clone(), file.clone()));
        if !state.turns.contains_key(key) {
            state.count += 1;
            let number = state.count;
            let place = state.places.entry(key.clone()).or_insert_with(|| Place {
                account: caller.account.clone().unwrap_or_default(),
                number,
                heard: now,
                priority: false,
                held: None,
            });
            place.heard = now;
        }
        self.settle(state, key);
        if state.has(key, now) {
            state.places.remove(key);
            let slot = Slot {
                began: now,
                used: now,
                open: false, // a real one waits for the answer's end
            };
            state.turns.insert(key.clone(), slot);
        }
        if let Some(turn) = state.turns.get_mut(key) {
            turn.used = now;
            return Ok(None);
        }
        Ok(Some(self.said(state, caller)))
    }

    fn look(&self, caller: &LineCaller) -> Result<QueuePlace, StoreError> {
        let state = &mut *self.state.lock().unwrap();
        if let Some(place) = state.places.get_mut(&caller.key) {
            place.heard = (self.now)();
        }
        self.settle(state, &caller.key);
        Ok(self.said(state, caller))
    }

    fn leave(&self, caller: &LineCaller) -> Result<(), StoreError> {
        let state = &mut *self.state.lock().unwrap();
        state.places.remove(&caller.key);
        state.turns.remove(&caller.key);
        self.settle(state, "");
        Ok(())
    }

    fn use_pass(&self, caller: &LineCaller) -> Result<Option<QueuePlace>, StoreError> {
        let state = &mut *self.state.lock().unwrap();
        if state.has(&caller.key, (self.now)()) {
            return Ok(None);
        }
        let Some(place) = state.places.get_mut(&caller.key) else {
            return Ok(None);
        };
        if !place.priority {
            let spent = state.spent.entry(place.account.clone()).or_default();
            if *spent >= self.passes {
                return Ok(None);
            }
            *spent += 1;
            place.priority = true;
        }
        self.settle(state, &caller.key);
        Ok(Some(self.said(state, caller)))
    }
}
