//! Trusting a peer's connection (SPEC.md § 19.6): a peer's certificate is its
//! own, so a client pins it per peer `uid` as it pins its server's (§ 5.3), and
//! asks its user when it cannot. Test vectors: `vectors/peer-pinning.json`.
//!
//! What a peer serves stays checked by its hash (§ 19.1); this protects the
//! grant a client sends, and who reads it. The client decides before it sends
//! a peer anything but the TLS handshake (L-19.6-1), and never chooses for its
//! user (L-19.6-5): with no [`PeerAsker`], it refuses.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use crate::peers::Peer;
use crate::spki::short;

/// What a client keeps of a peer its user let it use (SPEC.md § 19.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerPin {
    /// HTTPS, with the fingerprint (`spki`, lower-case hex) of its certificate.
    Tls(String),
    /// Plain HTTP.
    Plain,
}

/// The state a peer is put in (SPEC.md § 19.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerState {
    /// A pin exists and matches: the client goes on.
    Known,
    /// No pin (or a plain one); the peer speaks HTTPS and its certificate is
    /// the one it announces: the client pins it and goes on.
    FirstSight,
    /// No pin (or a plain one); the peer speaks HTTPS and announces nothing,
    /// or its certificate is not the one it announces: the client asks.
    Unpinnable,
    /// A `tls` pin exists and the certificate, or the announcement, is
    /// another: the client asks.
    Changed,
    /// A `tls` pin exists and the peer now answers plain HTTP: the client asks.
    Downgraded,
    /// No pin and the peer speaks plain HTTP: the client asks.
    Unprotected,
}

impl PeerState {
    /// Whether the client must ask its user.
    #[must_use]
    pub fn asks(self) -> bool {
        !matches!(self, Self::Known | Self::FirstSight)
    }

    /// What is wrong, in words a user reads (L-19.6-3); empty for a state
    /// that does not ask.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Known | Self::FirstSight => "",
            Self::Unpinnable => {
                "This peer shows no fingerprint for its certificate, or its certificate is not the one it announces, so it cannot be recognised later."
            }
            Self::Changed => {
                "This peer's certificate, or the fingerprint it announces, is not the one kept when it was last used. It may be another device pretending to be it."
            }
            Self::Downgraded => {
                "This peer was used over an encrypted connection and now answers without encryption."
            }
            Self::Unprotected => {
                "This peer does not encrypt: the permission to read the file and the file itself cross the network in the clear, to anyone who listens."
            }
        }
    }
}

/// What a user may choose when a peer asks (L-19.6-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum PeerChoice {
    /// This transfer only; nothing is kept.
    TrustOnce,
    /// Keep what the peer shows now (`tls` with the fingerprint it presents,
    /// or `plain`), in place of any former pin, for this peer from now on.
    Pin,
    /// The file comes from its server or another source (SPEC.md § 19.1).
    /// The default.
    #[default]
    Refuse,
}

/// The three choices, the default (refuse) last.
pub const PEER_CHOICES: [PeerChoice; 3] =
    [PeerChoice::TrustOnce, PeerChoice::Pin, PeerChoice::Refuse];

/// The two choices for a peer with no `uid`, which has no pin to keep
/// (L-19.6-10): the default (refuse) last.
pub const PEER_CHOICES_UNIDENTIFIED: [PeerChoice; 2] = [PeerChoice::TrustOnce, PeerChoice::Refuse];

/// The state of a peer with no `uid` (SPEC.md § 19.5, L-19.6-10, vectors
/// `peer-pinning`, `no_uid`): it has no pin whatever a table says, and it always
/// asks: [`PeerState::Unpinnable`] when it speaks HTTPS,
/// [`PeerState::Unprotected`] when it speaks plain HTTP. Its choices are
/// [`PEER_CHOICES_UNIDENTIFIED`].
#[must_use]
pub fn peer_state_unidentified(tls: bool) -> PeerState {
    if tls {
        PeerState::Unpinnable
    } else {
        PeerState::Unprotected
    }
}

/// The state of a peer (SPEC.md § 19.6, vectors `peer-pinning`): `pin` is what
/// the client keeps for its `uid`, `tls` whether it answers HTTPS, `announced`
/// the `spki` of its reply (a reply with none does not change a pin), and
/// `presented` the fingerprint of the certificate of the connection, computed
/// as § 5.3 says. Fingerprints are compared without regard to case.
#[must_use]
pub fn peer_state(
    pin: Option<&PeerPin>,
    tls: bool,
    announced: Option<&str>,
    presented: Option<&str>,
) -> PeerState {
    let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    if !tls {
        return match pin {
            Some(PeerPin::Plain) => PeerState::Known,
            Some(PeerPin::Tls(_)) => PeerState::Downgraded,
            None => PeerState::Unprotected,
        };
    }
    match pin {
        Some(PeerPin::Tls(pinned)) => match presented {
            Some(seen) if same(seen, pinned) && announced.is_none_or(|a| same(a, pinned)) => {
                PeerState::Known
            }
            _ => PeerState::Changed,
        },
        Some(PeerPin::Plain) | None => match (announced, presented) {
            (Some(a), Some(seen)) if same(a, seen) => PeerState::FirstSight,
            _ => PeerState::Unpinnable,
        },
    }
}

/// What the client keeps per console profile (L-19.6-6): the pins by peer
/// `uid`. A pin belongs to a peer, not to an address, and never serves another
/// `uid`. A user sees them and forgets one (L-19.6-7), which puts the peer
/// back in first sight or unprotected.
pub trait PeerPins: Send + Sync {
    /// The pin kept for `uid`.
    fn get(&self, uid: &str) -> Option<PeerPin>;
    /// Keeps `pin` for `uid`, in place of any former one.
    fn set(&self, uid: &str, pin: PeerPin);
    /// Forgets the pin of `uid`.
    fn forget(&self, uid: &str);
    /// The pins kept, by `uid`.
    fn list(&self) -> Vec<(String, PeerPin)>;
}

/// Pins kept in memory: for a test, or a client that saves [`list`](PeerPins::list) itself.
#[derive(Debug, Default)]
pub struct MemoryPeerPins(Mutex<HashMap<String, PeerPin>>);

impl MemoryPeerPins {
    /// No pin.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl PeerPins for MemoryPeerPins {
    fn get(&self, uid: &str) -> Option<PeerPin> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .cloned()
    }
    fn set(&self, uid: &str, pin: PeerPin) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(uid.to_owned(), pin);
    }
    fn forget(&self, uid: &str) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(uid);
    }
    fn list(&self) -> Vec<(String, PeerPin)> {
        let mut all: Vec<_> = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(uid, pin)| (uid.clone(), pin.clone()))
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all
    }
}

/// What a user is asked when a peer is in a state that asks (L-19.6-3).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PeerQuestion {
    /// The peer's `name`.
    pub name: String,
    /// The peer's `uid`; `None` when it has none (SPEC.md § 19.5): only
    /// [`PEER_CHOICES_UNIDENTIFIED`] are offered then.
    pub uid: Option<String>,
    /// The state, which is not [`PeerState::Known`] or [`PeerState::FirstSight`].
    pub state: PeerState,
    /// What is wrong, in words ([`PeerState::reason`]).
    pub reason: &'static str,
    /// The fingerprint the connection presents; none for plain HTTP.
    pub presented: Option<String>,
    /// Its short form for people (`3F9A 1C07 B2E4 55D0`, SPEC.md § 5.3), to
    /// compare with the one the peer shows where its user turns sharing on.
    pub short: Option<String>,
}

/// Asks the user of a client. A client that has no one to ask (a transfer in
/// the background) gives none: it refuses.
pub trait PeerAsker: Send + Sync {
    /// The user's choice; [`PeerChoice::default`] (refuse) when they gave none.
    fn ask(&self, question: &PeerQuestion) -> PeerChoice;
}

/// What a client does with a peer's connection, once it knows the key the
/// connection presents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PeerDecision {
    /// Goes on, over this key (`None`: plain HTTP).
    Use(Option<String>),
    /// Passes the peer by.
    Skip,
}

/// Decides, and keeps a pin when the rules say so (first sight, or the user's
/// choice to pin). A peer with no `uid` has no pin to look up or keep
/// (L-19.5-6): it is Unpinnable or Unprotected, and the user is offered "trust
/// once" and "refuse" only (L-19.6-10); a "pin" answer is a refusal.
pub(crate) fn decide_peer(
    peer: &Peer,
    presented: Option<&str>,
    pins: &dyn PeerPins,
    asker: Option<&dyn PeerAsker>,
) -> PeerDecision {
    let presented = presented.map(str::to_ascii_lowercase);
    let state = match &peer.uid {
        None => peer_state_unidentified(peer.tls),
        Some(uid) => peer_state(
            pins.get(uid).as_ref(),
            peer.tls,
            peer.spki.as_deref(),
            presented.as_deref(),
        ),
    };
    let keep = |pin: PeerPin| {
        if let Some(uid) = &peer.uid {
            pins.set(uid, pin);
        }
    };
    let pin_now = || match &presented {
        Some(key) if peer.tls => PeerPin::Tls(key.clone()),
        _ => PeerPin::Plain,
    };
    match state {
        PeerState::Known => PeerDecision::Use(presented),
        PeerState::FirstSight => {
            keep(pin_now());
            PeerDecision::Use(presented)
        }
        PeerState::Unpinnable
        | PeerState::Changed
        | PeerState::Downgraded
        | PeerState::Unprotected => {
            // A peer that speaks HTTPS and shows no key cannot be used: there
            // is nothing to hold the connection to.
            if peer.tls && presented.is_none() {
                return PeerDecision::Skip;
            }
            let question = PeerQuestion {
                name: peer.name.clone(),
                uid: peer.uid.clone(),
                state,
                reason: state.reason(),
                short: presented.as_deref().and_then(short),
                presented: presented.clone(),
            };
            match asker.map(|a| a.ask(&question)).unwrap_or_default() {
                PeerChoice::TrustOnce => PeerDecision::Use(presented),
                PeerChoice::Pin if peer.uid.is_some() => {
                    keep(pin_now());
                    PeerDecision::Use(presented)
                }
                _ => PeerDecision::Skip,
            }
        }
    }
}
