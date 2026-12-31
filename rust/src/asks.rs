//! What a server asks for (SPEC.md § 5.10), and where a pairing stands
//! (§ 5.2), on the client's side.
//!
//! A server's owner may **propose** a choice of telemetry, a section or a use,
//! or **require** it: the handshake says so to every caller in `asks`, before
//! any token. A client then asks its user before it asks for a code:
//!
//! ```
//! use lantern_protocol::asks::{Why, pairing_plan};
//! use serde_json::json;
//!
//! // `asks` as the handshake gave it: `pairing_plan_of(&hello, …)` reads it there.
//! let asks = json!({"telemetry": {
//!     "sections": ["system", "play"], "uses": ["view", "history"],
//!     "required": ["system", "view"], "proposed": ["play"], "history_days": 365,
//! }});
//! let reads = ["system", "play"];
//! let plan = pairing_plan(Some(&asks), &reads, None::<&[&str]>);
//! assert_ne!(plan.why, Some(Why::Older)); // or: say that the app is older than what this server asks
//! let screen = plan.screen.expect("the server requires something: the screen first");
//! assert_eq!(screen.required, ["system", "view"]);
//! // What its user accepted on that screen; nothing when they refused.
//! let plan = pairing_plan(Some(&asks), &reads, Some(&["system", "view", "play"]));
//! assert!(plan.pair);
//! assert_eq!(plan.agreed.as_deref(), Some(&["system".to_owned(), "view".to_owned()][..]));
//! // client.pair_agreed("Lea's Switch", &["library"], key, None, None, &agreed)
//! ```
//!
//! A server may also require a **service** (§ 5.12), `app_backups` or
//! `saves`: [`services_plan`] says what to ask first, of the services the app
//! offers, and `agreed_services` is what goes with the pairing:
//!
//! ```
//! use lantern_protocol::asks::services_plan;
//! use serde_json::json;
//!
//! let asks = json!({"services": {"required": ["saves"], "proposed": []}});
//! let offers = ["app_backups", "saves"];
//! let plan = services_plan(Some(&asks), &offers, None::<&[&str]>);
//! assert!(plan.screen.is_some() && !plan.pair); // the screen first
//! let plan = services_plan(Some(&asks), &offers, Some(&["saves"]));
//! assert_eq!(plan.agreed_services.as_deref(), Some(&["saves".to_owned()][..]));
//! // client.pair_agreed_services("Lea's Switch", &["saves"], key, None, None, &agreed, &services)
//! ```
//!
//! While the code is shown, [`Pairing::progress`](crate::pairing::Pairing::progress)
//! says the state in words and the seconds left ([`pairing_state`] is the rule
//! behind it).

use serde_json::{Map, Value, json};

use crate::generated::models::{Asks, Handshake};
use crate::telemetry::{SECTIONS, USES};

/// The services of SPEC.md § 5.12 that this version knows.
pub const SERVICES: [&str; 5] = ["app_backups", "saves", "telemetry", "messages", "groups"];

/// Those that may be required: telemetry says its own in `asks.telemetry`,
/// messages admit no level, and `groups` is at most proposed.
pub const SERVICES_REQUIRABLE: [&str; 2] = ["app_backups", "saves"];

/// The longest life of a code, in seconds (SPEC.md § 5.2): an `expires` beyond
/// it is not read.
pub const CODE_LIFE: i64 = 600;

/// The states a client shows while a device pairs: the first two while it
/// waits, the others once it is over.
pub const PAIRING_STATES: [&str; 6] = ["waiting", "seen", "paired", "refused", "expired", "ended"];

/// What a client reads of `asks`: the choices of telemetry that the server
/// requires and those it proposes, among the ones this version knows, and
/// `older`: whether it requires one that this version does not know, in
/// telemetry or in a member that came later (L-5.10-71).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AsksRead {
    /// The choices the server requires, in the specification's order.
    pub required: Vec<String>,
    /// Those it proposes, and does not require.
    pub proposed: Vec<String>,
    /// Whether it requires a choice that this version does not know.
    pub older: bool,
}

fn strings(value: Option<&Value>) -> Vec<&str> {
    value
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn known() -> impl Iterator<Item = &'static str> {
    SECTIONS.iter().chain(USES.iter()).copied()
}

fn owned(words: impl Iterator<Item = &'static str>) -> Vec<String> {
    words.map(str::to_owned).collect()
}

/// `asks` as a client reads it, from the handshake's or from a problem's
/// ([`ProblemError::asks`](crate::problem::ProblemError::asks)), as JSON;
/// nothing is asked where it is `None`. What is not known and not required is
/// skipped; what is not a list requires nothing.
#[must_use]
pub fn read_asks(asks: Option<&Value>) -> AsksRead {
    let mut read = AsksRead::default();
    let Some(members) = asks.and_then(Value::as_object) else {
        return read;
    };
    for (member, said) in members {
        if member == "services" {
            continue; // read by `services_plan` (§ 5.12)
        }
        let wanted = said.get("required");
        let Some(said) = said.as_object().filter(|_| member == "telemetry") else {
            // A member of a later version: it counts only by what it requires.
            read.older |= wanted
                .and_then(Value::as_array)
                .is_some_and(|w| !w.is_empty());
            continue;
        };
        let needed = strings(wanted);
        let offered_too = strings(said.get("proposed"));
        let mut offered = strings(said.get("sections"));
        offered.extend(strings(said.get("uses")));
        read.older |= needed.iter().any(|c| !known().any(|k| k == *c));
        let on = |c: &&str| offered.contains(c);
        read.required = owned(known().filter(on).filter(|c| needed.contains(c)));
        read.proposed = owned(
            known()
                .filter(on)
                .filter(|c| offered_too.contains(c) && !needed.contains(c)),
        );
    }
    read
}

/// [`read_asks`] of the document as the library read it.
#[must_use]
pub fn read_asks_of(asks: Option<&Asks>) -> AsksRead {
    read_asks(asks.map(|a| json!(a)).as_ref())
}

/// What a client asks before the code, where the server requires something
/// (L-5.10-69).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AsksScreen {
    /// The lines it marks and locks, saying that to refuse one is not to use
    /// this server.
    pub required: Vec<String>,
    /// The required sections that this app does not read, which are not asked
    /// and are no refusal.
    pub unread: Vec<String>,
    /// The lines that may start at "Yes", saying that the server proposes them.
    pub proposed: Vec<String>,
    /// The others, which start at "No" as before.
    pub optional: Vec<String>,
    /// With the choice `history` on the screen ([`has_history`](Self::has_history)):
    /// the days it is kept, `None` without a limit, which the screen says.
    pub history_days: Option<i64>,
    /// With `rankings` on the screen: how many accounts a game needs to be in a
    /// list (absent in `asks`, 1: L-5.10-47); `None` without it.
    pub rankings_accounts: Option<i64>,
}

impl AsksScreen {
    fn has(&self, choice: &str) -> bool {
        [&self.required, &self.proposed, &self.optional]
            .iter()
            .any(|lines| lines.iter().any(|c| c == choice))
    }

    /// Whether the choice `history` is on the screen: `history_days` counts
    /// only then.
    #[must_use]
    pub fn has_history(&self) -> bool {
        self.has("history")
    }

    /// As the specification's vectors write it (`vectors/asks.json`).
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("required".to_owned(), json!(self.required));
        out.insert("unread".to_owned(), json!(self.unread));
        out.insert("proposed".to_owned(), json!(self.proposed));
        out.insert("optional".to_owned(), json!(self.optional));
        if self.has_history() {
            out.insert("history_days".to_owned(), json!(self.history_days));
        }
        if let Some(accounts) = self.rankings_accounts {
            out.insert("rankings_accounts".to_owned(), json!(accounts));
        }
        Value::Object(out)
    }
}

/// Why a client asks for no code (L-5.10-70, L-5.10-71).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Why {
    /// The server requires a choice that this version does not know: say that
    /// the app is older than what this server asks.
    Older,
    /// Its user refused a required choice, or was not asked yet: no code is
    /// asked for, and nothing is sent.
    Refused,
}

impl Why {
    /// The word of the specification's vectors: `older` or `refused`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Older => "older",
            Self::Refused => "refused",
        }
    }
}

/// What a client does before it asks for a code (L-5.10-69 to L-5.10-72).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PairingPlan {
    /// What to ask first; `None` where the server requires nothing and the
    /// client asks once paired, as before.
    pub screen: Option<AsksScreen>,
    /// Whether it asks for a code now.
    pub pair: bool,
    /// What it sends with the request
    /// ([`Client::pair_agreed`](crate::client::Client::pair_agreed)); `None`
    /// for nothing.
    pub agreed: Option<Vec<String>>,
    /// Why it never will, when it will not.
    pub why: Option<Why>,
}

/// The plan, from the handshake's `asks` as JSON (`None`: absent), the
/// sections its app reads, and its user's answer on the screen: the choices
/// they accepted, an empty list when they refused, `None` while they have not
/// answered.
///
/// Nothing is agreed to before the act that closes the screen (L-5.10-7), and
/// `agreed` is sent only after it, to a server that requires something
/// (L-5.10-72).
#[must_use]
pub fn pairing_plan<R: AsRef<str>, A: AsRef<str>>(
    asks: Option<&Value>,
    reads: &[R],
    answer: Option<&[A]>,
) -> PairingPlan {
    let said = read_asks(asks);
    if said.older {
        return PairingPlan {
            why: Some(Why::Older),
            ..PairingPlan::default()
        };
    }
    if said.required.is_empty() {
        return PairingPlan {
            pair: true,
            ..PairingPlan::default()
        };
    }
    let telemetry = asks.and_then(|a| a.get("telemetry"));
    let sections = strings(telemetry.and_then(|t| t.get("sections")));
    let uses = strings(telemetry.and_then(|t| t.get("uses")));
    let mine: Vec<&str> = known()
        .filter(|c| {
            (sections.contains(c) && reads.iter().any(|r| r.as_ref() == *c)) || uses.contains(c)
        })
        .collect();
    let among = |some: &[String], mine_too: bool| -> Vec<String> {
        some.iter()
            .filter(|c| mine.contains(&c.as_str()) == mine_too)
            .cloned()
            .collect()
    };
    let needed = among(&said.required, true);
    let days = telemetry
        .and_then(|t| t.get("history_days"))
        .and_then(Value::as_i64);
    let accounts = telemetry
        .and_then(|t| t.get("rankings_accounts"))
        .and_then(Value::as_i64)
        .filter(|n| *n >= 1)
        .unwrap_or(1);
    let screen = AsksScreen {
        unread: among(&said.required, false),
        proposed: among(&said.proposed, true),
        optional: owned(mine.iter().copied().filter(|c| {
            !said.required.iter().any(|r| r == c) && !said.proposed.iter().any(|p| p == c)
        })),
        // `None`: without a limit, which the screen says
        history_days: days.filter(|_| mine.contains(&"history")),
        rankings_accounts: mine.contains(&"rankings").then_some(accounts),
        required: needed.clone(),
    };
    let Some(answer) = answer else {
        return PairingPlan {
            screen: Some(screen),
            ..PairingPlan::default()
        };
    };
    if !needed
        .iter()
        .all(|c| answer.iter().any(|a| a.as_ref() == c))
    {
        return PairingPlan {
            screen: Some(screen),
            why: Some(Why::Refused),
            ..PairingPlan::default()
        };
    }
    PairingPlan {
        screen: Some(screen),
        pair: true,
        agreed: Some(needed),
        why: None,
    }
}

/// [`pairing_plan`] for the handshake a client read, with or without a token.
#[must_use]
pub fn pairing_plan_of<R: AsRef<str>, A: AsRef<str>>(
    hello: &Handshake,
    reads: &[R],
    answer: Option<&[A]>,
) -> PairingPlan {
    pairing_plan(
        hello.asks.as_ref().map(|a| json!(a)).as_ref(),
        reads,
        answer,
    )
}

/// What a client asks before the code, where a service that its app offers is
/// required (L-5.12-6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServicesScreen {
    /// The lines it marks, saying that to refuse one is not to use this server.
    pub required: Vec<String>,
    /// Those that may be shown as made, saying that the server proposes them.
    pub proposed: Vec<String>,
    /// The others.
    pub optional: Vec<String>,
}

impl ServicesScreen {
    /// As the specification's vectors write it (`vectors/asks.json`).
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "required": self.required,
            "proposed": self.proposed,
            "optional": self.optional,
        })
    }
}

/// What a client does of `asks.services` before it asks for a code (L-5.12-6 to
/// L-5.12-8). A client asks for a code when this plan and [`pairing_plan`] both
/// say so.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServicesPlan {
    /// What to ask first; `None` where nothing that its app offers is required.
    pub screen: Option<ServicesScreen>,
    /// Whether it asks for a code now.
    pub pair: bool,
    /// What it sends with the request
    /// ([`Client::pair_agreed_services`](crate::client::Client::pair_agreed_services));
    /// `None` for nothing.
    pub agreed_services: Option<Vec<String>>,
    /// Why it never will: [`Why::Older`] where the server requires a service
    /// that this version does not know, [`Why::Refused`] where its user refused
    /// a required one.
    pub why: Option<Why>,
}

/// The plan, from the handshake's `asks` as JSON (`None`: absent), the services
/// its app offers (those it has and asks the scope of), and its user's answer on
/// the screen: the services they accepted, an empty list when they refused,
/// `None` while they have not answered. A service in `proposed` that this
/// version does not know is skipped; one in `required`, or that admits no
/// requirement, means an app older than the server (L-5.12-7).
///
/// Nothing is sent for `saves` or `app_backups` before an act of its user for
/// this server, proposed or required (L-5.12-3): that is the app's to hold, each
/// service on its own (L-5.12-5).
#[must_use]
pub fn services_plan<O: AsRef<str>, A: AsRef<str>>(
    asks: Option<&Value>,
    offers: &[O],
    answer: Option<&[A]>,
) -> ServicesPlan {
    let said = asks.and_then(|a| a.get("services"));
    let required = strings(said.and_then(|s| s.get("required")));
    let proposed = strings(said.and_then(|s| s.get("proposed")));
    if required.iter().any(|s| !SERVICES_REQUIRABLE.contains(s)) {
        return ServicesPlan {
            why: Some(Why::Older),
            ..ServicesPlan::default()
        };
    }
    let mine: Vec<&'static str> = SERVICES_REQUIRABLE
        .into_iter()
        .filter(|s| offers.iter().any(|o| o.as_ref() == *s))
        .collect();
    let lines = |keep: &dyn Fn(&&str) -> bool| owned(mine.iter().copied().filter(|s| keep(s)));
    let needed = lines(&|s| required.contains(s));
    if needed.is_empty() {
        return ServicesPlan {
            pair: true,
            ..ServicesPlan::default()
        };
    }
    let screen = Some(ServicesScreen {
        required: needed.clone(),
        proposed: lines(&|s| proposed.contains(s) && !required.contains(s)),
        optional: lines(&|s| !required.contains(s) && !proposed.contains(s)),
    });
    let Some(answer) = answer else {
        return ServicesPlan {
            screen,
            ..ServicesPlan::default()
        };
    };
    if !needed
        .iter()
        .all(|s| answer.iter().any(|a| a.as_ref() == s))
    {
        return ServicesPlan {
            screen,
            why: Some(Why::Refused),
            ..ServicesPlan::default()
        };
    }
    ServicesPlan {
        screen,
        pair: true,
        agreed_services: Some(needed),
        why: None,
    }
}

/// [`services_plan`] for the handshake a client read, with or without a token.
#[must_use]
pub fn services_plan_of<O: AsRef<str>, A: AsRef<str>>(
    hello: &Handshake,
    offers: &[O],
    answer: Option<&[A]>,
) -> ServicesPlan {
    services_plan(
        hello.asks.as_ref().map(|a| json!(a)).as_ref(),
        offers,
        answer,
    )
}

/// Where a pairing stands, to say in words (L-5.2-21).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairingStage {
    /// No one gave the code on the server's side yet.
    #[default]
    Waiting,
    /// Someone gave the code, and decides.
    Seen,
    /// Approved: the device has its token.
    Paired,
    /// Refused on the server's side.
    Refused,
    /// The code expired.
    Expired,
    /// Over, and the server did not say how.
    Ended,
}

impl PairingStage {
    /// The word of [`PAIRING_STATES`].
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Seen => "seen",
            Self::Paired => "paired",
            Self::Refused => "refused",
            Self::Expired => "expired",
            Self::Ended => "ended",
        }
    }

    /// Whether the client stops polling: it says which end it was, and offers
    /// a new code.
    #[must_use]
    pub fn over(self) -> bool {
        !matches!(self, Self::Waiting | Self::Seen)
    }
}

/// What a client shows while a device pairs (L-5.2-21).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PairingProgress {
    /// Where it stands, to say in words.
    pub state: PairingStage,
    /// The seconds left to the code; `None` once it is over.
    pub left: Option<i64>,
}

impl PairingProgress {
    /// Whether the client stops polling.
    #[must_use]
    pub fn over(&self) -> bool {
        self.state.over()
    }
}

/// What a client shows from a poll's `status` and its body (`doc`, `None`
/// without one), and `left`, the seconds it counts itself since the last
/// `expires` it read (L-5.2-19 to L-5.2-21). A `202` without a body, or with a
/// state that this version does not know, is `waiting`; an `expires` that
/// cannot be (not 0 to 600) is not read, and the client keeps its own count. A
/// `410` says `refused` or `expired` when the server told, `ended` otherwise.
#[must_use]
pub fn pairing_state(status: u16, doc: Option<&Value>, left: Option<i64>) -> PairingProgress {
    let over = |state| PairingProgress { state, left: None };
    let said = doc.and_then(Value::as_object);
    if status == 200 {
        return over(PairingStage::Paired);
    }
    if status == 410 {
        let how = said.and_then(|s| s.get("pairing")).and_then(Value::as_str);
        return over(match how {
            Some("refused") => PairingStage::Refused,
            Some("expired") => PairingStage::Expired,
            _ => PairingStage::Ended,
        });
    }
    let seconds = said
        .and_then(|s| s.get("expires"))
        .filter(|v| v.is_i64() || v.is_u64())
        .and_then(Value::as_i64)
        .filter(|s| (0..=CODE_LIFE).contains(s));
    let left = seconds.or(left);
    if left.is_some_and(|l| l <= 0) {
        return over(PairingStage::Expired);
    }
    let seen = said.and_then(|s| s.get("state")).and_then(Value::as_str) == Some("seen");
    PairingProgress {
        state: if seen {
            PairingStage::Seen
        } else {
            PairingStage::Waiting
        },
        left,
    }
}
