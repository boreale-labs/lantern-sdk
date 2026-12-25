//! Telemetry (SPEC.md § 5.10) without a server: the specification's vectors,
//! what an app asks its user, and what it makes of their answer.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

use lantern_protocol::client::Entropy;
use lantern_protocol::error::Error;
use lantern_protocol::generated::models::{
    ClientApp, HandshakeTelemetry, Sections, Telemetry, TelemetryEntry, TelemetryHomebrew,
    TelemetryPlay, TelemetrySystem,
};
use lantern_protocol::telemetry::{
    Agreement, Choice, Plan, RANKINGS, Readings, document, is_consent, is_console_id,
    minutes_played, new_console_id, plan, ranking_of, read, week_of, week_start,
};
use lantern_protocol::transfers;
use serde_json::{Value, json};

const CONSENT: &str = "Zk3vQ0s1T9bXhR7mWc2LpA";

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::SeqCst).to_le_bytes();
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n[i % 8];
        }
    }
}

fn vectors(kind: &str) -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../spec/vectors/telemetry.json"
    );
    let all: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases = all[kind].as_array().unwrap().clone();
    assert!(!cases.is_empty());
    cases
}

fn sent(name: &str) -> Telemetry {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../spec/vectors/telemetry.json"
    );
    let all: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    serde_json::from_value(all["sent"][name].clone()).unwrap()
}

#[test]
fn the_minutes_of_a_week() {
    // L-5.10-17
    for case in vectors("minutes") {
        let text = |key: &str| case[key].as_str().unwrap();
        let found = minutes_played(&sent(text("document")), text("title_id"), text("week"));
        assert_eq!(
            (json!(found.minutes), json!(found.whole)),
            (case["minutes"].clone(), case["whole"].clone()),
            "{}",
            case["name"]
        );
    }
}

fn choice(choice: Option<&Choice>) -> Value {
    choice.map_or(Value::Null, |c| {
        let mut out = json!({"sections": c.sections, "uses": c.uses});
        if c.uses.iter().any(|u| u == "history") {
            out["history_days"] = json!(c.history_days);
        }
        if c.uses.iter().any(|u| u == "rankings") {
            out["rankings_accounts"] = json!(c.rankings_accounts);
        }
        out
    })
}

#[test]
fn the_plans() {
    // L-5.10-4, L-5.10-6, L-5.10-10, L-5.10-45, L-5.10-47, L-5.10-50
    for case in vectors("plans") {
        let agreed = case["agreed"].is_object().then(|| {
            let mut kept = case["agreed"].clone();
            if kept.get("consent").is_none() {
                kept["consent"] = CONSENT.into();
            }
            Agreement::from_json(&kept).unwrap()
        });
        let said: HandshakeTelemetry = serde_json::from_value(case["telemetry"].clone()).unwrap();
        let found = plan(
            Some(&said),
            case["history_days"].as_i64(),
            agreed.as_ref(),
            case["rankings_accounts"].as_i64(),
        );
        assert_eq!(
            (choice(found.ask.as_ref()), choice(found.send.as_ref())),
            (case["ask"].clone(), case["send"].clone()),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn the_documents() {
    // L-5.10-15, L-5.10-20, L-5.10-21, L-5.10-48
    for case in vectors("documents") {
        let found = read(&case["document"]);
        if let Some(kept) = case.get("kept") {
            let mut found = found.unwrap();
            found.insert("schema".to_owned(), 1.into());
            assert_eq!(&Value::Object(found), kept, "{}", case["name"]);
        } else {
            assert_eq!(
                (case["status"].as_i64(), case["code"].as_str()),
                (Some(400), Some("bad_request"))
            );
            assert!(
                matches!(found, Err(Error::Document { .. })),
                "{}",
                case["name"]
            );
        }
    }
}

#[test]
fn the_entries() {
    // L-5.10-43: one none of whose uses is left is read like another
    for case in vectors("entries") {
        let entry: TelemetryEntry = serde_json::from_value(case["entry"].clone()).unwrap();
        let kept = entry.telemetry.as_ref().unwrap();
        assert_eq!(json!(entry.uses), case["entry"]["uses"], "{}", case["name"]);
        assert_eq!(json!(kept.uses), case["entry"]["uses"], "{}", case["name"]);
        assert_eq!(json!(entry), case["entry"], "{}", case["name"]);
        // A document that is sent needs a use.
        let sent = read(&case["entry"]["telemetry"]);
        assert_eq!(sent.is_ok(), !entry.uses.is_empty(), "{}", case["name"]);
    }
}

/// What the vectors leave out of what a server refuses.
#[test]
fn what_a_document_may_not_be() {
    // L-5.10-20
    let good = json!({
        "consent": CONSENT, "uses": ["view"], "app": {"name": "ExampleShelf", "version": "2.7.0"},
    });
    let week =
        |first: &str, last: &str| json!({"first_week": first, "last_week": last, "titles": []});
    assert!(read(&good).is_ok());
    for (field, bad, at) in [
        ("app", json!({"name": "ExampleShelf"}), "app"),
        ("app", json!({"name": " ", "version": "1"}), "app.name"),
        ("uses", json!(["view", "view"]), "uses"),
        ("uses", json!(["view", "View"]), "uses"),
        ("refused", json!([1]), "refused"),
        ("system", json!([]), "system"),
        (
            "system",
            json!({"custom": {"version": "1"}}),
            "system.custom",
        ),
        ("system", json!({"model": "Switch OLED"}), "system.model"),
        (
            "system",
            json!({"modules": vec![json!({"name": "Agent"}); 65]}),
            "system.modules",
        ),
        (
            "system",
            json!({"modules": [{"name": "Agent"}, {"id": "org.example.agent"}]}),
            "system.modules[1]",
        ),
        ("apps", json!({}), "apps"),
        ("homebrew", json!([{"version": "1"}]), "homebrew"),
        (
            "homebrew",
            json!([{"name": "Radio", "source": "elsewhere"}]),
            "homebrew[0].source",
        ),
        ("play", week("2026-W40", "2026-W52"), "play"),
        ("play", week("2026-W52", "2026-W51"), "play"),
        ("play", week("2026-W52", "2026-W54"), "play.last_week"),
    ] {
        let mut document = good.clone();
        document[field] = bad;
        let Err(Error::Document { message, field }) = read(&document) else {
            unreachable!("{document} is taken");
        };
        assert_eq!(field, format!("telemetry.{at}"), "{message}");
    }
    assert!(read(&json!([])).is_err());
}

fn offer() -> HandshakeTelemetry {
    let said =
        json!({"sections": ["system", "apps", "play"], "uses": ["view", "statistics", "history"]});
    serde_json::from_value(said).unwrap()
}

fn planned(history_days: Option<i64>, agreed: Option<&Agreement>) -> Plan {
    plan(Some(&offer()), history_days, agreed, None)
}

fn answered(plan: &Plan, sections: &[&str], uses: &[&str]) -> Agreement {
    plan.answered(sections, uses, &Counter).unwrap()
}

#[test]
fn an_agreement_from_the_first_question_to_the_last() {
    // L-5.10-9, L-5.10-10, L-5.10-14: what was refused is not asked again; a new consent only for a yes.
    let first = planned(Some(30), None);
    assert_eq!(first.send, None);
    let none = answered(&first, &[], &[]);
    assert_eq!(none.consent, None);
    let then = planned(Some(30), Some(&none));
    assert_eq!((then.ask, then.send), (None, None));

    let some = answered(&first, &["system"], &["view", "history"]);
    assert!(is_consent(some.consent.as_deref().unwrap()));
    let then = planned(Some(30), Some(&some));
    assert_eq!(then.ask, None);
    assert_eq!(then.refused, ["apps", "play"]);
    assert_eq!(
        choice(then.send.as_ref()),
        json!({"sections": ["system"], "uses": ["view", "history"], "history_days": 30})
    );

    let more = planned(None, Some(&some)); // the history is now kept without a limit
    assert_eq!(
        choice(more.ask.as_ref()),
        json!({"sections": [], "uses": ["history"], "history_days": null})
    );
    assert_eq!(more.send, then.send, "until they answer, as it was");
    let refused = answered(&more, &[], &[]);
    assert_eq!(refused.consent, some.consent);
    assert_eq!(refused.history_days, Some(30));
    assert_eq!(planned(None, Some(&refused)).ask, None);
    let accepted = answered(&more, &[], &["history"]);
    assert!(accepted.consent.is_some() && accepted.consent != some.consent);
    assert_eq!(
        choice(planned(None, Some(&accepted)).send.as_ref()),
        json!({"sections": ["system"], "uses": ["view", "history"], "history_days": null})
    );
    assert!(then.answered(&[], &["view"], &Counter).is_err());
    assert!(first.answered(&[], &["messages"], &Counter).is_err());
    assert!(first.answered(&["homebrew"], &[], &Counter).is_err());
}

#[test]
fn a_lower_number_of_accounts_is_another_agreement() {
    // L-5.10-10, L-5.10-47, L-5.10-50: asked again once; what they refused is not, and the number
    // they agreed to holds again when the server comes back to it.
    let said = json!({"sections": ["system", "apps", "play"], "uses": ["view", "rankings"]});
    let offer: HandshakeTelemetry = serde_json::from_value(said).unwrap();
    let from = |accounts: Option<i64>, agreed: Option<&Agreement>| {
        plan(Some(&offer), None, agreed, accounts)
    };
    let asked = |accounts: Option<i64>, agreed: &Agreement| {
        from(accounts, Some(agreed))
            .ask
            .map(|ask| (ask.sections, ask.uses, ask.rankings_accounts))
    };
    let alone = |n: i64| Some((Vec::new(), vec!["rankings".to_owned()], Some(n)));
    let kept = |agreed: &Agreement| Agreement::from_json(&agreed.to_json()).unwrap();

    let first = from(Some(5), None);
    assert_eq!(first.ask.as_ref().unwrap().rankings_accounts, Some(5));
    let agreed = answered(&first, &["system", "apps"], &["view", "rankings"]);
    assert_eq!(kept(&agreed), agreed);
    let lower = from(Some(3), Some(&agreed));
    assert_eq!(asked(Some(3), &agreed), alone(3));
    assert_eq!(
        choice(lower.send.as_ref()),
        json!({"sections": ["system", "apps"], "uses": ["view"]})
    );

    let refused = answered(&lower, &[], &[]);
    assert_eq!(kept(&refused), refused);
    assert_eq!(
        (&refused.consent, refused.rankings_accounts),
        (&agreed.consent, Some(5))
    );
    assert_eq!(asked(Some(3), &refused), None);
    assert_eq!(asked(Some(4), &refused), None);
    let again = from(Some(5), Some(&refused)).send.unwrap();
    assert_eq!(again.uses, ["view", "rankings"]);
    assert_eq!(again.rankings_accounts, Some(5));
    assert_eq!(asked(None, &refused), alone(1), "absent, it is 1");

    let accepted = answered(&lower, &[], &["rankings"]);
    assert!(accepted.consent.is_some() && accepted.consent != agreed.consent);
    let then = from(Some(3), Some(&accepted));
    assert_eq!(then.ask, None);
    assert_eq!(then.send.unwrap().rankings_accounts, Some(3));
    let stopped = accepted.without(&["rankings"]);
    assert_eq!(stopped.rankings_accounts, None);
    assert_eq!(asked(Some(1), &stopped), None);
    let mut unknown = agreed;
    unknown.rankings_accounts = None;
    unknown.told_rankings_accounts = None;
    assert_eq!(asked(Some(50), &unknown), alone(50));
}

#[test]
fn a_client_tells_a_ranking_from_a_shelf() {
    // L-6.5-1, L-6.5-2: on the specification's example, whose order is kept
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../spec/examples/v1/sections.json"
    );
    let example: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let found: Sections = serde_json::from_value(example.clone()).unwrap();
    assert_eq!(serde_json::to_value(&found).unwrap(), example);
    let kinds: Vec<_> = found.sections.iter().map(ranking_of).collect();
    for (section, kind) in found.sections.iter().zip(&kinds) {
        let known = section.kind.as_deref().filter(|k| RANKINGS.contains(k));
        assert_eq!(*kind, known, "{}", section.title);
    }
    for kind in [None, Some("most-played"), Some("most-installed")] {
        assert!(kinds.contains(&kind), "{kind:?}");
    }
}

#[test]
fn an_agreement_is_kept_as_json() {
    let first = planned(None, None);
    let limited = answered(
        &planned(Some(30), None),
        &["apps"],
        &["statistics", "history"],
    );
    for agreed in [
        Agreement::default(),
        answered(&first, &[], &[]),
        answered(&first, &["system"], &["view"]),
        answered(&first, &["system"], &["view", "history"]),
        limited.without(&["history"]),
        limited,
    ] {
        assert_eq!(Agreement::from_json(&agreed.to_json()).unwrap(), agreed);
    }
    let kept = answered(&first, &["system"], &["view"]).to_json();
    let with = |key: &str, value: Value| {
        let mut out = kept.clone();
        out[key] = value;
        out
    };
    let newer = Agreement::from_json(&with("schema", 2.into()));
    assert!(matches!(newer, Err(Error::NewerSchema { schema: 2, .. })));
    for bad in [
        json!({}),
        json!([]),
        with("schema", "1".into()),
        with("consent", "short".into()),
        with("uses", json!(["view", "view"])),
        with("history_days", (-1).into()),
        with("rankings_accounts", 0.into()),
        with("told", json!({"sections": []})),
    ] {
        let found = Agreement::from_json(&bad);
        assert!(matches!(found, Err(Error::Document { .. })), "{bad}");
    }
}

#[test]
fn what_was_stopped_is_the_users_own_choice() {
    // L-5.10-11, L-5.10-32
    let agreed = answered(
        &planned(Some(30), None),
        &["system", "play"],
        &["view", "history"],
    );
    let mut entry = TelemetryEntry::default();
    entry.stopped = vec!["play".to_owned(), "history".to_owned()];
    let after = agreed.taking(&entry);
    assert_eq!(after.sections, ["system"]);
    assert_eq!(after.uses, ["view"]);
    assert_eq!(after.history_days, Some(0));
    assert_eq!(after.consent, agreed.consent);
    assert_eq!(planned(Some(30), Some(&after)).ask, None);
    let over = planned(Some(30), Some(&agreed.ended()));
    assert_eq!((over.ask, over.send), (None, None));
}

fn app() -> ClientApp {
    ClientApp::new("ExampleShelf", "2.7.0")
}

fn system(version: &str) -> TelemetrySystem {
    let mut system = TelemetrySystem::default();
    system.model = Some("switch-oled".to_owned());
    system.version = Some(version.to_owned());
    system
}

#[test]
fn a_document_holds_what_was_agreed_to_alone() {
    // L-5.10-4, L-5.10-16, L-5.10-18
    let agreed = answered(
        &planned(None, None),
        &["system", "apps"],
        &["view", "history"],
    );
    let plan = planned(None, Some(&agreed));
    let mut radio = TelemetryHomebrew::default();
    radio.name = Some("Pocket Radio".to_owned());
    let mut weeks = TelemetryPlay::default();
    (weeks.first_week, weeks.last_week) = ("2026-W52".to_owned(), "2026-W52".to_owned());
    let mut known = system("23.0.1");
    let _ = known.extra.insert("serial".to_owned(), "fictional".into());
    let slowed = transfers::section(&[], "2026-W52").unwrap();
    let made = document(
        &plan,
        &app(),
        Readings {
            system: Some(known.clone()),
            apps: Some(Vec::new()),
            homebrew: Some(vec![radio]),
            play: Some(weeks),
            transfers: Some(slowed.clone()),
        },
    );
    assert_eq!(
        serde_json::to_value(made.unwrap().unwrap()).unwrap(),
        json!({
            "schema": 1,
            "consent": agreed.consent,
            "uses": ["view", "history"],
            "history_days": null,
            "refused": ["play"],
            "app": {"name": "ExampleShelf", "version": "2.7.0"},
            "system": {"model": "switch-oled", "version": "23.0.1"},
            "apps": [],
        })
    );
    let of = |system| Readings {
        system: Some(system),
        ..Readings::default()
    };
    let mut offer = offer();
    offer.sections.push("transfers".to_owned());
    let first = lantern_protocol::telemetry::plan(Some(&offer), None, None, None);
    let agreed = answered(&first, &["transfers"], &["view"]);
    let then = lantern_protocol::telemetry::plan(Some(&offer), None, Some(&agreed), None);
    let readings = Readings {
        transfers: Some(slowed.clone()),
        ..Readings::default()
    };
    let made = document(&then, &app(), readings).unwrap().unwrap();
    assert_eq!(made.transfers, Some(slowed));
    let unread = document(&plan, &app(), of(known)).unwrap().unwrap();
    assert_eq!(unread.apps, None, "not known is not empty");
    let before = document(&planned(None, None), &app(), of(system("23.0.1")));
    assert_eq!(before.unwrap(), None);
    let long = document(&plan, &app(), of(system(&"x".repeat(65))));
    assert!(matches!(long, Err(Error::Document { field, .. }) if field.ends_with("version")));
}

#[test]
fn weeks_and_ids() {
    for (date, week) in [
        ((2026, 12, 21), "2026-W52"),
        ((2027, 1, 3), "2026-W53"),
        ((2027, 1, 4), "2027-W01"),
        ((2024, 12, 30), "2025-W01"),
        ((1970, 1, 1), "1970-W01"),
    ] {
        assert_eq!(week_of(date.0, date.1, date.2).as_deref(), Some(week));
    }
    assert_eq!(week_of(2026, 2, 29), None);
    assert_eq!(week_of(2026, 13, 1), None);
    assert_eq!(week_start("2026-W52"), Some((2026, 12, 21)));
    assert_eq!(week_start("2026-W53"), Some((2026, 12, 28)));
    for bad in [
        "2026-W54",
        "2025-W53",
        "2026-W00",
        "0000-W01",
        "2026-W52\n",
        "2026-12-21",
        "",
    ] {
        assert_eq!(week_start(bad), None, "{bad:?}");
    }
    // L-5.10-19
    let ids: HashSet<String> = (0..50).map(|_| new_console_id(&Counter)).collect();
    assert_eq!(ids.len(), 50);
    assert!(ids.iter().all(|id| is_console_id(id)));
}
