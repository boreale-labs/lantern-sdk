//! The specification's test vectors (`spec/vectors/`), the same ones the other
//! languages read.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use lantern_protocol::bytes::{from_base64, from_hex, to_base64, to_hex};
use lantern_protocol::canonical::canonical_json;
use lantern_protocol::digest::{content_digest, digest_sha256, format_digest, sha256_hex};
use lantern_protocol::spki::{short, spki_sha256_pem};
use serde_json::{Value, json};

fn vectors(name: &str) -> Value {
    let path = format!("{}/../spec/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

#[test]
fn canonical_json_vectors() {
    let file = vectors("canonical-json");
    for case in file["cases"].as_array().unwrap() {
        let value: Value = serde_json::from_str(text(case, "json")).unwrap();
        let canonical = canonical_json(&value).unwrap();
        assert_eq!(canonical, text(case, "canonical"), "{}", text(case, "name"));
        assert_eq!(
            sha256_hex(canonical.as_bytes()),
            text(case, "sha256"),
            "{}",
            text(case, "name")
        );
    }
}

#[test]
fn spki_vectors() {
    let file = vectors("spki");
    for cert in file["certificates"].as_array().unwrap() {
        let fingerprint = spki_sha256_pem(text(cert, "pem")).unwrap();
        assert_eq!(
            fingerprint,
            text(cert, "spki_sha256"),
            "{}",
            text(cert, "name")
        );
        assert_eq!(
            short(&fingerprint).unwrap(),
            text(cert, "short"),
            "{}",
            text(cert, "name")
        );
    }
}

#[test]
fn spki_refuses_what_is_not_a_certificate() {
    assert!(spki_sha256_pem("nothing").is_err());
    assert!(lantern_protocol::spki::spki_sha256(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_err());
    assert!(lantern_protocol::spki::spki_sha256(&[]).is_err());
}

#[test]
fn digest_round_trip() {
    let body = b"hello";
    let field = content_digest(body);
    assert_eq!(digest_sha256(Some(&field)).unwrap(), sha256_hex(body));
    assert_eq!(format_digest(&sha256_hex(body)).unwrap(), field);
    assert_eq!(digest_sha256(None), None);
    assert_eq!(digest_sha256(Some("sha-256=:AAAA:")), None);
    assert_eq!(digest_sha256(Some("md5=:AAAA:")), None);
    assert!(format_digest("zz").is_none());
}

#[test]
fn bytes_forms() {
    for sample in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
        assert_eq!(from_base64(&to_base64(sample)).unwrap(), sample);
        assert_eq!(from_hex(&to_hex(sample)).unwrap(), sample);
    }
    assert_eq!(to_base64(b"foobar"), "Zm9vYmFy");
    assert_eq!(to_base64(b"fo"), "Zm8=");
    assert!(from_base64("Zm8").is_none());
    assert!(from_base64("Zm=8").is_none());
    assert!(from_base64("Zg==Zg==").is_none());
    assert!(from_hex("abc").is_none());
    assert!(from_hex("zz").is_none());
}

fn code(platform: &str, version: &Value) -> Result<u64, lantern_protocol::Error> {
    use lantern_protocol::profiles::{app_ver_code, n3ds_version_name, switch_version_code};
    let as_text = || {
        version
            .as_str()
            .map_or_else(|| version.to_string(), str::to_owned)
    };
    match platform {
        "switch" => switch_version_code(&as_text()).map(u64::from),
        "vita" | "ps4" => app_ver_code(&as_text()).map(u64::from),
        "3ds" => {
            let n = u32::try_from(version.as_u64().unwrap_or(u64::MAX)).unwrap_or(u32::MAX);
            n3ds_version_name(n).map(|_| u64::from(n))
        }
        _ => version
            .as_u64()
            .ok_or_else(|| lantern_protocol::Error::document("not a version")),
    }
}

#[test]
fn version_code_vectors() {
    let file = vectors("version-codes");
    for case in file["cases"].as_array().unwrap() {
        let platform = text(case, "platform");
        let expected = case["version_code"].as_u64().unwrap();
        assert_eq!(
            code(platform, &case["version"]).unwrap(),
            expected,
            "{platform} {}",
            case["version"]
        );
        if platform == "3ds" {
            let name =
                lantern_protocol::profiles::n3ds_version_name(u32::try_from(expected).unwrap())
                    .unwrap();
            assert_eq!(Some(name.as_str()), case["version_name"].as_str());
        }
    }
    for case in file["refused"].as_array().unwrap() {
        assert!(
            code(text(case, "platform"), &case["version"]).is_err(),
            "{}",
            text(case, "why")
        );
    }
}

#[test]
fn nup_placement_vectors() {
    // [L-A.1-2] [L-A.1-4] Where a nup is written, and in which parts.
    use lantern_protocol::variants::{NupFile, nup_files};
    let file = vectors("nup-placement");
    for case in file["cases"].as_array().unwrap() {
        let name = text(case, "name");
        let got = nup_files(
            text(case, "title"),
            text(case, "app_id"),
            case["version_code"].as_u64().unwrap(),
            case["size"].as_u64().unwrap(),
            case["fat32"].as_bool().unwrap(),
        );
        let want: Vec<NupFile> = case["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| NupFile {
                path: text(f, "path").to_owned(),
                size: f["size"].as_u64().unwrap(),
            })
            .collect();
        assert_eq!(got, want, "{name}");
        assert_eq!(
            got.iter().map(|f| f.size).sum::<u64>(),
            case["size"].as_u64().unwrap()
        );
    }
}

#[test]
fn launcher_placement_vectors() {
    // [L-A.1-4] [L-A.1-7] [L-A.1-8] [L-A.1-9] [L-A.1-11] What is placed for a
    // launcher, and where.
    use lantern_protocol::generated::models::App;
    use lantern_protocol::variants::{
        LauncherPackage, NupFile, launcher_files, launcher_placeable, nup_folder_files,
    };
    let file = vectors("launcher-placement");
    let number = |v: &Value| v.as_u64().unwrap();
    let flag = |v: &Value| v.as_bool().unwrap();
    let files = |case: &Value| -> Vec<NupFile> {
        case["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| NupFile {
                path: text(f, "path").to_owned(),
                size: number(&f["size"]),
            })
            .collect()
    };
    for case in file["eligibility"].as_array().unwrap() {
        let mut app = case["app"].clone();
        for (key, value) in [
            ("id", "a"),
            ("platform", "switch"),
            ("title_id", "t"),
            ("type", "game"),
            ("name", "x"),
            ("sha256", &"0".repeat(64)),
            ("file", "file"),
        ] {
            app[key] = Value::from(value);
        }
        app["version_code"] = Value::from(0);
        app["size"] = Value::from(1);
        let app: App = serde_json::from_value(app).unwrap();
        assert_eq!(
            launcher_placeable(&app, flag(&case["can_install"])),
            flag(&case["place"]),
            "{}",
            text(case, "name")
        );
    }
    for case in file["cases"].as_array().unwrap() {
        let got = launcher_files(&LauncherPackage {
            folder: text(case, "folder"),
            title: text(case, "title"),
            app_id: text(case, "app_id"),
            version_code: number(&case["version_code"]),
            format: text(case, "format"),
            size: number(&case["size"]),
            fat32: flag(&case["fat32"]),
            as_folder: flag(&case["as_folder"]),
        });
        assert_eq!(got, files(case), "{}", text(case, "name"));
    }
    for case in file["nup_folder"].as_array().unwrap() {
        let got = nup_folder_files(
            text(case, "title"),
            text(case, "app_id"),
            number(&case["version_code"]),
            number(&case["size"]),
            flag(&case["fat32"]),
        );
        assert_eq!(got, files(case), "{}", text(case, "name"));
    }
}

#[test]
fn app_install_vectors() {
    // The vectors give an app's decisive fields only: the others are filled in.
    fn app_of(mut value: Value) -> lantern_protocol::generated::models::App {
        value["sha256"] = Value::from("0".repeat(64));
        value["file"] = Value::from("file");
        serde_json::from_value(value).unwrap()
    }
    use lantern_protocol::generated::models::App;
    use lantern_protocol::variants::{InstallDecision, install_decision, prefer_variant};
    let file = vectors("app-requires");
    let strings = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect()
    };
    for case in file["install"].as_array().unwrap() {
        let app = app_of(case["app"].clone());
        let installed: Vec<App> = case["installed"]
            .as_array()
            .unwrap()
            .iter()
            .cloned()
            .map(app_of)
            .collect();
        let (formats, satisfies) = (strings(&case["formats"]), strings(&case["satisfies"]));
        let formats: Vec<&str> = formats.iter().map(String::as_str).collect();
        let satisfies: Vec<&str> = satisfies.iter().map(String::as_str).collect();
        let name = text(case, "name");
        match install_decision(&app, &formats, &satisfies, &installed) {
            InstallDecision::Install => {
                assert_eq!(text(case, "decision"), "install", "{name}");
                assert_eq!(case["reasons"].as_u64(), Some(0), "{name}");
            }
            InstallDecision::Unavailable(reasons) => {
                assert_eq!(text(case, "decision"), "unavailable", "{name}");
                assert_eq!(
                    case["reasons"].as_u64(),
                    Some(reasons.len() as u64),
                    "{name}"
                );
            }
        }
    }
    let variants: Vec<App> = file["variants"]["apps"]
        .as_array()
        .unwrap()
        .iter()
        .cloned()
        .map(app_of)
        .collect();
    assert_eq!(
        prefer_variant(&variants, None).unwrap().id,
        text(&file["variants"], "preferred")
    );
    assert!(prefer_variant(&[], None).is_none());
}

#[test]
fn rating_cap_vectors() {
    use lantern_protocol::generated::models::{Rating, RatingCap};
    use lantern_protocol::ratings::{age_of, hidden_by_cap, rating_age};
    let file = vectors("rating-caps");
    for (system, table) in file["ages"].as_object().unwrap() {
        for (rating, age) in table.as_object().unwrap() {
            assert_eq!(
                rating_age(system, rating),
                age.as_i64(),
                "{system} {rating}"
            );
        }
    }
    assert_eq!(rating_age("PEGI", "RP"), None);
    assert_eq!(rating_age("Unknown", "12"), None);
    for case in file["cases"].as_array().unwrap() {
        let name = text(case, "name");
        let ratings: Vec<Rating> = serde_json::from_value(case["ratings"].clone()).unwrap();
        let cap: RatingCap = serde_json::from_value(case["cap"].clone()).unwrap();
        assert_eq!(age_of(&ratings, Some(&cap)), case["age"].as_i64(), "{name}");
        assert_eq!(
            hidden_by_cap(&ratings, Some(&cap)),
            case["hidden"].as_bool().unwrap(),
            "{name}"
        );
        assert!(!hidden_by_cap(&ratings, None), "{name}");
    }
}

#[test]
// L-19.6-3 L-19.6-4: the states, what asks, the three choices and the default.
fn peer_pinning_vectors() {
    use lantern_protocol::peer_trust::{PEER_CHOICES, PeerChoice, PeerPin, PeerState, peer_state};
    let file = vectors("peer-pinning");
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let name = text(case, "name");
        let pin = match case["pin"]["mode"].as_str() {
            Some("tls") => Some(PeerPin::Tls(text(&case["pin"], "spki").to_owned())),
            Some("plain") => Some(PeerPin::Plain),
            _ => None,
        };
        let state = peer_state(
            pin.as_ref(),
            case["tls"].as_bool().unwrap(),
            case["announced_spki"].as_str(),
            case["presented_spki"].as_str(),
        );
        let want = match text(case, "state") {
            "known" => PeerState::Known,
            "first sight" => PeerState::FirstSight,
            "unpinnable" => PeerState::Unpinnable,
            "changed" => PeerState::Changed,
            "downgraded" => PeerState::Downgraded,
            "unprotected" => PeerState::Unprotected,
            other => panic!("{name}: a state this test does not know: {other}"),
        };
        assert_eq!(state, want, "{name}");
        let asks = case["asks"].as_bool().unwrap();
        assert_eq!(state.asks(), asks, "{name}");
        assert_eq!(!state.reason().is_empty(), asks, "{name}: said in words");
        if asks {
            let choices: Vec<&str> = PEER_CHOICES
                .iter()
                .map(|c| match c {
                    PeerChoice::TrustOnce => "trust-once",
                    PeerChoice::Pin => "pin",
                    _ => "refuse",
                })
                .collect();
            let listed: Vec<&str> = case["choices"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap())
                .collect();
            assert_eq!(choices, listed, "{name}");
            assert_eq!(text(case, "default"), "refuse", "{name}");
            assert_eq!(PeerChoice::default(), PeerChoice::Refuse, "{name}");
        }
    }
}

#[test]
// L-19.5-5 L-19.5-6: the uid of a peer found by DNS-SD, never from the instance name.
fn peer_identity_vectors() {
    use lantern_protocol::peers::peer_identity;
    let file = vectors("peer-pinning");
    let cases = file["identity"].as_array().unwrap();
    assert!(cases.len() >= 7);
    for case in cases {
        let got = peer_identity(case["txt_uid"].as_str(), case["reply_uid"].as_str());
        assert_eq!(
            got.as_deref(),
            case["uid"].as_str(),
            "{}",
            text(case, "name")
        );
    }
}

#[test]
// L-19.5-6 L-19.6-10: no uid, no pin: the peer always asks, with two choices.
fn peer_pinning_without_a_uid_vectors() {
    use lantern_protocol::peer_trust::{
        PEER_CHOICES_UNIDENTIFIED, PeerChoice, PeerState, peer_state_unidentified,
    };
    let file = vectors("peer-pinning");
    let cases = file["no_uid"].as_array().unwrap();
    assert!(cases.len() >= 4);
    for case in cases {
        let name = text(case, "name");
        let state = peer_state_unidentified(case["tls"].as_bool().unwrap());
        let want = match text(case, "state") {
            "unpinnable" => PeerState::Unpinnable,
            "unprotected" => PeerState::Unprotected,
            other => panic!("{name}: {other}"),
        };
        assert_eq!(state, want, "{name}");
        assert!(state.asks(), "{name}");
        let listed: Vec<&str> = case["choices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        let choices: Vec<&str> = PEER_CHOICES_UNIDENTIFIED
            .iter()
            .map(|c| match c {
                PeerChoice::TrustOnce => "trust-once",
                PeerChoice::Pin => "pin",
                _ => "refuse",
            })
            .collect();
        assert_eq!(choices, listed, "{name}");
        assert_eq!(text(case, "default"), "refuse", "{name}");
    }
}

#[test]
// L-6.1-8 L-6.1-9: what a client says about an app's min_system, and when it may refuse.
fn min_system_vectors() {
    use lantern_protocol::generated::models::App;
    use lantern_protocol::system::{SystemDecision, check_min_system, system_version_from_packed};
    let file = vectors("min-system");
    for case in file["packing"].as_array().unwrap() {
        let value = case["value"].as_u64().unwrap();
        let got = u32::try_from(value)
            .ok()
            .and_then(system_version_from_packed);
        assert_eq!(got.as_deref(), case["version"].as_str(), "packed {value}");
    }
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let name = text(case, "name");
        // An app is read whatever its min_system: one that is not of its form is no min_system.
        let mut doc = case["app"].clone();
        doc["sha256"] = Value::from("0".repeat(64));
        doc["file"] = Value::from("/files/x");
        let app: App = serde_json::from_value(doc).unwrap();
        let min = app.min_system;
        let check = check_min_system(min.as_ref(), case["device"].as_str());
        let want = match text(case, "decision") {
            "ok" => SystemDecision::Ok,
            "warn" => SystemDecision::Warn,
            "refusable" => SystemDecision::Refusable,
            other => panic!("{name}: {other}"),
        };
        assert_eq!(check.decision, want, "{name}");
        assert_eq!(check.says, text(case, "says"), "{name}");
    }
}

/// The consoles a package is made for (SPEC.md § 6.1, § 8.2, Annex A.1).
#[test]
fn console_vectors() {
    use lantern_protocol::consoles::{
        ConsoleCheck, console_check, consoles_of, pick_for_console, program_console,
    };
    use lantern_protocol::generated::models::{Homebrew, Package};

    fn package(given: &Value) -> Value {
        let mut whole = serde_json::json!({"file": "/f", "format": "zip", "sha256": "0".repeat(64),
            "size": 1, "manifest_sha256": "0".repeat(64)});
        for (name, value) in given.as_object().unwrap() {
            whole[name] = value.clone();
        }
        whole
    }
    let word = |check: ConsoleCheck| match check {
        ConsoleCheck::Unsaid => "unsaid",
        ConsoleCheck::Listed => "listed",
        ConsoleCheck::Other => "other",
    };
    let file = vectors("consoles");
    // L-6.1-10: what a program states
    for case in file["programs"].as_array().unwrap() {
        let head = from_base64(text(case, "head")).unwrap();
        assert_eq!(
            program_console(&head),
            case["console"].as_str(),
            "{}",
            text(case, "name")
        );
    }
    // L-6.1-12, L-6.1-15: before and after the download
    for case in file["cases"].as_array().unwrap() {
        let given: Package = serde_json::from_value(package(&case["package"])).unwrap();
        let (mine, stated) = (case["device"].as_str(), case["file"].as_str());
        let name = text(case, "name");
        assert_eq!(
            word(console_check(&given, mine, None)),
            text(case, "before"),
            "{name}"
        );
        assert_eq!(
            word(console_check(&given, mine, stated)),
            text(case, "after"),
            "{name}"
        );
    }
    // L-8.2-13: the package a client takes
    for case in file["picks"].as_array().unwrap() {
        let mut entry = serde_json::json!({"platform": "switch", "id": "org.example.a", "name": "A",
            "version": "1", "build": 1, "package": package(&case["entry"]["package"])});
        if let Some(others) = case["entry"]["console_packages"].as_array() {
            entry["console_packages"] = others.iter().map(package).collect();
        }
        let entry: Homebrew = serde_json::from_value(entry).unwrap();
        let mine = case["device"].as_str();
        let picked = pick_for_console(&entry, mine);
        let name = text(case, "name");
        assert_eq!(picked.sha256, text(case, "takes"), "{name}");
        assert_eq!(
            word(console_check(picked, mine, None)),
            text(case, "says"),
            "{name}"
        );
    }
    // L-6.1-12: a name not of its form is not known, and never the first console
    let odd = package(&serde_json::json!({"consoles": ["Switch 2!"]}));
    let odd: Package = serde_json::from_value(odd).unwrap();
    assert_eq!(consoles_of(&odd), None);
    assert_eq!(
        console_check(&odd, Some("switch1"), None),
        ConsoleCheck::Unsaid
    );
}

/// On the device's console, a variant made for it comes first, then one that
/// names none (Annex B.15).
#[test]
fn a_variant_for_the_console_comes_first() {
    use lantern_protocol::generated::models::App;
    use lantern_protocol::variants::prefer_variant;

    let variant = |id: &str, size: i64, consoles: Option<&str>| {
        let mut app = App::default();
        app.id = id.to_owned();
        app.size = size;
        app.consoles = consoles.map(|c| vec![c.to_owned()]);
        app
    };
    let variants = [
        variant("a_one", 1, Some("switch1")),
        variant("a_any", 2, None),
        variant("a_two", 3, Some("switch2")),
    ];
    let taken = |of: &[App], mine| prefer_variant(of, mine).unwrap().id.clone();
    assert_eq!(taken(&variants, Some("switch2")), "a_two");
    assert_eq!(taken(&variants[..2], Some("switch2")), "a_any");
    assert_eq!(taken(&variants, None), "a_one");
}

/// L-4.2-13, L-4.2-15: an icon is checked before anything decodes it.
#[test]
fn server_icon_vectors() {
    use lantern_protocol::generated::models::ServerIcon;
    use lantern_protocol::icon::icon_problem;

    let file = vectors("server-icon");
    for case in file["cases"].as_array().unwrap() {
        let mut icon = case["icon"].clone();
        icon["url"] = Value::from("/i");
        let icon: ServerIcon = serde_json::from_value(icon).unwrap();
        let data = from_base64(text(case, "data")).unwrap();
        assert_eq!(
            icon_problem(&icon, &data).map(lantern_protocol::icon::IconProblem::as_str),
            case["problem"].as_str(),
            "{}",
            text(case, "name")
        );
    }
}

/// The strings of a list.
fn words(value: &Value) -> Vec<&str> {
    let list = value.as_array().unwrap();
    list.iter().map(|v| v.as_str().unwrap()).collect()
}

#[test]
fn message_vectors() {
    // L-5.9-28 to L-5.9-32, L-5.9-34, L-5.9-35, L-5.9-38, L-5.9-42, L-5.9-44, L-5.9-45, L-5.9-50
    use lantern_protocol::generated::models::{Message, MessageImage};
    use lantern_protocol::icon::IconProblem;
    use lantern_protocol::messages::{
        Abilities, link_host, message_image_problem, plain_rich, shown,
    };

    /// A message with these fields.
    fn message(more: &Value) -> Message {
        let mut doc = json!({
            "id": "m_1", "from": "server", "created": "2026-12-22T18:00:00Z", "body": "Hello",
        });
        for (key, value) in more.as_object().unwrap() {
            doc[key] = value.clone();
        }
        serde_json::from_value(doc).unwrap()
    }

    let file = vectors("messages");
    for case in file["rich"].as_array().unwrap() {
        let name = text(case, "name");
        // As a message gives them: a list that is not of blocks is absent.
        let rich = message(&json!({ "rich": case["rich"] })).rich;
        let plain = rich.as_deref().and_then(plain_rich);
        assert_eq!(json!(plain.is_some()), case["readable"], "{name}");
        if case["status"] == 201 {
            assert_eq!(plain.as_deref(), case["plain"].as_str(), "{name}");
        }
    }
    for case in file["links"].as_array().unwrap() {
        let host = link_host(text(case, "url"));
        assert_eq!(
            host.as_deref(),
            case["host"].as_str(),
            "{}",
            text(case, "name")
        );
    }
    for case in file["shown"].as_array().unwrap() {
        let message: Message = serde_json::from_value(case["message"].clone()).unwrap();
        let client = &case["client"];
        let got = shown(
            &message,
            &Abilities {
                actions: &words(&client["actions"]),
                screens: &words(&client["screens"]),
                most: text(client, "most"),
                opening: client["opening"].as_bool().unwrap(),
                playing: client["playing"].as_bool().unwrap(),
            },
        );
        let got = json!({
            "level": got.level, "badge": got.badge, "display": got.display,
            "text": if got.rich { "rich" } else { "body" },
            "actions": got.actions, "stop": got.stop,
        });
        assert_eq!(got, case["shown"], "{}", text(case, "name"));
    }
    for case in file["images"].as_array().unwrap() {
        let mut image = case["image"].clone();
        image["url"] = Value::from("/i");
        let image: MessageImage = serde_json::from_value(image).unwrap();
        let data = from_base64(text(case, "data")).unwrap();
        assert_eq!(
            message_image_problem(&image, &data).map(IconProblem::as_str),
            case["problem"].as_str(),
            "{}",
            text(case, "name")
        );
    }

    // A client never fails on a part it cannot read.
    for odd in [
        json!([{"kind": "paragraph"}]),
        json!([{"kind": "paragraph", "runs": [3]}]),
        json!([{"kind": "paragraph", "runs": [{"text": 3}]}]),
        json!([{"kind": "list", "items": 3}]),
        json!([{"kind": "list", "items": ["x"]}]),
        json!([3]),
        json!("Hello"),
    ] {
        let odd = message(&json!({
            "rich": odd,
            "actions": [
                {"kind": "link"},
                {"kind": "link", "url": 3},
                {"kind": "open_screen", "screen": ["updates"]},
            ],
        }));
        let every = Abilities {
            actions: &lantern_protocol::messages::ACTION_KINDS,
            screens: &lantern_protocol::messages::SCREENS,
            most: "unknown",
            ..Abilities::default()
        };
        let got = shown(&odd, &every);
        assert_eq!(
            (got.rich, got.actions, got.level, got.display),
            (false, vec![], "info", "brief")
        );
    }
}
