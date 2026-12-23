//! The rankings of a server's games (SPEC.md § 5.10, § 6.5): what its accounts
//! play, have and download the most, counted from those who agreed to it, once
//! a week.
//!
//! [`count`] is the rule, on plain values; [`Server::rankings`] gives the
//! week's, which the telemetry's store keeps, and `<base>/v1/sections` gives
//! them to the accounts. Accounts are counted, never their minutes nor their
//! consoles (L-5.10-51), and what is kept is the order alone: neither who, nor
//! how many, nor how much (L-5.10-53).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;

use serde_json::{Map, Value, json};

use super::auth::{Caller, State, StoreError};
use super::{Problem, Request, Server};
use crate::generated::models::{App, Section, SectionsSectionsPeriod};
use crate::homebrew::caseless_key;
use crate::sync::civil_from_days;
use crate::telemetry::{RANKINGS, WEEKS, monday_of, week_day, week_of_day};

/// The weeks of a ranking's period, all of them over.
pub const PERIOD_WEEKS: i64 = 4;
/// The minutes over the period from which an account counts for a game.
pub const PLAYED_MINUTES: i64 = 30;
/// The fewest apps of a ranking, as a caller gets it: with fewer, it is not given.
pub const FEWEST_APPS: usize = 3;
/// The most apps of a ranking, as a caller gets it.
pub const MOST_APPS: usize = 20;
const DAY: i64 = 86_400;

/// A game.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Game {
    /// The platform.
    pub platform: String,
    /// The title id.
    pub title_id: String,
}

impl Game {
    /// The game of a platform.
    #[must_use]
    pub fn new(platform: &str, title_id: &str) -> Self {
        Self {
            platform: platform.to_owned(),
            title_id: title_id.to_owned(),
        }
    }
}

/// What a console sent, for the rankings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Shared {
    /// The account.
    pub account: String,
    /// The platform.
    pub platform: String,
    /// The console's id.
    pub console: String,
    /// The id of the device that sent it.
    pub device_id: String,
    /// The uses in effect.
    pub uses: Vec<String>,
    /// The number of accounts its user was told.
    pub rankings_accounts: Option<i64>,
    /// The section `play` of its document; `None` when it is not known.
    pub play: Option<Value>,
    /// The section `apps` of its document; `None` when it is not known.
    pub apps: Option<Value>,
}

/// A game that a device of an account downloaded, from its activity (SPEC.md § 5.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    /// The account.
    pub account: String,
    /// The device's id.
    pub device_id: String,
    /// When, in Unix seconds.
    pub time: i64,
    /// The game.
    pub game: Game,
}

/// The rankings of a week.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rankings {
    /// The day they were counted, `2026-12-21`.
    pub calculated: String,
    /// The first week of the period.
    pub first_week: String,
    /// Its last.
    pub last_week: String,
    /// How many accounts each game had at least.
    pub accounts: u32,
    /// By kind, one of [`RANKINGS`], the games in order.
    pub kinds: BTreeMap<String, Vec<Game>>,
}

impl Rankings {
    /// The rankings as a store keeps them.
    #[must_use]
    pub fn to_json(&self) -> Map<String, Value> {
        let kinds: Map<String, Value> = self
            .kinds
            .iter()
            .map(|(kind, games)| {
                let games = games.iter().map(|g| json!([g.platform, g.title_id]));
                (kind.clone(), games.collect())
            })
            .collect();
        Map::from_iter([
            ("calculated".to_owned(), json!(self.calculated)),
            (
                "period".to_owned(),
                json!([self.first_week, self.last_week]),
            ),
            ("accounts".to_owned(), json!(self.accounts)),
            ("kinds".to_owned(), Value::Object(kinds)),
        ])
    }

    /// What a store kept of [`to_json`](Self::to_json); `None` for anything else,
    /// which is counted again.
    #[must_use]
    pub fn from_json(data: &Map<String, Value>) -> Option<Self> {
        let pair = |value: &Value| match value.as_array()?.as_slice() {
            [one, other] => Some((one.as_str()?.to_owned(), other.as_str()?.to_owned())),
            _ => None,
        };
        let (first_week, last_week) = pair(data.get("period")?)?;
        let game =
            |value: &Value| pair(value).map(|(platform, title_id)| Game { platform, title_id });
        let kinds = data.get("kinds")?.as_object()?.iter();
        Some(Self {
            calculated: data.get("calculated")?.as_str()?.to_owned(),
            first_week,
            last_week,
            accounts: u32::try_from(data.get("accounts")?.as_u64()?).ok()?,
            kinds: kinds
                .filter_map(|(kind, games)| {
                    let games = games.as_array()?.iter().filter_map(game).collect();
                    Some((kind.clone(), games))
                })
                .collect(),
        })
    }
}

/// The days of the period of what is counted on `day`; with `back`, of the one
/// so many periods before.
fn days_of_period(day: i64, back: i64) -> Range<i64> {
    let end = monday_of(day) - 7 * PERIOD_WEEKS * back;
    end - 7 * PERIOD_WEEKS..end
}

/// The weeks of the period of what is counted at `now`, in Unix seconds, all
/// over by then.
#[must_use]
pub fn period_of(now: i64) -> Vec<String> {
    let days = days_of_period(now.div_euclid(DAY), 0);
    days.step_by(7).map(week_of_day).collect()
}

/// A console of an account: the account, the platform, the console.
type Console<'a> = (&'a str, &'a str, &'a str);
/// The accounts that count for each game.
type Counted<'a> = HashMap<Game, HashSet<&'a str>>;

/// The minutes that the consoles sent, by game and by week, a week being its Monday.
#[derive(Default)]
struct Play<'a> {
    minutes: HashMap<(Console<'a>, &'a str, i64), i64>,
    /// The weeks that each document of a console covers whole.
    covered: HashMap<Console<'a>, Vec<HashSet<i64>>>,
}

fn listed(value: Option<&Value>) -> impl Iterator<Item = &Value> {
    value.and_then(Value::as_array).into_iter().flatten()
}

impl<'a> Play<'a> {
    fn of(agreed: &[&'a Shared]) -> Self {
        let mut out = Self::default();
        for sent in agreed {
            let Some(play) = &sent.play else {
                continue;
            };
            let console = (&*sent.account, &*sent.platform, &*sent.console);
            let monday = |key: &str| play.get(key).and_then(Value::as_str).and_then(week_day);
            if let (Some(first), Some(last)) = (monday("first_week"), monday("last_week")) {
                let mut weeks: HashSet<i64> = (first..=last)
                    .step_by(7)
                    .take(usize::try_from(WEEKS).unwrap_or_default())
                    .collect();
                for partial in listed(play.get("partial")) {
                    if let Some(monday) = partial.as_str().and_then(week_day) {
                        weeks.remove(&monday);
                    }
                }
                out.covered.entry(console).or_default().push(weeks);
            }
            for title in listed(play.get("titles")) {
                let id = title.get("title_id").and_then(Value::as_str);
                let weeks = title.get("weeks").and_then(Value::as_object);
                let (Some(id), Some(weeks)) = (id, weeks) else {
                    continue;
                };
                for (week, minutes) in weeks {
                    if let (Some(monday), Some(n)) = (week_day(week), minutes.as_i64()) {
                        // Two apps of one console tell the same minutes: the greater.
                        let kept = out.minutes.entry((console, id, monday)).or_default();
                        *kept = n.max(*kept);
                    }
                }
            }
        }
        out
    }

    /// The consoles one of whose documents covers all of these days.
    fn whole(&self, days: &Range<i64>) -> HashSet<Console<'a>> {
        let all = |weeks: &HashSet<i64>| days.clone().step_by(7).all(|w| weeks.contains(&w));
        let covered = self.covered.iter();
        covered
            .filter(|(_, sent)| sent.iter().any(all))
            .map(|(console, _)| *console)
            .collect()
    }

    /// By game, the accounts that played it for [`PLAYED_MINUTES`] or more in
    /// these days, all their consoles added up; with `consoles`, on those alone.
    fn players(&self, days: &Range<i64>, consoles: Option<&HashSet<Console<'a>>>) -> Counted<'a> {
        let mut sums: HashMap<(&'a str, &'a str, &'a str), i64> = HashMap::new();
        for ((console, title_id, week), minutes) in &self.minutes {
            if days.contains(week) && consoles.is_none_or(|those| those.contains(console)) {
                let sum = sums.entry((console.0, console.1, *title_id)).or_default();
                *sum = sum.saturating_add(*minutes);
            }
        }
        let mut out = Counted::new();
        for ((account, platform, title_id), minutes) in sums {
            if minutes >= PLAYED_MINUTES {
                let game = Game::new(platform, title_id);
                out.entry(game).or_default().insert(account);
            }
        }
        out
    }
}

/// The rankings counted at `now`, in Unix seconds, of the games that `accounts`
/// accounts or more count for (L-5.10-52).
///
/// Of `shared`, only what has the use `rankings` in effect is read, from a user
/// who was told `accounts` or fewer (L-5.10-49). `names` are the library's
/// games, the only ones ranked: those that are equal come in the order of their
/// names. `downloads` count for the devices with the use `downloads` too; `None`
/// says that the activity does not go back to the first day of the period, and
/// there is then no `most-downloaded`.
#[must_use]
pub fn count<S: std::hash::BuildHasher>(
    shared: &[Shared],
    accounts: u32,
    now: i64,
    names: &HashMap<Game, String, S>,
    downloads: Option<&[Download]>,
) -> Rankings {
    let has = |sent: &Shared, word: &str| sent.uses.iter().any(|u| u == word);
    let agreed: Vec<&Shared> = shared
        .iter()
        .filter(|s| {
            let told = s.rankings_accounts;
            has(s, "rankings") && told.is_some_and(|told| told <= i64::from(accounts))
        })
        .collect();
    let today = now.div_euclid(DAY);
    let (current, before) = (days_of_period(today, 0), days_of_period(today, 1));
    // Those with enough accounts, by their worth, of which only what is above 0.
    let enough = usize::try_from(accounts).unwrap_or(usize::MAX);
    let ordered = |counted: Counted<'_>, less: &Counted<'_>| -> Vec<Game> {
        let mut kept: Vec<_> = counted
            .into_iter()
            .filter(|(_, who)| who.len() >= enough)
            .filter_map(|(game, who)| {
                let fewer = less.get(&game).map_or(0, HashSet::len);
                let worth = who.len().checked_sub(fewer).filter(|n| *n > 0)?;
                Some((Reverse(worth), caseless_key(names.get(&game)?), game))
            })
            .collect();
        kept.sort();
        kept.into_iter().map(|(_, _, game)| game).collect()
    };
    let none = Counted::new();

    let play = Play::of(&agreed);
    // Whoever's document does not say all of both periods would rise, or fall, for that alone.
    // Of two apps of one console, one that covers all of it is enough.
    let whole = play.whole(&(before.start..current.end));
    let past = play.players(&before, Some(&whole));
    let mut installed = Counted::new();
    for sent in &agreed {
        for app in listed(sent.apps.as_ref()) {
            let text = |key: &str| app.get(key).and_then(Value::as_str);
            if let (Some("base"), Some(id)) = (text("type"), text("title_id")) {
                let game = Game::new(&sent.platform, id);
                installed.entry(game).or_default().insert(&sent.account);
            }
        }
    }
    let mut kinds = BTreeMap::from([
        (
            "most-played".to_owned(),
            ordered(play.players(&current, None), &none),
        ),
        (
            "rising".to_owned(),
            ordered(play.players(&current, Some(&whole)), &past),
        ),
        ("most-installed".to_owned(), ordered(installed, &none)),
    ]);
    if let Some(downloads) = downloads {
        let devices: HashSet<(&str, &str)> = agreed
            .iter()
            .filter(|s| has(s, "downloads"))
            .map(|s| (&*s.account, &*s.device_id))
            .collect();
        let mut got = Counted::new();
        for download in downloads {
            if devices.contains(&(&*download.account, &*download.device_id))
                && current.contains(&download.time.div_euclid(DAY))
            {
                let game = download.game.clone();
                got.entry(game).or_default().insert(&download.account);
            }
        }
        kinds.insert("most-downloaded".to_owned(), ordered(got, &none));
    }
    let (year, month, day) = civil_from_days(today);
    Rankings {
        calculated: format!("{year:04}-{month:02}-{day:02}"),
        first_week: week_of_day(current.start),
        last_week: week_of_day(current.end - 7),
        accounts,
        kinds,
    }
}

/// What a ranking is called until the server's owner says otherwise.
fn title_of(kind: &str) -> &'static str {
    match kind {
        "most-played" => "Most played",
        "rising" => "Rising",
        "most-installed" => "Most installed",
        _ => "Most downloaded",
    }
}

impl Server {
    /// Whether the library has shelves of its own.
    pub(super) fn curates(&self) -> bool {
        self.lib.offers("sections")
    }

    /// Whether this server ranks its games: the use `rankings` of its telemetry.
    pub(super) fn ranks(&self) -> bool {
        self.telemetry().is_some_and(|t| t.settings().ranks())
    }

    /// The rankings of the week, whole, for the server's own pages: a caller
    /// gets of each what it may see. `None` without the use `rankings`
    /// ([`Options::telemetry_settings`](super::Options::telemetry_settings)).
    ///
    /// The first call of a week counts them: make one each Monday (UTC), or the
    /// activity, kept for [`Options::activity_days`](super::Options::activity_days),
    /// may no longer hold the four weeks that `most-downloaded` needs.
    ///
    /// # Errors
    ///
    /// A [`Problem`] when the library or a store fails:
    /// [`Options::on_error`](super::Options::on_error) is told why.
    pub fn rankings(&self) -> Result<Option<Rankings>, Problem> {
        Ok(self.ranked(&Request::internal())?.0)
    }

    /// The rankings, and the app that stands for each game: its newest base.
    fn ranked(&self, request: &Request) -> Result<(Option<Rankings>, HashMap<Game, App>), Problem> {
        let mut bases: HashMap<Game, App> = HashMap::new();
        let Some(records) = self.telemetry().filter(|_| self.ranks()) else {
            return Ok((None, bases));
        };
        for app in self.apps(request)? {
            let game = Game::new(&app.platform, &app.title_id);
            let older = |known: &App| app.version_code > known.version_code;
            if app.r#type == "base" && bases.get(&game).is_none_or(older) {
                bases.insert(game, app);
            }
        }
        let mut names: HashMap<Game, String> = bases
            .iter()
            .map(|(game, app)| {
                let name = app.name.as_ref().unwrap_or(&app.title_id);
                (game.clone(), name.clone())
            })
            .collect();
        if self.lib.offers("titles") {
            for title in self.lib.titles(&[]).map_err(|e| self.fail(request, e))? {
                if let Some(name) = names.get_mut(&Game::new(&title.platform, &title.title_id)) {
                    *name = title.name;
                }
            }
        }
        let mut found = records
            .rankings(&names, |since, users| self.downloads(since, users))
            .map_err(|e| self.failed(request, &e.to_string()))?;
        if self.activity.store.is_none()
            && let Some(found) = &mut found
        {
            found.kinds.remove("most-downloaded"); // turned off since they were counted
        }
        Ok((found, bases))
    }

    /// What these accounts downloaded since `since`; `None` when the activity
    /// does not go back that far.
    fn downloads(
        &self,
        since: i64,
        users: &BTreeSet<String>,
    ) -> Result<Option<Vec<Download>>, StoreError> {
        let kept = i64::from(self.activity.days) * DAY;
        let Some(store) = (self.activity.store.as_ref()).filter(|_| self.now() - since <= kept)
        else {
            return Ok(None);
        };
        let mut out = Vec::new();
        for user in users {
            for item in store.activity(user, since - 1)? {
                if let (Some(platform), Some(title_id), "download") =
                    (item.platform, item.title_id, item.kind.as_str())
                {
                    out.push(Download {
                        account: user.clone(),
                        device_id: item.device_id,
                        time: item.time,
                        game: Game { platform, title_id },
                    });
                }
            }
        }
        Ok(Some(out))
    }

    /// The rankings as this caller gets them (L-6.5-3): none without an account
    /// (L-5.10-55), nor of fewer than [`FEWEST_APPS`] games it may see.
    pub(super) fn ranking_sections(
        &self,
        request: &Request,
        caller: &Caller,
        platform: Option<&str>,
    ) -> Result<Vec<Section>, Problem> {
        if caller.state == State::Anonymous {
            return Ok(Vec::new());
        }
        let (Some(mut found), bases) = self.ranked(request)? else {
            return Ok(Vec::new());
        };
        let hider = self.hider(request, caller)?;
        let languages = Self::languages(request);
        let mut out = Vec::new();
        for kind in RANKINGS {
            let games = found.kinds.remove(kind).unwrap_or_default();
            let apps: Vec<String> = games
                .iter()
                .filter(|g| platform.is_none_or(|p| g.platform == p))
                .filter(|g| !hider.hides(&g.platform, &g.title_id))
                .filter_map(|g| bases.get(g).map(|app| app.id.clone()))
                .take(MOST_APPS)
                .collect();
            if apps.len() < FEWEST_APPS {
                continue;
            }
            let title = self.ranking_titles.get(kind).map_or(title_of(kind), |t| {
                t.in_language(&t.language_for(&languages, &self.language))
            });
            // What is installed is of one day.
            let period = (kind != "most-installed").then(|| SectionsSectionsPeriod {
                first_week: found.first_week.clone(),
                last_week: found.last_week.clone(),
                extra: Map::new(),
            });
            out.push(Section {
                id: format!("ranking-{kind}"),
                title: title.to_owned(),
                apps,
                kind: Some(kind.to_owned()),
                period,
                calculated: Some(found.calculated.clone()),
                extra: Map::new(),
            });
        }
        Ok(out)
    }
}
