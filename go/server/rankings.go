// SPDX-License-Identifier: MIT

package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/fold"
)

// The rankings of a server's games (SPEC.md § 5.10, § 6.5): what its accounts play, have and download the most, counted
// from those who agreed to it, once a week.
//
// CountRankings is the rule, on plain values; TelemetryRecords.Rankings keeps the week's, and the server gives them as
// sections. Accounts are counted, never their minutes nor their consoles (L-5.10-51), and what is kept is the order
// alone: neither who, nor how many, nor how much (L-5.10-53).

const (
	// RankingWeeks is the weeks of a ranking's period, all of them over.
	RankingWeeks = 4
	// RankingMinutes is the minutes over the period from which an account counts for a game.
	RankingMinutes = 30
	// FewestRanked and MostRanked are the apps of a ranking, as a caller gets it: with fewer, it is not given.
	FewestRanked, MostRanked = 3, 20
)

// rankingTitles are what the rankings are called until Options.RankingTitles says otherwise.
var rankingTitles = map[string]string{
	"most-played": "Most played", "rising": "Rising", "most-installed": "Most installed", "most-downloaded": "Most downloaded",
}

// Game is a game: its platform and its title id.
type Game struct{ Platform, TitleID string }

// RankingShare is what a console sent, for the rankings: its uses in effect, the number of accounts its user was told (0
// when none was), and those sections of its document, nil when they are not known.
type RankingShare struct {
	User, Platform, Console, DeviceID string
	Uses                              []string
	RankingsAccounts                  int64
	Play                              *lantern.TelemetryPlay
	Apps                              []lantern.TelemetryApp
}

// RankingDownload is a game that a device of an account downloaded, from its activity (SPEC.md § 5.8).
type RankingDownload struct {
	User, DeviceID string
	Time           time.Time
	Game           Game
}

// RankingInput is what CountRankings counts.
type RankingInput struct {
	// Shares are what the consoles sent: only those with the use `rankings`, whose user was told Accounts or fewer, are
	// read (L-5.10-49).
	Shares []RankingShare
	// Accounts is how many accounts a game needs (L-5.10-52): 1 or more.
	Accounts int
	// Day is the day of the count, in UTC.
	Day time.Time
	// Names are the library's games, the only ones ranked: those that are equal come in the order of their names.
	Names map[Game]string
	// Downloads count for the devices with the use `downloads` too. WholePeriod says that the activity they come from
	// goes back to the first day of the period: when it does not, there is no `most-downloaded`.
	Downloads   []RankingDownload
	WholePeriod bool
}

// Rankings are those counted on the day Calculated (2026-12-21), over the weeks FirstWeek to LastWeek: by kind
// (lantern.RankingKinds), the games in order. Accounts is how many each game had at least.
type Rankings struct {
	Calculated          string
	FirstWeek, LastWeek string
	Accounts            int
	Kinds               map[string][]Game
}

// keptRankings are rankings as a store keeps them: the same as the Python library's.
type keptRankings struct {
	Calculated string                 `json:"calculated"`
	Period     []string               `json:"period"`
	Accounts   int                    `json:"accounts"`
	Kinds      map[string][][2]string `json:"kinds"`
}

func (r *Rankings) text() ([]byte, error) {
	kept := keptRankings{r.Calculated, []string{r.FirstWeek, r.LastWeek}, r.Accounts, map[string][][2]string{}}
	for kind, games := range r.Kinds {
		kept.Kinds[kind] = [][2]string{}
		for _, g := range games {
			kept.Kinds[kind] = append(kept.Kinds[kind], [2]string{g.Platform, g.TitleID})
		}
	}
	return json.Marshal(kept)
}

// rankingsOf is what a store kept of text; nil for anything else, which is counted again.
func rankingsOf(raw []byte) *Rankings {
	var kept keptRankings
	if json.Unmarshal(raw, &kept) != nil || len(kept.Period) != 2 || kept.Kinds == nil {
		return nil
	}
	out := &Rankings{kept.Calculated, kept.Period[0], kept.Period[1], kept.Accounts, map[string][]Game{}}
	for kind, games := range kept.Kinds {
		out.Kinds[kind] = make([]Game, 0, len(games))
		for _, g := range games {
			out.Kinds[kind] = append(out.Kinds[kind], Game{g[0], g[1]})
		}
	}
	return out
}

// rankingPeriod is the first day of the period of what is counted on day, and its weeks, all over by then; with back, of
// the one so many periods before.
func rankingPeriod(day time.Time, back int) (time.Time, []string) {
	year, month, date := day.UTC().Date()
	monday := time.Date(year, month, date-(int(day.UTC().Weekday())+6)%7, 0, 0, 0, 0, time.UTC)
	first := monday.AddDate(0, 0, -7*RankingWeeks*(back+1))
	weeks := make([]string, RankingWeeks)
	for n := range weeks {
		weeks[n] = lantern.WeekOf(first.AddDate(0, 0, 7*n))
	}
	return first, weeks
}

// voters are accounts, each once.
type voters map[string]bool

// vote counts an account for a game.
func vote(counted map[Game]voters, game Game, user string) {
	if counted[game] == nil {
		counted[game] = voters{}
	}
	counted[game][user] = true
}

type rankedConsole struct{ user, platform, console string }

// playedMinutes are the minutes that the consoles sent, by game and week.
type playedMinutes map[struct {
	rankedConsole
	titleID, week string
}]int64

// players are, by game, the accounts that played it for RankingMinutes or more in these weeks, all their consoles added
// up; with consoles, on those alone.
func (p playedMinutes) players(weeks []string, consoles map[rankedConsole]bool) map[Game]voters {
	type played struct {
		user string
		game Game
	}
	sums := map[played]int64{}
	for key, minutes := range p {
		if slices.Contains(weeks, key.week) && (consoles == nil || consoles[key.rankedConsole]) {
			sums[played{key.user, Game{key.platform, key.titleID}}] += minutes
		}
	}
	out := map[Game]voters{}
	for key, minutes := range sums {
		if minutes >= RankingMinutes {
			vote(out, key.game, key.user)
		}
	}
	return out
}

// coversWhole is whether play says all of these weeks.
func coversWhole(play *lantern.TelemetryPlay, weeks []string) bool {
	first, ok1 := lantern.WeekStart(play.FirstWeek)
	last, ok2 := lantern.WeekStart(play.LastWeek)
	return ok1 && ok2 && !slices.ContainsFunc(weeks, func(week string) bool {
		day, _ := lantern.WeekStart(week)
		return day.Before(first) || day.After(last) || slices.Contains(play.Partial, week)
	})
}

// CountRankings are the rankings of in: the games that enough accounts count for, in order.
func CountRankings(in RankingInput) Rankings {
	_, now := rankingPeriod(in.Day, 0)
	_, before := rankingPeriod(in.Day, 1)

	// ordered are the games with enough accounts, by what each is worth, of which only what is above 0.
	ordered := func(counted map[Game]voters, worth func(Game) int) []Game {
		kept := []Game{}
		for g, who := range counted {
			if _, held := in.Names[g]; held && len(who) >= in.Accounts && worth(g) > 0 {
				kept = append(kept, g)
			}
		}
		slices.SortFunc(kept, func(a, b Game) int {
			return cmp.Or(worth(b)-worth(a), strings.Compare(fold.Case(in.Names[a]), fold.Case(in.Names[b])),
				strings.Compare(a.Platform, b.Platform), strings.Compare(a.TitleID, b.TitleID))
		})
		return kept
	}
	byAccounts := func(counted map[Game]voters) []Game {
		return ordered(counted, func(g Game) int { return len(counted[g]) })
	}

	minutes := playedMinutes{}
	// Whoever's document does not say all of both periods would rise, or fall, for that alone. Of two apps of one
	// console, one that covers all of it is enough.
	whole := map[rankedConsole]bool{}
	installed := map[Game]voters{}
	type device struct{ user, id string }
	downloading := map[device]bool{}
	for _, s := range in.Shares {
		if !slices.Contains(s.Uses, "rankings") || s.RankingsAccounts < 1 || s.RankingsAccounts > int64(in.Accounts) {
			continue
		}
		if slices.Contains(s.Uses, "downloads") {
			downloading[device{s.User, s.DeviceID}] = true
		}
		for _, a := range s.Apps {
			if a.Type == "base" {
				vote(installed, Game{s.Platform, a.TitleID}, s.User)
			}
		}
		if s.Play == nil {
			continue
		}
		console := rankedConsole{s.User, s.Platform, s.Console}
		if coversWhole(s.Play, slices.Concat(before, now)) {
			whole[console] = true
		}
		for _, t := range s.Play.Titles {
			for week, n := range t.Weeks { // two apps of one console tell the same minutes: the greater
				key := struct {
					rankedConsole
					titleID, week string
				}{console, t.TitleID, week}
				minutes[key] = max(minutes[key], n)
			}
		}
	}

	current, past := minutes.players(now, whole), minutes.players(before, whole)
	out := Rankings{Calculated: in.Day.UTC().Format(time.DateOnly), FirstWeek: now[0], LastWeek: now[RankingWeeks-1], Accounts: in.Accounts,
		Kinds: map[string][]Game{
			"most-played":    byAccounts(minutes.players(now, nil)),
			"rising":         ordered(current, func(g Game) int { return len(current[g]) - len(past[g]) }),
			"most-installed": byAccounts(installed),
		}}
	if in.WholePeriod {
		got := map[Game]voters{}
		for _, d := range in.Downloads {
			if downloading[device{d.User, d.DeviceID}] && slices.Contains(now, lantern.WeekOf(d.Time.UTC())) {
				vote(got, d.Game, d.User)
			}
		}
		out.Kinds["most-downloaded"] = byAccounts(got)
	}
	return out
}

// Rankings are the rankings of the week, as the settings show them; nil without the use `rankings`. They are counted the
// first time they are asked for in a week and kept until the next (L-5.10-54), but counted again when the owner raised
// the number of accounts; a lower one waits for the next week, and people agree to it first.
//
// names are the library's games, the only ones ranked. downloads gives what these accounts downloaded since first, and is
// asked only of those who agreed to it (L-5.10-41): whole is false when the activity does not go back that far, and a nil
// downloads is the same. Server.Rankings gives both.
func (t *TelemetryRecords) Rankings(ctx context.Context, names map[Game]string, downloads func(ctx context.Context, first time.Time, users []string) (found []RankingDownload, whole bool, err error)) (*Rankings, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.settings
	if !s.ranks() {
		return nil, t.sweepWhenDueLocked(ctx)
	}
	raw, err := t.store.Rankings(ctx)
	if err != nil {
		return nil, err
	}
	today := t.now()
	first, weeks := rankingPeriod(today, 0)
	found := rankingsOf(raw)
	if found == nil || found.FirstWeek != weeks[0] || found.LastWeek != weeks[RankingWeeks-1] || found.Accounts < s.RankingsAccounts {
		if err := t.sweepLocked(ctx); err != nil {
			return nil, err
		}
		in := RankingInput{Accounts: s.RankingsAccounts, Day: today, Names: names}
		if in.Shares, err = t.sharesLocked(ctx); err != nil {
			return nil, err
		}
		if downloads != nil {
			users := map[string]bool{}
			for _, share := range in.Shares {
				if slices.Contains(share.Uses, "downloads") {
					users[share.User] = true
				}
			}
			if in.Downloads, in.WholePeriod, err = downloads(ctx, first, slices.Sorted(maps.Keys(users))); err != nil {
				return nil, err
			}
		}
		counted := CountRankings(in)
		if raw, err = counted.text(); err != nil {
			return nil, err
		}
		if err := t.store.KeepRankings(ctx, raw); err != nil {
			return nil, err
		}
		found = &counted
	}
	shown := map[string][]Game{}
	for kind, games := range found.Kinds {
		if slices.Contains(s.Rankings, kind) && s.reads(kind) {
			shown[kind] = slices.DeleteFunc(games, func(g Game) bool { return slices.Contains(s.Unranked, g) })
		}
	}
	found.Kinds = shown
	return found, nil
}

// reads is whether the server still asks for what a ranking of this kind is counted from.
func (t TelemetrySettings) reads(kind string) bool {
	switch kind {
	case "most-played", "rising":
		return slices.Contains(t.Sections, "play")
	case "most-installed":
		return slices.Contains(t.Sections, "apps")
	}
	return slices.Contains(t.Uses, "downloads")
}

// sharesLocked are what the consoles sent for the rankings.
func (t *TelemetryRecords) sharesLocked(ctx context.Context) ([]RankingShare, error) {
	entries, err := t.store.Entries(ctx, "")
	if err != nil {
		return nil, err
	}
	var out []RankingShare
	for _, e := range entries {
		if !slices.Contains(e.Uses, "rankings") {
			continue
		}
		kept, err := t.sectionsLocked(ctx, e.TelemetryKey)
		if err != nil {
			return nil, err
		}
		out = append(out, RankingShare{User: e.User, Platform: e.Platform, Console: e.Console, DeviceID: e.DeviceID, Uses: e.Uses,
			RankingsAccounts: e.RankingsAccounts, Play: kept.Play, Apps: kept.Apps})
	}
	return out, nil
}

// The server's.

func (s *Server) setupRankings(opts Options) error {
	s.rankingTitles = map[string]localized{}
	for kind, title := range rankingTitles {
		s.rankingTitles[kind] = localized{many: map[string]string{"en": title}}
	}
	for kind, titles := range opts.RankingTitles {
		if !slices.Contains(lantern.RankingKinds, kind) {
			return fmt.Errorf("lantern: RankingTitles are of %v, not %q", lantern.RankingKinds, kind)
		}
		if len(titles) == 0 {
			return fmt.Errorf("lantern: RankingTitles of %s are empty", kind)
		}
		for language, title := range titles {
			if language == "" || !oneLine(title) {
				return errors.New("lantern: RankingTitles are titles by language, each on one line")
			}
		}
		s.rankingTitles[kind] = localized{many: maps.Clone(titles)}
	}
	return nil
}

// ranks is whether this server ranks its games: the use `rankings` of its telemetry.
func (s *Server) ranks() bool { return s.telemetry != nil && s.telemetry.Settings().ranks() }

// Rankings are the rankings of the week, whole, for the server's own pages: a caller gets of each what it may see. They
// are nil without the use `rankings`. The first call of a week counts them: make one each Monday (UTC), or the activity,
// kept for Options.ActivityDays, may no longer hold the four weeks that `most-downloaded` needs.
func (s *Server) Rankings(ctx context.Context) (*Rankings, error) {
	found, _, err := s.ranked(ctx)
	return found, err
}

// ranked are the rankings, and the app that stands for each game: its newest base.
func (s *Server) ranked(ctx context.Context) (*Rankings, map[Game]lantern.App, error) {
	if !s.ranks() {
		return nil, nil, nil
	}
	apps, err := s.lib.Apps(ctx)
	if err != nil {
		return nil, nil, err
	}
	bases, names := map[Game]lantern.App{}, map[Game]string{}
	for _, a := range apps {
		if a.Type != "base" || a.Platform == "web" {
			continue
		}
		g := Game{a.Platform, a.TitleID}
		if had, ok := bases[g]; ok && had.VersionCode >= a.VersionCode {
			continue
		}
		bases[g], names[g] = a, a.TitleID
		if a.Name != nil && *a.Name != "" {
			names[g] = *a.Name
		}
	}
	if source := s.titleSource(); source != nil {
		titles, err := source.Titles(ctx, nil)
		if err != nil {
			return nil, nil, err
		}
		for _, t := range titles {
			if g := (Game{t.Platform, t.TitleID}); names[g] != "" {
				names[g] = t.Name
			}
		}
	}
	found, err := s.telemetry.Rankings(ctx, names, s.downloadsSince)
	if found != nil && s.activity == nil { // turned off since they were counted
		delete(found.Kinds, "most-downloaded")
	}
	return found, bases, err
}

// downloadsSince are what these accounts downloaded since first; false when the activity does not go back that far.
func (s *Server) downloadsSince(ctx context.Context, first time.Time, users []string) ([]RankingDownload, bool, error) {
	if s.activity == nil || s.now().Sub(first) > time.Duration(s.activityDays)*day {
		return nil, false, nil
	}
	var out []RankingDownload
	for _, user := range users {
		items, err := s.activity.Activity(ctx, user, first.Add(-time.Second))
		if err != nil {
			return nil, false, err
		}
		for _, i := range items {
			if i.Kind == "download" && i.Platform != "" && i.TitleID != "" {
				out = append(out, RankingDownload{User: user, DeviceID: i.DeviceID, Time: i.Time, Game: Game{i.Platform, i.TitleID}})
			}
		}
	}
	return out, true, nil
}

// rankingSections are the rankings as the caller gets them (L-6.5-3): none without an account (L-5.10-55), nor of fewer
// than FewestRanked games it may see.
func (s *Server) rankingSections(r *http.Request, platform string) ([]lantern.Section, error) {
	c := callerOf(r)
	if c.state == "anonymous" {
		return nil, nil
	}
	found, bases, err := s.ranked(r.Context())
	if err != nil || found == nil {
		return nil, err
	}
	hide, err := s.hider(r, c)
	if err != nil {
		return nil, err
	}
	var out []lantern.Section
	for _, kind := range lantern.RankingKinds {
		var ids []string
		for _, g := range found.Kinds[kind] {
			if app, held := bases[g]; held && (platform == "" || g.Platform == platform) && !hide(g.Platform, g.TitleID) && len(ids) < MostRanked {
				ids = append(ids, app.ID)
			}
		}
		if len(ids) < FewestRanked {
			continue
		}
		title := s.rankingTitles[kind]
		section := lantern.Section{ID: "ranking-" + kind, Title: title.in(title.language(languagesOf(r), s.language)), Apps: ids,
			Kind: ptr(kind), Calculated: ptr(found.Calculated)}
		if kind != "most-installed" {
			section.Period = &lantern.SectionsSectionsPeriod{FirstWeek: found.FirstWeek, LastWeek: found.LastWeek}
		}
		out = append(out, section)
	}
	return out, nil
}
