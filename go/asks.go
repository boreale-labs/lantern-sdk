// SPDX-License-Identifier: MIT

package lantern

import (
	"encoding/json"
	"slices"
)

// What a server asks for (SPEC.md § 5.10), and where a pairing stands (§ 5.2), on the client's side. Test vectors:
// vectors/asks.json.
//
// A server's owner may propose a choice of telemetry, a section or a use, or require it: the handshake says so to
// every caller in `asks`, before any token. A client then asks its user before it asks for a code:
//
//	plan := lantern.PlanPairingOf(hello, reads)
//	switch {
//	case plan.Why == "older": // this server requires what this version does not know: update the app
//	case plan.Screen != nil: // the server requires something: the screen first
//		plan = plan.Answered(show(plan.Screen)) // the choices accepted; none when they refused
//	}
//	if plan.Pair {
//		pairing, err := c.Pair(ctx, "Lea's Switch", scopes, client.PairOptions{Agreed: plan.Agreed})
//	}
//
// A server may also require a service (§ 5.12), `app_backups` or `saves` (`groups` it may propose, never require): PlanServices says what to ask first, of the
// services the app offers, and AgreedServices is what goes with the pairing:
//
//	services := lantern.PlanServicesOf(hello, []string{"app_backups", "saves"})
//	if services.Screen != nil {
//		services = services.Answered(show(services.Screen))
//	}
//	if plan.Pair && services.Pair {
//		pairing, err := c.Pair(ctx, "Lea's Switch", scopes,
//			client.PairOptions{Agreed: plan.Agreed, AgreedServices: services.AgreedServices})
//	}
//
// While the code is shown, the client's Pairing.Progress says the state in words and the seconds left
// (ReadPairingState is the rule behind it). None of this does any input or output.

// Services are the services of SPEC.md § 5.12 that this version knows, by their family's name.
var Services = []string{"app_backups", "saves", "telemetry", "messages", "groups"}

// ServicesRequirable are those that may be required: telemetry says its own in `asks.telemetry`, and messages admit
// no level.
var ServicesRequirable = []string{"app_backups", "saves"}

// CodeLife is the longest life of a code, in seconds (SPEC.md § 5.2): an `expires` beyond it is not read.
const CodeLife = 600

// PairingStates are the states a client shows while a device pairs: the first two while it waits, the others once
// it is over.
var PairingStates = []string{"waiting", "seen", "paired", "refused", "expired", "ended"}

// AsksRead is what a client reads of `asks`: the choices of telemetry that the server requires and those it
// proposes, among the ones this version knows, in the specification's order, and Older: whether it requires one
// that this version does not know, in telemetry or in a member that came later (L-5.10-71).
type AsksRead struct {
	Required, Proposed []string
	Older              bool
}

// ReadAsks is `asks` as a client reads it, from the handshake's (Handshake.Asks) or from a problem's
// (ProblemError.Asks); nothing is asked where it is nil. What is not known and not required is skipped.
func ReadAsks(asks *Asks) AsksRead {
	var out AsksRead
	if asks == nil {
		return out
	}
	for _, raw := range asks.Extra { // a member of a later version: it counts only by what it requires
		var said map[string]json.RawMessage
		if json.Unmarshal(raw, &said) == nil && requires(said["required"]) {
			out.Older = true
		}
	}
	said := asks.Telemetry
	if said == nil {
		return out
	}
	known := slices.Concat(TelemetrySections, TelemetryUses)
	offered := ordered(known, slices.Concat(said.Sections, said.Uses)...)
	for _, choice := range said.Required {
		if !slices.Contains(known, choice) {
			out.Older = true
		}
	}
	for _, choice := range offered {
		switch {
		case slices.Contains(said.Required, choice):
			out.Required = append(out.Required, choice)
		case slices.Contains(said.Proposed, choice):
			out.Proposed = append(out.Proposed, choice)
		}
	}
	return out
}

// requires is whether a `required` of a member this version does not know holds anything.
func requires(raw json.RawMessage) bool {
	var value any
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil {
		return false
	}
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case float64:
		return v != 0
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	}
	return true
}

// AsksScreen is what a client asks before the code, where the server requires something (L-5.10-69): Required, the
// lines it marks and locks, saying that to refuse one is not to use this server; Unread, the required sections that
// this app does not read, which are not asked and are no refusal; Proposed, the lines that may start at "Yes",
// saying that the server proposes them; Optional, the others, which start at "No" as before.
//
// HistoryDays counts only with the choice `history` on the screen: the days it is kept, NoLimit without a limit,
// which the screen says, and 0 where history is not on it. RankingsAccounts is there with `rankings`: how many
// accounts a game needs to be in a list (absent in `asks`, 1: L-5.10-47), and 0 where rankings are not on it.
type AsksScreen struct {
	Required, Unread, Proposed, Optional []string
	HistoryDays                          int64
	RankingsAccounts                     int64
}

// PairingPlan is what a client does before it asks for a code (L-5.10-69 to L-5.10-72): Screen, what to ask first,
// nil where the server requires nothing and the client asks once paired, as before; Pair, whether it asks for a
// code now; Agreed, what it sends with the request (client.PairOptions.Agreed), nil for nothing; Why it never will:
// "older" (the server requires a choice that this version does not know: say that the app is older than what this
// server asks) or "refused" (its user refused a required choice: no code is asked for, and nothing is sent,
// L-5.10-70).
type PairingPlan struct {
	Screen *AsksScreen
	Pair   bool
	Agreed []string
	Why    string
}

// PlanPairing is the plan before its user answered, from the handshake's `asks` (nil: absent) and the sections its
// app reads. Where it has a Screen, show it, then take Answered: nothing is agreed to before the act that closes the
// screen (L-5.10-7), and Agreed is sent only after it, to a server that requires something (L-5.10-72).
func PlanPairing(asks *Asks, reads []string) PairingPlan {
	said := ReadAsks(asks)
	if said.Older {
		return PairingPlan{Why: "older"}
	}
	if len(said.Required) == 0 {
		return PairingPlan{Pair: true}
	}
	telemetry := asks.Telemetry
	var mine []string // what this app can be asked: the sections it reads, and every use
	for _, choice := range slices.Concat(TelemetrySections, TelemetryUses) {
		if (slices.Contains(telemetry.Sections, choice) && slices.Contains(reads, choice)) || slices.Contains(telemetry.Uses, choice) {
			mine = append(mine, choice)
		}
	}
	screen := &AsksScreen{Required: []string{}, Unread: []string{}, Proposed: []string{}, Optional: []string{}}
	for _, choice := range said.Required {
		if slices.Contains(mine, choice) {
			screen.Required = append(screen.Required, choice)
		} else {
			screen.Unread = append(screen.Unread, choice)
		}
	}
	for _, choice := range mine {
		switch {
		case slices.Contains(said.Required, choice):
		case slices.Contains(said.Proposed, choice):
			screen.Proposed = append(screen.Proposed, choice)
		default:
			screen.Optional = append(screen.Optional, choice)
		}
	}
	if slices.Contains(mine, "history") {
		screen.HistoryDays = NoLimit // which the screen says
		if telemetry.HistoryDays != nil {
			screen.HistoryDays = *telemetry.HistoryDays
		}
	}
	if slices.Contains(mine, "rankings") {
		screen.RankingsAccounts = 1
		if telemetry.RankingsAccounts != nil && *telemetry.RankingsAccounts >= 1 {
			screen.RankingsAccounts = *telemetry.RankingsAccounts
		}
	}
	return PairingPlan{Screen: screen}
}

// PlanPairingOf is PlanPairing for the handshake a client read, with or without a token.
func PlanPairingOf(hello *Handshake, reads []string) PairingPlan {
	if hello == nil {
		return PlanPairing(nil, reads)
	}
	return PlanPairing(hello.Asks, reads)
}

// Answered is the plan once its user answered on the Screen: accepted are the choices they accepted, none when they
// refused. With every required line accepted, the client asks for a code and sends Agreed; otherwise it asks for
// none, and sends nothing (L-5.10-70). A plan without a Screen is unchanged: there was nothing to answer.
func (p PairingPlan) Answered(accepted []string) PairingPlan {
	if p.Screen == nil {
		return p
	}
	for _, choice := range p.Screen.Required {
		if !slices.Contains(accepted, choice) {
			return PairingPlan{Screen: p.Screen, Why: "refused"}
		}
	}
	return PairingPlan{Screen: p.Screen, Pair: true, Agreed: slices.Clone(p.Screen.Required)}
}

// ServicesScreen is what a client asks before the code, where a service that its app offers is required (L-5.12-6):
// Required, the lines it marks, saying that to refuse one is not to use this server; Proposed, those that may be shown
// as made, saying that the server proposes them; Optional, the others.
type ServicesScreen struct {
	Required, Proposed, Optional []string
}

// ServicesPlan is what a client does of `asks.services` before it asks for a code (L-5.12-6 to L-5.12-8): Screen,
// what to ask first, nil where nothing its app offers is required; Pair, whether it asks for a code now;
// AgreedServices, what it sends with the request (client.PairOptions.AgreedServices), nil for nothing; Why it never
// will: "older" (the server requires a service that this version does not know) or "refused" (its user refused a
// required one). A client asks for a code when this plan and PlanPairing's both say so.
type ServicesPlan struct {
	Screen         *ServicesScreen
	Pair           bool
	AgreedServices []string
	Why            string
}

// PlanServices is the plan before its user answered, from the handshake's `asks` (nil: absent) and the services its
// app offers: those it has and asks the scope of. A service in `proposed` that this version does not know is skipped;
// one in `required`, or that admits no requirement, means an app older than the server (L-5.12-7).
//
// Nothing is sent for `saves` or `app_backups` before an act of its user for this server, proposed or required
// (L-5.12-3): that is the app's to hold, each service on its own (L-5.12-5).
func PlanServices(asks *Asks, offers []string) ServicesPlan {
	if asks == nil || asks.Services == nil {
		return ServicesPlan{Pair: true}
	}
	required, proposed := asks.Services.Required, asks.Services.Proposed
	for _, name := range required {
		if !slices.Contains(ServicesRequirable, name) {
			return ServicesPlan{Why: "older"}
		}
	}
	screen := &ServicesScreen{Required: []string{}, Proposed: []string{}, Optional: []string{}}
	for _, name := range ServicesRequirable {
		switch {
		case !slices.Contains(offers, name):
		case slices.Contains(required, name):
			screen.Required = append(screen.Required, name)
		case slices.Contains(proposed, name):
			screen.Proposed = append(screen.Proposed, name)
		default:
			screen.Optional = append(screen.Optional, name)
		}
	}
	if len(screen.Required) == 0 {
		return ServicesPlan{Pair: true}
	}
	return ServicesPlan{Screen: screen}
}

// PlanServicesOf is PlanServices for the handshake a client read, with or without a token.
func PlanServicesOf(hello *Handshake, offers []string) ServicesPlan {
	if hello == nil {
		return PlanServices(nil, offers)
	}
	return PlanServices(hello.Asks, offers)
}

// Answered is the plan once its user answered on the Screen: accepted are the services they accepted, none when they
// refused. With every required one accepted, the client asks for a code and sends AgreedServices; otherwise it asks
// for none (L-5.12-13). A plan without a Screen is unchanged.
func (p ServicesPlan) Answered(accepted []string) ServicesPlan {
	if p.Screen == nil {
		return p
	}
	for _, name := range p.Screen.Required {
		if !slices.Contains(accepted, name) {
			return ServicesPlan{Screen: p.Screen, Why: "refused"}
		}
	}
	return ServicesPlan{Screen: p.Screen, Pair: true, AgreedServices: slices.Clone(p.Screen.Required)}
}

// PairingProgress is what a client shows while a device pairs (L-5.2-21): State, one of PairingStates, to say in
// words; Left, the seconds left to the code: 0 once it is over, and -1 while it waits where nobody counts.
type PairingProgress struct {
	State string
	Left  int
}

// Over is whether the client stops polling: it says which end it was, and offers a new code.
func (p PairingProgress) Over() bool { return p.State != "waiting" && p.State != "seen" }

// ReadPairingState is what a client shows from a poll's status and its body as LoadJSON gives it (doc, nil without
// one), and counted, the seconds it counts itself since the last `expires` it read (negative: it does not count)
// (L-5.2-19 to L-5.2-21). A 202 without a body, or with a state that this version does not know, is `waiting`; an
// `expires` that cannot be (not 0 to CodeLife) is not read, and the client keeps its own count. A 410 says `refused`
// or `expired` when the server told, `ended` otherwise.
func ReadPairingState(status int, doc any, counted int) PairingProgress {
	said, _ := doc.(map[string]any)
	switch status {
	case 200:
		return PairingProgress{State: "paired"}
	case 410:
		if how, _ := said["pairing"].(string); how == "refused" || how == "expired" {
			return PairingProgress{State: how}
		}
		return PairingProgress{State: "ended"}
	}
	left := max(counted, -1)
	if seconds, ok := integerOf(said["expires"]); ok && seconds >= 0 && seconds <= CodeLife {
		left = int(seconds)
	}
	if left == 0 {
		return PairingProgress{State: "expired"}
	}
	state := "waiting"
	if said["state"] == "seen" {
		state = "seen"
	}
	return PairingProgress{State: state, Left: left}
}
