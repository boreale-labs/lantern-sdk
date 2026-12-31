// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Pairing is a pairing under way (SPEC.md § 5.2). Show Code, Verify and Fingerprint (the short
// fingerprint of the key of the server the client talks to: the user compares it with the one the
// server's page shows), and VerifyComplete as a QR code the client draws, the code and the
// fingerprint kept next to it. Then WaitForPairing, or PollPairing every Interval.
//
// While it waits, Progress is what to show under the code (L-5.2-21): the state in words, and the seconds left,
// counted by a clock that does not jump from the last `expires` the server gave, never from a date. At the end,
// stop polling, say which end it was, and offer a new code: ask for none without that press (Annex B.27).
type Pairing struct {
	Document *lantern.PairingCode
	// Key is the device key the token will be bound to; nil for a bearer-only pairing.
	Key *lantern.SigningKey
	// SPKI is the fingerprint of the key of the server's connection (hex), "" over plain HTTP.
	SPKI     string
	PollURL  string
	Interval time.Duration
	Started  time.Time
	// State is where it stands, as the last poll said: one of lantern.PairingStates ("" before the first: waiting).
	State string
	// OnProgress, when set, is told by WaitForPairing after each poll where the pairing stands and the seconds left
	// (L-5.2-21), and at the end which one it was: `refused`, `expired`, or `ended` when the server did not say.
	OnProgress func(lantern.PairingProgress)

	// told is whether the server said the seconds left, toldLeft, and toldAt when that was read: never with an older
	// server.
	told     bool
	toldAt   time.Time
	toldLeft time.Duration
}

// Code is what the user types or compares.
func (p *Pairing) Code() string { return p.Document.Code }

// Verify is the server's approval page.
func (p *Pairing) Verify() string { return p.Document.Verify }

// VerifyComplete is the QR code's text: Verify with the code in its query.
func (p *Pairing) VerifyComplete() string {
	if p.Document.VerifyComplete != "" {
		return p.Document.VerifyComplete
	}
	return p.Document.Verify
}

// Fingerprint is the short fingerprint of the server's key as this client sees it; "" over plain HTTP.
func (p *Pairing) Fingerprint() string {
	if p.SPKI == "" {
		return ""
	}
	s, _ := lantern.ShortFingerprint(p.SPKI)
	return s
}

// deadline is when the code ends: from the server's last `expires`, or from the code's own. Both times carry the
// reading of a clock that does not jump.
func (p *Pairing) deadline() time.Time {
	if p.told {
		return p.toldAt.Add(p.toldLeft)
	}
	return p.Started.Add(time.Duration(p.Document.Expires) * time.Second)
}

// Left is the time left to the code, by this device's own count; 0 once there is none.
func (p *Pairing) Left() time.Duration { return max(0, time.Until(p.deadline())) }

// Expired reports whether the code has run out.
func (p *Pairing) Expired() bool { return p.Left() <= 0 }

// counted is the whole seconds left by this device's own count.
func (p *Pairing) counted() int { return int(math.Ceil(p.Left().Seconds())) }

// Progress is what to show now: the state and the whole seconds left; `expired` once the count is over, whatever
// the server last said.
func (p *Pairing) Progress() lantern.PairingProgress {
	if found := (lantern.PairingProgress{State: p.State}); p.State != "" && found.Over() {
		return found
	}
	return lantern.ReadPairingState(http.StatusAccepted, map[string]any{"state": p.State}, p.counted())
}

// read takes a poll's answer, its status and its body (nil without one): the state, and the server's `expires` when
// it gave one that can be (L-5.2-19, L-5.2-20).
func (p *Pairing) read(status int, doc any) {
	now, counted := time.Now(), p.counted()
	found := lantern.ReadPairingState(status, doc, counted)
	if !found.Over() && found.Left != counted {
		p.told, p.toldAt, p.toldLeft = true, now, time.Duration(found.Left)*time.Second
	}
	p.State = found.State
}

// PairOptions of Pair.
type PairOptions struct {
	// Key is the device key; when nil, unless Bearer is set, the one Store keeps for this server, else a new one.
	Key *lantern.SigningKey
	// Store is where the app keeps its servers. The key it keeps for this server is sent again, so that a
	// suspension is not lifted by pairing again (SPEC.md § 5.4, § 5.11): only for the same uid, at the same origin
	// or with the pinned key (L-5.4-17, L-5.4-18).
	Store lantern.ServerStore
	// Bearer asks for a token bound to no key (a server may refuse it).
	Bearer bool
	// Invitation is an invitation's code (SPEC.md § 5.5).
	Invitation string
	// App is the client's name and version (SPEC.md § 5.2), which the server shows to its user beside the device.
	App *lantern.ClientApp
	// Agreed: where the server requires something (the handshake's `asks`, SPEC.md § 5.10), the required choices
	// that its user accepted on the screen shown first, lantern.PairingPlan.Agreed. It is sent only to such a
	// server; Pair gives a *lantern.NotAgreedError, and sends nothing, when a required use is not in it, or when
	// the server requires a choice that this version does not know.
	Agreed []string
	// AgreedServices: where the server requires a service whose scope is asked for (SPEC.md § 5.12), those that its
	// user accepted, lantern.ServicesPlan.AgreedServices. Only the required ones are sent; Pair gives a
	// *lantern.NotAgreedError, and sends nothing, when one is not in it, or when the server requires a service that
	// this version does not know.
	AgreedServices []string
}

// agreedServicesFor is what a pairing request says in `agreed_services`: nothing to a server that requires no
// service of those asked for (L-5.12-8), the required ones its user agreed to otherwise. A *lantern.NotAgreedError,
// before anything is sent, where the server requires a service that this version does not know (L-5.12-7), or one
// that agreed lacks (L-5.12-13).
func agreedServicesFor(hello *lantern.Handshake, scopes, agreed []string) ([]string, error) {
	plan := lantern.PlanServicesOf(hello, scopes).Answered(agreed)
	if plan.Why != "" {
		return nil, &lantern.NotAgreedError{Why: plan.Why}
	}
	return plan.AgreedServices, nil
}

// agreedFor is what a pairing request says in `agreed`, by the handshake's `asks`: nothing to a server that requires
// nothing (L-5.10-72), the required choices its user agreed to otherwise. A *lantern.NotAgreedError, before anything
// is sent, where the server requires a choice that this version does not know (L-5.10-71), or a use that agreed lacks
// (L-5.10-70): a section may lack, which the app may not read.
func agreedFor(hello *lantern.Handshake, agreed []string) ([]string, error) {
	var asks *lantern.Asks
	if hello != nil {
		asks = hello.Asks
	}
	said := lantern.ReadAsks(asks)
	if said.Older {
		return nil, &lantern.NotAgreedError{Why: "older"}
	}
	if len(said.Required) == 0 {
		return nil, nil
	}
	out := []string{}
	for _, choice := range said.Required {
		switch {
		case slices.Contains(agreed, choice):
			out = append(out, choice)
		case agreed == nil || slices.Contains(lantern.TelemetryUses, choice):
			return nil, &lantern.NotAgreedError{Why: "refused"}
		}
	}
	return out, nil
}

// Pair starts a pairing (SPEC.md § 5.2): the server gives a code, and the user approves it on the
// server's side. Over a connection no CA vouches for (TrustOnFirstUse), the key seen is pinned
// from here on.
func (c *Client) Pair(ctx context.Context, device string, scopes []string, opts PairOptions) (*Pairing, error) {
	if err := checkLine("device", device); err != nil {
		return nil, err
	}
	if err := checkApp(opts.App); err != nil {
		return nil, err
	}
	if len(scopes) == 0 {
		return nil, errors.New("ask for one scope at least")
	}
	if c.Hello() == nil {
		if _, err := c.Handshake(ctx); err != nil {
			return nil, err
		}
	}
	agreed, err := agreedFor(c.Hello(), opts.Agreed)
	if err != nil {
		return nil, err
	}
	services, err := agreedServicesFor(c.Hello(), scopes, opts.AgreedServices)
	if err != nil {
		return nil, err
	}
	key := opts.Key
	if key == nil && !opts.Bearer {
		var err error
		if key, err = c.deviceKeyFor(opts.Store); err != nil {
			return nil, err
		}
	}
	doc := lantern.PairingRequest{Schema: lantern.Schema, Device: device, Scopes: dedupe(scopes), App: opts.App, Agreed: agreed,
		AgreedServices: services}
	if key != nil {
		doc.Key = key.Document()
	}
	if opts.Invitation != "" {
		doc.Invitation = &opts.Invitation
	}
	resp, err := c.send(ctx, &call{method: http.MethodPost, path: "/pairing", body: doc, anonymous: true, what: "pairing"}, lantern.MaxJSONDocument)
	if err != nil {
		return nil, err
	}
	if err := c.expect(resp, "pairing", http.StatusOK); err != nil {
		return nil, err
	}
	code, err := read[lantern.PairingCode](c, "pairing", resp)
	if err != nil {
		return nil, err
	}
	if err := lantern.CheckPairingCode(code, c.root); err != nil {
		return nil, err
	}
	spki := resp.spki // the connection of this answer, not the last one the client opened
	c.mu.Lock()
	if spki != "" && c.tofu && c.pin == "" {
		c.pin = spki
	}
	c.mu.Unlock()
	poll, err := c.onOrigin(code.Poll, "pairing poll")
	if err != nil {
		return nil, err
	}
	return &Pairing{Document: code, Key: key, SPKI: spki, PollURL: poll, Interval: time.Duration(code.Interval) * time.Second, Started: time.Now(),
		State: "waiting"}, nil
}

// deviceKeyFor is the key to pair with after the handshake: the one store keeps for this server when it was made
// for it, a new one otherwise, or when the kept one cannot be read.
func (c *Client) deviceKeyFor(store lantern.ServerStore) (*lantern.SigningKey, error) {
	if hello := c.Hello(); store != nil && hello != nil {
		kept, err := lantern.KeptKeyOf(store, hello.UID)
		if err != nil {
			return nil, err
		}
		if kept != nil && kept.Serves(c.root+"/", c.LastSPKI()) {
			if key, err := lantern.SigningKeyFromBase64(kept.Key); err == nil {
				return key, nil
			}
		}
	}
	return lantern.GenerateSigningKey()
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// stateLimit bounds the body of a 202 that a client reads: a state and a number.
const stateLimit = 1 << 12

// PollPairing polls once: the token once the user approved (the client then uses it), nil while
// the server waits (202). p.Progress then says where the pairing stands: a 202's body is read without trust, one
// that is not a small JSON object is none (L-5.2-19), and a 410 says which end it was when the server told
// (L-5.2-20).
func (c *Client) PollPairing(ctx context.Context, p *Pairing) (*lantern.PairingToken, error) {
	resp, err := c.send(ctx, &call{method: http.MethodGet, rawURL: p.PollURL, anonymous: true, signer: p.Key, what: "pairing poll"}, lantern.MaxJSONDocument)
	if err != nil {
		var perr *lantern.ProblemError
		if errors.As(err, &perr) && perr.Status == http.StatusGone {
			var doc any
			if perr.Problem != nil && perr.Problem.Pairing != nil {
				doc = map[string]any{"pairing": *perr.Problem.Pairing}
			}
			p.read(http.StatusGone, doc)
		}
		return nil, err
	}
	if resp.status == http.StatusAccepted {
		doc, err := lantern.LoadJSON(resp.body, lantern.LoadOptions{Limit: stateLimit, Where: "pairing state"})
		if err != nil {
			doc = nil
		}
		p.read(http.StatusAccepted, doc)
		return nil, nil
	}
	if err := c.expect(resp, "pairing poll", http.StatusOK); err != nil {
		return nil, err
	}
	token, err := read[lantern.PairingToken](c, "pairing poll", resp)
	if err != nil {
		return nil, err
	}
	var key *lantern.SigningKey
	if token.Bound == nil || *token.Bound {
		key = p.Key
	}
	c.SetToken(token.Token, key)
	p.read(http.StatusOK, nil)
	return token, nil
}

// WaitForPairing polls until the user approves, the code expires (ErrGone) or ctx is done, then
// reads the handshake again (the account is the paired one now) and gives the record to keep; it
// is saved to store when one is given. p.OnProgress is told along the way what to show.
func (c *Client) WaitForPairing(ctx context.Context, p *Pairing, store lantern.ServerStore) (*lantern.ServerRecord, error) {
	interval := p.Interval
	tell := func() {
		if p.OnProgress != nil {
			p.OnProgress(p.Progress())
		}
	}
	for {
		if p.Expired() || p.State == "expired" { // by this device's own count, or the server's last word
			p.State = "expired"
			tell()
			return nil, &lantern.ProblemError{Status: http.StatusGone, Kind: lantern.ErrGone, Detail: "the pairing code expired"}
		}
		token, err := c.PollPairing(ctx, p)
		if errors.Is(err, lantern.ErrGone) {
			tell()
			return nil, err
		}
		var perr *lantern.ProblemError
		if errors.As(err, &perr) && errors.Is(perr, lantern.ErrSlowDown) {
			interval = max(interval+5*time.Second, time.Duration(perr.RetryAfter)*time.Second)
			token, err = nil, nil
		}
		wait := interval
		if said := inMaintenance(err); said != nil { // the code lives on, if the server is back before it expires
			wait = max(interval, time.Duration(said.RetryAfter)*time.Second)
			err = nil
		}
		if err != nil {
			return nil, err
		}
		if token != nil {
			if _, err := c.Handshake(ctx); err != nil {
				return nil, err
			}
			record, err := c.record(p, token)
			if err != nil {
				return nil, err
			}
			if store != nil {
				if err := store.Save(record); err != nil {
					return nil, err
				}
			}
			return record, nil
		}
		if p.State == "expired" { // the server's last word: no further poll
			continue
		}
		tell()
		if err := c.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// record is what a client keeps of a server once paired (SPEC.md § 5.3): its uid, the key it
// pinned when no CA vouched for it, the token and the device key.
func (c *Client) record(p *Pairing, token *lantern.PairingToken) (*lantern.ServerRecord, error) {
	hello := c.Hello()
	if hello == nil {
		return nil, errors.New("lantern: no handshake yet")
	}
	r := &lantern.ServerRecord{
		UID: hello.UID, URL: c.root + "/", Token: token.Token, Name: hello.Name, SPKI: p.SPKI,
		Scopes: token.Scopes, Paired: time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	if p.Key != nil && (token.Bound == nil || *token.Bound) {
		r.Key, r.Bound = p.Key.SeedBase64(), token.Bound != nil && *token.Bound
	}
	if token.RatingCap != nil {
		r.RatingCap, _ = token.RatingCap.MarshalJSON()
	}
	return r, nil
}
