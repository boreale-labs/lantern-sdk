// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What a holder checks before it gives a file on a permit (SPEC.md § 27.4): a mirror, or a console that shares, which
// serves a server's files on GET <origin>/v1/blobs/sha256/{hex} while that server is away too.

// Why is why a request on a permit is refused, for the holder's own log alone: its answer never says it (L-27.4-8).
type Why string

const (
	// Allowed is for a request that may have the file.
	Allowed Why = ""
	// WhyServer: the holder has no list of what was withdrawn, or its server refused it one.
	WhyServer Why = "server"
	// WhyPlain: it came in clear from another device.
	WhyPlain Why = "plain"
	// WhyPermit: the permit is not one of its server's, or it is past.
	WhyPermit Why = "permit"
	// WhyAccount: it is another account's than the one served.
	WhyAccount Why = "account"
	// WhyHolder: it was made for another holder.
	WhyHolder Why = "holder"
	// WhySignature: its device did not sign it, or not now, or it was used already.
	WhySignature Why = "signature"
	// WhyProof: the permit does not list the file.
	WhyProof Why = "proof"
	// WhyWithdrawn: its server took the permit, or the file, back.
	WhyWithdrawn Why = "withdrawn"
	// WhyBusy: too many requests of this device are remembered: 429, and not 403.
	WhyBusy Why = "busy"
)

// HolderState is what a Holder keeps through a restart (L-27.4-7), in JSON; the same in every language of the SDK.
type HolderState struct {
	// Time is the last time its server gave, Unix seconds.
	Time int64 `json:"time"`
	// Refused is whether its server refused it the list.
	Refused bool `json:"refused"`
	// Withdrawn is that list, as it was signed; null without one.
	Withdrawn json.RawMessage `json:"withdrawn"`
	// Card is the one its server gave a console that shares (L-27.5-10); "" without one.
	Card string `json:"card,omitempty"`
}

// HolderOptions are what a Holder goes by.
type HolderOptions struct {
	// UID and Key are its server's uid and grant key (`peers.key`), read over a connection it authenticated (L-27.4-1).
	UID string
	Key []byte
	// Ask asks that server for what was withdrawn: client.Client.AskWithdrawn.
	Ask func(context.Context) lantern.WithdrawnAnswer
	// Kept is what Keep gave before a restart, and Save keeps it each time it changes: without them, a holder that starts
	// while its server is away serves nobody (L-27.4-7). Save is called by one goroutine at a time.
	Kept *HolderState
	Save func(HolderState) error
	// OnError is told when Save fails: what the holder may serve now is served all the same.
	OnError func(error)
	// Account is the value of its own account, the only one served (§ 27.5), KeptPermit.Account; without it, all those of
	// the server.
	Account string
	// SPKI is the fingerprint of the certificate it shows; none over plain HTTP, which it takes on loopback alone.
	SPKI string
	// Hosts are the names of a mirror whose certificate another program holds, a proxy on this device, enough without the
	// fingerprint (`north.example.org`, with its port unless it is 443).
	Hosts []string
	// Now is its clock (default time.Now), and Elapsed one that counts the time that goes by, asleep too.
	Now     func() time.Time
	Elapsed func() time.Duration
}

// Holder answers whether a request on a permit may have a file (SPEC.md § 27.4). It asks its server each minute what was
// withdrawn, and goes by the last answer while that server is away.
//
//	holder, err := server.NewHolder(server.HolderOptions{UID: hello.UID, Key: lantern.GrantKey(hello.Peers), Ask: c.AskWithdrawn, SPKI: spki})
//	go holder.Watch(ctx)
//	mux.HandleFunc("GET /v1/blobs/sha256/{sha}", func(w http.ResponseWriter, r *http.Request) {
//		sha := r.PathValue("sha")
//		if holder.Admits(w, r, sha) { // 403 was written otherwise, whether it has the file or not
//			serve(w, r, sha)
//		}
//	})
type Holder struct {
	uid, account, spki string
	key                []byte
	hosts              map[string]bool
	ask                func(context.Context) lantern.WithdrawnAnswer
	save               func(HolderState) error
	onError            func(error)
	clock              func() time.Time
	elapsed            func() time.Duration
	nonces             *nonces

	mu           sync.Mutex
	state        HolderState
	withdrawn    *lantern.Withdrawn
	began, ended time.Duration // of the last question, by elapsed
	asked, heard bool          // whether there was one, and one that ended
	asking       chan struct{} // closed when the question under way ends
}

// awakeAndAsleep is a clock that goes on while the device sleeps, which the monotonic clock alone may not count: a console
// that wakes up asked its server long ago. It takes whichever moved the most, the monotonic clock or the device's; a
// device's clock put back counts for nothing.
func awakeAndAsleep(steady func() time.Duration, wall func() time.Time) func() time.Duration {
	var mu sync.Mutex
	var total time.Duration
	lastSteady, lastWall := steady(), wall().Round(0)
	return func() time.Duration {
		mu.Lock()
		defer mu.Unlock()
		nowSteady, nowWall := steady(), wall().Round(0) // Round(0) leaves the monotonic reading out
		total += max(nowSteady-lastSteady, nowWall.Sub(lastWall), 0)
		lastSteady, lastWall = nowSteady, nowWall
		return total
	}
}

// NewHolder is a holder of the files of one server.
func NewHolder(o HolderOptions) (*Holder, error) {
	if !lantern.IsPeerUID(o.UID) || len(o.Key) != 32 || o.Ask == nil {
		return nil, errors.New("lantern: a holder needs its server's uid, its grant key, and how to ask it what was withdrawn")
	}
	if o.Account != "" && !lantern.IsPermitAccount(o.Account) {
		return nil, errors.New("lantern: Account is a permit's: 8 to 64 characters of base64url")
	}
	if o.SPKI != "" && !lantern.SHA256Pattern.MatchString(o.SPKI) {
		return nil, errors.New("lantern: SPKI is the SHA-256 of the certificate's key, in lower-case hex")
	}
	h := &Holder{uid: o.UID, key: o.Key, account: o.Account, spki: o.SPKI, hosts: map[string]bool{}, ask: o.Ask, save: o.Save,
		onError: o.OnError, clock: o.Now, elapsed: o.Elapsed, nonces: newNonces(lantern.OfflineSkew*time.Second, defaultNonceLimit)}
	for _, name := range o.Hosts {
		h.hosts[strings.ToLower(name)] = true
	}
	if h.clock == nil {
		h.clock = time.Now
	}
	if h.elapsed == nil {
		start := time.Now()
		h.elapsed = awakeAndAsleep(func() time.Duration { return time.Since(start) }, time.Now)
	}
	if o.Kept != nil {
		h.state = *o.Kept
		h.withdrawn = lantern.ReadWithdrawn(h.state.Withdrawn, h.uid, h.key)
		if h.withdrawn != nil {
			h.state.Time = max(h.state.Time, h.withdrawn.Iat)
		}
	}
	return h, nil
}

// Keep is what outlives a restart (L-27.4-7), with the server's uid and key, which are its owner's to keep.
func (h *Holder) Keep() HolderState {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state
}

// SetCard takes the card that its server gave a console that shares, by which clients know it (§ 27.5): what
// client.Client.ShareCard returned, each day; "" once that server refuses one. Save has it with the next question, a
// minute later at most, and Keep at once. The uid and the certificate that it names are the console's to keep.
func (h *Holder) SetCard(card string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.state.Card = card
}

// Card is that card, for GET <origin>/v1/offline/cards/{uid}, after a restart too (L-27.5-10); "" without one: 404.
func (h *Holder) Card() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state.Card
}

// Now is the time it goes by, which the Date of its answers gives (L-27.4-3): its clock, never before the last time its
// server gave (L-27.4-2).
func (h *Holder) Now() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now()
}

func (h *Holder) now() time.Time { return time.Unix(max(h.clock().Unix(), h.state.Time), 0) }

// learn takes the server's answer in. The lock is held.
func (h *Holder) learn(said lantern.WithdrawnAnswer) {
	if !said.Date.IsZero() {
		h.state.Time = max(h.state.Time, said.Date.Unix()) // of any answer (L-27.4-2)
	}
	switch status := said.Status; {
	case status == http.StatusOK:
		found := lantern.ReadWithdrawn(said.Document, h.uid, h.key)
		h.state.Refused = found == nil // it no longer signs with the key this holder knows
		if found == nil {
			return
		}
		if h.withdrawn == nil || found.Iat >= h.withdrawn.Iat { // never an older one (L-27.4-6)
			h.withdrawn, h.state.Withdrawn = found, said.Document
		}
		h.state.Time = max(h.state.Time, found.Iat)
	case status != 0 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests:
		h.state.Refused = true
	}
}

// due is whether a question of that time is a minute old, or there was none.
func (h *Holder) due(since time.Duration, any bool) bool {
	gone := h.elapsed() - since
	return !any || gone < 0 || gone >= lantern.OfflineAskEvery
}

// question asks the server when it is time and nobody else does, one question at a time; what it gives is closed at the
// answer, nil when there is nothing to wait for. The lock is held.
func (h *Holder) question(ctx context.Context) <-chan struct{} {
	if h.asking != nil || !h.due(h.began, h.asked) {
		return h.asking
	}
	h.began, h.asked = h.elapsed(), true
	done := make(chan struct{})
	h.asking = done
	go func() {
		// Others wait for the answer: the request that asked may go away
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lantern.OfflineAskTimeout+5*time.Second)
		defer cancel()
		said := h.ask(ctx)
		h.mu.Lock()
		h.learn(said)
		h.ended, h.heard = h.elapsed(), true
		state := h.state
		h.mu.Unlock()
		if h.save != nil { // before the next question, so that an older state never comes after
			if err := h.save(state); err != nil && h.onError != nil {
				h.onError(err)
			}
		}
		h.mu.Lock()
		h.asking = nil
		h.mu.Unlock()
		close(done)
	}()
	return done
}

// Follow asks the server again when it is time, and says whether this holder may serve on permits (L-27.4-5).
func (h *Holder) Follow(ctx context.Context) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	done := h.question(ctx)
	if done != nil && h.due(h.ended, h.heard) {
		h.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
		}
		h.mu.Lock()
	}
	return h.withdrawn != nil && !h.state.Refused && !h.due(h.ended, h.heard)
}

// Watch asks each minute until ctx ends, so that no request waits for the answer.
func (h *Holder) Watch(ctx context.Context) {
	for {
		h.mu.Lock()
		done := h.question(ctx)
		h.mu.Unlock()
		if done != nil {
			select {
			case <-done:
			case <-ctx.Done():
				return
			}
		}
		h.mu.Lock()
		left := lantern.OfflineAskEvery - (h.elapsed() - h.began)
		h.mu.Unlock()
		select {
		case <-time.After(min(lantern.OfflineAskEvery, max(left, 100*time.Millisecond))):
		case <-ctx.Done():
			return
		}
	}
}

// WhyNot is why this request may not have the file sha, that of its path; Allowed when it may. A nonce is taken once:
// ask it once for a request.
func (h *Holder) WhyNot(r *http.Request, sha string) Why {
	scheme := "https"
	if r.TLS == nil {
		// The address it came from, and not the Host it names, says whether it stayed on this device (L-27.4-9)
		from, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || !lantern.IsLoopback(from) {
			return WhyPlain
		}
		if !h.hosts[strings.ToLower(r.Host)] { // otherwise from the proxy, on this device, that holds the certificate (L-27.4-11)
			scheme = "http"
		}
	}
	target := r.RequestURI
	if !strings.HasPrefix(target, "/") {
		target = r.URL.RequestURI()
	}
	uri, err := lantern.ReceivedURI(scheme, r.Host, target)
	if err != nil {
		return WhyHolder
	}
	return h.whyNot(r.Context(), r.Method, uri, r.Header, sha)
}

func (h *Holder) whyNot(ctx context.Context, method, uri string, header http.Header, sha string) Why {
	if !h.Follow(ctx) {
		return WhyServer
	}
	u, err := url.Parse(uri)
	if err != nil {
		return WhyHolder
	}
	secure := u.Scheme == "https"
	if !secure && !lantern.IsLoopback(u.Hostname()) {
		return WhyPlain // never in clear (L-27.4-9)
	}
	h.mu.Lock()
	now, withdrawn := h.now(), h.withdrawn
	h.mu.Unlock()
	permit := lantern.ReadPermit(header.Get(lantern.PermitHeader), h.uid, h.key)
	if permit == nil || permit.Exp < now.Unix() {
		return WhyPermit
	}
	if h.account != "" && permit.Account != h.account {
		return WhyAccount
	}
	presented := h.spki
	if presented == "" && !secure { // it says nothing of a certificate: enough in clear alone, on this device
		presented = lantern.NoCertificate
	}
	if (presented == "" || header.Get(lantern.HolderHeader) != presented) && !h.hosts[strings.ToLower(u.Host)] {
		return WhyHolder // made for another holder, which sent it on (L-27.4-11)
	}
	place, path, ok := lantern.ReadProof(header.Get(lantern.ProofHeader))
	if !ok || !lantern.ProofLeads(sha, place, permit.Count, path, permit.Root) {
		return WhyProof
	}
	if withdrawn.Ends(permit, sha) {
		return WhyWithdrawn
	}
	return h.signed(method, uri, header, permit.Key, now)
}

// signed is whether the device of the key public signed the request now, once. It comes last: a nonce is remembered for a
// request that may be served alone, so that others do not fill the memory.
func (h *Holder) signed(method, uri string, header http.Header, public []byte, now time.Time) Why {
	input, value := strings.TrimSpace(header.Get("Signature-Input")), strings.TrimSpace(header.Get("Signature"))
	if len(input) > headerLimit || len(value) > headerLimit {
		return WhySignature
	}
	in, sig := signatureInput.FindStringSubmatch(input), signatureValue.FindStringSubmatch(value)
	named := lantern.PermitComponents()
	if in == nil || sig == nil || !equal(strings.Split(strings.ReplaceAll(in[1], `"`, ""), " "), lantern.SignedComponents(false, false, named...)) {
		return WhySignature
	}
	keyID := lantern.KeyID(public)
	created, err := strconv.ParseInt(in[2], 10, 64)
	if err != nil || in[4] != keyID || max(created-now.Unix(), now.Unix()-created) > lantern.OfflineSkew {
		return WhySignature
	}
	values := make([][2]string, len(named))
	for i, name := range named {
		values[i] = [2]string{name, header.Get(name)}
	}
	message := lantern.SignatureBase(method, uri, nil, nil, input[len(lantern.SignatureLabel)+1:], values...)
	raw, err := base64.StdEncoding.DecodeString(sig[1])
	if err != nil || !lantern.VerifyEd25519(public, []byte(message), raw) {
		return WhySignature
	}
	switch h.nonces.take(keyID, strings.Clone(in[3]), "", time.Unix(0, 0).Add(h.elapsed())) {
	case nonceReplayed:
		return WhySignature
	case nonceFull:
		return WhyBusy
	}
	return Allowed
}

// Admits is whether this request, on a permit, may have the file sha, that of its path. Otherwise it was answered: the
// same 403 `forbidden` whatever the reason, whether this holder has the file or not (L-27.4-8), or 429. The answer carries
// the holder's own time either way, with which a client whose clock is wrong signs again (L-27.4-3): the 404 of a file it
// does not have is for a request that passed.
func (h *Holder) Admits(w http.ResponseWriter, r *http.Request, sha string) bool {
	why := h.WhyNot(r, sha)
	w.Header().Set("Date", h.Now().UTC().Format(http.TimeFormat))
	switch why {
	case Allowed:
		return true
	case WhyBusy:
		answerProblem(w, r, slowDown(time.Minute, "Too many requests on this permit."))
	default:
		answerProblem(w, r, NewProblem(http.StatusForbidden, "forbidden", "A permit of this holder's server that lists this file, "+
			"with its proof, signed by its device for this holder (SPEC.md § 27.4)."))
	}
	return false
}
