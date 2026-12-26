// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// How a file is read while its server is away (SPEC.md § 27.6): the server first, then the mirrors of a permit, then the
// consoles nearby that the server vouches for, and the server again as soon as it answers. nearby is what a route of such
// a file does otherwise; what comes is checked against the server's own document, whoever gave it (L-27.6-4).

const (
	// A client on its permit tries its server again after serverEvery at the earliest, or after serverShare times what
	// the last try took: a server that lets it wait does not slow the file by more than a tenth.
	serverEvery = time.Minute
	serverShare = 10
	// stalled is the bytes per second below which a holder gives nothing worth waiting for, even alone.
	stalled = 1 << 10
	// The consoles nearby that are asked for their card, of which two at most then give the file (L-19.5-2).
	nearCandidates = 8
	nearConsoles   = 2
)

// slowError is errSlow, and the bytes per second it was.
type slowError struct{ rate float64 }

func (e *slowError) Error() string { return fmt.Sprintf("%v: %.0f bytes per second", errSlow, e.rate) }
func (e *slowError) Unwrap() error { return errSlow }

// holder is one that a permit may go to, for one file: a mirror, with the spki that the server gave for it, or a console.
type holder struct {
	origin
	n    *nearby
	base string
	spki string        // "" when the server gave none
	peer *lantern.Peer // nil for a mirror

	met       *http.Client // its connections, once one was checked
	presented string       // what to sign for them: a fingerprint, "" over plain HTTP
	offset    time.Duration
}

// nearby is where a file is read on a permit, its server away; without a holder, the server alone.
type nearby struct {
	r      *route
	kept   *lantern.KeptPermit
	device *lantern.SigningKey

	holders  []*holder
	slow     []*holder // after the others
	cuts     int       // how often the only one left was cut to try the server
	asked    time.Time
	serverAt time.Time // when to try the server again
	at       *holder
	away     error // why the server is away: its last error
}

// newNearby has r read its file on a permit; kept is nil when none is good for it. Whom it may go to, in order: its
// mirrors, then consoles of the network, over HTTPS alone (L-27.5-7), when the server lets consoles give; plain HTTP to a
// mirror on loopback, for tests. The consoles of a link between two devices (§ 19.8) are asked too once the client's user
// opened or joined one (Options.PeerLinks, L-19.8-3).
func newNearby(r *route, kept *lantern.KeptPermit, device *lantern.SigningKey, peers []lantern.Peer) *nearby {
	n := &nearby{r: r, kept: kept, device: device}
	if kept == nil {
		return n
	}
	add := func(kind, base, spki string, peer *lantern.Peer) {
		if slices.ContainsFunc(n.holders, func(h *holder) bool { return h.base == base }) {
			return
		}
		h := &holder{n: n, base: base, spki: spki, peer: peer}
		h.origin = origin{kind: kind, url: h.address("blobs"), open: h.open}
		n.holders = append(n.holders, h)
	}
	for _, m := range kept.Mirrors {
		if u, err := url.Parse(m.URL); err != nil || u.Scheme != "https" && !(u.Scheme == "http" && lantern.IsLoopback(u.Hostname())) {
			continue
		}
		spki := ""
		if m.SPKI != nil {
			spki = *m.SPKI
		}
		add(fromSource, m.URL, spki, nil)
	}
	left := nearCandidates
	for i := range peers {
		p := &peers[i]
		if !kept.Peers || left == 0 {
			break
		}
		if p.TLS && p.UID != "" && slices.Contains(p.Servers, kept.UID) && strings.HasPrefix(p.URL, "https://") && checkPeerURL(p.URL, r.c.PeerLinks()) == nil {
			add(fromPeer, p.URL, "", p)
			left--
		}
	}
	return n
}

func (n *nearby) clock() time.Time { return n.r.memory.clock() }

// sources are the holders that may still be asked, the slow ones last. While two consoles that were vouched for give, no
// other is asked for its card (L-19.5-2).
func (n *nearby) sources() []*holder {
	there := slices.DeleteFunc(slices.Clone(n.holders), func(h *holder) bool { return n.r.left[h.url] || n.r.memory.banned(h.url) })
	consoles := 0
	for _, h := range there {
		if h.met != nil && h.peer != nil {
			consoles++
		}
	}
	var first, last []*holder
	for _, h := range there {
		if h.met == nil && h.peer != nil && consoles >= nearConsoles || slices.Contains(n.slow, h) {
			continue
		}
		first = append(first, h)
	}
	for _, h := range n.slow {
		if slices.Contains(there, h) {
			last = append(last, h)
		}
	}
	return append(first, last...)
}

func (n *nearby) serverDue() bool { return !n.clock().Before(n.serverAt) }

// current is the server first (L-27.6-1), and again a minute after it failed; meanwhile a holder, the same while it serves.
func (n *nearby) current() *origin {
	if n.serverDue() {
		n.asked = n.clock()
		return n.r.fromTheServer()
	}
	all := n.sources()
	if len(all) == 0 {
		return n.r.fromTheServer()
	}
	var next *holder
	for _, h := range all {
		switch {
		case n.r.leftOf(h.url) == 0 && h == n.at:
			return &h.origin
		case next == nil || n.r.leftOf(h.url) < n.r.leftOf(next.url):
			next = h
		}
	}
	n.at = next
	return &next.origin
}

// leaves is whether a holder found slow is left for another, or to try the server again, less and less often: what is cut
// is asked again. Else it is better than none, unless it hardly gives anything.
func (n *nearby) leaves(rate float64) bool {
	again := n.serverAt.Add(serverEvery * time.Duration(1<<min(n.cuts, 10)-1))
	return rate < stalled || len(n.sources()) > 1 || !n.clock().Before(again)
}

// longest is what a holder gives in a minute, so that the server is tried again in time (L-27.6-1).
func (n *nearby) longest(o *origin) int64 {
	p := n.r.c.pace
	minute := math.Min(serverEvery.Seconds()*max(n.r.memory.rate(o.url), 0), float64(p.rng))
	return min(p.rng, max(p.measure, int64(minute)))
}

// failed is what comes after a failure: the server's own error when no holder is left, or when that error is an answer.
// The caller then erases the permit if lantern.ErasesPermit says so (L-27.6-2).
func (n *nearby) failed(ctx context.Context, o *origin, err error) error {
	i := slices.IndexFunc(n.holders, func(h *holder) bool { return &h.origin == o })
	if i < 0 {
		return n.serverFailed(ctx, o, err)
	}
	h, r := n.holders[i], n.r
	if r.holds(o, err) {
		return nil
	}
	var slow *slowError
	if errors.As(err, &slow) && slow.rate >= stalled {
		if len(n.sources()) == 1 {
			n.cuts++
		}
		r.changed, n.at = n.clock(), nil
		n.slow = append(slices.DeleteFunc(n.slow, func(s *holder) bool { return s == h }), h)
		return nil
	}
	if errors.Is(err, lantern.ErrIntegrity) {
		slog.Warn("lantern: a holder gave other bytes than its server's", "from", h.base, "error", err)
		r.memory.lied(o.url)
	} else {
		slog.Debug("lantern: a holder is left for this file", "from", h.base, "error", err)
	}
	r.left[o.url] = true
	h.close()
	if len(n.sources()) == 0 && !n.serverDue() && n.away != nil {
		return n.away
	}
	return nil
}

func (n *nearby) serverFailed(ctx context.Context, o *origin, err error) error {
	var said *lantern.ProblemError
	gone := errors.Is(err, lantern.ErrTransport) && !errors.Is(err, lantern.ErrPinMismatch)
	if errors.As(err, &said) {
		gone = !errors.Is(err, lantern.ErrQueued) && lantern.WithoutServer(said.Status, said.Code) == lantern.UsePermit
	}
	if !gone {
		return n.r.serverSaid(ctx, o, err) // its answer: a wait that it asks for, or its error
	}
	now := n.clock()
	n.away, n.r.begun = err, false
	n.serverAt = now.Add(max(serverEvery, serverShare*now.Sub(n.asked)))
	if len(n.sources()) == 0 {
		return err
	}
	slog.Debug("lantern: the server is away: a file goes on by a permit", "error", err)
	return nil
}

func (n *nearby) close() {
	for _, h := range n.holders {
		h.close()
	}
}

// index is a file's chunk index, checked: the server's, or from a holder; nil when nobody gives it, and the whole is
// checked at the end.
func (n *nearby) index(ctx context.Context) (*lantern.ChunkList, error) {
	r := n.r
	ref := r.app.Chunks
	if ref == nil || ref.Size <= 0 || ref.Size > lantern.ChunkIndexLimit {
		return nil, nil
	}
	for o := n.current(); o.server(); o = n.current() {
		index, err := r.c.indexWithin(ctx, r.app, r.c.silence())
		var newer *lantern.NewerSchemaError
		switch {
		case err == nil:
			return index, nil
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case errors.Is(err, lantern.ErrUnusableIndex), errors.Is(err, lantern.ErrNotFound), errors.As(err, &newer):
			return nil, nil
		}
		if err := n.failed(ctx, o, err); err != nil {
			return nil, err
		}
		if err := r.wait(ctx); err != nil {
			return nil, err
		}
	}
	for _, h := range n.sources() {
		raw, err := h.index(ctx, ref)
		if err == nil {
			index, err := lantern.ReadChunkIndex(raw, ref, r.app.SHA256, r.app.Size)
			if err != nil {
				return nil, nil // the server's own, as it is
			}
			return index, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var status *sourceStatusError
		if h.met != nil && errors.As(err, &status) && (status.status == http.StatusNotFound || status.status == http.StatusTooManyRequests) {
			continue // a holder without the index may hold the file
		}
		if err := n.failed(ctx, &h.origin, err); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func (h *holder) address(route string) string {
	return h.base + "/v1/" + route + "/sha256/" + h.n.r.app.SHA256
}

func (h *holder) close() {
	if h.met != nil {
		h.met.CloseIdleConnections()
	}
}

func (h *holder) open(ctx context.Context, start, end int64) (*http.Response, error) {
	return h.ask(ctx, h.url, byteRange(start, end))
}

// index is the bytes of the file's chunk index, checked by the server's document, in the time that the slowest is given.
func (h *holder) index(ctx context.Context, ref *lantern.ChunksRef) ([]byte, error) {
	p := h.n.r.c.pace
	ctx, cancel := context.WithTimeout(ctx, p.silence+time.Duration(float64(ref.Size)/p.slowest*float64(time.Second)))
	defer cancel()
	resp, err := h.ask(ctx, h.address("chunks"), "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: a chunk index: status %d", lantern.ErrUnexpectedResponse, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, ref.Size+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", lantern.ErrTransport, err)
	}
	if int64(len(raw)) != ref.Size || lantern.NewSha256(raw).Hex() != ref.SHA256 {
		return nil, fmt.Errorf("%w: another chunk index", lantern.ErrIntegrity)
	}
	return raw, nil
}

// ask signs once more by the holder's time, when that is why it refused (L-27.6-5).
func (h *holder) ask(ctx context.Context, address, rng string) (*http.Response, error) {
	c := h.n.r.c
	if h.met == nil {
		hc, presented, err := c.meet(ctx, h, h.n.kept)
		if err != nil {
			return nil, err
		}
		h.met, h.presented = hc, presented
	}
	for again := false; ; again = true {
		created := c.now().Add(h.offset).Unix()
		headers, err := h.n.kept.Headers(h.n.device, h.n.r.app.SHA256, http.MethodGet, address, h.presented, lantern.SignOptions{Created: created})
		if err != nil {
			return nil, err
		}
		resp, err := c.sourceStream(ctx, h.met, address, h.kind, headers, rng, c.silence(), c.pace.silence)
		var status *sourceStatusError
		if !errors.As(err, &status) {
			return resp, err
		}
		date, derr := http.ParseTime(status.answer.Header("Date"))
		if derr != nil || lantern.AfterHolder(status.status, created, date.Unix(), again) != lantern.SignAgain {
			return nil, err
		}
		h.offset = date.Sub(c.now())
	}
}

// errSeen ends a connection that was made to see a certificate, before anything was sent.
var errSeen = errors.New("lantern: the certificate was seen")

// shown is the certificate that a holder's connections must all have: the first one's when nobody said which.
type shown struct {
	mu   sync.Mutex
	spki string
}

func (s *shown) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spki
}

// check is the tls.Config's VerifyConnection. look: the first one is only to see its certificate.
func (s *shown) check(look bool) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("lantern: the holder presented no certificate")
		}
		presented := spki(cs.PeerCertificates[0])
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.spki == "" {
			s.spki = presented
			if look {
				return errSeen
			}
		}
		if s.spki != presented {
			return errors.New("lantern: the holder's certificate is not the one expected")
		}
		return nil
	}
}

// meet is the HTTP client of a holder, checked before anything of the permit goes to it, and the fingerprint to sign: it
// goes to the certificate that it shows alone (L-27.6-3, L-27.6-8), the one that the server gave for a mirror, one that the
// CA store vouches for when it gave none, or whatever a console shows, whose card, read over it, decides (L-27.5-7).
func (c *Client) meet(ctx context.Context, h *holder, kept *lantern.KeptPermit) (*http.Client, string, error) {
	if !strings.HasPrefix(h.base, "https://") {
		return c.peer, "", nil
	}
	like := c.mirror
	if h.peer != nil {
		like = c.peer // on the local network: no proxy
	}
	tr := like.Transport.(*http.Transport).Clone()
	seen := &shown{spki: h.spki}
	look := h.peer == nil && h.spki == ""
	tr.TLSClientConfig.InsecureSkipVerify = !look //nolint:gosec // the server vouches for this key: it is checked below
	tr.TLSClientConfig.VerifyConnection = seen.check(look)
	hc := &http.Client{Transport: tr, CheckRedirect: noRedirect}
	ctx, cancel := context.WithTimeout(ctx, c.pace.silence)
	defer cancel()
	var err error
	switch {
	case h.peer != nil:
		err = c.readCard(ctx, hc, h, kept, seen)
	case look:
		err = c.seeCertificate(ctx, hc, h.base)
	}
	if err != nil {
		hc.CloseIdleConnections()
		return nil, "", err
	}
	return hc, seen.last(), nil
}

func (c *Client) seeCertificate(ctx context.Context, hc *http.Client, base string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, base, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.userAgent)
	resp, err := hc.Do(req)
	switch {
	case errors.Is(err, errSeen):
		return nil
	case err != nil:
		return fmt.Errorf("%w: %w", lantern.ErrTransport, err)
	}
	resp.Body.Close()
	return fmt.Errorf("%w: the holder shows no certificate", lantern.ErrTransport)
}

// readCard reads a console's card over its connection, and checks that it is of the certificate shown.
func (c *Client) readCard(ctx context.Context, hc *http.Client, h *holder, kept *lantern.KeptPermit, seen *shown) error {
	accept := http.Header{"Accept": {"application/json"}}
	resp, err := c.sourceStream(ctx, hc, h.base+"/v1/offline/cards/"+kept.UID, "card", accept, "", c.silence(), c.pace.silence)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, errorBody))
	if err != nil {
		return fmt.Errorf("%w: %w", lantern.ErrTransport, err)
	}
	doc, err := lantern.Parse[lantern.OfflineCard](raw)
	if err != nil {
		return err
	}
	if !lantern.VouchedFor(doc.Card, kept.UID, kept.Key, h.peer.UID, seen.last(), c.now().Unix()) {
		return fmt.Errorf("%w: the server does not vouch for this console", lantern.ErrUnexpectedResponse)
	}
	return nil
}
