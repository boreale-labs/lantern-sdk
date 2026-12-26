// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Where a file is read, one source after another (SPEC.md § 19.7, Annex B.19): the mirrors its grant names, in the
// server's order or the fastest of the first ones when they are measured, then the peers and the public mirrors, and
// the server last.

// errSlow is a mirror or a peer that sends too slowly to go on with (Annex B.19).
var errSlow = fmt.Errorf("%w: too slow", lantern.ErrTransport)

const (
	// liarFor is how long a source that lied is left for other files too (L-19.7-10), and a rate is remembered.
	liarFor = time.Hour
	// changeEvery is how often a source may be left for being slow, at most (L-19.7-22).
	changeEvery = time.Minute
	// memoryLimit is the mirrors a MirrorMemory knows at most.
	memoryLimit = 256
)

// pace is what Annex B.19 advises to a client that reads from mirrors; the tests make it shorter.
type pace struct {
	rng         int64         // what a request asks of a mirror, unless less is left
	measure     int64         // what is asked of one that is measured
	measureFrom int64         // the size of the files whose first sources are measured
	silence     time.Duration // a source silent for this long is left, as one that is slow for as long
	slowest     float64       // the bytes per second under which a source is slow
	renew       time.Duration // a grant is asked for again this long before it expires
}

var usualPace = pace{rng: 64 << 20, measure: 4 << 20, measureFrom: 100_000_000, silence: 10 * time.Second, slowest: 32 << 10, renew: time.Minute}

// MirrorMemory is what a client learnt of its server's mirrors, kept an hour and told to nobody: which one lied
// (SPEC.md § 19.7, L-19.7-10), and how fast each was from here. Clients of one server may share one (Options.MirrorMemory).
// It is safe for concurrent use; the zero value is ready.
type MirrorMemory struct {
	mu    sync.Mutex
	liars map[lantern.Origin]time.Time
	rates map[lantern.Origin]measured
	now   func() time.Time // time.Now when nil
}

type measured struct {
	rate float64
	at   time.Time
}

func (m *MirrorMemory) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *MirrorMemory) lied(address string) {
	origin, err := lantern.OriginOf(address)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.liars == nil {
		m.liars = map[lantern.Origin]time.Time{}
	}
	m.liars[origin] = m.clock()
	forget(m.liars, func(at time.Time) time.Time { return at })
}

func (m *MirrorMemory) banned(address string) bool {
	origin, _ := lantern.OriginOf(address)
	m.mu.Lock()
	defer m.mu.Unlock()
	at, ok := m.liars[origin]
	return ok && m.clock().Sub(at) < liarFor
}

func (m *MirrorMemory) measured(address string, rate float64) {
	origin, err := lantern.OriginOf(address)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rates == nil {
		m.rates = map[lantern.Origin]measured{}
	}
	m.rates[origin] = measured{rate, m.clock()}
	forget(m.rates, func(r measured) time.Time { return r.at })
}

// rate is the bytes per second a mirror gave within the hour, -1 when it is not known.
func (m *MirrorMemory) rate(address string) float64 {
	origin, _ := lantern.OriginOf(address)
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.rates[origin]; ok && m.clock().Sub(r.at) < liarFor {
		return r.rate
	}
	return -1
}

// forget drops the oldest of m's entries above memoryLimit.
func forget[V any](m map[lantern.Origin]V, at func(V) time.Time) {
	for len(m) > memoryLimit {
		var oldest lantern.Origin
		var when time.Time
		for origin, v := range m {
			if t := at(v); when.IsZero() || t.Before(when) {
				oldest, when = origin, t
			}
		}
		delete(m, oldest)
	}
}

// origin is a place a file is read from. open asks it for the bytes start to end, inclusive.
type origin struct {
	kind  string // "source" (a mirror the grant names), "peer", "mirror" or "server"
	url   string
	load  string
	grant bool // it is asked with the grant
	open  func(ctx context.Context, start, end int64) (*http.Response, error)
}

func (o *origin) server() bool { return o.kind == fromServer }

// The kinds of origin, as DownloadVia gives them.
const (
	fromSource = "source"
	fromPeer   = "peer"
	fromMirror = "mirror"
	fromServer = "server"
)

// route says where to read one file: current is the origin to ask now. It is of one download, and not safe for
// concurrent use.
type route struct {
	c      *Client
	app    *lantern.App
	memory *MirrorMemory
	grant  *lantern.Grant // nil for none
	named  bool           // the grant's sources are read

	peers   []*peerAccess // each judged once for the whole download (§ 19.6)
	mirrors []string
	pinned  map[string]*http.Client // the clients of the sources that have an spki, by it

	left    map[string]bool // the origins this file is not read from any more
	refused map[string]bool // those whose 403 asked for another grant already
	at      string          // the origin being read
	changed time.Time       // when one was last left for being slow
	due     bool            // a source refused the grant
	renewAt time.Time

	unanswered bool // a maintenance kept the server from giving a grant: it is asked again once it is over
	gaveUp     bool // the application does not wait for its turn
	begun      bool // the server began to send the file: it goes on for as long as it answers, maintenance or not

	first []string // the sources measured, their loads, and those still to measure
	loads []string
	trial []string

	later map[string]*later // the origins that asked to come back later (Annex B.2)

	near *nearby // for a file that is read while its server may be away (§ 27.6); nil for any other
}

// routeOf is the way to an app's file: it asks the server for a grant, once, when there are peers, or when the
// handshake says that the server gives grants and src does not leave their sources out.
func (c *Client) routeOf(ctx context.Context, app *lantern.App, src Sources) *route {
	r := &route{c: c, app: app, memory: c.memory, named: !src.SkipNamed, left: map[string]bool{}, refused: map[string]bool{}, pinned: map[string]*http.Client{}, later: map[string]*later{}}
	for i := range src.Peers {
		r.peers = append(r.peers, c.access(&src.Peers[i]))
	}
	if src.Mirrors {
		r.mirrors = lantern.UsableMirrors(app.Mirrors)
	}
	hello := c.Hello()
	if len(r.peers) > 0 || r.named && hello != nil && hello.Peers != nil {
		r.renew(ctx)
	}
	return r
}

// close ends the connections made for this route alone.
func (r *route) close() {
	if r.near != nil {
		r.near.close()
	}
	for _, hc := range r.pinned {
		hc.CloseIdleConnections()
	}
}

// renew asks the server for a grant, whose sources then count (L-19.7-12). None when it gives none: what asks for one
// is passed by.
func (r *route) renew(ctx context.Context) {
	before := r.grant
	r.due, r.grant, r.renewAt, r.unanswered = false, nil, time.Time{}, false
	g, err := r.c.Grant(ctx, r.app.SHA256)
	if errors.Is(err, lantern.ErrInMaintenance) {
		// The server gives no other grant: a mirror goes on for as long as this one lasts.
		r.unanswered = true
		if before != nil {
			if payload := lantern.GrantContents(before.Grant); payload != nil && r.c.now().Before(time.Unix(payload.Exp, 0)) {
				r.grant, r.renewAt = before, time.Unix(payload.Exp, 0)
			}
		}
		return
	}
	if err != nil || g.Size != r.app.Size || len(g.Grant) > lantern.GrantLimit {
		return
	}
	r.granted(g)
}

func (r *route) granted(g *lantern.Grant) {
	r.grant = g
	if payload := lantern.GrantContents(g.Grant); payload != nil {
		exp := time.Unix(payload.Exp, 0)
		r.renewAt = exp.Add(-min(r.c.pace.renew, exp.Sub(r.c.now())/4))
	}
}

// needsGrant is whether to ask the server for another grant before the next request (L-19.7-12): this one is about to
// expire, or a source refused it.
func (r *route) needsGrant() bool {
	if r.grant == nil || !slices.ContainsFunc(r.origins(), func(o *origin) bool { return o.grant }) {
		return false
	}
	return r.due || !r.renewAt.IsZero() && !r.c.now().Before(r.renewAt)
}

// sources are those the grant names that may still be read for this file, in their order.
func (r *route) sources() []*origin {
	if r.grant == nil || !r.named {
		return nil
	}
	var all []*origin
	grant := r.grant.Grant
	for _, s := range r.grant.Sources {
		if r.left[s.URL] || r.memory.banned(s.URL) {
			continue
		}
		o := &origin{kind: fromSource, url: s.URL, grant: true, open: func(ctx context.Context, start, end int64) (*http.Response, error) {
			return r.c.askSource(ctx, r.clientOf(s), s.URL, fromSource, grantHeader(grant), start, end)
		}}
		if s.Load != nil {
			o.load = *s.Load
		}
		all = append(all, o)
	}
	return all
}

// origins are what may still be asked before the server: the grant's sources, the peers, the public mirrors.
func (r *route) origins() []*origin {
	all := r.sources()
	if r.grant != nil {
		grant := r.grant.Grant
		for _, access := range r.peers {
			blob, err := lantern.BlobURL(access.peer.URL, r.app.SHA256)
			if err != nil || checkPeerURL(access.peer.URL, r.c.PeerLinks()) != nil || r.left[blob] {
				continue
			}
			all = append(all, &origin{kind: fromPeer, url: blob, grant: true, open: func(ctx context.Context, start, end int64) (*http.Response, error) {
				hc, err := access.client(ctx)
				if err != nil {
					return nil, err
				}
				return r.c.askSource(ctx, hc, blob, fromPeer, grantHeader(grant), start, end)
			}})
		}
	}
	for _, address := range r.mirrors {
		if r.left[address] {
			continue
		}
		all = append(all, &origin{kind: fromMirror, url: address, open: func(ctx context.Context, start, end int64) (*http.Response, error) {
			return r.c.askSource(ctx, r.c.mirror, address, fromMirror, nil, start, end)
		}})
	}
	return all
}

// fromTheServer is the server's own file, read with the client's credentials.
func (r *route) fromTheServer() *origin {
	return &origin{kind: fromServer, url: r.app.File, open: func(ctx context.Context, start, end int64) (*http.Response, error) {
		target, err := r.c.onOrigin(r.app.File, "an app's file")
		if err != nil {
			return nil, err
		}
		within := time.Duration(0)
		if r.near != nil { // others may give it: a silent server is not waited for
			within = r.c.silence()
		}
		if !r.begun {
			if err := r.c.enter(ctx, r.c.fileFamily(target), notWaited); err != nil {
				return nil, err
			}
		}
		who := new(taker)
		defer r.c.line.release(who)
		if r.gaveUp, err = r.c.waitTurn(ctx, who, r.app.SHA256, target, r.near != nil); err != nil { // each range: a turn may end between two
			return nil, err
		}
		h := http.Header{"Accept-Encoding": {"identity"}, "Range": {byteRange(start, end)}}
		r.c.sayWaits(h, target)
		resp, err := r.c.stream(ctx, &call{method: http.MethodGet, rawURL: target, headers: h, what: "file", within: within})
		if err == nil {
			r.begun = true
			r.c.line.served(who)
		}
		return resp, err
	}}
}

// current is the origin to ask: the same while it serves, else the next one, and the server when none is left. One that
// asked to come back later is passed by until then; when all did, it is the first that may be asked again.
func (r *route) current() *origin {
	if r.near != nil {
		return r.near.current()
	}
	all := r.origins()
	free := slices.DeleteFunc(slices.Clone(all), func(o *origin) bool { return r.leftOf(o.url) > 0 })
	if len(free) > 0 {
		i := slices.IndexFunc(free, func(o *origin) bool { return o.url == r.at })
		o := free[max(i, 0)]
		r.at = o.url
		return o
	}
	first := r.fromTheServer()
	for _, o := range all {
		if r.leftOf(o.url) < r.leftOf(first.url) {
			first = o
		}
	}
	return first
}

// leftOf is the time before an origin may be asked again.
func (r *route) leftOf(address string) time.Duration { return r.later[address].left(r.memory.clock()) }

// waiting is whether a source is only passed by for now: the server is then asked for a range, not for all the rest.
func (r *route) waiting() bool {
	return r.near == nil && slices.ContainsFunc(r.origins(), func(o *origin) bool { return r.leftOf(o.url) > 0 })
}

// wait waits for the origin to ask next, when each one asked to come back later; ctx's error when it ends first.
func (r *route) wait(ctx context.Context) error {
	if r.onTrial() != nil {
		return nil
	}
	o := r.current()
	left := r.leftOf(o.url)
	if left <= 0 {
		return nil
	}
	l := r.later[o.url]
	if r.near != nil && !o.server() { // never past the time to try the server again
		if until := r.near.serverAt.Sub(r.memory.clock()); until < left {
			return r.c.waitFor(ctx, r.app.SHA256, o.kind, l.pace, until)
		}
	}
	l.until = time.Time{}
	return r.c.waitFor(ctx, r.app.SHA256, o.kind, l.pace, left)
}

// holds is whether err asks to come back to o later, which is then passed by until that time and not left (Annex B.2):
// never for more than ten minutes in all without a byte, or Options.LongestWait for the server, which is waited for.
func (r *route) holds(o *origin, err error) bool {
	l := r.later[o.url]
	if l == nil {
		l = &later{}
	}
	patience := longestWait
	if o.server() || r.near != nil {
		patience = r.c.longestWait
	}
	_, held := l.asked(err, r.memory.clock(), patience)
	if held {
		r.later[o.url] = l
	}
	return held
}

// measure has the first of the grant's sources, three at most, measured before one is kept (L-19.7-20): those whose
// rate is not known from another file of the hour.
func (r *route) measure() {
	first := r.sources()
	first = first[:min(len(first), lantern.SourcesMeasured)]
	if len(first) < 2 {
		return
	}
	for _, o := range first {
		r.first, r.loads = append(r.first, o.url), append(r.loads, o.load)
		if r.memory.rate(o.url) < 0 {
			r.trial = append(r.trial, o.url)
		}
	}
	if len(r.trial) == 0 {
		r.choose()
	}
}

// onTrial is the next source to measure, nil once each was.
func (r *route) onTrial() *origin {
	for len(r.trial) > 0 {
		all := r.sources()
		if i := slices.IndexFunc(all, func(o *origin) bool { return o.url == r.trial[0] }); i >= 0 && r.leftOf(r.trial[0]) <= 0 {
			return all[i]
		}
		r.tried()
	}
	return nil
}

func (r *route) tried() {
	if r.trial = r.trial[1:]; len(r.trial) == 0 {
		r.choose()
	}
}

func (r *route) choose() {
	all := r.sources()
	rates := make([]float64, len(r.first))
	for i, address := range r.first {
		rates[i] = -1
		if slices.ContainsFunc(all, func(o *origin) bool { return o.url == address }) {
			rates[i] = r.memory.rate(address)
		}
	}
	if place := lantern.ChooseSource(r.loads, rates); place >= 0 {
		r.at = r.first[place]
	}
}

// served is told of a range that came whole and right, at rate bytes per second.
func (r *route) served(o *origin, rate float64) {
	r.memory.measured(o.url, rate)
	if len(r.trial) > 0 && r.trial[0] == o.url {
		r.tried()
	}
}

// mayChange is whether a source may be left for being slower than it was (L-19.7-22).
func (r *route) mayChange() bool {
	return r.changed.IsZero() || r.memory.clock().Sub(r.changed) >= changeEvery
}

// failed says what comes after an origin that failed (L-19.7-9 to L-19.7-11): one that asks to come back later is
// passed by until then, the server too, which is waited for; any other gives nothing more of this file, and nothing
// of any other for an hour when it gave other bytes than the server's; a 403 first asks for another grant, once. It
// gives err back when the server was the one: nothing comes after it. A maintenance of the server's is waited for as
// Options.OnMaintenance says, and this device's turn as Options.OnQueue does.
func (r *route) failed(ctx context.Context, o *origin, err error) error {
	if r.near != nil {
		return r.near.failed(ctx, o, err)
	}
	if o.server() {
		return r.serverSaid(ctx, o, err)
	}
	return r.sourceFailed(o, err)
}

// serverSaid is failed for the server.
func (r *route) serverSaid(ctx context.Context, o *origin, err error) error {
	if said := inMaintenance(err); said != nil {
		if err := r.c.waitOver(ctx, r.app.SHA256, o.url, said); err != nil {
			return err
		}
		r.begun = false
		if r.unanswered {
			r.renew(ctx)
		}
		return nil
	}
	if errors.Is(err, lantern.ErrQueued) && r.c.queues(o.url) {
		if r.gaveUp {
			return err
		}
		return nil // asked again, it waits first
	}
	if r.holds(o, err) {
		return nil
	}
	return err
}

// sourceFailed is failed for any other.
func (r *route) sourceFailed(o *origin, err error) error {
	if r.holds(o, err) {
		return nil
	}
	where, _ := lantern.OriginOf(o.url)
	place := where.Scheme + "://" + where.Host + ":" + strconv.Itoa(where.Port)
	if errors.Is(err, lantern.ErrIntegrity) {
		slog.Warn("lantern: a mirror or a peer gave other bytes than its server's", "from", place, "error", err)
		if o.kind == fromSource {
			r.memory.lied(o.url)
		}
	} else {
		slog.Debug("lantern: a mirror or a peer is left for this file", "from", place, "error", err)
		var status *sourceStatusError
		if errors.As(err, &status) && lantern.AfterSource(status.status, false) == lantern.SourceNewGrant && o.grant && !r.refused[o.url] {
			r.refused[o.url], r.due = true, true
			return nil
		}
		if errors.Is(err, errSlow) {
			r.changed = r.memory.clock()
		}
	}
	r.left[o.url] = true
	return nil
}

// clientOf is the HTTP client of a source, which checks the certificate of each connection before it sends a byte
// (L-19.7-6): by the source's spki, which stands in for the CA store, or by that store.
func (r *route) clientOf(s lantern.GrantSource) *http.Client {
	if s.SPKI == nil {
		if u, err := lantern.OriginOf(s.URL); err == nil && u.Scheme == "http" {
			return r.c.peer // a private network's address: no proxy is given the grant
		}
		return r.c.mirror
	}
	hc := r.pinned[*s.SPKI]
	if hc == nil {
		hc = pinnedClient(s)
		r.pinned[*s.SPKI] = hc
	}
	return hc
}

// pinnedClient talks only over connections whose certificate has the source's spki, whatever its names, its dates and
// who signed it (SPEC.md § 19.7).
func pinnedClient(s lantern.GrantSource) *http.Client {
	tr := newMirrorTransport()
	tr.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec // the server vouches for this key: it is checked below
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 || !lantern.SourceTrusted(s, spki(cs.PeerCertificates[0]), false) {
			return errors.New("lantern: the mirror's certificate is not the one its server named")
		}
		return nil
	}
	return &http.Client{Transport: tr, CheckRedirect: noRedirect}
}

func grantHeader(grant string) http.Header { return http.Header{lantern.GrantHeader: {grant}} }

func byteRange(start, end int64) string {
	return "bytes=" + strconv.FormatInt(start, 10) + "-" + strconv.FormatInt(end, 10)
}
