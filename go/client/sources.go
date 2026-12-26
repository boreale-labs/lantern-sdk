// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Mirrors and peers (SPEC.md § 19) serve the bytes of a file by its hash, and are untrusted: what
// they say decides nothing (L-19.1-1). They get none of the server's credentials (L-19.1-2): a
// request to them carries no token, no signature and no cookie, and a redirect is not followed. A
// peer gets a grant, and nothing else (§ 19.3).

// sourceClients are the HTTP clients of mirrors (their certificates checked as any site's) and of
// peers over plain HTTP (over HTTPS, a peer's certificate is its own and pinned: peerAccess). What
// either serves is checked by its hash. Neither shares the server's transport, whose pin is the
// server's.
func newSourceClients() (mirror, peer *http.Client) {
	// a peer is on the local network: no proxy, and a dial that gives up
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	p := &http.Transport{
		DialContext: dialer.DialContext, MaxIdleConns: 8, IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 15 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{Transport: newMirrorTransport(), CheckRedirect: noRedirect}, &http.Client{Transport: p, CheckRedirect: noRedirect}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func newMirrorTransport() *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, MaxIdleConns: 8,
		IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 15 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

// Grant asks the server for a grant to read a file from a peer (SPEC.md § 19.3), by its SHA-256.
// The grant is checked before it is given: it names this file and its size, it is signed by the
// server's grant key (the handshake's peers.key) for this server's uid, and it lives
// peers.grant_lifetime seconds at most (L-19.3-2). A file the server would not serve is
// lantern.ErrNotFound.
func (c *Client) Grant(ctx context.Context, sha256 string) (*lantern.Grant, error) {
	if !lantern.SHA256Pattern.MatchString(sha256) {
		return nil, errors.New("lantern: sha256 is 64 lower-case hex digits")
	}
	g, err := getJSON[lantern.Grant](c, ctx, "grant", "/grants/sha256/"+sha256, nil)
	if err != nil {
		return nil, err
	}
	hello := c.Hello()
	if hello == nil {
		var err error
		if hello, err = c.Handshake(ctx); err != nil {
			return nil, err
		}
	}
	if hello.Peers == nil {
		return nil, fmt.Errorf("%w: a grant from a server that offers no peers", lantern.ErrUnexpectedResponse)
	}
	bad := func(why string) (*lantern.Grant, error) {
		return nil, fmt.Errorf("%w: grant: %s", lantern.ErrUnexpectedResponse, why)
	}
	now := c.now().Unix()
	payload := lantern.VerifyGrant(g.Grant, map[string]string{hello.UID: hello.Peers.Key}, now)
	switch {
	case payload == nil:
		return bad("it does not verify with the server's grant key")
	case g.SHA256 != sha256 || payload.SHA256 != sha256:
		return bad("it names another file")
	case payload.Size != g.Size:
		return bad("its size is not the document's")
	case hello.Peers.GrantLifetime > lantern.GrantLifetimeLimit || payload.Exp > now+hello.Peers.GrantLifetime+grantSlack:
		return bad("it lives longer than peers.grant_lifetime")
	}
	return g, nil
}

// openSource opens a file at an address that is not the server's: no credential of the server goes,
// a redirect is not followed, and the answer is checked as OpenFile's (see newFile).
func (c *Client) openSource(ctx context.Context, hc *http.Client, target, what string, extra http.Header, size int64, sha string, offset int64, prefix *lantern.Sha256) (*File, error) {
	if offset < 0 || offset > size {
		return nil, fmt.Errorf("lantern: offset %d is outside a file of %d bytes", offset, size)
	}
	if offset > 0 && (prefix == nil || prefix.Size() != offset) {
		return nil, errors.New("lantern: resuming needs the SHA-256 of the bytes before the offset")
	}
	if !lantern.SHA256Pattern.MatchString(sha) {
		return nil, &lantern.DocumentError{Where: what, Reason: "no SHA-256"}
	}
	rng := ""
	if offset > 0 {
		rng = "bytes=" + strconv.FormatInt(offset, 10) + "-"
	}
	resp, err := c.sourceStream(ctx, hc, target, what, extra, rng, c.timeout, 0)
	if err != nil {
		return nil, err
	}
	f, err := c.newFile(resp, size, sha, offset, prefix, false)
	if err == nil {
		c.hear(sha, what, resp.Header)
	}
	return f, err
}

// askSource asks a mirror or a peer for the bytes start to end of a file: a source that says nothing for ten seconds,
// before its answer or during it, is given up (Annex B.19).
func (c *Client) askSource(ctx context.Context, hc *http.Client, target, what string, extra http.Header, start, end int64) (*http.Response, error) {
	silence := c.pace.silence
	return c.sourceStream(ctx, hc, target, what, extra, byteRange(start, end), min(c.timeout, silence), silence)
}

// sourceStatusError is a mirror's or a peer's refusal: an ErrUnexpectedResponse whose status is known.
type sourceStatusError struct {
	what   string
	status int
	answer *lantern.ProblemError // what its headers say
}

func (e *sourceStatusError) Error() string {
	return fmt.Sprintf("%v: %s: status %d", lantern.ErrUnexpectedResponse, e.what, e.status)
}

func (e *sourceStatusError) Unwrap() error { return lantern.ErrUnexpectedResponse }

// sourceStream asks an address that is not the server's for rng (a Range header's value, "" for the
// whole file): no credential of the server goes, a redirect is not followed, and only an answer of
// a success status is given, its body closing what it started. timeout bounds the wait for the
// answer; a read of its body that waits longer than silence fails (0: ctx alone ends it).
func (c *Client) sourceStream(ctx context.Context, hc *http.Client, target, what string, extra http.Header, rng string, timeout, silence time.Duration) (*http.Response, error) {
	sctx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(sctx, http.MethodGet, target, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept-Encoding", "identity")
	if rng != "" {
		req.Header.Set("Range", rng)
	}
	for k, v := range extra {
		req.Header[k] = v
	}
	timer := time.AfterFunc(timeout, cancel)
	resp, err := hc.Do(req)
	if !timer.Stop() && err == nil {
		resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("%w: no answer in %s", lantern.ErrTransport, timeout)
	}
	if err != nil {
		cancel()
		return nil, fmt.Errorf("%w: %w", lantern.ErrTransport, err)
	}
	if resp.StatusCode >= 300 {
		resp.Body.Close()
		cancel()
		return nil, &sourceStatusError{what, resp.StatusCode, lantern.NewProblemError(resp.StatusCode, nil, flat(resp.Header))}
	}
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	if silence > 0 {
		resp.Body = &impatientBody{ReadCloser: resp.Body, silence: silence, cancel: cancel}
	}
	return resp, nil
}

// impatientBody is a body whose Read gives up on a source that says nothing for silence.
type impatientBody struct {
	io.ReadCloser
	silence time.Duration
	cancel  context.CancelFunc
}

func (b *impatientBody) Read(p []byte) (int, error) {
	timer := time.AfterFunc(b.silence, b.cancel)
	defer timer.Stop()
	return b.ReadCloser.Read(p)
}

// OpenMirror opens a file at one of its mirrors (SPEC.md § 19.2), from byte offset like OpenFile.
// The address must be one a client may read (lantern.MirrorAllowed). The File is checked against
// the size and SHA-256 the server's document gave, whatever the mirror says.
func (c *Client) OpenMirror(ctx context.Context, address string, size int64, sha string, offset int64, prefix *lantern.Sha256) (*File, error) {
	if !lantern.MirrorAllowed(address) {
		return nil, fmt.Errorf("%w: a mirror at %q, which a client does not read (SPEC.md § 19.2)", lantern.ErrUnexpectedResponse, lantern.Clip(address, 100))
	}
	return c.openSource(ctx, c.mirror, address, "mirror", nil, size, sha, offset, prefix)
}

// OpenPeer opens a file on a peer (SPEC.md § 19.4) with the grant the server gave for it (Grant),
// from byte offset like OpenFile. Only the grant goes to the peer. A peer of a link between two
// devices (§ 19.8) is opened over HTTPS alone, and only with Options.PeerLinks (L-19.8-2, L-19.8-3).
func (c *Client) OpenPeer(ctx context.Context, peer *lantern.Peer, grant string, size int64, sha string, offset int64, prefix *lantern.Sha256) (*File, error) {
	if peer == nil || peer.URL == "" {
		return nil, errors.New("lantern: no peer")
	}
	if err := checkPeerURL(peer.URL, c.PeerLinks()); err != nil {
		return nil, err
	}
	target, err := lantern.BlobURL(peer.URL, sha)
	if err != nil {
		return nil, err
	}
	if len(grant) > lantern.GrantLimit {
		return nil, errors.New("lantern: a grant above its limit")
	}
	// over HTTPS, the certificate of the very connection the grant goes over is checked in its
	// handshake (L-19.6-1), before a byte of the request is sent
	hc, err := c.access(peer).client(ctx)
	if err != nil {
		return nil, err
	}
	return c.openSource(ctx, hc, target, "peer", http.Header{lantern.GrantHeader: {grant}}, size, sha, offset, prefix)
}

// checkPeerURL refuses a peer address that is not an http or https URL with a host and no
// credentials in it: a peer's address comes from the network, and only the grant goes to it.
// A peer is on the LAN (SPEC.md § 19.5): the grant is not sent to a name or to a public address,
// `tls=1` or not. link is whether the user opened or joined a link between two devices (§ 19.8):
// its addresses are then let through too, over HTTPS alone (L-19.8-2, L-19.8-3).
func checkPeerURL(raw string, link bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("lantern: peer address %q is not an http(s) URL with a host and no credentials", lantern.Clip(raw, 80))
	}
	if lantern.NearPeer(u.Hostname(), u.Scheme == "https", link) {
		return nil
	}
	if lantern.IsLinkAddress(u.Hostname()) {
		return fmt.Errorf("lantern: peer address %q is of a link between two devices: HTTPS alone, and only once its user opened one (SPEC.md § 19.8)", lantern.Clip(raw, 80))
	}
	return fmt.Errorf("lantern: peer address %q is not an address of a private network (SPEC.md § 19.5)", lantern.Clip(raw, 80))
}

// Sources are where DownloadVia looks for a file before it asks the server. The mirrors that the
// server names in the file's grant come first (SPEC.md § 19.7), once the handshake of a server that
// gives grants was read; then the peers, then the file's own mirrors.
type Sources struct {
	// Peers are tried in order: those that take this server's grants (see discovery.PeersOf). A
	// grant is asked of the server once, for all.
	Peers []lantern.Peer
	// Mirrors says whether the file's own mirrors (SPEC.md § 19.2) are tried, after the peers.
	Mirrors bool
	// SkipNamed leaves out the mirrors the server names in the file's grant (SPEC.md § 19.7).
	SkipNamed bool
}

// DownloadVia saves an app's file at path as Download does, from a peer or a mirror when it can, and
// from the server when none gives the file (L-19.1-3): a source that fails, or whose bytes fail the
// check, is passed by. It gives where the file came from: "source" (a mirror the grant names),
// "peer", "mirror" or "server"; the last that served, when there were several.
//
// When the server names mirrors for the file (SPEC.md § 19.7), it is read as ranges of 64 MiB: each
// chunk is checked by the server's index before it is kept, when the file has one, and what an
// interrupted call left at path+".part" is taken again. A source that lies, refuses, stalls for ten
// seconds or slows down is left for the next one, then for the server, from the last chunk checked:
// the only error is what the server itself answers. A file of 100 MB or more with an index is read
// from the fastest of the first three when it is twice as fast as the first, measured with bytes it
// needs anyway. One that asks to come back later (429, or 503 with Retry-After) is passed by until then, and asked
// again; the server is waited for (Options.LongestWait). What was learnt of the mirrors is kept in Options.MirrorMemory.
//
// A maintenance of the server (SPEC.md § 4.4) leaves the mirrors as they are; what only the server gives is waited for as
// Options.OnMaintenance says. Without it the error is lantern.ErrInMaintenance, and the next call goes on from what is
// kept. The bytes that the server itself gives wait for this device's turn (§ 25) as Options.OnQueue says.
func (c *Client) DownloadVia(ctx context.Context, app *lantern.App, path string, src Sources, progress func(done, total int64)) (string, error) {
	if err := c.checkSystem(ctx, app); err != nil {
		return "", err
	}
	return c.downloadVia(ctx, app, path, src, progress)
}

// downloadVia is DownloadVia without the system check, for the callers that did it.
func (c *Client) downloadVia(ctx context.Context, app *lantern.App, path string, src Sources, progress func(done, total int64)) (string, error) {
	r := c.routeOf(ctx, app, src)
	defer r.close()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	for r.unanswered && len(r.origins()) == 0 {
		if _, held := c.waiting.holds("library"); !held {
			break
		}
		if err := c.waitOver(ctx, app.SHA256, app.File, c.heldBack()); err != nil {
			return "", err
		}
		r.renew(ctx) // its mirrors spare a server that has just come back
	}
	if app.Size > 0 && len(r.sources()) > 0 {
		from, err := c.save(ctx, r, path, progress)
		if err == nil || !errors.Is(err, lantern.ErrIntegrity) {
			return from, err
		}
		// the server's index does not agree with its document: the whole file from it (L-22.3-4)
		if err := c.downloadAll(ctx, app, path, progress); err != nil {
			return "", err
		}
		return fromServer, nil
	}
	try := func(open func(offset int64, prefix *lantern.Sha256) (*File, error)) error {
		return download(ctx, app.Size, app.SHA256, path, progress, open)
	}
	if r.grant != nil {
		for i := range src.Peers {
			err := try(func(offset int64, prefix *lantern.Sha256) (*File, error) {
				return c.OpenPeer(ctx, &src.Peers[i], r.grant.Grant, app.Size, app.SHA256, offset, prefix)
			})
			if err == nil {
				return fromPeer, nil
			}
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
		}
	}
	for _, address := range r.mirrors {
		err := try(func(offset int64, prefix *lantern.Sha256) (*File, error) {
			return c.OpenMirror(ctx, address, app.Size, app.SHA256, offset, prefix)
		})
		if err == nil {
			return fromMirror, nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	if err := c.downloadAll(ctx, app, path, progress); err != nil {
		return "", err
	}
	return fromServer, nil
}

// grantSlack is the seconds a grant may live beyond peers.grant_lifetime before it is refused: the
// clocks of the two sides are not the same to the second.
const grantSlack = 60
