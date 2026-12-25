// SPDX-License-Identifier: MIT

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Files that go on when the server is away, on the permit it gave (SPEC.md § 27).

// permitEvery is the time between two permits, at least (§ 27.6).
const permitEvery = 24 * time.Hour

var errNoDeviceKey = errors.New("lantern: a permit is for a device whose token is bound to its key: give the client its Key")

// permitTerms is what the server says of its permits; false when it gives none.
func (c *Client) permitTerms() (terms lantern.PermitTerms, peers, ok bool) {
	hello := c.Hello()
	if hello == nil || hello.Offline == nil {
		return terms, false, false
	}
	key, level := lantern.GrantKey(hello.Peers), hello.Features["offline"]
	if key == nil || level < 1 || level > lantern.Schema {
		return terms, false, false
	}
	terms = lantern.PermitTerms{UID: hello.UID, Key: key, Lifetime: hello.Offline.Lifetime, Now: c.now().Unix()}
	return terms, hello.Offline.Peers != nil && *hello.Offline.Peers, true
}

func (c *Client) permitDue(kept *lantern.KeptPermit) bool {
	terms, _, ok := c.permitTerms()
	if kept == nil || !ok || kept.UID != terms.UID || !bytes.Equal(kept.Key, terms.Key) || !kept.Good(terms.Now) {
		return true
	}
	since := terms.Now - kept.Asked
	return since < 0 || since >= int64(permitEvery/time.Second)
}

func (c *Client) deviceKey() (*lantern.SigningKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key == nil {
		return nil, errNoDeviceKey
	}
	return c.key, nil
}

// Permit is what to keep for when the server is away: its permit for this device, whose token is bound to its key
// (Options.Key), with the list of files that it stands for and the mirrors that take it (SPEC.md § 27.1, § 27.2). Call it
// when an application starts and gets its catalogue, with what is kept, which comes back unchanged for a day; the list is
// read again only when it changed. platform is the one whose files to list, "" for all.
//
// It is nil, without an error, when the server gives no permits (any more): erase what is kept. Erase it too when this or
// any other call gives an error for which lantern.ErasesPermit is true, when the user signs out, and when they remove the
// server (L-27.6-2); keep it when the server is only away.
func (c *Client) Permit(ctx context.Context, kept *lantern.KeptPermit, platform string) (*lantern.KeptPermit, error) {
	if c.Hello() == nil || c.permitDue(kept) {
		if _, err := c.Handshake(ctx); err != nil {
			return nil, err
		}
	}
	if _, _, ok := c.permitTerms(); !ok {
		return nil, nil
	}
	if !c.permitDue(kept) {
		return kept, nil
	}
	device, err := c.deviceKey()
	if err != nil {
		return nil, err
	}
	var query url.Values
	if platform != "" {
		query = url.Values{"platform": {platform}}
	}
	for last := false; ; last = true {
		// The library may change between the two answers (L-27.2-2)
		permit, err := c.askPermit(ctx, kept, device, query)
		if err == nil || last || !errors.Is(err, lantern.ErrNotFound) && !errors.Is(err, lantern.ErrIntegrity) {
			return permit, err
		}
	}
}

func (c *Client) askPermit(ctx context.Context, kept *lantern.KeptPermit, device *lantern.SigningKey, query url.Values) (*lantern.KeptPermit, error) {
	resp, err := c.send(ctx, &call{method: http.MethodGet, path: "/offline", query: query, what: "permit"}, lantern.MaxJSONDocument)
	if err != nil {
		return nil, err
	}
	if err := c.expect(resp, "permit", http.StatusOK); err != nil {
		return nil, err
	}
	mirrors := takeMirrors(resp)
	answer, err := read[lantern.Offline](c, "permit", resp)
	if err != nil {
		return nil, err
	}
	terms, peers, _ := c.permitTerms()
	terms.DeviceKey = device.Public()
	stated := lantern.ReadPermit(answer.Permit, terms.UID, terms.Key)
	var files []string
	if stated != nil && kept != nil && kept.Root == stated.Root {
		files = kept.Files
	} else {
		address, _, _ := strings.Cut(answer.Files.URL, "?")
		root := address[strings.LastIndexByte(address, '/')+1:]
		if !lantern.SHA256Pattern.MatchString(root) {
			return nil, &lantern.DocumentError{Where: "permit", Reason: "without the list it stands for"}
		}
		list, err := getJSON[lantern.OfflineFiles](c, ctx, "a permit's files", "/offline/files/"+root, query)
		if err != nil {
			return nil, err
		}
		files = list.Files
	}
	terms.Now = c.now().Unix()
	if err := lantern.CheckPermit(answer.Permit, files, terms); err != nil {
		return nil, fmt.Errorf("%w: %w", lantern.ErrIntegrity, err)
	}
	out := lantern.NewKeptPermit(answer.Permit, terms.UID, terms.Key, files)
	out.Mirrors, out.Peers, out.Asked = lantern.PermitMirrors(mirrors), peers, terms.Now
	return out, nil
}

// takeMirrors takes the mirrors out of a permit's answer, one by one: one that this library cannot read is passed by, and
// the permit is as good without it.
func takeMirrors(resp *response) (mirrors []lantern.OfflineMirror) {
	var doc map[string]json.RawMessage
	if _, err := lantern.LoadJSON(resp.body, lantern.LoadOptions{Where: "permit"}); err != nil || json.Unmarshal(resp.body, &doc) != nil {
		return nil // which its reader refuses
	}
	var entries []json.RawMessage
	_ = json.Unmarshal(doc["mirrors"], &entries)
	for _, raw := range entries {
		var m lantern.OfflineMirror
		if m.UnmarshalJSON(raw) == nil {
			mirrors = append(mirrors, m)
		}
	}
	delete(doc, "mirrors")
	if body, err := json.Marshal(doc); err == nil {
		resp.body = body
	}
	return mirrors
}

// AskWithdrawn is what a server.Holder asks its server (SPEC.md § 27.3). It gives no error, and never waits much over ten
// seconds: a status of 0 says that the server did not answer.
func (c *Client) AskWithdrawn(ctx context.Context) lantern.WithdrawnAnswer {
	ctx, cancel := context.WithTimeout(ctx, lantern.OfflineAskTimeout)
	defer cancel()
	resp, err := c.send(ctx, &call{method: http.MethodGet, path: "/offline/withdrawn", what: "what was withdrawn"}, lantern.MaxJSONDocument)
	var out lantern.WithdrawnAnswer
	if resp != nil {
		out.Status = resp.status
		out.Date, _ = http.ParseTime(resp.header.Get("Date"))
		if err == nil && resp.status == http.StatusOK {
			out.Document = resp.body
		}
		return out
	}
	var said *lantern.ProblemError
	var status *lantern.DocumentError
	switch {
	case errors.As(err, &said):
		out.Status = said.Status
	case errors.As(err, &status):
		out.Status = http.StatusOK // an answer that cannot be read
	}
	return out
}

// ShareCard is the card of this console, which shares: its server's word that the peer peer (its uid, SPEC.md § 19.5)
// shows the certificate spki (§ 27.5). Ask once a day while it shares. The error is lantern.ErrForbidden when the server
// lets no console give files on a permit, lantern.ErrConflict when the peer's uid has another device's card: stop serving
// then (L-27.5-9).
func (c *Client) ShareCard(ctx context.Context, peer, spki string) (string, error) {
	if !lantern.IsPeerUID(peer) {
		return "", errors.New("lantern: a peer's uid is a UUID, in lower case")
	}
	if !lantern.SHA256Pattern.MatchString(spki) {
		return "", errors.New("lantern: spki is the SHA-256 of the certificate's key, in lower-case hex")
	}
	if c.Hello() == nil {
		if _, err := c.Handshake(ctx); err != nil {
			return "", err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, lantern.OfflineAskTimeout)
	defer cancel()
	body := lantern.OfflineCardRequest{Schema: lantern.Schema, Peer: peer, SPKI: spki}
	resp, err := c.send(ctx, &call{method: http.MethodPut, path: "/offline/card", body: body, what: "card"}, lantern.MaxJSONDocument)
	if err != nil {
		return "", err
	}
	if err := c.expect(resp, "card", http.StatusOK); err != nil {
		return "", err
	}
	doc, err := read[lantern.OfflineCard](c, "card", resp)
	if err != nil {
		return "", err
	}
	terms, _, ok := c.permitTerms()
	if !ok || !lantern.VouchedFor(doc.Card, terms.UID, terms.Key, peer, spki, terms.Now) {
		return "", fmt.Errorf("%w: the server's card is not one for this console", lantern.ErrIntegrity)
	}
	return doc.Card, nil
}

// DropCard tells the server that this console shares no more.
func (c *Client) DropCard(ctx context.Context) error {
	return c.noContent(ctx, &call{method: http.MethodDelete, path: "/offline/card", what: "card"})
}

// DownloadWithoutServer saves an app's file at path, as DownloadVia does, while the server may be away (SPEC.md § 27.6).
// app is of the catalogue kept, and what comes is checked against it, whoever gives it (L-27.6-4, L-27.6-7); kept is what
// Permit gave, nil for none; peers are the consoles found on the network.
//
// The server is asked first, and the permit used only when it cannot be reached, is silent for ten seconds or answers 5xx
// (L-27.6-1): then the permit's mirrors, then the consoles among peers that the server vouches for, without a question to
// the user. The server is tried again each minute, and goes on with the file. What was checked by the file's index stays
// at path+".part" for the next call. The error is the server's own when nobody else gives the file.
//
// For a homebrew package, give an App with the package's File, Size, SHA256 and Chunks.
func (c *Client) DownloadWithoutServer(ctx context.Context, app *lantern.App, path string, kept *lantern.KeptPermit, peers []lantern.Peer, progress func(done, total int64)) error {
	r, err := c.withoutServer(ctx, app, kept, peers)
	if err != nil {
		return err
	}
	defer r.close()
	index, err := r.near.index(ctx)
	if err != nil {
		return err
	}
	_, err = c.saveBy(ctx, r, index, path, progress)
	return err
}

// ReadWithoutServer is DownloadWithoutServer a chunk at a time, for an installer, as ReadChecked gives it (§ 22.5): each
// chunk is checked by the index, whoever gave the index too. The error is lantern.ErrUnusableIndex, before anything else,
// for a file whose index nobody gives.
func (c *Client) ReadWithoutServer(ctx context.Context, app *lantern.App, kept *lantern.KeptPermit, peers []lantern.Peer) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		r, err := c.withoutServer(ctx, app, kept, peers)
		if err != nil {
			yield(nil, err)
			return
		}
		defer r.close()
		index, err := r.near.index(ctx)
		if err == nil && index == nil {
			err = fmt.Errorf("%w: nobody gave one for this file", lantern.ErrUnusableIndex)
		}
		if err != nil {
			yield(nil, err)
			return
		}
		giveChunks(ctx, r, index, yield)
	}
}

// withoutServer is the route of a file whose server may be away.
func (c *Client) withoutServer(ctx context.Context, app *lantern.App, kept *lantern.KeptPermit, peers []lantern.Peer) (*route, error) {
	device, err := c.deviceKey()
	if err != nil {
		return nil, err
	}
	if err := c.checkSystem(ctx, app); err != nil {
		return nil, err
	}
	if kept != nil && (!kept.Good(c.now().Unix()) || !kept.Lists(app.SHA256)) {
		kept = nil
	}
	r := &route{c: c, app: app, memory: c.memory, left: map[string]bool{}, later: map[string]*later{}}
	r.near = newNearby(r, kept, device, peers)
	return r, nil
}

// silence is how long a server or a holder that others may stand in for is waited for.
func (c *Client) silence() time.Duration { return min(c.timeout, c.pace.silence) }
