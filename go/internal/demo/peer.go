// SPDX-License-Identifier: MIT

package demo

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

const (
	// PeerRate is the requests per second that a Peer answers to one address, PeerSlots its downloads at once, PeerUID the
	// uid it announces.
	PeerRate  = 30
	PeerSlots = 2
	PeerUID   = "6b0e2f7a-4c1d-4e5b-9a38-7d2c5f1e0b94"
)

// Peer is another console that has the demo's files (SPEC.md § 19.4), below Base: it gives one to who holds a grant of
// the demo server's, or a permit that Holder admits (§ 27.4), its chunk index too, and its card.
type Peer struct {
	// Files are the bytes it has, by SHA-256, and Indexes the chunk indexes.
	Files, Indexes map[string][]byte
	// Holder admits who holds a permit; nil for a peer that takes none.
	Holder *server.Holder
	// Card is its server's word for its certificate (§ 27.5), "" without one.
	Card func() string
	// Rate is PeerRate when 0.
	Rate int

	mu     sync.Mutex
	second time.Time
	asked  map[string]int
	giving int
}

// NewPeer is a peer that has every app of lib, and their chunk indexes.
func NewPeer(lib *server.MemoryLibrary) (*Peer, error) {
	ctx := context.Background()
	p := &Peer{Files: map[string][]byte{}, Indexes: map[string][]byte{}}
	apps, err := lib.Apps(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		file, err := lib.File(ctx, a.File[strings.LastIndexByte(a.File, '/')+1:])
		if err != nil {
			return nil, err
		}
		body, err := file.Open()
		if err != nil {
			return nil, err
		}
		p.Files[a.SHA256], err = io.ReadAll(body)
		body.Close()
		if err != nil {
			return nil, err
		}
		if a.Chunks == nil {
			continue
		}
		if p.Indexes[a.SHA256], err = lib.ChunkIndex(ctx, a.SHA256); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (p *Peer) busy(address string) bool {
	host, _, _ := net.SplitHostPort(address)
	p.mu.Lock()
	defer p.mu.Unlock()
	if now := time.Now(); p.asked == nil || now.Sub(p.second) >= time.Second {
		p.second, p.asked = now, map[string]int{}
	}
	p.asked[host]++
	rate := p.Rate
	if rate == 0 {
		rate = PeerRate
	}
	return p.asked[host] > rate
}

func refuse(w http.ResponseWriter, status int, code, title string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"schema": lantern.Schema, "type": "about:blank", "title": title, "status": status, "code": code})
}

// ServeHTTP answers GET and HEAD of the routes of a peer.
func (p *Peer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+Base+"/v1/blobs/sha256/{sha}", func(w http.ResponseWriter, r *http.Request) { p.give(w, r, p.Files, "application/octet-stream") })
	mux.HandleFunc("GET "+Base+"/v1/chunks/sha256/{sha}", func(w http.ResponseWriter, r *http.Request) { p.give(w, r, p.Indexes, "application/json") })
	mux.HandleFunc("GET "+Base+"/v1/offline/cards/{uid}", func(w http.ResponseWriter, r *http.Request) {
		card := ""
		if p.Card != nil && r.PathValue("uid") == UID {
			card = p.Card()
		}
		if card == "" {
			refuse(w, http.StatusNotFound, "not_found", "No card of that server")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"schema": lantern.Schema, "card": card})
	})
	if p.busy(r.RemoteAddr) {
		w.Header().Set("Retry-After", "1")
		refuse(w, http.StatusTooManyRequests, "slow_down", "Too many requests")
		return
	}
	mux.ServeHTTP(w, r)
}

func (p *Peer) give(w http.ResponseWriter, r *http.Request, files map[string][]byte, kind string) {
	sha := r.PathValue("sha")
	if p.Holder != nil && r.Header.Get(lantern.PermitHeader) != "" {
		if !p.Holder.Admits(w, r, sha) {
			return
		}
	} else {
		keys := map[string]string{UID: base64.StdEncoding.EncodeToString(GrantKey().Public().(ed25519.PublicKey))}
		if grant := lantern.VerifyGrant(r.Header.Get(lantern.GrantHeader), keys, time.Now().Unix()); grant == nil || grant.SHA256 != sha {
			refuse(w, http.StatusForbidden, "forbidden", "This file needs a grant")
			return
		}
	}
	data, ok := files[sha]
	if !ok {
		refuse(w, http.StatusNotFound, "not_found", "Not here")
		return
	}
	p.mu.Lock()
	full := p.giving >= PeerSlots
	if !full {
		p.giving++
	}
	p.mu.Unlock()
	if full {
		w.Header().Set("Retry-After", "1")
		refuse(w, http.StatusTooManyRequests, "slow_down", "Too many downloads")
		return
	}
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.giving--
	}()
	w.Header().Set("Content-Type", kind)
	if kind != "application/json" {
		digest, err := lantern.FormatDigest(sha)
		if err != nil {
			panic(fmt.Sprintf("demo: %v", err)) // the hash of a file held
		}
		w.Header().Set("Repr-Digest", digest)
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
}

// Announce answers the datagrams that ask for peers (SPEC.md § 19.5), for a Peer that listens on port in plain HTTP,
// until conn is closed.
func Announce(conn net.PacketConn, port int) {
	reply, err := json.Marshal(map[string]any{"schema": lantern.Schema, "lantern": "peer", "uid": PeerUID, "name": "Attic",
		"port": port, "tls": false, "base": Base, "slots": PeerSlots, "servers": []string{UID}})
	if err != nil {
		panic(fmt.Sprintf("demo: %v", err)) // a document of this file's
	}
	buf := make([]byte, lantern.MaxDatagram+1)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		var ask struct {
			Lantern string `json:"lantern"`
			Peers   bool   `json:"peers"`
		}
		if json.Unmarshal(buf[:n], &ask) == nil && ask.Lantern == "discover" && ask.Peers {
			_, _ = conn.WriteTo(reply, from)
		}
	}
}
