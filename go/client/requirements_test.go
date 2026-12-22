// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// recorder keeps what each request sent, whole (its line, its headers and its body), and answers it with next.
type recorder struct {
	mu   sync.Mutex
	sent []string
	next http.Handler
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	var all strings.Builder
	all.WriteString(r.Method + " " + r.RequestURI + "\n")
	_ = r.Header.Write(&all)
	all.Write(body)
	rec.mu.Lock()
	rec.sent = append(rec.sent, all.String())
	rec.mu.Unlock()
	rec.next.ServeHTTP(w, r)
}

// neverSent fails when a request holds secret, as bytes, hex or base64.
func (rec *recorder) neverSent(t *testing.T, name string, secret []byte) {
	t.Helper()
	for _, form := range []string{
		string(secret), hex.EncodeToString(secret), strings.ToUpper(hex.EncodeToString(secret)),
		base64.RawStdEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret),
	} {
		for _, sent := range rec.sent {
			if strings.Contains(sent, form) {
				t.Errorf("%s was sent in %q", name, strings.SplitN(sent, "\n", 2)[0])
			}
		}
	}
}

// L-2-5, L-2-6, L-2-7
func TestEveryRequestSaysWhoAsksForWhat(t *testing.T) {
	s := newShelf(t)
	srv := serve(t, s, false)
	c, err := client.New(srv.URL, client.Options{UserAgent: "PaperLamp/1.2", AcceptLanguage: "fr, en;q=0.5", Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	if status, err := c.GetForTest(t.Context(), "/apps"); err != nil || status != 200 {
		t.Fatalf("%d %v", status, err)
	}
	if len(s.seen) != 2 {
		t.Fatalf("%d requests, want the handshake and the apps", len(s.seen))
	}
	for _, r := range s.seen {
		for name, want := range map[string]string{"User-Agent": "PaperLamp/1.2", "Accept-Language": "fr, en;q=0.5", "Lantern-Platform": "switch"} {
			if got := r.Header.Get(name); got != want {
				t.Errorf("%s: %s %q, want %q", r.URL.Path, name, got, want)
			}
		}
	}
}

// L-5.4-2, L-5.4-4: a client pairs with a key, and gives its public half alone.
func TestTheDeviceKeyIsNeverSent(t *testing.T) {
	s := newShelf(t)
	rec := &recorder{next: s}
	s.url = httptestServer(t, rec)
	c, _ := client.New(s.url, client.Options{})
	ctx := t.Context()
	p, err := c.Pair(ctx, "Test console", []string{"library"}, client.PairOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.Interval = time.Millisecond
	record, err := c.WaitForPairing(ctx, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	later, err := client.Paired(record, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if status, err := later.GetForTest(ctx, "/apps"); err != nil || status != 200 {
		t.Fatalf("%d %v", status, err)
	}
	if all := strings.Join(rec.sent, "\n"); !strings.Contains(all, p.Key.PublicBase64()) || !strings.Contains(all, "Signature: ") {
		t.Fatal("no request gave the public key, or none was signed")
	}
	rec.neverSent(t, "the device's private key", p.Key.Seed())
}

// L-9.4-2: of a save key, only its id leaves the device.
func TestTheSaveKeyIsNeverSent(t *testing.T) {
	hello := testutil.Read(t, "examples", "v1", "handshake.json")
	saved := testutil.Read(t, "examples", "v1", "save.json")
	rec := &recorder{next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(saved)
			return
		}
		_, _ = w.Write(hello)
	})}
	c, _ := client.New(httptestServer(t, rec), client.Options{Token: "et_x", Platform: "switch"})
	key, err := lantern.GenerateSaveKey()
	if err != nil {
		t.Fatal(err)
	}
	// the answer is of another save: what matters here is what was sent
	_, _ = c.UploadEncryptedSave(t.Context(), "0100ABCD00010000", client.SaveMeta{Kind: "account"}, key, []byte("PK archive"))
	id, _ := key.KeyID()
	upload := rec.sent[len(rec.sent)-1]
	if !strings.HasPrefix(upload, "POST ") || !strings.Contains(upload, id) {
		t.Fatalf("no upload with the key's id: %q", strings.SplitN(upload, "\n", 2)[0])
	}
	if strings.Contains(upload, "PK archive") {
		t.Error("the archive was sent in the clear")
	}
	rec.neverSent(t, "the save key", key.Bytes())
	for _, sent := range rec.sent {
		if strings.Contains(sent, key.Phrase()) || strings.Contains(sent, strings.ReplaceAll(key.Phrase(), "-", "")) {
			t.Error("the recovery phrase was sent")
		}
	}
}
