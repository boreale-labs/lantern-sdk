// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
)

// helloJSON is a handshake with what a test adds.
func helloJSON(more map[string]any) map[string]any {
	doc := map[string]any{"schema": 1, "uid": demo.UID, "name": "Demo shelf", "base": "/api/lantern", "versions": []int{1},
		"platforms": []string{"switch"}, "account": map[string]any{"state": "active", "scopes": []string{"library"}},
		"features": map[string]int{"library": 1, "account": 0}}
	for k, v := range more {
		doc[k] = v
	}
	return doc
}

// L-5.8-8, L-5.8-9: the server is asked even at `features.account` 0; true only when no access is left
func TestSigningOutForgetsWhateverTheAnswer(t *testing.T) {
	problem := func(status int, code string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(status)
			_, _ = w.Write(fmt.Appendf(nil, `{"schema":1,"type":"x","title":"t","status":%d,"code":%q}`, status, code))
		}
	}
	for name, c := range map[string]struct {
		answer func(http.ResponseWriter)
		gone   bool
	}{
		"204":                    {func(w http.ResponseWriter) { w.WriteHeader(204) }, true},
		"a token already dead":   {problem(401, "unauthorized"), true},
		"a signature refused":    {problem(401, "signature_invalid"), false},
		"no such route":          {problem(404, "not_found"), false},
		"a server that is stuck": {problem(500, "internal"), false},
		"a cut":                  {func(http.ResponseWriter) { panic(http.ErrAbortHandler) }, false},
	} {
		var asked atomic.Int32
		after := ""
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/.well-known/lantern":
				after = r.Header.Get("Authorization")
				writeJSON(w, 200, helloJSON(nil))
			case r.Method == http.MethodDelete && r.URL.Path == "/api/lantern/v1/account/devices/current" && r.Header.Get("Authorization") == "Bearer et_secret":
				asked.Add(1)
				c.answer(w)
			default:
				t.Errorf("%s: %s %s", name, r.Method, r.URL.Path)
			}
		}))
		cl, err := client.New(srv.URL, client.Options{})
		if err != nil {
			t.Fatal(err)
		}
		cl.SetToken("et_secret", nil)
		if gone := cl.SignOut(context.Background()); gone != c.gone || asked.Load() == 0 {
			t.Errorf("%s: %v, asked %d times", name, gone, asked.Load())
		}
		if _, err := cl.Handshake(context.Background()); err != nil || after != "" {
			t.Errorf("%s: the token is still sent: %q %v", name, after, err)
		}
		srv.Close()
	}
}

func TestWhatAClientRefusesBeforeItSends(t *testing.T) {
	d, c := newDepot(t)
	ctx := context.Background()
	d.handler = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/lantern" {
			t.Errorf("sent: %s %s", r.Method, r.URL.Path)
		}
		writeJSON(w, 200, helloJSON(map[string]any{"limits": map[string]any{"message_size": 512}}))
	}
	if _, err := c.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	fine := client.NewClientID()
	send := func(id, body string) error {
		_, err := c.SendMessage(ctx, id, body, client.MessageOptions{})
		return err
	}
	admin := func(opts client.AdminMessageOptions) error {
		_, err := c.SendAdminMessage(ctx, fine, "a", opts)
		return err
	}
	rename := func(device string, app *lantern.ClientApp) error {
		_, err := c.UpdateCurrentDevice(ctx, device, app)
		return err
	}
	for name, err := range map[string]error{
		"blank":                     send(fine, " "),
		"a tab":                     send(fine, "a\tb"),
		"not UTF-8":                 send(fine, "a\xff"),
		"too large":                 send(fine, strings.Repeat("é", 257)),
		"a short client id":         send("short", "a"),
		"to no one":                 admin(client.AdminMessageOptions{}),
		"to both":                   admin(client.AdminMessageOptions{User: "lea", Everyone: true}),
		"an announcement's reply":   admin(client.AdminMessageOptions{Everyone: true, MessageOptions: client.MessageOptions{ReplyTo: "m_1"}}),
		"no change":                 rename("", nil),
		"a name on two lines":       rename("a\nb", nil),
		"an app without a version":  rename("", &lantern.ClientApp{Name: "Paper Shelf"}),
		"an empty message id":       c.RemoveMessage(ctx, ""),
		"an id that is a path":      c.RemoveMessage(ctx, ".."),
		"a page of a negative size": func() error { _, err := c.MessagesPage(ctx, -1, ""); return err }(),
	} {
		if err == nil {
			t.Errorf("%s: sent", name)
		}
	}
}

// L-5.9-8
func TestClientIDsAreDrawn(t *testing.T) {
	form, seen := regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`), map[string]bool{}
	for range 100 {
		id := client.NewClientID()
		if !form.MatchString(id) || seen[id] {
			t.Fatalf("%q", id)
		}
		seen[id] = true
	}
}

// L-5.8-10
func TestActivityOfALaterVersionIsSkipped(t *testing.T) {
	d, c := newDepot(t)
	d.handler = func(w http.ResponseWriter, _ *http.Request) {
		item := func(kind string) map[string]any {
			return map[string]any{"id": "a_" + kind, "kind": kind, "time": "2026-12-22T09:00:00Z", "device": "Den"}
		}
		writeJSON(w, 200, map[string]any{"schema": 1, "items": []any{item("played"), item("save")}, "next": nil})
	}
	kinds := ""
	for item, err := range c.AccountActivity(context.Background()) {
		if err != nil {
			t.Fatal(err)
		}
		kinds += item.Kind + " "
	}
	page, err := c.AccountActivityPage(context.Background(), 0, "")
	if kinds != "save " || err != nil || len(page.Items) != 2 {
		t.Errorf("read %q, a page of %+v %v", kinds, page, err)
	}
}

// L-5.9-2, L-5.9-3: a message is read whatever its level and what it is about
func TestAMessageOfALaterVersionIsRead(t *testing.T) {
	d, c := newDepot(t)
	d.handler = func(w http.ResponseWriter, _ *http.Request) {
		item := map[string]any{"id": "m_1", "from": "server", "created": "2026-12-22T09:00:00Z", "body": "Hello", "read": false, "level": "urgent"}
		item["subject"] = []string{"album"}
		writeJSON(w, 200, map[string]any{"schema": 1, "items": []any{item}, "next": nil, "unread": 1})
	}
	page, err := c.MessagesPage(context.Background(), 0, "")
	if err != nil || len(page.Items) != 1 || page.Items[0].Body != "Hello" || page.Items[0].Subject != nil {
		t.Errorf("%+v %v", page, err)
	}
}

// L-4.2-13, L-4.2-15: checked, asked for without the token, and never an error
func TestTheServersIcon(t *testing.T) {
	data := demo.Icon(96)
	good := map[string]any{"url": "/i.png", "sha256": sum(data), "type": "image/png", "width": 96, "size": len(data)}
	but := func(key string, value any) map[string]any {
		out := map[string]any{}
		for k, v := range good {
			out[k] = v
		}
		out[key] = value
		return out
	}
	for name, c := range map[string]struct {
		icon   map[string]any
		data   []byte
		status int
		shown  bool
	}{
		"as said":            {good, data, 200, true},
		"another image":      {good, demo.Icon(64), 200, false},
		"longer":             {good, append(append([]byte{}, data...), 'x'), 200, false},
		"gone":               {good, nil, 404, false},
		"none":               {nil, nil, 200, false},
		"on another origin":  {but("url", "https://elsewhere.example.org/i.png"), data, 200, false},
		"too large":          {but("size", lantern.MaxIcon+1), data, 200, false},
		"of another width":   {but("width", 128), data, 200, false},
		"said to be a JPEG":  {but("type", "image/jpeg"), data, 200, false},
		"an address with CR": {but("url", "/i.png\r\nX: y"), data, 200, false},
	} {
		d, cl := newDepot(t)
		cl.SetToken("et_secret", nil)
		d.handler = func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/lantern" {
				more := map[string]any{}
				if c.icon != nil {
					more["about"] = map[string]any{"icon": c.icon}
				}
				writeJSON(w, 200, helloJSON(more))
				return
			}
			if r.Header.Get("Authorization") != "" {
				t.Errorf("%s: asked for with the token", name)
			}
			w.Header().Set("Content-Type", "image/png")
			w.WriteHeader(c.status)
			_, _ = w.Write(c.data)
		}
		got, err := cl.ServerIcon(context.Background())
		if err != nil || (got != nil) != c.shown {
			t.Errorf("%s: %d bytes, %v", name, len(got), err)
		}
	}
}
