// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
)

// L-5.11-5: the handshake says why the access is suspended, an `of` this version does not know included, the messages
// left open are read, and a refusal carries the reason.
func TestASuspensionIsReadAndTheMessagesStayOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/lantern", "/api/lantern/v1/":
			_, _ = w.Write([]byte(`{"schema":1,"uid":"0b7c6c1e-7a0e-4a0e-9a53-6b6f0b9e2a11","name":"Shelf","base":"/api/lantern","versions":[1],"platforms":["switch"],
				"account":{"state":"frozen","name":"lea","scopes":["library","messages"],"bound":false,
				"suspension":{"of":"planet","reason":"Back on Monday.","language":"en","until":"2999-01-01T00:00:00Z"}},
				"features":{"library":0,"messages":1},"limits":{"page_size":100,"message_size":2000}}`))
		case "/api/lantern/v1/messages":
			_, _ = w.Write([]byte(`{"schema":1,"items":[],"total":0,"next":null,"unread":0}`))
		default:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"schema":1,"status":403,"code":"account_frozen","detail":"Back on Monday.","language":"en"}`))
		}
	}))
	t.Cleanup(srv.Close)
	ctx := context.Background()
	c, err := client.New(srv.URL+"/", client.Options{Token: "et_lea"})
	if err != nil {
		t.Fatal(err)
	}
	hello, err := c.Handshake(ctx)
	if err != nil {
		t.Fatal(err)
	}
	said := hello.Account.Suspension
	if hello.Account.State != "frozen" || said == nil || said.Of != "planet" || said.Reason == nil || *said.Reason != "Back on Monday." ||
		said.Until == nil || *said.Until != "2999-01-01T00:00:00Z" {
		t.Fatalf("%+v", hello.Account)
	}
	if _, err := c.MessagesPage(ctx, 0, ""); err != nil {
		t.Error("messages: ", err)
	}
	var refused *lantern.ProblemError
	if err := c.MarkMessagesRead(ctx, "m_1"); !errors.As(err, &refused) || !errors.Is(err, lantern.ErrAccountFrozen) || refused.Detail != "Back on Monday." {
		t.Error("the reason of a refusal: ", err)
	}
}
