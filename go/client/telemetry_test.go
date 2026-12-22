// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
)

// Telemetry (SPEC.md § 5.10): what does not leave. The client against a server is in server/telemetry_test.go.

const (
	aConsole, aShelf = "k7Xc2Rj9TqLw4VbZs81NfA", "org.example.exampleshelf"
	otherConsent     = "b8NwYf6JrD1uEo5SaHi7Mg"
)

// telemetryServer is a client of a server that makes uses of telemetry; the bodies of what it is sent are d's.
func telemetryServer(t *testing.T, platform string, uses ...string) (*depot, *client.Client) {
	t.Helper()
	d := &depot{}
	hello := map[string]any{"schema": 1, "uid": "3f8a5d3e-2c61-4b7a-9f0e-5d1c2b3a4e5f", "name": "Demo", "base": "/api/lantern", "versions": []int{1},
		"platforms": []string{"switch"}, "account": map[string]any{"state": "active", "scopes": []string{"account"}},
		"features": map[string]int{"library": 1}, "limits": map[string]any{"page_size": 100}}
	if uses != nil {
		hello["features"] = map[string]int{"library": 1, "telemetry": 1}
		hello["limits"] = map[string]any{"page_size": 100, "telemetry_size": 1 << 16, "telemetry_days": 180, "telemetry_history_days": 30}
		hello["telemetry"] = map[string]any{"sections": []string{"system", "apps"}, "uses": uses}
	}
	d.handler = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/lantern" {
			writeJSON(w, 200, hello)
			return
		}
		writeJSON(w, 201, map[string]any{"schema": 1, "platform": "switch", "console": aConsole, "homebrew": aShelf, "received": "2026-12-22T19:30:00Z", "size": 100,
			"device": "Living room", "device_id": "d_1", "uses": uses, "sections": []string{"system"}, "refused": []string{}, "stopped": []string{}})
	}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	c, err := client.New(srv.URL, client.Options{Base: "/api/lantern", Platform: platform})
	if err != nil {
		t.Fatal(err)
	}
	return d, c
}

func calls(d *depot) (paths []string) {
	for _, r := range d.requests() {
		if r.URL.Path != "/.well-known/lantern" {
			paths = append(paths, r.Method+" "+r.URL.Path)
		}
	}
	return paths
}

// Where the server does not announce it, or beyond what was agreed to: L-5.10-4, L-5.10-6
func TestTelemetryThatDoesNotLeave(t *testing.T) {
	ctx := context.Background()
	d, c := telemetryServer(t, "switch", "view", "messages", "history")
	plan := func(a lantern.TelemetryAgreement) lantern.TelemetryPlan {
		t.Helper()
		p, err := c.PlanTelemetry(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	answered := func(sections, uses []string) lantern.TelemetryAgreement {
		t.Helper()
		a, err := plan(lantern.TelemetryAgreement{}).Answered(sections, uses)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	model, app := "switch-oled", lantern.ClientApp{Name: "ExampleShelf", Version: "2.7.0"}
	content := lantern.TelemetryContent{System: &lantern.TelemetrySystem{Model: &model}}
	if ask := plan(lantern.TelemetryAgreement{}).Ask; ask == nil || ask.HistoryDays != 30 || len(ask.Uses) != 3 {
		t.Fatalf("ask: %+v", ask)
	}
	agreed := answered([]string{"system"}, []string{"view", "history"})
	made, err := plan(agreed).Document(app, content)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string, c *client.Client, document *lantern.Telemetry, agreed lantern.TelemetryAgreement, why string) {
		t.Helper()
		if _, err := c.SendTelemetry(ctx, aConsole, aShelf, document, agreed, ""); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", what, err)
		}
	}
	const nothing, beyond = "no telemetry leaves", "not what its user agreed to"
	refused("never asked", c, made, lantern.TelemetryAgreement{}, nothing)
	refused("ended", c, made, agreed.Ended(), nothing)
	refused("no main use", c, made, agreed.Without("view"), nothing)
	refused("a section less", c, made, agreed.Without("system"), beyond)
	refused("a use less", c, made, agreed.Without("history"), beyond)
	other, shorter := agreed, agreed
	other.Consent, shorter.Accepted.HistoryDays = otherConsent, 7
	refused("another agreement", c, made, other, beyond)
	refused("a shorter history", c, made, shorter, beyond)
	more, apps := *made, *made
	more.Uses, apps.Apps, apps.Refused = []string{"view", "messages"}, []lantern.TelemetryApp{}, nil
	refused("a use more", c, &more, agreed, beyond)
	refused("a section more", c, &apps, agreed, beyond)
	refused("nothing", c, nil, agreed, "no telemetry to send")

	all := answered([]string{"system", "apps"}, []string{"view"})
	for n := range 900 {
		content.Apps = append(content.Apps, lantern.TelemetryApp{TitleID: "0100ABCD00010000", AppID: fmt.Sprintf("%016d", n), Type: "dlc"})
	}
	big, err := plan(all).Document(app, content)
	if err != nil {
		t.Fatal(err)
	}
	refused("too large", c, big, all, "65536 bytes at most")

	_, unnamed := telemetryServer(t, "", "view")
	refused("no platform", unnamed, made, agreed, "needs a platform")
	if _, err := c.SendTelemetry(ctx, aConsole, aShelf, made, agreed, "Switch!"); err == nil {
		t.Error("a platform that is none")
	}
	for _, uses := range [][]string{{}, nil} {
		sent, off := telemetryServer(t, "switch", uses...)
		if p, err := off.PlanTelemetry(ctx, agreed); err != nil || p.Ask != nil || p.Send != nil {
			t.Errorf("off: %+v %v", p, err)
		}
		refused("off", off, made, agreed, nothing)
		if left := calls(sent); left != nil {
			t.Errorf("left: %v", left)
		}
	}
	if left := calls(d); left != nil {
		t.Errorf("left: %v", left)
	}
}

func TestTelemetryNamesTheClientRefuses(t *testing.T) {
	ctx := context.Background()
	d, c := telemetryServer(t, "switch", "view")
	for _, args := range [][3]string{{"", "", ""}, {aConsole, "", ""}, {"", aShelf, ""}, {"short", aShelf, ""}, {aConsole, "shelf", ""}, {aConsole, aShelf, "all"}} {
		if err := c.StopTelemetry(ctx, args[0], args[1], args[2]); err == nil {
			t.Errorf("%q", args)
		}
	}
	if _, err := c.TelemetryEntry(ctx, "short", aShelf); err == nil {
		t.Error("read")
	}
	if _, err := c.SendTelemetry(ctx, "short", aShelf, &lantern.Telemetry{}, lantern.TelemetryAgreement{}, ""); err == nil {
		t.Error("sent")
	}
	if left := calls(d); left != nil {
		t.Errorf("left: %v", left)
	}
}

// A field the specification does not define goes no further than the app: L-5.10-18
func TestTelemetryLeavesAsTheDocumentAlone(t *testing.T) {
	ctx := context.Background()
	d, c := telemetryServer(t, "switch", "view")
	first, err := c.PlanTelemetry(ctx, lantern.TelemetryAgreement{})
	if err != nil {
		t.Fatal(err)
	}
	agreed, err := first.Answered([]string{"system"}, []string{"view"})
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := c.PlanTelemetry(ctx, agreed)
	model := "switch-oled"
	made, err := plan.Document(lantern.ClientApp{Name: "ExampleShelf", Version: "2.7.0"}, lantern.TelemetryContent{System: &lantern.TelemetrySystem{Model: &model}})
	if err != nil {
		t.Fatal(err)
	}
	made.Extra = map[string]json.RawMessage{"user": json.RawMessage(`"Mira"`)}
	made.System.Extra = map[string]json.RawMessage{"serial": json.RawMessage(`"fictional-serial"`)}
	if _, err := c.SendTelemetry(ctx, aConsole, aShelf, made, agreed, ""); err != nil {
		t.Fatal(err)
	}
	if got := calls(d); len(got) != 1 || got[0] != "PUT /api/lantern/v1/telemetry/"+aConsole+"/"+aShelf {
		t.Fatalf("%v", got)
	}
	text := string(d.bodies[len(d.bodies)-1])
	if !strings.Contains(text, "switch-oled") || strings.Contains(text, "Mira") || strings.Contains(text, "fictional") {
		t.Errorf("sent: %s", text)
	}
}
