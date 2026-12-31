// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// The services a server requires and proposes (SPEC.md § 5.12) and saves closed to new ones (§ 9.1): the server's
// side.

func servicesDesk(t *testing.T, levels map[string]string) *desk {
	t.Helper()
	return newDesk(t, server.Options{AppBackups: server.NewMemoryAppBackups(), AppBackupsMode: server.AppBackupsOpen, Services: levels})
}

// L-4.2-19, L-5.12-1, L-5.12-2
func TestServicesAsksSaysThoseOfferedAndOpen(t *testing.T) {
	d := servicesDesk(t, nil)
	if d.hello("et_lea").Asks != nil || len(d.s.Services()) != 0 {
		t.Fatal("asks without the owner's word")
	}
	if err := d.s.SetServices(map[string]string{"app_backups": server.ServiceRequired, "saves": server.ServiceProposed}); err != nil {
		t.Fatal(err)
	}
	asks := d.hello("et_lea").Asks
	if asks == nil || asks.Telemetry != nil || asks.Services == nil || !slices.Equal(asks.Services.Required, []string{"app_backups"}) ||
		!slices.Equal(asks.Services.Proposed, []string{"saves"}) {
		t.Fatalf("%+v", asks)
	}
	r := d.do("GET", "/.well-known/lantern", nil)
	if member(t, r, "asks") == nil {
		t.Error("nobody is told")
	}
	if err := d.s.SetAppBackupsMode(server.AppBackupsClosed); err != nil {
		t.Fatal(err)
	}
	d.s.SetSavesNew(false)
	if got := d.hello("et_lea").Asks; got != nil {
		t.Errorf("a service that takes nothing new: %+v", got)
	}
	if err := d.s.SetServices(map[string]string{"saves": server.ServiceOptional}); err != nil || len(d.s.Services()) != 0 {
		t.Errorf("%v %v", d.s.Services(), err)
	}
}

// L-5.12-1: the levels that do not stand.
func TestServicesLevelsThatDoNotStand(t *testing.T) {
	d := servicesDesk(t, map[string]string{"saves": server.ServiceProposed})
	for name, bad := range map[string]map[string]string{
		"telemetry":     {"telemetry": server.ServiceRequired},
		"messages":      {"messages": server.ServiceProposed},
		"unknown":       {"wishes": server.ServiceOptional},
		"no such level": {"saves": "disabled"},
	} {
		if err := d.s.SetServices(bad); err == nil || !strings.Contains(err.Error(), "services") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !reflect.DeepEqual(d.s.Services(), map[string]string{"saves": server.ServiceProposed}) {
		t.Errorf("the levels changed: %v", d.s.Services())
	}
	if _, err := server.New(server.NewMemoryLibrary("/api/lantern"), server.Options{UID: uid, Name: "x", Accounts: d.accounts,
		Services: map[string]string{"saves": server.ServiceRequired}}); err == nil || !strings.Contains(err.Error(), "no store") {
		t.Errorf("without a store: %v", err)
	}
}

// L-5.12-9: refused before the invitation is spent; `/v1/admin/pairings` says `agreed_services`.
func TestServicesAnInvitationIsNotSpentAndTheApproverReadsWhatWasAgreed(t *testing.T) {
	ctx := context.Background()
	d := servicesDesk(t, map[string]string{"saves": server.ServiceRequired})
	invitation, err := d.accounts.CreateInvitation(ctx, server.Invitation{User: "lea", Scopes: []string{"library", "saves"}, Expires: d.clk.now().Add(time.Hour), Devices: 1})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(more map[string]any) response {
		return d.json("et_lea", "POST", "/pairing", with(map[string]any{"schema": 1, "device": "Deck", "scopes": []string{"library", "saves"}}, more))
	}
	ask(map[string]any{"invitation": invitation.Code}).problem(t, 403, "agreement_required")
	if left, err := d.accounts.Invitations(ctx); err != nil || len(left) != 1 || left[0].Used != 0 {
		t.Errorf("invitations %+v %v", left, err)
	}
	if r := ask(map[string]any{"invitation": invitation.Code, "agreed_services": []string{"saves"}}); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if left, _ := d.accounts.Invitations(ctx); len(left) != 0 {
		t.Errorf("the invitation was not spent: %+v", left)
	}
	if r := ask(map[string]any{"agreed_services": []string{"saves", "wishes"}}); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	listed := d.as("et_ada", "GET", "/admin/pairings", nil)
	listed.valid(t, "admin-pairings")
	var page lantern.AdminPairings
	listed.json(t, &page)
	if len(page.Items) != 1 || !slices.Equal(page.Items[0].AgreedServices, []string{"saves"}) {
		t.Errorf("%s", listed.body)
	}
}

// L-5.12-10, L-9.1-4: the family stays, a save sent either way gets 403, those kept are listed; a paired device is
// not held for a required service.
func TestServicesSavesClosedToNewOnes(t *testing.T) {
	d := servicesDesk(t, map[string]string{"saves": server.ServiceRequired})
	if r := d.as("et_lea", "GET", "/saves", nil); r.StatusCode != 200 {
		t.Fatalf("a paired device is held: %d %s", r.StatusCode, r.body)
	}
	d.s.SetSavesNew(false)
	hello := d.hello("et_lea")
	if d.s.SavesNew() || hello.Features["saves"] != 1 || hello.Limits.SavesNew == nil || *hello.Limits.SavesNew {
		t.Fatalf("%+v %+v", hello.Features, hello.Limits)
	}
	data := zipOf(t, 10)
	d.as("et_lea", "POST", "/saves/0100000000010000", data, "Content-Type", "application/zip").problem(t, 403, "forbidden")
	d.json("et_lea", "POST", "/saves/0100000000010000/uploads",
		map[string]any{"schema": 1, "size": 1, "sha256": strings.Repeat("0", 64)}).problem(t, 403, "forbidden")
	if r := d.as("et_lea", "GET", "/saves", nil); r.StatusCode != 200 {
		t.Errorf("%d %s", r.StatusCode, r.body)
	}
	d.s.SetSavesNew(true)
	if got := d.hello("et_lea").Limits.SavesNew; got != nil {
		t.Errorf("saves_new %v", *got)
	}
}
