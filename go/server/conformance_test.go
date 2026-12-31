// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

// LEVELS are the conformance levels the demo server reaches (SPEC.md § 17), to a caller with a token that may read
// cheat sets: tools/site_data.py reads them from here for the site. Anonymously, it reaches ANONYMOUS_LEVELS.
const LEVELS = "Lantern Core +titles +homebrew +saves +cheats +requests +account +messages +admin +events +peers +sync +encrypted_saves +app_backups +telemetry +deltas +offline +groups"

const anonymousLevels = "Lantern Core +titles +homebrew +peers +deltas"

// required are the checks of what the server offers: each must pass, not be skipped.
var required = []string{
	"handshake.well-known", "handshake.v1", "handshake.anonymous", "handshake.platforms", "handshake.about", "auth.unknown-token",
	"auth.unknown-handshake", "auth.basic-refused", "apps.first-page", "apps.pages.name", "apps.pages.added",
	"apps.pages.release", "apps.sha256", "apps.platforms", "apps.page-size", "apps.bad-cursor", "apps.filters",
	"apps.etag", "apps.search", "apps.empty", "apps.format", "apps.consoles", "platforms.filter", "platforms.query", "platforms.unknown",
	"platforms.bad-name", "missing.no-platform", "missing.installed", "missing.up-to-date", "missing.base",
	"missing.malformed", "missing.formats", "missing.satisfies", "missing.arrays", "missing.includes", "files.whole", "files.pace",
	"queue.look", "queue.file", "queue.leave", "queue.older", "queue.cleanup",
	"files.ranges", "files.unsatisfiable", "files.unknown", "files.if-range", "compression.etag", "compression.files",
	"caching.not-modified", "cors.preflight", "cors.max-age", "cors.responses", "cors.other-origin", "cors.credentials",
	"changes.token", "changes.bad-token", "titles.known", "titles.unknown", "titles.bulk", "titles.bulk-limit",
	"titles.changes", "titles.bad-token", "homebrew.pages", "homebrew.entries", "homebrew.manifests", "homebrew.kinds",
	"homebrew.filters", "homebrew.requires", "homebrew.ports", "homebrew.packages", "homebrew.signatures",
	"homebrew.updates", "homebrew.updates-platform", "homebrew.unknown", "homebrew.ambiguous",
	"routes.paths", "routes.head", "routes.content-type", "routes.query-twice", "routes.query-lenient",
	"values.i-json-refused", "schema.refused.library", "errors.unknown-route", "errors.problem", "errors.never-200",
	"discovery.reply", "discovery.rate", "discovery.dns-sd", "platforms.web", "budget.cold-start",
	"peers.handshake", "peers.grant", "peers.mirrors", "peers.mirrors-fetch", "peers.sources", "peers.sources-fetch", "values.hex-case", "deltas.index",
	"cache.immutable", "deltas.cut", "deltas.route", "deltas.update",
}

// eventChecks and syncChecks are the checks of the events and the sync data, which need an account's token (an event of
// their own is a request or a wish).
var eventChecks = []string{"events.stream", "events.resume", "events.bad-token", "events.heartbeat", "events.limit", "events.revoked", "events.long-poll", "events.rating-cap"}
var syncChecks = []string{"sync.overview", "sync.write", "sync.future", "sync.if-match", "sync.generation", "sync.installed", "sync.malformed", "sync.limits"}

// The specification's conformance suite (spec/conformance/run.py) against the demo server, anonymously, over
// loopback: the whole of it passes, nothing the server offers is skipped, and the levels reached are LEVELS.
// It needs a Python with `jsonschema` and `referencing` (spec/tools/requirements.txt): LANTERN_PYTHON names
// it, and the test is skipped without it.
func TestConformance(t *testing.T) {
	runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}}, false, anonymousLevels, required, nil)
}

// cheatChecks are the checks of the cheat sets, which need a token that may read them and write them.
var cheatChecks = []string{"cheats.sets", "cheats.text", "cheats.unknown", "cheats.write-cycle"}

// keptChecks are the checks of the saves, the requests and the administration, which an account's token reaches;
// writeChecks the ones that need --admin-writes.
var keptChecks = []string{
	"saves.limits", "saves.list", "saves.no-platform", "saves.upload", "saves.read", "saves.upload-digest",
	"saves.upload-too-large", "saves.single", "saves.lineage", "saves.heads", "saves.cleanup", "e2e.upload", "requests.list", "requests.create",
	"requests.delete", "admin.refused", "admin.users", "admin.pairings", "admin.rating-cap", "admin.refuse",
	"admin.devices", "admin.invitations", "admin.requests", "invitations.rate-limit", "schema.refused.saves",
	"schema.refused.requests",
}
var writeChecks = []string{"admin.users-write", "admin.users-delete", "account.own", "messages.write", "messages.admin", "messages.event", "messages.rate-limit",
	"messages.parts", "messages.quiet", "messages.image", "messages.answer", "messages.views"}

// accountChecks are the checks of one's own account and its messages; those that need accounts of the suite's own are in
// writeChecks.
var accountChecks = []string{
	"account.offered", "account.view", "account.devices", "account.activity", "account.device", "account.download",
	"account.sign-out", "messages.limits", "messages.list", "messages.refused",
}

// telemetryChecks are the checks of the telemetry of a server that makes every use of it.
var telemetryChecks = []string{
	"telemetry.limits", "telemetry.list", "telemetry.refused", "telemetry.cycle", "telemetry.uses", "telemetry.stop",
	"telemetry.end", "telemetry.history", "telemetry.erase", "telemetry.rankings", "telemetry.transfers",
}

// appBackupChecks are the checks of the apps' own backups, on a server that takes new ones.
var appBackupChecks = []string{
	"app-backups.limits", "app-backups.list", "app-backups.refused", "app-backups.cycle", "app-backups.parts", "app-backups.kept",
	"app-backups.erase",
}

// pairingChecks are the checks that a server which pairs adds: its codes, the page they open, the polls, the
// keys and the signatures of requests.
var pairingChecks = []string{
	"pairing.offered", "pairing.code", "pairing.verify-complete", "pairing.waiting", "pairing.state", "pairing.slow-down",
	"pairing.unknown", "pairing.key", "pairing.rate-limit", "handshake.auth", "signatures.unsigned",
	"signatures.invalid", "signatures.stale", "signatures.replayed", "signatures.digest",
	"signatures.accept-signature",
}

// offlineChecks are the checks of the permits (SPEC.md § 27), and peerChecks those of the demo's peer, which takes them.
var offlineChecks = []string{"offline.handshake", "offline.permit", "offline.files", "offline.withdrawn", "offline.card", "offline.holder",
	"offline.restart", "offline.restart-withdrawn", "offline.restart-card", "features.offline"}
var groupChecks = []string{"groups.bound", "groups.cycle", "groups.refused", "groups.erase"}
var peerChecks = []string{"peer.refused", "peer.serves", "peer.rate", "peer.discovery"}

// demoPeer is a peer of the demo's files, over plain HTTP on loopback, that asks the server at address what was withdrawn;
// and the address that has it started again from what it kept, for --peer-restart: POST /up, or /down without its server.
func demoPeer(t *testing.T, lib *server.MemoryLibrary, address string, creds demo.Credentials) (*url.URL, string) {
	t.Helper()
	c, err := client.New(address, client.Options{Token: creds.Token, Key: creds.Key})
	if err != nil {
		t.Fatal(err)
	}
	var kept []byte // the file a console keeps, and nothing else goes through a restart
	var running atomic.Pointer[demo.Peer]
	start := func(ask func(context.Context) lantern.WithdrawnAnswer) error {
		var state *server.HolderState
		if kept != nil {
			if err := json.Unmarshal(kept, &state); err != nil {
				return err
			}
		}
		peer, err := demo.NewPeer(lib)
		if err != nil {
			return err
		}
		peer.Holder, err = server.NewHolder(server.HolderOptions{UID: demo.UID, Key: demo.GrantKey().Public().(ed25519.PublicKey),
			Ask: ask, Kept: state, Save: func(s server.HolderState) (err error) {
				kept, err = json.Marshal(s)
				return err
			}})
		if err != nil {
			return err
		}
		peer.Card = peer.Holder.Card
		running.Store(peer)
		return nil
	}
	away := func(context.Context) lantern.WithdrawnAnswer { return lantern.WithdrawnAnswer{} }
	if err := start(c.AskWithdrawn); err != nil {
		t.Fatal(err)
	}
	card, err := c.ShareCard(t.Context(), demo.PeerUID, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	holder := running.Load().Holder
	if holder.SetCard(card); !holder.Follow(t.Context()) {
		t.Fatal("the peer's server did not answer it")
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { running.Load().ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)
	at, err := url.Parse(ts.URL + demo.Base)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for path, ask := range map[string]func(context.Context) lantern.WithdrawnAnswer{"POST /up": c.AskWithdrawn, "POST /down": away} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if err := start(ask); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			running.Load().Holder.Follow(r.Context())
			w.WriteHeader(http.StatusNoContent)
		})
	}
	restarts := httptest.NewServer(mux)
	t.Cleanup(restarts.Close)
	return at, restarts.URL
}

// The chunk indexes by lantern-fixed-1 (SPEC.md § 22.4).
func TestConformanceOfFixedChunks(t *testing.T) {
	runSuiteAfter(t, server.Options{CORSOrigins: []string{demo.Origin}}, false, anonymousLevels, required, nil,
		func(*server.MemoryAccounts) {}, server.WithFixedChunks(0))
}

// A private server: the library for a device whose token is bound to its key only, and pairing for everyone. The
// suite calls with the token and signs every request with the key, and asks for codes without either.
func TestConformancePrivate(t *testing.T) {
	runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}, CheatWrites: true}, true, LEVELS, slices.Concat(required, pairingChecks, cheatChecks, keptChecks, accountChecks, writeChecks, eventChecks, syncChecks, telemetryChecks, appBackupChecks, offlineChecks, peerChecks, groupChecks), []string{"--admin-writes"})
}

// A public server that pairs too: the library for everyone, pairing for what lies beyond.
func TestConformancePublicPairing(t *testing.T) {
	runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}, Public: true, CheatWrites: true}, true,
		LEVELS, slices.Concat(required, pairingChecks, cheatChecks, keptChecks, accountChecks, eventChecks, syncChecks, telemetryChecks, appBackupChecks, offlineChecks, peerChecks, groupChecks), nil)
}

// A server that makes other uses of telemetry, or none any more: what the run of every level does not reach.
// L-5.10-5, L-5.10-23, L-5.10-36
func TestConformanceOfOtherTelemetry(t *testing.T) {
	for name, c := range map[string]struct{ uses, expected []string }{
		"view and history": {[]string{"view", "history"}, slices.DeleteFunc(slices.Clone(telemetryChecks), func(c string) bool { return c == "telemetry.rankings" })},
		"statistics":       {[]string{"statistics"}, []string{"telemetry.limits", "telemetry.cycle", "telemetry.uses", "telemetry.stop", "telemetry.end"}},
		"off":              {nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			store, err := sqlitestore.OpenTelemetry(filepath.Join(t.TempDir(), "telemetry"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			levels := LEVELS
			if c.uses == nil {
				levels = strings.Replace(LEVELS, " +telemetry", "", 1)
			}
			runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}, CheatWrites: true, Telemetry: store,
				TelemetrySettings: server.TelemetrySettings{Uses: c.uses, HistoryDays: lantern.NoLimit, Size: 1 << 16}}, true, levels, c.expected, nil)
		})
	}
}

// A server whose owner requires a section and a use, and proposes another: the suite says `agreed` in its own pairings
// where the server requires something. L-4.2-19, L-5.2-19, L-5.10-65, L-5.10-66, L-5.10-68, L-5.10-73, L-5.10-74
func TestConformanceOfAServerThatRequires(t *testing.T) {
	runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}, CheatWrites: true, Telemetry: server.NewMemoryTelemetry(),
		TelemetrySettings: server.TelemetrySettings{Uses: lantern.TelemetryUses, Required: []string{"system", "view"}, Proposed: []string{"play"}}},
		true, LEVELS, slices.Concat(pairingChecks, telemetryChecks, []string{"handshake.asks", "pairing.agreement"}), []string{"--admin-writes"})
}

// A server that requires a service and proposes another: the suite says `agreed_services` in its own pairings.
// L-4.2-19, L-5.12-1, L-5.12-9
func TestConformanceOfAServerThatRequiresServices(t *testing.T) {
	runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}, CheatWrites: true,
		AppBackups: server.NewMemoryAppBackups(), AppBackupsMode: server.AppBackupsOpen,
		Telemetry: server.NewMemoryTelemetry(), TelemetrySettings: server.TelemetrySettings{Uses: lantern.TelemetryUses},
		Services: map[string]string{"app_backups": server.ServiceRequired, "saves": server.ServiceProposed}},
		true, LEVELS, slices.Concat(pairingChecks, []string{"handshake.asks", "pairing.agreement"}), []string{"--admin-writes"})
}

// A server that has rankings to give, of as many accounts as it asks for: L-5.10-44, L-5.10-46, L-5.10-48, L-5.10-49,
// L-5.10-55, L-6.5-3
func TestConformanceOfRankings(t *testing.T) {
	for _, accounts := range []int{1, 2} {
		t.Run(strconv.Itoa(accounts), func(t *testing.T) {
			store := server.NewMemoryTelemetry()
			now := time.Now().UTC()
			week := lantern.WeekOf(now.AddDate(0, 0, -7))
			var apps []lantern.TelemetryApp
			play := lantern.TelemetryPlay{FirstWeek: week, LastWeek: week}
			for _, id := range []string{lumen, copper, tide} {
				apps = append(apps, lantern.TelemetryApp{TitleID: id, AppID: id, Type: "base"})
				play.Titles = append(play.Titles, lantern.TelemetryPlayTitles{TitleID: id, Weeks: map[string]int64{week: 60}})
			}
			document, err := json.Marshal(map[string]any{"app": map[string]any{"name": "ExampleShelf", "version": "2.7.0"}, "apps": apps, "play": play})
			if err != nil {
				t.Fatal(err)
			}
			readers := func(owners *server.MemoryAccounts) {
				for n := range accounts {
					name, scopes := fmt.Sprintf("reader%d", n), []string{"library", "account"}
					if err := owners.CreateUser(context.Background(), server.User{Name: name, Scopes: scopes}); err != nil {
						t.Fatal(err)
					}
					device, err := owners.AddToken("et_"+name, name, "Switch", scopes, server.IssueOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if _, err := store.Save(context.Background(), server.StoredTelemetry{
						TelemetryKey: server.TelemetryKey{User: name, Console: theConsole, Homebrew: theShelf},
						Platform:     "switch", Consent: firstAgreement, Received: now, Device: "Switch", DeviceID: device.ID,
						Uses: []string{"rankings"}, Sections: []string{"apps", "play"}, Size: int64(len(document)), RankingsAccounts: int64(accounts),
					}, document, nil); err != nil {
						t.Fatal(err)
					}
				}
			}
			runSuiteAfter(t, server.Options{CORSOrigins: []string{demo.Origin}, CheatWrites: true, Telemetry: store,
				TelemetrySettings: server.TelemetrySettings{Uses: []string{"view", "rankings"}, RankingsAccounts: accounts}}, true, LEVELS,
				[]string{"sections.rankings", "telemetry.rankings", "telemetry.limits", "telemetry.refused"}, nil, readers)
		})
	}
}

// The apps' own backups kept in a folder, few of them, told what they hold; closed to new ones; and off: what the run of
// every level does not reach. L-9.5-1, L-9.5-22, L-9.5-32, L-9.5-33
func TestConformanceOfOtherAppBackups(t *testing.T) {
	for mode, expected := range map[string][]string{
		server.AppBackupsOpen:   appBackupChecks,
		server.AppBackupsClosed: {"app-backups.limits", "app-backups.list", "app-backups.closed"},
		server.AppBackupsOff:    nil,
	} {
		t.Run(mode, func(t *testing.T) {
			store, err := server.OpenFileAppBackups(filepath.Join(t.TempDir(), "app-backups"))
			if err != nil {
				t.Fatal(err)
			}
			levels := LEVELS
			if mode == server.AppBackupsOff {
				levels = strings.Replace(LEVELS, " +app_backups", "", 1)
			}
			asked := ""
			if mode == server.AppBackupsOpen {
				asked = server.AppBackupPartsRequired
			}
			runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}, CheatWrites: true, AppBackups: store, AppBackupsMode: mode,
				AppBackupParts: asked, AppBackupLimits: server.AppBackupLimits{Size: 1 << 20, Kept: 2}}, true, levels, expected, nil)
		})
	}
}

// A server in maintenance, closed to its owner too (SPEC.md § 4.4): its levels are those of what is left. L-4.4-1 to
// L-4.4-12
func TestConformanceInMaintenance(t *testing.T) {
	for name, withAccounts := range map[string]bool{"anonymous": false, "with a token": true} {
		t.Run(name, func(t *testing.T) {
			m := server.NewMaintenance(nil)
			defer m.Stop()
			if _, err := m.Plan(server.PlannedMaintenance{End: time.Now().Add(time.Hour), Text: "The shelf moves to a larger disk.", CloseToAdmin: true}); err != nil {
				t.Fatal(err)
			}
			runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}, Maintenance: m}, withAccounts, anyLevel, []string{"maintenance.said", "maintenance.closed"}, nil)
		})
	}
}

// anyLevel is runSuite's levels for a server that reaches none in full.
const anyLevel = ""

// runSuite serves the demo library with opts, with accounts when withAccounts (a token bound to its key is given
// to the suite), and runs the suite against it.
func runSuite(t *testing.T, opts server.Options, withAccounts bool, levels string, expected []string, extra []string) {
	t.Helper()
	runSuiteAfter(t, opts, withAccounts, levels, expected, extra, func(*server.MemoryAccounts) {})
}

// runSuiteAfter is runSuite once ready has run, with the accounts.
func runSuiteAfter(t *testing.T, opts server.Options, withAccounts bool, levels string, expected []string, extra []string, ready func(*server.MemoryAccounts), libraryOptions ...server.MemoryOption) {
	t.Helper()
	python := testutil.Python(t, "conformance suite")
	suite := filepath.Join(testutil.SpecDir(t), "conformance", "run.py")
	// a mirror (SPEC.md § 19.2): another server of the same bytes, whose address the Android app names
	mirror, err := demo.NewMirror()
	if err != nil {
		t.Fatal(err)
	}
	mirrorMux := http.NewServeMux()
	for _, p := range mirror.Server.Patterns() {
		mirrorMux.Handle(p, mirror.Server)
	}
	mirrorServer := httptest.NewServer(mirrorMux)
	defer mirrorServer.Close()
	lib, err := demo.LibraryWith(mirror.URL(mirrorServer.URL), libraryOptions...)
	if err != nil {
		t.Fatal(err)
	}
	// a mirror that asks for a grant (SPEC.md § 19.7), named in the answer to each
	blobs := httptest.NewServer(demo.Blobs(lib, demo.UID))
	defer blobs.Close()
	opts.Sources = func(_ context.Context, q server.SourceQuery) ([]lantern.GrantSource, error) {
		return server.Spread([]lantern.GrantSource{{URL: blobs.URL + "/blobs/sha256/" + q.SHA256}}, q), nil
	}
	opts.UID, opts.Name, opts.Base, opts.Motd = demo.UID, "Demo shelf", demo.Base, "A fictional library, for tests."
	// A cursor says when it was made, to a sixtieth of its lifetime: a page read twice would differ, and its ETag, when
	// that time passes in between. One that lasts a century says it once in a while.
	opts.CursorLifetime = 100 * 365 * 24 * time.Hour
	opts.Pace = func(context.Context, server.PaceQuery) (*lantern.Pace, error) {
		return &lantern.Pace{Word: lantern.PaceLimited, On: lantern.PaceOnAccount, EndsIn: 3600}, nil
	}
	telemetry, settings := opts.Telemetry, opts.TelemetrySettings
	backups, mode := opts.AppBackups, opts.AppBackupsMode
	demo.Serve(&opts, withAccounts)
	if telemetry != nil {
		opts.Telemetry, opts.TelemetrySettings = telemetry, settings
	}
	if backups != nil {
		opts.AppBackups, opts.AppBackupsMode = backups, mode
	}
	args := []string{suite, "--fetch-mirrors"}
	var paired *demo.Credentials
	if withAccounts {
		accounts, creds, err := demo.Accounts()
		if err != nil {
			t.Fatal(err)
		}
		opts.Accounts = accounts
		ready(accounts)
		opts.Saves, opts.EncryptedSaves, opts.Requests = server.NewMemorySaves(), true, server.NewMemoryRequests()
		keyFile := filepath.Join(t.TempDir(), "device.key")
		if err := os.WriteFile(keyFile, []byte(creds.Key.SeedBase64()), 0o600); err != nil {
			t.Fatal(err)
		}
		args, paired = append(args, "--token", creds.Token, "--key", keyFile), &creds
	}
	s, err := server.New(lib, opts)
	if err != nil {
		t.Fatal(err)
	}
	if line, ok := opts.Queue.(*demo.Line); ok {
		line.Tell = s.TurnCame
	}
	mux := http.NewServeMux()
	for _, p := range s.Patterns() {
		mux.Handle(p, s)
	}
	ts := httptest.NewServer(mux)
	defer ts.Close()
	defer s.Shutdown() // the streams end, so that the test server can close
	port, _ := strconv.Atoi(ts.URL[strings.LastIndex(ts.URL, ":")+1:])

	udp := func(h func(net.PacketConn)) int {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Skip("no UDP on loopback:", err)
		}
		t.Cleanup(func() { conn.Close() })
		go h(conn)
		return conn.LocalAddr().(*net.UDPAddr).Port
	}
	discoveryPort := udp(func(c net.PacketConn) { _ = server.NewDiscovery(s, port).Serve(c) })
	dnssdPort := udp(func(c net.PacketConn) {
		_ = server.NewDNSSD(s, port, "demo-host", netip.MustParseAddr("127.0.0.1")).Serve(c, nil)
	})

	args = append(args, ts.URL+"/", "--origin", demo.Origin,
		"--discover", "127.0.0.1", "--discover-port", strconv.Itoa(discoveryPort),
		"--dns-sd", "127.0.0.1:"+strconv.Itoa(dnssdPort))
	if paired != nil && opts.Maintenance == nil { // closed, it gives a console no card
		peer, restarts := demoPeer(t, lib, ts.URL, *paired)
		peerPort, _ := strconv.Atoi(peer.Port())
		announced := udp(func(c net.PacketConn) { demo.Announce(c, peerPort) })
		args = append(args, "--peer", peer.String(), "--peer-offline", "--peer-restart", restarts, "--peer-discover-port", strconv.Itoa(announced))
	}
	args = append(args, extra...)
	cmd := exec.Command(python, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the suite: %v\n%s\n%s", err, grepFails(out.String()), tail(out.String(), 20))
		}
	case <-time.After(3 * time.Minute):
		_ = cmd.Process.Kill()
		t.Fatalf("the suite did not end:\n%s", tail(out.String(), 30))
	}
	report := out.String()
	t.Log("\n" + tail(report, 20))
	if m := regexp.MustCompile(`(\d+) passed, (\d+) failed`).FindStringSubmatch(report); m == nil || m[2] != "0" {
		t.Fatalf("the suite's count: %v\n%s", m, grepFails(report))
	}
	for _, id := range expected {
		if !regexp.MustCompile(`(?m)^PASS\s+§ \S+\s+` + regexp.QuoteMeta(id) + `\s`).MatchString(report) {
			t.Errorf("%s did not pass:\n%s", id, grep(report, id))
		}
	}
	if m := regexp.MustCompile(`(?m)^Levels reached \([^)]*\): (.*)$`).FindStringSubmatch(report); levels != anyLevel && (m == nil || m[1] != levels) {
		t.Errorf("the levels reached are not %q:\n%s", levels, tail(report, 14))
	}
}

func grepFails(report string) string {
	var out []string
	lines := strings.Split(report, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "FAIL") {
			out = append(out, lines[i:min(i+3, len(lines))]...)
		}
	}
	return strings.Join(out, "\n")
}

func tail(s string, lines int) string {
	all := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}

func grep(s, word string) string {
	var out []string
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.Contains(l, word) {
			out = append(out, lines[i:min(i+2, len(lines))]...)
		}
	}
	return strings.Join(out, "\n")
}
