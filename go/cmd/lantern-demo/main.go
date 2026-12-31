// SPDX-License-Identifier: MIT

// Command lantern-demo serves a small fictional library (internal/demo) with the Go server, for the
// conformance suite and for trying a client:
//
//	go run ./cmd/lantern-demo -addr 127.0.0.1:8090
//	python3 spec/conformance/run.py http://127.0.0.1:8090/
//
// With -accounts it is a private server that pairs (SPEC.md § 5): the library is for devices that paired,
// and -token-file and -key-file get the token and the key of one the demo made, for the suite's --token and
// --key (add -public to give the library to everyone too). -store names a folder where what the server holds is
// kept, in place of memory: SQLite files (package sqlitestore), a folder each for the save backups and the apps' own, and
// the secret that seals the tokens, so that a client's still hold after a restart.
//
// It speaks plain HTTP on a loopback address only (SPEC.md § 2); on any other address it needs a
// certificate and a key (-cert, -key), TLS 1.2 or later.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "the address to serve on")
	cert := flag.String("cert", "", "a certificate (PEM): serve TLS")
	key := flag.String("key", "", "its key (PEM)")
	discovery := flag.String("discovery", "", "a UDP address to answer LAN discovery on (:47115)")
	dnssd := flag.String("dnssd", "", "a UDP address to answer DNS-SD queries on, unicast (127.0.0.1:5353); without it, no DNS-SD")
	multicast := flag.Bool("mdns", false, "advertise with DNS-SD over multicast DNS on the host's interfaces")
	accounts := flag.Bool("accounts", false, "keep accounts: tokens, pairing and signed requests (the library is for devices that paired)")
	public := flag.Bool("public", false, "with -accounts, give the library to callers without a token too")
	tokenFile := flag.String("token-file", "", "with -accounts, write the token of a device the demo made here")
	keyFile := flag.String("key-file", "", "with -accounts, write that device's key here (its 32-byte seed, base64)")
	store := flag.String("store", "", "with -accounts, a folder to keep what the server holds in: the accounts, the requests, the sync data, the activity, the messages, the telemetry, the events, the permits and the library's changes (in SQLite files), the save backups and the apps' own; without it, in memory")
	mirror := flag.String("mirror", "", "an address to serve a mirror of the files on, plain HTTP on loopback (127.0.0.1:8092): the Android app names it (SPEC.md § 19.2)")
	flag.Parse()
	if err := run(*addr, *cert, *key, *discovery, *dnssd, *mirror, *multicast, accountsOptions{*accounts, *public, *tokenFile, *keyFile, *store}); err != nil {
		fmt.Fprintln(os.Stderr, "lantern-demo:", err)
		os.Exit(1)
	}
}

type accountsOptions struct {
	on, public                bool
	tokenFile, keyFile, store string
}

func run(addr, cert, key, discovery, dnssd, mirror string, multicast bool, acc accountsOptions) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	tlsOn := cert != "" || key != ""
	if !tlsOn && !lantern.IsLoopback(host) {
		return fmt.Errorf("plain HTTP is for a loopback address only (SPEC.md § 2): give -cert and -key for %s", addr)
	}
	mirrorURL := ""
	if mirror != "" {
		host, _, err := net.SplitHostPort(mirror)
		if err != nil || !lantern.IsLoopback(host) {
			return fmt.Errorf("-mirror is a loopback address, plain HTTP: 127.0.0.1:8092")
		}
		m, err := demo.NewMirror()
		if err != nil {
			return err
		}
		mux := http.NewServeMux()
		for _, p := range m.Server.Patterns() {
			mux.Handle(p, m.Server)
		}
		listener, err := net.Listen("tcp", mirror)
		if err != nil {
			return err
		}
		go func() { log.Println(http.Serve(listener, mux)) }()
		mirrorURL = m.URL("http://" + listener.Addr().String())
	}
	opts := server.Options{
		UID: demo.UID, Name: "Demo shelf", Base: demo.Base,
		SoftwareName: "lantern-demo-go", SoftwareVersion: lantern.Version,
		Motd:        "A fictional library, for tests.",
		CORSOrigins: []string{demo.Origin},
		OnError:     func(r *http.Request, err error) { log.Printf("%q %q: %q", r.Method, r.URL.Path, err.Error()) },
	}
	demo.Serve(&opts, acc.on)
	var journal []server.MemoryOption
	if acc.on {
		opts.Public, opts.CheatWrites, opts.EncryptedSaves = acc.public, true, true
		accounts := demo.AccountStore(server.NewMemoryAccounts())
		opts.Saves, opts.Requests = server.NewMemorySaves(), server.NewMemoryRequests()
		if acc.store != "" {
			kept, log, closeAll, err := openStores(acc.store, &opts)
			if err != nil {
				return err
			}
			defer closeAll()
			accounts, journal = kept, []server.MemoryOption{server.WithChangeLog(log)}
		}
		creds, err := demo.Pair(accounts)
		if err != nil {
			return err
		}
		opts.Accounts = accounts
		if acc.tokenFile != "" {
			if err := os.WriteFile(acc.tokenFile, []byte(creds.Token), 0o600); err != nil {
				return err
			}
		}
		if acc.keyFile != "" {
			if err := os.WriteFile(acc.keyFile, []byte(creds.Key.SeedBase64()), 0o600); err != nil {
				return err
			}
		}
		if tlsOn { // the approval page shows the key the certificate carries (SPEC.md § 5.3)
			if opts.SPKI, err = spkiOf(cert); err != nil {
				return err
			}
		}
	} else if acc.public || acc.tokenFile != "" || acc.keyFile != "" || acc.store != "" {
		return fmt.Errorf("-public, -token-file, -key-file and -store need -accounts")
	}
	lib, err := demo.LibraryWith(mirrorURL, journal...)
	if err != nil {
		return err
	}
	s, err := server.New(lib, opts)
	if err != nil {
		return err
	}
	if line, ok := opts.Queue.(*demo.Line); ok {
		line.Tell = s.TurnCame
	}
	mux := http.NewServeMux()
	for _, p := range s.Patterns() {
		mux.Handle(p, s)
	}
	if discovery != "" {
		httpsPort, _ := strconv.Atoi(port)
		go func() { log.Println(server.NewDiscovery(s, httpsPort).ListenAndServe(discovery)) }()
	}
	if dnssd != "" || multicast {
		httpsPort, _ := strconv.Atoi(port)
		ad := server.NewDNSSD(s, httpsPort, "", netip.MustParseAddr("127.0.0.1"))
		if dnssd != "" {
			conn, err := net.ListenPacket("udp", dnssd)
			if err != nil {
				return err
			}
			go func() { log.Println(ad.Serve(conn, nil)) }()
		}
		if multicast {
			ad = server.NewDNSSD(s, httpsPort, "")
			go func() { log.Println(ad.ListenAndServe(make(chan struct{}))) }()
		}
	}
	// No WriteTimeout: a download and an event stream (SPEC.md § 18) last as long as they last.
	srv := &http.Server{
		Addr: addr, Handler: mux, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
	}
	srv.RegisterOnShutdown(s.Shutdown)
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	failed := make(chan error, 1)
	go func() {
		log.Printf("serving %s on %s", demo.Base, addr)
		if tlsOn {
			failed <- srv.ListenAndServeTLS(cert, key)
		} else {
			failed <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-failed:
		return err
	case <-stop.Done():
	}
	log.Println("stopping: letting the requests in flight finish")
	done, release := context.WithTimeout(context.Background(), 10*time.Second)
	defer release()
	if err := srv.Shutdown(done); err != nil {
		return srv.Close()
	}
	return nil
}

// spkiOf is the SHA-256 of the SubjectPublicKeyInfo of the certificate in the PEM file, in hex.
func spkiOf(certFile string) (string, error) {
	text, err := os.ReadFile(certFile)
	if err != nil {
		return "", err
	}
	return lantern.SPKISHA256PEM(string(text))
}

// secretIn is the secret kept in the file at path, drawn when there is none.
func secretIn(path string) ([]byte, error) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // which never fails
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		if secret, err = os.ReadFile(path); err == nil && len(secret) != 32 {
			err = fmt.Errorf("%s is not a secret of 32 bytes", path)
		}
		return secret, err
	}
	if err != nil {
		return nil, err
	}
	_, err = f.Write(secret)
	return secret, errors.Join(err, f.Close())
}

// openStores gives opts the stores that keep what they hold in folder, and returns its accounts, the journal of the
// library and what closes the files.
func openStores(folder string, opts *server.Options) (accounts *sqlitestore.Accounts, journal *sqlitestore.Journal, closeAll func(), err error) {
	var opened []io.Closer
	closeAll = func() {
		for _, file := range opened {
			if err := file.Close(); err != nil {
				log.Println(err)
			}
		}
	}
	defer func() {
		if err != nil {
			closeAll()
		}
	}()
	at := func(name string) string { return filepath.Join(folder, name) }
	if accounts, err = sqlitestore.OpenAccounts(at("accounts.sqlite3")); err != nil {
		return nil, nil, nil, err
	}
	opened = append(opened, accounts)
	requests, err := sqlitestore.OpenRequests(at("requests.sqlite3"))
	if err != nil {
		return nil, nil, nil, err
	}
	opened = append(opened, requests)
	sync, err := sqlitestore.OpenSync(at("sync.sqlite3"), 0)
	if err != nil {
		return nil, nil, nil, err
	}
	opened = append(opened, sync)
	activity, err := sqlitestore.OpenActivity(at("activity.sqlite3"))
	if err != nil {
		return nil, nil, nil, err
	}
	opened = append(opened, activity)
	messages, err := sqlitestore.OpenMessages(at("messages.sqlite3"))
	if err != nil {
		return nil, nil, nil, err
	}
	opened = append(opened, messages)
	telemetry, err := sqlitestore.OpenTelemetry(at("telemetry.sqlite3"))
	if err != nil {
		return nil, nil, nil, err
	}
	opened = append(opened, telemetry)
	events, err := sqlitestore.OpenEvents(at("events.sqlite3"))
	if err != nil {
		return nil, nil, nil, err
	}
	opened = append(opened, events)
	offline, err := sqlitestore.OpenOffline(at("offline.sqlite3"))
	if err != nil {
		return nil, nil, nil, err
	}
	opened = append(opened, offline)
	groups, err := sqlitestore.OpenGroups(at("groups.sqlite3"))
	if err != nil {
		return nil, nil, nil, err
	}
	opened = append(opened, groups)
	if journal, err = sqlitestore.OpenJournal(at("journal.sqlite3"), 0); err != nil {
		return nil, nil, nil, err
	}
	opened = append(opened, journal)
	if opts.Secret, err = secretIn(at("secret")); err != nil {
		return nil, nil, nil, err
	}
	saves, err := server.OpenFileSaves(at("saves"))
	if err != nil {
		return nil, nil, nil, err
	}
	backups, err := server.OpenFileAppBackups(at("app-backups"))
	if err != nil {
		return nil, nil, nil, err
	}
	opts.Requests, opts.Sync, opts.Activity, opts.Messages, opts.Telemetry = requests, sync, activity, messages, telemetry
	opts.Saves, opts.AppBackups, opts.Events.Store, opts.Offline = saves, backups, events, offline
	opts.Groups = groups
	return accounts, journal, closeAll, nil
}
