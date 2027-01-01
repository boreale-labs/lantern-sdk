// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Who calls, and what they may do (SPEC.md § 4.2, § 5.1).

// caller is who a request comes from: anonymous (no token), or the account of a token.
type caller struct {
	state    string // anonymous, active, frozen
	name     string
	device   string // the name of the paired device
	deviceID string // its id (d_…)
	scopes   []string
	key      []byte
	cap      *lantern.RatingCap
	paired   time.Time // when its device paired: it is held to what the server requires by it (SPEC.md § 5.10)
	// suspension is why, for a frozen caller, as the handshake gives it (SPEC.md § 5.11); noMessages closes the
	// messages, open otherwise.
	suspension *lantern.Suspension
	noMessages bool
}

// setupAccounts reads the options of tokens, pairing and signatures.
func (s *Server) setupAccounts(opts Options) error {
	s.accounts, s.public = opts.Accounts, opts.Public || opts.Accounts == nil
	s.schemeName, s.addrOf, s.approval = opts.Scheme, opts.ClientAddr, opts.Approval
	if opts.Scheme != "" && opts.Scheme != "http" && opts.Scheme != "https" {
		return errors.New(`lantern: Scheme is "http" or "https"`)
	}
	var err error
	if s.proxies, err = trustedProxiesOf(opts.TrustedProxies); err != nil {
		return err
	}
	if len(s.proxies) > 0 && opts.ClientAddr != nil {
		return errors.New("lantern: ClientAddr or TrustedProxies, not both")
	}
	if opts.Accounts == nil {
		if opts.BoundOnly || opts.Skew != 0 || opts.NonceLimit != 0 || opts.NonceNetworkLimit != 0 || opts.Verify != "" || opts.Approval != nil || opts.SPKI != "" ||
			opts.PairInterval != 0 || opts.PairExpires != 0 || opts.TokenLifetime != 0 {
			return errors.New("lantern: tokens, pairing and signatures need Options.Accounts")
		}
		return nil
	}
	s.boundOnly = opts.BoundOnly
	skew := opts.Skew
	if skew == 0 {
		skew = 300
	}
	if skew < 60 || skew > 900 {
		return errors.New("lantern: Skew is 60 to 900 seconds (SPEC.md § 5.4)")
	}
	s.skew = time.Duration(skew) * time.Second
	if opts.NonceLimit < 0 {
		return errors.New("lantern: NonceLimit is 1 or more, or 0 for the default")
	}
	limit := opts.NonceLimit
	if limit == 0 {
		limit = defaultNonceLimit
	}
	if opts.NonceNetworkLimit < 0 {
		return errors.New("lantern: NonceNetworkLimit is 1 or more, or 0 for the default")
	}
	s.nonces = newNonces(s.skew, limit)
	if opts.NonceNetworkLimit > 0 {
		s.nonces.perNetwork = opts.NonceNetworkLimit
	}
	s.verify = opts.Verify
	if s.verify == "" {
		s.verify = "/pair"
	}
	if strings.Contains(s.verify, "://") {
		if !strings.HasPrefix(s.verify, "https://") && !strings.HasPrefix(s.verify, "http://") {
			return errors.New("lantern: Verify is a path on the origin or an absolute http(s) URL")
		}
	} else if !strings.HasPrefix(s.verify, "/") || strings.ContainsAny(s.verify, "?#") {
		return errors.New("lantern: Verify is a path on the origin (/pair) or an absolute URL")
	} else {
		if s.verify == "/.well-known/lantern" || s.verify == s.base || strings.HasPrefix(s.verify, s.base+"/") {
			return errors.New("lantern: Verify is not one of the server's own routes")
		}
		s.approvalPath = s.verify
	}
	if opts.Approval != nil && s.approvalPath == "" {
		return errors.New("lantern: Approval is served at Verify, which must be a path")
	}
	if opts.SPKI != "" {
		short, err := lantern.ShortFingerprint(opts.SPKI)
		if err != nil {
			return fmt.Errorf("lantern: SPKI is the SHA-256 of the server's key, 64 hex digits: %w", err)
		}
		s.fingerprint, s.spki = short, strings.ToLower(opts.SPKI)
	}
	interval, expires := opts.PairInterval, opts.PairExpires
	if interval == 0 {
		interval = 5
	}
	if expires == 0 {
		expires = 600
	}
	if interval < 1 || interval > 60 {
		return errors.New("lantern: PairInterval is 1 to 60 seconds (SPEC.md § 5.2)")
	}
	if expires < 1 || expires > 600 {
		return errors.New("lantern: PairExpires is 1 to 600 seconds: a code lives 10 minutes at most (L-5.2-6)")
	}
	if opts.TokenLifetime < 0 {
		return errors.New("lantern: TokenLifetime is not negative")
	}
	s.desk = newPairingDesk(opts.Accounts, interval, expires, opts.TokenLifetime, s.now)
	s.desk.paired = func(ctx context.Context, d Device) {
		s.noteActivity(ctx, d.User, d.ID, d.Name, StoredActivity{Kind: "signed_in"})
	}
	s.pairLimit, s.attempts = newLimiter(30, time.Minute), newLimiter(10, 10*time.Minute)
	return nil
}

// Pairing is the desk of the pairings that wait: the application's approval page or its
// administration approves or refuses through it (SPEC.md § 5.2). It is nil without Options.Accounts.
func (s *Server) Pairing() *PairingDesk { return s.desk }

// offered reports whether the server has the family at all.
func (s *Server) offered(family string) bool {
	switch family {
	case "library":
		return s.hasLibrary()
	case "files": // not a family of `features`: the route of the files
		return s.servesFiles()
	case "pairing", "signatures":
		return s.accounts != nil
	case "titles":
		return s.titleSource() != nil
	case "changes":
		return s.hasLibrary() && s.journal() != nil
	case "sections":
		return s.hasLibrary() && (s.sectionSource() != nil || s.ranks())
	case "homebrew":
		return s.homebrewSource() != nil
	case "cheats":
		return s.cheatSource() != nil
	case "cheats.write":
		return s.cheatWriter() != nil
	case "saves":
		return s.saves != nil
	case "encrypted_saves":
		return s.saves != nil && s.encrypted
	case "app_backups": // closed to new ones, it stays offered (L-9.5-22)
		return s.appBackups != nil && s.AppBackupsMode() != AppBackupsOff
	case "requests":
		return s.requests != nil
	case "admin":
		return s.admin() != nil
	case "admin.requests":
		return s.admin() != nil && s.requests != nil
	case "account", "account.read":
		return s.deviceKeeper() != nil
	case "sign_out": // a client asks for it whatever the handshake says (L-5.8-8)
		return s.accounts != nil
	case "messages":
		return s.messages != nil
	case "admin.messages":
		return s.admin() != nil && s.messages != nil
	case "messages.image":
		return s.messages != nil && s.MessageParts().Image > 0
	case "admin.messages.image":
		return s.admin() != nil && s.messages != nil && s.MessageParts().Image > 0
	case "telemetry": // off, at 0 only once nothing is kept (L-5.10-5)
		return s.telemetry != nil && s.telemetry.offered()
	case "events":
		return s.events != nil
	case "peers":
		return s.grantKey != nil && s.servesFiles()
	case "queue":
		return s.Queue() != nil && s.servesFiles()
	case "offline":
		return !s.OfflineSettings().Off && s.servesFiles()
	case "groups": // its documents are sealed from the save key (L-28-2)
		return s.groups != nil && s.GroupsOn() && s.offered("encrypted_saves")
	case "sync", "sync.write":
		return s.sync != nil
	case "deltas":
		return s.chunkSource() != nil
	}
	return false
}

// account is who calls: no token is the anonymous caller, a token the account of its device. A
// malformed Authorization, or a token this server does not know, is 401 (SPEC.md § 5.1).
func (s *Server) account(r *http.Request) (*caller, *Problem) {
	header := r.Header.Get("Authorization")
	if header == "" {
		anonymous := &caller{state: "anonymous"}
		if s.public {
			anonymous.scopes = []string{"library"}
		}
		return anonymous, nil
	}
	scheme, value, _ := strings.Cut(strings.TrimSpace(header), " ")
	value = strings.TrimSpace(value)
	if !strings.EqualFold(scheme, "bearer") || value == "" {
		if s.accounts == nil {
			return nil, unauthorized("This server takes no token: Authorization: Bearer <token> is the only scheme, and none is needed here.", false)
		}
		return nil, unauthorized("Send a token: Authorization: Bearer <token>.", false)
	}
	if s.accounts == nil {
		return nil, unauthorized("Unknown, revoked or expired token.", true)
	}
	if planned := s.maintenance.Planned(); planned != nil && planned.AccountsUnread {
		if said := s.maintenance.document(); said != nil && said.Active { // never 401: nobody can say what the token is worth (L-4.4-5)
			return nil, maintenanceProblem(&lantern.Maintenance{Active: true, Retry: said.Retry}, "")
		}
	}
	device, err := s.accounts.DeviceOf(r.Context(), value)
	if err != nil {
		return nil, s.fail(r, err)
	}
	var user *User
	if device != nil {
		if user, err = s.accounts.User(r.Context(), device.User); err != nil {
			return nil, s.fail(r, err)
		}
	}
	if device == nil || user == nil {
		return nil, unauthorized("Unknown, revoked or expired token.", true)
	}
	c := &caller{state: "active", name: user.Name, device: device.Name, deviceID: device.ID, key: device.Key, cap: lantern.StricterCap(device.RatingCap, user.RatingCap),
		paired: device.Created}
	now := s.now()
	switch {
	case user.Frozen(now): // the account's wins over the device's
		c.suspend("account", user.Suspension)
	case device.Frozen(now):
		c.suspend("device", device.Suspension)
	}
	for _, scope := range device.Scopes { // a token never holds a scope its account does not
		if slices.Contains(user.Scopes, scope) {
			c.scopes = append(c.scopes, scope)
		}
	}
	c.scopes = OrderedScopes(c.scopes)
	return c, nil
}

func (c *caller) suspend(of string, why *Suspension) {
	c.state, c.suspension, c.noMessages = "frozen", why.wire(of), why != nil && why.NoMessages
}

// keptOpen is whether a suspended access keeps the family: its own messages, unless they were closed (L-5.11-8), and
// nothing else (L-5.11-9).
func (c *caller) keptOpen(family string) bool {
	return (family == "messages" || family == "messages.image") && !c.noMessages && slices.Contains(c.scopes, "messages")
}

// frozenProblem is what a suspended access is answered: the reason, when one was written (L-5.11-7).
func frozenProblem(c *caller) *Problem {
	p := NewProblem(403, "account_frozen", "This account may do nothing for now.")
	p.Title = "Account frozen"
	if said := c.suspension; said != nil && said.Reason != nil {
		p.Detail = *said.Reason
		if said.Language != nil {
			p.Language = *said.Language
		} else {
			p.noLanguage = true // somebody's words, in a language nobody said
		}
	}
	return p
}

// checkSignature checks the signature of a request whose token is bound to a key (L-5.4-3), or
// refuses a token no key binds when the server takes only bound ones (`bearer_only` false).
func (s *Server) checkSignature(r *http.Request, c *caller) *Problem {
	switch {
	case c.key != nil:
		return s.verifySignature(r, c.key, true)
	case s.boundOnly && c.state != "anonymous":
		return signatureProblem("signature_required",
			"This server takes only tokens bound to a device key: pair this device again, with a key.", true, false, "")
	}
	return nil
}

// allow is whether the caller may use the family (SPEC.md § 4.2, § 5.1): 401 for an anonymous caller
// where a token is needed, 403 `account_frozen`, 403 `forbidden` without the scope.
func (s *Server) allow(c *caller, family string) *Problem {
	if !s.offered(family) {
		return NotFound("This server does not offer it.")
	}
	if family == "pairing" { // whoever reaches the server may ask to pair (SPEC.md § 4.2, § 5.2)
		return nil
	}
	if c.state == "anonymous" && !s.mayUse(c, family) {
		return unauthorized("This server asks for a token.", false)
	}
	if c.state == "anonymous" && family == "sections" && s.sectionSource() == nil { // even where the library is public (L-5.10-55)
		return unauthorized("The rankings are for the accounts.", false)
	}
	if family == "sign_out" { // whatever the token's scopes, and a frozen account's device too (L-5.8-7)
		return nil
	}
	if c.state == "frozen" && !c.keptOpen(family) {
		return frozenProblem(c)
	}
	if !s.mayUse(c, family) {
		if family == "events" {
			return NewProblem(403, "forbidden", "This account may read no event.")
		}
		return NewProblem(403, "forbidden", "This account lacks the scope "+scopeOf[family]+".")
	}
	if family == "groups" && (c.key == nil || c.deviceID == "") { // L-28-2
		return NewProblem(403, "forbidden", "A group is for a paired device whose token is bound to a key.")
	}
	if family == "offline" && (c.key == nil || c.deviceID == "") { // L-27-1
		return NewProblem(403, "forbidden", "Permits are for a paired device whose token is bound to a key.")
	}
	return nil
}

// agreementRequired is the `403` of a pairing without what the server requires, and of a device that no longer meets
// it, with `asks` as the handshake gives it (L-5.10-73, L-5.10-75).
func (s *Server) agreementRequired(detail string) *Problem {
	p := NewProblem(403, "agreement_required", detail+" An app that does not ask for it is older than this server: update it.")
	p.Title = "Agreement required"
	p.Asks = s.asks()
	return p
}

// hold is the `403` of a held device (L-5.10-75), for every route but the handshake's, the account's (SPEC.md § 5.8)
// and telemetry's: there its user sees what the server has, agrees again, erases it or signs out.
func (s *Server) hold(r *http.Request, c *caller, rt route) *Problem {
	switch rt.family {
	case "pairing", "telemetry", "account", "account.read", "sign_out":
		return nil
	}
	if rt.pattern[0] == "account" || s.telemetry == nil || c.name == "" || c.deviceID == "" || c.paired.IsZero() {
		return nil
	}
	held, err := s.telemetry.Holds(r.Context(), c.name, c.deviceID, c.paired, slices.Contains(c.scopes, "account"))
	if err != nil {
		return s.fail(r, err)
	}
	if held {
		return s.agreementRequired("This device no longer shares what this server requires.")
	}
	return nil
}

// HeldDevices are the devices, of an account or of every one when user is empty, that the server holds now to what
// it requires (SPEC.md § 5.10): for its own pages.
func (s *Server) HeldDevices(ctx context.Context, user string) ([]Device, error) {
	if s.accounts == nil || s.telemetry == nil || len(s.telemetry.Settings().Required) == 0 {
		return nil, nil
	}
	devices, err := s.accounts.Devices(ctx, user)
	if err != nil {
		return nil, err
	}
	var found []Device
	for _, device := range devices {
		owner, err := s.accounts.User(ctx, device.User)
		if err != nil {
			return nil, err
		}
		account := owner != nil && slices.Contains(owner.Scopes, "account") && slices.Contains(device.Scopes, "account")
		held, err := s.telemetry.Holds(ctx, device.User, device.ID, device.Created, account)
		if err != nil {
			return nil, err
		}
		if held {
			found = append(found, device)
		}
	}
	return found, nil
}

// mayUse is whether the caller's scopes open the family: the scope it asks for, and for `events` the scope of any kind of
// event (SPEC.md § 18.2: it is offered to whoever may read one).
func (s *Server) mayUse(c *caller, family string) bool {
	if family == "account" || family == "sign_out" { // whatever the token's scopes (SPEC.md § 5.8)
		return c.state != "anonymous"
	}
	if family == "events" {
		for _, scope := range eventScopes {
			if slices.Contains(c.scopes, scope) {
				return true
			}
		}
		return false
	}
	if family == "messages.image" && slices.Contains(c.scopes, "admin") { // who may see a message with it (L-5.9-37)
		return true
	}
	return slices.Contains(c.scopes, scopeOf[family])
}

// scopeOf is the scope each family of routes asks for.
var scopeOf = map[string]string{
	"library": "library", "files": "library", "titles": "library", "changes": "library", "sections": "library", "homebrew": "library",
	"cheats": "cheats", "cheats.write": "cheats.write", "saves": "saves", "encrypted_saves": "saves", "requests": "requests",
	"admin": "admin", "admin.requests": "admin", "peers": "library", "deltas": "library", "sync": "sync.read",
	"sync.write": "sync.write", "events": "", "account": "", "account.read": "account", "messages": "messages",
	"messages.image": "messages", "admin.messages": "admin", "admin.messages.image": "admin", "telemetry": "account",
	"app_backups": "app_backups", "queue": "library", "offline": "library", "groups": "groups",
}

// features are the handshake's, for this caller: a family is offered to it, or 0 (SPEC.md § 4.2).
// `pairing` and `signatures` are the same for every caller (L-4.2-5).
func (s *Server) features(c *caller) map[string]int64 {
	features := map[string]int64{}
	for _, f := range lantern.Families {
		features[f] = 0
	}
	for _, f := range lantern.Families {
		if _, served := scopeOf[f]; served && s.allow(c, f) == nil {
			features[f] = lantern.Schema
		}
	}
	if s.accounts != nil {
		features["pairing"], features["signatures"] = lantern.Schema, lantern.Schema
	}
	return features
}

// accountDoc is the handshake's `account` (SPEC.md § 4.2).
func (s *Server) accountDoc(c *caller) lantern.Account {
	// the suspension is given to whom it suspends alone (L-5.11-1)
	doc := lantern.Account{State: c.state, Scopes: c.scopes, RatingCap: c.cap, Suspension: c.suspension}
	if doc.Scopes == nil {
		doc.Scopes = []string{}
	}
	if c.name != "" {
		name := c.name
		doc.Name = &name
	}
	if c.state != "anonymous" {
		bound := c.key != nil
		doc.Bound = &bound
	}
	return doc
}
