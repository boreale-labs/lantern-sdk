// SPDX-License-Identifier: MIT

package lantern

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Permits, for when the server is away (SPEC.md § 27): what a server signs in advance, what a holder (a mirror, a
// console that shares) checks before it gives a file on one, and what a client keeps and decides.
//
// A permit is the server's word, for some days, that one device may read the files of a list; it carries the root of a
// Merkle tree over that list, and the device proves with a few hashes that a file is in it. A card is its word that a
// certificate is one of its consoles'. What it takes back it says in a signed list, the withdrawn. All three are signed by
// its grant key (peers.key in its handshake), each with a purpose of its own.
//
// Nothing here reads a network or a file: server.Holder is what a holder checks, client.Client what a client asks. Test
// vectors: vectors/offline.json.

// The purposes of what a server signs (SPEC.md § 27), and its bounds.
const (
	PermitPurpose    = "lantern-permit-1"
	CardPurpose      = "lantern-card-1"
	WithdrawnPurpose = "lantern-withdrawn-1"
	// OfflineLifetimeLeast and OfflineLifetimeMost bound `offline.lifetime` in seconds; OfflineLifetime is a good default.
	OfflineLifetimeLeast = 3600
	OfflineLifetimeMost  = 30 * 86400
	OfflineLifetime      = 7 * 86400
	// PermitFilesLimit is the files of a permit, WithdrawnLimit the entries of each list of what was withdrawn, and
	// StatementLimit a statement or a proof in bytes (SPEC.md § 13).
	PermitFilesLimit = 100_000
	WithdrawnLimit   = 50_000
	StatementLimit   = 1024
	// OfflineAskEvery is how often a holder asks its server for what was withdrawn (L-27.4-5), and OfflineAskTimeout how
	// long it waits for it.
	OfflineAskEvery   = time.Minute
	OfflineAskTimeout = 10 * time.Second
	// OfflineSkew is the seconds between a holder's time and that of a request on a permit, at most (L-27.4-3).
	OfflineSkew = 300
	// PermitHeader, ProofHeader and HolderHeader are what a request on a permit carries (§ 27.4).
	PermitHeader = "Lantern-Permit"
	ProofHeader  = "Lantern-Proof"
	HolderHeader = "Lantern-Holder"
	// NoCertificate is the HolderHeader of a request over plain HTTP, on loopback.
	NoCertificate = "none"
)

// PermitComponents are the headers that the signature of a request on a permit covers after its address (§ 27.4).
func PermitComponents() []string {
	return []string{"lantern-permit", "lantern-proof", "lantern-holder"}
}

var (
	proofForm   = regexp.MustCompile(`^(0|[1-9][0-9]{0,5});path=:([A-Za-z0-9+/]*={0,2}):$`)
	accountForm = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	keyIDForm   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// IsPermitAccount is whether s is of the form of an account in a permit (§ 27.1).
func IsPermitAccount(s string) bool { return accountForm.MatchString(s) }

// count reads a time in Unix seconds, or a number of things.
func count(v any) (int64, bool) {
	n, ok := integer(v)
	return n, ok && n >= 0 && n <= MaxIJSONInteger
}

// The list of a permit, and the tree over it (SPEC.md § 27.2, RFC 9162 § 2.1).

type treeHash = [sha256.Size]byte

// treeLeaf hashes a 0, then the 32 bytes of a SHA-256 in lower-case hex.
func treeLeaf(sha string) treeHash {
	var raw [1 + sha256.Size]byte
	_, _ = hex.Decode(raw[1:], []byte(sha))
	return sha256.Sum256(raw[:])
}

func treeNode(left, right treeHash) treeHash {
	var raw [1 + 2*sha256.Size]byte
	raw[0] = 1
	copy(raw[1:], left[:])
	copy(raw[1+sha256.Size:], right[:])
	return sha256.Sum256(raw[:])
}

func treeLeaves(files []string) []treeHash {
	row := make([]treeHash, len(files))
	for i, f := range files {
		row[i] = treeLeaf(f)
	}
	return row
}

// treeAbove is the level above row, in its place: a last hash without a neighbour goes up as it is, which makes RFC 9162's
// tree.
func treeAbove(row []treeHash) []treeHash {
	out := row[:0]
	for i := 0; i < len(row); i += 2 {
		if i+1 < len(row) {
			out = append(out, treeNode(row[i], row[i+1]))
		} else {
			out = append(out, row[i])
		}
	}
	return out
}

// FilesRoot is the root of the tree over a permit's list, in hex: the SHA-256 of its files, each once, in ascending order.
func FilesRoot(files []string) string {
	row := treeLeaves(files)
	if len(row) == 0 {
		return SHA256Hex(nil)
	}
	for len(row) > 1 {
		row = treeAbove(row)
	}
	return hex.EncodeToString(row[0][:])
}

// FileProof is ProofHeader for a file of the list (§ 27.4): its place, and the hashes that lead from it to the root. An
// error for a file that the list does not have.
func FileProof(files []string, sha string) (string, error) {
	place, found := slices.BinarySearch(files, sha)
	if !found {
		return "", errors.New("lantern: the permit does not list this file")
	}
	var path []byte
	for at, row := place, treeLeaves(files); len(row) > 1; at >>= 1 {
		if beside := at ^ 1; beside < len(row) {
			path = append(path, row[beside][:]...)
		}
		row = treeAbove(row)
	}
	return strconv.Itoa(place) + ";path=:" + base64.StdEncoding.EncodeToString(path) + ":", nil
}

// ReadProof is the place and the hashes, 32 bytes each, of a ProofHeader; false when it is not one.
func ReadProof(text string) (place int64, path [][]byte, ok bool) {
	if len(text) > StatementLimit {
		return 0, nil, false
	}
	m := proofForm.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return 0, nil, false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(m[2])
	if err != nil || len(raw)%sha256.Size != 0 {
		return 0, nil, false
	}
	place, _ = strconv.ParseInt(m[1], 10, 64)
	return place, slices.Collect(slices.Chunk(raw, sha256.Size)), true
}

// ProofLeads is whether path leads from the file sha, at place of count, to root (RFC 9162 § 2.1.3.2).
func ProofLeads(sha string, place, count int64, path [][]byte, root string) bool {
	if !SHA256Pattern.MatchString(sha) || place < 0 || place >= count {
		return false
	}
	f, s, r := place, count-1, treeLeaf(sha)
	for _, p := range path {
		if s == 0 || len(p) != sha256.Size {
			return false
		}
		if f&1 == 1 || f == s {
			r = treeNode(treeHash(p), r)
			for f != 0 && f&1 == 0 {
				f, s = f>>1, s>>1
			}
		} else {
			r = treeNode(r, treeHash(p))
		}
		f, s = f>>1, s>>1
	}
	return s == 0 && hex.EncodeToString(r[:]) == root
}

// Statements (SPEC.md § 27.1, § 27.5): <payload>.<signature>, as a grant is written.

// PermitPayload is what a permit states: whose key may read which list, of which server, from when until when. Account is
// the same for the devices of one account, and says nothing else.
type PermitPayload struct {
	Account  string
	Count    int64
	Exp, Iat int64
	Key      []byte
	Root     string
	UID      string
}

// CardPayload is what a card states: that the peer Peer of the server UID has the certificate SPKI.
type CardPayload struct {
	Exp, Iat int64
	Peer     string
	SPKI     string
	UID      string
}

func signStatement(key ed25519.PrivateKey, doc map[string]any) (string, error) {
	payload, err := Canonical(doc)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(payload) + "." + enc.EncodeToString(ed25519.Sign(key, payload)), nil
}

// SignPermit is a permit signed by the server's grant key.
func SignPermit(key ed25519.PrivateKey, p PermitPayload) (string, error) {
	if !IsPermitAccount(p.Account) || !SHA256Pattern.MatchString(p.Root) || len(p.Key) != ed25519.PublicKeySize {
		return "", errors.New("lantern: a permit names an account by 8 to 64 characters of base64url, a key of 32 bytes and a root")
	}
	return signStatement(key, map[string]any{"account": p.Account, "count": p.Count, "exp": p.Exp, "iat": p.Iat,
		"key": base64.StdEncoding.EncodeToString(p.Key), "purpose": PermitPurpose, "root": p.Root, "uid": p.UID})
}

// SignCard is a card signed by the server's grant key.
func SignCard(key ed25519.PrivateKey, c CardPayload) (string, error) {
	if !IsPeerUID(c.Peer) || !SHA256Pattern.MatchString(c.SPKI) {
		return "", errors.New("lantern: a card names a peer by its uid, and its certificate by a SHA-256 in lower-case hex")
	}
	return signStatement(key, map[string]any{"exp": c.Exp, "iat": c.Iat, "peer": c.Peer, "purpose": CardPurpose, "spki": c.SPKI, "uid": c.UID})
}

// readStatement is the payload of a statement of this purpose that the server uid signed, by its very bytes, with these
// members and no other; nil otherwise.
func readStatement(text, purpose string, names []string, uid string, key []byte) map[string]any {
	if len(text) > StatementLimit {
		return nil
	}
	body, sig, ok := strings.Cut(text, ".")
	if !ok || len(sig) != 86 || !base64url(body) || !base64url(sig) {
		return nil
	}
	payload, err1 := base64.RawURLEncoding.Strict().DecodeString(body)
	signature, err2 := base64.RawURLEncoding.Strict().DecodeString(sig)
	if err1 != nil || err2 != nil {
		return nil
	}
	value, err := LoadJSON(payload, LoadOptions{Limit: StatementLimit, Where: "statement"})
	if err != nil {
		return nil
	}
	doc, ok := value.(map[string]any)
	if !ok || !slices.Equal(slices.Sorted(maps.Keys(doc)), names) || doc["purpose"] != purpose || doc["uid"] != uid {
		return nil
	}
	if canonical, err := Canonical(doc); err != nil || !bytes.Equal(canonical, payload) {
		return nil
	}
	_, exp := count(doc["exp"])
	_, iat := count(doc["iat"])
	if !exp || !iat || len(key) != ed25519.PublicKeySize || !VerifyEd25519(key, payload, signature) {
		return nil
	}
	return doc
}

// ReadPermit is what a permit states, when the server uid signed it with its grant key; nil otherwise. Its end is the
// caller's to check, by its own time.
func ReadPermit(text, uid string, key []byte) *PermitPayload {
	doc := readStatement(text, PermitPurpose, []string{"account", "count", "exp", "iat", "key", "purpose", "root", "uid"}, uid, key)
	if doc == nil {
		return nil
	}
	p := &PermitPayload{UID: uid}
	var counted bool
	p.Count, counted = count(doc["count"])
	p.Exp, _ = count(doc["exp"])
	p.Iat, _ = count(doc["iat"])
	p.Account, _ = doc["account"].(string)
	p.Root, _ = doc["root"].(string)
	bound, _ := doc["key"].(string)
	p.Key = GrantKey(&HandshakePeers{Key: bound})
	if !counted || !IsPermitAccount(p.Account) || !SHA256Pattern.MatchString(p.Root) || p.Key == nil {
		return nil
	}
	return p
}

// ReadCard is what a card states, when the server uid signed it with its grant key; nil otherwise.
func ReadCard(text, uid string, key []byte) *CardPayload {
	doc := readStatement(text, CardPurpose, []string{"exp", "iat", "peer", "purpose", "spki", "uid"}, uid, key)
	if doc == nil {
		return nil
	}
	c := &CardPayload{UID: uid}
	c.Exp, _ = count(doc["exp"])
	c.Iat, _ = count(doc["iat"])
	c.Peer, _ = doc["peer"].(string)
	c.SPKI, _ = doc["spki"].(string)
	if c.Peer == "" || !SHA256Pattern.MatchString(c.SPKI) {
		return nil
	}
	return c
}

// What was withdrawn (SPEC.md § 27.3).

// Withdrawn is what a server took back: Keys (a device's KeyID, and when) and Files (a file's SHA-256, and when), in Unix
// seconds. A permit made at that time or before opens nothing (of that device), or not that file. Iat is when the list last
// changed.
type Withdrawn struct {
	Iat   int64
	Keys  map[string]int64
	Files map[string]int64
}

// Ends is whether the permit no longer opens the file sha.
func (w *Withdrawn) Ends(p *PermitPayload, sha string) bool {
	key, revoked := w.Keys[KeyID(p.Key)]
	file, removed := w.Files[sha]
	return revoked && key >= p.Iat || removed && file >= p.Iat
}

// SignWithdrawn is the document of GET <base>/v1/offline/withdrawn, signed by the server's grant key.
func SignWithdrawn(key ed25519.PrivateKey, uid string, w *Withdrawn) (*OfflineWithdrawn, error) {
	pairs := func(entries map[string]int64) [][]any {
		out := make([][]any, 0, len(entries))
		for _, name := range slices.Sorted(maps.Keys(entries)) {
			out = append(out, []any{name, entries[name]})
		}
		return out
	}
	plain := func(entries [][]any) []any {
		out := make([]any, len(entries))
		for i, e := range entries {
			out[i] = e
		}
		return out
	}
	doc := &OfflineWithdrawn{Schema: Schema, Purpose: WithdrawnPurpose, UID: uid, Iat: w.Iat, Keys: pairs(w.Keys), Files: pairs(w.Files)}
	body, err := Canonical(map[string]any{"schema": doc.Schema, "purpose": doc.Purpose, "uid": uid, "iat": w.Iat,
		"keys": plain(doc.Keys), "files": plain(doc.Files)})
	if err != nil {
		return nil, err
	}
	doc.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, body))
	return doc, nil
}

// withdrawnEntries are the names and times of a list of pairs, each of the form form, each once, in ascending order.
func withdrawnEntries(value any, form *regexp.Regexp) (map[string]int64, bool) {
	list, ok := value.([]any)
	if !ok || len(list) > WithdrawnLimit {
		return nil, false
	}
	out, last := make(map[string]int64, len(list)), ""
	for _, e := range list {
		pair, ok := e.([]any)
		if !ok || len(pair) != 2 {
			return nil, false
		}
		name, _ := pair[0].(string)
		at, counted := count(pair[1])
		if !counted || !form.MatchString(name) || name <= last {
			return nil, false
		}
		out[name], last = at, name
	}
	return out, true
}

// ReadWithdrawn is what the server uid withdrew, when it signed raw, a JSON document, with its grant key; nil otherwise
// (L-27.4-6). A schema newer than this library's is read as none.
func ReadWithdrawn(raw []byte, uid string, key []byte) *Withdrawn {
	value, err := LoadJSON(raw, LoadOptions{Where: "withdrawn"})
	if err != nil {
		return nil
	}
	doc, ok := value.(map[string]any)
	if !ok || doc["purpose"] != WithdrawnPurpose || doc["uid"] != uid {
		return nil
	}
	schema, _ := integer(doc["schema"])
	iat, dated := count(doc["iat"])
	text, _ := doc["signature"].(string)
	signature, err := base64.StdEncoding.Strict().DecodeString(text)
	if schema != Schema || !dated || err != nil || len(signature) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize {
		return nil
	}
	delete(doc, "signature")
	body, err := Canonical(doc)
	if err != nil || !VerifyEd25519(key, body, signature) {
		return nil
	}
	keys, okKeys := withdrawnEntries(doc["keys"], keyIDForm)
	files, okFiles := withdrawnEntries(doc["files"], SHA256Pattern)
	if !okKeys || !okFiles {
		return nil
	}
	return &Withdrawn{Iat: iat, Keys: keys, Files: files}
}

// WithdrawnAnswer is the server's answer to a holder that asks what was withdrawn (client.Client.AskWithdrawn).
type WithdrawnAnswer struct {
	// Status is 0 when it did not answer within OfflineAskTimeout.
	Status int
	// Document is its body, a JSON document.
	Document []byte
	// Date is the time it says; zero when it gave none.
	Date time.Time
}

// What a client keeps and decides (SPEC.md § 27.6).

// PermitTerms are what a client compares a permit with: the server's UID, grant key and offline.lifetime, from its
// handshake, the device's public key, and the time.
type PermitTerms struct {
	UID       string
	Key       []byte
	DeviceKey []byte
	Lifetime  int64
	Now       int64
}

// CheckPermit is an error when the permit text and its list files are not what a client keeps (L-27.2-2).
func CheckPermit(text string, files []string, t PermitTerms) error {
	p := ReadPermit(text, t.UID, t.Key)
	switch {
	case p == nil:
		return errors.New("the permit is not one that this server signed")
	case !bytes.Equal(p.Key, t.DeviceKey):
		return errors.New("the permit is bound to another key")
	case !(t.Now < p.Exp && p.Exp <= p.Iat+t.Lifetime):
		return errors.New("the permit is past its end, or longer than offline.lifetime")
	case !permitList(files):
		return errors.New("the list is not of SHA-256, each once, in order")
	case int64(len(files)) != p.Count || FilesRoot(files) != p.Root:
		return errors.New("the list is not the permit's")
	}
	return nil
}

func permitList(files []string) bool {
	for i, f := range files {
		if !SHA256Pattern.MatchString(f) || i > 0 && files[i-1] >= f {
			return false
		}
	}
	return len(files) <= PermitFilesLimit
}

// VouchedFor is whether a client sends its permit to the peer peer (L-27.5-7): card is what that peer gave for the server
// uid, whose grant key is key; presented is the fingerprint of the certificate of the connection that the client then uses,
// "" over plain HTTP; now is Unix seconds.
func VouchedFor(card, uid string, key []byte, peer, presented string, now int64) bool {
	if peer == "" || presented == "" {
		return false
	}
	c := ReadCard(card, uid, key)
	return c != nil && c.Exp >= now && c.Peer == peer && c.SPKI == presented
}

// ServerStep is what a client does of its server's answer (L-27.6-1, L-27.6-2).
type ServerStep string

const (
	// StayWithServer goes on with the server.
	StayWithServer ServerStep = "server"
	// UsePermit has the others give the file, on the permit.
	UsePermit ServerStep = "permit"
	// ErasePermit erases the permit with its list.
	ErasePermit ServerStep = "erase"
)

// WithoutServer is what a client does of its server's answer: status is 0 when none came for ten seconds, code its
// problem's.
func WithoutServer(status int, code string) ServerStep {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden && code == "account_frozen":
		return ErasePermit
	case status == 0 || status >= 500 && code != "queued":
		return UsePermit
	}
	return StayWithServer
}

// ErasesPermit is whether err, which a client's call gave, has the server's permit and its list erased (L-27.6-2).
func ErasesPermit(err error) bool {
	var said *ProblemError
	return errors.As(err, &said) && WithoutServer(said.Status, said.Code) == ErasePermit
}

// HolderStep is what a client does of a holder's answer (L-27.6-5).
type HolderStep string

const (
	// KeepAnswer keeps what it checks.
	KeepAnswer HolderStep = "keep"
	// SignAgain signs once more, with the holder's time.
	SignAgain HolderStep = "sign"
	// NextHolder goes on with the next one.
	NextHolder HolderStep = "next"
)

// AfterHolder is what a client does of a holder's answer: signedAt is what it signed with, date the answer's Date (0 for
// none), in Unix seconds, and again that it was signed once more already.
func AfterHolder(status int, signedAt, date int64, again bool) HolderStep {
	switch {
	case status == http.StatusOK || status == http.StatusPartialContent:
		return KeepAnswer
	case status == http.StatusForbidden && !again && date != 0 && max(date-signedAt, signedAt-date) > OfflineSkew:
		return SignAgain
	}
	return NextHolder
}

// PermitMirrors are the mirrors of a permit's answer that a client may ask (§ 27.1): HTTPS alone, 8 at most, one with a
// wrong spki skipped, never read as one without.
func PermitMirrors(mirrors []OfflineMirror) []OfflineMirror {
	var out []OfflineMirror
	for _, m := range mirrors[:min(len(mirrors), MirrorsLimit)] {
		if !strings.HasPrefix(m.URL, "https://") || strings.ContainsAny(m.URL, "?#") || !MirrorAllowed(m.URL) {
			continue
		}
		if m.SPKI != nil && !SHA256Pattern.MatchString(*m.SPKI) {
			continue
		}
		out = append(out, OfflineMirror{URL: strings.TrimRight(m.URL, "/"), SPKI: m.SPKI})
	}
	return out
}

// KeptPermit is what a client keeps of a server for when it is away (§ 27.6), for each profile of the console, with the
// catalogue: the permit, its list and the mirrors that came with it, and the server's uid and grant key, read over the
// connection it trusts. client.Client.Permit gives one.
//
// Keep json.Marshal(kept) where the token is kept, and written with the catalogue so that a power cut leaves the old ones or
// the new ones. Erase it when its user signs out or removes the server, and when ErasesPermit says so.
type KeptPermit struct {
	// UID and Key are the server's, Key its grant key.
	UID string
	Key []byte
	// Account, Exp, Iat and Root are what the permit states (PermitPayload), Permit the permit itself.
	Account  string
	Exp, Iat int64
	Root     string
	Permit   string
	Files    []string
	Mirrors  []OfflineMirror
	// Peers is whether the server lets consoles give files on a permit (offline.peers).
	Peers bool
	// Asked is when it was given, by the server's time.
	Asked int64

	mu     sync.Mutex
	proofs map[string]string
}

// proofsKept is the proofs a KeptPermit remembers at most: each range of a file carries its own.
const proofsKept = 1024

// NewKeptPermit is what goes with a permit that CheckPermit found right; nil for one that the server uid did not sign with
// key.
func NewKeptPermit(permit, uid string, key []byte, files []string) *KeptPermit {
	p := ReadPermit(permit, uid, key)
	if p == nil {
		return nil
	}
	return &KeptPermit{UID: uid, Key: slices.Clone(key), Account: p.Account, Exp: p.Exp, Iat: p.Iat, Root: p.Root, Permit: permit, Files: files}
}

// Lists is whether the permit lists this file. That is not to be shown as "available": it may be that nobody nearby holds
// it (L-27.6-6).
func (k *KeptPermit) Lists(sha string) bool {
	_, found := slices.BinarySearch(k.Files, sha)
	return found
}

// Good is whether the permit still opens something at now, in Unix seconds.
func (k *KeptPermit) Good(now int64) bool { return now < k.Exp }

// Proof is ProofHeader for a file of the list; an error for another.
func (k *KeptPermit) Proof(sha string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if proof, ok := k.proofs[sha]; ok {
		return proof, nil
	}
	proof, err := FileProof(k.Files, sha)
	if err != nil {
		return "", err
	}
	if k.proofs == nil || len(k.proofs) >= proofsKept {
		k.proofs = map[string]string{}
	}
	k.proofs[sha] = proof
	return proof, nil
}

// Headers are all that a request for the file sha carries of its device (§ 27.4), signed for url and for the holder whose
// certificate, on this very connection, has the fingerprint presented (L-27.6-8), "" over plain HTTP, on loopback. A new
// signature for each request: a holder takes a nonce once.
func (k *KeptPermit) Headers(device *SigningKey, sha, method, url, presented string, opts SignOptions) (http.Header, error) {
	proof, err := k.Proof(sha)
	if err != nil {
		return nil, err
	}
	if presented == "" {
		presented = NoCertificate
	}
	h := http.Header{PermitHeader: {k.Permit}, ProofHeader: {proof}, HolderHeader: {presented}}
	opts.Named = PermitComponents()
	return h, SignRequest(device, method, url, h, nil, opts)
}

type keptDocument struct {
	Schema  int64           `json:"schema"`
	UID     string          `json:"uid"`
	Key     string          `json:"key"`
	Permit  string          `json:"permit"`
	Files   []string        `json:"files"`
	Mirrors []OfflineMirror `json:"mirrors"`
	Peers   bool            `json:"peers"`
	Asked   int64           `json:"asked"`
}

// MarshalJSON is what ReadKeptPermit reads, in every language of the SDK.
func (k *KeptPermit) MarshalJSON() ([]byte, error) {
	doc := keptDocument{Schema: Schema, UID: k.UID, Key: base64.StdEncoding.EncodeToString(k.Key), Permit: k.Permit,
		Files: k.Files, Mirrors: k.Mirrors, Peers: k.Peers, Asked: k.Asked}
	if doc.Files == nil {
		doc.Files = []string{}
	}
	if doc.Mirrors == nil {
		doc.Mirrors = []OfflineMirror{}
	}
	return json.Marshal(doc)
}

// ReadKeptPermit is what json.Marshal gave of a KeptPermit, checked again whole; an error for anything else, a newer schema
// included.
func ReadKeptPermit(raw []byte) (*KeptPermit, error) {
	bad := func(why string) (*KeptPermit, error) {
		return nil, &DocumentError{Where: "a kept permit", Reason: why}
	}
	if _, err := LoadJSON(raw, LoadOptions{Where: "a kept permit"}); err != nil {
		return nil, err
	}
	var doc keptDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return bad("not of its form")
	}
	if doc.Schema != Schema {
		return bad(fmt.Sprintf("schema %d", doc.Schema))
	}
	key := GrantKey(&HandshakePeers{Key: doc.Key})
	if key == nil {
		return bad("no grant key")
	}
	k := NewKeptPermit(doc.Permit, doc.UID, key, doc.Files)
	if k == nil {
		return bad("the permit is not one that this server signed")
	}
	if !permitList(k.Files) || FilesRoot(k.Files) != k.Root {
		return bad("the list is not the permit's")
	}
	k.Mirrors, k.Peers, k.Asked = PermitMirrors(doc.Mirrors), doc.Peers, doc.Asked
	return k, nil
}
