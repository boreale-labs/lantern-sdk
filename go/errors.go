// SPDX-License-Identifier: MIT

package lantern

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/boreale-labs/lantern-sdk/go/internal/model"
)

// DocumentError is a document that breaks the specification: malformed JSON, a missing field, a
// field of the wrong type, or one beyond the limits of SPEC.md § 13. Where says which field, as a
// path (homebrew.package.manifest[2].path).
type DocumentError = model.Error

// The kinds of error this library gives; test them with errors.Is.
var (
	ErrUnauthorized       = errors.New("lantern: unauthorized (401)")
	ErrSignatureRefused   = errors.New("lantern: a request's signature was refused (401)")
	ErrSignatureRequired  = errors.New("lantern: signature required")
	ErrSignatureInvalid   = errors.New("lantern: signature invalid")
	ErrSignatureExpired   = errors.New("lantern: signature expired")
	ErrSignatureReplayed  = errors.New("lantern: signature replayed")
	ErrBadRequest         = errors.New("lantern: bad request (400, 405, 416)")
	ErrForbidden          = errors.New("lantern: forbidden (403)")
	ErrAccountFrozen      = errors.New("lantern: account frozen")
	ErrAgreementRequired  = errors.New("lantern: the server requires an agreement that this device does not have (403)")
	ErrNotAgreed          = errors.New("lantern: no code asked for: the server requires what was not agreed to")
	ErrNotFound           = errors.New("lantern: not found (404)")
	ErrConflict           = errors.New("lantern: conflict (409)")
	ErrGone               = errors.New("lantern: gone (410)")
	ErrPreconditionFailed = errors.New("lantern: precondition failed (412)")
	ErrTooLarge           = errors.New("lantern: too large (413)")
	ErrUnprocessable      = errors.New("lantern: unprocessable (422)")
	ErrSlowDown           = errors.New("lantern: slow down (429)")
	ErrServer             = errors.New("lantern: server error (5xx)")
	ErrUnavailable        = errors.New("lantern: unavailable (503)")
	ErrInMaintenance      = errors.New("lantern: the server is in maintenance (503)")
	ErrQueued             = errors.New("lantern: the file waits for its turn (503)")
	ErrNewerSchema        = errors.New("lantern: a document of a newer schema")
	ErrIntegrity          = errors.New("lantern: a download that is not what its document says")
	ErrTransport          = errors.New("lantern: transport failed")
	ErrPinMismatch        = errors.New("lantern: the server's key is not the one pinned")
	ErrPeerRefused        = errors.New("lantern: a peer that was not trusted (SPEC.md § 19.6)")
	ErrSystemTooOld       = errors.New("lantern: the device's system is older than the app's min_system (SPEC.md § 6.1)")
	ErrInsecureTransport  = errors.New("lantern: plain HTTP to an address that is not a loopback one")
	ErrUnexpectedResponse = errors.New("lantern: an answer the protocol does not allow here")
)

// Problem errors form a tree: AccountFrozen and AgreementRequired are a Forbidden; the signature errors are Unauthorized
// and SignatureRefused; Unavailable is a ServerError. InMaintenance and Queued are
// neither: they are no failure.
var parents = map[error][]error{
	ErrSignatureRefused:  {ErrUnauthorized},
	ErrSignatureRequired: {ErrSignatureRefused},
	ErrSignatureInvalid:  {ErrSignatureRefused},
	ErrSignatureExpired:  {ErrSignatureRefused},
	ErrSignatureReplayed: {ErrSignatureRefused},
	ErrAccountFrozen:     {ErrForbidden},
	ErrAgreementRequired: {ErrForbidden},
	ErrUnavailable:       {ErrServer},
	ErrPinMismatch:       {ErrTransport},
	ErrInsecureTransport: {ErrTransport},
	ErrPeerRefused:       {ErrTransport},
}

// DetailLimit bounds the detail of a problem a client keeps, in bytes.
const DetailLimit = 512

// ProblemError is a server's error answer (SPEC.md § 12): its Status, its Code when this library
// knows it ("" otherwise: act on the status), Detail for people (bounded, without control
// characters), and RetryAfter in seconds when the server said (0 otherwise), and Pace, what it
// said of its own pace with a file (SPEC.md § 6.7; nil otherwise). Problem keeps the document as the server sent it. A server's answer is the kind of its status (ErrNotFound for
// 404, ErrGone for 410…), whatever its code, as SPEC.md § 12 asks:
//
//	var p *lantern.ProblemError
//	if errors.As(err, &p) { ... }
//	if errors.Is(err, lantern.ErrNotFound) { ... }
//
// ErrInMaintenance (SPEC.md § 4.4) says that what was asked waits for the end of the server's Maintenance, which is then
// always set, as RetryAfter is: in how many seconds the client asks again. It is no failure, and not shown as one: keep
// the token, the pinned key, the queue and the library kept (L-4.4-15). A client that knows of a maintenance gives it
// without asking the server (L-4.4-16).
//
// ErrQueued (SPEC.md § 25) says that a file waits for its turn, and Queue where this device stands. It is no failure either
// (L-25.5-1): a client with an Options.OnQueue waits by itself, and gives it only when that says to stop; what is already
// there is kept, and the next call goes on from it.
//
// ErrAgreementRequired (403 `agreement_required`, SPEC.md § 5.10) is a pairing without what the server requires, or a
// device that no longer meets it. Asks is what the server asks for, as its handshake gives it (ReadAsks reads it), nil
// when the answer had none. An app that gets it calls nothing of that server but the handshake, the account's routes
// (§ 5.8) and telemetry, says which choice the server requires and where to agree again, and does not ask by itself
// (L-5.10-80).
type ProblemError struct {
	Status     int
	Code       string
	Detail     string
	RetryAfter int
	Pace       *Pace
	// Maintenance is the server's, for ErrInMaintenance alone.
	Maintenance *Maintenance
	// Queue is where this device stands in the line for files, for ErrQueued alone, which always waits.
	Queue *QueuePlace
	// Asks is what the server asks for, for ErrAgreementRequired alone.
	Asks    *Asks
	Problem *Problem
	Headers map[string]string
	Kind    error
}

func (e *ProblemError) Error() string {
	code := e.Code
	if code == "" {
		code = "error"
	}
	s := strconv.Itoa(e.Status) + " " + code
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

// Is reports whether the error is of the kind target, or of a kind it descends from.
func (e *ProblemError) Is(target error) bool { return kindIs(e.Kind, target) }

// Header is the answer's header name (compared without regard to case), or "".
func (e *ProblemError) Header(name string) string { return header(e.Headers, name) }

func kindIs(kind, target error) bool {
	if kind == nil {
		return false
	}
	if kind == target { //nolint:errorlint // kinds are sentinels, compared by identity along the parent chain
		return true
	}
	for _, p := range parents[kind] {
		if kindIs(p, target) {
			return true
		}
	}
	return false
}

var byStatus = map[int]error{
	400: ErrBadRequest, 401: ErrUnauthorized, 403: ErrForbidden, 404: ErrNotFound, 405: ErrBadRequest,
	409: ErrConflict, 410: ErrGone, 412: ErrPreconditionFailed, 413: ErrTooLarge, 416: ErrBadRequest,
	422: ErrUnprocessable, 429: ErrSlowDown, 500: ErrServer, 503: ErrUnavailable,
}

var signatureKinds = map[string]error{
	"signature_required": ErrSignatureRequired,
	"signature_invalid":  ErrSignatureInvalid,
	"signature_expired":  ErrSignatureExpired,
	"signature_replayed": ErrSignatureReplayed,
}

// NewProblemError is the error for an error answer: its kind by status, its problem document when
// the body is one (an unreadable body still gives the status).
func NewProblemError(status int, body []byte, headers map[string]string) *ProblemError {
	e := &ProblemError{Status: status, Headers: headers, Pace: ReadPace(header(headers, PaceHeader))}
	if doc, err := LoadJSON(body, LoadOptions{Limit: 1 << 16, Where: "problem"}); err == nil {
		var p Problem
		if b, err := Canonical(doc); err == nil && p.UnmarshalJSON(b) == nil {
			e.Problem = &p
		}
	}
	e.Kind = byStatus[status]
	if e.Kind == nil {
		if status >= 500 {
			e.Kind = ErrServer
		} else {
			e.Kind = errors.New("lantern: error answer")
		}
	}
	if p := e.Problem; p != nil {
		for _, c := range ErrorCodes {
			if c == p.Code {
				e.Code = c
			}
		}
		text := ""
		if p.Detail != nil {
			text = *p.Detail
		}
		if text == "" && p.Title != nil {
			text = *p.Title
		}
		e.Detail = Printable(text, DetailLimit)
		if errors.Is(e.Kind, ErrForbidden) && e.Code == "account_frozen" {
			e.Kind = ErrAccountFrozen
		}
		if errors.Is(e.Kind, ErrForbidden) && e.Code == "agreement_required" {
			e.Kind, e.Asks = ErrAgreementRequired, p.Asks
		}
		if k, ok := signatureKinds[e.Code]; ok && errors.Is(e.Kind, ErrUnauthorized) {
			e.Kind = k
		}
	}
	if s := strings.TrimSpace(header(headers, "Retry-After")); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 && isDigits(s) {
			e.RetryAfter = n
		}
	}
	if errors.Is(e.Kind, ErrUnavailable) && e.Code == "maintenance" {
		e.inMaintenance()
	}
	if errors.Is(e.Kind, ErrUnavailable) && e.Code == "queued" {
		e.Kind, e.Queue = ErrQueued, readQueued(e.Problem.Queue, e.RetryAfter)
		e.RetryAfter = int(*e.Queue.Retry)
	}
	return e
}

// inMaintenance makes e the error of a maintenance under way: the one its document says, or the code alone and
// Retry-After.
func (e *ProblemError) inMaintenance() {
	now := time.Now()
	if date, err := http.ParseTime(e.Header("Date")); err == nil {
		now = date
	}
	said := ReadMaintenance(e.Problem.Maintenance, now)
	if said == nil || !said.Active {
		after := int64(e.RetryAfter)
		said = ReadMaintenance(&Maintenance{Active: true, Retry: &after}, now)
	}
	e.Kind, e.Maintenance, e.RetryAfter = ErrInMaintenance, said, int(*said.Retry)
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

func header(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// NotAgreedError says that no code was asked for, and that nothing was sent (L-5.10-70, L-5.10-71): the server
// requires choices that its user did not agree to (Why is "refused": ask them first, PlanPairing), or one that this
// version does not know ("older": say that the app is older than what this server asks). The same goes for a service
// that the server requires (SPEC.md § 5.12, PlanServices). errors.Is(err, ErrNotAgreed) tells.
type NotAgreedError struct {
	Why string
}

func (e *NotAgreedError) Error() string {
	if e.Why == "older" {
		return "lantern: this server requires a choice that this version does not know: update the app"
	}
	return "lantern: this server requires choices that its user has not agreed to: ask before pairing"
}

// Is reports ErrNotAgreed.
func (e *NotAgreedError) Is(target error) bool { return target == ErrNotAgreed }

// NewerSchemaError is a document of a newer schema than this library reads: by SPEC.md § 3.2 it is
// absent (the feature is unavailable), not an error of the server. The caller treats what it asked
// for as missing; errors.Is(err, ErrNewerSchema) tells.
type NewerSchemaError struct {
	What   string
	Schema int64
}

func (e *NewerSchemaError) Error() string {
	return fmt.Sprintf("%s: schema %d, newer than this library reads: treated as absent", e.What, e.Schema)
}

// Is reports ErrNewerSchema.
func (e *NewerSchemaError) Is(target error) bool { return target == ErrNewerSchema }
