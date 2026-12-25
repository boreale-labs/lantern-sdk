// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"os"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/fsx"
)

// How a file is read by a route (SPEC.md § 19.7, § 22.5): as ranges, each chunk held whole and checked by the server's
// index before it is kept, so that an origin that fails costs the chunk it was sending; without an index the bytes are
// worth nothing until the whole file is checked.

// readBlock is what is read at a time without an index.
const readBlock = 64 << 10

// keepError is what the caller's own function answered to the bytes it was given: no origin is at fault.
type keepError struct{ err error }

func (e *keepError) Error() string { return e.err.Error() }
func (e *keepError) Unwrap() error { return e.err }

// collector cuts what comes into the chunks expected, each given once its SHA-256 was checked, or into blocks as they
// come when there is none to expect.
type collector struct {
	chunks []lantern.ChunkEntry // nil: blocks, unchecked
	held   []byte
	n      int
}

// room is where to read the next bytes.
func (k *collector) room() []byte {
	size := int64(readBlock)
	if k.chunks != nil {
		size = k.chunks[0].Size
	}
	if int64(cap(k.held)) < size {
		k.held = make([]byte, size) // never with bytes in it: a chunk's room is made before its first one
	}
	return k.held[k.n:size]
}

// took counts n bytes read in room, and gives the chunk they complete, valid until the next room; nil when it is not
// whole yet. ErrChunkRefused for one that is not the index's.
func (k *collector) took(n int) ([]byte, error) {
	k.n += n
	if k.chunks == nil {
		k.n = 0
		return k.held[:n], nil
	}
	c := k.chunks[0]
	if int64(k.n) < c.Size {
		return nil, nil
	}
	if lantern.NewSha256(k.held[:k.n]).Hex() != c.SHA256 {
		return nil, fmt.Errorf("%w: a chunk of %d bytes does not match its SHA-256", lantern.ErrChunkRefused, c.Size)
	}
	k.n, k.chunks = 0, k.chunks[1:]
	return k.held[:c.Size], nil
}

// watch counts what an origin sends in the time spent waiting for it, and says when it is too slow (Annex B.19).
type watch struct {
	r      *route
	from   *origin
	got    int64
	waited time.Duration
	best   float64 // the best rate it had
	window struct {
		got    int64
		waited time.Duration
	}
	slow *slowError // nil while it is not
}

func (r *route) watch(o *origin) *watch {
	return &watch{r: r, from: o, best: max(r.memory.rate(o.url), 0)}
}

func (w *watch) count(n int, waited time.Duration) {
	w.got += int64(n)
	w.waited += waited
	w.window.got += int64(n)
	w.window.waited += waited
	if w.window.waited < w.r.c.pace.silence {
		return
	}
	rate := float64(w.window.got) / w.window.waited.Seconds()
	w.window.got, w.window.waited = 0, 0
	slow := !w.from.server() && (rate < w.r.c.pace.slowest || rate < w.best/2 && w.r.mayChange())
	if slow && (w.r.near == nil || w.r.near.leaves(rate)) {
		w.slow = &slowError{rate}
	}
	w.best = max(w.best, rate)
}

// done records the rate of an origin that gave all it was asked for, when that was enough to tell.
func (w *watch) done() {
	if !w.from.server() && w.got >= min(w.r.c.pace.measure, w.r.app.Size) {
		w.r.served(w.from, float64(w.got)/max(w.waited.Seconds(), 1e-6))
	}
}

// pull reads the bytes start to end of the file, inclusive, from o, and gives keep the chunks k makes of them: exactly
// those bytes, or an error.
func (r *route) pull(ctx context.Context, o *origin, start, end int64, k *collector, keep func([]byte) error) error {
	w := r.watch(o)
	since := r.memory.clock()
	resp, err := o.open(ctx, start, end)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := checkRange(resp, start, end, r.app.Size, r.app.SHA256); err != nil {
		return err
	}
	r.c.hear(r.app.SHA256, o.kind, resp.Header)
	if r.near != nil {
		since = r.memory.clock() // what meeting a holder took says nothing of its pace
	}
	for asked := end - start + 1; w.got < asked; {
		if w.slow != nil {
			return w.slow
		}
		p := k.room()
		n, rerr := resp.Body.Read(p[:min(int64(len(p)), asked-w.got)])
		w.count(n, r.memory.clock().Sub(since))
		if n > 0 {
			chunk, err := k.took(n)
			if err != nil {
				return err
			}
			if chunk != nil {
				delete(r.later, o.url)
				if err := keep(chunk); err != nil {
					return &keepError{err}
				}
			}
		}
		if rerr != nil && w.got < asked {
			if rerr == io.EOF {
				return fmt.Errorf("%w: %d of the %d bytes asked for", lantern.ErrUnexpectedResponse, w.got, asked)
			}
			return fmt.Errorf("%w: %w", lantern.ErrTransport, rerr)
		}
		since = r.memory.clock()
	}
	if resp.ContentLength < 0 {
		if n, _ := resp.Body.Read(make([]byte, 1)); n > 0 {
			return fmt.Errorf("%w: more than the bytes asked for", lantern.ErrChunkRefused)
		}
	}
	w.done()
	return nil
}

// checkRange checks an answer to a request for the bytes start to end of a file, before one is read: 206 of exactly
// that range, or 200 when the range is the whole file (RFC 9110 § 14.2), no Content-Encoding, and a Repr-Digest, if
// there is one, that is the document's (ErrChunkRefused otherwise). An origin that sends the whole file for a part of
// it is not read further (L-22.3-3).
func checkRange(resp *http.Response, start, end, size int64, sha string) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", lantern.ErrUnexpectedResponse, fmt.Sprintf(format, args...))
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return bad("a file served with Content-Encoding %q", lantern.Clip(enc, 40))
	}
	switch {
	case resp.StatusCode == http.StatusOK && start == 0 && end == size-1:
	case resp.StatusCode != http.StatusPartialContent:
		return bad("status %d for the bytes %d-%d", resp.StatusCode, start, end)
	default:
		var s, e, total int64
		given := resp.Header.Get("Content-Range")
		if n, _ := fmt.Sscanf(given, "bytes %d-%d/%d", &s, &e, &total); n != 3 || s != start || e != end || total != size {
			return bad("Content-Range %q is not bytes %d-%d/%d", lantern.Clip(given, 60), start, end, size)
		}
	}
	if resp.ContentLength >= 0 && resp.ContentLength != end-start+1 {
		return bad("%d bytes announced for the %d asked for", resp.ContentLength, end-start+1)
	}
	if v := resp.Header.Get("Repr-Digest"); v != "" {
		if got := lantern.DigestSHA256(v); got != "" && got != sha {
			return fmt.Errorf("%w: Repr-Digest %q is not the document's SHA-256", lantern.ErrChunkRefused, lantern.Clip(v, 80))
		}
	}
	return nil
}

// fileReader reads a file by a route, from its first byte.
type fileReader struct {
	r     *route
	index *lantern.ChunkList // nil: checked at its end alone
	next  int                // the chunk of the index to read next
	hash  *lantern.Sha256    // of the bytes kept
	from  map[string]*origin // the origins that gave some of them
	last  string             // the kind of the last one that did

	resumed bool // what is held was taken unchecked, without an index
}

func newFileReader(r *route, index *lantern.ChunkList) *fileReader {
	f := &fileReader{r: r, index: index, hash: lantern.NewSha256(), from: map[string]*origin{}, last: fromServer}
	if index != nil && r.app.Size >= r.c.pace.measureFrom {
		r.measure() // without an index, nothing would tell which of two sources lied
	}
	return f
}

// resume takes the chunks an interrupted call left at part, each checked again: how many bytes of it to keep. Without an
// index they are all taken, worth nothing until the end, which starts again when they were not the file's.
func (f *fileReader) resume(part string) int64 {
	st, err := os.Lstat(part)
	if err != nil || !st.Mode().IsRegular() {
		return 0
	}
	if f.index == nil {
		if st.Size() == 0 || st.Size() > f.r.app.Size {
			return 0
		}
		held, err := hashFile(part, st.Size())
		if err != nil {
			return 0
		}
		f.hash, f.resumed = held, true
		return st.Size()
	}
	in, err := os.Open(part)
	if err != nil {
		return 0
	}
	defer in.Close()
	k := &collector{chunks: f.index.Chunks}
	for len(k.chunks) > 0 {
		n, err := io.ReadFull(in, k.room())
		if err != nil {
			break
		}
		chunk, err := k.took(n)
		if err != nil {
			break
		}
		_, _ = f.hash.Write(chunk)
		f.next++
	}
	return f.hash.Size()
}

// ask is what to ask next, and of which origin: a chunk or 4 MiB of a source that is measured, 64 MiB of a mirror, all
// that is left of the server unless a source may be asked again soon.
func (f *fileReader) ask() (o *origin, start, end int64, k *collector) {
	limit := f.r.c.pace.measure
	if o = f.r.onTrial(); o == nil {
		o, limit = f.r.current(), f.r.c.pace.rng
		if o.server() && !f.r.waiting() {
			limit = f.r.app.Size
		} else if f.r.near != nil {
			limit = f.r.near.longest(o)
		}
	}
	start, k = f.hash.Size(), &collector{}
	if f.index == nil {
		return o, start, min(start+limit, f.r.app.Size) - 1, k
	}
	end = start
	last := f.next
	for ; last < len(f.index.Chunks) && end-start < limit; last++ {
		end += f.index.Chunks[last].Size
	}
	k.chunks = f.index.Chunks[f.next:last]
	return o, start, end - 1, k
}

// read gives keep the file, in order: with an index whole chunks, each checked. Without one, restart says that all that
// was given is to be thrown away, as the whole file was not its document's and its mirrors served it. An error is the
// server's own answer, ctx's, keep's, or ErrIntegrity when the whole file is not its document's and the server alone
// answers for it: its index does not agree with its document (L-22.5-3), or its own bytes do not.
func (f *fileReader) read(ctx context.Context, keep func([]byte) error, restart func() error) error {
	for {
		for f.hash.Size() < f.r.app.Size {
			if err := f.r.wait(ctx); err != nil {
				return err
			}
			if f.r.needsGrant() {
				f.r.renew(ctx)
			}
			o, start, end, k := f.ask()
			err := f.r.pull(ctx, o, start, end, k, func(chunk []byte) error {
				_, _ = f.hash.Write(chunk)
				f.next++
				f.from[o.url], f.last = o, o.kind
				return keep(chunk)
			})
			if err == nil {
				continue
			}
			var kept *keepError
			if errors.As(err, &kept) {
				return kept.err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := f.r.failed(ctx, o, err); err != nil {
				return err
			}
		}
		got := f.hash.Hex()
		if got == f.r.app.SHA256 {
			return nil
		}
		err := fmt.Errorf("%w: SHA-256 %s, the document says %s", lantern.ErrIntegrity, got, f.r.app.SHA256)
		// What was resumed tells nothing: no telling whether it was what an earlier call left, or a source now.
		if f.index != nil || !f.resumed && !f.blame(ctx, err) {
			return err
		}
		f.resumed = false
		f.hash, f.next, f.from = lantern.NewSha256(), 0, map[string]*origin{}
		if err := restart(); err != nil {
			return err
		}
	}
}

// blame leaves the mirrors that gave a file which is not its document's; false when there is none. Of several, no
// telling which one lied: none serves this file again, and none is said to have lied.
func (f *fileReader) blame(ctx context.Context, err error) bool {
	if len(f.from) > 1 {
		err = fmt.Errorf("%w: one of them gave other bytes", lantern.ErrUnexpectedResponse)
	}
	some := false
	for _, o := range f.from {
		if !o.server() {
			some = true
			_ = f.r.failed(ctx, o, err)
		}
	}
	return some
}

// indexOf is an app's chunk index, read and checked (SPEC.md § 22.3, L-22.3-1).
func (c *Client) indexOf(ctx context.Context, app *lantern.App) (*lantern.ChunkList, error) {
	return c.indexWithin(ctx, app, 0)
}

// indexWithin is indexOf, for a server that is waited for no longer than within; 0 for the client's timeout.
func (c *Client) indexWithin(ctx context.Context, app *lantern.App, within time.Duration) (*lantern.ChunkList, error) {
	if app.Chunks == nil {
		return nil, fmt.Errorf("%w: the file has none", lantern.ErrUnusableIndex)
	}
	raw, err := c.chunkIndex(ctx, app.Chunks, within)
	if err != nil {
		return nil, err
	}
	return lantern.ReadChunkIndex(raw, app.Chunks, app.SHA256, app.Size)
}

// awaitedIndex is indexOf, a maintenance waited for as Options.OnMaintenance says.
func (c *Client) awaitedIndex(ctx context.Context, app *lantern.App) (*lantern.ChunkList, error) {
	for {
		index, err := c.indexOf(ctx, app)
		said := inMaintenance(err)
		if said == nil {
			return index, err
		}
		if err := c.waitOver(ctx, app.SHA256, app.Chunks.URL, said); err != nil {
			return nil, err
		}
	}
}

// save reads the file by r and saves it at path, through path+".part": what was checked chunk by chunk stays there for
// the next call when the server fails too, the rest is deleted. It gives the kind of the last origin that served.
func (c *Client) save(ctx context.Context, r *route, path string, progress func(done, total int64)) (string, error) {
	index, err := c.indexOf(ctx, r.app)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		index = nil
	}
	return c.saveBy(ctx, r, index, path, progress)
}

// saveBy is save with the file's index, nil for none.
func (c *Client) saveBy(ctx context.Context, r *route, index *lantern.ChunkList, path string, progress func(done, total int64)) (string, error) {
	part, f := path+".part", newFileReader(r, index)
	kept := f.resume(part)
	out, err := fsx.OpenPart(part, 0o600, kept == 0)
	if err != nil {
		return "", err
	}
	back := func(to int64) error {
		if err := out.Truncate(to); err != nil {
			return err
		}
		_, err := out.Seek(to, io.SeekStart)
		return err
	}
	if err = back(kept); err == nil {
		err = f.read(ctx, func(chunk []byte) error {
			if _, err := out.Write(chunk); err != nil {
				return err
			}
			if progress != nil {
				progress(f.hash.Size(), r.app.Size)
			}
			return nil
		}, func() error { return back(0) })
	}
	if err != nil {
		out.Close()
		if errors.Is(err, lantern.ErrIntegrity) || index == nil && !errors.Is(err, lantern.ErrInMaintenance) && !errors.Is(err, lantern.ErrQueued) {
			os.Remove(part)
		}
		return "", err
	}
	return f.last, fsx.Commit(out, part, path)
}

// ReadChecked gives an app's file a chunk at a time, for an installer that takes it as it comes (SPEC.md § 22.5): read
// where DownloadVia reads it, each chunk held whole and checked by the server's index before it is given (L-22.5-1,
// L-22.5-2); one that fails is taken from the next source (L-22.5-4). The bytes are valid until the next chunk.
//
// The error, given last, is lantern.ErrUnusableIndex, before anything else, for a file without an index: use
// DownloadVia. It is lantern.ErrIntegrity when the whole file is not its document's: undo what was installed, and make
// nothing final before the loop ended without an error (L-22.5-3). The app's min_system is checked first, as Download
// does. For a homebrew package, give an App with the package's File, Size, SHA256 and Chunks.
func (c *Client) ReadChecked(ctx context.Context, app *lantern.App, src Sources) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		if err := c.checkSystem(ctx, app); err != nil {
			yield(nil, err)
			return
		}
		index, err := c.awaitedIndex(ctx, app)
		if err != nil {
			yield(nil, err)
			return
		}
		r := c.routeOf(ctx, app, src)
		defer r.close()
		giveChunks(ctx, r, index, yield)
	}
}

// giveChunks gives yield the file that r reads, each chunk checked by its index, then the error if there is one.
func giveChunks(ctx context.Context, r *route, index *lantern.ChunkList, yield func([]byte, error) bool) {
	stop := errors.New("lantern: the caller stopped")
	err := newFileReader(r, index).read(ctx, func(chunk []byte) error {
		if !yield(chunk, nil) {
			return stop
		}
		return nil
	}, nil) // never restarted: there is an index
	if err != nil && !errors.Is(err, stop) {
		yield(nil, err)
	}
}
