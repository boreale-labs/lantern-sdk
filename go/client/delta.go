// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/fsx"
)

// DeltaReport says what a differential download saved (SPEC.md § 22.3).
type DeltaReport struct {
	Reused int64 // bytes taken from the seeds
	Read   int64 // bytes read, in Ranges ranges
	Ranges int
	Size   int64 // the file's size
}

// chunkIndex reads the index an app or package names (SPEC.md § 22.1): its bytes, which
// lantern.ReadChunkIndex then checks.
func (c *Client) chunkIndex(ctx context.Context, ref *lantern.ChunksRef, within time.Duration) ([]byte, error) {
	target, err := c.onOrigin(ref.URL, "a chunk index")
	if err != nil {
		return nil, err
	}
	resp, err := c.send(ctx, &call{method: http.MethodGet, rawURL: target, file: true, what: "chunk index", within: within}, lantern.ChunkIndexLimit)
	if err != nil {
		return nil, err
	}
	if err := c.expect(resp, "chunk index", http.StatusOK); err != nil {
		return nil, err
	}
	return resp.body, nil
}

// readRange asks the route for the bytes start to end of the file, inclusive, which are those of chunks, and gives
// exactly those: each chunk is checked by its SHA-256 as it comes, and an origin that fails, or sends another range or
// more bytes, is left for the next one (L-22.3-3), which is asked for the rest alone. The error is the server's.
func (r *route) readRange(ctx context.Context, chunks []lantern.ChunkEntry, start, end int64) ([]byte, error) {
	data := make([]byte, 0, end-start+1)
	for done := 0; done < len(chunks); {
		if err := r.wait(ctx); err != nil {
			return nil, err
		}
		if r.needsGrant() {
			r.renew(ctx)
		}
		o := r.current()
		err := r.pull(ctx, o, start+int64(len(data)), end, &collector{chunks: chunks[done:]}, func(chunk []byte) error {
			data = append(data, chunk...)
			done++
			return nil
		})
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err := r.failed(ctx, o, err); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// chunksWithin are the chunks of the plan to read between start and end of the file.
func chunksWithin(plan []lantern.PlanEntry, start, end int64) []lantern.ChunkEntry {
	var out []lantern.ChunkEntry
	for _, p := range plan {
		if p.Offset >= start && p.Offset <= end {
			out = append(out, lantern.ChunkEntry{Size: p.Length, SHA256: p.SHA256})
		}
	}
	return out
}

// DownloadWithSeeds saves an app's file at path as Download does, taking from seeds, the bytes
// the caller holds of older versions, each chunk of the app's index (SPEC.md § 22.3) it finds
// there, and reading the others as ranges of the file. Each chunk, and then the file, is checked
// before it is renamed to path.
//
// It reads the whole file instead (L-22.3-4), and gives a nil report, when it cannot use an index:
// the app has none, the server withdrew the family, the index is not usable, no chunk was found in
// the seeds, or a range or a chunk failed. Nothing of a failed attempt stays.
//
// A maintenance of the server (SPEC.md § 4.4) is none of these: it is waited for as Options.OnMaintenance says; without
// it the error is lantern.ErrInMaintenance, and what was put together stays at path+".part", which counts as one more
// seed of the next call. This device's turn (§ 25) is waited for as Options.OnQueue says, the same.
func (c *Client) DownloadWithSeeds(ctx context.Context, app *lantern.App, path string, seeds [][]byte, progress func(done, total int64)) (*DeltaReport, error) {
	return c.DownloadWithSeedsVia(ctx, app, path, seeds, Sources{}, progress)
}

// DownloadWithSeedsVia is DownloadWithSeeds reading the ranges the seeds lack where DownloadVia
// reads a file (SPEC.md § 22.3, § 19): the mirrors the server names in the file's grant, src's peers,
// then its mirrors, and last the server. A source that fails a range, or whose range is not the one
// asked for, is left for this file, and each chunk is checked by its SHA-256 wherever it came from.
// Only the server gets the client's credentials; a mirror gets none, a peer or a named mirror the
// grant alone. The whole file, when it must be read, comes from the same places.
func (c *Client) DownloadWithSeedsVia(ctx context.Context, app *lantern.App, path string, seeds [][]byte, src Sources, progress func(done, total int64)) (*DeltaReport, error) {
	return c.deltaDownload(ctx, app, path, seeds, src, progress)
}

// DownloadPackageWithSeeds is DownloadWithSeeds for a homebrew package, with the checks of
// DownloadPackage before a byte is written.
func (c *Client) DownloadPackageWithSeeds(ctx context.Context, entry *lantern.Homebrew, pkg lantern.Package, path string, seeds [][]byte, progress func(done, total int64)) (*lantern.InstallPlan, *DeltaReport, error) {
	return c.DownloadPackageWithSeedsVia(ctx, entry, pkg, path, seeds, Sources{}, progress)
}

// DownloadPackageWithSeedsVia is DownloadPackageWithSeeds reading ranges as DownloadWithSeedsVia
// does.
func (c *Client) DownloadPackageWithSeedsVia(ctx context.Context, entry *lantern.Homebrew, pkg lantern.Package, path string, seeds [][]byte, src Sources, progress func(done, total int64)) (*lantern.InstallPlan, *DeltaReport, error) {
	plan, err := planOf(entry, pkg)
	if err != nil {
		return nil, nil, err
	}
	report, err := c.deltaDownload(ctx, packageFile(pkg), path, seeds, src, progress)
	if err != nil {
		return nil, nil, err
	}
	return plan, report, nil
}

// leftoverLimit is the most that an interrupted call left which is read again as a seed, held in memory as they are.
const leftoverLimit = 256 << 20

// leftover is what an interrupted call left at part of a file of size bytes: its chunks are checked as any seed's.
func leftover(part string, size int64) []byte {
	st, err := os.Lstat(part)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > min(size, leftoverLimit) {
		return nil
	}
	data, err := os.ReadFile(part)
	if err != nil {
		return nil
	}
	return data
}

func (c *Client) deltaDownload(ctx context.Context, app *lantern.App, path string, seeds [][]byte, src Sources, progress func(done, total int64)) (*DeltaReport, error) {
	if err := c.checkSystem(ctx, app); err != nil { // before anything is read
		return nil, err
	}
	whole := func() (*DeltaReport, error) {
		_, err := c.downloadVia(ctx, app, path, src, progress)
		return nil, err
	}
	if app.Chunks == nil || len(seeds) == 0 {
		return whole()
	}
	if h := c.Hello(); h != nil && h.Features["deltas"] == 0 {
		if _, there := h.Features["deltas"]; there {
			return whole()
		}
	}
	index, err := c.awaitedIndex(ctx, app)
	if err != nil {
		if errors.Is(err, lantern.ErrInMaintenance) {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return whole()
	}
	if left := leftover(path+".part", app.Size); left != nil {
		seeds = append(slices.Clone(seeds), left)
	}
	plan, err := lantern.DeltaPlan(index, seeds)
	if err != nil {
		return whole()
	}
	var reused int64
	for _, p := range plan {
		if p.FromSeed() {
			reused += p.Length
		}
	}
	if reused == 0 {
		return whole() // nothing found in the seeds: the file whole
	}
	if _, err := c.onOrigin(app.File, "an app's file"); err != nil {
		return nil, err
	}

	r := c.routeOf(ctx, app, src)
	defer r.close()
	part := path + ".part"
	out, err := fsx.OpenPart(part, 0o600, true)
	if err != nil {
		return nil, err
	}
	report := &DeltaReport{Reused: reused, Size: app.Size}
	var done int64
	err = lantern.Assemble(index, seeds, plan,
		func(start, end int64) ([]byte, error) {
			data, err := r.readRange(ctx, chunksWithin(plan, start, end), start, end)
			if err == nil {
				report.Ranges++
				report.Read += int64(len(data))
			}
			return data, err
		},
		func(piece []byte) error {
			if _, err := out.Write(piece); err != nil {
				return err
			}
			done += int64(len(piece))
			if progress != nil {
				progress(done, app.Size)
			}
			return nil
		}, app.SHA256, app.Size)
	if err == nil {
		err = out.Sync()
	}
	if err != nil {
		out.Close()
	}
	if errors.Is(err, lantern.ErrInMaintenance) || errors.Is(err, lantern.ErrQueued) {
		return nil, err // what is there is a seed of the next call
	}
	if err != nil {
		os.Remove(part)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if asksForLater(err) != nil {
			return nil, err // of the server, longer than the client waits: it would say so of the whole file too
		}
		var perr *lantern.ProblemError
		if errors.Is(err, lantern.ErrChunkRefused) || errors.Is(err, lantern.ErrTransport) || errors.Is(err, lantern.ErrUnexpectedResponse) || errors.As(err, &perr) {
			return whole() // a source or a chunk failed: the file whole (L-22.3-4)
		}
		return nil, err
	}
	if err := fsx.Commit(out, part, path); err != nil {
		return nil, err
	}
	return report, nil
}
