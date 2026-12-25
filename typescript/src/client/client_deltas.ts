import type { ChunkList } from "../chunks.ts";
import type { App, ChunksRef, MinSystem, Package } from "../generated/models.ts";
import type { DeltaOptions, RangeReader } from "./client_common.ts";
import { ClientSources } from "./client_sources.ts";
import { type DeltaReport, deltaDownload } from "./delta.ts";
import type { DownloadSink } from "./download.ts";
import { isLater } from "./later.ts";

/** Differential updates (SPEC.md § 22). */
export abstract class ClientDeltas extends ClientSources {
  // Differential updates (SPEC.md § 22).

  /**
   * A file of the library into `sink` with the bytes the caller holds (its `seeds`: an older version, say), and
   * only the rest read (SPEC.md § 22.3): the file's chunk index is read and checked, each chunk of it found in a
   * seed is taken from there, the others are read as ranges where downloadFile() reads a file, each checked by its
   * SHA-256 as it comes (a source that fails is left for the next one, which is asked for the rest alone), then the whole file by its own, before it is committed. Nothing more than the file's size is
   * written nor more than each range asked for read. On any failure (no index, an index or a chunk that does not
   * check, a source that cannot give ranges) or when no chunk is found in the seeds, the file is read whole by
   * downloadFile(), as without the family (L-22.3-4), unless the server asks to come back later than the client waits,
   * or `onPace` stopped it, or a maintenance stops it (InMaintenance, as in downloadFile(); what is there is taken
   * again by the next call), or the app does not wait for its turn (Queued, the same): that error is thrown. `onDelta`
   * is told what a delta download saved.
   *
   * What the sink holds of a download cut before (a `FileSink`'s `.part`, or the `.seed` of a resume cut in turn)
   * counts as one more seed: the chunks already there are taken from it, not read again, each still checked by
   * its SHA-256, so a stale or foreign part is harmless; it lets a retry with no `seeds` resume (the report's
   * `resumed` says how much).
   */
  async downloadWithSeeds(
    file: {
      file: string;
      sha256: string;
      size: number;
      chunks?: ChunksRef | undefined;
      mirrors?: readonly { url: string }[] | undefined;
      min_system?: MinSystem | undefined;
    },
    sink: DownloadSink,
    seeds: readonly Uint8Array[],
    options: DeltaOptions = {},
  ): Promise<void> {
    await this.checkSystem(file, options); // before anything is read; downloadFile() below need not ask again
    const { onDelta, system: _s, onSystem: _y, ...rest } = options;
    if (file.chunks !== undefined) {
      let reader: RangeReader | undefined;
      let index: ChunkList | undefined;
      let report: DeltaReport | undefined;
      let ended: { error: unknown } | undefined; // reading the whole file would do no better
      try {
        report = await deltaDownload({
          file,
          seeds,
          sink,
          hash: this.hash,
          progress: options.progress,
          readIndex: async (ref) => {
            const hello = this.hello ?? (await this.handshake());
            if (hello.features["deltas"] === 0) return undefined; // the server withdrew the family
            const read = await this._awaitedIndex({ ...file, chunks: ref });
            index = read?.index;
            return read?.raw;
          },
          readRange: async (start, end) => {
            reader ??= await this.rangeReader(file, index as ChunkList, rest);
            try {
              return await reader.read(start, end);
            } catch (error) {
              if (this.stopped(error) || isLater(error)) ended = { error };
              throw error;
            }
          },
        });
      } finally {
        await reader?.close();
      }
      if (ended !== undefined) throw ended.error;
      if (report !== undefined) {
        onDelta?.(report);
        return;
      }
      // With seeds of the caller's the file is read from the start, as before; without, what a cut download left
      // in the sink (untouched by the delta) is resumed by downloadFile() as it would be without this family.
      if (seeds.length > 0) await sink.reset();
    }
    await this.downloadFile(file, sink, rest);
  }

  /** An app's file with the bytes the caller holds (see downloadWithSeeds()). */
  downloadAppWithSeeds(app: App, sink: DownloadSink, seeds: readonly Uint8Array[], options: DeltaOptions = {}) {
    return this.downloadWithSeeds(app, sink, seeds, options);
  }

  /** A homebrew package's file with the bytes the caller holds (see downloadWithSeeds()). */
  downloadPackageWithSeeds(p: Package, sink: DownloadSink, seeds: readonly Uint8Array[], options: DeltaOptions = {}) {
    return this.downloadWithSeeds(p, sink, seeds, options);
  }
}
