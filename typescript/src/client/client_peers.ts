import { LanternError } from "../base.ts";
import { IntegrityError, PeerRefused, SystemTooOld, UnexpectedResponse, Unsupported } from "../errors.ts";
import type { App, Grant, MinSystem, Package } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import {
  blobUrl,
  GRANT_HEADER,
  type GrantPayload,
  grantKey,
  type Peer,
  type PeerChoice,
  type PeerPin,
  peerOnLan,
  peerState,
  peerWarning,
  usableMirrors,
  verifyGrant,
} from "../peers.ts";
import { checkMinSystem } from "../system.ts";
import type { DownloadOptions, SourceOptions } from "./client_common.ts";
import { ClientEvents } from "./client_events.ts";
import { type DownloadSink, Verifier } from "./download.ts";
import type { Transport, TransportRequest } from "./transport.ts";

/** Grants, mirrors and peers (SPEC.md § 19). */
export abstract class ClientPeers extends ClientEvents {
  // Grants, mirrors and peers (SPEC.md § 19).

  /**
   * A grant for the file whose SHA-256 is `sha256` (SPEC.md § 19.3), checked
   * before it goes to any peer: it names that file and this server's uid, it
   * is not expired, and it verifies by the handshake's `peers.key`. One that
   * does not throws IntegrityError: a peer would refuse it too.
   */
  async grant(sha256: string): Promise<Grant & { payload: GrantPayload }> {
    if (!/^[0-9a-f]{64}$/.test(sha256)) throw new RangeError("sha256 is 64 lower-case hex digits");
    const hello = this.hello ?? (await this.handshake());
    const key = grantKey(hello.peers);
    if (key === undefined) throw new Unsupported("this server gives no grants (no peers.key in its handshake)");
    const doc = await this.send({
      method: "GET",
      path: `/grants/sha256/${sha256}`,
      what: "grant",
      read: models.readGrant,
    });
    const payload = await verifyGrant(doc.grant, { [hello.uid]: key }, this.now());
    if (payload === undefined || payload.sha256 !== sha256 || doc.sha256 !== sha256 || payload.size !== doc.size) {
      throw new IntegrityError(
        `grant for ${sha256.slice(0, 12)}…: it does not verify by peers.key, names another file or server, or expired`,
      );
    }
    return { ...doc, payload };
  }

  /**
   * Whether a peer holds a file (SPEC.md § 19.5): HEAD with its grant; a hint,
   * as any answer of a peer. No credential of the server goes to it (L-19.1-2).
   */
  async peerHolds(peer: Peer, sha256: string, grant: string): Promise<boolean> {
    if (!peerOnLan(peer)) return false; // the grant goes to no public address
    const transport = await this.openPeer(peer); // PeerRefused when its connection is not trusted: no grant went to it
    const request = this.elsewhereRequest("HEAD", blobUrl(peer.url, sha256), { [GRANT_HEADER]: grant });
    try {
      const response = await transport.send(request, { timeout: Math.min(this.timeout, 10) });
      try {
        return response.status === 200;
      } finally {
        await response.cancel();
      }
    } finally {
      await transport.close?.();
    }
  }

  /**
   * A transport to `peer` whose connection is judged before a grant or anything but the TLS handshake goes over
   * it (SPEC.md § 19.6, L-19.6-1): the peer is put in its state (`peerState()`), and a state that asks goes to
   * `askPeer`, which says trust once, pin or refuse. A client with no one to ask refuses (L-19.6-5). PeerRefused
   * when the connection is not trusted; nothing was sent to the peer then.
   */
  protected async openPeer(peer: Peer): Promise<Transport> {
    if (!peer.tls) {
      await this.settlePeer(peer, undefined);
      return this.elsewhere({ verify: false });
    }
    let once: string | undefined; // a certificate trusted once: this transfer's other connections to it need no new question
    const transport = this.elsewhere({
      verify: false,
      decide: async (presented) => {
        if (once === presented) return;
        if ((await this.settlePeer(peer, presented)) === "trust-once") once = presented;
      },
    });
    if (transport.decidesPeers !== true) {
      await transport.close?.();
      throw new PeerRefused(
        "unpinnable",
        `${peer.name}: this transport cannot read the certificate of a peer's HTTPS, so it cannot be trusted (SPEC.md § 19.6)`,
      );
    }
    return transport;
  }

  /** Puts the peer in its state and settles it: what is kept, what is asked, PeerRefused when it is not trusted. */
  protected async settlePeer(peer: Peer, presented: string | undefined): Promise<PeerChoice | "go-on"> {
    // A peer with no uid has no pin to read or keep (L-19.5-6): nothing to serialize, and nothing is kept.
    const uid = peer.uid;
    if (uid === undefined) return this.#settle(peer, presented);
    // One settlement at a time per peer: two first sights of one uid must not both read "no pin" and overwrite each other.
    const before = this.#settling.get(uid) ?? Promise.resolve();
    const mine = before.catch(() => undefined).then(() => this.#settle(peer, presented));
    const tail = mine.catch(() => undefined);
    this.#settling.set(uid, tail);
    try {
      return await mine;
    } finally {
      if (this.#settling.get(uid) === tail) this.#settling.delete(uid);
    }
  }

  readonly #settling = new Map<string, Promise<unknown>>();

  async #settle(peer: Peer, presented: string | undefined): Promise<PeerChoice | "go-on"> {
    let pin: Awaited<ReturnType<typeof this.peerPins.pin>>;
    try {
      // L-19.5-6: a client does not look up a pin for a peer with no uid.
      pin = peer.uid === undefined ? undefined : await this.peerPins.pin(peer.uid);
    } catch (e) {
      throw new PeerRefused("unpinnable", `${peer.name}: its pin cannot be read (${String(e)}), refused`, { cause: e });
    }
    const verdict = peerState({
      pin,
      identified: peer.uid !== undefined,
      tls: peer.tls,
      announced: peer.spki,
      presented,
    });
    if (verdict.state === "known") return "go-on";
    if (verdict.state === "first sight") {
      if (presented !== undefined) await this.#keep(peer, { mode: "tls", spki: presented });
      return "go-on";
    }
    let choice: PeerChoice = "refuse";
    if (this.askPeer !== undefined) {
      try {
        const answer = await this.askPeer({
          peer,
          state: verdict.state,
          warning: peerWarning(verdict.state, peer, { pinned: pin?.mode === "tls" ? pin.spki : undefined, presented }),
          choices: verdict.choices,
          default: "refuse",
          presented,
          announced: peer.spki,
          pinned: pin,
        });
        // Anything else is a refusal, and so is "pin" for a peer with no uid (L-19.6-10): it offers no such choice.
        if (answer === "trust-once" || (answer === "pin" && verdict.choices.includes("pin"))) choice = answer;
      } catch {
        choice = "refuse"; // a question that fails is not an answer
      }
    }
    if (choice === "refuse") {
      throw new PeerRefused(verdict.state, `${peer.name}: its connection is not trusted (${verdict.state}), refused`);
    }
    if (choice === "pin") {
      await this.#keep(peer, presented === undefined ? { mode: "plain" } : { mode: "tls", spki: presented });
    }
    return choice;
  }

  /** Keeps a pin; a store that fails keeps the peer refused (the file comes from the next source). */
  async #keep(peer: Peer, pin: PeerPin): Promise<void> {
    try {
      if (peer.uid === undefined) throw new Error("a peer with no uid has no pin");
      await this.peerPins.save(peer.uid, pin);
    } catch (e) {
      throw new PeerRefused("unpinnable", `${peer.name}: its pin cannot be kept (${String(e)}), refused`, { cause: e });
    }
  }

  /** A request to a mirror or a peer: nothing of the server's, no credential, no signature. */
  protected elsewhereRequest(method: string, url: string, extra: Record<string, string> = {}): TransportRequest {
    const headers = new Headers({ "User-Agent": this.userAgent, Accept: "*/*", "Accept-Encoding": "identity" });
    for (const [k, v] of Object.entries(extra)) headers.set(k, v);
    return { method, url, headers };
  }

  /**
   * A file from a mirror or a peer into `sink`, checked as from the server:
   * more bytes than its size stop the reading (L-19.1-3), and nothing it says
   * decides anything; IntegrityError (and the sink emptied) when it is not the file.
   */
  protected async downloadElsewhere(
    url: string,
    sink: DownloadSink,
    file: { sha256: string; size: number },
    options: {
      verify: boolean;
      peer?: Peer;
      headers?: Record<string, string>;
      progress?: DownloadOptions["progress"];
    },
  ): Promise<void> {
    const verifier = new Verifier(file.sha256, file.size, url);
    await sink.reset();
    const transport = await (options.peer !== undefined
      ? this.openPeer(options.peer)
      : Promise.resolve(this.elsewhere({ verify: options.verify })));
    try {
      const response = await transport.send(this.elsewhereRequest("GET", url, options.headers), {
        timeout: this.timeout,
      });
      try {
        if (response.status !== 200) throw new UnexpectedResponse(`${url}: status ${response.status}`, response.status);
        verifier.start(200, response.headers, 0);
        const hasher = this.hash();
        for await (const chunk of response.body()) {
          verifier.feed(hasher, chunk);
          await sink.append(chunk);
          options.progress?.(hasher.size, file.size);
        }
        verifier.finish(hasher);
      } finally {
        await response.cancel();
      }
    } catch (e) {
      await sink.reset();
      throw e;
    } finally {
      await transport.close?.();
    }
    await sink.commit();
  }

  /**
   * A file of the library (an app's, a package's) into `sink`: from peers
   * holding it (with a grant), then its mirrors, then the server, each checked
   * by the file's size and SHA-256 before anything is kept (SPEC.md § 19.1);
   * a source that fails is passed by, and the server is the last.
   */
  async downloadFile(
    file: {
      file: string;
      sha256: string;
      size: number;
      mirrors?: readonly { url: string }[] | undefined;
      min_system?: MinSystem | undefined;
    },
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> & SourceOptions = {},
  ): Promise<void> {
    await this.checkSystem(file, options);
    const passed: { url: string; error: unknown }[] = [];
    const progress = options.progress !== undefined ? { progress: options.progress } : {};
    if (options.peers !== undefined && options.peers.length > 0) {
      const hello = this.hello ?? (await this.handshake());
      const asked = options.peers.filter((p) => p.servers.includes(hello.uid) && peerOnLan(p)).slice(0, 2);
      if (asked.length > 0) {
        let granted: string | undefined;
        try {
          granted = (await this.grant(file.sha256)).grant;
        } catch (e) {
          // No grant, or one that does not verify (IntegrityError): it goes to no peer; the server serves the file.
          if (!(e instanceof LanternError)) throw e;
          passed.push({ url: this.v1(`/grants/sha256/${file.sha256}`), error: e });
        }
        for (const peer of granted !== undefined ? asked : []) {
          const url = blobUrl(peer.url, file.sha256);
          try {
            await this.downloadElsewhere(url, sink, file, {
              verify: false,
              peer,
              headers: { [GRANT_HEADER]: granted as string },
              ...progress,
            });
            options.onSource?.("peer", url, passed);
            return;
          } catch (e) {
            if (!(e instanceof LanternError)) throw e;
            passed.push({ url, error: e });
          }
        }
      }
    }
    if (options.mirrors) {
      for (const url of usableMirrors(file)) {
        try {
          await this.downloadElsewhere(url, sink, file, { verify: true, ...progress });
          options.onSource?.("mirror", url, passed);
          return;
        } catch (e) {
          if (!(e instanceof LanternError)) throw e;
          passed.push({ url, error: e });
        }
      }
    }
    if (passed.length > 0) await sink.reset();
    const { peers: _p, mirrors: _m, onSource: _o, system: _s, onSystem: _y, ...rest } = options;
    await this.download(file.file, sink, { ...rest, sha256: file.sha256, size: file.size });
    options.onSource?.("server", this.url(file.file), passed);
  }

  /**
   * The system version an app asks for (SPEC.md § 6.1): said before the download when the device is below it
   * (L-6.1-8), and refused only when the version is exact (L-6.1-9). SystemTooOld when it is not downloaded.
   */
  protected async checkSystem(
    file: { min_system?: MinSystem | undefined },
    options: Pick<SourceOptions, "system" | "onSystem">,
  ): Promise<void> {
    const check = checkMinSystem(file, options.system);
    if (check.decision === "ok") return;
    const go = options.onSystem === undefined ? undefined : await options.onSystem(check, file);
    if (go === false || (options.onSystem === undefined && check.decision === "refusable")) {
      throw new SystemTooOld(check.says);
    }
  }

  downloadApp(
    app: App,
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> & SourceOptions = {},
  ): Promise<void> {
    return this.downloadFile(app, sink, options);
  }

  /** A homebrew package, checked against its sha256 (SPEC.md § 8.2). */
  downloadPackage(
    p: Package,
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> & SourceOptions = {},
  ): Promise<void> {
    return this.downloadFile(p, sink, options);
  }
}
