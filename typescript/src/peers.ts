/**
 * Mirrors, grants and peers (SPEC.md § 19): what a client checks of a mirror's
 * address, what a grant says and whether it verifies, and the addresses a
 * peer is reached at. A file comes from a mirror or a peer only by its hash:
 * whatever they serve is checked by its size and SHA-256 before anything is
 * kept (L-19.1-1), and they get no credential of the server (L-19.1-2).
 */

import { isObject } from "./base.ts";
import { fromBase64, fromBase64Url, fromUtf8, toBase64Url, utf8 } from "./bytes.ts";
import * as ed25519 from "./ed25519.ts";
import { isLoopback, urlHost } from "./http.ts";
import { short } from "./spki.ts";
import { SHA256_HEX } from "./vocabulary.ts";

/** A grant's purpose (SPEC.md § 19.3). */
export const GRANT_PURPOSE = "lantern-grant-1";
/** A grant's longest text (SPEC.md § 13), and its longest life (§ 19.3). */
export const GRANT_LIMIT = 1024;
export const GRANT_LIFETIME_LIMIT = 900;
/** A file's mirrors at most (SPEC.md § 19.2, § 13). */
export const MIRRORS_LIMIT = 8;
/** The header a peer reads a grant from (SPEC.md § 19.4). */
export const GRANT_HEADER = "Lantern-Grant";

/** What a grant says (SPEC.md § 19.3). */
export interface GrantPayload {
  exp: number;
  purpose: string;
  sha256: string;
  size: number;
  uid: string;
}

/** A grant's payload: these keys in this order, no space (SPEC.md § 19.3). */
export function grantPayload(uid: string, sha256: string, size: number, exp: number): Uint8Array {
  if (!SHA256_HEX.test(sha256)) throw new RangeError("sha256 is 64 lower-case hex digits");
  if (!Number.isSafeInteger(size) || size < 0 || !Number.isSafeInteger(exp)) throw new RangeError("size and exp");
  return utf8(
    `{"exp":${exp},"purpose":"${GRANT_PURPOSE}","sha256":"${sha256}","size":${size},"uid":${JSON.stringify(uid)}}`,
  );
}

/** A grant signed by the server's grant key (its private CryptoKey): `<payload>.<signature>`, base64url. */
export async function signGrant(
  key: CryptoKey,
  uid: string,
  sha256: string,
  size: number,
  exp: number,
): Promise<string> {
  const payload = grantPayload(uid, sha256, size, exp);
  return `${toBase64Url(payload)}.${toBase64Url(await ed25519.sign(key, payload))}`;
}

/** A grant's payload as it reads, unverified; undefined when it is not of a grant's form. */
export function grantContents(grant: string): GrantPayload | undefined {
  if (typeof grant !== "string" || grant.length > GRANT_LIMIT) return undefined;
  const m = /^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{86})$/.exec(grant);
  if (m === null) return undefined;
  const payload = fromBase64Url(m[1] as string);
  if (payload === undefined) return undefined;
  let doc: unknown;
  try {
    doc = JSON.parse(fromUtf8(payload));
  } catch {
    return undefined;
  }
  if (!isObject(doc)) return undefined;
  const { exp, purpose, sha256, size, uid } = doc;
  if (purpose !== GRANT_PURPOSE || typeof uid !== "string" || typeof sha256 !== "string") return undefined;
  if (!Number.isSafeInteger(exp) || !Number.isSafeInteger(size) || !SHA256_HEX.test(sha256)) return undefined;
  const out: GrantPayload = { exp: exp as number, purpose, sha256, size: size as number, uid };
  // Only the canonical bytes are a grant: another spelling of the same object is not.
  const canonical = grantPayload(uid, sha256, out.size, out.exp);
  if (fromUtf8(canonical) !== fromUtf8(payload)) return undefined;
  return out;
}

/**
 * The payload of a grant that verifies (SPEC.md § 19.4): signed by the grant
 * key of the server whose `uid` it names, among `keys` ({uid: the 32 bytes of
 * its `peers.key`, or their base64}), and not expired at `now` (Unix seconds).
 * Undefined otherwise. Ed25519's strict checks come before WebCrypto.
 */
export async function verifyGrant(
  grant: string,
  keys: Readonly<Record<string, Uint8Array | string>>,
  now: number = Date.now() / 1000,
): Promise<GrantPayload | undefined> {
  const doc = grantContents(grant);
  if (doc === undefined) return undefined;
  const given = Object.hasOwn(keys, doc.uid) ? keys[doc.uid] : undefined;
  const key = typeof given === "string" ? fromBase64(given) : given;
  if (key === undefined || key.length !== 32 || doc.exp < now) return undefined;
  const [payload = "", signature = ""] = grant.split(".");
  const sig = fromBase64Url(signature);
  const bytes = fromBase64Url(payload);
  if (sig === undefined || bytes === undefined) return undefined;
  return (await ed25519.verify(key, bytes, sig)) ? doc : undefined;
}

function ipv4(host: string): number[] | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (m === null) return undefined;
  const parts = m.slice(1).map(Number);
  return parts.every((p) => p <= 255) ? parts : undefined;
}

/**
 * Whether `host` (an address, IPv6 in brackets or not) is of a private
 * network: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7 or fe80::/10
 * (SPEC.md § 19.2). A name is not: what it resolves to is not known here.
 */
export function isPrivateAddress(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  const v4 = ipv4(h) ?? ipv4(/^::ffff:(.*)$/.exec(h)?.[1] ?? "");
  if (v4 !== undefined) {
    const [a = 0, b = 0] = v4;
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  if (!h.includes(":") || !/^[0-9a-z:.%]+$/.test(h)) return false;
  const first = h.split(":")[0] ?? "";
  if (first === "") return false;
  const word = Number.parseInt(first, 16);
  if (Number.isNaN(word) || first.length > 4) return false;
  return (word & 0xfe00) === 0xfc00 || (word & 0xffc0) === 0xfe80;
}

/**
 * Whether plain HTTP may go to `host`: a private network's (§ 19.2), or loopback (§ 2, for testing); never an
 * address of a link between two devices (§ 19.8), where plain HTTP is not spoken.
 */
export function plainHttpToPeer(host: string): boolean {
  return isPrivateAddress(host) || isLoopback(host);
}

/** Where a peer's address stands (`peerAddress()`). */
export type PeerAddress = "loopback" | "private" | "link" | "elsewhere";

/** Whether `h` (lower case, no bracket, no zone) reads as an IPv6 address. */
function ipv6(h: string): boolean {
  const halves = h.split("::");
  if (halves.length > 2) return false;
  const words = halves.flatMap((half) => (half === "" ? [] : half.split(":")));
  const last = words.at(-1) ?? "";
  const dotted = last.includes(".");
  if (dotted && ipv4(last) === undefined) return false;
  const hex = dotted ? words.slice(0, -1) : words;
  if (!hex.every((w) => /^[0-9a-f]{1,4}$/.test(w))) return false;
  const count = hex.length + (dotted ? 2 : 0);
  return halves.length === 2 ? count <= 7 : count === 8;
}

/**
 * Where a peer's address stands (SPEC.md § 19.2, § 19.8): "loopback", "private" (a private network of § 19.2),
 * "link" (a link between two devices, 169.254.0.0/16) or "elsewhere"; undefined for what is no address: a name,
 * which a resolver could point anywhere. Test vectors: `vectors/peer-links.json`.
 */
export function peerAddress(host: string): PeerAddress | undefined {
  const h = (host.replace(/^\[|\]$/g, "").split("%")[0] ?? "").toLowerCase();
  // A socket bound to "::" shows an IPv4 client as ::ffff:a.b.c.d.
  const v4 = ipv4(h) ?? ipv4(/^::ffff:(.*)$/.exec(h)?.[1] ?? "");
  if (v4 === undefined && !ipv6(h)) return undefined;
  if (isLoopback(h)) return "loopback";
  if (isPrivateAddress(h)) return "private";
  return v4 !== undefined && v4[0] === 169 && v4[1] === 254 ? "link" : "elsewhere";
}

/** An address of a link between two devices (SPEC.md § 19.8, 169.254.0.0/16): HTTPS alone. */
export function isLinkAddress(host: string): boolean {
  return peerAddress(host) === "link";
}

/**
 * What a client does of a peer at `address` before § 19.6's states (SPEC.md § 19.8): "refuse", with no question to
 * its user and no pin used or kept, one that answers plain HTTP on a link between two devices (L-19.8-2); "states"
 * otherwise, § 19.6 and § 27.5 as they are.
 */
export function peerOverLink(address: string, tls: boolean): "refuse" | "states" {
  return isLinkAddress(address) && !tls ? "refuse" : "states";
}

/**
 * Whether a peer at `address` is one of this device's networks to a client: a private network, or, when its user
 * opened or joined a link between two devices (`link`, off unless the app says so: L-19.8-3), an address of that
 * link over HTTPS (L-19.8-1, L-19.8-2).
 */
export function nearPeer(address: string, tls: boolean, link = false): boolean {
  return plainHttpToPeer(address) || (link && tls && isLinkAddress(address));
}

/**
 * The peers a client asks for a file of the server `uid` (every server's when it is undefined), at most 2
 * (L-19.5-2). A peer is on the LAN (§ 19.5): one at a public address an advertisement names is not asked, nor even
 * connected to. `link`: the user opened or joined a link between two devices (§ 19.8), whose peers are then asked
 * too, over HTTPS alone (L-19.8-2).
 */
export function peersToAsk<P extends Pick<Peer, "address" | "tls" | "servers">>(
  uid: string | undefined,
  peers: readonly P[],
  link = false,
): P[] {
  return peers
    .filter((p) => (uid === undefined || p.servers.includes(uid)) && nearPeer(p.address, p.tls, link))
    .slice(0, 2);
}

/**
 * Whether a client may read a mirror at `url` (SPEC.md § 19.2, L-19.2-1):
 * absolute, `https`, or `http` at an address of a private network (or
 * loopback, as § 2 allows for testing); no credentials, no fragment.
 */
export function mirrorAllowed(url: string): boolean {
  if (typeof url !== "string" || url.length > 4096) return false;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.username || u.password || u.hash) return false;
  if (u.protocol === "https:") return u.hostname !== "";
  return u.protocol === "http:" && plainHttpToPeer(u.hostname);
}

/** The mirrors of a file a client may read, at most 8 (SPEC.md § 19.2); the others are passed by. */
export function usableMirrors(file: { mirrors?: readonly { url: string }[] | undefined }): string[] {
  return (file.mirrors ?? [])
    .slice(0, MIRRORS_LIMIT)
    .map((m) => m.url)
    .filter(mirrorAllowed);
}

/** A peer found on the LAN (SPEC.md § 19.5): where it serves, and whose grants it takes. */
export interface Peer {
  address: string;
  port: number;
  base: string;
  tls: boolean;
  /**
   * The peer's own uid (SPEC.md § 19.5, L-19.5-4 to 6): from its reply or the `uid=` of its DNS-SD record, never from
   * the instance name, `name` or the address. Absent when the peer cannot be identified (an older peer, a `uid` that
   * is not a UUID, or two that disagree): it has no pin, and only "trust once" or "refuse" (L-19.6-10).
   */
  uid?: string | undefined;
  name: string;
  slots: number;
  servers: string[];
  /**
   * The fingerprint (SHA-256 of the DER SubjectPublicKeyInfo, lower-case hex) its reply or advertisement announces
   * for its certificate (SPEC.md § 19.5); absent from a peer that speaks plain HTTP, and from an older one.
   */
  spki?: string | undefined;
  /** `<scheme>://<address>:<port><base>`: where its route is. */
  url: string;
}

/** Whether `uid` is a UUID in lower case, the form of a peer's `uid` (SPEC.md § 4.2, § 19.5). */
export function isUuid(uid: string): boolean {
  return UUID.test(uid);
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * The `uid` of a peer found by DNS-SD (SPEC.md § 19.5, L-19.5-5, L-19.5-6): the TXT key `uid`, or when the record
 * has none the `uid` of a reply from the peer's address (`reply`, when the client asked it); undefined when the peer
 * cannot be identified: a record whose `uid` is not a UUID, a record and a reply that disagree, or no `uid` at all.
 * The instance name is a label, and is no argument here. Test vectors: `vectors/peer-pinning.json`, `identity`.
 */
export function peerIdentity(txt: string | undefined, reply?: string | undefined): string | undefined {
  if (txt === undefined) return reply !== undefined && UUID.test(reply) ? reply : undefined;
  if (!UUID.test(txt)) return undefined;
  return reply === undefined || reply === txt ? txt : undefined;
}

/** A peer's announced `spki`, when it is a SHA-256 in lower-case hex; anything else is no announcement (SPEC.md § 19.5, L-19.5-3). */
export function announcedSpki(value: unknown, tls: boolean): string | undefined {
  return tls && typeof value === "string" && SHA256_HEX.test(value) ? value : undefined;
}

/** `{ spki }` when there is an announcement, nothing otherwise: a peer without one has no such key. */
export function spkiField(spki: string | undefined): { spki?: string } {
  return spki === undefined ? {} : { spki };
}

/** What a client keeps for a peer its user let it use (SPEC.md § 19.6): its certificate's fingerprint, or plain HTTP. */
export type PeerPin = { mode: "tls"; spki: string } | { mode: "plain" };

/** The state a peer's connection is in (SPEC.md § 19.6). */
export type PeerState = "known" | "first sight" | "unpinnable" | "changed" | "downgraded" | "unprotected";

/** What a user chooses in a state that asks (L-19.6-4): `refuse` is the default. */
export type PeerChoice = "trust-once" | "pin" | "refuse";

/** The choices a state that asks offers, in order. */
export const PEER_CHOICES: readonly PeerChoice[] = ["trust-once", "pin", "refuse"];

/** The choices for a peer with no `uid`, which has no pin to keep (L-19.6-10). */
export const PEER_CHOICES_UNIDENTIFIED: readonly PeerChoice[] = ["trust-once", "refuse"];

/** The state of a peer, and whether it asks (SPEC.md § 19.6: the vectors `peer-pinning.json`). */
export interface PeerVerdict {
  state: PeerState;
  asks: boolean;
  choices: readonly PeerChoice[];
  default: PeerChoice | null;
}

/**
 * Puts a peer in its state (SPEC.md § 19.6). `pin` is what the client keeps for the peer's `uid`; `tls` whether the
 * peer speaks HTTPS; `announced` the `spki` of its reply or advertisement; `presented` the fingerprint of the
 * certificate of the connection the client will use (SPEC.md § 5.3), which it ignores dates, names and chain of.
 */
export function peerState(input: {
  pin?: PeerPin | null | undefined;
  /** False for a peer with no `uid` (SPEC.md § 19.5): it has no pin, whatever `pin` says, and its choices are two. */
  identified?: boolean | undefined;
  tls: boolean;
  announced?: string | null | undefined;
  presented?: string | null | undefined;
}): PeerVerdict {
  const pin = input.pin ?? undefined;
  const announced = input.announced?.toLowerCase();
  const presented = input.presented?.toLowerCase();
  const identified = input.identified !== false;
  const said = (state: PeerState, asks: boolean): PeerVerdict => ({
    state,
    asks,
    choices: asks ? (identified ? PEER_CHOICES : PEER_CHOICES_UNIDENTIFIED) : [],
    default: asks ? "refuse" : null,
  });
  if (!identified) return said(input.tls ? "unpinnable" : "unprotected", true); // no uid: nothing to pin (L-19.6-10)
  if (!input.tls) {
    if (pin?.mode === "tls") return said("downgraded", true);
    return pin?.mode === "plain" ? said("known", false) : said("unprotected", true);
  }
  if (pin?.mode === "tls") {
    const pinned = pin.spki.toLowerCase();
    const same = presented === pinned && (announced === undefined || announced === pinned);
    return same ? said("known", false) : said("changed", true);
  }
  const first = announced !== undefined && presented === announced;
  return first ? said("first sight", false) : said("unpinnable", true);
}

/** What a client shows its user in a state that asks (L-19.6-3): what is wrong, in words. */
export function peerWarning(
  state: PeerState,
  peer: { name: string },
  seen: { pinned?: string | undefined; presented?: string | undefined } = {},
): string {
  const name = peer.name === "" ? "this peer" : peer.name;
  const form = (f: string | undefined): string => (f === undefined ? "none" : short(f));
  switch (state) {
    case "unpinnable":
      return `${name} shows no fingerprint for its certificate, or a certificate that is not the one it announces (it shows ${form(seen.presented)}): nothing says it is the peer it claims to be.`;
    case "changed":
      return `The certificate of ${name} changed since it was last used: it was ${form(seen.pinned)}, it is now ${form(seen.presented)}. A renewed key looks like this, and so does an impostor.`;
    case "downgraded":
      return `${name} was used with an encrypted connection (${form(seen.pinned)}) and now answers plain HTTP: its grant and the file would cross the network in the clear.`;
    case "unprotected":
      return `${name} does not encrypt: its grant and the file cross the network in the clear, to anyone who listens.`;
    default:
      return "";
  }
}

/**
 * Whether a grant may go to `peer`: a peer is on the LAN (SPEC.md § 19.5), so not at a name or a public
 * address an advertisement names, `tls=1` or not; nor on a link between two devices (§ 19.8), which `nearPeer()`
 * lets in once its user opened one.
 */
export function peerOnLan(peer: { address: string }): boolean {
  return plainHttpToPeer(peer.address);
}

/** A peer's base URL: plain HTTP only at an address of a private network (L-19.4-6). */
export function peerUrl(address: string, port: number, base: string, tls: boolean): string {
  if (!tls && !plainHttpToPeer(address)) {
    throw new RangeError(`${address}: a grant goes over plain HTTP only to a private network (SPEC.md § 19.4)`);
  }
  return `${tls ? "https" : "http"}://${urlHost(address)}:${port}${base.replace(/\/+$/, "")}`;
}

/** The address of a file on a peer: `<peer base>/v1/blobs/sha256/<hex>`. */
export function blobUrl(peer: string, sha256: string): string {
  if (!SHA256_HEX.test(sha256)) throw new RangeError("sha256 is 64 lower-case hex digits");
  return `${peer.replace(/\/+$/, "")}/v1/blobs/sha256/${sha256}`;
}

/** The 32 bytes of a handshake's `peers.key`, or undefined when it is not one. */
export function grantKey(peers: { key?: string } | undefined): Uint8Array | undefined {
  const key = peers?.key !== undefined ? fromBase64(peers.key) : undefined;
  return key !== undefined && key.length === 32 ? key : undefined;
}
