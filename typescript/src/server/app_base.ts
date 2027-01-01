import { createHash } from "node:crypto";
import { type RequirableService, SERVICES_REQUIRABLE } from "../asks.ts";
import { SCHEMA } from "../base.ts";
import { toBase64 } from "../bytes.ts";
import * as ed25519 from "../ed25519.ts";
import type { App, Homebrew, Maintenance as MaintenanceDocument, Rating, Section } from "../generated/models.ts";
import { packagesOf } from "../homebrew.ts";
import { canWait, QUEUE_HEADER } from "../line.ts";
import * as ratings from "../ratings.ts";
import * as sig from "../signatures.ts";
import { short } from "../spki.ts";
import { RANKINGS } from "../telemetry.ts";
import { APP_BACKUP_PARTS, type AppBackupParts, FAMILIES } from "../vocabulary.ts";
import { inLanguage, type LocalText, languageOf, type ServerAbout } from "./about.ts";
import { type Accounts, type Device, isFrozen, parseTime, utc } from "./accounts.ts";
import {
  ACTIVITY_DAYS,
  ACTIVITY_DAYS_LIMIT,
  type ActivityStore,
  MemoryActivityStore,
  type NewActivity,
  newActivityId,
  type StoredActivity,
} from "./activity.ts";
import {
  APP_BACKUPS_MODES,
  type AppBackupLimits,
  type AppBackupStore,
  type AppBackupsMode,
  appBackupLimits,
  MemoryAppBackupStore,
} from "./app_backups.ts";
import {
  ACCOUNT_FAMILIES,
  CHEAT_BODY,
  CORS_EXPOSED,
  CORS_HEADERS,
  CORS_MAX_AGE,
  CORS_METHODS,
  checkContentDigest,
  GROUP_BODY,
  type Handler,
  type LanternAppOptions,
  ORIGIN,
  ROUTES,
  type Route,
  SCOPE_OF,
  SERVICE_LEVELS,
  type ServiceLevel,
  type ServiceLevels,
  type Streams,
  suspensionDoc,
  trimSlashes,
} from "./app_common.ts";
import { checkDeprecated, type Deprecated, markDeprecated } from "./deprecation.ts";
import { type Audience, EVENT_SCOPES, EventHub, type HubEvent, type LibraryChange, sseEvent } from "./events.ts";
import { type GroupStore, MemoryGroupStore } from "./groups.ts";
import {
  BODY_LIMIT,
  badRequest,
  checkUid,
  emptyResponse,
  HSTS,
  HttpProblem,
  htmlResponse,
  jsonResponse,
  methodNotAllowed,
  notFound,
  platformOf,
  problemResponse,
  ServerRequest,
  type ServerResponse,
  type StreamBody,
  unauthorized,
} from "./http.ts";
import type { Account, Authenticate, Library } from "./library.ts";
import { type FileLine, type LineCaller, type LineFile, queuedProblem } from "./line.ts";
import { Maintenance } from "./maintenance.ts";
import { type MessageParts, partsLimits, partsOffered } from "./message_parts.ts";
import {
  MemoryMessageStore,
  type MessageLimits,
  type MessageStore,
  messageLimits,
  type StoredMessage,
} from "./messages.ts";
import { MemoryOfflineStore, type MirrorNamer, OfflineSettings, Permits } from "./offline.ts";
import type { Pacer } from "./pace.ts";
import { Cursors, pageSize, Sealer, SinceTokens, type SortKey } from "./paging.ts";
import { approvalPage, Limiter, limiterKey, PairingDesk, slowDown } from "./pairing.ts";
import {
  FEWEST_APPS,
  type GameDownload,
  gameKey,
  MOST_APPS,
  type NamedGame,
  RANKING_TITLES,
  type Rankings,
} from "./rankings.ts";
import { MemoryRequestStore, type RequestStore } from "./requests.ts";
import { MemorySaveStore, type SaveStore } from "./saves.ts";
import type { SourceNamer } from "./sources.ts";
import { MemorySyncStore, type SyncStore } from "./sync.ts";
import { MemoryTelemetryStore, TELEMETRY_MOST, TelemetryRecords } from "./telemetry.ts";
import { Underway } from "./underway.ts";

/** What a file is of: an app's title, or a homebrew. */
type Downloaded = Pick<NewActivity, "platform" | "titleId" | "homebrew" | "name">;

/** The core of the server's routes: the state, events, dispatch, who calls and the handshake. Composed with the other families into LanternApp (app.ts). */
export abstract class AppBase {
  readonly library: Library;
  readonly uid: string;
  readonly name: string;
  readonly base: string;
  readonly software: [string, string] | undefined;
  readonly motd: LocalText | undefined;
  readonly language: string;
  readonly about: ServerAbout | undefined;
  readonly authenticate: Authenticate | undefined;
  readonly public: boolean;
  readonly anonymousScopes: ReadonlySet<string>;
  readonly pageLimit: number;
  readonly defaultPageSize: number;
  readonly cursors: Cursors;
  readonly since: SinceTokens;
  readonly fixedPlatforms: readonly string[] | undefined;
  readonly accounts: Accounts | undefined;
  readonly boundOnly: boolean;
  readonly skew: number;
  readonly verify: string;
  readonly spki: string | undefined;
  readonly scheme: string | undefined;
  readonly hsts: boolean;
  readonly pairPage: LanternAppOptions["pairPage"];
  readonly nonces: sig.NonceCache;
  readonly desk: PairingDesk | undefined;
  /** Pairing requests per address. */
  readonly pairLimiter = new Limiter(30, 60);
  /** Wrong invitation codes per address. */
  readonly attempts = new Limiter(10, 600);
  /** What the server's owner plans, starts and ends (SPEC.md § 4.4), while the server runs too. */
  readonly maintenance: Maintenance;
  /** The event of the last change of the maintenance, once written. */
  #maintenanceTold: Promise<void> = Promise.resolve();
  /** The journal of events, when the family `events` is on. */
  readonly hub: EventHub | undefined;
  protected readonly underway = new Underway();
  readonly streams: Streams;
  readonly syncStore: SyncStore | undefined;
  readonly syncItems: number;
  readonly grantLifetime: number;
  readonly saveStore: SaveStore | undefined;
  readonly saveBody: number;
  readonly saveSize: number;
  readonly saveChunk: number;
  readonly savesKept: number;
  readonly savesTotalSize: number;
  readonly encryptedSaves: boolean;
  readonly requestStore: RequestStore | undefined;
  /** Undefined when no activity is kept: `limits.activity_days` is then 0. */
  readonly activityStore: ActivityStore | undefined;
  readonly activityDays: number;
  readonly messageStore: MessageStore | undefined;
  readonly messageLimits: MessageLimits;
  /** The apps' own backups (SPEC.md § 9.5); undefined without a store. */
  readonly appBackupStore: AppBackupStore | undefined;
  readonly appBackupLimits: AppBackupLimits;
  /** The accounts' telemetry (SPEC.md § 5.10), for this server's own pages too; undefined without a store. */
  readonly telemetry: TelemetryRecords | undefined;
  /** What the rankings are called, by kind. */
  readonly rankingTitles: Readonly<Record<string, LocalText>>;
  protected readonly messageMinute: Limiter;
  protected readonly messageDay: Limiter;
  /** The devices whose `lastUsed` is this minute already. */
  #used: { minute: string; devices: Set<string> } = { minute: "", devices: new Set() };
  readonly #purged = new Map<string, number>();
  readonly #fileOf = new Map<string, Downloaded>();
  #messageWrites: Promise<unknown> = Promise.resolve();
  #messageParts: Readonly<MessageParts>;
  #appBackupWrites: Promise<unknown> = Promise.resolve();
  #appBackupsMode: AppBackupsMode = "off";
  #appBackupParts: AppBackupParts | undefined;
  #services: ServiceLevels = {};
  /** What the accounts' devices leave each other (SPEC.md § 28); undefined without a store. */
  readonly groupStore: GroupStore | undefined;
  /** False: closed to devices that keep nothing yet (L-28-5). It may be set while the server runs. */
  groupsNew: boolean;
  #groupsOn: boolean;
  #groupWrites: Promise<unknown> = Promise.resolve();
  /**
   * False: closed to new saves (SPEC.md § 9.1): those kept are listed, given and erased, and the handshake says
   * `limits.saves_new`. It may be set while the server runs.
   */
  savesNew: boolean;
  /** The origins whose pages may read this server (SPEC.md § 2.5), `*` for every one. */
  readonly corsOrigins: ReadonlySet<string>;
  /** The routes going away (SPEC.md § 3.4), by path below the base. */
  readonly deprecated: ReadonlyMap<string, Deprecated>;
  protected readonly grantKey: Promise<ed25519.KeyPair> | undefined;
  /** Names the mirrors of a grant's answer (SPEC.md § 19.7). */
  protected readonly sourceNamer: SourceNamer | undefined;
  protected readonly pacer: Pacer | undefined;
  /** Who waits for the bytes of a file (SPEC.md § 25): undefined, nobody does. It may be set while the server runs. */
  queue: FileLine | undefined;
  /** What it signs for when it is away (SPEC.md § 27), and its `settings`; undefined without a store. */
  readonly permits: Permits | undefined;
  /** As their options: they may be set while the server runs. */
  offlineMirrors: MirrorNamer | undefined;
  offlineAway: LanternAppOptions["offlineAway"];
  protected readonly open = new Map<string, number>();
  onError: (error: unknown) => void;

  constructor(library: Library, options: LanternAppOptions) {
    const skew = options.skew ?? sig.SKEW;
    if (skew < sig.SKEW_RANGE[0] || skew > sig.SKEW_RANGE[1])
      throw new RangeError("skew is 60 to 900 seconds (SPEC.md § 5.4)");
    const nonceLimit = options.nonceLimit ?? 200_000;
    if (!Number.isSafeInteger(nonceLimit) || nonceLimit < 1)
      throw new RangeError("nonceLimit is a whole number from 1");
    const nonceNetworkLimit = options.nonceNetworkLimit ?? Math.max(1, Math.floor(nonceLimit / 4));
    if (!Number.isSafeInteger(nonceNetworkLimit) || nonceNetworkLimit < 1)
      throw new RangeError("nonceNetworkLimit is a whole number from 1");
    if (options.accounts !== undefined && options.authenticate !== undefined)
      throw new TypeError("accounts or authenticate, not both");
    const base = options.base ?? "/api/lantern";
    if (!base.startsWith("/")) throw new RangeError("base is a path, such as /api/lantern");
    const pageLimit = options.pageLimit ?? 500;
    if (pageLimit < 1 || pageLimit > 1000) throw new RangeError("pageLimit is 1 to 1000 (SPEC.md § 13)");
    this.library = library;
    this.uid = checkUid(options.uid);
    this.name = options.name;
    this.base = trimSlashes(base);
    this.software = options.software;
    this.motd = options.motd;
    this.language = options.language ?? "en";
    this.about = options.about;
    this.authenticate = options.authenticate;
    this.public = options.public ?? true;
    this.anonymousScopes = new Set(options.anonymousScopes ?? ["library", "cheats"]);
    this.pageLimit = pageLimit;
    this.defaultPageSize = options.defaultPageSize ?? 100;
    const sealer = new Sealer(options.secret);
    this.cursors = new Cursors(sealer, options.cursorLifetime ?? 3600);
    this.since = new SinceTokens(sealer);
    this.fixedPlatforms = options.platforms;
    this.accounts = options.accounts;
    this.boundOnly = options.boundOnly ?? false;
    this.skew = skew;
    this.verify = options.verify ?? "/pair";
    this.spki = options.spki?.toLowerCase();
    this.scheme = options.scheme;
    this.hsts = options.hsts ?? options.scheme === "https";
    this.pairPage = options.pairPage;
    this.nonces = new sig.NonceCache(
      2 * skew,
      nonceLimit,
      undefined,
      Math.max(1, Math.floor(nonceLimit / 10)),
      nonceNetworkLimit,
    );
    this.desk =
      options.accounts !== undefined
        ? new PairingDesk(options.accounts, {
            paired: (device) =>
              this.noteActivity({
                user: device.user,
                deviceId: device.id,
                device: device.device,
                kind: "signed_in",
              }),
            ...(options.tokenLifetime !== undefined ? { lifetime: options.tokenLifetime } : {}),
          })
        : undefined;
    this.onError = options.onError ?? ((e) => console.error(e));
    const ev = options.events === false ? undefined : (options.events ?? {});
    this.streams = {
      heartbeat: ev?.heartbeat ?? 15,
      streams: ev?.streams ?? 2,
      wait: ev?.wait ?? 60,
      retry: ev?.retry ?? 5000,
      maxSeconds: ev?.maxSeconds ?? 3600,
    };
    const st = this.streams;
    if (st.heartbeat < 5 || st.heartbeat > 60) throw new RangeError("heartbeat is 5 to 60 seconds (SPEC.md § 18.4)");
    if (st.wait < 30 || st.wait > 300) throw new RangeError("wait is 30 to 300 seconds (SPEC.md § 18.4)");
    if (!Number.isInteger(st.streams) || st.streams < 1) throw new RangeError("streams is 1 or more");
    this.hub = ev !== undefined ? (ev.hub ?? new EventHub()) : undefined;
    this.maintenance = options.maintenance ?? new Maintenance();
    if (this.hub !== undefined)
      this.maintenance.listen((active, spread) => {
        // One after the other, and before any answer says it: route() waits for it.
        this.#maintenanceTold = this.#maintenanceTold
          .then(async () => void this.hub?.emit("maintenance", { active, spread }, {}, [], await this.position()))
          .catch((e) => this.onError(e));
      });
    this.syncStore = options.sync === true ? new MemorySyncStore() : options.sync;
    this.syncItems = options.syncItems ?? 10000;
    if (this.syncItems < 1 || this.syncItems > 100000) throw new RangeError("syncItems is 1 to 100,000 (SPEC.md § 13)");
    this.grantLifetime = options.peers?.lifetime ?? 600;
    if (this.grantLifetime < 1 || this.grantLifetime > 900)
      throw new RangeError("a grant lives 900 seconds at most (SPEC.md § 19.3)");
    this.grantKey =
      options.peers !== undefined
        ? options.peers.seed !== undefined
          ? ed25519.fromSeed(options.peers.seed)
          : ed25519.generate()
        : undefined;
    this.grantKey?.catch(() => undefined);
    this.sourceNamer = options.peers?.sources;
    if (options.offline !== undefined) {
      if (options.accounts === undefined || this.grantKey === undefined || options.peers?.seed === undefined)
        throw new TypeError("offline needs accounts, and peers with a seed: a permit outlives a restart");
      const store = options.offline === true ? new MemoryOfflineStore() : options.offline;
      this.permits = new Permits(store, options.offlineSettings ?? new OfflineSettings(), this.uid, this.grantKey);
    }
    this.offlineMirrors = options.offlineMirrors;
    this.offlineAway = options.offlineAway;
    this.pacer = options.pace;
    this.queue = options.queue;
    this.saveStore = options.saves === true ? new MemorySaveStore() : options.saves;
    this.saveSize = options.saveSize ?? 1 << 30;
    this.saveBody = options.saveBody ?? Math.min(4 << 20, this.saveSize);
    this.saveChunk = options.saveChunk ?? 1 << 20;
    this.savesKept = options.savesKept ?? 10;
    const savesTotalSize = options.savesTotalSize ?? 2 ** 31;
    this.savesTotalSize = Math.max(savesTotalSize, this.saveSize);
    for (const [what, n] of [
      ["saveBody", this.saveBody],
      ["saveSize", this.saveSize],
      ["saveChunk", this.saveChunk],
      ["savesKept", this.savesKept],
      ["savesTotalSize", savesTotalSize],
    ] as const) {
      if (!Number.isSafeInteger(n) || n < 1) throw new RangeError(`${what} is a whole number from 1`);
    }
    if (this.saveBody > this.saveSize) throw new RangeError("saveBody is at most saveSize (SPEC.md § 9.2)");
    this.encryptedSaves = options.encryptedSaves ?? true;
    this.requestStore = options.requests === true ? new MemoryRequestStore() : options.requests;
    if (options.accounts === undefined && (options.activity !== undefined || options.messages !== undefined))
      throw new TypeError("activity and messages are an account's: give accounts too");
    const days = options.activityDays ?? ACTIVITY_DAYS;
    if (!Number.isInteger(days) || days < 0 || days > ACTIVITY_DAYS_LIMIT)
      throw new RangeError(`activityDays is 0 to ${ACTIVITY_DAYS_LIMIT} (SPEC.md § 5.8)`);
    if (days > 0) this.activityStore = options.activity === true ? new MemoryActivityStore() : options.activity;
    this.activityDays = this.activityStore !== undefined ? days : 0;
    this.messageStore = options.messages === true ? new MemoryMessageStore() : options.messages;
    this.messageLimits = messageLimits(options.messageLimits);
    this.messageMinute = new Limiter(this.messageLimits.perMinute, 60);
    this.messageDay = new Limiter(this.messageLimits.perDay, 86400);
    this.#messageParts = partsOffered(options.messageParts);
    if (options.appBackups !== undefined && options.accounts === undefined)
      throw new TypeError("appBackups are an account's: give accounts too");
    this.appBackupStore = options.appBackups === true ? new MemoryAppBackupStore() : options.appBackups;
    this.appBackupLimits = appBackupLimits(options.appBackupLimits);
    this.appBackupsMode = options.appBackupsMode ?? "off";
    this.#appBackupParts = this.checkedAppBackupParts(options.appBackupParts);
    const { accounts } = options;
    if (options.telemetry !== undefined && accounts === undefined)
      throw new TypeError("telemetry is an account's: give accounts too");
    if (options.telemetry === undefined && options.telemetrySettings !== undefined)
      throw new TypeError("telemetrySettings needs telemetry, a store");
    if (options.telemetry !== undefined && accounts !== undefined)
      this.telemetry = new TelemetryRecords(
        options.telemetry === true ? new MemoryTelemetryStore() : options.telemetry,
        {
          devices: async (user) => new Set((await accounts.devices(user)).map((d) => d.id)),
          exists: async (user) => (await accounts.user(user)) !== undefined,
          // The telemetry's turn is therefore always taken before the messages' (writingMessages()), never after.
          unchosen: async (entry) => {
            if (this.messageStore !== undefined) await this.writingMessages(async () => this.messages.untarget(entry));
          },
        },
        options.telemetrySettings,
      );
    this.savesNew = options.savesNew ?? true;
    if (options.groups !== undefined && options.accounts === undefined)
      throw new TypeError("groups are an account's: give accounts too");
    this.groupStore = options.groups === true ? new MemoryGroupStore() : options.groups;
    this.groupsNew = options.groupsNew ?? true;
    this.#groupsOn = options.groupsOn ?? true;
    if (!this.#groupsOn) void this.changingGroups(async () => this.groupStore?.clear()).catch((e) => this.onError(e));
    this.services = options.services ?? {};
    const kinds: readonly string[] = RANKINGS;
    if (Object.keys(options.rankingTitles ?? {}).some((kind) => !kinds.includes(kind)))
      throw new RangeError(`rankingTitles are of ${RANKINGS.join(", ")}`);
    this.rankingTitles = { ...RANKING_TITLES, ...options.rankingTitles };
    void this.stopUnsharedViews().catch((e) => this.onError(e));
    void this.stopUnaskedParts().catch((e) => this.onError(e)); // L-9.5-36
    if (this.messageStore !== undefined && this.telemetry === undefined)
      // Nothing is shared any more (L-5.9-51).
      void this.writingMessages(async () => this.messages.untarget()).catch((e) => this.onError(e));
    for (const origin of options.corsOrigins ?? []) {
      if (origin !== "*" && !ORIGIN.test(origin))
        throw new RangeError(
          `${JSON.stringify(origin.slice(0, 80))} is not an origin: a scheme, a host and a port, or *`,
        );
    }
    this.corsOrigins = new Set(options.corsOrigins ?? []);
    this.deprecated = checkDeprecated(options.deprecated ?? {});
    if (this.hub !== undefined || this.requestStore !== undefined)
      library.subscribe?.((changes) => void this.libraryChanged(changes).catch((e) => this.onError(e)));
  }

  /**
   * The level of each service that the server's owner set (SPEC.md § 5.12): `app_backups`, `saves` and `groups`, each
   * `optional` (the default), `proposed` or `required`, `groups` never required. A level is said in `asks.services` only while the service is offered and
   * takes new ones (L-5.12-1). A required one is asked at pairing alone: no paired device is held for it (L-5.12-10).
   * It may be set while the server runs; a RangeError for another service or level, a TypeError without its store.
   */
  get services(): ServiceLevels {
    return { ...this.#services };
  }

  set services(levels: ServiceLevels) {
    const stores = { app_backups: this.appBackupStore, saves: this.saveStore, groups: this.groupStore };
    const names = Object.keys(stores);
    const known: readonly string[] = SERVICE_LEVELS;
    const kept: Partial<Record<keyof typeof stores, ServiceLevel>> = {};
    for (const [name, level] of Object.entries(levels) as [keyof typeof stores, ServiceLevel][]) {
      if (!names.includes(name) || !known.includes(level) || (name === "groups" && level === "required"))
        throw new RangeError(
          `services maps ${names.join(", ")} to ${SERVICE_LEVELS.join(", ")}, groups never required: ` +
            "telemetry says its own in telemetrySettings, and messages admit no level",
        );
      if (level === "optional") continue;
      if (stores[name] === undefined) throw new TypeError(`services: ${name} is ${level} and has no store`);
      kept[name] = level;
    }
    this.#services = kept;
  }

  /** `asks.services` as it is said now: what the owner set, of the services offered and taking new ones. */
  servicesAsked(): { required: RequirableService[]; proposed: (RequirableService | "groups")[] } {
    const taking = {
      app_backups: this.offered("app_backups") && this.appBackupsMode === "open",
      saves: this.offered("saves") && this.savesNew,
    };
    const open = SERVICES_REQUIRABLE.filter((name) => taking[name]);
    const groups = this.offered("groups") && this.groupsNew && this.#services.groups === "proposed";
    return {
      required: open.filter((name) => this.#services[name] === "required"),
      proposed: [
        ...open.filter((name) => this.#services[name] === "proposed"),
        ...(groups ? (["groups"] as const) : []),
      ],
    };
  }

  /**
   * The owner's switch of one account's devices together (SPEC.md § 28). Turned off, everything they left is erased
   * (L-28-12), done when the promise of `setGroupsOn()` settles.
   */
  get groupsOn(): boolean {
    return this.#groupsOn;
  }

  async setGroupsOn(on: boolean): Promise<void> {
    this.#groupsOn = on;
    if (!on) await this.changingGroups(async () => this.groupStore?.clear());
  }

  /** Runs `job` once the changes of the groups before it are done: a store may be async. */
  protected changingGroups<T>(job: () => Promise<T>): Promise<T> {
    const done = this.#groupWrites.then(job);
    this.#groupWrites = done.catch(() => undefined);
    return done;
  }

  /**
   * Erases what devices without an access left (L-28-12): a token revoked, expired or signed out. For one account at
   * once, or for all of them, once a minute at most.
   */
  protected async sweepGroups(user?: string): Promise<void> {
    const { groupStore: store, accounts } = this;
    if (store === undefined || accounts === undefined || (user === undefined && !this.due("groups"))) return;
    for (const name of user !== undefined ? [user] : await store.users())
      await this.changingGroups(async () => {
        const devices = new Set((await store.documents(name)).map((d) => d.device));
        // Read last: a device just paired is there.
        const live = new Set((await accounts.devices(name)).map((d) => d.id));
        for (const gone of devices) if (!live.has(gone)) await store.erase(name, undefined, gone);
      });
  }

  /**
   * The handshake's `asks`, the same for every caller (L-4.2-19): what telemetry asks and the services that are
   * proposed or required; undefined when there is neither.
   */
  asks(): Record<string, unknown> | undefined {
    const said: Record<string, unknown> = { ...this.telemetry?.asks() };
    const services = this.servicesAsked();
    if (services.required.length > 0 || services.proposed.length > 0) said["services"] = services;
    return Object.keys(said).length > 0 ? said : undefined;
  }

  /**
   * What the administrators' messages may hold beyond a text (SPEC.md § 5.9), and whether views are taken:
   * `setMessageParts()` changes it.
   */
  get messageParts(): Readonly<MessageParts> {
    return this.#messageParts;
  }

  /**
   * Sets `messageParts` while the server runs, as its option does (undefined: a text alone). A part turned off leaves
   * every message at once, those written before included (L-5.9-25); turning `views` off erases every view and every
   * agreement to give them (L-5.9-58), done when the promise settles. It rejects with a RangeError, and nothing
   * changes, outside § 5.9.
   */
  async setMessageParts(parts?: Partial<MessageParts> | true): Promise<void> {
    this.#messageParts = partsOffered(parts);
    await this.stopUnsharedViews();
  }

  /**
   * What the server's owner says of the apps' own backups (SPEC.md § 9.5): `off` (the family is at 0, what is kept
   * stays and is given to nobody), `open`, or `closed` (no new one; those kept are listed, given and erased). It may
   * be set while the server runs.
   */
  get appBackupsMode(): AppBackupsMode {
    return this.#appBackupsMode;
  }

  set appBackupsMode(mode: AppBackupsMode) {
    if (!APP_BACKUPS_MODES.includes(mode)) throw new RangeError("appBackupsMode is off, open or closed");
    if (mode !== "off" && this.appBackupStore === undefined)
      throw new TypeError("appBackupsMode needs appBackups, a store");
    this.#appBackupsMode = mode;
  }

  /**
   * How the server asks what an app's backup holds (SPEC.md § 9.5): `optional`, `proposed`, `required`, or undefined,
   * which takes none of it. `setAppBackupParts()` changes it.
   */
  get appBackupParts(): AppBackupParts | undefined {
    return this.#appBackupParts;
  }

  /**
   * Sets `appBackupParts` while the server runs, as its option does. Undefined erases the parts and versions the store
   * kept, the backups staying (L-9.5-36), done when the promise settles. It rejects, and nothing changes, with a
   * RangeError for another value, and a TypeError without a store.
   */
  async setAppBackupParts(asked: AppBackupParts | undefined): Promise<void> {
    this.#appBackupParts = this.checkedAppBackupParts(asked);
    await this.stopUnaskedParts();
  }

  private checkedAppBackupParts(asked: AppBackupParts | undefined): AppBackupParts | undefined {
    if (asked !== undefined && !APP_BACKUP_PARTS.includes(asked))
      throw new RangeError(`appBackupParts is undefined, ${APP_BACKUP_PARTS.join(", ")}`);
    if (asked !== undefined && this.appBackupStore === undefined)
      throw new TypeError("appBackupParts needs appBackups, a store");
    return asked;
  }

  /** Erases the parts and versions kept when none is asked, after the backups being kept now. */
  private async stopUnaskedParts(): Promise<void> {
    const store = this.appBackupStore;
    if (store !== undefined && this.#appBackupParts === undefined)
      await this.changingAppBackups(async () => store.forgetParts());
  }

  /** Erases every view when none is taken (L-5.9-58). */
  private async stopUnsharedViews(): Promise<void> {
    if (this.messageStore !== undefined && !this.#messageParts.views)
      await this.writingMessages(async () => this.messages.stopViews());
  }

  /**
   * The largest request body the adapters read (beyond it, 413): a request
   * document's, a cheat set's when the library writes them, a backup's in one
   * request and an upload's chunk when saves are on, an app's own backup when
   * they are kept.
   */
  get bodyLimit(): number {
    let limit = BODY_LIMIT;
    if (this.library.writeCheat !== undefined) limit = Math.max(limit, CHEAT_BODY);
    if (this.saveStore !== undefined) limit = Math.max(limit, this.saveBody, this.saveChunk);
    if (this.groupStore !== undefined) limit = Math.max(limit, GROUP_BODY);
    // Whatever the mode, which may change while the server runs.
    if (this.appBackupStore !== undefined) limit = Math.max(limit, this.appBackupLimits.size);
    // The most its settings, which may change while the server runs, can say.
    if (this.telemetry !== undefined) limit = Math.max(limit, TELEMETRY_MOST);
    return limit + 1024;
  }

  // Events (SPEC.md § 18).

  protected async position(): Promise<number> {
    const journal = this.library.journal();
    return journal !== undefined ? await journal.position() : 0;
  }

  /**
   * Records an event of the server's own (a request done, a backup kept): each
   * caller gets it when its scopes, account and platform allow (§ 18.2).
   * Its scope is its type's (EVENT_SCOPES) unless `audience.scope` says.
   */
  async emit(event: string, data: Record<string, unknown>, audience: Audience = {}): Promise<void> {
    const { hub } = this;
    if (hub === undefined) return;
    await this.underway.run(async () => {
      const position = await this.position();
      if (audience.user === undefined || (await this.remains(audience.user)))
        hub.emit(event, data, audience, [], position);
    });
  }

  /** Whether something may still be kept for `user`: not for an account deleted meanwhile (L-5.7-7). */
  private async remains(user: string): Promise<boolean> {
    return this.accounts === undefined || (await this.accounts.user(user)) !== undefined;
  }

  /**
   * What changed in the library (the event `library`): a Library with
   * subscribe() tells it by itself. An open request whose title now has apps
   * is done (SPEC.md § 11).
   */
  async libraryChanged(changes: readonly LibraryChange[]): Promise<void> {
    if (changes.length === 0) return;
    if (this.hub !== undefined) this.hub.emit("library", {}, {}, [...changes], await this.position());
    if (this.requestStore !== undefined) await this.settleRequests(changes);
  }

  /** The server stops: every stream gets `shutdown` and ends (§ 18.2, L-18.2-2). */
  shutdown(retry = 30): void {
    this.hub?.shutdown(retry);
  }

  /** A token of /v1/changes and of events: the journal's position and the event's place. */
  protected token(seq: number, position: number): string {
    const journal = this.library.journal();
    return this.since.sealer.seal("s", { e: journal?.epoch ?? "", n: position, h: this.hub?.epoch ?? "", v: seq });
  }

  /** The event a stream or a long poll starts after: `since`'s, or now's; 400 for one never given, 410 too old. */
  protected eventStart(since: string | undefined): number {
    const hub = this.hub as EventHub;
    if (since === undefined) return hub.seq;
    let payload: unknown;
    try {
      payload = this.since.sealer.open("s", since);
    } catch {
      throw badRequest("Unknown event id: one this server never gave.");
    }
    const p = payload as Record<string, unknown> | null;
    const v = typeof p === "object" && p !== null ? p["v"] : undefined;
    if (typeof v !== "number" || !Number.isInteger(v)) throw badRequest("Unknown event id.");
    if (p?.["h"] !== hub.epoch || v < hub.floor)
      throw new HttpProblem(410, "gone", "This id is too old: read again, then connect without it.");
    if (v > hub.seq) throw badRequest("Unknown event id.");
    return v;
  }

  /**
   * The events after `after` this caller may see (§ 18.2), each with its data for it. `key`: the device that listens, as
   * the line for files names it: a turn is told to it alone.
   */
  protected async visible(
    account: Account,
    platform: string | undefined,
    after: number,
    key?: string,
  ): Promise<[HubEvent, Record<string, unknown>][]> {
    const hub = this.hub as EventHub;
    const out: [HubEvent, Record<string, unknown>][] = [];
    let hide: ((platform: string, titleId: string) => boolean) | undefined;
    for (const e of hub.after(after)) {
      if (e.event === "shutdown" || e.event === "ready") continue;
      if (e.event === "maintenance") {
        out.push([e, e.data]);
        continue;
      }
      if (e.event === "message") {
        const data = this.visibleMessage(account, e);
        if (data !== undefined) out.push([e, data]);
        continue;
      }
      if (e.audience.caller !== undefined && e.audience.caller !== key) continue;
      const scope = e.audience.scope ?? EVENT_SCOPES[e.event];
      // The event `request` also goes to the scope admin, whoever's request it is (SPEC.md § 11, L-11-6).
      const adminSees = e.event === "request" && account.scopes.has("admin");
      if (scope === undefined || !(account.scopes.has(scope) || adminSees) || account.state === "frozen") continue;
      if (e.audience.user !== undefined && e.audience.user !== account.name && !adminSees) continue;
      if (platform !== undefined && e.audience.platform !== undefined && e.audience.platform !== platform) continue;
      if (account.ratingCap !== undefined && e.audience.titleId !== undefined && e.audience.platform !== undefined) {
        hide ??= await this.hides(account);
        if (hide(e.audience.platform, e.audience.titleId)) continue;
      }
      if (e.event === "library") {
        const families = new Set<string>();
        const platforms = new Set<string>();
        for (const c of e.changes) {
          if (platform !== undefined && c.platform !== platform) continue;
          if (account.ratingCap !== undefined) {
            hide ??= await this.hides(account);
            if (c.titleId !== undefined && hide(c.platform, c.titleId)) continue;
            if (c.ratings !== undefined && ratings.hidden(c.ratings as Rating[], account.ratingCap)) continue;
          }
          families.add(c.family);
          platforms.add(c.platform);
        }
        if (families.size === 0) continue;
        out.push([e, { schema: SCHEMA, families: [...families].sort(), platforms: [...platforms].sort() }]);
        continue;
      }
      out.push([e, adminSees && e.audience.user !== undefined ? { ...e.data, user: e.audience.user } : e.data]);
    }
    return out;
  }

  /**
   * The event `message` for this caller (SPEC.md § 18.2): to an account it is about, with its own counts; to an admin,
   * with whose conversation it is, when a message was written.
   */
  private visibleMessage(account: Account, e: HubEvent): Record<string, unknown> | undefined {
    if (account.state === "frozen") return undefined;
    const { unread: counts, unread_quiet: quietCounts, ...data } = e.data;
    const own = (of: unknown): unknown =>
      typeof of === "object" && of !== null && account.name !== undefined && Object.hasOwn(of, account.name)
        ? (of as Record<string, unknown>)[account.name]
        : undefined;
    const unread = own(counts);
    const quiet = own(quietCounts);
    const mine = unread !== undefined && account.scopes.has("messages");
    const admin = data["id"] !== undefined && account.scopes.has("admin");
    if (!mine && !admin) return undefined;
    if (admin && e.audience.user !== undefined) data["user"] = e.audience.user;
    if (mine) {
      data["unread"] = unread;
      if (quiet !== undefined) data["unread_quiet"] = quiet;
    }
    return data;
  }

  /**
   * Whether a stream's caller may still read events (§ 18.1, L-18.1-8): its token not revoked, its account not frozen
   * nor gone. It is still `caller` while a maintenance keeps the accounts from being read: that refuses nobody.
   */
  protected async stillAllowed(request: ServerRequest, caller: Account): Promise<Account | undefined> {
    try {
      const account = await this.account(request);
      this.allow(account, "events");
      return account;
    } catch (e) {
      return e instanceof HttpProblem && e.code === "maintenance" ? caller : undefined;
    }
  }

  /** What a caller's event slots are counted against: its token (a hash of the header) or its address. */
  protected slotKey(request: ServerRequest): string {
    const authorization = request.header("Authorization");
    return authorization ? `t:${createHash("sha256").update(authorization).digest("hex")}` : `a:${request.remote}`;
  }

  /**
   * A slot of `key`, for a stream or a waiting long poll (SPEC.md § 18.4): 429 beyond `limits.event_streams`.
   * Returns what frees it, once whatever the number of calls.
   */
  protected takeSlot(key: string): () => void {
    const held = this.open.get(key) ?? 0;
    if (held >= this.streams.streams)
      throw slowDown(
        Math.min(this.streams.heartbeat, 5),
        `At most ${this.streams.streams} event streams at once for a token (SPEC.md § 18.4).`,
      );
    this.open.set(key, held + 1);
    let released = false;
    return (): void => {
      if (released) return;
      released = true;
      const n = (this.open.get(key) ?? 1) - 1;
      if (n <= 0) this.open.delete(key);
      else this.open.set(key, n);
    };
  }

  async hEvents(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const hub = this.hub as EventHub;
    const platform = platformOf(request);
    const since = request.query.get("since") || request.header("Last-Event-ID")?.trim() || undefined;
    let last = this.eventStart(since);
    const key = this.slotKey(request);
    const release = this.takeSlot(key);
    const abort = new AbortController();
    const encoder = new TextEncoder();
    const startPosition = await this.position();
    const app = this;
    let caller = account;
    async function* stream(): AsyncGenerator<Uint8Array> {
      try {
        yield encoder.encode(`retry: ${app.streams.retry}

`);
        const readyAt = hub.after(last - 1).find((e) => e.seq === last)?.position ?? startPosition;
        yield encoder.encode(sseEvent(app.token(last, readyAt), "ready", { schema: SCHEMA }));
        const ends = Date.now() + app.streams.maxSeconds * 1000;
        // `heartbeat` is the longest silence promised (L-18.1-6): the line leaves a fifth sooner, which leaves a slow
        // machine and the network the time to carry it
        const beating = app.streams.heartbeat * 1000 * 0.8;
        let beat = Date.now();
        while (!abort.signal.aborted) {
          // Asked first: what announced it is among the events read next.
          const over = app.closes(caller, "events");
          await app.#maintenanceTold;
          const top = hub.seq;
          for (const [e, data] of await app.visible(caller, platform, last, app.lineCaller(request, caller).key)) {
            if (e.seq > top) break;
            yield encoder.encode(sseEvent(app.token(e.seq, e.position), e.event, data));
            beat = Date.now();
          }
          last = top;
          if (hub.stopping) {
            const end = hub
              .after(0)
              .filter((e) => e.event === "shutdown")
              .at(-1);
            yield encoder.encode(
              sseEvent(
                app.token(end?.seq ?? hub.seq, end?.position ?? 0),
                "shutdown",
                end?.data ?? { schema: SCHEMA, retry: 30 },
              ),
            );
            return;
          }
          if (Date.now() - beat >= beating) {
            yield encoder.encode(": heartbeat\n\n");
            beat = Date.now();
          }
          if (over || Date.now() >= ends) return;
          await hub.wait(Math.max(50, beating - (Date.now() - beat)), abort.signal);
          // Before what came is written: it may be of an account made again with the name of the caller's
          const still = await app.stillAllowed(request, caller);
          if (still === undefined) return;
          caller = still;
        }
      } finally {
        release();
      }
    }
    const headers = new Headers({
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Accel-Buffering": "no",
      Vary: "Authorization, Lantern-Platform",
    });
    const body: StreamBody = {
      stream: stream(),
      cancel: () => {
        abort.abort();
        release();
      },
    };
    return { status: 200, headers, body };
  }

  // Dispatch.

  /**
   * The answer to `request`: never throws (a failure of the server answers 500 `internal`). To an origin the
   * server allows it carries the CORS headers, errors included (SPEC.md § 2.5, L-2.5-2).
   */
  async handle(request: ServerRequest): Promise<ServerResponse> {
    let response: ServerResponse;
    try {
      response =
        request.method === "OPTIONS" && this.cors(request) !== undefined
          ? this.preflight(request)
          : await this.route(request);
    } catch (e) {
      if (e instanceof HttpProblem) response = problemResponse(request, e);
      else {
        this.onError(e);
        response = problemResponse(request, new HttpProblem(500, "internal", "The server failed; try again later."));
      }
    }
    markDeprecated(this.deprecated, this.base, request.path, response.headers);
    if (this.hsts) response.headers.set("Strict-Transport-Security", HSTS);
    return this.withCors(request, response);
  }

  // Browsers (SPEC.md § 2.5).

  /**
   * The Access-Control-Allow-Origin of this request: `*` or its Origin when the server allows it; undefined when it
   * does not, the request has none, or it is not to one of Lantern's routes (the handshake, or below <base>).
   */
  protected cors(request: ServerRequest): string | undefined {
    const origin = request.header("Origin")?.trim() ?? "";
    const path = request.path;
    if (
      this.corsOrigins.size === 0 ||
      origin === "" ||
      !(path === "/.well-known/lantern" || path.startsWith(`${this.base}/`))
    )
      return undefined;
    if (this.corsOrigins.has("*")) return "*";
    return this.corsOrigins.has(origin) ? origin : undefined;
  }

  /**
   * A browser's preflight: 204, without a token, naming what the page may send. An OPTIONS that is not one of an
   * origin the server allows is a method no route takes (405).
   */
  protected preflight(request: ServerRequest): ServerResponse {
    if (!request.header("Access-Control-Request-Method")) throw methodNotAllowed(CORS_METHODS.split(", "));
    const asked = (request.header("Access-Control-Request-Headers") ?? "")
      .split(",")
      .map((h) => h.trim())
      .filter((h) => h !== "");
    const known = new Map(CORS_HEADERS.map((h) => [h.toLowerCase(), h]));
    const allowed = asked.map((h) => known.get(h.toLowerCase())).filter((h): h is string => h !== undefined);
    const response = emptyResponse(request, 204);
    response.headers.set("Access-Control-Allow-Methods", CORS_METHODS);
    response.headers.set("Access-Control-Allow-Headers", (allowed.length > 0 ? allowed : CORS_HEADERS).join(", "));
    response.headers.set("Access-Control-Max-Age", String(CORS_MAX_AGE));
    response.headers.set("Cache-Control", "no-store");
    if (request.header("Access-Control-Request-Private-Network")?.trim().toLowerCase() === "true")
      response.headers.set("Access-Control-Allow-Private-Network", "true");
    return response;
  }

  /** `response` with the headers a page of an allowed origin needs (SPEC.md § 2.5); never Allow-Credentials. */
  withCors(request: ServerRequest, response: ServerResponse): ServerResponse {
    if (this.corsOrigins.size === 0) return response;
    const allowed = this.cors(request);
    if (allowed !== undefined) {
      response.headers.set("Access-Control-Allow-Origin", allowed);
      if (!(request.method === "OPTIONS" && response.status === 204))
        response.headers.set("Access-Control-Expose-Headers", CORS_EXPOSED);
    }
    if (!this.corsOrigins.has("*")) {
      const vary = response.headers.get("Vary") ?? "";
      if (!/(^|,\s*)origin\s*(,|$)/i.test(vary))
        response.headers.set("Vary", vary === "" ? "Origin" : `${vary}, Origin`);
    }
    return response;
  }

  /** Whether `path` is one of Lantern's: the handshake, below <base>/v1/, or the approval page. */
  owns(path: string): boolean {
    return (
      path === "/.well-known/lantern" ||
      path === `${this.base}/v1` ||
      path.startsWith(`${this.base}/v1/`) ||
      (this.verifyPath !== undefined && path === this.verifyPath)
    );
  }

  /** The approval page's path, when it is on this server and LanternApp pairs. */
  get verifyPath(): string | undefined {
    return this.accounts !== undefined && this.verify.startsWith("/") ? this.verify : undefined;
  }

  async approval(request: ServerRequest): Promise<ServerResponse> {
    if (this.pairPage !== undefined) return this.pairPage(request);
    if (request.method !== "GET" && request.method !== "HEAD") throw methodNotAllowed(["GET", "HEAD"]);
    const code = (request.query.get("code") || request.query.get("invitation") || "").slice(0, 64);
    const page = approvalPage({
      fingerprint: this.spki !== undefined ? short(this.spki) : undefined,
      code,
      message: "Sign in on this server to approve a device: an administrator approves it from an admin app.",
      action: this.verify,
    });
    return htmlResponse(request, page);
  }

  /**
   * The query as SPEC.md § 2.4 reads it: a parameter given twice is 400, an empty value is absent. The target
   * stays as sent (a signature covers it).
   */
  private plainQuery(request: ServerRequest): ServerRequest {
    const q = request.target.indexOf("?");
    if (q >= 0) {
      const seen = new Set<string>();
      for (const [name] of new URLSearchParams(request.target.slice(q + 1))) {
        if (seen.has(name)) throw badRequest("Each query parameter is given once.");
        seen.add(name);
      }
    }
    const kept = [...request.query].filter(([, v]) => v !== "");
    if (kept.length === request.query.size) return request;
    return new ServerRequest({
      method: request.method,
      path: request.path,
      query: kept,
      headers: request.headers,
      body: request.body,
      scheme: request.scheme,
      target: request.target,
      remote: request.remote,
    });
  }

  async route(original: ServerRequest): Promise<ServerResponse> {
    const request = this.plainQuery(original);
    const path = request.path;
    this.maintenance.follow();
    await this.#maintenanceTold;
    if (this.verifyPath !== undefined && path === this.verifyPath) return this.approval(request);
    if (path === "/.well-known/lantern" || path === `${this.base}/v1` || path === `${this.base}/v1/`) {
      const account = await this.account(request);
      await this.checkSignature(request, account);
      if (request.method !== "GET" && request.method !== "HEAD") throw methodNotAllowed(["GET", "HEAD"]);
      await this.deviceUsed(account);
      await this.sweepGroups();
      return jsonResponse(request, await this.handshake(account, request.languages));
    }
    const prefix = `${this.base}/v1/`;
    if (!path.startsWith(prefix)) throw notFound("No such route on this server.");
    const segments = path.slice(prefix.length).split("/");
    let matched = ROUTES.filter(
      (r) =>
        r.pattern.length === segments.length &&
        r.pattern.every((p, i) => p === segments[i] || (p === "{}" && segments[i] !== "")),
    ).map((r) => ({ route: r, args: segments.filter((_, i) => r.pattern[i] === "{}") }));
    if (matched.length === 0) throw notFound("No such route on this server.");
    if (matched.some((m) => m.route.family === "telemetry")) await this.telemetry?.refresh();
    matched = matched.filter((m) => this.offered(m.route.family));
    if (matched.length === 0) throw notFound("This server does not offer it.");
    // A literal segment beats a wildcard one: GET /homebrew/updates is the POST route's (405), not an entry named
    // "updates" (404).
    const literal = (m: { route: Route }) => m.route.pattern.filter((p) => p !== "{}").length;
    const best = Math.max(...matched.map(literal));
    matched = matched.filter((m) => literal(m) === best);
    const icon = matched.find((m) => m.route.family === "icon");
    if (icon !== undefined) {
      // Whoever reaches the server reads it, whatever token it sends (L-4.2-14).
      if (!icon.route.methods.includes(request.method)) throw methodNotAllowed([...icon.route.methods]);
      return this.hServerIcon(request, icon.args[0] ?? "");
    }
    // A long poll waits, and writes nothing; deleting an account waits for the others.
    const waits = matched.some(
      ({ route: { handler } }) =>
        handler === "hEvents" ||
        (handler === "hChanges" && request.query.has("wait")) ||
        (handler === "hAdminUser" && request.method === "DELETE"),
    );
    const answer = (): Promise<ServerResponse> => this.answer(request, matched);
    return waits ? answer() : this.underway.run(answer);
  }

  /** The answer of the route of `matched` that takes the request, for the caller its token says. */
  private async answer(
    request: ServerRequest,
    matched: readonly { route: Route; args: string[] }[],
  ): Promise<ServerResponse> {
    const account = await this.account(request);
    await this.checkSignature(request, account);
    await this.deviceUsed(account);
    const chosen = matched.find((m) => m.route.methods.includes(request.method));
    if (chosen === undefined) throw methodNotAllowed([...new Set(matched.flatMap((m) => m.route.methods))]);
    let { family } = chosen.route;
    if (family === "changes|events") family = request.query.has("wait") ? "events" : "changes";
    this.allow(account, family);
    await this.hold(account, family, chosen.route.handler);
    // A file begun before the maintenance goes on: hFile() looks.
    if (chosen.route.handler !== "hFile") this.checkOpen(request, account, family);
    const handler = (this as unknown as Record<string, Handler | undefined>)[chosen.route.handler] as Handler;
    return handler.call(this, request, account, chosen.args);
  }

  // Who calls, and what they may do (SPEC.md § 4.2, § 5.1).

  async account(request: ServerRequest): Promise<Account> {
    const header = request.header("Authorization");
    if (!header) return { scopes: this.public ? this.anonymousScopes : new Set(), state: "anonymous" };
    const space = header.trim().indexOf(" ");
    const scheme = space < 0 ? header.trim() : header.trim().slice(0, space);
    const value =
      space < 0
        ? ""
        : header
            .trim()
            .slice(space + 1)
            .trim();
    if (scheme.toLowerCase() !== "bearer" || !value) throw unauthorized("Send a token: Authorization: Bearer <token>.");
    if (this.maintenance.planned?.accounts === false) {
      const said = this.maintenance.document();
      // Nobody can say what the token is worth: never 401 (L-4.4-5).
      if (said?.active) throw AppBase.inMaintenance({ active: true, retry: said.retry as number });
    }
    const account = this.accounts !== undefined ? await this.accountOf(value) : await this.authenticate?.(request);
    if (account === undefined) throw unauthorized("Unknown, revoked or expired token.", true);
    return account;
  }

  /** The caller of a token the server issued: its device's scopes, cut back to its account's. */
  async accountOf(token: string): Promise<Account | undefined> {
    if (this.accounts === undefined) return undefined;
    const device = await this.accounts.deviceOf(token);
    const user = device !== undefined ? await this.accounts.user(device.user) : undefined;
    if (device === undefined || user === undefined) return undefined;
    // The account's suspension wins over the device's (L-5.11-1).
    const suspension = isFrozen(user)
      ? { ...user.suspension, of: "account" as const }
      : isFrozen(device)
        ? { ...device.suspension, of: "device" as const }
        : undefined;
    const account: Account = {
      scopes: new Set(device.scopes.filter((s) => user.scopes.includes(s))),
      state: suspension === undefined ? "active" : "frozen",
      name: user.name,
      device: device.id,
    };
    if (suspension !== undefined) account.suspension = suspension;
    if (device.key !== undefined) account.key = device.key;
    const cap = ratings.stricter(device.ratingCap, user.ratingCap);
    if (cap !== undefined) account.ratingCap = cap;
    account.deviceName = device.device;
    account.paired = device.created;
    return account;
  }

  // Maintenance (SPEC.md § 4.4).

  /**
   * The handshake's `maintenance` as this caller reads it (undefined: nothing to say), and its text's language. To who
   * is offered nothing beyond pairing, only that one is under way (L-4.4-6).
   */
  maintenanceFor(
    account: Account,
    languages: readonly string[] = [],
  ): { said: MaintenanceDocument; language?: string } | undefined {
    const planned = this.maintenance.planned;
    const said = this.maintenance.document();
    if (planned === undefined || said === undefined) return undefined;
    const offered = Object.entries(this.features(account)).flatMap(([family, level]) => (level > 0 ? [family] : []));
    if (offered.every((f) => f === "pairing" || f === "signatures"))
      return said.active ? { said: { active: true, retry: said.retry as number } } : undefined;
    if (said.active) {
      const everything = planned.admin && account.scopes.has("admin");
      said.open = offered.filter((f) => everything || planned.open.includes(f));
    }
    if (planned.text === undefined) return { said };
    const language = languageOf(planned.text, languages, this.language);
    said.text = inLanguage(planned.text, language);
    return { said, language };
  }

  private static inMaintenance(said: MaintenanceDocument, language?: string): HttpProblem {
    return new HttpProblem(503, "maintenance", said.text ?? "This server is in maintenance; try again later.", {
      title: "Maintenance",
      headers: { "Retry-After": String(said.retry) },
      language,
      members: { maintenance: said },
    });
  }

  /** Whether a maintenance under way closes `family` to this caller. */
  closes(account: Account, family: string): boolean {
    const planned = this.maintenance.planned;
    if (planned === undefined || !this.maintenance.active || (planned.admin && account.scopes.has("admin")))
      return false;
    return !planned.open.includes(family === "sign_out" ? "account" : (family.split(".")[0] ?? family));
  }

  /**
   * Throws the 503 of a maintenance that closes `family` to this caller (L-4.4-3). LanternApp does it for its own
   * routes; a host does it for those it adds, once the caller is known and allowed. `sent`: the id of a file, of which
   * `length` bytes are about to be sent: it goes on when it was begun before (L-4.4-10).
   */
  checkOpen(request: ServerRequest, account: Account, family: string, sent?: { file: string; length: number }): void {
    if (sent !== undefined) {
      const caller = this.slotKey(request);
      if (!this.maintenance.active) {
        if (sent.length > 0) this.maintenance.reads(caller, sent.file, sent.length);
        return;
      }
      if (this.maintenance.begun(caller, sent.file)) return;
    }
    if (!this.closes(account, family)) return;
    const found = this.maintenanceFor(account, request.languages);
    if (found?.said.active) throw AppBase.inMaintenance(found.said, found.language); // it may have just ended
  }

  // The line for files (SPEC.md § 25); its routes are in AppQueue.

  /** Who the line knows a caller by: its device, else its token, else the address it calls from (§ 25.2). */
  protected lineCaller(request: ServerRequest, account: Account): LineCaller {
    const hashed = () =>
      createHash("sha256")
        .update(`${this.uid} ${this.slotKey(request)}`)
        .digest("hex");
    const key = account.device !== undefined ? `d:${account.device}` : `h:${hashed().slice(0, 32)}`;
    return { key, user: account.name, address: request.remote, account };
  }

  /**
   * Asks the application's line before a file is sent: throws `queued` when its device waits, and gives true for one
   * whose client did not say that it can (L-25.1-3). What is refused was, before (L-25.1-4).
   */
  protected async inLine(request: ServerRequest, account: Account, file: Omit<LineFile, "canWait">): Promise<boolean> {
    if (this.queue === undefined || !this.may(account, "queue")) return false;
    const waits = canWait(request.header(QUEUE_HEADER));
    let refusal: HttpProblem | undefined;
    try {
      const place = await this.queue.place(this.lineCaller(request, account), { ...file, canWait: waits });
      if (place?.state === "waiting") refusal = queuedProblem(place);
    } catch (e) {
      if (e instanceof HttpProblem) throw e;
      this.onError(e); // a line that fails never costs the file
    }
    if (refusal !== undefined && waits) throw refusal;
    return refusal !== undefined;
  }

  // Signed requests (SPEC.md § 5.4).

  signatureProblem(
    request: ServerRequest,
    code: sig.RefusalCode,
    detail: string,
    withToken: boolean,
    keyId?: string,
  ): HttpProblem {
    const titles: Record<sig.RefusalCode, string> = {
      signature_required: "Signature required",
      signature_invalid: "Signature invalid",
      signature_expired: "Signature expired",
      signature_replayed: "Signature replayed",
    };
    return new HttpProblem(401, code, detail, {
      title: titles[code],
      headers: {
        "WWW-Authenticate": `Bearer realm="lantern"${withToken ? ', error="invalid_token"' : ""}`,
        "Accept-Signature": sig.acceptSignature(withToken, request.body.length > 0, keyId),
      },
    });
  }

  /** Checks the request's signature by `publicKey`, or throws its 401; then its body against its Content-Digest. */
  async verifySignature(request: ServerRequest, publicKey: Uint8Array, withToken: boolean): Promise<void> {
    let uri: string;
    try {
      uri = request.targetUri(this.scheme);
    } catch {
      throw badRequest("No Host this server can read.");
    }
    try {
      await sig.verifyRequest(request.method, uri, request.headers, publicKey, {
        withToken,
        withBody: request.body.length > 0,
        nonces: this.nonces,
        ...(request.remote !== "" && !request.remoteShared ? { network: limiterKey(request.remote) } : {}),
        skew: this.skew,
      });
    } catch (e) {
      if (e instanceof sig.Refused)
        throw this.signatureProblem(request, e.code, e.detail, withToken, sig.keyid(publicKey));
      if (e instanceof sig.NonceCacheFull)
        throw slowDown(1, "Too many signed requests are being tracked; try again in a moment.");
      throw e;
    }
    if (request.body.length > 0) checkContentDigest(request);
  }

  async checkSignature(request: ServerRequest, account: Account): Promise<void> {
    if (account.key !== undefined) await this.verifySignature(request, account.key, true);
    else if (this.boundOnly && account.state !== "anonymous") {
      throw this.signatureProblem(
        request,
        "signature_required",
        "This server takes only tokens bound to a device key: pair this device again, with a key.",
        true,
      );
    }
  }

  /**
   * Whether a family that names files is offered: the library, or homebrew, whose packages are served by a server with
   * no library too (L-6-4), with their line, their grants and their permits.
   */
  private servesFiles(): boolean {
    return this.library.families.has("library") || this.library.families.has("homebrew");
  }

  offered(family: string): boolean {
    if (family === "changes|events") return this.offered("changes") || this.offered("events");
    if (family === "events") return this.hub !== undefined;
    if (family === "files") return this.servesFiles();
    if (family === "peers") return this.grantKey !== undefined && this.servesFiles();
    if (family === "offline") return this.permits?.settings.on === true && this.offered("peers");
    if (family === "sync") return this.syncStore !== undefined;
    // Its documents are sealed from the save key (L-28-2).
    if (family === "groups") return this.groupStore !== undefined && this.#groupsOn && this.offered("encrypted_saves");
    if (family === "saves") return this.saveStore !== undefined && this.saveStore.available !== false;
    if (family === "encrypted_saves") return this.encryptedSaves && this.offered("saves");
    if (family === "requests") return this.requestStore !== undefined;
    if (family === "deltas") return this.library.families.has("deltas") && this.library.chunks !== undefined;
    if (family === "sections") return this.curates() || this.ranks();
    if (["pairing", "signatures", "admin", "account", "account.read", "sign_out"].includes(family))
      return this.accounts !== undefined;
    if (family === "messages" || family === "admin.messages") return this.messageStore !== undefined;
    if (family === "messages.image" || family === "admin.messages.image")
      return this.messageStore !== undefined && this.messageParts.image > 0;
    // Until the server's owner turns it on, nothing (L-9.5-1).
    if (family === "app_backups") return this.appBackupStore !== undefined && this.appBackupsMode !== "off";
    if (family === "telemetry") return this.telemetry?.offered === true; // off, 0 once nothing is kept (L-5.10-5)
    if (family === "queue") return this.queue !== undefined && this.servesFiles();
    if (family === "icon") return this.about?.iconFile !== undefined;
    if (family === "changes") return this.library.families.has("library") && this.library.journal() !== undefined;
    return this.library.families.has(family);
  }

  /**
   * The `403` of a pairing without what the server requires, and of a device that no longer meets it, with `asks` as
   * the handshake gives it (L-5.10-73, L-5.10-75).
   */
  agreementRequired(detail: string): HttpProblem {
    return new HttpProblem(
      403,
      "agreement_required",
      `${detail} An app that does not ask for it is older than this server: update it.`,
      { title: "Agreement required", members: { asks: this.asks() ?? {} } },
    );
  }

  /**
   * Whether the caller's device is held to what the server requires (L-5.10-75): it no longer meets it, and is past
   * what L-5.10-77, L-5.10-82 and L-5.10-83 give it.
   */
  async held(account: Account): Promise<boolean> {
    const { telemetry } = this;
    if (telemetry === undefined || account.device === undefined || account.name === undefined) return false;
    const paired = parseTime(account.paired);
    if (paired === undefined || telemetry.settings.required.length === 0) return false;
    return telemetry.holds(account.name, account.device, new Date(paired), account.scopes.has("account"));
  }

  /**
   * Throws the `403` of a held device, for every route but the handshake's, the account's (SPEC.md § 5.8) and
   * telemetry's: there its user sees what the server has, agrees again, erases it or signs out.
   */
  async hold(account: Account, family: string, handler: string): Promise<void> {
    if (["pairing", "telemetry", "account", "account.read", "sign_out"].includes(family)) return;
    if (handler.startsWith("hAccount")) return;
    if (await this.held(account))
      throw this.agreementRequired("This device no longer shares what this server requires.");
  }

  /** The devices, of an account or of every one, that the server holds now: for its own pages. */
  async heldDevices(user?: string): Promise<Device[]> {
    const { accounts, telemetry } = this;
    if (accounts === undefined || telemetry === undefined || telemetry.settings.required.length === 0) return [];
    const found: Device[] = [];
    for (const device of await accounts.devices(user)) {
      const paired = parseTime(device.created);
      const owner = await accounts.user(device.user);
      const account = owner !== undefined && device.scopes.includes("account") && owner.scopes.includes("account");
      if (paired !== undefined && (await telemetry.holds(device.user, device.id, new Date(paired), account)))
        found.push(device);
    }
    return found;
  }

  allow(account: Account, family: string): void {
    if (family === "changes|events") {
      try {
        this.allow(account, "changes");
      } catch (e) {
        if (!(e instanceof HttpProblem)) throw e;
        this.allow(account, "events");
      }
      return;
    }
    if (!this.offered(family)) throw notFound("This server does not offer it.");
    if (family === "pairing") return; // whoever reaches the server may ask to pair (SPEC.md § 4.2, § 5.2)
    if (account.state === "anonymous" && (!this.public || ACCOUNT_FAMILIES.has(family)))
      throw unauthorized("This server asks for a token.");
    // Even where the library is public (L-5.10-55).
    if (family === "sections" && account.state === "anonymous" && !this.curates())
      throw unauthorized("The rankings are for the accounts.");
    if (family === "sign_out") return; // a frozen account's device too (L-5.8-7)
    if (account.state === "frozen" && !AppBase.keptOpen(account, family)) throw AppBase.frozen(account);
    if (family === "events") {
      // Offered to whoever may read one kind of event (SPEC.md § 18.2).
      if (![...new Set(Object.values(EVENT_SCOPES))].some((s) => account.scopes.has(s)))
        throw new HttpProblem(403, "forbidden", "This account may read no event.");
      return;
    }
    if (family === "account") return; // whatever the token's scopes (SPEC.md § 5.8)
    if (family === "messages.image") {
      // Who may see a message with it (L-5.9-37).
      if (!account.scopes.has("messages") && !account.scopes.has("admin"))
        throw new HttpProblem(403, "forbidden", "This account lacks the scope messages.");
      return;
    }
    const scope = SCOPE_OF[family];
    if (scope === undefined || !account.scopes.has(scope))
      throw new HttpProblem(403, "forbidden", `This account lacks the scope ${scope}.`);
    if (family === "offline" && (account.key === undefined || account.device === undefined))
      throw new HttpProblem(403, "forbidden", "A permit is for a device whose token is bound to a key."); // L-27-1
    if (family === "groups" && (account.key === undefined || account.device === undefined))
      throw new HttpProblem(403, "forbidden", "A group is for a device whose token is bound to a key."); // L-28-2
  }

  /**
   * Whether a suspended access keeps this: its own messages, unless its operator closed them (L-5.11-8), and nothing
   * else (L-5.11-9).
   */
  private static keptOpen(account: Account, family: string): boolean {
    if ((family !== "messages" && family !== "messages.image") || !account.scopes.has("messages")) return false;
    return account.suspension?.messages !== false;
  }

  /** What a suspended access is answered: the operator's own words when they wrote some (L-5.11-7). */
  private static frozen(account: Account): HttpProblem {
    const { reason, language } = account.suspension ?? {};
    const own = reason === undefined;
    return new HttpProblem(403, "account_frozen", own ? "This account may do nothing for now." : reason, {
      title: "Account frozen",
      language: own ? undefined : (language ?? ""),
    });
  }

  /** Whether `account` may use `family`. */
  protected may(account: Account, family: string): boolean {
    try {
      this.allow(account, family);
      return true;
    } catch (e) {
      if (!(e instanceof HttpProblem)) throw e;
      return false;
    }
  }

  features(account: Account): Record<string, number> {
    const out: Record<string, number> = {};
    for (const family of FAMILIES) {
      const known = family in SCOPE_OF || family === "events" || family === "account";
      out[family] = known && this.may(account, family) ? SCHEMA : 0;
    }
    // The same for every caller (SPEC.md § 4.2): whoever reaches the server may pair, with a key.
    out["pairing"] = out["signatures"] = this.accounts !== undefined ? SCHEMA : 0;
    return out;
  }

  /** The platforms the server has something for (SPEC.md § 4.2). */
  async platforms(): Promise<string[]> {
    if (this.fixedPlatforms !== undefined) return [...new Set(this.fixedPlatforms)].filter((p) => p !== "web").sort();
    const found = new Set<string>();
    const lib = this.library;
    if (lib.families.has("library")) for (const a of await lib.apps()) found.add(a.platform);
    if (lib.families.has("titles")) for (const t of await lib.titles([])) found.add(t.platform);
    if (lib.families.has("homebrew")) for (const h of await lib.homebrew([])) found.add(h.platform);
    if (lib.families.has("cheats")) for (const c of await lib.cheats()) found.add(c.platform);
    found.delete("web"); // a browser has nothing to install (Annex A.7, L-A.7-1)
    return [...found].sort();
  }

  /** The handshake document (SPEC.md § 4.2) for `account`, its texts in the best of `languages` they have. */
  async handshake(account: Account, languages: readonly string[] = []): Promise<Record<string, unknown>> {
    const acc: Record<string, unknown> = { state: account.state, scopes: [...account.scopes].sort() };
    if (account.name) acc["name"] = account.name;
    if (account.state !== "anonymous") acc["bound"] = account.key !== undefined;
    if (account.ratingCap !== undefined) acc["rating_cap"] = account.ratingCap;
    // To who it suspends alone (L-5.11-1).
    if (account.state === "frozen" && account.suspension !== undefined)
      acc["suspension"] = suspensionDoc(account.suspension);
    const doc: Record<string, unknown> = { schema: SCHEMA, uid: this.uid, name: this.name };
    if (this.software) doc["software"] = { name: this.software[0], version: this.software[1] };
    doc["base"] = this.base;
    doc["versions"] = [1];
    doc["platforms"] = await this.platforms();
    const text = this.motd || this.about?.text;
    const language = text ? languageOf(text, languages, this.language) : this.language;
    if (this.motd) doc["motd"] = inLanguage(this.motd, language);
    if (text) doc["language"] = language; // one language for both (SPEC.md § 4.2)
    if (this.about !== undefined)
      doc["about"] = this.about.document(`${this.base}/v1/server/icon/${this.about.iconName}`, language);
    await this.telemetry?.refresh();
    const maintenance = this.maintenanceFor(account, text ? [language] : languages);
    if (maintenance !== undefined) {
      doc["maintenance"] = maintenance.said;
      if (maintenance.language !== undefined) doc["language"] = maintenance.language;
    }
    const features = this.features(account);
    doc["account"] = acc;
    doc["features"] = features;
    if (features["signatures"]) doc["auth"] = { bearer_only: !this.boundOnly, skew: this.skew };
    if (features["peers"] && this.grantKey !== undefined) {
      doc["peers"] = { key: toBase64((await this.grantKey).publicKey), grant_lifetime: this.grantLifetime };
    }
    if (features["offline"] && this.permits !== undefined) {
      const { lifetime, peers } = this.permits.settings;
      doc["offline"] = { lifetime, peers };
    }
    const limits: Record<string, unknown> = { page_size: this.pageLimit };
    if (features["events"]) {
      limits["heartbeat"] = this.streams.heartbeat;
      limits["event_streams"] = this.streams.streams;
      limits["wait"] = this.streams.wait;
    }
    if (features["sync"]) limits["sync_items"] = this.syncItems;
    if (features["saves"]) {
      limits["save_body"] = this.saveBody;
      limits["save_size"] = this.saveSize;
      limits["saves_kept_per_title"] = this.savesKept;
      if (this.saveStore?.lineage === true) limits["save_lineage"] = true;
      limits["saves_total_size"] = this.savesTotalSize;
      if (!this.savesNew) limits["saves_new"] = false; // closed to new ones (§ 9.1)
    }
    if (this.accounts !== undefined) limits["activity_days"] = this.activityDays; // the same for all (L-5.8-12)
    if (this.may(account, "messages") || this.may(account, "admin.messages")) {
      const m = this.messageLimits;
      limits["message_size"] = m.size;
      limits["messages_per_minute"] = m.perMinute;
      limits["messages_per_day"] = m.perDay;
      limits["messages_kept"] = m.kept;
      limits["message_days"] = m.days;
      Object.assign(limits, partsLimits(this.messageParts));
    }
    if (features["app_backups"]) {
      limits["app_backup_size"] = this.appBackupLimits.size;
      limits["app_backups_kept"] = this.appBackupLimits.kept;
      if (this.appBackupsMode === "closed") limits["app_backups_new"] = false;
      if (this.appBackupParts !== undefined) limits["app_backup_parts"] = this.appBackupParts;
    }
    if (this.telemetry !== undefined && features["telemetry"]) {
      Object.assign(limits, this.telemetry.limits());
      doc["telemetry"] = this.telemetry.announce();
    }
    if (features["groups"] && !this.groupsNew) limits["groups_new"] = false; // closed to new ones (§ 28)
    // The same for every caller, before any token (L-4.2-19).
    const asks = this.desk !== undefined ? this.asks() : undefined;
    if (asks !== undefined) doc["asks"] = asks;
    doc["limits"] = limits;
    return doc;
  }

  /** The server's icon (L-4.2-14), without a token. */
  protected abstract hServerIcon(request: ServerRequest, name: string): ServerResponse;

  // The rankings (SPEC.md § 5.10, § 6.5).

  /** Whether the library has shelves of its own: never on a server with no library (L-6-1). */
  protected curates(): boolean {
    const families = this.library.families;
    return families.has("library") && families.has("sections") && this.library.sections !== undefined;
  }

  /** Whether this server ranks its games: the use `rankings` of its telemetry. */
  private ranks(): boolean {
    return this.telemetry?.settings.uses.includes("rankings") === true && this.library.families.has("library");
  }

  /**
   * The rankings of the week, whole, for this server's own pages: a caller gets of each what it may see. Undefined
   * without the use `rankings`. The first call of a week counts them: make one each Monday (UTC), or the activity, kept
   * for `activityDays`, may no longer hold the four weeks that `most-downloaded` needs.
   */
  async rankings(): Promise<Rankings | undefined> {
    return (await this.ranked())[0];
  }

  /** The rankings, and the app that stands for each game: its newest base. */
  private async ranked(): Promise<[Rankings | undefined, ReadonlyMap<string, App>]> {
    const bases = new Map<string, App>();
    if (this.telemetry === undefined || !this.ranks()) return [undefined, bases];
    for (const a of await this.library.apps()) {
      const key = gameKey({ platform: a.platform, titleId: a.title_id });
      const old = bases.get(key);
      if (a.type === "base" && (old === undefined || a.version_code > old.version_code)) bases.set(key, a);
    }
    const names = new Map<string, string>();
    if (this.library.families.has("titles"))
      for (const t of await this.library.titles([]))
        names.set(gameKey({ platform: t.platform, titleId: t.title_id }), t.name);
    const games = [...bases].map(([key, a]): NamedGame => {
      return { platform: a.platform, titleId: a.title_id, name: names.get(key) ?? (a.name || a.title_id) };
    });
    const found = await this.telemetry.rankings(games, (first, users) => this.downloadsOf(first, users));
    if (found === undefined || this.activityStore !== undefined) return [found, bases];
    const { "most-downloaded": _off, ...kinds } = found.kinds; // the activity was turned off since they were counted
    return [{ ...found, kinds }, bases];
  }

  /** What these accounts downloaded since that day; undefined when the activity does not go back that far. */
  private async downloadsOf(first: string, users: readonly string[]): Promise<GameDownload[] | undefined> {
    const start = Date.parse(first);
    const now = this.telemetry?.now().getTime() ?? 0;
    if (this.activityStore === undefined || now - start > this.activityDays * 86_400_000) return undefined;
    const since = utc(new Date(start - 1000));
    const out: GameDownload[] = [];
    for (const account of users)
      for (const { kind, deviceId, time, platform, titleId } of await this.activityStore.activity(account, since))
        if (kind === "download" && platform !== undefined && titleId !== undefined)
          out.push({ account, deviceId, day: time.slice(0, 10), platform, titleId });
    return out;
  }

  /**
   * The rankings as this caller gets them (L-6.5-3), without the games that `hide` says: none without an account
   * (L-5.10-55), nor of fewer than FEWEST_APPS games it may see.
   */
  protected async rankingSections(
    account: Account,
    platform: string | undefined,
    languages: readonly string[],
    hide: (platform: string, titleId: string) => boolean,
  ): Promise<Section[]> {
    if (account.state === "anonymous") return [];
    const [found, bases] = await this.ranked();
    if (found === undefined) return [];
    const [first_week, last_week] = found.period;
    return Object.entries(found.kinds).flatMap(([kind, games]): Section[] => {
      const apps = games
        .filter((g) => (platform === undefined || g.platform === platform) && !hide(g.platform, g.titleId))
        .flatMap((g) => bases.get(gameKey(g))?.id ?? [])
        .slice(0, MOST_APPS);
      if (apps.length < FEWEST_APPS) return [];
      const title = this.rankingTitles[kind] ?? kind;
      return [
        {
          id: `ranking-${kind}`,
          title: inLanguage(title, languageOf(title, languages, this.language)),
          apps,
          kind,
          ...(kind !== "most-installed" ? { period: { first_week, last_week } } : {}),
          calculated: found.calculated,
        },
      ];
    });
  }

  // What an account's devices did (SPEC.md § 5.8).

  /** Notes when the device's token last came, to the minute (L-5.8-4): written once a minute at most. */
  private async deviceUsed(account: Account): Promise<void> {
    if (this.accounts?.used === undefined || account.device === undefined) return;
    const minute = `${utc().slice(0, 17)}00Z`;
    if (this.#used.minute !== minute) this.#used = { minute, devices: new Set() };
    if (this.#used.devices.has(account.device)) return;
    this.#used.devices.add(account.device);
    await this.accounts.used(account.device, minute);
  }

  /** Whether to erase what is old in `what`: once a minute at most, unless asked `now`. */
  private due(what: string, now = false): boolean {
    const at = performance.now();
    if (!now && at - (this.#purged.get(what) ?? Number.NEGATIVE_INFINITY) < 60_000) return false;
    this.#purged.set(what, at);
    return true;
  }

  private static ago(seconds: number): string {
    return utc(new Date(Date.now() - seconds * 1000));
  }

  /**
   * Keeps an item of an account's activity, now; a download already noted within a day for this device and title is
   * the same one, however many requests it takes (L-5.8-11).
   */
  async noteActivity(item: Omit<NewActivity, "id" | "time">): Promise<void> {
    const { activityStore } = this;
    if (activityStore === undefined) return;
    await this.underway.run(async () => {
      if (!(await this.remains(item.user))) return;
      await this.activityOf(item.user);
      await activityStore.add({ ...item, id: newActivityId(), time: utc() }, AppBase.ago(86400));
    });
  }

  /** Notes what the caller's device did with a title. */
  protected async note(account: Account, kind: string, platform: string, titleId: string): Promise<void> {
    if (this.activityStore === undefined || account.device === undefined) return;
    const name = await this.titleName(platform, titleId);
    await this.noteActivity({
      user: AppBase.owner(account),
      deviceId: account.device,
      device: account.deviceName ?? "?",
      kind,
      platform,
      titleId,
      ...(name !== undefined ? { name } : {}),
    });
  }

  /** An account's activity, the newest first; what is older than `activityDays` is erased (L-5.8-12). */
  async activityOf(user: string): Promise<readonly StoredActivity[]> {
    if (this.activityStore === undefined) return [];
    const since = AppBase.ago(this.activityDays * 86400);
    if (this.due("activity")) await this.activityStore.purge(since);
    return this.activityStore.activity(user, since);
  }

  /**
   * Revokes a device's token, at once: its next request gets 401 and its streams end (L-5.8-6); the telemetry it sent
   * last goes with it (L-5.10-33). Notes it in its account's activity. For a server's own pages too; false when there is no such device.
   */
  async revokeDevice(deviceId: string): Promise<boolean> {
    if (this.accounts === undefined) throw new TypeError("this server keeps no accounts");
    const device: Device | undefined = (await this.accounts.devices()).find((d) => d.id === deviceId);
    if (!(await this.accounts.revoke(deviceId))) return false;
    if (device !== undefined) {
      await this.telemetry?.deviceGone(device.user, device.id);
      await this.changingGroups(async () => this.groupStore?.erase(device.user, undefined, device.id));
      await this.noteActivity({
        user: device.user,
        deviceId: device.id,
        device: device.device,
        kind: "signed_out",
      });
    }
    this.hub?.wake(); // its streams end (SPEC.md § 18.1)
    return true;
  }

  /** A title's name, from the library's titles, else its apps. */
  protected async titleName(platform: string, titleId: string): Promise<string | undefined> {
    const same = (t: { platform: string; title_id: string }): boolean =>
      t.platform === platform && t.title_id === titleId;
    if (this.library.families.has("titles")) {
      const title = (await this.library.titles([])).find(same);
      if (title !== undefined) return title.name;
    }
    if (!this.library.families.has("library")) return undefined;
    return (await this.library.apps()).find((a) => same(a) && a.name)?.name;
  }

  protected async homebrewNamed(platform: string, id: string): Promise<Homebrew | undefined> {
    if (!this.library.families.has("homebrew")) return undefined;
    return (await this.library.homebrew([])).find((e) => e.platform === platform && e.id === id);
  }

  /**
   * A device read a file of an app or of a homebrew: what it is is looked up once per file, whose id never names
   * another.
   */
  protected async noteDownload(account: Account, fileId: string): Promise<void> {
    if (this.activityStore === undefined || account.device === undefined) return;
    let what = this.#fileOf.get(fileId);
    if (what === undefined) {
      what = await this.whatIs(fileId);
      if (what === undefined) return;
      if (this.#fileOf.size >= 1024) this.#fileOf.clear();
      this.#fileOf.set(fileId, what);
    }
    await this.noteActivity({
      user: AppBase.owner(account),
      deviceId: account.device,
      device: account.deviceName ?? "?",
      kind: "download",
      ...what,
    });
  }

  private async whatIs(fileId: string): Promise<Downloaded | undefined> {
    const tail = `/files/${fileId}`;
    const app = (await this.library.apps()).find((a) => a.file.endsWith(tail));
    if (app !== undefined) {
      const name = await this.titleName(app.platform, app.title_id);
      return { platform: app.platform, titleId: app.title_id, ...(name !== undefined ? { name } : {}) };
    }
    if (!this.library.families.has("homebrew")) return undefined;
    const entry = (await this.library.homebrew([])).find((e) => packagesOf(e).some((p) => p.file.endsWith(tail)));
    return entry !== undefined ? { platform: entry.platform, homebrew: entry.id, name: entry.name } : undefined;
  }

  // Messages (SPEC.md § 5.9), as the other families count them.

  protected get messages(): MessageStore {
    return this.messageStore as MessageStore;
  }

  /** Runs `write` once the writes of messages before it are done: a store may be async. */
  protected writingMessages<T>(write: () => Promise<T>): Promise<T> {
    const done = this.#messageWrites.then(write);
    this.#messageWrites = done.catch(() => undefined);
    return done;
  }

  /** Runs `job` once the changes of the apps' own backups before it are done: a store may be async. */
  protected changingAppBackups<T>(job: () => Promise<T>): Promise<T> {
    const done = this.#appBackupWrites.then(job);
    this.#appBackupWrites = done.catch(() => undefined);
    return done;
  }

  /** Erases what is older than `message_days` or past its `expires` (L-5.9-19). */
  protected async purgeMessages(now = false): Promise<void> {
    if (!this.due("messages", now)) return;
    await this.messages.purge(AppBase.ago(this.messageLimits.days * 86400), utc());
    await this.sweepMessageImages();
  }

  /** Erases the images whose last message is gone, and those no message named within a day (L-5.9-36). */
  protected async sweepMessageImages(): Promise<void> {
    await this.messages.sweepImages(AppBase.ago(86400));
  }

  /** Those not yet to be erased: none is shown past its time, whenever it is erased. */
  private live(found: readonly StoredMessage[]): StoredMessage[] {
    const until = AppBase.ago(this.messageLimits.days * 86400);
    const now = utc();
    return found.filter((m) => m.created > until && (m.expires === undefined || m.expires > now));
  }

  /** What an account sees, the oldest first. */
  async messagesOf(user: string): Promise<StoredMessage[]> {
    await this.purgeMessages();
    return this.live(await this.messages.view(user));
  }

  /**
   * What the administrators see, the oldest first: every conversation and the announcements, or one account's
   * conversation. For a server's own pages too.
   */
  async everyMessage(user?: string): Promise<StoredMessage[]> {
    await this.purgeMessages();
    return this.live(await this.messages.every(user));
  }

  /**
   * The messages an account sees, those of the server it has not read, and those of the level `quiet` among these when
   * the server offers it.
   */
  async messageCounts(user: string): Promise<{ messages: number; unread: number; unreadQuiet?: number }> {
    const seen = await this.messagesOf(user);
    const read = await this.messages.readUpTo(user);
    const unread = seen.filter((m) => m.sender === "server" && m.seq > read);
    return {
      messages: seen.length,
      unread: unread.length,
      ...(this.messageParts.quiet ? { unreadQuiet: unread.filter((m) => m.level === "quiet").length } : {}),
    };
  }

  // Rating caps (SPEC.md § 5.6).

  /** Whether the caller's rating cap hides the title (platform, title_id), its apps and cheat sets. */
  async hides(account: Account): Promise<(platform: string, titleId: string) => boolean> {
    const capOf = account.ratingCap;
    if (capOf === undefined) return () => false;
    const rated = new Map<string, readonly Rating[]>();
    if (this.library.families.has("titles")) {
      for (const t of await this.library.titles([])) rated.set(`${t.platform}/${t.title_id}`, t.ratings ?? []);
    }
    return (platform, titleId) => ratings.hidden(rated.get(`${platform}/${titleId}`) ?? [], capOf);
  }

  /** Whether the file is a hidden app's or a hidden homebrew's (SPEC.md § 5.6). */
  async fileHidden(account: Account, fileId: string): Promise<boolean> {
    if (account.ratingCap === undefined) return false;
    const hide = await this.hides(account);
    const tail = `/files/${fileId}`;
    for (const a of await this.library.apps()) if (a.file.endsWith(tail) && hide(a.platform, a.title_id)) return true;
    if (this.library.families.has("homebrew")) {
      for (const e of await this.library.homebrew([])) {
        if (packagesOf(e).some((p) => p.file.endsWith(tail)) && ratings.hidden(e.ratings, account.ratingCap))
          return true;
      }
    }
    return false;
  }

  // Shared by the families.

  /** The account a backup or request is kept for: 403 for a caller without one. */
  static owner(account: Account): string {
    if (account.name === undefined)
      throw new HttpProblem(403, "forbidden", "This is kept per account: this caller has none.");
    return account.name;
  }

  protected size(request: ServerRequest): number {
    return pageSize(request.query.get("page_size"), this.defaultPageSize, this.pageLimit);
  }
  protected adminPage(
    request: ServerRequest,
    docs: Record<string, unknown>[],
    scope: string,
    key: (d: Record<string, unknown>) => SortKey,
  ): ServerResponse {
    const page = this.cursors.page(docs, key, {
      size: this.size(request),
      cursor: request.query.get("cursor"),
      scope,
    });
    return jsonResponse(request, { schema: SCHEMA, items: page.items, total: page.total, next: page.next });
  }

  /** Open requests whose title now has apps in the library are done (SPEC.md § 11). */
  protected abstract settleRequests(changes: readonly LibraryChange[]): Promise<void>;
}
