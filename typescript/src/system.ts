/**
 * The system version a package asks of the device (SPEC.md § 6.1 `min_system`, Annex A.1): what a client says
 * before it downloads a package the device's system is too old for, and when it may refuse it. Test vectors:
 * `vectors/min-system.json`.
 */

import { compareDotted, DOTTED } from "./homebrew.ts";

/** What a client does about an app's `min_system` on a device (L-6.1-8, L-6.1-9). */
export interface SystemCheck {
  /**
   * `ok`: nothing to say. `warn`: say so before the download; a floor the server worked out, never a reason to
   * refuse. `refusable`: say so; the package states this version itself (`exact`), so the client may refuse it.
   */
  decision: "ok" | "warn" | "refusable";
  /** What to tell the user, with both versions: `system 18.1.0 or later; this device has 17.0.2`. Empty for `ok`. */
  says: string;
}

/**
 * Compares an app's `min_system` with the device's system version, in the profile's own numbering (`device`:
 * dotted, `18.1.0`). A client that cannot read the device's version (undefined), or an app with no `min_system`
 * or one that is not of its form (a version that is not dotted, an `exact` that is not a boolean), says nothing
 * and installs as it would without the field (SPEC.md § 6.1).
 */
export function checkMinSystem(
  app: { min_system?: { version?: unknown; exact?: unknown } | undefined },
  device: string | null | undefined,
): SystemCheck {
  const ok: SystemCheck = { decision: "ok", says: "" };
  const want = app.min_system;
  if (want === undefined || want === null || typeof want.version !== "string" || typeof want.exact !== "boolean")
    return ok;
  if (!DOTTED.test(want.version) || typeof device !== "string" || !DOTTED.test(device)) return ok;
  if (compareDotted(device, want.version) >= 0) return ok;
  return {
    decision: want.exact ? "refusable" : "warn",
    says: `system ${want.version} or later; this device has ${device}`,
  };
}

/**
 * The dotted version a Switch `RequiredSystemVersion` reads as (SPEC.md Annex A.1): the major version in bits 26 to
 * 31, the minor in bits 20 to 25, the micro in bits 16 to 19; the release step of the low 16 bits is no part of it.
 * Undefined for a value below 65536 (it asks nothing) or not a 32-bit integer.
 */
export function systemVersionFromPacked(value: number): string | undefined {
  if (!Number.isInteger(value) || value < 0x10000 || value > 0xffffffff) return undefined;
  return `${Math.floor(value / 0x4000000)}.${Math.floor(value / 0x100000) % 64}.${Math.floor(value / 0x10000) % 16}`;
}
