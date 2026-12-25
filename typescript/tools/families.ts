/**
 * The families the toolkit's demo offers a caller who holds every scope, as
 * JSON: what the SDK's table of families (README.md) is checked against
 * (tools/check_matrix.py). Run from typescript/.
 */

import { fromSeed } from "../src/ed25519.ts";
import { FAMILIES } from "../src/vocabulary.ts";
import { demoAccounts, EVERY_SCOPE, makeLantern } from "../test/demo.ts";

const app = await makeLantern({ accounts: await demoAccounts() });
// Its token is bound to its key, without which there is no permit (SPEC.md § 27).
const { publicKey } = await fromSeed(new Uint8Array(32));
const offered = app.features({ scopes: new Set(EVERY_SCOPE), state: "active", device: "console", key: publicKey });
process.stdout.write(
  `${JSON.stringify({ families: [...FAMILIES], server: FAMILIES.filter((f) => (offered[f] ?? 0) > 0) })}\n`,
);
