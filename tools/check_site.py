#!/usr/bin/env python3
"""Checks the Lantern SDK's built website (tools/build_site.py) and its sources.

    python3 tools/check_site.py <site-dir>

- what every one of Boréale's sites passes (library/boreale-site,
  boreale_site.check): the page chrome, no {{key}} left, links and #anchors
  that lead somewhere, links out by the rule "liens sortants anonymes" and
  their UTM tags (utm_source=sdk, only to Boréale's other sites), nothing
  the Content-Security-Policy blocks, Umami's tracker, no e-mail address in a
  page;
- the catalogs of site/i18n/ and boreale-site's: the same keys as
  en-US.json, none empty, the same {placeholders} and <em> as English's, no
  common text repeated here;
- the sitemap is well formed, and each page has its proof for every language
  of the SDK: a first program on the home page, a column in the comparison,
  the calls in the examples;
- no e-mail address and no mailto: link in any file of the site (contact
  goes through the issues).
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "library" / "boreale-site"))
import boreale_site as boreale  # noqa: E402
from boreale_site import check  # noqa: E402

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")

# Runs the bundle given as argument without Node's own names, as in a page, and fails unless its four calls give something.
PLAYGROUND = """
const code = require("node:fs").readFileSync(process.argv[1], "utf8") + "\\nreturn lanternPlayground;";
new Function("process", "Buffer", "global", "module", "exports", code)().run().then((steps) => {
  if (steps.length !== 4 || steps.some((step) => step.requests.length === 0 || step.result == null)) throw new Error("a call gave nothing");
}).catch((error) => { console.error(error && error.stack || error); process.exit(1); });
"""


def playground_errors(root: Path) -> list[str]:
    """site/assets/sdk-playground.js (tools/build_playground.mjs) carries the SHA-256 of the sources it was built from in
    its first line; this says when they are not the sources now (typescript/src/ or site/playground/ changed without
    the bundle built again). It needs no esbuild."""
    bundle = root / "site" / "assets" / "sdk-playground.js"
    if not bundle.exists():
        return ["site/assets/sdk-playground.js is missing: node tools/build_playground.mjs"]
    files = sorted(
        {p.relative_to(root).as_posix() for d in ("typescript/src", "site/playground") for p in (root / d).rglob("*.ts")}
    )
    digest = hashlib.sha256()
    for name in files:
        digest.update(name.encode() + b"\0" + (root / name).read_bytes() + b"\0")
    first = bundle.read_text(encoding="utf-8").split("\n", 1)[0]
    if f"source-sha256:{digest.hexdigest()} " not in first:
        return ["site/assets/sdk-playground.js is not built from these sources: node tools/build_playground.mjs"]
    return []


def playground_runs(root: Path) -> list[str]:
    """The playground's four calls answer with what a page has, and nothing of Node's (no `process`, no `Buffer`)."""
    node = shutil.which("node")
    if node is None:
        return ["the playground was not run: node is needed"]
    ran = subprocess.run([node, "-e", PLAYGROUND, str(root / "site" / "assets" / "sdk-playground.js")],
                         capture_output=True, text=True, timeout=60)
    return [] if ran.returncode == 0 else [f"site/assets/sdk-playground.js does not run in a page: {ran.stderr.strip()[-400:]}"]


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    site = Path(sys.argv[1])
    errors = boreale.check_catalogs(ROOT / "site" / "i18n")
    sdk = boreale.Site("sdk", os.environ.get("SITE_URL"))
    # What a visitor downloads at once: the page and what it loads. The heaviest is examples/, which carries the programs.
    found, pages = check.pages(site, sdk, chrome=True, budget=400 * 1024)
    errors += found
    errors += check.llms(site, sdk)
    errors += playground_errors(ROOT) or playground_runs(ROOT)
    try:
        ElementTree.parse(site / "sitemap.xml")
    except (OSError, ElementTree.ParseError) as error:
        errors.append(f"sitemap.xml: {error}")
    languages = len(json.loads((ROOT / "sdk.json").read_text(encoding="utf-8"))["languages"])
    proofs = {"compare": '<th scope="col">', "examples": 'class="table calls"'}
    for page in sorted(site.rglob("index.html")):
        proof = proofs.get(page.parent.name, 'id="start-')
        if page.read_text(encoding="utf-8").count(proof) < languages:
            errors.append(f"{page.relative_to(site)}: a language of the SDK is missing ({proof})")
    for path in sorted(site.rglob("*")):
        if path.is_file() and path.suffix in (".html", ".xml", ".txt", ".js", ".css", ".json"):
            text = path.read_text(encoding="utf-8", errors="replace")
            if "mailto:" in text or EMAIL.search(text):
                errors.append(f"{path.relative_to(site)}: an e-mail address (contact goes through the issues)")
    for e in errors:
        print(f"check_site: {e}")
    if errors:
        sys.exit(1)
    print(f"check_site: {pages} pages, {len(boreale.CODES)} catalogs, nothing wrong")


if __name__ == "__main__":
    main()
