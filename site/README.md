# The SDK's website

`sdk.lantern.boreale.dev`: three pages, in the fifteen languages of Boréale's
sites (English at the root, each other language in its folder), on GitHub
Pages (Settings › Pages › Source: GitHub Actions, custom domain
`sdk.lantern.boreale.dev`).

| Page | What it is for |
| --- | --- |
| `/` | Pick a language, then a first program that reads a public library, and one that serves a library. |
| `/compare/` | How far each language goes (one table), what it covers of the protocol, as a client and as a server, and the level each server reaches. |
| `/examples/` | The calls used most, and the whole programs CI runs, in one language at a time. |

They say what `sdk.json` says (written by `tools/site_data.py`, checked by CI)
and show the programs of the repository, so they never lag behind it. Where
they name a section of the specification, the link goes to the protocol's site
(`lantern.boreale.dev`). The language a visitor picks holds from one page to
the next, and an address can carry it: `/examples/?lang=rust`.

| Path | What it is |
| --- | --- |
| `site/template.html` | What every page shares. `{{key}}` is the key's text in the language's catalog. |
| `site/home.html`, `compare.html`, `examples.html` | The pages. The one for an address that does not exist is written by `page_html()`: only a title, in the sky. |
| `site/quickstart/` | The first programs, as the home page shows them (next section). |
| `site/i18n/<language>.json` | The texts, in the fifteen languages. What Boréale's sites share (the menus, the footer) is `library/boreale-site`'s. |
| `site/assets/` | `site.css`, `sdk.js` (the language picked), `code.js` (the copy buttons), `playground.js`, `lang-key.js`. The fonts, marks, landscape and chrome come from `library/boreale-site`. |
| `tools/site_workshop.py` | The home page's drawing: the workshop, and one lantern for each language. |
| `tools/build_site.py` | `python3 tools/build_site.py build`; `SITE_OFFLINE=1` skips boreale.dev's `versions.json`. Standard library only. |
| `tools/check_site.py` | `python3 tools/check_site.py build`: the checks every Boréale site passes (links, catalogs, Content-Security-Policy, UTM, no e-mail address), that each page carries its data, and that the playground runs (needs Node). |

A text added goes in all fifteen catalogs, translated. The site's
marks are the brand kit's (`boreale/branding/sdk/`).

`site/assets/social/` holds the picture of a shared link in each language. `tools/share_images.py` of `library/boreale-site` draws them from the built home pages: the scene, and the page's title.
Draw them again when one of those changes (Playwright for Python, and the package `fonts-noto-cjk`):
`python3 tools/build_site.py build && python3 library/boreale-site/tools/share_images.py build site/assets/social`.

## The first programs

`site/quickstart/quickstart.json` holds the commands of each language, and the
files beside it the programs. They install the published release, so they are
what a visitor can really run. Before changing one, and after each release:

    python3 tools/quickstart.py            # every language whose tools are installed
    python3 tools/quickstart.py read rust  # one program, one language

It runs each in an empty folder, as the page says to, against the public demo
library (`read`, whose output is `read.txt`) or on this machine (`serve`).

## The playground

The "Or watch it run right here" section runs the SDK's own TypeScript client and server in the page: `site/playground/playground.ts`
builds a made-up library (`MemoryLibrary`), serves it with `LanternApp` through `fetchHandler()` and reads it with
`LanternClient` over an in-page `Transport`. `site/assets/sdk-playground.js` is that bundle (built by
`node tools/build_playground.mjs` with esbuild 0.25.5, loaded when the button is first pressed); `node-crypto.ts` stands
in for `node:crypto` (the SDK's SHA-256 and the browser's randomness). Its first line carries the SHA-256 of the
sources it was built from, and `tools/check_site.py` fails when `typescript/src/` or `site/playground/` changed
without the bundle built again, so CI needs no esbuild. It then runs the four calls without Node's own names
(`process`, `Buffer`): a page has none of them.

