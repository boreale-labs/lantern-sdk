#!/usr/bin/env python3
"""Builds the Lantern SDK's website into <out-dir> (site/README.md).

    python3 tools/build_site.py <out-dir>

Three pages, in the fifteen languages of Boréale's sites (English at the root,
each other language in its folder): the home page, whose first program can be
pasted and run in each of the SDK's languages (site/quickstart/), the
comparison of the libraries (compare/) and their calls and examples
(examples/). What they say of the SDK is read from sdk.json
(tools/site_data.py), so the site says what the repository says.
site/template.html is the page around site/<page>.html; each {{key}} is the
key's text in the language's catalog, site/i18n/<language>.json. The look is
boreale-site's landscape (the submodule library/boreale-site, its
docs/design.md); the home page's place is tools/site_workshop.py. Served at
https://sdk.lantern.boreale.dev/ (SITE_URL for another address). Python's
standard library only.
"""
import html
import json
import os
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "library" / "boreale-site"))
import boreale_site as boreale  # noqa: E402  (library/boreale-site)
from boreale_site import CODES, LANGUAGES, OG_LOCALES, fill, folder, landscape  # noqa: E402

import site_workshop  # noqa: E402  (beside this file)

SITE = ROOT / "site"
QUICKSTART = SITE / "quickstart"
REPO = "https://github.com/boreale-labs/lantern-sdk"
BLOB = f"{REPO}/blob/main"
LANTERN_URL = "https://lantern.boreale.dev/"
# This site in boreale-site's sites.json: its address, its utm_source, its place in the menu.
SDK = boreale.Site("sdk", os.environ.get("SITE_URL"))
SITE_URL = SDK.url
ENGLISH = CODES[0]
SPEC = ROOT / "spec" / "SPEC.md"
#: The site's pages: the name of its file and of its texts, its path.
PAGES = {"home": "", "compare": "compare/", "examples": "examples/"}
#: The newest `schema` of sdk.json this reads (the rule of versioned formats: a newer one is not guessed at).
SCHEMA = 1
LANGS = ("cpp", "c", "python", "typescript", "go", "rust", "dart", "dotnet")
NAMES = {"cpp": "C++", "c": "C", "python": "Python", "typescript": "TypeScript", "go": "Go", "rust": "Rust", "dart": "Dart",
         "dotnet": "C#"}


def spec_sections() -> dict:
    """The specification's numbered sections and their anchors, from its submodule (spec/SPEC.md): what the calls'
    "§ 4.2" link to on the protocol's site. Empty, so that the numbers stay unlinked, without the submodule."""
    try:
        lines = SPEC.read_text(encoding="utf-8").split("\n")
    except OSError:
        return {}
    out = {}
    for line in lines:
        if m := re.match(r"#{2,3} ((\d+(?:\.\d+)?)\.? .*?|Annexe? ([A-Z]) .*?|([A-Z]\.\d+) .*?)(?: \{#([a-z0-9-]+)\})?$", line):
            shown = m.group(1)
            number = m.group(2) or m.group(3) or m.group(4)
            slug = re.sub(r"[^\w\- ]", "", re.sub(r"<[^>]+>", "", re.sub(r"[`*]", "", shown)).lower()).replace(" ", "-")
            out[number] = m.group(5) or slug
    return out


def sdk_data() -> dict:
    """sdk.json, which tools/site_data.py writes. Without it, or with one this does not know, there is no site."""
    data = json.loads((ROOT / "sdk.json").read_text(encoding="utf-8"))
    if data.get("schema", 0) > SCHEMA:
        sys.exit(f"build_site: sdk.json is of schema {data['schema']}, this reads {SCHEMA}")
    if [lang["id"] for lang in data["languages"]] != list(LANGS):
        sys.exit("build_site: sdk.json's languages are not LANGS")
    return data


# ---- Code: a small tokenizer, and the blocks that show it.

#: The keywords each language's examples are coloured with; the rest of a line is left as it is.
KEYWORDS = {
    "cpp": "auto bool break case catch class const constexpr continue co_await co_return else enum explicit false for if inline namespace new noexcept nullptr operator private public return static struct switch template this throw true try typename using virtual void while int char unsigned",
    "c": "break case char const continue else enum extern false for if int return sizeof static struct switch true typedef union unsigned void while",
    "python": "and as assert async await class def elif else except False finally for from if import in is lambda None not or pass raise return True try while with yield",
    "typescript": "as async await break case catch class const continue default else export extends false finally for from function if import in instanceof interface let new null of return static switch this throw true try type typeof undefined var void while",
    "go": "break case chan const continue default defer else false for func go if import interface map nil package range return select struct switch true type var",
    "rust": "as async await break const continue crate else enum false fn for if impl in let loop match mod move mut pub ref return self Self static struct trait true type unsafe use where while",
    "dart": "abstract as async await break case catch class const continue default do else enum extends extension false final finally for if implements import in is late library mixin new null on required return sealed static super switch this throw true try typedef var void while with yield",
    "dotnet": "abstract as async await base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly record ref return sealed short sizeof static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using var virtual void volatile when while with yield required init get set",
}
_DQ = r'"(?:\\.|[^"\\\n])*"'
_SQ = r"'(?:\\.|[^'\\\n])*'"
_CHAR = r"'(?:\\.|[^'\\\n])'"
_TICK = r"`[^`]*`"
_TRIPLE = r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\''
#: Per language: how a line comment starts and what a string looks like.
SYNTAX = {
    "cpp": (r"//[^\n]*", f"{_DQ}|{_CHAR}"), "c": (r"//[^\n]*", f"{_DQ}|{_CHAR}"),
    "python": (r"#[^\n]*", f"{_TRIPLE}|{_DQ}|{_SQ}"), "typescript": (r"//[^\n]*", f"{_DQ}|{_SQ}|{_TICK}"),
    "go": (r"//[^\n]*", f"{_DQ}|{_TICK}|{_CHAR}"), "rust": (r"//[^\n]*", _DQ),
    "dart": (r"//[^\n]*", f"{_TRIPLE}|{_DQ}|{_SQ}"),
    "dotnet": (r"//[^\n]*|(?m:^)#:[^\n]*", f"{_TRIPLE}|{_DQ}|{_CHAR}"),
}


def highlight(source: str, lang: str) -> str:
    """The source of an example, escaped and with spans for its comments, strings, numbers and keywords: a small
    tokenizer, not a parser (a miss only leaves a word uncoloured). Classes only, so the CSP stays as it is."""
    comment, strings = SYNTAX.get(lang, (r"//[^\n]*", _DQ))
    words = set(KEYWORDS.get(lang, "").split())
    pattern = re.compile(rf"(?P<c>{comment}|/\*[\s\S]*?\*/)|(?P<s>{strings})|(?P<n>\b\d[\w.]*)|(?P<k>\b[A-Za-z_]\w*\b)")
    out, last = [], 0
    for m in pattern.finditer(source):
        out.append(html.escape(source[last:m.start()]))
        kind, text = m.lastgroup, m.group()
        if kind == "k" and text not in words:
            out.append(html.escape(text))
        else:
            out.append(f'<span class="tk-{kind}">{html.escape(text)}</span>')
        last = m.end()
    out.append(html.escape(source[last:]))
    return "".join(out)


def code_block(catalog: dict, name: str, body: str, copy: bool = True) -> str:
    """A file, a terminal or what a program prints: its name over it and, with script (site/assets/code.js), a button
    that copies it. `body` is HTML."""
    button = (f'<button type="button" class="code-copy" aria-label="{boreale.attribute(catalog["ui_copy"])}: {boreale.attribute(name)}">'
              f'<span>{catalog["ui_copy"]}</span></button>' if copy else "")
    kind = "code" if copy else "code code-out"
    return (f'<div class="{kind}"><div class="code-bar"><span>{html.escape(name)}</span>{button}</div>'
            f'<pre tabindex="0"><code>{body}</code></pre></div>')


def source_block(catalog: dict, name: str, source: str, lang: str) -> str:
    return code_block(catalog, name, highlight(source.rstrip("\n"), lang))


def terminal(catalog: dict, lines: list) -> str:
    """Lines to paste in a terminal, each on its own: a long one wraps rather than scrolls."""
    return code_block(catalog, "Terminal", "".join(f'<span class="line">{html.escape(line)}\n</span>' for line in lines))


# ---- The tabs: one language at a time, radio buttons and CSS, so that they work without script; sdk.js keeps the
# choice and has every group of the site follow it.

def tabs(catalog: dict, group: str, panels: dict) -> str:
    inputs = "".join(
        f'<input type="radio" name="{group}" id="{group}-{lang}" data-lang="{lang}"{" checked" if lang == FIRST else ""}>'
        f'<label for="{group}-{lang}">{NAMES[lang]}</label>' for lang in panels)
    body = "".join(f'<div class="panel">{panel}</div>' for panel in panels.values())
    return (f'<div class="tabs" role="radiogroup" aria-label="{boreale.attribute(catalog["tabs_label"])}">{inputs}'
            f'<div class="panels">{body}</div></div>')


#: The language shown until the visitor picks one: the shortest program to read.
FIRST = "python"


# ---- The home page.

def filled(text: str, data: dict) -> str:
    """A line or a file of site/quickstart/ with the release it installs (tools/quickstart.py fills them alike)."""
    version = data["sdk"]["release"]
    return text.replace("{rel}", f"{REPO}/releases/download/v{version}").replace("{repo}", REPO).replace("{v}", version)


def requires(data: dict, lang: str) -> str:
    """What the library needs, without the details in English that follow: "Python 3.11+"."""
    text = next(one["requires"] for one in data["languages"] if one["id"] == lang)
    return re.split(r" \(|,| or ", text)[0]


def adapters(data: dict, lang: str) -> list:
    found = [re.sub(r" \(.*?\)", "", one) for one in next(e["adapters"] for e in data["languages"] if e["id"] == lang)]
    return [html.escape(one) for one in found]


def step(number: int, title: str, body: str, note: str = "", fold: bool = False) -> str:
    """A step; `fold`: on a phone, its title opens the rest."""
    return (f'<div class="step{" fold-one" if fold else ""}"><h3><span class="step-number" aria-hidden="true">{number}</span>{title}</h3>{body}'
            + (f'<p class="note">{note}</p>' if note else "") + "</div>")


def program(catalog: dict, data: dict, lang: str, one: dict, root: str, after: str, note: str,
            fold: bool = False) -> str:
    """A first program, in the visitor's order: get the library, write the file, run it and see `after`. `fold`: its steps'."""
    files = [(path, filled((QUICKSTART / source).read_text(encoding="utf-8"), data)) for path, source in one["files"].items()]
    path, source = files[-1]
    if one["get"]:
        first = terminal(catalog, [filled(line, data) for line in one["get"]])
    else:  # a first file does it (CMake's)
        first = code_block(catalog, files[0][0], html.escape(files[0][1].rstrip("\n")))
    first = step(1, catalog["step_get"], first, note, fold)
    second = step(2, catalog["step_write"], source_block(catalog, path, source, lang), fold=fold)
    third = step(3, catalog["step_run"], terminal(catalog, one["run"]) + after, fold=fold)
    readme = next(e["readme"] for e in data["languages"] if e["id"] == lang)
    links = (f'<p class="links"><a href="{BLOB}/{readme}">{catalog["link_docs"].replace("{name}", NAMES[lang])}</a> '
             f'<a href="{root}{{folder}}examples/?lang={lang}">{catalog["link_examples"].replace("{name}", NAMES[lang])}</a></p>')
    return f'<div class="program">{first}<div class="program-run">{second}{third}</div>{links}</div>'


def home_start(catalog: dict, data: dict, root: str) -> str:
    printed = (QUICKSTART / "read.txt").read_text(encoding="utf-8").rstrip("\n")
    after = code_block(catalog, catalog["step_result"], html.escape(printed), copy=False)
    panels = {}
    for lang in LANGS:
        note = catalog["cmake_note" if lang in ("cpp", "c") else "needs"].replace("{what}", requires(data, lang))
        panels[lang] = program(catalog, data, lang, MANIFEST["read"][lang], root, after, note)
    return tabs(catalog, "start", panels)


def home_serve(catalog: dict, data: dict, root: str) -> str:
    after = (f'<div class="check"><h4>{catalog["step_check"]}</h4>'
             + terminal(catalog, ["curl http://127.0.0.1:8080/.well-known/lantern"])
             + f'<p class="note">{catalog["check_text"]}</p></div>')
    panels = {}
    for lang in LANGS:
        one = MANIFEST["serve"].get(lang)
        if one:
            panels[lang] = program(catalog, data, lang, one, root, after, catalog["serve_works"].replace("{what}", SERVERS[lang]), fold=True)
            continue
        demo = next(e["path"] for e in data["examples"] if e["language"] == lang and e["id"] == "demo-server")
        panels[lang] = (f'<div class="native"><p>{catalog["serve_native"].replace("{name}", NAMES[lang])}</p>'
                        f'<p><a class="button" href="{BLOB}/{demo}">{catalog["serve_native_link"].replace("{name}", NAMES[lang])}</a></p></div>')
    return tabs(catalog, "serve", panels)


#: What each server toolkit plugs into (the libraries' READMEs).
SERVERS = {"python": "Flask, FastAPI", "typescript": "node:http, Hono", "go": "net/http", "rust": "axum", "dart": "dart:io, shelf",
           "dotnet": "ASP.NET Core"}


def home_pick(catalog: dict) -> str:
    links = "".join(f'<li><a href="#start" data-pick="{lang}">{NAMES[lang]}</a></li>' for lang in LANGS)
    return f'<ul class="pick" aria-label="{boreale.attribute(catalog["hero_pick"])}">{links}</ul>'


def home_try(catalog: dict) -> str:
    """The four calls of the playground (site/playground/playground.ts), whose code is the one it runs."""
    source = (SITE / "playground" / "playground.ts").read_text(encoding="utf-8")
    calls = [code.replace("\\n", "\n") for code in re.findall(r"await step\(\s*`((?:[^`\\]|\\.)*)`", source)]
    if len(calls) != 4:
        sys.exit("build_site: the playground's four calls are not found in playground.ts")
    return '<ol class="try swipe">' + "".join(
        f'<li class="card"><h3>{catalog[f"sdk_try_s{n}"]}</h3><pre tabindex="0"><code>{highlight(code, "typescript")}</code></pre>'
        '<div class="try-out" hidden></div></li>' for n, code in enumerate(calls, 1)) + "</ol>"


def home_trust(catalog: dict) -> str:
    cards = (("suite", f"{LANTERN_URL}conformance/"), ("hostile", f"{BLOB}/python/tools/hostile_server.py"),
             ("release", f"{BLOB}/SECURITY.md#verifying-a-release"))
    return '<ul class="cards swipe">' + "".join(
        f'<li class="card"><h3><a href="{href}">{catalog[f"trust_{key}_t"]}</a></h3><p>{catalog[f"trust_{key}"]}</p></li>'
        for key, href in cards) + "</ul>"


def home_questions(catalog: dict) -> str:
    links = {"what": ("a_what_link", LANTERN_URL), "ready": ("changelog", f"{BLOB}/CHANGELOG.md"),
             "other": ("a_other_link", f"{REPO}/issues")}
    out = ""
    for key in ("what", "ready", "mobile", "games", "other"):
        label, href = links.get(key, (None, None))
        link = f' <a href="{href}">{catalog[label]}</a>' if href else ""
        out += f'<details><summary>{catalog["q_" + key]}</summary><p>{catalog["a_" + key]}{link}</p></details>'
    return f'<div class="questions">{out}</div>'


def home(catalog: dict, data: dict, root: str, sections: dict) -> dict:
    return {
        "hero": (f'<div class="hero">\n    <h1>{catalog["hero_title"]}</h1>\n    <p class="lede">{catalog["hero_lede"]}</p>\n'
                 f'    <div class="actions"><p class="pick-label">{catalog["hero_pick"]}</p>{home_pick(catalog)}<small>{catalog["hero_state"]}</small></div>\n  </div>\n'
                 + landscape.scene(PLACE, catalog["scene_label"])),
        "start": home_start(catalog, data, root), "serve": home_serve(catalog, data, root), "try": home_try(catalog),
        "hard": landscape.rows([(catalog[f"hard_{k}_t"], catalog[f"hard_{k}"].replace("SHA-256", '<span class="nowrap">SHA-256</span>')) for k in ("download", "pair", "refuse", "saves")], phone="fold"),
        "trust": home_trust(catalog), "questions": home_questions(catalog),
    }


PLACE = site_workshop.place(LANGS)


# ---- compare/: what each library covers.

def reach(data: dict, lang: str, side: str) -> int:
    return sum(1 for row in data["families"] if row["support"][lang][side] == "yes")


def compare_same(catalog: dict, data: dict) -> str:
    total = len(data["families"])

    def count(lang: str, side: str) -> str:
        return catalog["count"].replace("{n}", f"<strong>{reach(data, lang, side)}</strong>").replace("{total}", str(total))

    rows = "".join(f'<tr><th scope="row">{NAMES[lang]}</th><td>{count(lang, "client")}</td><td>{count(lang, "server")}</td>'
                   f'<td>{", ".join(adapters(data, lang))}</td><td>{requires(data, lang)}</td></tr>' for lang in LANGS)
    head = "".join(f'<th scope="col">{catalog[key]}</th>' for key in ("col_language", "sdk_client", "sdk_server", "sdk_k_adapters", "sdk_k_requires"))
    return (f'<div class="table reach"><table><caption class="sr">{catalog["same_title"]}</caption><thead><tr>{head}</tr></thead>'
            f"<tbody>{rows}</tbody></table></div>")


def compare_cover(catalog: dict, data: dict) -> str:
    """The families of the specification by library: a cell says ✓ for both sides, or the only side that is there."""
    def cell(row: dict, lang: str) -> str:
        sides = [side for side in ("client", "server") if row["support"][lang][side] == "yes"]
        partial = any(row["support"][lang][side] == "partial" for side in ("client", "server"))
        kind, shown = {2: ("all", f'<span aria-hidden="true">✓</span><span class="sr">{catalog["both"]}</span>'),
                       1: ("one", catalog["sdk_" + sides[0]] if sides else ""),
                       0: ("none", catalog["sdk_no"])}[len(sides)]
        if partial and kind == "none":
            kind, shown = "one", catalog["sdk_partial"]
        return f'<td class="{kind}" data-name="{NAMES[lang]}">{shown}</td>'

    def line(row: dict) -> str:
        name = catalog.get("fam_" + row["family"], "")
        full = all(row["support"][lang][side] == "yes" for lang in LANGS for side in ("client", "server"))
        return (f'<tr{' class="full"' if full else ""}><th scope="row" data-every="{boreale.attribute(catalog["every"])}">{name} '
                f'<code>{html.escape(row["family"])}</code></th>{"".join(cell(row, lang) for lang in LANGS)}</tr>')

    rows = "".join(line(row) for row in data["families"])
    head = "".join(f'<th scope="col">{NAMES[lang]}</th>' for lang in LANGS)
    return (f'<div class="table cover"><table><caption class="sr">{catalog["cover_title"]}</caption>'
            f'<thead><tr><th scope="col">{catalog["sdk_family"]}</th>{head}</tr></thead><tbody>{rows}</tbody></table></div>')


def compare_levels(catalog: dict, data: dict) -> str:
    """The levels each checked server reaches ("Lantern Core +titles …"), the languages that reach the same together."""
    by_level: dict = {}
    for lang in LANGS:
        if lang in data["levels"]:
            by_level.setdefault(data["levels"][lang], []).append(NAMES[lang])
    return landscape.rows([(", ".join(langs), f'<span class="level">{html.escape(level)}</span>') for level, langs in by_level.items()])


def compare(catalog: dict, data: dict, root: str, sections: dict) -> dict:
    sdk = data["sdk"]
    return {
        "hero": inner_hero(catalog, "compare"),
        "facts": landscape.facts([
            (catalog["fact_version_t"].replace("{v}", sdk["release"]), catalog["fact_version"]),
            (catalog["fact_draft_t"], catalog["fact_draft"]),
            (catalog["fact_c_t"].replace("{n}", str(sdk["c_api_version"])), catalog["fact_c"].replace("{abi}", str(sdk["c_abi_version"])))]),
        "same": compare_same(catalog, data), "cover": compare_cover(catalog, data), "levels": compare_levels(catalog, data),
    }


# ---- examples/: the calls and the programs of each library.

GESTURES = ("handshake", "apps", "missing", "download", "pair", "await_pairing", "upload_save", "events", "serve", "static_write",
            "static_read")


def examples_calls(catalog: dict, data: dict, lang: str, sections: dict) -> str:
    calls = {call["id"]: call for call in data["calls"]}
    rows = ""
    for gesture in GESTURES:
        call = calls[gesture]
        name = call["calls"].get(lang)
        if not name:
            continue
        mark = catalog["spec_mark"].replace("{n}", call["spec"])
        anchor = sections.get(call["spec"])
        spec = f'<a href="{LANTERN_URL}spec/#{anchor}">{mark}</a>' if anchor else mark
        rows += (f'<tr><th scope="row">{catalog["sdk_g_" + gesture]}</th><td><a href="{BLOB}/{call["where"][lang]}"><code>{html.escape(name)}</code></a></td>'
                 f"<td>{spec}</td></tr>")
    return (f'<div class="table calls"><table><caption class="sr">{catalog["calls_title"]}, {NAMES[lang]}</caption><tbody>{rows}</tbody></table></div>')


#: What an example does, by its file's name: its text (ex_…), and the framework its name says.
TASKS = {"read-library": "read", "pair-device": "pair", "pair": "pair", "watch-library": "watch", "serve-flask": "serve",
         "serve-fastapi": "serve", "serve-node": "serve", "serve-io": "serve", "serve-shelf": "serve", "serve-aspnetcore": "serve",
         "static-library": "static", "export-static": "static", "download-from-peer": "peer", "serve-accounts": "accounts",
         "serve-families": "families", "serve-lan": "lan", "demo-server": "demo", "demo": "demo"}
FRAMEWORKS = {"serve-flask": "Flask", "serve-fastapi": "FastAPI", "serve-node": "node:http", "serve-io": "dart:io", "serve-shelf": "shelf",
              "serve-aspnetcore": "ASP.NET Core"}
#: A program longer than this is a link to its file, not a part of the page.
LONG = 150


def examples_programs(catalog: dict, data: dict, lang: str, root: str) -> str:
    found = [e for e in data["examples"] if e["language"] == lang and e["id"] in TASKS]
    found.sort(key=lambda e: list(TASKS).index(e["id"]))
    if not found:
        return (f'<p class="section-text">{catalog["programs_none"].replace("{name}", NAMES[lang])}</p><p class="links">'
                f'<a href="{root}{{folder}}?lang={lang}#start">{catalog["start_title"]}</a> '
                f'<a href="{root}{{folder}}?lang={lang}#serve">{catalog["serve_title"]}</a></p>')
    out = ""
    for number, example in enumerate(found):
        title = catalog["ex_" + TASKS[example["id"]]] + (f' ({FRAMEWORKS[example["id"]]})' if example["id"] in FRAMEWORKS else "")
        lines = example["source"].count("\n")
        meta = f'<small>{html.escape(example["path"].rsplit("/", 1)[1])}, {catalog["ex_lines"].replace("{n}", f"{lines}")}</small>'
        href = f'{BLOB}/{example["path"]}'
        if lines > LONG:
            out += f'<p class="program-link"><a href="{href}"><span>{title}{meta}</span><span class="out">{catalog["ex_github"]}</span></a></p>'
            continue
        out += (f'<details{" open" if number == 0 else ""}><summary><span>{title}{meta}</span></summary>'
                f'<div>{source_block(catalog, example["path"].rsplit("/", 1)[1], example["source"], lang)}<p class="links"><a href="{href}">{catalog["ex_github"]}</a></p></div></details>')
    return f'<div class="questions programs">{out}</div>'


def examples(catalog: dict, data: dict, root: str, sections: dict) -> dict:
    return {"hero": inner_hero(catalog, "examples"), "tabs": tabs(catalog, "code", {
        lang: (f'<h2>{catalog["calls_title"]}</h2>{examples_calls(catalog, data, lang, sections)}'
               f'<h2>{catalog["programs_title"]}</h2>{examples_programs(catalog, data, lang, root)}') for lang in LANGS})}


# ---- The pages.

def inner_hero(catalog: dict, page: str) -> str:
    return f'<div class="hero hero-inner">\n    <h1>{catalog[page + "_title"]}</h1>\n    <p class="lede">{catalog[page + "_lede"]}</p>\n  </div>'


def page_header(language: str, catalog: dict, root: str, page: str) -> str:
    home_ = "" if page == "home" else root + folder(language)
    return landscape.header(SDK, language, catalog, root, PAGES.get(page, ""), links=[
        ("nav_serve", f"{home_}#serve"), ("nav_try", f"{home_}#try"),
        ("nav_compare", f"{root}{folder(language)}compare/"), ("nav_examples", f"{root}{folder(language)}examples/"),
    ], cta=("nav_start", f"{home_}#start"), github=REPO, current=f"nav_{page}", label=catalog["nav_label"], latest=VERSIONS)


def page_footer(language: str, catalog: dict, root: str) -> str:
    here = root + folder(language)
    return landscape.footer(SDK, language, catalog, root, columns=[
        ("SDK", [(catalog["nav_start"], f"{here}#start"), (catalog["nav_compare"], f"{here}compare/"),
                 (catalog["nav_examples"], f"{here}examples/"), (catalog["sdk_releases"], f"{REPO}/releases")]),
        (catalog["nav_project"], [(catalog["nav_spec"], f"{LANTERN_URL}spec/"), (catalog["footer_conformance"], f"{LANTERN_URL}conformance/"),
                                  (catalog["foot_demo"], f"{LANTERN_URL}demo/")]),
        (catalog["foot_help"], [(catalog["footer_issues"], f"{REPO}/issues"), (catalog["changelog"], f"{BLOB}/CHANGELOG.md"),
                                (catalog["foot_security"], f"{REPO}/security/policy")]),
    ], about=[catalog["foot_about"]], fine=catalog["footer_trademarks"])


def page_html(template: str, language: str, page: str, catalog: dict, data: dict, sections: dict) -> str:
    """A page of PAGES, or the 404.html of a language ("lost")."""
    lost = page == "lost"
    path = PAGES.get(page, "")
    root = "../" * ((0 if language == ENGLISH else 1) + path.count("/"))
    if lost:
        root = boreale.urlparse(SITE_URL).path  # 404.html is served at any depth
    said = {"v": data["sdk"]["release"], "draft": data["sdk"]["spec_draft"]}
    catalog = {key: text.replace("{v}", said["v"]).replace("{draft}", said["draft"]) for key, text in catalog.items()}
    title, description = (("lost_page_title", "lost_text") if lost else ("title_sdk", "description_sdk") if page == "home"
                          else (f"title_{page}", f"{page}_lede"))
    values = dict(catalog)
    values.update({
        "lang": boreale.html_lang(language), "root": root, "home": folder(language), "site": SITE_URL, "page": page,
        "url": SDK.address(language, path), "title": catalog[title], "description": boreale.attribute(catalog[description]),
        "og_locale": OG_LOCALES[language], "share_image": SDK.share_image(language, catalog["title_sdk"]),
        "theme": landscape.theme(root if page == "home" else None), "indexing": SDK.indexing(language, path, lost),
        "skip": SDK.skip(catalog), "sky": landscape.sky() if page == "home" else SDK.sky(),
        "header": page_header(language, catalog, root, page), "footer": page_footer(language, catalog, root),
        "audience": SDK.audience(root), "repo": REPO, "lantern": LANTERN_URL, "hero": "", "scripts": "", "structured": "",
        # The root's 404.html (the English one) sends a visitor reading another language to that language's 404.html
        # (boreale-site's lang.js); the site's path tells it where.
        "lost": f' data-lost="{root}"' if lost and language == ENGLISH else "",
    })
    if not lost:
        values.update({"home": home, "compare": compare, "examples": examples}[page](catalog, data, root, sections))
        values["home"] = folder(language)
        values["scripts"] = "\n".join(
            [f'<script src="{root}assets/code.js" defer data-copied="{boreale.attribute(catalog["ui_copied"])}" '
             f'data-failed="{boreale.attribute(catalog["ui_copy_failed"])}"></script>', f'<script src="{root}assets/sdk.js" defer></script>']
            + ([f'<script src="{root}assets/playground.js" defer></script>'] if page == "home" else []))
        values["structured"] = structured_data(language, catalog) if page == "home" else ""
    if lost:  # Only its title, in the sky
        values["hero"] = (f'<section class="hero hero-inner lost">\n    <h1>{catalog["lost_title"]}</h1>\n'
                          f'    <p class="lede">{catalog["lost_text"]}</p>\n    <p class="actions">'
                          f'<a class="button primary" href="{root}{folder(language)}">{catalog["lost_back"]}</a></p>\n  </section>')
    body = "" if lost else fill((SITE / f"{page}.html").read_text(encoding="utf-8"), values)
    return SDK.links_out(fill(template, {**values, "body": body})).replace("{folder}", folder(language))


def structured_data(language: str, catalog: dict) -> str:
    """What the site is, for search engines: schema.org's SoftwareSourceCode, in the page's language. A data block,
    which the Content-Security-Policy leaves alone."""
    data = {
        "@context": "https://schema.org", "@type": "SoftwareSourceCode", "name": "Lantern SDK",
        "description": catalog["description_sdk"], "url": SITE_URL + folder(language), "codeRepository": REPO,
        "programmingLanguage": [NAMES[lang] for lang in LANGS], "license": "https://spdx.org/licenses/MIT.html",
        "inLanguage": boreale.html_lang(language), "isPartOf": {"@type": "SoftwareSourceCode", "name": "Lantern", "url": LANTERN_URL},
    }
    return '<script type="application/ld+json">' + json.dumps(data, ensure_ascii=False).replace("<", "\\u003c") + "</script>"


def main() -> None:
    global VERSIONS
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = Path(sys.argv[1])
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    shutil.copytree(SITE / "assets", out / "assets")
    boreale.copy_assets(out)
    catalogs = boreale.catalogs(SITE / "i18n")
    template = (SITE / "template.html").read_text(encoding="utf-8")
    VERSIONS = boreale.latest_versions()
    data, sections = sdk_data(), spec_sections()
    for language in CODES:
        for page, path in PAGES.items():
            target = out / folder(language) / path / "index.html"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(page_html(template, language, page, catalogs[language], data, sections), encoding="utf-8")
        (out / folder(language) / "404.html").write_text(
            page_html(template, language, "lost", catalogs[language], data, sections), encoding="utf-8")
    # Each page dated by the last commit that touched the site's sources (a shallow clone dates none).
    when = boreale.changed(ROOT, "site", "sdk.json", "tools/build_site.py")
    (out / "sitemap.xml").write_text(SDK.sitemap(PAGES.values(), lastmod=dict.fromkeys(PAGES.values(), when)),
                                     encoding="utf-8")
    (out / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {SITE_URL}sitemap.xml\n", encoding="utf-8")
    if os.environ.get("SITE_NOINDEX") != "1":
        (out / "llms.txt").write_text(SDK.llms(
            "Lantern SDK", "Client and server libraries for the Lantern protocol in C++, C, Python, TypeScript, Go, Rust, Dart and C#.",
            {language: catalogs[language]["description_sdk"] for language, _, _, _ in LANGUAGES},
            [("Source code", REPO, "The SDK's repository: the libraries, the examples and the conformance tests."),
             ("Lantern", LANTERN_URL, "The protocol these libraries speak."),
             ("Specification", f"{LANTERN_URL}spec/", "The Lantern specification the libraries follow.")]), encoding="utf-8")
    host = boreale.urlparse(SITE_URL).hostname
    if host and not host.endswith("github.io"):
        (out / "CNAME").write_text(host + "\n", encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")
    print(f"build_site: {len(PAGES) * len(CODES)} pages in {out}")


VERSIONS: dict = {}
MANIFEST = json.loads((QUICKSTART / "quickstart.json").read_text(encoding="utf-8"))

if __name__ == "__main__":
    main()
