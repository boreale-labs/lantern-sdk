<div align="center">

<img src=".github/readme/banner.png" alt="Lantern SDK" width="100%">

### Lantern SDK — Client and server libraries for Lantern.

**Lantern · SDK · client · server**

[![ci](https://github.com/boreale-labs/lantern-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/boreale-labs/lantern-sdk/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/boreale-labs/lantern-sdk?color=orange)](https://github.com/boreale-labs/lantern-sdk/releases)
[![Lantern draft 0.11](https://img.shields.io/badge/Lantern-draft%200.11-blue.svg)](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSES/MIT.txt)

[**Try&nbsp;it**](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme) ·
[**Documentation**](#-documentation) ·
[**Packages**](#-packages) ·
[**Quick&nbsp;start**](#-quick-start) ·
[**Specification**](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme)

</div>

---

Client and server libraries for the [Lantern protocol](https://github.com/boreale-labs/lantern), the open, versioned REST/JSON protocol between console homebrews and the library servers people run at home for their own games. The specification lives at [lantern.boreale.dev](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme) and is pinned here as a submodule; the libraries share the same types, generated from its schemas.

> [!WARNING]
> **A draft.** The protocol is a draft (0.11) and these APIs change until 1.0. The libraries are complete for the draft and pass its conformance suite in CI. The versions are on [the releases page](https://github.com/boreale-labs/lantern-sdk/releases); no package is on a registry (PyPI, npm, pub.dev, NuGet, crates.io) yet.

## ✨ Features

- 📱 **A whole client** — pairing with a device key, requests signed by it (RFC 9421), listings, `missing`, verified and resumable downloads, writes, events, mirrors and peers, sync, end-to-end encrypted saves, differential updates, static libraries.
- 🖥️ **A server toolkit** — add Lantern to an existing server (Flask, FastAPI, Hono or `node:http`) or to your own, up to **Lantern Core +titles +homebrew +saves +cheats +requests +admin +events +peers +sync +encrypted_saves +deltas**.
- 🧬 **One set of types** — generated from the specification's schemas, the same in every language.
- 🛡️ **Distrustful by default** — HTTPS with the server's key pinned, a `.part` file renamed only when the SHA-256 matches, a `schema` newer than the library's treated as absent.
- 🧪 **Tested against the worst** — every server passes the specification's conformance suite, every client a deliberately malicious test server, in CI, for every language.
- 🔗 **Swift and Kotlin too** — a thin, stable C ABI over the C++ client, checked in CI.
- 🗂️ **Static libraries** — a read-only library as JSON files (GitHub Pages, a NAS, a USB stick), and the generator that writes it.
- 🔏 **Signed releases** — built from the tag by CI, reproducibly, with an SBOM and SLSA provenance.

## 📦 Packages

| Folder | Language | What it is |
|---|---|---|
| [`cpp/`](cpp/README.md) | C++23 | The client of consoles and of apps built with [Aurore](https://github.com/boreale-labs/Aurore), a server core and a peer's side; libcurl and mbedTLS transports |
| [`c/`](c/README.md) | C | A C ABI over the C++ client, for Swift and Kotlin (JNI); documents read through accessors generated from the schemas |
| [`python/`](python/README.md) | Python 3.11+ | `lantern-protocol`: the client (sync and async), a server toolkit with Flask and FastAPI adapters, the generator of static libraries, the malicious test server |
| [`typescript/`](typescript/README.md) | TypeScript | `lantern-protocol`: the client for browsers and Node, with no runtime dependency, and a server toolkit for Node and web Requests (Hono) |
| [`go/`](go/README.md) | Go 1.26+ | `github.com/boreale-labs/lantern-sdk/go`: the client, a server for any `http.Handler` router, and static libraries, with a `lantern-static` command |
| [`rust/`](rust/README.md) | Rust 1.90+ | `lantern-protocol`: the client over a `Transport`, a server toolkit (axum), and the generator of static libraries, with cargo features for each part |
| [`dotnet/`](dotnet/README.md) | .NET 10+ | `Lantern.Protocol` (NuGet): the client over `HttpClient`, a server toolkit for ASP.NET Core, and static libraries |
| [`dart/`](dart/README.md) | Dart 3.10+ (Flutter included) | `lantern_protocol`: the client for `dart:io` and the browser, a server toolkit over `dart:io` or `shelf`, and the generator of static libraries |

Each folder's README has the details: installing, every call, the families it covers, what is not there yet.

## 🚀 Quick start

Read a library, in each language. Servers and names are made up.

<details open>
<summary><b>Python</b></summary>

```sh
pip install ./lantern_protocol-<version>-py3-none-any.whl   # from the releases page
```

```python
import lantern

with lantern.LanternClient(
    "https://shelf.example.org/", platform="switch", user_agent="MyShelf/1.0", token=TOKEN
) as client:
    hello = client.handshake()                 # the server, the account, the families offered
    for app in client.iter_apps(type="base"):  # every page, cursor by cursor
        print(app.name, app.version_code)
```

</details>

<details>
<summary><b>TypeScript</b></summary>

```sh
npm install ./lantern-protocol-<version>.tgz   # from the releases page
```

```ts
import { NodeLanternClient } from "lantern-protocol/node";

const client = new NodeLanternClient("https://shelf.example.org/", {
  platform: "switch",
  userAgent: "MyShelf/1.0",
  token: TOKEN,
});
const hello = await client.handshake(); // the server, the account, the families offered
for await (const app of client.iterApps({ type: "base" })) console.log(app.name, app.version_code);
```

</details>

<details>
<summary><b>C++</b></summary>

```sh
cd cpp && cmake --workflow --preset dev   # configure, build, run the tests
```

```cpp
lantern::ClientConfig config;
config.origin     = "https://shelf.example.org";
config.user_agent = "MyShelf/1.0";
config.platform   = "switch";
auto client = lantern::Client::create(transport, config);

const auto server = client->handshake();   // name, base path, features
const auto page   = client->apps();
```

A complete example, with paging and a verified download: [`cpp/examples/read_library.cpp`](cpp/examples/read_library.cpp).

</details>

More: [`python/examples/`](python/examples/), [`typescript/examples/`](typescript/examples/), [`cpp/examples/`](cpp/examples/), [`c/examples/`](c/examples/).

<details>
<summary><b>Add Lantern to a Flask app</b></summary>

```python
from flask import Flask
from lantern.server import Account, LanternApp, MemoryLibrary
from lantern.server.flask import init_app

library = MemoryLibrary(base="/api/lantern")   # or your own Library: apps, titles, files…
app = Flask(__name__)
init_app(app, LanternApp(library, uid=SERVER_UID, name="Living room shelf", authenticate=authenticate, secret=SECRET))
```

FastAPI is `lantern.server.fastapi.include(app, lantern_app)`; in Node, `LanternApp` runs on `node:http` or on any framework of web Requests.

</details>

## 🧩 Families by language

Each language's README says which families of the specification (SPEC.md § 4.2) it reads as a client and which it serves: [C++](cpp/README.md#families), [C](c/README.md#families), [Python](python/README.md#families), [TypeScript](typescript/README.md#families), [Go](go/README.md#families), [Rust](rust/README.md#families), [Dart](dart/README.md#families), [C#](dotnet/README.md#families). [The SDK's page](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme) shows them side by side, with the versions, the levels each server reaches and the examples.

CI checks these tables ([`tools/check_matrix.py`](tools/check_matrix.py)): a server marked ✓ is one whose conformance suite runs in CI; a client of Go, Rust, Dart or C# marked ✓ is one whose calls are all tested. The page is built from `sdk.json`, which [`tools/site_data.py`](tools/site_data.py) writes from the sources.

## 📦 Install

The versions are on [the releases page](https://github.com/boreale-labs/lantern-sdk/releases), since 0.5.0, and **on no registry yet**: download the file of your language and install it from there.

```sh
pip install ./lantern_protocol-<version>-py3-none-any.whl
npm install ./lantern-protocol-<version>.tgz
```

Rust and Dart can name the release's tag, `v<version>`, in a Git dependency instead ([Rust](rust/README.md), [Dart](dart/README.md)), and C# adds the downloaded folder as a NuGet source ([C#](dotnet/README.md)). The Go module has no version tag yet ([Go](go/README.md)).

One version for the whole SDK, the same in every language, with notes by language: the C++ library and the C API as source and as CMake packages built for Linux x86_64, the Python, npm and Dart packages, and the NuGet packages of C#. PyPI, npm, pub.dev and NuGet will come later, under the names `lantern-protocol`, `lantern_protocol` (Dart) and `Lantern.Protocol`. Every file is built by this repository's CI from the tag, reproducibly, with its SBOM, and attested (SLSA build provenance, through Sigstore); the registries will get the packages by trusted publishing, without any token. [SECURITY.md](SECURITY.md#verifying-a-release) says how to check a file, [RELEASING.md](RELEASING.md) how a release is made.

## 🎮 Try it first

[The SDK's website](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme) runs the TypeScript client and server in your browser, over a made-up library: nothing leaves the page.

## 📖 Documentation

The website first: [sdk.lantern.boreale.dev](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme) (every library, the families it covers, the same call in each language), then [the protocol's](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme). Each folder's README (see [Packages](#-packages)) has the details, and [RELEASING.md](RELEASING.md) says how a release is made.

## 🤝 Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) · [Releasing](RELEASING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Security](SECURITY.md)

Issues and pull requests go on this repository. A change to the protocol itself is proposed in [the specification's repository](https://github.com/boreale-labs/lantern). A security flaw is reported privately, as [SECURITY.md](SECURITY.md) says.

## 🧭 How it's made

[![Human-led, AI-assisted](https://raw.githubusercontent.com/boreale-labs/boreale/main/branding/badge-ai.svg)](https://boreale.dev/how/?utm_source=github&utm_medium=readme)

Lantern SDK is built by [JigSawFr](https://github.com/JigSawFr), a full-stack
engineer who has shipped production software for years, with AI coding
assistants as part of the toolbox.

- **I decide**: architecture, scope, what ships and what doesn't.
- **AI helps write**: first drafts of code and tests, docs, and the translations.
- **I review everything**: every change is read, tested and signed before it
  reaches `main`.

Nothing in these libraries calls an AI service. More on [boreale.dev](https://boreale.dev/how/?utm_source=github&utm_medium=readme).

## 📜 License and credits

**MIT**, see [`LICENSES/MIT.txt`](LICENSES/MIT.txt); every file says its licence ([REUSE](https://reuse.software/)). Maintained by [JigSawFr](https://github.com/JigSawFr), part of [Boréale](https://boreale.dev/?utm_source=github&utm_medium=readme) with [PlayGuard](https://github.com/boreale-labs/PlayGuard), [Pulka](https://github.com/boreale-labs/Pulka) and [Aurore](https://github.com/boreale-labs/Aurore).

The C++ library vendors [Monocypher](https://monocypher.org/) (BSD-2-Clause or CC0) and, for its tests, [doctest](https://github.com/doctest/doctest) (MIT): see [`cpp/THIRD_PARTY_NOTICES.md`](cpp/THIRD_PARTY_NOTICES.md).
