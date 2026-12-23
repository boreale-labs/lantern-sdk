<div align="center">

<picture>
  <source media="(prefers-color-scheme: light)" srcset=".github/readme/banner-light.webp">
  <img src=".github/readme/banner-dark.webp" alt="Lantern SDK: speak Lantern from your own code" width="100%">
</picture>

### Lantern SDK — Client and server libraries for Lantern.

Lantern is the open protocol between a game library and the consoles that read it.<br>
A few lines read a library, a few more serve yours, in eight languages.

[![Latest release](https://img.shields.io/github/v/release/boreale-labs/lantern-sdk?label=release&color=blue)](https://github.com/boreale-labs/lantern-sdk/releases)
[![Lantern draft 0.11](https://img.shields.io/badge/Lantern-draft%200.11-8A5CFF.svg)](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSES/MIT.txt)

[**Run&nbsp;it&nbsp;in&nbsp;your&nbsp;browser**](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme) ·
[**Packages**](#packages) ·
[**Compare&nbsp;the&nbsp;languages**](https://sdk.lantern.boreale.dev/compare/?utm_source=github&utm_medium=readme) ·
[**The&nbsp;protocol**](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme)

</div>

## Read your first library

The library below is public and its games are made up, so there is no server to set up. Download the Python package from [the releases page](https://github.com/boreale-labs/lantern-sdk/releases/latest), then:

```sh
pip install ./lantern_protocol-<version>-py3-none-any.whl
```

```python
from lantern.static import StaticLibrary

with StaticLibrary("https://lantern.boreale.dev/demo/") as library:
    print(library.handshake().name)
    for app in library.iter_apps("switch"):
        print(app.type, app.name)
```

```text
Lantern demo library
base Frostline Tales
update Frostline Tales
dlc Frostline Tales: Harbor Pack
base Glacier Post
…
```

[The same program in C++, C, TypeScript, Go, Rust, Dart and C#](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme), each with its install.

## Serve your own

The same package answers as a server. In a Flask app:

```python
from flask import Flask
from lantern.server import Account, LanternApp, MemoryLibrary
from lantern.server.flask import init_app

library = MemoryLibrary(base="/api/lantern")   # or your own Library: apps, titles, files…
app = Flask(__name__)
init_app(app, LanternApp(library, uid=SERVER_UID, name="Living room shelf", authenticate=authenticate, secret=SECRET))
```

FastAPI is `lantern.server.fastapi.include(app, lantern_app)`; in Node, `LanternApp` runs on `node:http` or on any framework of web Requests. The other languages have theirs, to put in front of the files you have.

## The hard parts are already written

- **Downloads you can trust.** A download resumes where it stopped, and the file takes its final name only once its SHA-256 matches.
- **Pairing without a password.** The device shows a code and someone approves it. From then on, every request is signed with the device's own key.
- **Servers that lie are refused.** A changed key, a wrong digest or a malformed document stops with a clear error.
- **Saves only their owner can read.** A save can be encrypted on the device before it leaves: the server keeps it without being able to open it.
- **No server needed.** A library can be a folder of JSON files, on GitHub Pages, a NAS or a USB stick, and the SDK writes it.
- **One test suite for all.** Every server passes the protocol's own conformance suite, and every client runs against a server built to deceive it, at every change.

> [!WARNING]
> **The protocol is a draft (0.11), so calls can still change before 1.0.** Each release says what changed. No package is on a registry (PyPI, npm, pub.dev, NuGet, crates.io) yet.

## Packages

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

Examples to run: [Python](python/examples/), [TypeScript](typescript/examples/), [C++](cpp/examples/), [C](c/examples/).

### What each language covers

Each language's README says which families of the specification (SPEC.md § 4.2) it reads as a client and which it serves: [C++](cpp/README.md#families), [C](c/README.md#families), [Python](python/README.md#families), [TypeScript](typescript/README.md#families), [Go](go/README.md#families), [Rust](rust/README.md#families), [Dart](dart/README.md#families), [C#](dotnet/README.md#families). [The SDK's page](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme) shows them side by side, with the versions, the levels each server reaches and the examples.

CI checks these tables ([`tools/check_matrix.py`](tools/check_matrix.py)): a server marked ✓ is one whose conformance suite runs in CI; a client of Go, Rust, Dart or C# marked ✓ is one whose calls are all tested. The page is built from `sdk.json`, which [`tools/site_data.py`](tools/site_data.py) writes from the sources.

## Install

The versions are on [the releases page](https://github.com/boreale-labs/lantern-sdk/releases), since 0.5.0, and **on no registry yet**: download the file of your language and install it from there.

```sh
pip install ./lantern_protocol-<version>-py3-none-any.whl
npm install ./lantern-protocol-<version>.tgz
```

Rust and Dart can name the release's tag, `v<version>`, in a Git dependency instead ([Rust](rust/README.md), [Dart](dart/README.md)), and C# adds the downloaded folder as a NuGet source ([C#](dotnet/README.md)). The Go module has no version tag yet ([Go](go/README.md)).

One version for the whole SDK, the same in every language, with notes by language: the C++ library and the C API as source and as CMake packages built for Linux x86_64, the Python, npm and Dart packages, and the NuGet packages of C#. PyPI, npm, pub.dev and NuGet will come later, under the names `lantern-protocol`, `lantern_protocol` (Dart) and `Lantern.Protocol`. Every file is built by this repository's CI from the tag, reproducibly, with its SBOM, and attested (SLSA build provenance, through Sigstore); the registries will get the packages by trusted publishing, without any token. [SECURITY.md](SECURITY.md#verifying-a-release) says how to check a file, [RELEASING.md](RELEASING.md) how a release is made.

## Documentation

The website first: [sdk.lantern.boreale.dev](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme) (every library, the families it covers, the same call in each language), then [the protocol's](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme). Each folder's README (see [Packages](#packages)) has the details, and [RELEASING.md](RELEASING.md) says how a release is made.

## Contributing

[![ci](https://github.com/boreale-labs/lantern-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/boreale-labs/lantern-sdk/actions/workflows/ci.yml)

[CONTRIBUTING.md](CONTRIBUTING.md) · [Releasing](RELEASING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Security](SECURITY.md)

Issues and pull requests go on this repository. A change to the protocol itself is proposed in [the specification's repository](https://github.com/boreale-labs/lantern). A security flaw is reported privately, as [SECURITY.md](SECURITY.md) says.

## How it's made

[![Human-led, AI-assisted](https://raw.githubusercontent.com/boreale-labs/boreale/main/branding/badge-ai.svg)](https://boreale.dev/how/?utm_source=github&utm_medium=readme)

Lantern SDK is built by [JigSawFr](https://github.com/JigSawFr), a full-stack
engineer who has shipped production software for years, with AI coding
assistants as part of the toolbox.

- **I decide**: architecture, scope, what ships and what doesn't.
- **AI helps write**: first drafts of code and tests, docs, and the translations.
- **I review everything**: every change is read, tested and signed before it
  reaches `main`.

Nothing in these libraries calls an AI service. More on [boreale.dev](https://boreale.dev/how/?utm_source=github&utm_medium=readme).

## License and credits

**MIT**, see [`LICENSES/MIT.txt`](LICENSES/MIT.txt); every file says its licence ([REUSE](https://reuse.software/)). Maintained by [JigSawFr](https://github.com/JigSawFr), part of [Boréale](https://boreale.dev/?utm_source=github&utm_medium=readme) with [PlayGuard](https://github.com/boreale-labs/PlayGuard), [Pulka](https://github.com/boreale-labs/Pulka) and [Aurore](https://github.com/boreale-labs/Aurore).

The C++ library vendors [Monocypher](https://monocypher.org/) (BSD-2-Clause or CC0) and, for its tests, [doctest](https://github.com/doctest/doctest) (MIT): see [`cpp/THIRD_PARTY_NOTICES.md`](cpp/THIRD_PARTY_NOTICES.md).
