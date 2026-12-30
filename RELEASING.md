# Releasing

One version for the whole SDK, in every language, with notes by language.
A release is made by [release-please](https://github.com/googleapis/release-please)
from the Conventional Commits on `main`, and built, attested and published
by this repository's workflows: nobody builds or uploads anything by hand.

## The version

The SDK has one [semantic version](https://semver.org/), the same for the
C++ library, the C API, the Python package, the npm package, the Dart
package, the C# NuGet packages and the Go
module (`go/version.go`; a Go module in a folder is published by a tag named
after it, `go/vX.Y.Z`, which the release will push once the module is
released: see `go/README.md`). It is the
SDK's own: it does not follow the specification's drafts, which each
library states on its own (`lantern::spec_draft`, `LANTERN_SPEC_DRAFT`,
`lantern.SPEC_DRAFT`, its README), and which the release notes list. The
first release is **0.5.0**; until
1.0.0, a change that breaks an API raises the minor version (0.5.0 to
0.6.0), anything else the patch version.

Where it is written, all by release-please (`release-please-config.json`,
`extra-files`):

| Language | Where |
|---|---|
| C++ | `cpp/CMakeLists.txt`, `project(Lantern VERSION …)`: the CMake package `Lantern` and its version file; and the version the README and `cpp/tests/consumer` ask `find_package` for |
| C | `c/include/lantern/lantern.h`, `LANTERN_VERSION_STRING` (between the markers), which `lantern_version_string()` returns and `c/CMakeLists.txt` reads for the package `LanternC`; and the version the README and `c/tests/consumer` ask `find_package` for |
| Python | `python/src/lantern/_version.py`, `__version__`, which hatchling reads for the package's version |
| TypeScript | `typescript/package.json`, and `VERSION` in `typescript/src/client/client_common.ts` (the User-Agent) |
| Rust | `rust/Cargo.toml`, `package.version`, and its copy in `rust/Cargo.lock` |
| Go | `go/version.go`, `Version` |
| Dart | `dart/pubspec.yaml`, `version`, which pub.dev publishes; `lanternVersion` in `dart/lib/src/release.dart` (the User-Agent and the demo server's version, read by the code that states one); and `dart/sqlite/pubspec.yaml`, `version`, of the package of the SQLite stores, which the release does not publish yet |
| C# | `dotnet/Directory.Build.props`, `Version`, which gives the NuGet packages theirs, and `Release.Version` in `dotnet/src/Lantern.Protocol/Release.cs` (the User-Agent); a test checks that they agree |

Each of these lines carries an `x-release-please-version` marker (or sits
between `x-release-please-start-version` and `x-release-please-end`): a
new place that states the version gets one, and an entry in
`extra-files`. Five files are made from them on the release pull request
by `release-please.yml`, since release-please cannot write them:
`typescript/package-lock.json` and `rust/Cargo.lock` (their copies of the
version), `c/abi/lantern.abi` (which records the header's version string),
`sdk.json` (which says the version to the site) and
`site/assets/sdk-playground.js` (which bundles the TypeScript library).
`python3 tools/release_versions.py` lists them all; the release refuses to
start unless each states the tag's version.

`LANTERN_C_API_VERSION` and `LANTERN_C_ABI_VERSION` are not the SDK's
version: they follow the C API's own policy (`c/README.md`).

## The flow

1. Pull requests are merged into `main` as one squashed commit whose title
   is a Conventional Commit with a scope (`feat(cpp): …`, `fix(python): …`),
   which `pr-title.yml` checks.
2. On every push to `main`, `release-please.yml` keeps a pull request
   **`chore(main): release X.Y.Z`** up to date: `CHANGELOG.md`, the version
   in every language, then the files made from them brought along.
   The usual checks run on it, and `release-check.yml` builds every part
   of the release twice. `release-gate.yml` posts the status `release-ready`
   on it: pending until the pull request has the `release-ready` label, then
   green if every library under `library/` is on a `vX.Y.Z` tag
   (`tools/release_pins.py`).
3. Merging that pull request creates the tag `vX.Y.Z` and its GitHub
   release, as a **draft**; `release-please.yml` then starts
   **`release.yml`** from the tag:
   - `meta`: the tag is a version, and every language states it;
   - `python`: the sdist and the wheel, built without isolation with the
     tools pinned by hash in `tools/release-requirements.txt`, and their
     SBOM (cyclonedx-py);
   - `npm`: the npm tarball as it will be published (without
     `"private": true`, which only keeps a checkout from being published by
     mistake), and its SBOM (`npm sbom`);
   - `dart`: the package's files as `dart pub publish` will upload them
     (`dart pub publish --to-archive`, packed again with the commit's time,
     as `lantern-dart-X.Y.Z.tar.gz`), without `publish_to: none` (which
     only keeps a checkout from being published by mistake), with the Dart
     that `dart.yml` pins, and its SBOM (`tools/sbom.py dart`: the packages
     pub resolved for the library, dev dependencies left out; it says what
     the release was built against, the day it was built, so it is not
     rebuilt later);
   - `dotnet`: the three NuGet packages, `Lantern.Protocol`,
     `Lantern.Server.AspNetCore` and `Lantern.Server.Sqlite`, as they will be published (restored from
     the lock files, `dotnet pack`, then packed again so that every entry
     carries the commit's time: `tools/repack_nupkg.py`), and an SBOM of each
     (`tools/sbom.py dotnet`, from the lock file: the packages NuGet
     restores and their SHA-512);
   - `native`: the source archive (`git archive`), and the C++ library and
     the C API built and installed for Linux x86_64 with GCC 15 (static
     and shared libraries, headers, CMake packages; without the TLS
     adapters, whose libcurl or mbedTLS is the app's), with their SBOMs
     (`tools/sbom.py`, from `cpp/THIRD_PARTY_NOTICES.md`: Monocypher inside
     the library, doctest for its tests only);
   - `attest`: `SHA256SUMS`, then GitHub's attestations, signed through
     Sigstore: SLSA build provenance for every file, and each SBOM linked
     to the files it describes; the files attached to the draft, its notes
     rewritten by language (`tools/release_notes.py`), and the release
     published: its files and its tag are then locked (immutable releases),
     so a wrong file is fixed by the next version;
   - `pypi`: the sdist and the wheel published to PyPI by trusted publishing
     (OIDC), with their PEP 740 attestations, in the `pypi` environment;
   - `npm-publish`: the tarball published to npm with its provenance, by
     trusted publishing, in the `npm` environment;
   - `pub`: the Dart package published to pub.dev by trusted publishing
     (OIDC), in the `pub` environment: built again from the tag, and
     compared file by file with the archive that was attested (pub.dev
     takes the files, not an archive, and keeps no attestation);
   - `nuget`: the three packages published to nuget.org by trusted
     publishing (OIDC), in the `nuget` environment, as they were attested
     (nuget.org keeps no attestation, and the packages are not signed with
     a certificate of ours: nuget.org signs what it hosts).

Every file is built from the tag's commit, with every timestamp at that
commit's time (`SOURCE_DATE_EPOCH`): see [Reproducing](#reproducing).

No cosign signature: the attestations are Sigstore's already, and
`SHA256SUMS` is itself attested. `gh attestation verify` checks them
([SECURITY.md](SECURITY.md#verifying-a-release)).

## Cutting a release

1. Look at the open `chore(main): release X.Y.Z` pull request: its version,
   and `CHANGELOG.md`'s entries (they are the merged pull requests' titles:
   one that reads badly is fixed by editing that pull request's title, then
   running `release-please.yml` again from the Actions tab).
2. Optionally, a summary written by hand: `.github/release-notes/X.Y.Z.md`,
   merged before the release pull request; it goes above the notes.
3. Check that the libraries follow the drafts they should: the release
   notes show each one's.
4. Add the `release-ready` label, and wait for the status of that name to
   be green.
5. Merge the release pull request (squash, its title as it is). Then
   follow `release.yml` in the Actions tab; the `pypi` and `npm`
   environments may ask for an approval.

To see what `release-please.yml` would do without doing it, start it by hand
with **dry-run**, or from another branch than `main`: the pull request and
the release it would make are written in the run's summary.

Another version than the computed one: a commit on `main` whose message
has the footer `Release-As: X.Y.Z`.

A failed run: re-run the failed jobs from the Actions tab. Or start
`release.yml` by hand (*Run workflow*, from the tag: *Use workflow from ›
Tags › vX.Y.Z*, and the same tag below): the files are built and
attested again, and attached while the release is still a draft (once it is
published, its files stay, and the run stops if a package differs from them);
with **publish**, PyPI, npm, pub.dev and NuGet too (they
refuse a version they already have, or skip it, so only the missing one goes out).

## Reproducing

```sh
tools/reproduce.sh twice python npm dart dotnet source   # built twice here, compared
tools/reproduce.sh release v0.5.0            # built at the tag, compared with the release's SHA256SUMS
```

`tools/release_build.sh` is the recipe both use, and the one the release
runs. The Python package needs the tools of
`tools/release-requirements.txt` (`pip install --require-hashes -r
tools/release-requirements.txt` in a virtual environment, then
`PYTHON=that/bin/python`); the Dart archive needs the Dart that `dart.yml` pins; the NuGet packages need the .NET SDK of `dotnet/global.json` (`build-info-dotnet.txt` says which); the npm tarball needs Node and npm, and the
release's `build-info-npm.txt` says which. The native archives come out
the same with the same compiler (GCC 15 on GitHub's ubuntu-26.04 image,
`build-info-cpp.txt`). `release-check.yml` checks every part on each pull
request that touches a library, the tools or this release chain (called by
`ci.yml`, behind its `all green` check).

The build tools are raised by hand: `hatchling` in
`python/pyproject.toml` and `tools/release-requirements.in`, then
`tools/release-requirements.txt` compiled again (the command is in the
`.in` file).

## Setting it up

What the maintainer does once, before the first release, in this order.

1. **The release GitHub App.** A GitHub App of the account (the one the
   other projects use, or a new one), installed on this repository, with
   *Contents*, *Pull requests* and *Issues*: read and write. In the
   repository's *Settings › Secrets and variables › Actions*: the variable
   `RELEASE_APP_CLIENT_ID` and the secret `RELEASE_APP_PRIVATE_KEY` (or the
   organisation's). Without them `release-please.yml` fails. A ruleset that
   protects `v*` tags lists the app as a bypass.
   Releases are immutable (*Settings › General*): release-please makes a
   draft, and `release.yml` publishes it once the files are attached.
2. **The environments**, in *Settings › Environments*: `pypi`, `npm`, `pub` and `nuget`,
   each limited to the tags `v*` (*Deployment branches and tags*), with
   the maintainer as required reviewer if each publication should wait for
   an approval.
3. **PyPI**: on <https://pypi.org/manage/account/publishing/>, a *pending
   publisher* for the project `lantern-protocol`: owner `boreale-labs`,
   repository `lantern-sdk`, workflow `release.yml`, environment `pypi`.
   The first release creates the project; no token, ever.
4. **npm, the first version.** npm trusts a workflow only for a package
   that exists, so 0.5.0 goes out with a token: a *granular access token*
   on npmjs.com (*Access Tokens › Generate New Token*), read and write on
   packages, expiring in a week, saved as the secret `NPM_TOKEN` of the
   `npm` environment (not of the repository).
5. **npm, after the first version**: in the package's settings on
   npmjs.com, *Trusted Publisher › GitHub Actions*: organization or user
   `boreale-labs`, repository `lantern-sdk`, workflow `release.yml`,
   environment `npm`; then *Publishing access*: *Require two-factor
   authentication and disallow tokens*. Revoke the token, and delete the
   `NPM_TOKEN` secret: the next releases publish by OIDC alone.
6. **pub.dev, the first version.** pub.dev trusts a workflow only for a
   package that exists, so 0.5.0 goes out with the credentials of
   `dart pub login` on a computer where the maintainer's Google account is
   signed in (it writes `~/.config/dart/pub-credentials.json`): the file's
   content saved as the secret `PUB_CREDENTIALS` of the `pub` environment
   (not of the repository). The package `lantern_protocol` is then created
   under the maintainer's account; *Admin › Transfer to a publisher* moves
   it to a verified publisher, if there is one.
7. **pub.dev, after the first version**: in the package's *Admin ›
   Automated publishing*, *Enable publishing from GitHub Actions*:
   repository `boreale-labs/lantern-sdk`, tag pattern `v{{version}}`,
   *Enable publishing from `workflow_dispatch` events* (`release.yml` is
   started that way), and *Require GitHub Actions environment*: `pub`. Then log out
   (`dart pub token remove`, and revoke the access at
   <https://myaccount.google.com/permissions>) and delete the
   `PUB_CREDENTIALS` secret: the next releases publish by OIDC alone.
8. **NuGet.** nuget.org trusts a workflow by a policy of the account, which
   a package that does not exist yet can use: no token, not even for the
   first version. On <https://www.nuget.org/> (signed in as the
   maintainer): *Trusted Publishing*, a new policy for GitHub: repository
   owner `boreale-labs`, repository `lantern-sdk`, workflow file `release.yml`,
   environment `nuget`. Then the repository's *Settings › Secrets and
   variables › Actions › Variables*: `NUGET_USER`, the profile name on
   nuget.org (not an e-mail address). The package identifiers
   `Lantern.Protocol`, `Lantern.Server.AspNetCore` and `Lantern.Server.Sqlite` are free to take:
   the first publication reserves them; a prefix reservation `Lantern.`
   (nuget.org, *Account › Reserved prefixes*) keeps others from publishing
   under that name.
