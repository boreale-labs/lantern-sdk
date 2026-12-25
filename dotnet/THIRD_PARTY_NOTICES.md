<!-- SPDX-License-Identifier: MIT -->
# Third-party notices

The C# library's source is MIT. It depends on NuGet packages outside the base class library, restored by
`dotnet restore` from the lock files and not copied into this repository:

| Package | Used for | Licence |
|---|---|---|
| `BouncyCastle.Cryptography` | Ed25519, the device keys and signed requests (SPEC.md § 5.4), and XChaCha20-Poly1305, the AEAD of encrypted saves (SPEC.md § 9.4), which .NET's own cryptography does not have | MIT, Copyright (c) 2000 - 2025 The Legion of the Bouncy Castle Inc. |
| `ZstdSharp.Port` | zstd, a coding of the server's replies (SPEC.md § 2.1), which .NET's own libraries do not have | MIT, Copyright Oleg Stepanischev 2026 |

`Lantern.Server.Sqlite`, and only a program that adds it, also depends on:

| Package | Used for | Licence |
|---|---|---|
| `Microsoft.Data.Sqlite`, `Microsoft.Data.Sqlite.Core` | The SQLite files of `SqliteActivity` and `SqliteMessages` | MIT, © Microsoft Corporation |
| `SQLitePCLRaw.bundle_e_sqlite3`, `SQLitePCLRaw.core`, `SQLitePCLRaw.config.e_sqlite3`, `SQLitePCLRaw.provider.e_sqlite3`, `SQLite` | SQLite itself (the package `SQLite`), built for each system, and its bindings | Apache-2.0, Copyright 2014-2026 SourceGear, LLC; SQLite is in the public domain |

Their licence text is in each package (`LICENSE.md`), and in the NuGet cache next to the sources. A program
that builds on this library should carry it with its own notices.
