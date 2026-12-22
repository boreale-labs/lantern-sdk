<!-- SPDX-License-Identifier: MIT -->
# Third-party notices

The Go library's source is MIT. It depends on modules outside the standard library, fetched by
the Go toolchain and not copied into this repository:

| Module | Used for | Licence |
|---|---|---|
| `golang.org/x/crypto` | XChaCha20-Poly1305, the AEAD of encrypted saves (SPEC.md § 9.4) | BSD-3-Clause, Copyright 2009 The Go Authors |
| `github.com/klauspost/compress` | the `zstd` content coding of responses (SPEC.md § 2.1, RFC 8878) | BSD-3-Clause, Copyright 2012 The Go Authors, 2019 Klaus Post and others |
| `github.com/andybalholm/brotli` | the `br` content coding of responses (SPEC.md § 2.1, RFC 7932) | MIT, Copyright 2017 Andy Balholm (a port of Google's Brotli, MIT) |
| `golang.org/x/sys` | what `x/crypto` itself needs (CPU feature detection) | BSD-3-Clause, Copyright 2009 The Go Authors |

A program that imports `server/sqlitestore`, and only that one, also builds on:

| Module | Used for | Licence |
|---|---|---|
| `modernc.org/sqlite` | SQLite, translated to Go, and its `database/sql` driver | BSD-3-Clause, Copyright 2017 The Sqlite Authors; SQLite itself is in the public domain |
| `modernc.org/libc` | what `modernc.org/sqlite` needs: the C library, in Go | BSD-3-Clause, Copyright 2017 The Libc Authors; parts from musl (MIT) and others, listed in its `LICENSE-3RD-PARTY.md` |
| `modernc.org/mathutil`, `modernc.org/memory` | what they need | BSD-3-Clause, Copyright 2014 and 2017 their authors |
| `github.com/dustin/go-humanize` | what they need | MIT, Copyright 2005-2008 Dustin Sallings |
| `github.com/google/uuid` | what they need | BSD-3-Clause, Copyright 2009, 2014 Google Inc. |
| `github.com/mattn/go-isatty` | what they need | MIT, Copyright Yasuhiro Matsumoto |
| `github.com/ncruces/go-strftime` | what they need | MIT, Copyright 2022 Nuno Cruces |
| `github.com/remyoudompheng/bigfft` | what they need | BSD-3-Clause, Copyright 2012 The Go Authors |

Their licence text is in each module (`LICENSE`), and in the Go module cache next to the sources.
A program that builds on this library should carry it with its own notices.
