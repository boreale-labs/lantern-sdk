# Third-party notices

What the C++ library vendors, as published, never edited. Each file's
licence is also in the repository's `REUSE.toml`, and each licence's text
in `LICENSES/`.

## Monocypher 4.0.3 (in the library)

- Files: `third_party/monocypher/monocypher.c`, `monocypher.h`,
  `monocypher-ed25519.c` and `monocypher-ed25519.h` (from `src/` and
  `src/optional/` of the release), and its `LICENCE.md`.
- Used for: ed25519 (RFC 8032), with the SHA-512 of `monocypher-ed25519.c`:
  signature checks (`crypto_ed25519_check`), and the device key of SPEC.md
  § 5.4 (`crypto_ed25519_key_pair`, `crypto_ed25519_sign`); and the
  encrypted save backups of § 9.4: XChaCha20-Poly1305
  (`crypto_aead_lock`, `crypto_aead_unlock`, the IETF construction the
  specification's vectors check byte for byte) and HChaCha20
  (`crypto_chacha20_h`, for those vectors). `crypto_wipe` wipes every
  secret. Nothing else of it is called.
- From: <https://monocypher.org/download/monocypher-4.0.3.tar.gz>, checked
  against the SHA-512 the site publishes next to it:
  `40904ada5c7ee4f7741733e38b69a30a4b0561cbffba5ffe7c2dce16136d540251ec0d9056ff606510d3b5b708fb8a40db7e0870d4a0b2dc17ba2bfb880f8965`.
- One change to `monocypher.c`: the products of `s4` in `poly_block` (the four
  `(u64)s4*rr…` terms) are cast to 64 bits before they are multiplied, so that no
  scanner reads them as a 32-bit overflow. The values are 26-bit limbs, and the result is
  the same.
- Licence: `BSD-2-Clause OR CC0-1.0`, at the user's choice.
  Copyright (c) 2017-2026 Loup Vaillant, 2017-2019 Michael Savage,
  2017-2023 Fabio Scotoni.

## doctest 2.4.12 (tests only, never in the library)

- File: `third_party/doctest/doctest.h` (the single header), and its
  `LICENSE.txt`.
- From: <https://raw.githubusercontent.com/doctest/doctest/v2.4.12/doctest/doctest.h>,
  SHA-256 `94029a7d32da24a56249658147dbd2b33ff0b9ed665295cbbaf19aafff5b0ced`.
- Licence: MIT. Copyright (c) 2016-2023 Viktor Kirilov.
