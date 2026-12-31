// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The levels a server's owner gives a service (SPEC.md § 5.12).
library;

/// What the server's owner says of `app_backups`, `saves` or `groups`
/// (SPEC.md § 5.12).
enum ServiceLevel {
  /// Nothing is said of it: the default.
  optional,

  /// A client may show it as made, saying that the server proposes it.
  proposed,

  /// No device that offers it pairs without its user agreeing to it. Never of
  /// `groups`.
  required,
}
