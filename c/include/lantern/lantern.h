/*
 * Lantern's C API: a thin, stable C ABI over the C++23 client library
 * (cpp/), for Swift, Kotlin (through JNI) and any language with a C FFI.
 * It follows the specification's draft 0.5 (SPEC.md).
 *
 * C11 or later, and C++ (extern "C"). The rules every function keeps, which
 * c/README.md explains at length:
 *
 * - Errors: a function that can fail returns a lantern_status, LANTERN_OK
 *   (0) or a negative LANTERN_ERROR_*; its last argument, a lantern_error*
 *   the caller may leave NULL, then says what went wrong (the problem+json
 *   of SPEC.md § 12 when the server sent one). LANTERN_ABSENT (1) is not an
 *   error: a document of a newer `schema` than this library reads (§ 3.2),
 *   for which *out is NULL.
 * - Strings given to the library are UTF-8 and NUL-terminated (`const
 *   char*`; NULL is the empty string), unless a size goes with them. Strings
 *   the library gives are lantern_str, UTF-8 with their size, and always
 *   NUL-terminated at data[size] too (data is never NULL); they are
 *   borrowed from the object they come from and live as long as it does.
 * - Ownership: a function that gives an object through an `**out`
 *   argument gives it to the caller, who frees it with the matching
 *   lantern_*_free() (each accepts NULL). Every other pointer the library
 *   gives (a `const T*` result, a lantern_str) is borrowed from the object
 *   it was asked of. Objects the caller passes in (a transport, a store, a
 *   trust…) are borrowed by the library and must outlive what holds them.
 * - Memory: every allocation goes through the lantern_allocator the caller
 *   gives, or the C++ default resource (operator new) when it gives none.
 * - Structs passed by pointer begin with `size_t struct_size`, which the
 *   caller sets to sizeof the struct it was compiled with (LANTERN_INIT
 *   does): a later version only appends members, and reads or writes no
 *   further than struct_size. Structs passed in arrays (lantern_header,
 *   lantern_installed_app…) are frozen: a change makes a new one.
 * - Threads: a lantern_client is used by one thread at a time; see
 *   c/README.md.
 */
#ifndef LANTERN_LANTERN_H
#define LANTERN_LANTERN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
/* x-release-please-start-version: release-please writes the SDK's version below (RELEASING.md) */

/* Versions. LANTERN_C_API_VERSION goes up by one with each release that
 * adds to the API (functions, members appended to a struct, constants);
 * nothing is ever removed or changed while LANTERN_C_ABI_VERSION, the
 * shared library's SONAME version, stays the same. */
#define LANTERN_C_API_VERSION 69
#define LANTERN_C_ABI_VERSION 1
#define LANTERN_VERSION_STRING "0.5.0"
#define LANTERN_SPEC_DRAFT "0.11"

/* x-release-please-end */

/* LANTERN_API marks what the library exports, and nothing else is. A
 * program that links the static library on Windows defines
 * LANTERN_C_STATIC (CMake's Lantern::c_static does). */
#if defined(_WIN32) || defined(__CYGWIN__)
#if defined(LANTERN_C_BUILD)
#define LANTERN_API __declspec(dllexport)
#elif defined(LANTERN_C_STATIC)
#define LANTERN_API
#else
#define LANTERN_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define LANTERN_API __attribute__((visibility("default")))
#else
#define LANTERN_API
#endif

/* A struct of this API with its struct_size set and everything else zero
 * (the defaults): `lantern_client_config config = LANTERN_INIT(lantern_client_config);` */
// clang-format off
#if defined(__cplusplus)
#define LANTERN_INIT(type) ([] { type value_ {}; value_.struct_size = sizeof(type); return value_; }())
#else
#define LANTERN_INIT(type) ((type) { .struct_size = sizeof(type) })
#endif
// clang-format on

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------------------------------------------------------- Basics */

/* The API version the library was built with: an app compiled against a
 * header of version N checks lantern_version() >= N before it calls what
 * version N added. */
LANTERN_API uint32_t lantern_version(void);
/* "0.5.0", and "0.5", the specification's draft it follows. */
LANTERN_API const char* lantern_version_string(void);
LANTERN_API const char* lantern_spec_draft(void);

/* A string the library gives: UTF-8, `size` bytes, NUL-terminated at
 * data[size], borrowed. */
typedef struct lantern_str
{
    const char* data;
    size_t size;
} lantern_str;

/* What a function returns. */
typedef int32_t lantern_status;
enum
{
    LANTERN_OK = 0,
    /* A document of a newer `schema` (SPEC.md § 3.2): *out is NULL, not an error. */
    LANTERN_ABSENT = 1,
    /* The server answered with an error status (problem+json, § 12). */
    LANTERN_ERROR_PROTOCOL = -1,
    /* The request did not reach the server, or its answer was cut. */
    LANTERN_ERROR_TRANSPORT = -2,
    /* A document or header the protocol does not allow. */
    LANTERN_ERROR_INVALID_RESPONSE = -3,
    /* Beyond § 13's limits, or the app's lower ones. */
    LANTERN_ERROR_LIMIT = -4,
    /* A size or SHA-256 that does not match: the download is refused. */
    LANTERN_ERROR_INTEGRITY = -5,
    /* A homebrew signature that does not verify, or a changed key. */
    LANTERN_ERROR_SIGNATURE = -6,
    /* A manifest, path or package the client must refuse (§ 8.3, § 8.6),
     * or a server key that is not the one pinned (§ 5.3). */
    LANTERN_ERROR_REFUSED = -7,
    /* A family the server does not offer, a platform with no profile, a
     * transport this build does not have. */
    LANTERN_ERROR_UNSUPPORTED = -8,
    /* An argument the protocol, or this API, does not allow. */
    LANTERN_ERROR_USAGE = -9,
    /* The app's sink, key store or credential store failed. */
    LANTERN_ERROR_STORAGE = -10,
    /* The memory budget (lantern_limits.max_memory) is spent. */
    LANTERN_ERROR_MEMORY = -11
};
/* "ok", "absent", "protocol", "transport"…; "" for another value. */
LANTERN_API const char* lantern_status_name(lantern_status status);

/* The error codes of SPEC.md § 12. */
typedef int32_t lantern_code;
enum
{
    LANTERN_CODE_NONE               = 0,
    LANTERN_CODE_BAD_REQUEST        = 1,
    LANTERN_CODE_KEY_REQUIRED       = 2,
    LANTERN_CODE_UNAUTHORIZED       = 3,
    LANTERN_CODE_SIGNATURE_REQUIRED = 4,
    LANTERN_CODE_SIGNATURE_INVALID  = 5,
    LANTERN_CODE_SIGNATURE_EXPIRED  = 6,
    LANTERN_CODE_SIGNATURE_REPLAYED = 7,
    LANTERN_CODE_FORBIDDEN          = 8,
    LANTERN_CODE_ACCOUNT_FROZEN     = 9,
    LANTERN_CODE_NOT_FOUND          = 10,
    LANTERN_CODE_CONFLICT           = 11,
    LANTERN_CODE_GONE               = 12,
    LANTERN_CODE_TOO_LARGE          = 13,
    LANTERN_CODE_UNSUPPORTED_SCHEMA = 14,
    LANTERN_CODE_DIGEST_MISMATCH    = 15,
    LANTERN_CODE_SLOW_DOWN          = 16,
    LANTERN_CODE_INTERNAL           = 17,
    LANTERN_CODE_UNAVAILABLE        = 18,
    /* A code of a later version: act on effective_code. */
    LANTERN_CODE_UNKNOWN = 19,
    /* 412: a sync write whose If-Match is not the collection's rev (§ 20.4); since API 2 */
    LANTERN_CODE_PRECONDITION_FAILED = 20,
    /* 503: the server is in maintenance (§ 4.4), ask again after retry_after seconds; since API 43 */
    LANTERN_CODE_MAINTENANCE = 21,
    /* 503: the file waits for its turn (§ 25), ask again after retry_after seconds; since API 46 */
    LANTERN_CODE_QUEUED = 22,
    /* 403: the server requires a choice of telemetry that this device's user did not agree to, or no longer
     * shares (§ 5.10): lantern_client_get_asks() says which; since API 59 */
    LANTERN_CODE_AGREEMENT_REQUIRED = 23,
    /* 403: the server does not take plain HTTP from here (§ 2.6); since API 64 */
    LANTERN_CODE_HTTPS_REQUIRED = 24
};
/* The code's name as § 12 writes it ("account_frozen"); "" for none. */
LANTERN_API const char* lantern_code_name(lantern_code code);
/* A code from its name; LANTERN_CODE_UNKNOWN for a name § 12 does not have. */
LANTERN_API lantern_code lantern_code_from_name(const char* name);
/* The code an HTTP status implies (§ 12's table). */
LANTERN_API lantern_code lantern_code_for_status(uint16_t status);

/* What went wrong. Fixed-size, nothing to free; the texts are bounded,
 * NUL-terminated and free of control characters, ready to show. */
typedef struct lantern_error
{
    size_t struct_size;
    /* The category: one of LANTERN_ERROR_*. */
    lantern_status status;
    /* The code as the server wrote it (LANTERN_CODE_UNKNOWN for one of a
     * later version, NONE for none or for a local error)… */
    lantern_code code;
    /* …and the one to act on: the server's, or what its status implies. */
    lantern_code effective_code;
    /* The HTTP status, 0 for a local error. */
    uint16_t http_status;
    /* Retry-After in seconds, on a 429 or a 503; 0: none given. */
    uint32_t retry_after;
    /* The code exactly as the server wrote it, unknown ones included. */
    char code_text[33];
    char title[97];
    char detail[201];
} lantern_error;
/* Sets struct_size and clears the rest. */
LANTERN_API void lantern_error_init(lantern_error* error);
/* For a callback of the app (a transport's send, a store's load): sets
 * `status` and `detail` (cut to fit), which the library takes as the
 * error it returns. */
LANTERN_API void lantern_error_set(lantern_error* error, lantern_status status, const char* detail);

/* Where the library's memory comes from. `allocate` returns `size` bytes
 * aligned on `alignment` (a power of two); it must not fail: return NULL
 * and the program ends, as a C++ allocation without exceptions does. The
 * library stays within lantern_limits.max_memory per document read, so an
 * allocator sized for it never runs out first. Both are called from
 * whichever thread uses the objects, so they must be thread-safe when
 * objects live on several threads. The allocator must outlive every object
 * made with it; the library copies the struct. */
typedef struct lantern_allocator
{
    size_t struct_size;
    void* user;
    void* (*allocate)(void* user, size_t size, size_t alignment);
    void (*deallocate)(void* user, void* pointer, size_t size, size_t alignment);
} lantern_allocator;

/* SPEC.md § 13's limits on each document read; zero members keep § 13's
 * (32 MiB, depth 16, 4 KiB strings, 64 MiB of memory). */
typedef struct lantern_limits
{
    size_t struct_size;
    size_t max_document;
    size_t max_depth;
    size_t max_string;
    size_t max_memory;
} lantern_limits;

/* A string the library made, owned by the caller. */
typedef struct lantern_string lantern_string;
LANTERN_API lantern_str lantern_string_view(const lantern_string* string);
LANTERN_API void lantern_string_free(lantern_string* string);

/* A list of strings the library made, owned by the caller. */
typedef struct lantern_strings lantern_strings;
LANTERN_API size_t lantern_strings_count(const lantern_strings* strings);
LANTERN_API lantern_str lantern_strings_at(const lantern_strings* strings, size_t index);
LANTERN_API void lantern_strings_free(lantern_strings* strings);

#ifdef __cplusplus
}
#endif

/* The documents of the protocol (generated from spec/schemas). */
#include "lantern_documents.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------ Digests */

/* SHA-256 of `size` bytes. */
LANTERN_API void lantern_sha256(const uint8_t* bytes, size_t size, uint8_t out[32]);
/* 64 lower-case hex digits and a NUL. */
LANTERN_API void lantern_digest_to_hex(const uint8_t digest[32], char out[65]);
/* Exactly 64 lower-case hex digits (SPEC.md's form); false for anything else. */
LANTERN_API bool lantern_digest_from_hex(const char* hex, uint8_t out[32]);
/* RFC 9530's field (Repr-Digest, Content-Digest): "sha-256=:<base64>:", and a NUL. */
LANTERN_API void lantern_format_digest_field(const uint8_t digest[32], char out[55]);
typedef int32_t lantern_digest_field;
enum
{
    LANTERN_DIGEST_FIELD_SHA256    = 0, /* a well-formed sha-256 member, in *out */
    LANTERN_DIGEST_FIELD_ABSENT    = 1, /* no sha-256 member */
    LANTERN_DIGEST_FIELD_MALFORMED = 2
};
LANTERN_API lantern_digest_field lantern_parse_digest_field(const char* value, uint8_t out[32]);
/* The short fingerprint of § 5.3 and § 8.4, for people: the first 16 hex
 * digits of `digest`, upper case, in groups of 4 ("3F9A 1C07 B2E4 55D0"),
 * and a NUL. Show it for a server's SPKI next to a pairing code. */
LANTERN_API void lantern_short_form(const uint8_t digest[32], char out[20]);

/* ------------------------------------------------- The server's key (§ 5.3) */

/* The SHA-256 of a certificate's SubjectPublicKeyInfo, from its DER or the
 * first CERTIFICATE of a PEM text. */
LANTERN_API lantern_status lantern_spki_sha256(
    const uint8_t* certificate_der, size_t size, uint8_t out[32], lantern_error* error);
LANTERN_API lantern_status lantern_spki_sha256_pem(const char* pem, uint8_t out[32], lantern_error* error);

/* What a TLS transport checks of the certificate a server shows: the CA
 * store, a pin, or, before pairing only, any key, recorded. A transport
 * of the library asks it by itself; an app's own (URLSession, OkHttp)
 * calls lantern_trust_accept_certificate() once per connection. */
typedef struct lantern_trust lantern_trust;
typedef int32_t lantern_trust_mode;
enum
{
    LANTERN_TRUST_CA         = 0,
    LANTERN_TRUST_PINNED     = 1,
    LANTERN_TRUST_UNVERIFIED = 2
};
LANTERN_API lantern_status lantern_trust_create(
    const lantern_allocator* allocator, lantern_trust** out, lantern_error* error);
LANTERN_API void lantern_trust_free(lantern_trust* trust);
LANTERN_API void lantern_trust_require_ca(lantern_trust* trust);
LANTERN_API void lantern_trust_pin(lantern_trust* trust, const uint8_t spki_sha256[32]);
LANTERN_API void lantern_trust_allow_unverified(lantern_trust* trust);
LANTERN_API lantern_trust_mode lantern_trust_get_mode(const lantern_trust* trust);
/* False when there is none. */
LANTERN_API bool lantern_trust_get_pin(const lantern_trust* trust, uint8_t out[32]);
/* The SHA-256 of the SPKI the last connection showed. */
LANTERN_API bool lantern_trust_get_seen(const lantern_trust* trust, uint8_t out[32]);
/* Goes up each time the mode or the pin changes. */
LANTERN_API uint32_t lantern_trust_get_generation(const lantern_trust* trust);
/* True to go on with the connection. */
LANTERN_API bool lantern_trust_accept(
    lantern_trust* trust, const uint8_t* spki_der, size_t size, bool ca_verified);
LANTERN_API bool lantern_trust_accept_certificate(
    lantern_trust* trust, const uint8_t* certificate_der, size_t size, bool ca_verified);

/* What an invitation's link carries (§ 5.5). */
typedef struct lantern_invitation_link
{
    size_t struct_size;
    char code[33];
    /* The whole fingerprint of the server's key, to pin without asking. */
    bool has_spki;
    uint8_t spki[32];
} lantern_invitation_link;
LANTERN_API lantern_status lantern_parse_invitation_link(
    const char* link, lantern_invitation_link* out, lantern_error* error);
LANTERN_API bool lantern_is_pairing_code(const char* code);
LANTERN_API bool lantern_is_invitation_code(const char* code);

/* ---------------------------------------------------- The app's callbacks */

/* Each callback object is made from a struct of function pointers and a
 * `user` context the library passes back; `release`, when set, is called
 * with `user` when the object is freed. Callbacks are called on the thread
 * that called the library, during that call, never later. A callback that
 * fails returns an error status (LANTERN_ERROR_STORAGE, …) and may say why
 * with lantern_error_set() where it is given a lantern_error. */

/* Cryptographic random bytes: SecRandomCopyBytes, SecureRandom,
 * getrandom(), BCryptGenRandom, a console's own generator. */
typedef struct lantern_random_callbacks
{
    size_t struct_size;
    void* user;
    lantern_status (*fill)(void* user, uint8_t* out, size_t size);
    void (*release)(void* user);
} lantern_random_callbacks;
typedef struct lantern_random lantern_random;
LANTERN_API lantern_status lantern_random_create(const lantern_random_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_random** out, lantern_error* error);
/* The operating system's generator (getrandom/getentropy, arc4random_buf
 * on Apple's systems, BCryptGenRandom on Windows); UNSUPPORTED elsewhere. */
LANTERN_API lantern_status lantern_random_create_system(
    const lantern_allocator* allocator, lantern_random** out, lantern_error* error);
LANTERN_API void lantern_random_free(lantern_random* random);

/* The time a signature is made at, in Unix seconds. */
typedef struct lantern_clock_callbacks
{
    size_t struct_size;
    void* user;
    int64_t (*unix_seconds)(void* user);
    void (*release)(void* user);
} lantern_clock_callbacks;
typedef struct lantern_clock lantern_clock;
LANTERN_API lantern_status lantern_clock_create(const lantern_clock_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_clock** out, lantern_error* error);
LANTERN_API void lantern_clock_free(lantern_clock* clock);

/* What a paired device keeps for a server, by its uid (§ 5): its token, the
 * device key's seed when the token is bound (§ 5.4), the server key pinned
 * (§ 5.3). The token and the seed are secrets: keep them in the keychain
 * or the keystore, never in a log. */
typedef struct lantern_credentials
{
    size_t struct_size;
    lantern_str token;
    bool has_key;
    uint8_t key_seed[32];
    bool has_spki;
    uint8_t spki[32];
    /* Since API 60. The origin it was paired at, set by lantern_client_poll_pairing(): keep it with the rest,
     * it says which server the key may be sent to again (L-5.4-18). Empty for what was kept without it. */
    lantern_str origin;
} lantern_credentials;
/* Where a store's load() puts what it kept (copied at once). */
typedef struct lantern_credentials_sink lantern_credentials_sink;
/* Lifetime: the sink is valid only inside the load() call that received it.
 * Keeping the pointer after load() returns, or using it from another thread,
 * is undefined behaviour (it points to the library's stack). Same rule for
 * lantern_response and lantern_header_sink below. */
LANTERN_API lantern_status lantern_credentials_sink_set(
    lantern_credentials_sink* sink, const lantern_credentials* credentials);
/* Since API 60. The device key made for a server, kept after its token is forgotten (§ 5.4 "Pairing again",
 * L-5.8-8), so that pairing again does not lift a suspension: the seed, a secret like the token, with the
 * origin and the pinned key of the server it was made for. */
typedef struct lantern_kept_key
{
    size_t struct_size;
    lantern_str origin;
    uint8_t key_seed[32];
    bool has_spki;
    uint8_t spki[32];
} lantern_kept_key;
/* Where a store's kept_key() puts what it kept (copied at once). Valid only inside that call. */
typedef struct lantern_kept_key_sink lantern_kept_key_sink;
LANTERN_API lantern_status lantern_kept_key_sink_set(
    lantern_kept_key_sink* sink, const lantern_kept_key* key);
typedef struct lantern_credential_callbacks
{
    size_t struct_size;
    void* user;
    /* Calls lantern_credentials_sink_set() when something is kept for
     * `uid`; returns LANTERN_OK either way. */
    lantern_status (*load)(void* user, lantern_str uid, lantern_credentials_sink* sink);
    lantern_status (*store)(void* user, lantern_str uid, const lantern_credentials* credentials);
    /* Forgets what load() gives for `uid`; it leaves what keep_key() kept. */
    lantern_status (*erase)(void* user, lantern_str uid);
    void (*release)(void* user);
    /* Since API 60, both may be NULL: the device key is then lost with erase(), and a new one is made at the
     * next pairing. kept_key() calls lantern_kept_key_sink_set() when keep_key() kept something for `uid`,
     * and returns LANTERN_OK either way. keep_key() replaces any former one, apart from what erase() removes;
     * the library calls it before what holds the key goes (L-5.4-17). */
    lantern_status (*kept_key)(void* user, lantern_str uid, lantern_kept_key_sink* sink);
    lantern_status (*keep_key)(void* user, lantern_str uid, const lantern_kept_key* key);
} lantern_credential_callbacks;
typedef struct lantern_credential_store lantern_credential_store;
LANTERN_API lantern_status lantern_credential_store_create(const lantern_credential_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_credential_store** out, lantern_error* error);
LANTERN_API void lantern_credential_store_free(lantern_credential_store* store);

/* Homebrew key pins (§ 8.4), kept by the app per platform and id. */
typedef struct lantern_pin
{
    bool is_signed; /* false: first installed unsigned */
    uint8_t public_key[32];
} lantern_pin;
typedef struct lantern_pin_callbacks
{
    size_t struct_size;
    void* user;
    /* *found false before the id's first install. */
    lantern_status (*load)(void* user, lantern_str platform, lantern_str id, lantern_pin* out, bool* found);
    lantern_status (*store)(void* user, lantern_str platform, lantern_str id, const lantern_pin* pin);
    void (*release)(void* user);
} lantern_pin_callbacks;
typedef struct lantern_pin_store lantern_pin_store;
LANTERN_API lantern_status lantern_pin_store_create(const lantern_pin_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_pin_store** out, lantern_error* error);
LANTERN_API void lantern_pin_store_free(lantern_pin_store* store);

/* § 3.4: told of each Deprecation a server announces, for the app's log.
 * `deprecation` as sent ("@1793318400"), `sunset` an HTTP date or empty. */
typedef struct lantern_deprecation_callbacks
{
    size_t struct_size;
    void* user;
    void (*deprecated)(void* user, lantern_str url, lantern_str deprecation, lantern_str sunset);
    void (*release)(void* user);
} lantern_deprecation_callbacks;
typedef struct lantern_deprecation_log lantern_deprecation_log;
LANTERN_API lantern_status lantern_deprecation_log_create(const lantern_deprecation_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_deprecation_log** out, lantern_error* error);
LANTERN_API void lantern_deprecation_log_free(lantern_deprecation_log* log);

/* Where a download's bytes go: the app's file, or memory. */
typedef struct lantern_download_callbacks
{
    size_t struct_size;
    void* user;
    /* Appends the next bytes. */
    lantern_status (*write)(void* user, const uint8_t* bytes, size_t size);
    /* The server sends the file from its start again: drop what was written. */
    lantern_status (*restart)(void* user);
    void (*release)(void* user);
} lantern_download_callbacks;
typedef struct lantern_download_sink lantern_download_sink;
LANTERN_API lantern_status lantern_download_sink_create(const lantern_download_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_download_sink** out, lantern_error* error);
LANTERN_API void lantern_download_sink_free(lantern_download_sink* sink);

/* Where a resumable upload reads the archive from (§ 9.3). */
typedef struct lantern_upload_callbacks
{
    size_t struct_size;
    void* user;
    /* Fills out[0..size) with the bytes from `offset` on (never past the end). */
    lantern_status (*read)(void* user, uint64_t offset, uint8_t* out, size_t size);
    void (*release)(void* user);
} lantern_upload_callbacks;
typedef struct lantern_upload_source lantern_upload_source;
LANTERN_API lantern_status lantern_upload_source_create(const lantern_upload_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_upload_source** out, lantern_error* error);
LANTERN_API void lantern_upload_source_free(lantern_upload_source* source);

/* ------------------------------------------------------------ Transport */

/* The library speaks HTTP through a transport: the app's own (URLSession,
 * OkHttp or HttpURLConnection, a console's sockets), or one of the
 * library's, libcurl's or mbedTLS's, when the build has them. */
typedef int32_t lantern_method;
enum
{
    LANTERN_METHOD_GET    = 0,
    LANTERN_METHOD_HEAD   = 1,
    LANTERN_METHOD_POST   = 2,
    LANTERN_METHOD_PUT    = 3,
    LANTERN_METHOD_PATCH  = 4,
    LANTERN_METHOD_DELETE = 5
};

typedef struct lantern_header
{
    lantern_str name;
    lantern_str value;
} lantern_header;

/* Since API 23. What a transport asks about a peer's HTTPS connection
 * (§ 19.6): a peer's certificate is its own, so neither the lantern_trust nor
 * the CA store judges it, nor its dates, names and chain. Once the TLS
 * handshake (TLS 1.2 or later) is done, and before it sends anything else, the
 * transport gives the check the key that connection shows, on every
 * connection, a kept one included: true to go on, false to close it.
 * Lifetime: valid only inside the send() that received it. */
typedef struct lantern_connection_check lantern_connection_check;
/* The certificate's SubjectPublicKeyInfo, or the certificate itself, in DER. */
LANTERN_API bool lantern_connection_check_accept(
    lantern_connection_check* check, const uint8_t* spki_der, size_t size);
LANTERN_API bool lantern_connection_check_accept_certificate(
    lantern_connection_check* check, const uint8_t* certificate_der, size_t size);

/* Since API 64. What a transport asks about a plain HTTP connection to a
 * server of a local network (§ 2.6): before it sends anything, on every
 * connection, a kept one included, it gives the check the numeric address the
 * connection is made to ("192.168.1.20", "fe80::1%wlan0", not necessarily
 * NUL-terminated), and connects to that very address: true to go on, false to
 * close it. It goes through no proxy.
 * Lifetime: valid only inside the send() that received it. */
typedef struct lantern_address_check lantern_address_check;
LANTERN_API bool lantern_address_check_accept(lantern_address_check* check, const char* address, size_t size);

/* One request, borrowed for the call to send(). */
typedef struct lantern_request
{
    size_t struct_size;
    lantern_method method;
    lantern_str method_name; /* "GET" */
    lantern_str url; /* absolute: scheme, host, port, path and query */
    const lantern_header* headers;
    size_t header_count;
    const uint8_t* body;
    size_t body_size;
    /* Since API 23. Not NULL: a peer over HTTPS, whose key this check judges
     * instead of the lantern_trust. Only given to a transport that says
     * `checks_peers`. */
    lantern_connection_check* check;
    /* Since API 39. True: a mirror over a connection that the CA store and the
     * mirror's name decide, not the lantern_trust, whose pin is the server's
     * own (§ 19.7). Never with `check`, and only given to a transport that
     * says `judges_mirrors`. */
    bool by_ca;
    /* Since API 39. Give up once no byte came for this long, when it is shorter
     * than the transport's own timeout; 0 leaves that one alone. The answer's
     * headers must all come within this time of its first byte. */
    uint32_t patience_ms;
    /* Since API 47. Not NULL: a mirror that takes permits (§ 27). The CA store
     * and its name decide as `by_ca` says, then this check is given the key
     * that the connection shows, on every connection and before anything is
     * sent, as `check` is. A transport that does not is never given a permit:
     * such a mirror is then left. */
    lantern_connection_check* witness;
    /* Since API 47. Give up once the whole exchange, its connection included,
     * took this long; 0 for no limit. */
    uint32_t within_ms;
    /* Since API 64. Not NULL: plain HTTP on a local network, asked of this
     * check. Only given to a transport that says `checks_addresses`. */
    lantern_address_check* address_check;
} lantern_request;

/* Where a transport hands the answer as it comes: the status, each header
 * line, then the body (decoded from chunked) in order. Each returns false
 * when the library wants the transfer stopped: the transport then stops
 * and returns. */
/* Lifetime: valid only inside the callback that received it (see
 * lantern_credentials_sink). Do not keep it, nor use it after the callback
 * returns or from another thread. */
typedef struct lantern_response lantern_response;
LANTERN_API bool lantern_response_status(lantern_response* response, uint16_t status);
LANTERN_API bool lantern_response_header(
    lantern_response* response, const char* name, size_t name_size, const char* value, size_t value_size);
LANTERN_API bool lantern_response_body(lantern_response* response, const uint8_t* bytes, size_t size);

typedef struct lantern_transport_callbacks
{
    size_t struct_size;
    void* user;
    /* Sends the request and delivers the answer, synchronously: does TLS
     * (asking the lantern_trust, when the app has one), follows no
     * redirect, adds no header but Host and the body's framing. A
     * connection that failed or was cut: LANTERN_ERROR_TRANSPORT (what was
     * delivered stays valid: a download resumes from it); a server key
     * refused: LANTERN_ERROR_REFUSED. */
    lantern_status (*send)(
        void* user, const lantern_request* request, lantern_response* response, lantern_error* error);
    void (*release)(void* user);
    /* Since API 23. True: send() asks lantern_request.check when there is
     * one. False (the default): no request goes to a peer over HTTPS
     * through this transport, the call gives LANTERN_ERROR_UNSUPPORTED. */
    bool checks_peers;
    /* Since API 39. True: send() reads lantern_request.by_ca. False (the
     * default): no request marked so goes through this transport, and a file
     * is not read from the mirrors its grant names without an `spki`. */
    bool judges_mirrors;
    /* Since API 64. True: send() asks lantern_request.address_check when
     * there is one. False (the default): no client of plain HTTP on a local
     * network is made with this transport. */
    bool checks_addresses;
} lantern_transport_callbacks;
typedef struct lantern_transport lantern_transport;
LANTERN_API lantern_status lantern_transport_create(const lantern_transport_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_transport** out, lantern_error* error);
LANTERN_API void lantern_transport_free(lantern_transport* transport);

typedef int32_t lantern_transport_kind;
enum
{
    LANTERN_TRANSPORT_CURL    = 1,
    LANTERN_TRANSPORT_MBEDTLS = 2
};
/* Whether this build has the library's transport of that kind. Their
 * functions are always there; without the transport they give
 * LANTERN_ERROR_UNSUPPORTED. */
LANTERN_API bool lantern_has_transport(lantern_transport_kind kind);

/* libcurl and its TLS (desktops, phones). One transport, one connection
 * kept, one request at a time. */
typedef struct lantern_curl_options
{
    size_t struct_size;
    lantern_trust* trust; /* the server's key; NULL: the CA store alone */
    const char* ca_file; /* a PEM bundle instead of the system's; NULL: the system's */
    uint32_t connect_timeout_ms; /* 0: 10 s (Annex B.1) */
    uint32_t stall_timeout_s; /* 0: 60 s */
} lantern_curl_options;
/* curl_global_init(), once per process, before the first curl transport. */
LANTERN_API lantern_status lantern_curl_global_init(lantern_error* error);
LANTERN_API lantern_status lantern_transport_create_curl(const lantern_curl_options* options,
    const lantern_allocator* allocator, lantern_transport** out, lantern_error* error);

/* mbedTLS over POSIX sockets (consoles), its randomness from `random`. */
typedef struct lantern_mbedtls_options
{
    size_t struct_size;
    lantern_random* random; /* required */
    lantern_trust* trust;
    const char* ca_pem; /* the CAs trusted, PEM; NULL: pinned keys only */
    uint32_t timeout_ms; /* 0: 10 s */
} lantern_mbedtls_options;
LANTERN_API lantern_status lantern_transport_create_mbedtls(const lantern_mbedtls_options* options,
    const lantern_allocator* allocator, lantern_transport** out, lantern_error* error);

/* -------------------------------------------------------- The device's key */

/* An Ed25519 key a device makes for one server when it pairs (§ 5.4). */
typedef struct lantern_device_key lantern_device_key;
LANTERN_API lantern_status lantern_device_key_generate(lantern_random* random,
    const lantern_allocator* allocator, lantern_device_key** out, lantern_error* error);
LANTERN_API lantern_status lantern_device_key_from_seed(const uint8_t seed[32],
    const lantern_allocator* allocator, lantern_device_key** out, lantern_error* error);
/* Wipes the private key. */
LANTERN_API void lantern_device_key_free(lantern_device_key* key);
/* The 32 bytes the app keeps: the whole key derives from them. A secret. */
LANTERN_API void lantern_device_key_seed(const lantern_device_key* key, uint8_t out[32]);
LANTERN_API void lantern_device_key_public_key(const lantern_device_key* key, uint8_t out[32]);
/* keyid: base64url of the public key's SHA-256, 43 characters, and a NUL. */
LANTERN_API void lantern_device_key_keyid(const lantern_device_key* key, char out[44]);
/* The short fingerprint the server's admin compares (§ 5.7). */
LANTERN_API void lantern_device_key_fingerprint(const lantern_device_key* key, char out[20]);
LANTERN_API void lantern_device_key_sign(
    const lantern_device_key* key, const uint8_t* message, size_t size, uint8_t out[64]);
LANTERN_API bool lantern_ed25519_verify(
    const uint8_t signature[64], const uint8_t public_key[32], const uint8_t* message, size_t size);

/* ------------------------------------------ The app's request signer (§ 5.4) */

/* What a request signer sees of a request, borrowed for the call to sign():
 * the method, the whole URL, the authority and the path with its query, each
 * header set so far, and the SHA-256 of the body when there is one. */
typedef struct lantern_signing_input
{
    size_t struct_size;
    lantern_str method; /* "GET" */
    lantern_str target; /* the whole URL */
    lantern_str authority; /* host[:port], as in the URL */
    lantern_str path; /* path and query */
    const lantern_header* headers;
    size_t header_count;
    bool has_content_digest;
    uint8_t content_digest[32];
    /* A poll of a pairing made with a key (§ 5.4): signed although it
     * carries no Authorization. */
    bool keyed_poll;
} lantern_signing_input;

/* Where a signer puts the headers it adds (Signature-Input, Signature,
 * Content-Digest); copied. */
/* Lifetime: valid only inside the callback that received it (see
 * lantern_credentials_sink). */
typedef struct lantern_header_sink lantern_header_sink;
LANTERN_API lantern_status lantern_header_sink_add(
    lantern_header_sink* sink, const char* name, const char* value);

/* The hook of device-bound tokens, for an app whose key lives in a secure
 * element the library cannot read: the client calls sign() last, after every
 * other header is set, and only for a request to the server's origin. The
 * library signs by itself when the app gives its device key instead. */
typedef struct lantern_request_signer_callbacks
{
    size_t struct_size;
    void* user;
    lantern_status (*sign)(
        void* user, const lantern_signing_input* request, lantern_header_sink* headers, lantern_error* error);
    void (*release)(void* user);
} lantern_request_signer_callbacks;
typedef struct lantern_request_signer lantern_request_signer;
LANTERN_API lantern_status lantern_request_signer_create(const lantern_request_signer_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_request_signer** out, lantern_error* error);
LANTERN_API void lantern_request_signer_free(lantern_request_signer* signer);

/* ------------------------------------------------ Signed requests (§ 5.4) */

/* The client signs by itself; these are the same steps one at a time, for
 * a server or a test. */
typedef struct lantern_signed_components
{
    size_t struct_size;
    const char* method; /* "GET" */
    const char* target_uri; /* as lantern_target_uri() gives it */
    const char* authorization; /* NULL or "" for a poll */
    const char* content_digest; /* NULL or "" without a body */
    /* Since API 47. Lantern-Permit, Lantern-Proof and Lantern-Holder: a
     * request on a permit, signed over the three and nothing of the above but
     * the method and the target (§ 27.4). */
    const char* permit;
    const char* proof;
    const char* holder;
} lantern_signed_components;
/* "@target-uri" of an absolute URL (RFC 9421 § 2.2.2). */
LANTERN_API lantern_status lantern_target_uri(
    const char* url, const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* The signature base (RFC 9421 § 2.5), "@signature-params" last. */
LANTERN_API lantern_status lantern_signature_base(const lantern_signed_components* components,
    int64_t created, const char* nonce, const char* keyid, const lantern_allocator* allocator,
    lantern_string** out, lantern_error* error);
/* Signature-Input and Signature, with `created` and a nonce of 22 to 64
 * base64url characters. */
LANTERN_API lantern_status lantern_sign_components(const lantern_device_key* key,
    const lantern_signed_components* components, int64_t created, const char* nonce,
    const lantern_allocator* allocator, lantern_string** signature_input, lantern_string** signature,
    lantern_error* error);

/* What a server checks of a signed request; absent headers are NULL. */
typedef struct lantern_signature_check
{
    size_t struct_size;
    const char* method;
    const char* target_uri;
    const char* authorization;
    const char* content_digest;
    bool has_body;
    const char* signature_input;
    const char* signature;
    uint8_t public_key[32]; /* the token's, or the pairing's */
    int64_t now; /* the server's clock */
    uint32_t skew; /* 0: 300 s */
    bool has_body_sha256;
    uint8_t body_sha256[32];
    /* Since API 47. As those of lantern_signed_components. */
    const char* permit;
    const char* proof;
    const char* holder;
} lantern_signature_check;
typedef struct lantern_signature_verdict
{
    size_t struct_size;
    /* NONE when it holds; otherwise the code § 5.4 answers. */
    lantern_code code;
    /* For the caller's check of replays. */
    char nonce[65];
    char keyid[65];
} lantern_signature_verdict;
LANTERN_API lantern_status lantern_check_signature(
    const lantern_signature_check* check, lantern_signature_verdict* out, lantern_error* error);
/* An IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT") in Unix seconds. */
LANTERN_API bool lantern_parse_http_date(const char* text, int64_t* out);

/* -------------------------------------------------------------- Downloads */

/* A download in progress, kept between attempts so that the next asks for
 * the rest only (Range, If-Range), its SHA-256 state included. */
typedef struct lantern_download_state lantern_download_state;
LANTERN_API lantern_status lantern_download_state_create(
    const lantern_allocator* allocator, lantern_download_state** out, lantern_error* error);
LANTERN_API void lantern_download_state_free(lantern_download_state* state);
LANTERN_API void lantern_download_state_reset(lantern_download_state* state);
LANTERN_API uint64_t lantern_download_state_received(const lantern_download_state* state);
/* Saved next to the partial file, as a JSON document with `schema` 1.
 * load(): LANTERN_ABSENT for a newer schema (the state starts over, and
 * save() then refuses with LANTERN_ABSENT: never write over it). save()
 * keeps the members a later version added to what was loaded. */
LANTERN_API lantern_status lantern_download_state_save(
    const lantern_download_state* state, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_download_state_load(
    lantern_download_state* state, const char* json, size_t size, lantern_error* error);

/* What the app knows of the file: its entry's `file`, size and SHA-256. */
typedef struct lantern_download_target
{
    size_t struct_size;
    const char* url;
    uint64_t size;
    uint8_t sha256[32];
    /* Since API 23. The app's `min_system` as its page gives it, borrowed for the
     * call, for the client to compare with lantern_client_config.system before
     * it reads anything; NULL: nothing is checked. A static library's
     * downloads have no device to compare with: lantern_check_min_system(). */
    const lantern_app_min_system* min_system;
} lantern_download_target;

/* --------------------------------- The device's system (§ 6.1, Annex A.1) */

/* Since API 23, like everything below. What a client does about an app's
 * `min_system` on a device (L-6.1-8, L-6.1-9). */
typedef int32_t lantern_system_decision;
enum
{
    LANTERN_SYSTEM_OK = 0, /* nothing to say */
    /* Say so before the download: a floor the server worked out, never a reason to refuse */
    LANTERN_SYSTEM_WARN = 1,
    /* Say so: the package states this version itself (`exact`), so the client may refuse it */
    LANTERN_SYSTEM_REFUSABLE = 2
};
/* The decision alone. `device` is the device's system version, dotted
 * ("18.1.0"); NULL or empty when the app cannot read it. No `want`, no
 * `device`, a version that is not dotted: LANTERN_SYSTEM_OK. `says` (may be
 * NULL) gets the text for the user, "system 18.1.0 or later; this device has
 * 17.0.2", empty for LANTERN_SYSTEM_OK. */
LANTERN_API lantern_status lantern_check_min_system(const lantern_app_min_system* want, const char* device,
    const lantern_allocator* allocator, lantern_system_decision* out, lantern_string** says,
    lantern_error* error);
/* The dotted version a Switch `RequiredSystemVersion` reads as; empty for a
 * value below 65536 (it asks nothing) or above 32 bits. */
LANTERN_API lantern_status lantern_system_version_from_packed(
    int64_t value, const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

/* What the app is told before a download the device's system is too old for;
 * borrowed for the call. */
typedef struct lantern_system_check
{
    size_t struct_size;
    lantern_system_decision decision; /* LANTERN_SYSTEM_WARN or _REFUSABLE */
    lantern_str says; /* the text for the user, with both versions */
    lantern_str version; /* the app's `min_system.version` */
    bool exact;
} lantern_system_check;
typedef struct lantern_system_callbacks
{
    size_t struct_size;
    void* user;
    /* Tells the user, once per download and before anything is read; false
     * stops it (LANTERN_ERROR_REFUSED). */
    bool (*proceed)(void* user, const lantern_system_check* check);
    void (*release)(void* user);
} lantern_system_callbacks;
typedef struct lantern_system_decider lantern_system_decider;
LANTERN_API lantern_status lantern_system_decider_create(const lantern_system_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_system_decider** out, lantern_error* error);
LANTERN_API void lantern_system_decider_free(lantern_system_decider* decider);

/* Since API 40, down to the client. What a server or a mirror says of the
 * bytes it sends (Lantern-Pace, § 6.7). */
typedef int32_t lantern_pace_word;
enum
{
    LANTERN_PACE_NONE    = 0, /* it says nothing */
    LANTERN_PACE_LIMITED = 1, /* it holds the bytes back */
    LANTERN_PACE_BUSY    = 2, /* others download too */
    LANTERN_PACE_COLD    = 3 /* the file comes from a slower place */
};
/* Whose limit it is. */
typedef int32_t lantern_pace_on;
enum
{
    LANTERN_PACE_ON_UNSAID  = 0, /* or the server's own */
    LANTERN_PACE_ON_ACCOUNT = 1,
    LANTERN_PACE_ON_DEVICE  = 2
};
/* `on` and `ends_in` go with LIMITED alone. Frozen: it is a member of others. */
typedef struct lantern_pace
{
    lantern_pace_word word;
    lantern_pace_on on;
    uint32_t ends_in; /* in how many seconds the limit ends, a week at most; 0: not said */
} lantern_pace;
/* Reads the header, for an app that reads a file by itself. False, and NONE,
 * for one that cannot be read or a word this library does not know (L-6.7-7). */
LANTERN_API bool lantern_read_pace(const char* header, size_t size, lantern_pace* out);

typedef int32_t lantern_bytes_from;
enum
{
    LANTERN_BYTES_FROM_SERVER = 0,
    LANTERN_BYTES_FROM_MIRROR = 1,
    LANTERN_BYTES_FROM_PEER   = 2 /* never counted in telemetry (L-5.10-59) */
};
typedef struct lantern_pace_heard
{
    size_t struct_size;
    uint8_t file[32]; /* its SHA-256 */
    lantern_bytes_from from;
    lantern_pace pace;
    /* 0: its bytes begin. Otherwise it asked to come back later (a 429, or a
     * 503 with Retry-After: Annex B.2), and this is the time left. */
    uint64_t wait_ms;
} lantern_pace_heard;
/* Hears what slows the files a client reads, on the thread that reads them. It
 * is a hint for people: show it only once the app saw for itself that it waits
 * for the network. Never call the client from here. */
typedef struct lantern_pace_callbacks
{
    size_t struct_size;
    void* user;
    /* As the bytes of each request begin, and once a second while a wait goes
     * on. Required; `said` lives until it returns. */
    void (*heard)(void* user, const lantern_pace_heard* said);
    /* Lets this time pass, 200 ms at most, in a wait that was asked for; false
     * gives the download up, as when its user cancels it. NULL: it sleeps, and
     * a lantern_stop still ends the wait. */
    bool (*pause)(void* user, uint32_t milliseconds);
    void (*release)(void* user);
    /* Since API 48. The server is in maintenance (§ 4.4) and stopped a file:
     * asked then, and each time it still is once `retry` seconds passed. True
     * waits for its end, however long (`longest_wait_s` does not count), and
     * goes on from where the file stopped; false, or NULL, gives the error
     * back, LANTERN_CODE_MAINTENANCE: what came is kept, and the next call
     * goes on from it. The waits are heard and paused as the others. `said`
     * lives until it returns. */
    bool (*maintenance)(void* user, const lantern_maintenance* said);
    /* Since API 49. A file waits for its turn (§ 25), with a
     * lantern_client_config.line: asked each time the server says where this
     * device stands. True, or NULL, waits, however long (`longest_wait_s` does
     * not count), and the file then begins, or goes on from where it stopped,
     * by itself; false gives the place back and the error,
     * LANTERN_CODE_QUEUED: what came is kept. The waits are heard and paused as
     * the others. `place` lives until it returns. */
    bool (*queued)(void* user, const lantern_queue_place* place);
} lantern_pace_callbacks;
/* One may serve several clients when its callbacks may be called from their
 * threads. */
typedef struct lantern_pace_watch lantern_pace_watch;
LANTERN_API lantern_status lantern_pace_watch_create(const lantern_pace_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_pace_watch** out, lantern_error* error);
LANTERN_API void lantern_pace_watch_free(lantern_pace_watch* watch);

/* Since API 48. The maintenance of one server (§ 4.4), as its clients last
 * read it. A client has its own; give one to all the clients of a server and
 * of a token (lantern_client_config.maintenance), and they wait together: one
 * reads the handshake for the others. It may be used from several threads, and
 * so must the allocator be; it must outlive its clients. */
typedef struct lantern_server_maintenance lantern_server_maintenance;
LANTERN_API lantern_status lantern_server_maintenance_create(
    const lantern_allocator* allocator, lantern_server_maintenance** out, lantern_error* error);
LANTERN_API void lantern_server_maintenance_free(lantern_server_maintenance* maintenance);

/* Since API 49. Where this device stands in the line of one server for its
 * files (§ 25). Give one to all the clients of a server and of a token
 * (lantern_client_config.line), and they wait together: one asks for the
 * others. It may be used from several threads, and so must the allocator be; it
 * must outlive its clients. */
typedef struct lantern_server_line lantern_server_line;
LANTERN_API lantern_status lantern_server_line_create(
    const lantern_allocator* allocator, lantern_server_line** out, lantern_error* error);
LANTERN_API void lantern_server_line_free(lantern_server_line* line);

/* -------------------------------------------------------------- The client */

typedef struct lantern_client lantern_client;

typedef struct lantern_client_config
{
    size_t struct_size;
    /* "https://shelf.example.org" or "https://192.0.2.10:8443"; plain HTTP
     * on loopback (§ 2), or with `plain_http`. Required. */
    const char* origin;
    /* "Name/version" (§ 2). Required. */
    const char* user_agent;
    /* Lantern-Platform on every call (§ 4.3); NULL: none. */
    const char* platform;
    /* Accept-Language, as the app builds it; NULL: none. */
    const char* accept_language;
    /* Required; borrowed, and must outlive the client. */
    lantern_transport* transport;
    /* For a device key and a nonce per signed request; without it, the
     * client takes bearer-only tokens alone. */
    lantern_random* random;
    /* NULL: the system's clock, corrected by the server's Date. */
    lantern_clock* clock;
    /* The transport's lantern_trust, when it has one: the client pins the
     * key it pairs over and sends no token over a connection unverified. */
    lantern_trust* trust;
    lantern_deprecation_log* deprecations;
    /* NULL: the default resource. Copied. */
    const lantern_allocator* allocator;
    /* NULL: § 13's. Copied. */
    const lantern_limits* limits;
    /* The most of a problem+json read for an error; 0: 64 KiB. */
    size_t max_error_body;
    /* The app's own signer, called after the client's (rarely needed: the
     * client signs with the device key by itself); NULL: none. Borrowed, and
     * must outlive the client. */
    lantern_request_signer* signer;
    /* Since API 23. The device's system version, dotted ("18.1.0"), in the
     * platform's own numbering (lantern_system_version_from_packed() reads a
     * Switch's), which each download's lantern_download_target.min_system is
     * compared with; NULL: not known, nothing is said. Copied. */
    const char* system;
    /* Since API 23. Told when it is too old; NULL: an exact version is
     * refused (LANTERN_ERROR_REFUSED) and a floor goes on. Borrowed, and must
     * outlive the client. */
    lantern_system_decider* system_decide;
    /* Since API 40. Hears what slows the files, and lets a download wait for a
     * server that asks to come back later; NULL: such an answer fails at once,
     * with its status and `retry_after`, since nobody could cancel the wait.
     * Borrowed, and must outlive the client. */
    lantern_pace_watch* pace;
    /* Since API 40. The longest wait in all without a byte, in seconds, before
     * that failure; 0: 600. */
    uint32_t longest_wait_s;
    /* Since API 48. What the clients of one server, with the same token, share
     * of its maintenance; NULL: the client has its own. Borrowed, and must
     * outlive the client. */
    lantern_server_maintenance* maintenance;
    /* Since API 49. The line for the server's files, with a `pace`: the server
     * may then have a file wait for its turn. NULL, or without a `pace`: it is
     * not told that this client can wait, and the files of a server that sends
     * as many as it can come slowly. Borrowed, and must outlive the client. */
    lantern_server_line* line;
    /* Since API 64. § 2.6: the person typed `origin` and chose plain HTTP for
     * this host and port, after the warning (lantern_plain_http_decision_of()):
     * set it for nothing else, and never because HTTPS failed. `origin` is then
     * "http://…" of a local network, and the transport must check addresses.
     * The client pairs with a device key only, never sends a token without its
     * signature, and uses no credential that was not got at this origin; the
     * pairing's fingerprint is the device's own key's. */
    bool plain_http;
} lantern_client_config;

LANTERN_API lantern_status lantern_client_create(
    const lantern_client_config* config, lantern_client** out, lantern_error* error);
LANTERN_API void lantern_client_free(lantern_client* client);

/* GET /.well-known/lantern (§ 4.2): every other call needs it first. The
 * client keeps a copy, lantern_client_server(), until the next one. */
LANTERN_API lantern_status lantern_client_handshake(
    lantern_client* client, lantern_handshake** out, lantern_error* error);
/* Borrowed; NULL before a handshake. */
LANTERN_API const lantern_handshake* lantern_client_server(const lantern_client* client);

/* Since API 48. The server's maintenance (§ 4.4), planned or under way
 * (`active`), as it last said, without the fields that could not be read;
 * LANTERN_ABSENT and *out NULL without one. While it is under way the calls of
 * the families it closes fail with LANTERN_CODE_MAINTENANCE without asking the
 * server, until it is time to ask again. Freed with lantern_maintenance_free(). */
LANTERN_API lantern_status lantern_client_maintenance(
    const lantern_client* client, lantern_maintenance** out, lantern_error* error);
/* Since API 48. In how many milliseconds the handshake is to be read again
 * because of a maintenance: 0 when it is time; false when nothing asks for it.
 * A call does it by itself; an app that only shows the maintenance calls
 * lantern_client_handshake() then. */
LANTERN_API bool lantern_client_handshake_due(const lantern_client* client, uint64_t* milliseconds);

/* Since API 49. Where this device stands in the line for the server's files
 * (§ 25.2, LANTERN_FAMILY_QUEUE), before a download or during one: its state is
 * "free", "full" (a file asked now would wait, about `wait` seconds), "waiting"
 * or "turn". It takes no place. LANTERN_ABSENT for a state this library does
 * not know. Freed with lantern_queue_place_free(). */
LANTERN_API lantern_status lantern_client_queue_place(
    lantern_client* client, lantern_queue_place** out, lantern_error* error);
/* Has it go before the others, for one of the account's passes
 * (the `passes` of its place): only when its user just asked for it, for
 * this wait. LANTERN_CODE_CONFLICT without a place, or without a pass left. */
LANTERN_API lantern_status lantern_client_use_queue_pass(
    lantern_client* client, lantern_queue_place** out, lantern_error* error);
/* Gives its place, or its turn, back: its downloads were cancelled, or came
 * from elsewhere. */
LANTERN_API lantern_status lantern_client_leave_queue(lantern_client* client, lantern_error* error);

typedef int32_t lantern_family;
enum
{
    LANTERN_FAMILY_LIBRARY    = 0,
    LANTERN_FAMILY_TITLES     = 1,
    LANTERN_FAMILY_CHANGES    = 2,
    LANTERN_FAMILY_SECTIONS   = 3,
    LANTERN_FAMILY_HOMEBREW   = 4,
    LANTERN_FAMILY_SAVES      = 5,
    LANTERN_FAMILY_CHEATS     = 6,
    LANTERN_FAMILY_REQUESTS   = 7,
    LANTERN_FAMILY_PAIRING    = 8,
    LANTERN_FAMILY_SIGNATURES = 9,
    LANTERN_FAMILY_ADMIN      = 10,
    /* Since API 2 (draft 0.5) */
    LANTERN_FAMILY_EVENTS          = 11,
    LANTERN_FAMILY_PEERS           = 12,
    LANTERN_FAMILY_SYNC            = 13,
    LANTERN_FAMILY_ENCRYPTED_SAVES = 14,
    /* Since API 6 (draft 0.7) */
    LANTERN_FAMILY_DELTAS = 15,
    /* Since API 27 (draft 0.11) */
    LANTERN_FAMILY_ACCOUNT  = 16,
    LANTERN_FAMILY_MESSAGES = 17,
    /* Since API 30 */
    LANTERN_FAMILY_APP_BACKUPS = 18,
    /* Since API 34 */
    LANTERN_FAMILY_TELEMETRY = 19,
    /* Since API 44 */
    LANTERN_FAMILY_PICKUPS = 20,
    /* Since API 46 */
    LANTERN_FAMILY_QUEUE = 21,
    /* Since API 47 */
    LANTERN_FAMILY_OFFLINE = 22,
    /* Since API 68 */
    LANTERN_FAMILY_GROUPS = 24
};
/* The schema the server writes for a family, 0 when it does not offer it
 * to this caller. */
LANTERN_API uint64_t lantern_client_offers(const lantern_client* client, lantern_family family);

/* Since API 27. The server's icon (§ 4.2, `about.icon`): the bytes of a PNG or
 * a JPEG, checked before anything decodes them (its size, its SHA-256, not
 * animated, a square of 64 to 512 pixels: L-4.2-15). LANTERN_ABSENT when the
 * server has none, or one that fails: show something of your own, and no
 * error. Asked on the server's origin alone, without the token. It proves
 * nothing of who the server is: never show it as a sign of trust (L-4.2-16).
 * The bytes are the string's (lantern_string_view()). */
LANTERN_API lantern_status lantern_client_server_icon(
    lantern_client* client, lantern_string** out, lantern_error* error);
/* What is wrong with an icon, in the order a client looks. */
typedef int32_t lantern_icon_problem;
enum
{
    LANTERN_ICON_OK         = 0, /* a client may decode and show it */
    LANTERN_ICON_SIZE       = 1, /* not the bytes said, or more than 256 KiB */
    LANTERN_ICON_SHA256     = 2,
    LANTERN_ICON_TYPE       = 3, /* not a PNG or a JPEG, or not the one said */
    LANTERN_ICON_ANIMATED   = 4,
    LANTERN_ICON_DIMENSIONS = 5 /* not a square of the width said, 64 to 512 */
};
/* The same check for bytes the app read by itself (a cache of its own), before
 * it decodes them; `icon` is the handshake's. A NULL icon has no size: SIZE. */
LANTERN_API lantern_icon_problem lantern_check_icon(
    const lantern_server_icon* icon, const uint8_t* bytes, size_t size);

/* Authorization on every call to the server's origin, and to no other. */
LANTERN_API lantern_status lantern_client_set_bearer_token(
    lantern_client* client, const char* token, lantern_error* error);
/* A token bound to `key` (copied): every request carrying it is signed. */
LANTERN_API lantern_status lantern_client_set_credentials(
    lantern_client* client, const char* token, const lantern_device_key* key, lantern_error* error);
LANTERN_API void lantern_client_clear_token(lantern_client* client);
LANTERN_API bool lantern_client_has_token(const lantern_client* client);
/* Borrowed; NULL without a bound token. */
LANTERN_API const lantern_device_key* lantern_client_device_key(const lantern_client* client);
/* Seconds added to the clock for `created` (Annex B.9). */
LANTERN_API int64_t lantern_client_clock_offset(const lantern_client* client);

/* What the store kept for this server (after the handshake): *signed_in
 * false when nothing: the device pairs. */
LANTERN_API lantern_status lantern_client_sign_in(
    lantern_client* client, lantern_credential_store* store, bool* signed_in, lantern_error* error);
LANTERN_API lantern_status lantern_client_forget(
    lantern_client* client, lantern_credential_store* store, lantern_error* error);

/* ---------------------------------------------------------- Pairing (§ 5.2) */

/* Since API 27. The app a device runs and its version (§ 5.2, § 5.8), shown
 * beside the device to its user and to the administrators. Both are needed: 1
 * to 512 bytes, without control characters. */
typedef struct lantern_client_app_input
{
    size_t struct_size;
    const char* name;
    const char* version;
} lantern_client_app_input;

/* Since API 59. Some sections and some uses of telemetry (§ 5.10): bits of
 * LANTERN_TELEMETRY_SECTION_* and of LANTERN_TELEMETRY_USE_*. Frozen. */
typedef struct lantern_telemetry_choices
{
    uint32_t sections;
    uint32_t uses;
} lantern_telemetry_choices;

typedef struct lantern_pairing_options
{
    size_t struct_size;
    const char* device; /* the name the user sees ("Lea's Switch") */
    const char* const* scopes; /* "library", "saves", … */
    size_t scope_count;
    const char* invitation; /* an invitation's code (§ 5.5): approved at once */
    /* A token without a device key, for a server that still takes them;
     * false (the default): a key is made and the token bound to it. */
    bool bearer_only;
    /* Since API 27. The app that pairs; NULL: not said. */
    const lantern_client_app_input* app;
    /* Since API 59. What its user agreed to of what the server requires (§ 5.10):
     * lantern_pairing_plan.agreed, once they answered the screen. NULL: nothing. Needed
     * for a server that requires something, and sent to such a server alone (L-5.10-72). */
    const lantern_telemetry_choices* agreed;
    /* Since API 60. Where the app keeps its credentials. Unless bearer_only, the device key it has for this
     * server is sent again, so that a suspension is not lifted by pairing again (§ 5.4, § 5.11): that of
     * load(), else of kept_key(), when made at this origin or for this pinned key. A new key otherwise. NULL:
     * always a new key. */
    lantern_credential_store* store;
    /* Since API 66. The services its user agreed to (§ 5.12), bits of LANTERN_SERVICE_*:
     * lantern_services_plan.agreed_services. 0: none. Needed for a server that requires a
     * service whose scope is asked for (USAGE, nothing sent, without it); only the required
     * ones are sent, to such a server alone. A server that requires a service this library
     * does not know is not asked: UNSUPPORTED. */
    uint32_t agreed_services;
} lantern_pairing_options;

typedef struct lantern_pairing lantern_pairing;
LANTERN_API lantern_status lantern_client_start_pairing(lantern_client* client,
    const lantern_pairing_options* options, lantern_pairing** out, lantern_error* error);
LANTERN_API void lantern_pairing_free(lantern_pairing* pairing);
/* code, verify, verify_complete (a QR code), interval, expires. */
LANTERN_API const lantern_pairing_code* lantern_pairing_get_code(const lantern_pairing* pairing);
/* Seconds to wait before the next poll. */
LANTERN_API uint32_t lantern_pairing_get_wait(const lantern_pairing* pairing);
/* The server key's short fingerprint, to show next to the code; empty when
 * the client had no lantern_trust. */
LANTERN_API lantern_str lantern_pairing_get_fingerprint(const lantern_pairing* pairing);
LANTERN_API bool lantern_pairing_get_spki(const lantern_pairing* pairing, uint8_t out[32]);
/* Borrowed; NULL for a bearer-only pairing. */
LANTERN_API const lantern_device_key* lantern_pairing_get_key(const lantern_pairing* pairing);

typedef int32_t lantern_poll_state;
enum
{
    LANTERN_POLL_WAITING = 0, /* poll again after lantern_pairing_get_wait() seconds */
    LANTERN_POLL_PAIRED  = 1 /* the client holds its token, kept in `store` when given */
};
/* GET poll, signed by the pairing's key. 410 (gone): refused, expired or
 * collected. `store` may be NULL. */
LANTERN_API lantern_status lantern_client_poll_pairing(lantern_client* client, lantern_pairing* pairing,
    lantern_credential_store* store, lantern_poll_state* state, lantern_error* error);

/* Since API 59. Where a pairing stands while a device shows its code (§ 5.2,
 * L-5.2-19 to L-5.2-21): say it in words under the code, with the time left. */
typedef int32_t lantern_pairing_stage;
enum
{
    LANTERN_PAIRING_STAGE_WAITING = 0, /* "Waiting for you to enter this code on the server's page" */
    LANTERN_PAIRING_STAGE_SEEN    = 1, /* someone gave the code on the server's side, and decides */
    LANTERN_PAIRING_STAGE_PAIRED  = 2,
    LANTERN_PAIRING_STAGE_REFUSED = 3, /* on the server's side */
    LANTERN_PAIRING_STAGE_EXPIRED = 4, /* by the server's word, or by the client's own count */
    LANTERN_PAIRING_STAGE_ENDED
    = 5 /* gone, and the server does not say how: an older one, or a code it forgot */
};
/* As the last lantern_client_poll_pairing() read it; a 410 is still an error
 * there, and this says which end it was. Stop polling, and offer a new code
 * where there is no token, once it is neither WAITING nor SEEN. A server of
 * before says nothing: WAITING, then ENDED. */
LANTERN_API lantern_pairing_stage lantern_pairing_get_stage(const lantern_pairing* pairing);
/* The seconds left to the code now, counted by a clock that does not jump from
 * the `expires` of the code, then of each 202 that has one: 0 once past. False,
 * and nothing written, once the pairing is over. */
LANTERN_API bool lantern_pairing_get_left(const lantern_pairing* pairing, uint32_t* seconds);
/* The rule alone (vectors/asks.json, `polls`): from a poll's status, its body
 * (`size` 0: none) and, with `has_counted`, the seconds left by the client's
 * own count. A 202 without a body, or with a state this library does not know,
 * is WAITING; an `expires` outside 0 to 600 is not taken. `*has_left` false:
 * nobody counted, or it is over. `has_left` and `left` may be NULL. */
LANTERN_API lantern_pairing_stage lantern_read_pairing_state(uint16_t status, const char* body, size_t size,
    bool has_counted, uint32_t counted, bool* has_left, uint32_t* left);

/* Since API 59. What a server asks for (§ 5.10): its owner may propose a choice
 * of telemetry, a section or a use, or require it, and no device then uses the
 * server without it. The handshake says so before any token.
 *
 * Why a client asks for no code. */
typedef int32_t lantern_pairing_refusal;
enum
{
    LANTERN_PAIRING_REFUSAL_NONE = 0,
    /* The server requires a choice that this library does not know: "update the app" (L-5.10-71). */
    LANTERN_PAIRING_REFUSAL_OLDER = 1,
    /* Its user refused a required choice: nothing is sent, not even the refusal (L-5.10-70). */
    LANTERN_PAIRING_REFUSAL_REFUSED = 2
};
/* What to do before asking for a code (L-5.10-69 to L-5.10-72). */
typedef struct lantern_pairing_plan
{
    size_t struct_size;
    /* Whether to ask first, on a screen with the lines below; false where the
     * server requires nothing: the client asks once paired, as before. */
    bool has_screen;
    /* Locked, and marked "Required by this server": to refuse one is not to use this server. */
    lantern_telemetry_choices required;
    /* The required sections that this app does not read: not asked, and no refusal. Their line says so. */
    uint32_t unread;
    /* May start at "Yes", under the words "Proposed by this server". */
    lantern_telemetry_choices proposed;
    /* Start at "No", as all did before. */
    lantern_telemetry_choices optional;
    /* With LANTERN_TELEMETRY_USE_HISTORY among the lines: the days a history is kept, or that it has no
     * limit. */
    bool history_without_limit;
    uint64_t history_days;
    /* With LANTERN_TELEMETRY_USE_RANKINGS among the lines: from how many accounts a game is in a list. */
    bool has_rankings_accounts;
    uint64_t rankings_accounts;
    /* Whether it asks for a code now. */
    bool pair;
    /* What goes in lantern_pairing_options.agreed: the required choices its user
     * agreed to, without the sections the app does not read. */
    bool has_agreed;
    lantern_telemetry_choices agreed;
    lantern_pairing_refusal why;
} lantern_pairing_plan;
/* Since API 66. The services of § 5.12, each a bit of a set. */
enum
{
    LANTERN_SERVICE_APP_BACKUPS = 1,
    LANTERN_SERVICE_SAVES       = 2,
    LANTERN_SERVICE_TELEMETRY   = 4, /* says what it asks in `asks.telemetry` */
    LANTERN_SERVICE_MESSAGES    = 8, /* admits no level */
    LANTERN_SERVICE_GROUPS      = 16 /* since API 68: optional or proposed, never required (§ 28) */
};
/* Since API 66. What to ask of the services before asking for a code (L-5.12-6 to
 * L-5.12-8, L-5.12-13). Every set holds bits of LANTERN_SERVICE_*. A client asks
 * for its code when this plan and lantern_pairing_plan both say so. */
typedef struct lantern_services_plan
{
    size_t struct_size;
    /* Whether to ask first: a service that the app offers is required. */
    bool has_screen;
    /* The screen's lines: required (to refuse one is not to use this server),
     * proposed (may be shown as made, saying the server proposes them), and the
     * others, not made. */
    uint32_t required;
    uint32_t proposed;
    uint32_t optional;
    /* Whether it asks for a code now. */
    bool pair;
    /* What goes in lantern_pairing_options.agreed_services; 0 where nothing is sent. */
    uint32_t agreed_services;
    lantern_pairing_refusal why;
} lantern_services_plan;
/* From the handshake's `asks`: `offers`, the services this app has and asks the
 * scope of (bits of LANTERN_SERVICE_*); `answer`, what its user accepted on the
 * screen, pointing at 0 when they refused, NULL while they have not answered.
 * Nothing is sent for saves or an app's backup before an act of the user for
 * this server, proposed or required (L-5.12-3). A requirement is for pairing
 * alone: nothing holds a paired device. */
LANTERN_API lantern_status lantern_client_plan_services(const lantern_client* client, uint32_t offers,
    const uint32_t* answer, lantern_services_plan* plan, lantern_error* error);
/* From the handshake's `asks`: `reads`, the sections this app can read (bits
 * of LANTERN_TELEMETRY_SECTION_*); `answer`, what its user accepted on the
 * screen, zeroes when they refused, NULL while they have not answered. A line
 * shown as made is no agreement: nothing is agreed to before the act that
 * closes the screen, and nothing leaves before it (L-5.10-6). `plan` has its
 * struct_size set. USAGE before any handshake, or for a bit that is not one. */
LANTERN_API lantern_status lantern_client_plan_pairing(const lantern_client* client, uint32_t reads,
    const lantern_telemetry_choices* answer, lantern_pairing_plan* plan, lantern_error* error);
/* What the server proposes and requires, as its handshake said it, or the last
 * 403 LANTERN_CODE_AGREEMENT_REQUIRED since; borrowed until the client's next
 * call. NULL when it asks for nothing, or before any handshake. */
LANTERN_API const lantern_handshake_asks* lantern_client_get_asks(const lantern_client* client);
/* Whether the server holds this device to what it requires: its last answer to
 * this token was 403 LANTERN_CODE_AGREEMENT_REQUIRED (L-5.10-75). The app then
 * calls nothing of this server but the handshake, the account (§ 5.8) and
 * telemetry (§ 5.10), says which choice the server requires and where to agree
 * again, and does not ask by itself (L-5.10-80). */
LANTERN_API bool lantern_client_get_held(const lantern_client* client);

/* ------------------------------------------------------------- The library */

typedef struct lantern_apps_query
{
    size_t struct_size;
    const char* platform; /* overrides Lantern-Platform */
    const char* type;
    const char* title_id;
    const char* q;
    const char* sort; /* "name", "added" or "release" */
    uint32_t page_size; /* 0: the server's */
    const char* cursor; /* a page's `next` */
    const char* format; /* since version 7: keeps the apps of one format (§ 6.2); an unknown one gives an
                           empty list */
} lantern_apps_query;
/* § 6.2: a page; pass its `next` as the next query's cursor. A 410
 * (LANTERN_CODE_GONE): the cursor expired, read from the start. */
LANTERN_API lantern_status lantern_client_apps(
    lantern_client* client, const lantern_apps_query* query, lantern_apps_page** out, lantern_error* error);

typedef struct lantern_installed_app
{
    const char* app_id;
    uint64_t version_code;
} lantern_installed_app;
typedef struct lantern_missing_request
{
    size_t struct_size;
    const lantern_installed_app* installed;
    size_t installed_count;
    const char* const* want; /* "update", "dlc" */
    size_t want_count;
    /* Since version 7 (§ 6.3): what the device can install. NULL: not sent,
     * the filter is not applied. Not NULL with a count of 0: an empty array,
     * which leaves out every app. */
    const char* const* formats; /* the package formats it reads */
    size_t formats_count;
    const char* const* satisfies; /* the `requires` tokens it provides */
    size_t satisfies_count;
} lantern_missing_request;
/* § 6.3: needs a platform (the configuration's, or `platform`). */
LANTERN_API lantern_status lantern_client_missing(lantern_client* client,
    const lantern_missing_request* request, const char* cursor, const char* platform, lantern_apps_page** out,
    lantern_error* error);
/* § 6.4: without `since`, no apps and the current token. */
LANTERN_API lantern_status lantern_client_changes(
    lantern_client* client, const char* since, lantern_changes** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_sections(
    lantern_client* client, lantern_sections** out, lantern_error* error);
/* § 7.1, § 7.2 (100 ids at most), § 7.3. */
LANTERN_API lantern_status lantern_client_title(
    lantern_client* client, const char* title_id, lantern_title** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_titles(
    lantern_client* client, const char* const* ids, size_t count, lantern_titles** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_title_changes(
    lantern_client* client, const char* since, lantern_title_changes** out, lantern_error* error);

/* § 6.6: downloads `target` into `sink` from what `state` received (a
 * Range request), hashing as it goes: LANTERN_OK only when the whole file
 * is there and its SHA-256 is the target's. A transport error leaves
 * `state` where it was cut: call again to resume. A digest or size that
 * does not match is LANTERN_ERROR_INTEGRITY, and `state` starts over. */
LANTERN_API lantern_status lantern_client_download(lantern_client* client,
    const lantern_download_target* target, lantern_download_state* state, lantern_download_sink* sink,
    lantern_error* error);

/* ---------------------------------------------------------- Homebrew (§ 8) */

typedef struct lantern_homebrew_query
{
    size_t struct_size;
    const char* platform;
    const char* q;
    const char* kind;
    const char* genre;
    uint32_t page_size;
    const char* cursor;
} lantern_homebrew_query;
LANTERN_API lantern_status lantern_client_homebrew(lantern_client* client,
    const lantern_homebrew_query* query, lantern_homebrew_page** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_homebrew_entry(
    lantern_client* client, const char* id, lantern_homebrew** out, lantern_error* error);
typedef struct lantern_installed_homebrew
{
    const char* id;
    uint64_t build;
} lantern_installed_homebrew;
typedef struct lantern_homebrew_updates_request
{
    size_t struct_size;
    const lantern_installed_homebrew* installed;
    size_t installed_count;
} lantern_homebrew_updates_request;
LANTERN_API lantern_status lantern_client_homebrew_updates(lantern_client* client,
    const lantern_homebrew_updates_request* request, const char* cursor, const char* platform,
    lantern_homebrew_page** out, lantern_error* error);

/* § 8.2: the package for a device of architecture `device_arch` (NULL for
 * a platform of one architecture); borrowed from `entry`. */
LANTERN_API lantern_status lantern_pick_package(const lantern_homebrew* entry, const char* device_arch,
    const lantern_package** out, lantern_error* error);

typedef int32_t lantern_placement;
enum
{
    LANTERN_PLACEMENT_SINGLE_FILE      = 0,
    LANTERN_PLACEMENT_ARCHIVE          = 1,
    LANTERN_PLACEMENT_SYSTEM_INSTALLER = 2
};
/* What installing a package writes (§ 8.3), checked before anything is
 * downloaded: formats, paths in the profile's roots, the manifest's digest.
 * Anything else is LANTERN_ERROR_REFUSED: install nothing. */
typedef struct lantern_install_plan lantern_install_plan;
LANTERN_API lantern_status lantern_plan_install(const lantern_homebrew* entry, const lantern_package* package,
    const lantern_allocator* allocator, lantern_install_plan** out, lantern_error* error);
LANTERN_API void lantern_install_plan_free(lantern_install_plan* plan);
LANTERN_API lantern_placement lantern_install_plan_get_placement(const lantern_install_plan* plan);
/* A system installer: ask the user before handing the package over. */
LANTERN_API bool lantern_install_plan_get_ask_before_installer(const lantern_install_plan* plan);
/* How many files need the user's consent: show each, install only on yes. */
LANTERN_API size_t lantern_install_plan_get_consent_count(const lantern_install_plan* plan);
LANTERN_API size_t lantern_install_plan_get_file_count(const lantern_install_plan* plan);
typedef struct lantern_planned_file
{
    size_t struct_size;
    lantern_str path;
    uint64_t size;
    uint8_t sha256[32];
    bool needs_consent;
} lantern_planned_file;
/* False past the end. */
LANTERN_API bool lantern_install_plan_get_file(
    const lantern_install_plan* plan, size_t index, lantern_planned_file* out);

/* § 8.3: the files of the old package's manifest the new one has not,
 * which an update removes. */
LANTERN_API lantern_status lantern_files_to_remove(const lantern_package* old_package,
    const lantern_package* new_package, const lantern_allocator* allocator, lantern_strings** out,
    lantern_error* error);
typedef struct lantern_installed_system_id
{
    const char* id;
    const char* system_id;
} lantern_installed_system_id;
/* § 8.3: refused when the entry's system_id is another id's on the device. */
LANTERN_API lantern_status lantern_check_system_id(const lantern_homebrew* entry,
    const lantern_installed_system_id* installed, size_t count, lantern_error* error);
/* § 8.6: a port's data_root and data paths. */
LANTERN_API lantern_status lantern_check_port(const lantern_homebrew* entry, lantern_error* error);
/* § 8.2's canonical manifest's SHA-256. */
LANTERN_API void lantern_manifest_digest(const lantern_package* package, uint8_t out[32]);

/* § 8.4: the signature covering `package`. */
typedef struct lantern_package_signature
{
    size_t struct_size;
    bool is_signed;
    uint8_t public_key[32];
} lantern_package_signature;
/* An unsigned package is not an error; one that does not verify is
 * LANTERN_ERROR_SIGNATURE: install nothing. */
LANTERN_API lantern_status lantern_verify_package_signature(const lantern_homebrew* entry,
    const lantern_package* package, lantern_package_signature* out, lantern_error* error);

typedef int32_t lantern_pin_verdict;
enum
{
    LANTERN_PIN_FIRST_INSTALL     = 0,
    LANTERN_PIN_SAME              = 1,
    LANTERN_PIN_NEWLY_SIGNED      = 2,
    LANTERN_PIN_KEY_CHANGED       = 3, /* refused unless the user accepts */
    LANTERN_PIN_SIGNATURE_REMOVED = 4 /* refused unless the user accepts */
};
typedef struct lantern_pin_check
{
    size_t struct_size;
    lantern_pin_verdict verdict;
    bool has_pinned;
    lantern_pin pinned;
    lantern_pin offered;
    /* Show both short fingerprints; install only when the user accepts. */
    bool needs_consent;
} lantern_pin_check;
LANTERN_API lantern_status lantern_check_pin(lantern_pin_store* store, const char* platform, const char* id,
    const lantern_package_signature* signature, lantern_pin_check* out, lantern_error* error);
/* After the install: pins what the package carried. */
LANTERN_API lantern_status lantern_commit_pin(lantern_pin_store* store, const char* platform, const char* id,
    const lantern_pin_check* check, bool user_accepted_change, lantern_error* error);

/* § 8.6: whether a port has its data before it launches. */
typedef struct lantern_data_probe_callbacks
{
    size_t struct_size;
    void* user;
    /* The size of the file at `path`, *present false when it is not there. */
    lantern_status (*size)(void* user, lantern_str path, uint64_t* size, bool* present);
    lantern_status (*sha256)(void* user, lantern_str path, uint8_t out[32]);
    void (*release)(void* user);
} lantern_data_probe_callbacks;
typedef struct lantern_data_probe lantern_data_probe;
LANTERN_API lantern_status lantern_data_probe_create(const lantern_data_probe_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_data_probe** out, lantern_error* error);
LANTERN_API void lantern_data_probe_free(lantern_data_probe* probe);

typedef struct lantern_launch_check lantern_launch_check;
typedef int32_t lantern_data_issue;
enum
{
    LANTERN_DATA_MISSING         = 0,
    LANTERN_DATA_UNKNOWN_VERSION = 1,
    LANTERN_DATA_WRONG_SIZE      = 2
};
typedef struct lantern_launch_issue
{
    size_t struct_size;
    lantern_str path; /* relative to data_root */
    lantern_str hint;
    lantern_data_issue issue;
    bool in_group;
} lantern_launch_issue;
/* The port must have passed lantern_check_port(). */
LANTERN_API lantern_status lantern_launch_check_run(const lantern_port* port, lantern_data_probe* probe,
    const lantern_allocator* allocator, lantern_launch_check** out, lantern_error* error);
LANTERN_API void lantern_launch_check_free(lantern_launch_check* check);
LANTERN_API bool lantern_launch_check_get_ready(const lantern_launch_check* check);
/* A file taken on its presence alone (SHA-1 or MD5 only). */
LANTERN_API bool lantern_launch_check_get_unverified(const lantern_launch_check* check);
LANTERN_API size_t lantern_launch_check_get_issue_count(const lantern_launch_check* check);
LANTERN_API bool lantern_launch_check_get_issue(
    const lantern_launch_check* check, size_t index, lantern_launch_issue* out);

/* § 8.7: offer, warn or refuse, from `requires` and what the app knows. */
typedef struct lantern_version_fact
{
    const char* key; /* "firmware", "atmosphere", "glibc"… */
    const char* value; /* dotted, "18.0.0" */
} lantern_version_fact;
typedef struct lantern_device_facts
{
    size_t struct_size;
    const lantern_version_fact* versions;
    size_t version_count;
    bool has_ram_mb;
    uint64_t ram_mb;
    bool has_screen;
    uint32_t screen_width;
    uint32_t screen_height;
    bool has_gpus;
    const char* const* gpus; /* "gles2", "vulkan"… */
    size_t gpu_count;
} lantern_device_facts;
typedef int32_t lantern_offer;
enum
{
    LANTERN_OFFER  = 0,
    LANTERN_WARN   = 1,
    LANTERN_REFUSE = 2
};
typedef int32_t lantern_condition_state;
enum
{
    LANTERN_CONDITION_MET        = 0,
    LANTERN_CONDITION_FAILED     = 1,
    LANTERN_CONDITION_UNREADABLE = 2
};
typedef struct lantern_condition
{
    size_t struct_size;
    lantern_str key; /* "min.glibc", "gpu", or an unknown member's key */
    lantern_str detail; /* for people */
    lantern_condition_state state;
} lantern_condition;
typedef struct lantern_requires_check lantern_requires_check;
/* `platform` names the profile (Annex A); UNSUPPORTED without one. */
LANTERN_API lantern_status lantern_check_requires(const lantern_requires* requires_, const char* platform,
    const lantern_device_facts* device, const lantern_allocator* allocator, lantern_requires_check** out,
    lantern_error* error);
LANTERN_API void lantern_requires_check_free(lantern_requires_check* check);
LANTERN_API lantern_offer lantern_requires_check_get_offer(const lantern_requires_check* check);
LANTERN_API size_t lantern_requires_check_get_condition_count(const lantern_requires_check* check);
LANTERN_API bool lantern_requires_check_get_condition(
    const lantern_requires_check* check, size_t index, lantern_condition* out);

/* § 6.1, Annex B.15 (since version 7): packages a device cannot use, and
 * variants of one game. The apps are those of a page or a list; an
 * `installed` array holds the apps the device has installed. */
typedef int32_t lantern_install;
enum
{
    LANTERN_INSTALL     = 0, /* the client knows the format and every token, and no update is inside */
    LANTERN_UNAVAILABLE = 1 /* listed, not installed, with reasons */
};
typedef struct lantern_install_decision lantern_install_decision;
/* Whether a client installs `app`. `formats`: the package formats it knows;
 * `satisfies`: the `requires` tokens it knows and the device provides;
 * `installed` (may be NULL with a count of 0): the apps the device has
 * installed. A format or a token it does not know is refused (L-6.1-3,
 * L-6.1-4), and so is an update that an installed app includes (L-6.1-5). */
LANTERN_API lantern_status lantern_app_install_decision(const lantern_app* app, const char* const* formats,
    size_t formats_count, const char* const* satisfies, size_t satisfies_count,
    const lantern_app* const* installed, size_t installed_count, const lantern_allocator* allocator,
    lantern_install_decision** out, lantern_error* error);
LANTERN_API void lantern_install_decision_free(lantern_install_decision* decision);
LANTERN_API lantern_install lantern_install_decision_get_verdict(const lantern_install_decision* decision);
/* "format 'xcz'", "requires 'sigpatch'", "already included by an installed app". */
LANTERN_API size_t lantern_install_decision_get_reason_count(const lantern_install_decision* decision);
LANTERN_API lantern_str lantern_install_decision_get_reason_at(
    const lantern_install_decision* decision, size_t index);
/* L-6.1-5: whether `app` is an update that an installed app includes at its
 * `version_code` or above. */
LANTERN_API bool lantern_app_included(
    const lantern_app* app, const lantern_app* const* installed, size_t installed_count);
/* Annex B.15: the variant to install by default among apps that share an
 * `app_id` and a `version_code`: the fewest `requires`, then the smallest
 * `size`, then the smaller `id`. One of `variants`, NULL for none. */
LANTERN_API const lantern_app* lantern_prefer_variant(const lantern_app* const* variants, size_t count);

/* ------------------------------ Consoles (§ 6.1, § 8.2, Annex A.1; API 27) */

/* The console a package is made for, where a platform has several ("switch1"
 * and "switch2"). A client that knows its own console asks before it
 * downloads, and again once it holds the file, which has the last word
 * (L-6.1-14, L-6.1-15). A package that names no console is one whose console
 * is not known: nothing is said, and it installs as before (L-6.1-12). */
typedef int32_t lantern_console_check;
enum
{
    LANTERN_CONSOLE_UNSAID = 0, /* nothing to say */
    LANTERN_CONSOLE_LISTED = 1, /* made for this console */
    /* Made for another one: say so, then refuse it or leave the choice to the user */
    LANTERN_CONSOLE_OTHER = 2
};
/* `mine`: the console the app runs on; NULL or "" when it cannot tell, and
 * nothing is said. `stated`: what the file it received states
 * (lantern_program_console()), which holds over the listing; NULL or "" before
 * the download, or when the file states nothing. */
LANTERN_API lantern_console_check lantern_app_console_check(
    const lantern_app* app, const char* mine, const char* stated);
LANTERN_API lantern_console_check lantern_package_console_check(
    const lantern_package* package, const char* mine, const char* stated);
/* The package of a homebrew that a client on the console `mine` takes
 * (L-8.2-13): of `package` and `console_packages`, the one that lists it, else
 * `package`, which lantern_package_console_check() then speaks of. Borrowed
 * from `entry`. */
LANTERN_API const lantern_package* lantern_pick_for_console(const lantern_homebrew* entry, const char* mine);
/* lantern_prefer_variant() on the console `console`: a variant that lists it,
 * then one that names no console, then the others; NULL or "": as
 * lantern_prefer_variant(). */
LANTERN_API const lantern_app* lantern_prefer_variant_for_console(
    const lantern_app* const* variants, size_t count, const char* console);
/* How much of a program lantern_program_console() reads, in bytes. */
#define LANTERN_PROGRAM_HEAD 4096
/* The console a Switch program (`.nro`, `.ovl`) states, from its first
 * LANTERN_PROGRAM_HEAD bytes: "switch1", "switch2", or empty when it states
 * none, as most programs of the first Switch do: never read that as
 * "switch1". Never freed. */
LANTERN_API lantern_str lantern_program_console(const uint8_t* head, size_t size);
/* The console every program of a zip archive states; empty when it holds none,
 * when one states nothing, when they differ (L-8.2-10), or when it is not an
 * archive the library reads. Never freed. */
LANTERN_API lantern_str lantern_archive_console(
    const uint8_t* zip, size_t size, const lantern_allocator* allocator);
/* What a server gives as a package's `consoles`: what its file states, and
 * nothing else (L-6.1-10); an empty list when it states nothing, or on a
 * platform whose profile names no consoles. */
LANTERN_API lantern_status lantern_package_consoles(const char* platform, const char* format,
    const uint8_t* bytes, size_t size, const lantern_allocator* allocator, lantern_strings** out,
    lantern_error* error);
/* A console's name (§ 6.1): 1 to 32 lower-case letters, digits and '-', not
 * starting with '-'. */
LANTERN_API bool lantern_is_console_name(const char* name);

/* Annex A.1 (since version 21): where a client writes a `nup`, a package a
 * launcher runs from the SD card (L-A.1-2, L-A.1-4). One file
 * `/Games/<name> [<app_id>][v<version_code>].nup`, or on FAT32 (`fat32`) a
 * file over LANTERN_NUP_PART bytes in parts of at most that many bytes,
 * `....nup.001`, `....nup.002` and so on, in order. `<name>` is `title`
 * without the characters the file systems forbid, the spaces and dots at its
 * ends trimmed, and cut at a character so that every name stays under 255
 * bytes (`game` when nothing is left). The file is written as `<path>.part`
 * first and renamed once its SHA-256 is checked (L-A.1-3, not in this list). */
#define LANTERN_NUP_PART 4294967295ULL
typedef struct lantern_nup_files lantern_nup_files;
LANTERN_API lantern_status lantern_nup_files_create(const char* title, const char* app_id,
    int64_t version_code, uint64_t size, bool fat32, const lantern_allocator* allocator,
    lantern_nup_files** out, lantern_error* error);
LANTERN_API void lantern_nup_files_free(lantern_nup_files* files);
LANTERN_API size_t lantern_nup_files_get_count(const lantern_nup_files* files);
LANTERN_API lantern_str lantern_nup_files_get_path_at(const lantern_nup_files* files, size_t index);
LANTERN_API uint64_t lantern_nup_files_get_size_at(const lantern_nup_files* files, size_t index);

/* Since API 67. lantern_nup_files_create() for a launcher that reads no `.001`:
 * the parts are `....nup/00`, `01` and so on, in a folder of that name
 * (L-A.1-4), which keeps `.part` until the whole is checked. Read and free the
 * result as the other's. */
LANTERN_API lantern_status lantern_nup_folder_files_create(const char* title, const char* app_id,
    int64_t version_code, uint64_t size, bool fat32, const lantern_allocator* allocator,
    lantern_nup_files** out, lantern_error* error);

/* Since API 67. Whether a client may place `app` in a launcher's folder instead
 * of installing it (Annex A.1, L-A.1-7): only where it cannot install
 * (`can_install` false), an `nsp`, `nsz`, `xci` or `xcz` of the first Switch
 * with no `requires`. False for a NULL app. */
LANTERN_API bool lantern_app_launcher_placeable(const lantern_app* app, bool can_install);

/* Since API 67. Where a client places such a package (L-A.1-8 to L-A.1-11):
 * one file `<folder>/<name> [<app_id>][v<version_code>].<format>`, or on FAT32
 * a file over LANTERN_NUP_PART bytes in parts, `....001`, `....002` and so on,
 * or with `as_folder` `00`, `01`... in a folder of that name, whichever the
 * launcher reads. `folder` is the one the user agreed to, `title` the base
 * game's, for its updates and add-ons too. What is written keeps `.part` until
 * the SHA-256 of the whole file is checked, which these paths do not show.
 * Read and free the result as lantern_nup_files_create()'s. */
LANTERN_API lantern_status lantern_launcher_files_create(const char* folder, const char* title,
    const char* app_id, int64_t version_code, const char* format, uint64_t size, bool fat32, bool as_folder,
    const lantern_allocator* allocator, lantern_nup_files** out, lantern_error* error);

/* Paths on the device (§ 8.2, § 8.6). */
typedef int32_t lantern_path_problem;
enum
{
    LANTERN_PATH_OK            = 0,
    LANTERN_PATH_EMPTY         = 1,
    LANTERN_PATH_NOT_ABSOLUTE  = 2,
    LANTERN_PATH_ABSOLUTE      = 3,
    LANTERN_PATH_DRIVE_LETTER  = 4,
    LANTERN_PATH_EMPTY_PART    = 5,
    LANTERN_PATH_DOT_PART      = 6,
    LANTERN_PATH_BACKSLASH     = 7,
    LANTERN_PATH_COLON         = 8,
    LANTERN_PATH_QUOTE         = 9,
    LANTERN_PATH_CONTROL       = 10,
    LANTERN_PATH_PART_TOO_LONG = 11,
    LANTERN_PATH_TOO_LONG      = 12,
    LANTERN_PATH_NOT_A_FOLDER  = 13
};
LANTERN_API lantern_path_problem lantern_check_device_path(const char* path, size_t size);
LANTERN_API lantern_path_problem lantern_check_data_path(const char* path, size_t size);
LANTERN_API lantern_path_problem lantern_check_data_root(const char* path, size_t size);
/* For people ("a part is . or .."). */
LANTERN_API const char* lantern_path_problem_text(lantern_path_problem problem);
typedef int32_t lantern_root_match;
enum
{
    LANTERN_ROOT_OUTSIDE    = 0,
    LANTERN_ROOT_FREE       = 1,
    LANTERN_ROOT_CONSENT    = 2,
    LANTERN_ROOT_NO_PROFILE = 3
};
LANTERN_API lantern_root_match lantern_match_roots(
    const char* platform, const char* homebrew_id, const char* path);
/* The core's forms (§ 4.3, § 8.1). */
LANTERN_API bool lantern_is_platform_name(const char* name);
LANTERN_API bool lantern_is_homebrew_id(const char* id);
/* Whether Annex A has a profile for the platform. */
LANTERN_API bool lantern_has_profile(const char* platform);

/* ------------------------------------------------------------ Cheats (§ 10) */

typedef struct lantern_cheats_query
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
    const char* build_id;
} lantern_cheats_query;
LANTERN_API lantern_status lantern_client_cheats(lantern_client* client, const lantern_cheats_query* query,
    lantern_cheat_sets** out, lantern_error* error);
/* A set's text (1 MiB at most), checked against its size and SHA-256. */
LANTERN_API lantern_status lantern_client_cheat_text(
    lantern_client* client, const lantern_cheat_set* set, lantern_string** out, lantern_error* error);
typedef struct lantern_cheat_write
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
    const char* build_id;
    const char* source;
    const char* note;
    const char* text;
} lantern_cheat_write;
/* Scope cheats.write: POST (409 conflict when it exists), PUT, DELETE. */
LANTERN_API lantern_status lantern_client_create_cheat_set(
    lantern_client* client, const lantern_cheat_write* set, lantern_cheat_set** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_replace_cheat_set(
    lantern_client* client, const char* id, const lantern_cheat_write* set, lantern_error* error);
LANTERN_API lantern_status lantern_client_delete_cheat_set(
    lantern_client* client, const char* id, lantern_error* error);

/* ------------------------------------------------------------- Saves (§ 9) */

/* The account's backups, newest first per title. */
LANTERN_API lantern_status lantern_client_saves(lantern_client* client, const char* title_id,
    const char* platform, lantern_saves** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_download_save(lantern_client* client, const lantern_save* save,
    lantern_download_state* state, lantern_download_sink* sink, lantern_error* error);
LANTERN_API lantern_status lantern_client_delete_save(
    lantern_client* client, const lantern_save* save, lantern_error* error);

typedef struct lantern_save_info
{
    size_t struct_size;
    const char* platform; /* overrides the configuration's */
    const char* kind; /* account, device, bcat, cache, other */
    const char* slot;
    bool has_game_version_code;
    uint64_t game_version_code;
    const char* profile; /* 64 bytes at most */
    const char* note; /* 120 bytes at most */
    /* Since API 2: an archive encrypted on the device (§ 9.4), its save key's
     * id (lantern_save_key_id_text()), sent as Lantern-Save-Encryption.
     * Leave profile and note out unless the user wants them shown. */
    const char* encryption_key_id;
    /* Since API 63 (§ 9.6): the save_ids this backup was made from, 8 at
     * most, each once. `has_parents` false says nothing of its line; true
     * with a count of 0 starts a line of its own. After a choice between
     * several, name every head shown, the newest first, 8 at most
     * (L-9.6-10). `sealed` (lantern_seal_save_block(), NULL or "" for none)
     * goes on an encrypted backup only. */
    bool has_parents;
    const char* const* parents;
    size_t parent_count;
    const char* sealed;
} lantern_save_info;
/* Since API 66. Whether the server takes new saves from this caller (§ 9.1): false
 * where it does not offer them, and where it is closed to new ones, which
 * lantern_client_offers(LANTERN_FAMILY_SAVES) above 0 then tells: those it has
 * are still listed, read and erased. A save is then not sent, in one request or
 * by opening an upload (UNSUPPORTED); an upload already open goes on. */
LANTERN_API bool lantern_client_saves_open(const lantern_client* client);
/* § 9.2: at most limits.save_body bytes, in one request. */
LANTERN_API lantern_status lantern_client_upload_save(lantern_client* client, const char* title_id,
    const uint8_t* archive, size_t size, const lantern_save_info* info, lantern_save** out,
    lantern_error* error);

typedef struct lantern_upload_request
{
    size_t struct_size;
    uint64_t size;
    uint8_t sha256[32];
    const char* kind;
    const char* slot;
    bool has_game_version_code;
    uint64_t game_version_code;
    const char* profile;
    const char* note;
    /* Since API 2: an encrypted backup's `encryption` (§ 9.4), both or
     * neither; lantern_encrypting_source_describe() sets them */
    const char* encryption_scheme;
    const char* encryption_key_id;
    /* Since API 63: as in lantern_save_info (§ 9.6). */
    bool has_parents;
    const char* const* parents;
    size_t parent_count;
    const char* sealed;
} lantern_upload_request;
/* § 9.3, a step at a time: open, HEAD, PATCH a chunk, DELETE. */
LANTERN_API lantern_status lantern_client_open_upload(lantern_client* client, const char* title_id,
    const lantern_upload_request* request, const char* platform, lantern_upload_session** out,
    lantern_error* error);
LANTERN_API lantern_status lantern_client_upload_offset(
    lantern_client* client, const char* upload, uint64_t* offset, lantern_error* error);
/* § 9.3, L-9.3-3: HEAD, with Upload-Length and Lantern-Chunk-Size when the
 * server sends them, for an app that kept only the upload's address (the
 * resumable call below reads the chunk size from it). Since API 6. */
typedef struct lantern_upload_head
{
    size_t struct_size;
    uint64_t offset;
    bool has_length;
    uint64_t length;
    bool has_chunk_size;
    uint64_t chunk_size;
} lantern_upload_head;
LANTERN_API lantern_status lantern_client_upload_head(
    lantern_client* client, const char* upload, lantern_upload_head* out, lantern_error* error);
/* *save is set (owned) once the last chunk is in, NULL before; a 409
 * (conflict) says the offset is not the server's: ask upload_offset(). */
LANTERN_API lantern_status lantern_client_upload_chunk(lantern_client* client, const char* upload,
    uint64_t offset, const uint8_t* chunk, size_t size, uint64_t* new_offset, lantern_save** save,
    lantern_error* error);
LANTERN_API lantern_status lantern_client_abandon_upload(
    lantern_client* client, const char* upload, lantern_error* error);

/* An upload in progress, kept to resume after a cut or a restart. */
typedef struct lantern_upload_progress lantern_upload_progress;
LANTERN_API lantern_status lantern_upload_progress_create(
    const lantern_allocator* allocator, lantern_upload_progress** out, lantern_error* error);
LANTERN_API void lantern_upload_progress_free(lantern_upload_progress* progress);
LANTERN_API void lantern_upload_progress_reset(lantern_upload_progress* progress);
/* The upload's address (empty before it is opened), and what the server has. */
LANTERN_API lantern_str lantern_upload_progress_url(const lantern_upload_progress* progress);
LANTERN_API uint64_t lantern_upload_progress_offset(const lantern_upload_progress* progress);
/* As lantern_download_state_save() and _load(): JSON with `schema` 1. */
LANTERN_API lantern_status lantern_upload_progress_save(
    const lantern_upload_progress* progress, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_upload_progress_load(
    lantern_upload_progress* progress, const char* json, size_t size, lantern_error* error);
/* § 9.3 whole: opens the upload, or asks where it is, then sends the rest
 * in chunks of at most `max_chunk` bytes (0: 1 MiB). A lost connection
 * leaves `progress` where the server is: call again to resume. */
LANTERN_API lantern_status lantern_client_upload_resumable(lantern_client* client, const char* title_id,
    const lantern_upload_request* request, lantern_upload_source* source, lantern_upload_progress* progress,
    size_t max_chunk, const char* platform, lantern_save** out, lantern_error* error);

/* ---------------------------------------------------------- Requests (§ 11) */

LANTERN_API lantern_status lantern_client_requests(
    lantern_client* client, const char* platform, lantern_title_requests** out, lantern_error* error);
typedef struct lantern_request_create
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
} lantern_request_create;
/* 201 for a new request, 200 for the open one of the same title. */
LANTERN_API lantern_status lantern_client_request_title(lantern_client* client,
    const lantern_request_create* request, lantern_title_request** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_withdraw_request(
    lantern_client* client, const char* id, lantern_error* error);

/* ---------------------------------------------------- Administration (§ 5.7) */

typedef struct lantern_page_query
{
    size_t struct_size;
    uint32_t page_size; /* 0: the server's */
    const char* cursor;
} lantern_page_query;
typedef struct lantern_admin_user_create
{
    size_t struct_size;
    const char* name;
    const char* const* scopes;
    size_t scope_count;
    const char* state;
} lantern_admin_user_create;
typedef struct lantern_admin_user_update
{
    size_t struct_size;
    const char* state; /* NULL: unchanged */
    const char* const* scopes; /* NULL: unchanged; not NULL with a zero count: no scope at all */
    size_t scope_count;
} lantern_admin_user_update;
typedef struct lantern_rating_cap_input
{
    size_t struct_size;
    bool has_age;
    uint64_t age;
    const char* system;
    const char* rating;
    const char* unrated;
} lantern_rating_cap_input;
typedef struct lantern_admin_pairing_decision
{
    size_t struct_size;
    const char* decision; /* "approve" or "refuse" */
    const char* user;
    const char* const* scopes;
    size_t scope_count;
    const lantern_rating_cap_input* rating_cap; /* NULL: none */
} lantern_admin_pairing_decision;
typedef struct lantern_admin_request_decision
{
    size_t struct_size;
    const char* decision; /* "decline" or "done" */
    const char* reason; /* with "decline" only: 1 to 512 bytes the requester reads; NULL: none */
} lantern_admin_request_decision;
typedef struct lantern_invitation_create
{
    size_t struct_size;
    const char* user;
    const char* const* scopes;
    size_t scope_count;
    const char* expires; /* RFC 3339 */
    uint64_t devices;
    const lantern_rating_cap_input* rating_cap;
    const char* note;
} lantern_invitation_create;

LANTERN_API lantern_status lantern_client_admin_users(
    lantern_client* client, const lantern_page_query* page, lantern_admin_users** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_create_user(lantern_client* client,
    const lantern_admin_user_create* user, lantern_admin_user** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_update_user(lantern_client* client, const char* name,
    const lantern_admin_user_update* change, lantern_admin_user** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_devices(lantern_client* client, const char* user,
    const lantern_page_query* page, lantern_admin_devices** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_revoke_device(
    lantern_client* client, const char* id, lantern_error* error);
/* Each waiting pairing's code and key, to compare with the console's screen. */
LANTERN_API lantern_status lantern_client_admin_pairings(lantern_client* client,
    const lantern_page_query* page, lantern_admin_pairings** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_decide_pairing(lantern_client* client, const char* id,
    const lantern_admin_pairing_decision* decision, lantern_error* error);
/* Every account's requests, newest first (§ 11), filtered by status (open,
 * done, declined), user and platform when given (NULL: any). */
LANTERN_API lantern_status lantern_client_admin_requests(lantern_client* client, const char* status,
    const char* user, const char* platform, const lantern_page_query* page, lantern_admin_requests** out,
    lantern_error* error);
/* An admin's decision on an open request; one no longer open is a 409. */
LANTERN_API lantern_status lantern_client_admin_decide_request(lantern_client* client, const char* id,
    const lantern_admin_request_decision* decision, lantern_title_request** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_invitations(
    lantern_client* client, const lantern_page_query* page, lantern_invitations** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_create_invitation(lantern_client* client,
    const lantern_invitation_create* invitation, lantern_invitation** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_revoke_invitation(
    lantern_client* client, const char* id, lantern_error* error);

/* ----------------------------------------------------- Discovery (§ 4.1) */

/* {"schema":1,"lantern":"discover"}, to send to UDP 47115. */
LANTERN_API lantern_str lantern_discovery_request(void);
/* A datagram read as a reply: LANTERN_ABSENT for a newer schema; an error
 * for one that is not a reply (drop it). */
LANTERN_API lantern_status lantern_read_discovery_datagram(const uint8_t* bytes, size_t size,
    const lantern_allocator* allocator, lantern_discovery_reply** out, lantern_error* error);
/* "https://<address>:<port>" (IPv6 in brackets, its zone, `fe80::1%eth0`, as
 * `%25eth0`): the origin a client takes. */
LANTERN_API lantern_status lantern_discovered_origin(const char* address, uint16_t port,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

typedef struct lantern_datagram
{
    size_t size; /* bytes received into the buffer */
    char address[64]; /* the source, as text, NUL-terminated */
    uint16_t port;
} lantern_datagram;
typedef struct lantern_udp_callbacks
{
    size_t struct_size;
    void* user;
    lantern_status (*send_to)(
        void* user, const char* address, uint16_t port, const uint8_t* bytes, size_t size);
    /* The next datagram into buffer[0..capacity), *received false when none
     * came within `timeout_ms`. */
    lantern_status (*receive)(void* user, uint8_t* buffer, size_t capacity, uint32_t timeout_ms,
        lantern_datagram* out, bool* received);
    void (*release)(void* user);
    /* Since API 20. Whether this is an IPv6 socket (NULL: IPv4): DNS-SD
     * writes to the group of its family, ff02::fb or 224.0.0.251. */
    bool (*is_ipv6)(void* user);
} lantern_udp_callbacks;
typedef struct lantern_udp_socket lantern_udp_socket;
LANTERN_API lantern_status lantern_udp_socket_create(const lantern_udp_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_udp_socket** out, lantern_error* error);
LANTERN_API void lantern_udp_socket_free(lantern_udp_socket* socket);

/* A peer (§ 19.4), where its discovery reply says it serves. */
typedef struct lantern_peer_endpoint
{
    size_t struct_size;
    const char* host; /* the reply's source address */
    uint16_t port;
    const char* base; /* "/lantern" */
    bool tls;
} lantern_peer_endpoint;

/* A peer found (§ 19.5): a hint, as a server's reply is; borrowed for the call. */
typedef struct lantern_discovered_peer
{
    size_t struct_size;
    lantern_str address; /* the reply's source */
    const lantern_peer_reply* reply;
    lantern_peer_endpoint endpoint; /* its texts NUL-terminated, borrowed */
    /* Since API 23. What the peer says it is, for lantern_peer_identity: its
     * uid (empty: it cannot be identified, and nothing is kept about it) and
     * the fingerprint it announces, over HTTPS. */
    lantern_str uid;
    bool has_spki;
    uint8_t spki[32];
} lantern_discovered_peer;
/* Once per peer (by uid); false to stop. Since API 2. */
typedef bool (*lantern_discovery_peer_handler)(void* user, const lantern_discovered_peer* peer);

typedef struct lantern_discovered_server
{
    size_t struct_size;
    lantern_str address; /* the reply's source */
    lantern_str origin; /* "https://<address>:<port>" */
    const lantern_discovery_reply* reply;
} lantern_discovered_server;
/* Once per server (by uid); false to stop. Everything is borrowed for the call. */
typedef bool (*lantern_discovery_handler)(void* user, const lantern_discovered_server* server);
typedef struct lantern_discovery_options
{
    size_t struct_size;
    const char* address; /* the subnet's broadcast ("192.168.1.255"), or one server's */
    uint16_t port; /* 0: 47115 */
    uint32_t wait_ms; /* how long to listen; 0: 1500 */
    uint32_t attempts; /* requests sent over the wait; 0: 2 */
    const lantern_limits* limits;
    /* Since API 2: ask the peers too (§ 19.5), at most once a minute, each
     * one found given to `on_peer` (with the same `user`) */
    bool peers;
    lantern_discovery_peer_handler on_peer;
} lantern_discovery_options;
LANTERN_API lantern_status lantern_discover(lantern_udp_socket* socket,
    const lantern_discovery_options* options, lantern_discovery_handler handler, void* user,
    lantern_error* error);

/* DNS-SD (§ 4.1, § 19.5): the servers (or the peers) advertised with multicast
 * DNS, found by a single question sent from a port of the client's own, which
 * responders answer straight back (RFC 6762 § 6.7): no group is joined. The
 * servers come to `handler` as discover()'s do, once each by uid; a peer to
 * `on_peer`, once each by name and address, with the `uid` its record gives
 * (empty when it gives none) and one slot. The question goes to 224.0.0.251 on an
 * IPv4 socket and to ff02::fb on an IPv6 one (`is_ipv6` of its callbacks).
 * Since API 5; IPv6 since API 20. */
typedef int32_t lantern_dnssd_ip_version;
enum
{
    LANTERN_DNSSD_IP_ALL = 0, /* a host's IPv4 address when it has one, its IPv6 one otherwise */
    LANTERN_DNSSD_IP_V4  = 1,
    LANTERN_DNSSD_IP_V6  = 2,
};
typedef struct lantern_dnssd_options
{
    size_t struct_size;
    const char* address; /* NULL: the group, 224.0.0.251; or one responder's address */
    uint16_t port; /* 0: 5353 */
    uint32_t wait_ms; /* how long to listen; 0: 2000 */
    const lantern_limits* limits;
    /* Browse `_lantern-peer._tcp` instead of `_lantern._tcp`: the peers come to `on_peer` */
    bool peers;
    lantern_discovery_peer_handler on_peer;
    /* Since API 20. NULL: ff02::fb, or one responder's IPv6 address; for an
     * IPv6 socket, `address` NULL stands for it too */
    const char* address6;
    lantern_dnssd_ip_version ip_version; /* which address of a host is offered */
} lantern_dnssd_options;
LANTERN_API lantern_status lantern_browse_dnssd(lantern_udp_socket* socket,
    const lantern_dnssd_options* options, lantern_discovery_handler handler, void* user,
    lantern_error* error);
/* Since API 20. The same on two sockets, one for each family: `address` and
 * `address6` are asked on the IPv4 and the IPv6 one, and both are read. With
 * `LANTERN_DNSSD_IP_ALL`, an IPv6 socket that cannot send leaves the browse to
 * IPv4; with `LANTERN_DNSSD_IP_V6` it is an error. A link-local IPv6 address
 * (fe80::/10) comes with the zone its answer came by (`fe80::1%eth0`, and
 * `%25eth0` in the origin, RFC 6874); one that came with none is not offered. */
LANTERN_API lantern_status lantern_browse_dnssd_dual(lantern_udp_socket* socket4, lantern_udp_socket* socket6,
    const lantern_dnssd_options* options, lantern_discovery_handler handler, void* user,
    lantern_error* error);

/* ===================================================== Draft 0.5 (API 2) */

/* ------------------------------------------------------- Events (§ 18) */

typedef int32_t lantern_event_kind;
enum
{
    LANTERN_EVENT_READY       = 0,
    LANTERN_EVENT_LIBRARY     = 1,
    LANTERN_EVENT_REQUEST     = 2,
    LANTERN_EVENT_PAIRING     = 3,
    LANTERN_EVENT_SAVE        = 4,
    LANTERN_EVENT_SYNC        = 5,
    LANTERN_EVENT_SHUTDOWN    = 6,
    LANTERN_EVENT_MESSAGE     = 7, /* since API 27 */
    LANTERN_EVENT_MAINTENANCE = 8, /* since API 43 */
    LANTERN_EVENT_PICKUP      = 9, /* since API 44: read the games left for this console again (§ 23) */
    LANTERN_EVENT_TURN        = 10 /* since API 46 */
};
/* "ready", "library"…; "" for another value. */
LANTERN_API const char* lantern_event_kind_name(lantern_event_kind kind);

/* What the app keeps between streams: the last event's id (Last-Event-ID),
 * the server's `retry`, the connections that failed in a row. */
typedef struct lantern_event_stream_state lantern_event_stream_state;
LANTERN_API lantern_status lantern_event_stream_state_create(
    const lantern_allocator* allocator, lantern_event_stream_state** out, lantern_error* error);
LANTERN_API void lantern_event_stream_state_free(lantern_event_stream_state* state);
/* Empty: the stream starts from now (its `ready` gives where). */
LANTERN_API lantern_str lantern_event_stream_state_last_id(const lantern_event_stream_state* state);
/* An id the app kept (512 bytes at most): false, and nothing set, otherwise. */
LANTERN_API bool lantern_event_stream_state_set_last_id(lantern_event_stream_state* state, const char* id);
/* § 18.1's 410: read again what is shown, and connect without an id. */
LANTERN_API void lantern_event_stream_state_forget_position(lantern_event_stream_state* state);
LANTERN_API uint32_t lantern_event_stream_state_retry_ms(const lantern_event_stream_state* state);
LANTERN_API uint32_t lantern_event_stream_state_failures(const lantern_event_stream_state* state);
/* How long to wait before connecting again (L-18.1-9): `retry` at least,
 * doubled per failure in a row, `jitter` (0 to 1) the app's, 5 min at most. */
LANTERN_API uint32_t lantern_event_stream_state_reconnect_delay_ms(
    const lantern_event_stream_state* state, double jitter);

/* An event of § 18.2 the client reads, of a schema it reads; borrowed for
 * the call. `data` is its JSON, for the lantern_read_*_event() functions. */
typedef struct lantern_stream_event
{
    size_t struct_size;
    lantern_event_kind kind;
    lantern_str id;
    lantern_str data;
} lantern_stream_event;
typedef struct lantern_event_callbacks
{
    size_t struct_size;
    void* user;
    /* Each event; false closes the stream. Required. */
    bool (*on_event)(void* user, const lantern_stream_event* event);
    /* A heartbeat: the stream is alive. Optional. */
    bool (*on_heartbeat)(void* user);
} lantern_event_callbacks;
/* § 18.1: the stream from the state's last id on, until the server ends
 * it, a callback stops it, or the transport is cut (its read timeout is
 * what notices a silent stream: lantern_client_event_silence_limit()).
 * `platform` NULL: the configuration's. A 410 forgets the position. */
LANTERN_API lantern_status lantern_client_events(lantern_client* client, lantern_event_stream_state* state,
    const lantern_event_callbacks* callbacks, const char* platform, lantern_error* error);
/* § 18.3: the events after `since` (the changes' `events`), as soon as one
 * comes or after `wait` seconds (lowered to limits.wait). */
LANTERN_API lantern_status lantern_client_wait_changes(lantern_client* client, const char* since,
    uint32_t wait, const char* platform, lantern_changes** out, lantern_error* error);
/* Seconds: twice the server's heartbeat, after which a stream is dead. */
LANTERN_API uint32_t lantern_client_event_silence_limit(const lantern_client* client);

/* Each event's document, with the `schema` rule (LANTERN_ABSENT: ignore it). */
typedef struct lantern_library_event lantern_library_event;
typedef struct lantern_request_event lantern_request_event;
typedef struct lantern_pairing_event lantern_pairing_event;
typedef struct lantern_save_event lantern_save_event;
typedef struct lantern_sync_event lantern_sync_event;
typedef struct lantern_shutdown_event lantern_shutdown_event;
LANTERN_API lantern_status lantern_read_library_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_library_event** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_request_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_request_event** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_pairing_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_pairing_event** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_save_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_save_event** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_sync_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_sync_event** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_shutdown_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_shutdown_event** out, lantern_error* error);
LANTERN_API void lantern_library_event_free(lantern_library_event* event);
LANTERN_API void lantern_request_event_free(lantern_request_event* event);
LANTERN_API void lantern_pairing_event_free(lantern_pairing_event* event);
LANTERN_API void lantern_save_event_free(lantern_save_event* event);
LANTERN_API void lantern_sync_event_free(lantern_sync_event* event);
LANTERN_API void lantern_shutdown_event_free(lantern_shutdown_event* event);
LANTERN_API size_t lantern_library_event_get_families_count(const lantern_library_event* event);
LANTERN_API lantern_str lantern_library_event_get_families_at(
    const lantern_library_event* event, size_t index);
LANTERN_API size_t lantern_library_event_get_platforms_count(const lantern_library_event* event);
LANTERN_API lantern_str lantern_library_event_get_platforms_at(
    const lantern_library_event* event, size_t index);
LANTERN_API lantern_str lantern_request_event_get_id(const lantern_request_event* event);
LANTERN_API lantern_str lantern_request_event_get_platform(const lantern_request_event* event);
LANTERN_API lantern_str lantern_request_event_get_title_id(const lantern_request_event* event);
/* Empty when deleted. */
LANTERN_API lantern_str lantern_request_event_get_status(const lantern_request_event* event);
LANTERN_API bool lantern_request_event_get_deleted(const lantern_request_event* event);
LANTERN_API lantern_str lantern_pairing_event_get_id(const lantern_pairing_event* event);
LANTERN_API lantern_str lantern_pairing_event_get_code(const lantern_pairing_event* event);
LANTERN_API lantern_str lantern_pairing_event_get_device(const lantern_pairing_event* event);
LANTERN_API lantern_str lantern_pairing_event_get_key(const lantern_pairing_event* event);
LANTERN_API lantern_str lantern_pairing_event_get_expires(const lantern_pairing_event* event);
LANTERN_API lantern_str lantern_save_event_get_platform(const lantern_save_event* event);
LANTERN_API lantern_str lantern_save_event_get_title_id(const lantern_save_event* event);
LANTERN_API lantern_str lantern_save_event_get_save_id(const lantern_save_event* event);
LANTERN_API lantern_str lantern_save_event_get_created(const lantern_save_event* event);
LANTERN_API lantern_str lantern_save_event_get_device(const lantern_save_event* event);
LANTERN_API lantern_str lantern_sync_event_get_collection(const lantern_sync_event* event);
LANTERN_API uint64_t lantern_sync_event_get_rev(const lantern_sync_event* event);
/* Seconds before connecting again; false when the event gives none. */
LANTERN_API bool lantern_shutdown_event_get_retry(const lantern_shutdown_event* event, uint64_t* out);
/* Since API 27. For an administrator: whose request it is; empty otherwise. */
LANTERN_API lantern_str lantern_request_event_get_user(const lantern_request_event* event);
/* Since API 27. A message was written, or, without `id`, the account read or
 * removed some elsewhere (§ 5.9). Its text is never here: read the messages
 * again (L-18.2-6). */
typedef struct lantern_message_event lantern_message_event;
LANTERN_API lantern_status lantern_read_message_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_message_event** out, lantern_error* error);
LANTERN_API void lantern_message_event_free(lantern_message_event* event);
LANTERN_API lantern_str lantern_message_event_get_id(const lantern_message_event* event);
/* "account" or "server". */
LANTERN_API lantern_str lantern_message_event_get_from(const lantern_message_event* event);
/* The account's messages not read; false when the event does not say. */
LANTERN_API bool lantern_message_event_get_unread(const lantern_message_event* event, uint64_t* out);
/* For an administrator: whose conversation it is; empty for an announcement. */
LANTERN_API lantern_str lantern_message_event_get_user(const lantern_message_event* event);

/* ------------------------------------------- Mirrors and peers (§ 19) */

/* A server whose grants a peer takes: its uid and its grant key (the
 * handshake's peers.key, lantern_grant_key_of()). */
typedef struct lantern_grant_key
{
    const char* uid;
    uint8_t key[32];
} lantern_grant_key;
/* What a grant says, once it verified. */
typedef struct lantern_grant_claims
{
    size_t struct_size;
    int64_t exp;
    uint8_t sha256[32];
    uint64_t size;
    char uid[37];
} lantern_grant_claims;
/* A server's grant key, from its handshake. */
LANTERN_API lantern_status lantern_grant_key_of(
    const lantern_handshake* handshake, uint8_t out[32], lantern_error* error);
/* L-19.4-1, a peer's check: the grant verifies by the key of the server it
 * names (one of `servers`), its `exp` is not past at `now` (Unix seconds),
 * its file is `sha256`. Anything else is LANTERN_ERROR_REFUSED (403). */
LANTERN_API lantern_status lantern_verify_grant(const char* grant, const uint8_t sha256[32], int64_t now,
    const lantern_grant_key* servers, size_t server_count, lantern_grant_claims* out, lantern_error* error);
/* § 19.3: a grant for a file the caller may read, for a peer. */
LANTERN_API lantern_status lantern_client_grant(
    lantern_client* client, const uint8_t sha256[32], lantern_grant** out, lantern_error* error);
/* § 19.2: the file from a mirror (nothing of the server's sent to it),
 * checked by `target`; or each mirror in turn, then the server. */
LANTERN_API lantern_status lantern_client_download_from_mirror(lantern_client* client, const char* mirror,
    const lantern_download_target* target, lantern_download_state* state, lantern_download_sink* sink,
    lantern_error* error);
LANTERN_API lantern_status lantern_client_download_with_mirrors(lantern_client* client,
    const lantern_mirror* const* mirrors, size_t mirror_count, const lantern_download_target* target,
    lantern_download_state* state, lantern_download_sink* sink, lantern_error* error);

/* Trusting a peer's connection (§ 19.6), since API 23. No authority vouches
 * for a peer's certificate: the client pins it, by the peer's uid, and asks
 * its user when it cannot, before the peer is sent a grant or anything but the
 * TLS handshake. The library decides; the app keeps the pins and asks. Without
 * a lantern_peer_trust every peer is refused. */

/* What a peer says it is (§ 19.5): lantern_discovered_peer's `uid` and `spki`,
 * or, for an app with its own DNS-SD, lantern_peer_identity_uid()'s and the
 * record's `spki`. */
typedef struct lantern_peer_identity
{
    size_t struct_size;
    /* A UUID in lower case, never the instance name nor the address. NULL,
     * empty or anything else: a peer that cannot be identified, which has no
     * pin and is asked about each time (L-19.6-10). */
    const char* uid;
    bool has_spki;
    uint8_t spki[32]; /* the fingerprint it announces, HTTPS only */
} lantern_peer_identity;
/* Whether `uid` is the form of a peer's: a UUID in lower case. */
LANTERN_API bool lantern_is_peer_uid(const char* uid);
/* The uid of a peer found by the app's own DNS-SD (L-19.5-5, L-19.5-6): the
 * TXT key `uid` (`txt_uid`; NULL when the record has none) or, without one,
 * that of a reply from the peer's address (`reply_uid`; NULL when there is
 * none). Empty when they disagree or are no UUID. Borrowed from the argument
 * it is. */
LANTERN_API lantern_str lantern_peer_identity_uid(const char* txt_uid, const char* reply_uid);

typedef int32_t lantern_peer_pin_mode;
enum
{
    LANTERN_PEER_PIN_PLAIN = 0, /* the user let it answer plain HTTP */
    LANTERN_PEER_PIN_TLS   = 1 /* its certificate has the fingerprint `spki` */
};
/* What the app keeps for a peer. */
typedef struct lantern_peer_pin
{
    size_t struct_size;
    lantern_peer_pin_mode mode;
    uint8_t spki[32]; /* LANTERN_PEER_PIN_TLS only */
} lantern_peer_pin;

typedef int32_t lantern_peer_state;
enum
{
    LANTERN_PEER_KNOWN       = 0, /* the pin matches: goes on */
    LANTERN_PEER_FIRST_SIGHT = 1, /* no pin, the certificate is the announced one: pinned, goes on */
    LANTERN_PEER_UNPINNABLE  = 2, /* no pin, and nothing proves who it is: asks */
    LANTERN_PEER_CHANGED     = 3, /* another certificate than the pinned one: asks */
    LANTERN_PEER_DOWNGRADED  = 4, /* a pinned certificate, and now plain HTTP: asks */
    LANTERN_PEER_UNPROTECTED = 5 /* no pin and plain HTTP: asks */
};
typedef int32_t lantern_peer_choice;
enum
{
    LANTERN_PEER_REFUSE     = 0, /* the default */
    LANTERN_PEER_TRUST_ONCE = 1, /* this transfer only, nothing kept */
    LANTERN_PEER_PIN        = 2 /* keep what the peer shows now, in place of any former pin */
};
/* "first sight", "unpinnable"… as § 19.6 writes them; "" for another value. */
LANTERN_API const char* lantern_peer_state_name(lantern_peer_state state);
/* What is wrong, in an English sentence for the user (L-19.6-3); `has_uid`
 * false: the peer cannot be identified. "" for another value. */
LANTERN_API const char* lantern_peer_state_words(lantern_peer_state state, bool has_uid);

/* What the app shows when a state asks; borrowed for the call. */
typedef struct lantern_peer_prompt
{
    size_t struct_size;
    lantern_str uid; /* empty: the peer cannot be identified */
    lantern_peer_state state;
    lantern_str words; /* lantern_peer_state_words() */
    /* The choices to show, refuse last: without LANTERN_PEER_PIN for a peer
     * that cannot be identified (answering it is then a refusal). */
    const lantern_peer_choice* choices;
    size_t choice_count;
    bool tls;
    /* Fingerprints, to compare with the peer's screen (lantern_short_form()):
     * the one pinned, the one the connection shows, the one announced. */
    bool has_pinned;
    uint8_t pinned[32];
    bool has_presented;
    uint8_t presented[32];
    bool has_announced;
    uint8_t announced[32];
} lantern_peer_prompt;
typedef struct lantern_peer_trust_callbacks
{
    size_t struct_size;
    void* user;
    /* The pin kept for a peer's uid, per profile of the app: *found false
     * when there is none. Required. To forget a peer, delete its pin. */
    lantern_status (*load)(void* user, lantern_str uid, lantern_peer_pin* out, bool* found);
    /* Replaces what is kept for `uid`. Required. */
    lantern_status (*store)(void* user, lantern_str uid, const lantern_peer_pin* pin);
    /* Asks the user: a lantern_peer_choice, anything else being a refusal.
     * Over HTTPS it is called while the connection waits. NULL: nobody to ask
     * (a transfer in the background), a state that asks is refused. */
    lantern_peer_choice (*choose)(void* user, const lantern_peer_prompt* prompt);
    void (*release)(void* user);
} lantern_peer_trust_callbacks;
/* Used by one thread at a time, as the client is. */
typedef struct lantern_peer_trust lantern_peer_trust;
LANTERN_API lantern_status lantern_peer_trust_create(const lantern_peer_trust_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_peer_trust** out, lantern_error* error);
LANTERN_API void lantern_peer_trust_free(lantern_peer_trust* trust);
/* "Trust once" holds until the end of the transfer. A download ends it by
 * itself; an app that only asked whether a peer holds a file ends it here. */
LANTERN_API void lantern_peer_trust_end_transfer(lantern_peer_trust* trust);
/* The state of the last peer looked at; false before the first. */
LANTERN_API bool lantern_peer_trust_last_state(const lantern_peer_trust* trust, lantern_peer_state* out);

/* § 19.4: whether a peer holds the file (HEAD), and the file from it, with
 * the grant alone, once `trust` admits its connection: LANTERN_ERROR_REFUSED,
 * and nothing sent, otherwise. `identity` NULL: a peer that cannot be
 * identified; `trust` NULL: refused. */
LANTERN_API lantern_status lantern_client_peer_holds_with_trust(lantern_client* client,
    const lantern_peer_endpoint* peer, const lantern_peer_identity* identity, const lantern_grant* grant,
    lantern_peer_trust* trust, bool* holds, lantern_error* error);
LANTERN_API lantern_status lantern_client_download_from_peer_with_trust(lantern_client* client,
    const lantern_peer_endpoint* peer, const lantern_peer_identity* identity, const lantern_grant* grant,
    const lantern_download_target* target, lantern_download_state* state, lantern_download_sink* sink,
    lantern_peer_trust* trust, lantern_error* error);
/* The same without an identity nor a trust: since API 23 they refuse every
 * peer (LANTERN_ERROR_REFUSED). */
LANTERN_API lantern_status lantern_client_peer_holds(lantern_client* client,
    const lantern_peer_endpoint* peer, const lantern_grant* grant, bool* holds, lantern_error* error);
LANTERN_API lantern_status lantern_client_download_from_peer(lantern_client* client,
    const lantern_peer_endpoint* peer, const lantern_grant* grant, const lantern_download_target* target,
    lantern_download_state* state, lantern_download_sink* sink, lantern_error* error);
/* ----------------------------------------- Differential updates (§ 22) */

/* A chunk index (§ 22.1), read and checked as L-22.3-1 asks: owned. Since
 * API 6 (draft 0.7), like everything below. */
typedef struct lantern_chunk_index lantern_chunk_index;
LANTERN_API void lantern_chunk_index_free(lantern_chunk_index* index);
/* The whole file's size and SHA-256, and the chunker's size (`lantern-cdc-1` or
 * `lantern-fixed-1`, 64 KiB to 4 MiB). */
LANTERN_API uint64_t lantern_chunk_index_size(const lantern_chunk_index* index);
LANTERN_API void lantern_chunk_index_sha256(const lantern_chunk_index* index, uint8_t out[32]);
LANTERN_API uint64_t lantern_chunk_index_chunker_size(const lantern_chunk_index* index);
LANTERN_API size_t lantern_chunk_index_count(const lantern_chunk_index* index);
/* The chunk at `at`, in the file's order: false when out of range. */
LANTERN_API bool lantern_chunk_index_at(
    const lantern_chunk_index* index, size_t at, uint32_t* size, uint8_t sha256[32]);
/* The index of the file of `sha256` and `file_size` from the bytes read at
 * `chunks`'s url (NULL: an index asked for by the file's SHA-256, which has
 * no `chunks` to compare with). LANTERN_ABSENT for a schema above 1 or a
 * chunker unknown here: read the file whole; an error for an index that is
 * not usable (L-22.3-1). */
LANTERN_API lantern_status lantern_read_chunk_index(const char* bytes, size_t size,
    const lantern_app_chunks* chunks, const uint8_t sha256[32], uint64_t file_size,
    const lantern_allocator* allocator, lantern_chunk_index** out, lantern_error* error);
/* § 22.1: the index `chunks` (an app's or a package's) points to, within its
 * size, checked against `chunks` and `target` (the file's size and SHA-256);
 * LANTERN_ABSENT as above. */
LANTERN_API lantern_status lantern_client_chunk_index(lantern_client* client,
    const lantern_app_chunks* chunks, const lantern_download_target* target, lantern_chunk_index** out,
    lantern_error* error);
/* GET <base>/v1/chunks/sha256/{hex} (family LANTERN_FAMILY_DELTAS): the index
 * of a file the app holds, by its SHA-256; `file_size` is the file's. */
LANTERN_API lantern_status lantern_client_chunk_index_of(lantern_client* client, const uint8_t sha256[32],
    uint64_t file_size, lantern_chunk_index** out, lantern_error* error);

/* Bytes the app holds of an older version of the file, borrowed for the call. */
typedef struct lantern_seed
{
    const uint8_t* bytes;
    size_t size;
} lantern_seed;
/* A peer asked for ranges, with the grant for this file (lantern_client_grant). */
typedef struct lantern_delta_peer
{
    size_t struct_size;
    const lantern_peer_endpoint* endpoint;
    const lantern_grant* grant;
} lantern_delta_peer;
/* Since API 39: the sources of one file, below. */
typedef struct lantern_file_sources lantern_file_sources;
typedef struct lantern_delta_options
{
    size_t struct_size;
    /* Asked first (8 at most), then the mirrors in turn (8), then the server;
     * what fails is dropped (L-19.1-3). */
    const lantern_delta_peer* peers;
    size_t peer_count;
    const lantern_mirror* const* mirrors;
    size_t mirror_count;
    /* Chunks to read are joined into one range when at most this many bytes
     * of chunks found in a seed lie between them (Annex B.13); used when
     * `has_gap`, 16 KiB otherwise. */
    bool has_gap;
    uint64_t gap;
    /* Since API 23. How the peers' connections are trusted (§ 19.6); NULL: no
     * peer is asked. */
    lantern_peer_trust* peer_trust;
    /* Since API 23. What each of `peers` says it is, in order (`peer_count`
     * of them); NULL, or a NULL one: a peer that cannot be identified. */
    const lantern_peer_identity* const* peer_identities;
    /* Since API 39. The file's sources (lantern_client_find_sources()), asked
     * before any of those; NULL: none. */
    lantern_file_sources* sources;
} lantern_delta_options;
typedef struct lantern_delta_report
{
    size_t struct_size;
    /* Bytes taken from the seeds, and bytes read as ranges and verified. */
    uint64_t from_seeds;
    uint64_t from_ranges;
    uint32_t requests;
    /* The index could not be used, or a source failed: the file was read
     * whole (L-22.3-4). */
    bool whole_file;
} lantern_delta_report;
/* § 22.3: `target` put together from `seeds` and ranges of the file read from
 * the options' peers and mirrors, then the server; each chunk is checked by
 * its SHA-256 and the file by the target's before the call succeeds, nothing
 * past the file's size is written, nothing past a range asked is read. The
 * sink is written in the file's order. An index that cannot be used, a
 * source that fails or a chunk that does not match: the sink is emptied
 * (restart) and the file read whole; an error only when that fails too.
 * To resume an interrupted run, keep the bytes already written (a verified
 * prefix) and pass them as one more seed: the chunks found there are not
 * read again, and are still checked (Annex B.4).
 * `options` and `report` may be NULL. */
LANTERN_API lantern_status lantern_client_download_with_seeds(lantern_client* client,
    const lantern_download_target* target, const lantern_app_chunks* chunks, const lantern_seed* seeds,
    size_t seed_count, lantern_download_sink* sink, const lantern_delta_options* options,
    lantern_delta_report* report, lantern_error* error);
/* The same with an index already read (kept by the app, say). */
LANTERN_API lantern_status lantern_client_download_with_index(lantern_client* client,
    const lantern_download_target* target, const lantern_chunk_index* index, const lantern_seed* seeds,
    size_t seed_count, lantern_download_sink* sink, const lantern_delta_options* options,
    lantern_delta_report* report, lantern_error* error);

/* ----------------------------- The mirrors a grant names (§ 19.7, § 22.5) */

/* Since API 39, like everything below. A server names, in the answer to a
 * grant, mirrors that serve the file to the holder of that grant. One is
 * trusted for nothing: it gets the grant and nothing else of the server's,
 * over a connection its `spki` or the CA store vouches for; each chunk is
 * checked before the sink gets it; and the server is always the last source,
 * so that a mirror that lies, stalls or lost the file costs time, never an
 * error.
 *
 *     lantern_file_sources_create(memory, &target, NULL, &file, &error);
 *     lantern_client_find_sources(client, file, chunks, &error);   chunks: the app's
 *     lantern_client_download_with_sources(client, file, state, sink, NULL, &error);
 *
 * A transport of callbacks reads from them once it says `judges_mirrors`, and
 * `checks_peers` for those that have an `spki`; the library's own do. */

/* What the app learnt of its server's mirrors, for an hour, told to nobody:
 * which one lied and how fast each was from here. Keep one per server, for
 * every file and client of it, from any thread (the allocator's too). */
typedef struct lantern_source_memory lantern_source_memory;
LANTERN_API lantern_status lantern_source_memory_create(
    const lantern_allocator* allocator, lantern_source_memory** out, lantern_error* error);
LANTERN_API void lantern_source_memory_free(lantern_source_memory* memory);

/* Where an app's or a package's chunk index is, for an app that kept its three
 * members and not the document (a queue of downloads): freed with
 * lantern_app_chunks_free(), unlike the one of a document, which is borrowed. */
LANTERN_API lantern_status lantern_app_chunks_create(const char* url, uint64_t size, const uint8_t sha256[32],
    const lantern_allocator* allocator, lantern_app_chunks** out, lantern_error* error);
LANTERN_API void lantern_app_chunks_free(lantern_app_chunks* chunks);

/* One file and where it is read: its grant, its index, the sources left.
 * Several clients of the same server, each on its thread, may read from the
 * same one at once, and share what each learns: the allocator is then used
 * from those threads. `memory` must outlive it; `target` is copied. */
LANTERN_API lantern_status lantern_file_sources_create(lantern_source_memory* memory,
    const lantern_download_target* target, const lantern_allocator* allocator, lantern_file_sources** out,
    lantern_error* error);
LANTERN_API void lantern_file_sources_free(lantern_file_sources* file);
/* The document's public mirrors (§ 19.2), by their addresses, tried after the
 * grant's sources: 8 at most, those of a mirror's form. Before any read. */
LANTERN_API lantern_status lantern_file_sources_add_mirrors(
    lantern_file_sources* file, const char* const* urls, size_t count, lantern_error* error);
/* The server's chunk index, checked: borrowed, NULL when the file has none usable. */
LANTERN_API const lantern_chunk_index* lantern_file_sources_index(const lantern_file_sources* file);
/* Where the chunk `number` of the index begins; the file's size, or 0 without
 * an index, past the last one. */
LANTERN_API uint64_t lantern_file_sources_offset_of(const lantern_file_sources* file, size_t number);
/* The chunks that hold the bytes `first_byte` to `last_byte`, included. False,
 * without any, when there is no index or the range is not in the file. */
LANTERN_API bool lantern_file_sources_chunks_of(
    const lantern_file_sources* file, uint64_t first_byte, uint64_t last_byte, size_t* first, size_t* count);
/* How many sources may still be tried before the server. */
LANTERN_API size_t lantern_file_sources_left(const lantern_file_sources* file);
/* The bytes that came so far from the sources and from the server, once
 * checked (or as they came, for a file without an index). */
LANTERN_API void lantern_file_sources_read(
    const lantern_file_sources* file, uint64_t* from_sources, uint64_t* from_server);

/* A flag that any thread raises to stop the calls that were given it: they
 * then return LANTERN_ERROR_USAGE. Free it once they all did. */
typedef struct lantern_stop lantern_stop;
LANTERN_API lantern_status lantern_stop_create(
    const lantern_allocator* allocator, lantern_stop** out, lantern_error* error);
LANTERN_API void lantern_stop_free(lantern_stop* stop);
/* True stops; false lets the calls to come go on. */
LANTERN_API void lantern_stop_set(lantern_stop* stop, bool stopped);
LANTERN_API bool lantern_stop_is_set(const lantern_stop* stop);

/* Finds where `file` may be read, before it is: its chunk index (`chunks`, an
 * app's or a package's; NULL: none), and a grant with the mirrors its server
 * names. Neither is needed: what the server does not give, or answers with an
 * error, is passed by, and the file then comes from the server alone. */
LANTERN_API lantern_status lantern_client_find_sources(lantern_client* client, lantern_file_sources* file,
    const lantern_app_chunks* chunks, lantern_error* error);
/* The file whole into `sink`, from what `state` has received on, as
 * lantern_client_download(): from the sources, then from the server, which is
 * asked last and alone may fail. The first sources are measured for a file of
 * 100 MB or more. Without an index the bytes are written as they come and the
 * whole file is checked: the sink is emptied (restart) when a source lied.
 * `stop` may be NULL. */
LANTERN_API lantern_status lantern_client_download_with_sources(lantern_client* client,
    lantern_file_sources* file, lantern_download_state* state, lantern_download_sink* sink,
    const lantern_stop* stop, lantern_error* error);
/* The `count` chunks of the index from `first` on, each written whole and
 * checked, in their order: for an installer that reads as it installs (§ 22.5),
 * from several clients and threads at once if it wants. It takes the memory of
 * one chunk. An error is the server's, or the sink's: the chunks written before
 * it are good. An installer that read every chunk still checks the whole file's
 * SHA-256 before it makes anything final (L-22.5-3). */
LANTERN_API lantern_status lantern_client_read_chunks(lantern_client* client, lantern_file_sources* file,
    size_t first, size_t count, lantern_download_sink* sink, const lantern_stop* stop, lantern_error* error);

/* 10/8, 172.16/12, 192.168/16, fc00::/7 or fe80::/10, written as an address;
 * never an address of a link between two devices (§ 19.8). */
LANTERN_API bool lantern_is_private_host(const char* host);

/* A link between two devices (§ 19.8), since API 55. Two consoles can join by
 * a radio link of their own, with no router: its addresses, 169.254.0.0/16,
 * are among a device's networks over HTTPS alone (L-19.8-1, L-19.8-2), and
 * only while the app says that its user opened or joined one (L-19.8-3):
 * lantern_client_set_peer_links(), lantern_nearby_file_create_with_links(),
 * lantern_peer_gate_set_links(), lantern_peer_responder_set_links(), all off
 * until then. Opening the link itself, on its user's request, is the app's. */

/* Where a peer's address stands (§ 19.2, § 19.8; vectors/peer-links.json). */
typedef int32_t lantern_peer_address;
enum
{
    LANTERN_PEER_ADDRESS_NONE      = 0, /* no address: a name, which a resolver could point anywhere */
    LANTERN_PEER_ADDRESS_LOOPBACK  = 1,
    LANTERN_PEER_ADDRESS_PRIVATE   = 2, /* a private network of § 19.2 */
    LANTERN_PEER_ADDRESS_LINK      = 3, /* a link between two devices, 169.254.0.0/16: HTTPS alone */
    LANTERN_PEER_ADDRESS_ELSEWHERE = 4
};
LANTERN_API lantern_peer_address lantern_peer_address_of(const char* host);

/* Since API 64. § 2.6: false when `address` is no address (a name included);
 * otherwise *local says whether it is a local network address. */
LANTERN_API bool lantern_local_network_address(const char* address, bool* local);

/* Since API 64. Who gave a server's address. */
typedef int32_t lantern_address_source;
enum
{
    LANTERN_ADDRESS_SOURCE_TYPED      = 0,
    LANTERN_ADDRESS_SOURCE_DISCOVERY  = 1,
    LANTERN_ADDRESS_SOURCE_INVITATION = 2,
    LANTERN_ADDRESS_SOURCE_COMPANION  = 3,
    LANTERN_ADDRESS_SOURCE_DOCUMENT   = 4,
    LANTERN_ADDRESS_SOURCE_REDIRECT   = 5
};
/* Since API 64. What the person chose of plain HTTP to a server; OTHER: kept
 * for another host or port. */
typedef int32_t lantern_plain_choice;
enum
{
    LANTERN_PLAIN_CHOICE_NONE  = 0,
    LANTERN_PLAIN_CHOICE_ONCE  = 1,
    LANTERN_PLAIN_CHOICE_KEPT  = 2,
    LANTERN_PLAIN_CHOICE_OTHER = 3
};
typedef int32_t lantern_plain_decision;
enum
{
    LANTERN_PLAIN_DECISION_REFUSE  = 0,
    LANTERN_PLAIN_DECISION_ASK     = 1, /* warn, and let the person refuse */
    LANTERN_PLAIN_DECISION_CONNECT = 2
};
/* Since API 64. § 2.6: what to do of a server in plain HTTP at `address`, the
 * one its name resolved to. `signatures`: the handshake's feature, true before
 * it is read. */
LANTERN_API lantern_plain_decision lantern_plain_http_decision_of(
    const char* address, lantern_address_source source, lantern_plain_choice choice, bool signatures);
/* An address of a link between two devices (169.254.0.0/16). */
LANTERN_API bool lantern_is_link_host(const char* host);
/* What a client does of a peer at `address` before § 19.6's states. */
typedef int32_t lantern_peer_over_link;
enum
{
    LANTERN_PEER_OVER_LINK_STATES = 0, /* § 19.6 and § 27.5 as they are */
    /* A peer that answers plain HTTP on a link: refused with no question to
     * its user, and no pin used or kept (L-19.8-2). */
    LANTERN_PEER_OVER_LINK_REFUSE = 1
};
LANTERN_API lantern_peer_over_link lantern_peer_over_link_of(const char* address, bool tls);
/* Whether a peer at `address` is one of this device's networks to a client: a
 * private network or loopback, or, with `link` (its user opened or joined a
 * link between two devices), an address of that link over HTTPS. */
LANTERN_API bool lantern_near_peer(const char* address, bool tls, bool link);
/* While this device's user opened or joined a link between two devices: its
 * peers are then asked too, over HTTPS alone, by the client's calls for a peer
 * and as lantern_delta_options' peers. Off when the client is made, and until
 * the app says so, for the time of the transfer its user chose (L-19.8-3):
 * such a peer is refused (LANTERN_ERROR_REFUSED) and nothing is sent to it.
 * One that answers plain HTTP there is refused either way, with no question,
 * and a `plain` pin is neither used nor kept for it (L-19.8-2). */
LANTERN_API void lantern_client_set_peer_links(lantern_client* client, bool links);
LANTERN_API bool lantern_client_peer_links(const lantern_client* client);
/* The discovery datagram asking for the peers too. */
LANTERN_API lantern_str lantern_discovery_request_peers(void);
LANTERN_API lantern_status lantern_read_peer_datagram(const uint8_t* bytes, size_t size,
    const lantern_allocator* allocator, lantern_peer_reply** out, lantern_error* error);
/* Whether a peer takes the grants of the server of `uid`. */
LANTERN_API bool lantern_peer_serves(const lantern_peer_reply* reply, const char* uid);
LANTERN_API lantern_status lantern_peer_blob_url(const lantern_peer_endpoint* peer, const uint8_t sha256[32],
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

/* Since API 53. What a device that shares its files says of itself (§ 19.5),
 * while it shares and no longer. */
typedef struct lantern_peer_announcement
{
    size_t struct_size;
    const char* uid; /* its own, a UUID in lower case, kept from one run to the next */
    const char* name;
    uint16_t port; /* of the app's HTTP server */
    const char* base; /* NULL: "/lantern" */
    /* The SHA-256 of its certificate's SubjectPublicKeyInfo, when it speaks
     * HTTPS (lantern_spki_sha256()); without it, plain HTTP. */
    bool has_spki;
    uint8_t spki[32];
    uint32_t slots; /* downloads at once, 1 to 8; 0: 2 */
    const char* const* servers; /* the uids of the servers it paired with, 1 to 16 */
    size_t server_count;
} lantern_peer_announcement;
/* The TXT pairs, "key=value", of its DNS-SD record of type _lantern-peer._tcp,
 * for the system's own service (NsdManager, Bonjour). LANTERN_ERROR_USAGE when
 * a pair passes the 255 bytes of DNS-SD: 6 servers at most there. */
LANTERN_API lantern_status lantern_peer_txt(const lantern_peer_announcement* announcement,
    const lantern_allocator* allocator, lantern_strings** out, lantern_error* error);
/* What it answers to the datagrams of UDP port 47115 (§ 4.1), over the app's
 * socket. Not thread-safe: one call at a time. */
typedef struct lantern_peer_responder lantern_peer_responder;
/* `announcement` is copied. */
LANTERN_API lantern_status lantern_peer_responder_create(const lantern_peer_announcement* announcement,
    const lantern_allocator* allocator, lantern_peer_responder** out, lantern_error* error);
LANTERN_API void lantern_peer_responder_free(lantern_peer_responder* responder);
/* The datagram to send back to `from` (an address, without its port); false to
 * stay silent: not a request for the peers, not a local address, or its sixth
 * of the second. *out is borrowed until the next call. */
LANTERN_API bool lantern_peer_responder_reply(
    lantern_peer_responder* responder, const uint8_t* bytes, size_t size, const char* from, lantern_str* out);
/* Since API 55. While its user opened or joined a link between two devices
 * (§ 19.8): a datagram from the link (169.254.0.0/16) is then answered too,
 * by a device that speaks HTTPS alone (L-19.8-1). Off when it is made
 * (L-19.8-3): it stays silent to such an address, and one that speaks plain
 * HTTP does either way. */
LANTERN_API void lantern_peer_responder_set_links(lantern_peer_responder* responder, bool links);

/* The peer's side: what a console that shares its files answers, without
 * networking of its own. The app's HTTP server asks the gate, then streams
 * the file the answer names. Not thread-safe: one call at a time. */
typedef struct lantern_held_files_callbacks
{
    size_t struct_size;
    void* user;
    /* The size of the file of that SHA-256 the console holds whole (an app
     * or a homebrew package, checked against its server's document, never
     * a save); false when it holds none. Required. */
    bool (*size_of)(void* user, const uint8_t sha256[32], uint64_t* size);
    void (*release)(void* user);
    /* Since API 47. The size of the chunk index the console kept of that file,
     * as its server gave it; false when it has none. NULL: it keeps none. */
    bool (*index_size_of)(void* user, const uint8_t sha256[32], uint64_t* size);
} lantern_held_files_callbacks;
typedef struct lantern_peer_limits
{
    size_t struct_size;
    uint32_t slots; /* downloads at once, 1 to 8; 0: 2 */
    uint32_t per_second; /* requests per address; 0: 10 */
    const char* base; /* NULL: "/lantern" */
} lantern_peer_limits;
typedef struct lantern_peer_request
{
    size_t struct_size;
    const char* method; /* GET or HEAD */
    const char* target; /* the path and query, as received */
    const char* grant; /* Lantern-Grant */
    const char* range;
    const char* if_range;
    const char* remote_address;
    /* Since API 47. For lantern_peer_gate_set_offline(): the headers of a
     * request on a permit, as received, and whether it came over HTTPS. */
    const char* host; /* Host */
    const char* permit; /* Lantern-Permit */
    const char* proof; /* Lantern-Proof */
    const char* holder; /* Lantern-Holder */
    const char* signature_input; /* Signature-Input */
    const char* signature; /* Signature */
    /* Also what lantern_peer_gate_set_links() goes by (§ 19.8). */
    bool tls;
} lantern_peer_request;
typedef struct lantern_peer_gate lantern_peer_gate;
typedef struct lantern_peer_answer lantern_peer_answer;
/* `servers` (copied): those the console paired with. `clock` NULL: the
 * system's. */
LANTERN_API lantern_status lantern_peer_gate_create(const lantern_grant_key* servers, size_t server_count,
    const lantern_held_files_callbacks* files, lantern_clock* clock, const lantern_peer_limits* limits,
    const lantern_allocator* allocator, lantern_peer_gate** out, lantern_error* error);
LANTERN_API void lantern_peer_gate_free(lantern_peer_gate* gate);
/* While the user allows sharing: off, every request is 403. */
LANTERN_API void lantern_peer_gate_set_enabled(lantern_peer_gate* gate, bool enabled);
/* Since API 55. While its user opened or joined a link between two devices
 * (§ 19.8): its addresses (169.254.0.0/16) are then among this console's
 * networks, for the requests that came over HTTPS (lantern_peer_request's
 * `tls`) alone (L-19.8-1). Off when the gate is made (L-19.8-3): every request
 * from one is 403, and one over plain HTTP is 403 either way. */
LANTERN_API void lantern_peer_gate_set_links(lantern_peer_gate* gate, bool links);
LANTERN_API uint32_t lantern_peer_gate_active(const lantern_peer_gate* gate);
LANTERN_API lantern_status lantern_peer_gate_handle(lantern_peer_gate* gate,
    const lantern_peer_request* request, lantern_peer_answer** out, lantern_error* error);
/* A download ended (served, or cut): its slot back. */
LANTERN_API void lantern_peer_gate_release(lantern_peer_gate* gate);
LANTERN_API void lantern_peer_answer_free(lantern_peer_answer* answer);
LANTERN_API uint16_t lantern_peer_answer_status(const lantern_peer_answer* answer);
/* A problem document, or empty. */
LANTERN_API lantern_str lantern_peer_answer_body(const lantern_peer_answer* answer);
/* Whether to send the file's bytes [offset, offset + length) (never for HEAD). */
LANTERN_API bool lantern_peer_answer_serve(const lantern_peer_answer* answer);
LANTERN_API void lantern_peer_answer_sha256(const lantern_peer_answer* answer, uint8_t out[32]);
LANTERN_API uint64_t lantern_peer_answer_offset(const lantern_peer_answer* answer);
LANTERN_API uint64_t lantern_peer_answer_length(const lantern_peer_answer* answer);
LANTERN_API uint64_t lantern_peer_answer_size(const lantern_peer_answer* answer);
LANTERN_API uint32_t lantern_peer_answer_retry_after(const lantern_peer_answer* answer);
/* A slot was taken: lantern_peer_gate_release() once the bytes are sent. */
LANTERN_API bool lantern_peer_answer_slot(const lantern_peer_answer* answer);
/* Since API 47. Serve the chunk index of lantern_peer_answer_sha256(), and not
 * the file. */
LANTERN_API bool lantern_peer_answer_index(const lantern_peer_answer* answer);
/* The headers to send (Content-Type, Content-Length, and for a file
 * Accept-Ranges, ETag, Repr-Digest, Content-Range; to a request on a permit,
 * Date, in place of the app's own). */
LANTERN_API size_t lantern_peer_answer_header_count(const lantern_peer_answer* answer);
LANTERN_API bool lantern_peer_answer_header_at(
    const lantern_peer_answer* answer, size_t index, lantern_header* out);

/* When the server is away (§ 27). Since API 47, like everything below.
 *
 * A server signs in advance what a device may read, for some days: a permit
 * and the list it stands for. Keep it with the catalogue, for each profile; a
 * mirror or a console nearby then gives a file on it while the server is down.
 *
 *     lantern_client_permit(client, kept, NULL, NULL, &kept_now, &error);   once a day
 *     ...
 *     lantern_nearby_file_create(memory, &target, kept, peers, identities, n,
 *         lantern_client_server_time(client), NULL, &file, &error);
 *     lantern_client_find_index(client, file, chunks, &error);
 *     lantern_client_download_without_server(client, file, state, sink, NULL, &error);
 *
 * The server is always asked first, and again each minute. An error is its
 * own: erase the permit when lantern_offline_erases() says so, never because
 * the server is away (L-27.6-2). */

/* What a client keeps of a server for when it is away. */
typedef struct lantern_kept_permit lantern_kept_permit;
/* What lantern_kept_permit_write() gave, checked again whole. An error for
 * anything else, a newer version's included: treat it as none kept. */
LANTERN_API lantern_status lantern_kept_permit_read(const char* json, size_t size,
    const lantern_allocator* allocator, lantern_kept_permit** out, lantern_error* error);
LANTERN_API void lantern_kept_permit_free(lantern_kept_permit* kept);
/* As JSON, to keep where the token is, and written with the catalogue so that
 * a power cut leaves the old ones or the new ones. */
LANTERN_API lantern_status lantern_kept_permit_write(const lantern_kept_permit* kept,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* Whether it stands for this file, and has not ended at `now`. Do not show a
 * file as available because it is listed: maybe nobody nearby holds it. */
LANTERN_API bool lantern_kept_permit_lists(
    const lantern_kept_permit* kept, const uint8_t sha256[32], int64_t now);
/* When it ends, in Unix seconds; 0 for NULL. */
LANTERN_API int64_t lantern_kept_permit_ends(const lantern_kept_permit* kept);
/* The account it is of, for lantern_offline_holder_options. Borrowed. */
LANTERN_API lantern_str lantern_kept_permit_account(const lantern_kept_permit* kept);
/* Whether the server lets consoles give files on a permit. */
LANTERN_API bool lantern_kept_permit_peers(const lantern_kept_permit* kept);
/* Since API 53. Its server's uid and key, for lantern_offline_holder_options
 * when no handshake is at hand (after a restart). The uid is borrowed. False
 * for a NULL argument. */
LANTERN_API bool lantern_kept_permit_server(const lantern_kept_permit* kept, lantern_grant_key* out);

/* The permit to keep in place of `kept` (NULL: none yet), a new object even
 * when nothing changed: the server is asked once a day at most. *out is NULL
 * when it gives none: erase the one kept. `platform` NULL: the client's. */
LANTERN_API lantern_status lantern_client_permit(lantern_client* client, const lantern_kept_permit* kept,
    const char* platform, const lantern_allocator* allocator, lantern_kept_permit** out,
    lantern_error* error);
/* Whether a call that failed so has the permit and its list erased. */
LANTERN_API bool lantern_offline_erases(const lantern_error* error);
/* The server's time as this client knows it, in Unix seconds. */
LANTERN_API int64_t lantern_client_server_time(const lantern_client* client);

/* A file read while its server may be away. Several clients of the same
 * server, each on its thread, may read from the same one. */
typedef struct lantern_nearby_file lantern_nearby_file;
/* `target` is copied; `memory` and `kept` must outlive it. `kept` NULL, past
 * its end or without this file leaves the server alone. `peers` are the
 * consoles found on the network and `identities` who each says it is (NULL, or
 * NULL for one: it is not asked): those over HTTPS may give the file, two at
 * most, once the server's card says that they are its own (L-27.5-7): no
 * question is asked, and no pin kept. `now` is the server's time. */
LANTERN_API lantern_status lantern_nearby_file_create(lantern_source_memory* memory,
    const lantern_download_target* target, const lantern_kept_permit* kept,
    const lantern_peer_endpoint* const* peers, const lantern_peer_identity* const* identities,
    size_t peer_count, int64_t now, const lantern_allocator* allocator, lantern_nearby_file** out,
    lantern_error* error);
/* Since API 55. The same, with `links`: this device's user opened or joined a
 * link between two devices (§ 19.8), whose consoles (169.254.0.0/16) may then
 * be asked too, over HTTPS as the others; false is the function above
 * (L-19.8-3). */
LANTERN_API lantern_status lantern_nearby_file_create_with_links(lantern_source_memory* memory,
    const lantern_download_target* target, const lantern_kept_permit* kept,
    const lantern_peer_endpoint* const* peers, const lantern_peer_identity* const* identities,
    size_t peer_count, int64_t now, bool links, const lantern_allocator* allocator, lantern_nearby_file** out,
    lantern_error* error);
LANTERN_API void lantern_nearby_file_free(lantern_nearby_file* file);
/* As those of a lantern_file_sources. */
LANTERN_API const lantern_chunk_index* lantern_nearby_file_index(const lantern_nearby_file* file);
LANTERN_API uint64_t lantern_nearby_file_offset_of(const lantern_nearby_file* file, size_t number);
LANTERN_API bool lantern_nearby_file_chunks_of(
    const lantern_nearby_file* file, uint64_t first_byte, uint64_t last_byte, size_t* first, size_t* count);
/* The mirrors and consoles that may still be asked. */
LANTERN_API size_t lantern_nearby_file_left(const lantern_nearby_file* file);
/* Whether the server was away the last time it was asked. */
LANTERN_API bool lantern_nearby_file_away(const lantern_nearby_file* file);
LANTERN_API void lantern_nearby_file_read(
    const lantern_nearby_file* file, uint64_t* from_mirrors, uint64_t* from_peers, uint64_t* from_server);

/* The chunk index, from the server or from whoever may give the file; a file
 * without one is checked whole. Works before a handshake, as both below. */
LANTERN_API lantern_status lantern_client_find_index(lantern_client* client, lantern_nearby_file* file,
    const lantern_app_chunks* chunks, lantern_error* error);
/* As lantern_client_download_with_sources() and lantern_client_read_chunks(). */
LANTERN_API lantern_status lantern_client_download_without_server(lantern_client* client,
    lantern_nearby_file* file, lantern_download_state* state, lantern_download_sink* sink,
    const lantern_stop* stop, lantern_error* error);
LANTERN_API lantern_status lantern_client_read_nearby_chunks(lantern_client* client,
    lantern_nearby_file* file, size_t first, size_t count, lantern_download_sink* sink,
    const lantern_stop* stop, lantern_error* error);

/* A console that shares, on the permits of its server (§ 27.4, § 27.5): ask
 * its user first (L-27.5-5). */

/* The card that says to others that this console is the server's: `peer` is
 * the uid this console gives itself, `spki` the SHA-256 of its certificate's
 * key. Ask for one each day while it shares, and drop it when its user stops. */
LANTERN_API lantern_status lantern_client_share_card(lantern_client* client, const char* peer,
    const uint8_t spki[32], const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_drop_card(lantern_client* client, lantern_error* error);

/* What the server withdrew, being asked for: filled within ask_withdrawn(). */
typedef struct lantern_withdrawn_answer lantern_withdrawn_answer;
/* Asks the server, for 10 seconds at most: never an error, `answer` says so. */
LANTERN_API void lantern_client_ask_withdrawn(lantern_client* client, lantern_withdrawn_answer* answer);
/* For an app that asks by itself: the status, the body of a 200, and the Date
 * header, NULL when there was none. */
LANTERN_API void lantern_withdrawn_answer_set(lantern_withdrawn_answer* answer, uint16_t http_status,
    const char* body, size_t body_size, const char* date);

typedef struct lantern_offline_home_callbacks
{
    size_t struct_size;
    void* user;
    /* lantern_client_ask_withdrawn(), with a client of its own: called from
     * the thread of lantern_offline_holder_follow(). Left as it is, `answer`
     * says that the server is away. Required. */
    void (*ask_withdrawn)(void* user, lantern_withdrawn_answer* answer);
    /* Keeps `kept` through a restart, for lantern_offline_holder_options.
     * Required. */
    void (*keep)(void* user, lantern_str kept);
    void (*release)(void* user);
} lantern_offline_home_callbacks;
typedef struct lantern_offline_holder_options
{
    size_t struct_size;
    /* Its server, read over a connection that was authenticated: a permit's
     * lantern_kept_permit, or a handshake. */
    const lantern_grant_key* server;
    /* The certificate it shows. Without it, plain HTTP on this device alone. */
    bool has_spki;
    uint8_t spki[32];
    /* Whom its user lets it serve (L-27.5-6): the devices of this account, its
     * own (lantern_kept_permit_account()), or all those of the server. */
    const char* account;
    bool everyone;
    /* What keep() was given before a restart; NULL the first time. */
    const char* kept;
    /* The names of a mirror whose certificate another program of this device
     * holds, with their port unless it is 443. */
    const char* const* hosts;
    size_t host_count;
} lantern_offline_holder_options;
typedef struct lantern_offline_holder lantern_offline_holder;
/* `options` is copied; `clock` NULL: the system's. */
LANTERN_API lantern_status lantern_offline_holder_create(const lantern_offline_holder_options* options,
    const lantern_offline_home_callbacks* home, lantern_clock* clock, const lantern_allocator* allocator,
    lantern_offline_holder** out, lantern_error* error);
LANTERN_API void lantern_offline_holder_free(lantern_offline_holder* holder);
/* Asks the server what it withdrew when a minute passed, and returns at once
 * otherwise: whether this console may serve. Call it every few seconds from a
 * thread of the app's while it shares; the others may be called meanwhile. */
LANTERN_API bool lantern_offline_holder_follow(lantern_offline_holder* holder);
/* The card to give to whoever connects; NULL: none. */
LANTERN_API void lantern_offline_holder_set_card(lantern_offline_holder* holder, const char* card);
/* Since API 53. What keep() is given, the card with it: keep it once the card
 * changed, so that a restart while the server is away still has it. Empty
 * when what was kept is of a newer version: write nothing over it. */
LANTERN_API lantern_status lantern_offline_holder_kept(const lantern_offline_holder* holder,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* False when its user stops sharing, when the server no longer lets consoles
 * give, and when it refuses a card (L-27.5-9). True when made. */
LANTERN_API void lantern_offline_holder_set_enabled(lantern_offline_holder* holder, bool enabled);
/* Has a gate take permits too, which `holder` checks; NULL: grants alone. It
 * must outlive the gate, which then needs the new members of
 * lantern_peer_request. */
LANTERN_API void lantern_peer_gate_set_offline(lantern_peer_gate* gate, lantern_offline_holder* holder);

/* --------------------------------------------------------- Sync (§ 20) */

/* What the user agreed to, per console profile and server (§ 20.1): the
 * app asks, keeps it with the generation, gives both back at start. */
typedef struct lantern_sync_consent
{
    size_t struct_size;
    bool sync; /* wishes, and reading the collections */
    bool installed; /* what this console has installed may leave it */
} lantern_sync_consent;
LANTERN_API lantern_status lantern_client_set_sync_consent(lantern_client* client,
    const lantern_sync_consent* consent, const char* generation, lantern_error* error);
LANTERN_API void lantern_client_get_sync_consent(const lantern_client* client, lantern_sync_consent* out);
/* The account's generation as the client last read it: kept with the consent. */
LANTERN_API lantern_str lantern_client_sync_generation(const lantern_client* client);
/* Nothing of sync before consent (LANTERN_ERROR_REFUSED); a generation
 * other than the one kept turns sync off (REFUSED): ask the user again. */
LANTERN_API lantern_status lantern_client_sync_state(
    lantern_client* client, lantern_sync_state** out, lantern_error* error);
/* With `has_since`, the items changed after that rev (410: read it whole). */
LANTERN_API lantern_status lantern_client_sync_items(lantern_client* client, const char* collection,
    bool has_since, uint64_t since, const lantern_page_query* page, lantern_sync_collection** out,
    lantern_error* error);
/* An item to write, or to merge (frozen). */
typedef struct lantern_sync_item_input
{
    const char* key;
    const char* value; /* its JSON; NULL for a deletion */
    bool deleted;
    const char* updated; /* a sync time, lantern_format_sync_time() */
} lantern_sync_item_input;
/* PATCH: merged by § 20.4's rule. With `has_if_match`, all or nothing:
 * LANTERN_CODE_PRECONDITION_FAILED when the collection's rev changed. */
LANTERN_API lantern_status lantern_client_sync_write(lantern_client* client, const char* collection,
    const lantern_sync_item_input* items, size_t count, bool has_if_match, uint64_t if_match,
    lantern_sync_collection** out, lantern_error* error);
/* A collection, or every one with NULL. */
LANTERN_API lantern_status lantern_client_sync_delete(
    lantern_client* client, const char* collection, lantern_error* error);
/* "wishes", "installed". */
LANTERN_API bool lantern_is_sync_collection(const char* name);
/* A sync time ("2026-10-30T09:12:03.250Z", or without milliseconds) in
 * milliseconds since the Unix epoch; false for another form. */
LANTERN_API bool lantern_parse_sync_time(const char* text, int64_t* milliseconds);
/* Written to the millisecond, and a NUL. */
LANTERN_API void lantern_format_sync_time(int64_t milliseconds, char out[32]);
/* § 2.3's canonical JSON (RFC 8785), what § 20.4's merge rule compares:
 * no space, members sorted by their names as UTF-16 code units, only what
 * JSON must escape escaped, numbers as ECMAScript writes them (since
 * draft 0.7, API 6: before, keys were sorted by their UTF-8 bytes and
 * numbers kept as written). */
LANTERN_API lantern_status lantern_canonical_json(const char* json, size_t size,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
typedef struct lantern_sync_merge
{
    size_t struct_size;
    bool replaced; /* the item sent is the one kept */
    int64_t updated; /* its `updated` as kept, milliseconds */
} lantern_sync_merge;
/* § 20.4's rule: `have` the item kept (NULL: none), `sent` the one sent,
 * `now` the server's time (milliseconds), `skew` its auth.skew (seconds). */
LANTERN_API lantern_status lantern_sync_merge_items(const lantern_sync_item_input* have,
    const lantern_sync_item_input* sent, int64_t now, int64_t skew, lantern_sync_merge* out,
    lantern_error* error);
/* A wish's value, its key ("<platform>/<title_id>"), and one read back. */
typedef struct lantern_wish_input
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
    const char* name;
    const char* note;
} lantern_wish_input;
LANTERN_API lantern_status lantern_write_wish(const lantern_wish_input* wish,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_wish(const char* value, size_t size,
    const lantern_allocator* allocator, lantern_wish** out, lantern_error* error);
LANTERN_API lantern_status lantern_wish_key(const char* platform, const char* title_id,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* A device's `installed` value, written and read. */
typedef struct lantern_installed_input
{
    size_t struct_size;
    const char* device;
    const char* platform;
    const lantern_installed_app* apps;
    size_t app_count;
    const lantern_installed_homebrew* homebrew;
    size_t homebrew_count;
} lantern_installed_input;
typedef struct lantern_installed_value lantern_installed_value;
LANTERN_API lantern_status lantern_write_installed(const lantern_installed_input* installed,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_installed(const char* value, size_t size,
    const lantern_allocator* allocator, lantern_installed_value** out, lantern_error* error);
LANTERN_API void lantern_installed_value_free(lantern_installed_value* installed);
LANTERN_API lantern_str lantern_installed_value_get_device(const lantern_installed_value* installed);
LANTERN_API lantern_str lantern_installed_value_get_platform(const lantern_installed_value* installed);
LANTERN_API size_t lantern_installed_value_get_app_count(const lantern_installed_value* installed);
/* Its texts borrowed from `installed`. */
LANTERN_API bool lantern_installed_value_get_app(
    const lantern_installed_value* installed, size_t index, lantern_installed_app* out);
LANTERN_API size_t lantern_installed_value_get_homebrew_count(const lantern_installed_value* installed);
LANTERN_API bool lantern_installed_value_get_homebrew(
    const lantern_installed_value* installed, size_t index, lantern_installed_homebrew* out);

/* --------------------------- Encrypted save backups (§ 9.4, e2e-1) */

#define LANTERN_SAVE_SCHEME "lantern-save-e2e-1"
#define LANTERN_SAVE_HEADER_SIZE 88
#define LANTERN_SAVE_CHUNK_SIZE 65536

/* The user's save key: made once, carried to their other devices as a
 * recovery phrase or a QR code, never sent to a server. A secret: keep its
 * bytes where the system protects keys. Wiped when freed. */
typedef struct lantern_save_key lantern_save_key;
LANTERN_API lantern_status lantern_save_key_generate(
    lantern_random* random, const lantern_allocator* allocator, lantern_save_key** out, lantern_error* error);
LANTERN_API lantern_status lantern_save_key_from_bytes(const uint8_t bytes[32],
    const lantern_allocator* allocator, lantern_save_key** out, lantern_error* error);
/* As the user typed it (case, spaces, dashes ignored): REFUSED when its
 * check does not match. */
LANTERN_API lantern_status lantern_save_key_from_phrase(
    const char* phrase, const lantern_allocator* allocator, lantern_save_key** out, lantern_error* error);
/* A QR code's text, "LANTERN-SAVE-KEY-1:" and 56 symbols. */
LANTERN_API lantern_status lantern_save_key_from_qr(
    const char* text, const lantern_allocator* allocator, lantern_save_key** out, lantern_error* error);
LANTERN_API void lantern_save_key_free(lantern_save_key* key);
LANTERN_API void lantern_save_key_bytes(const lantern_save_key* key, uint8_t out[32]);
/* 16 lower-case hex digits, and a NUL: the key id a backup names. */
LANTERN_API void lantern_save_key_id_text(const lantern_save_key* key, char out[17]);
/* "96PA-S67D-…" (69 characters and a NUL): shown only when asked. */
LANTERN_API void lantern_save_key_phrase(const lantern_save_key* key, char out[70]);
/* The QR code's text (75 characters and a NUL). */
LANTERN_API void lantern_save_key_qr_text(const lantern_save_key* key, char out[76]);
/* Chunks of an archive (1 at least), and its backup's size: 88 + n + 16 × chunks. */
LANTERN_API uint64_t lantern_save_chunk_count(uint64_t archive_size);
LANTERN_API uint64_t lantern_encrypted_save_size(uint64_t archive_size);
/* A new backup's header (a new file key per backup): kept to resume. */
LANTERN_API lantern_status lantern_make_save_header(const lantern_save_key* key, lantern_random* random,
    uint8_t out[LANTERN_SAVE_HEADER_SIZE], lantern_error* error);
/* The same, the file key and wrap nonce given: the test vectors' way. */
LANTERN_API void lantern_make_save_header_with(const lantern_save_key* key, const uint8_t file_key[32],
    const uint8_t wrap_nonce[24], uint8_t out[LANTERN_SAVE_HEADER_SIZE]);
/* The key id a backup needs, from its first 16 bytes at least. */
LANTERN_API lantern_status lantern_save_backup_key_id(
    const uint8_t* backup, size_t size, char out[17], lantern_error* error);
/* An archive's encrypted bytes, as an upload source for
 * lantern_client_upload_resumable(); `archive` (the archive in clear,
 * `archive_size` bytes) is borrowed and must outlive it; the key is copied. */
LANTERN_API lantern_status lantern_encrypting_source_create(const lantern_save_key* key,
    const uint8_t header[LANTERN_SAVE_HEADER_SIZE], lantern_upload_source* archive, uint64_t archive_size,
    const lantern_allocator* allocator, lantern_upload_source** out, lantern_error* error);
/* Size, SHA-256 (the archive read once) and `encryption` of the upload's
 * request; its texts live as long as the source. USAGE for another source. */
LANTERN_API lantern_status lantern_encrypting_source_describe(
    lantern_upload_source* source, lantern_upload_request* request, lantern_error* error);
/* Opens a backup as it downloads: `out` gets each chunk once it opened.
 * `out` is borrowed; the key is copied. */
LANTERN_API lantern_status lantern_decrypting_sink_create(const lantern_save_key* key,
    lantern_download_sink* out, const lantern_allocator* allocator, lantern_download_sink** sink,
    lantern_error* error);
/* The end: only now, if it succeeds, is what `out` got the archive. */
LANTERN_API lantern_status lantern_decrypting_sink_finish(lantern_download_sink* sink, lantern_error* error);
LANTERN_API uint64_t lantern_decrypting_sink_archive_bytes(const lantern_download_sink* sink);
/* A whole backup in memory, both ways (its bytes in a lantern_string). */
LANTERN_API lantern_status lantern_encrypt_save(const lantern_save_key* key,
    const uint8_t header[LANTERN_SAVE_HEADER_SIZE], const uint8_t* archive, size_t size,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_decrypt_save(const lantern_save_key* key, const uint8_t* backup,
    size_t size, lantern_download_sink* out, lantern_error* error);

/* --------------------------- Saves between consoles (§ 9.6, since API 63) */

/* A backup says what it was made from (lantern_save_info's `parents`) and,
 * sealed so that the server cannot read it, whose it is and what it holds
 * (`sealed`, under the save key). A client writes a backup into a console
 * only when its user asks (L-9.6-8); where lantern_conclude_saves() says
 * ASK, it shows each choice (L-9.6-9), and the backup sent after the choice
 * names every head shown in `parents`, 8 at most, newest first (L-9.6-10). */
#define LANTERN_SAVE_SEAL_SCHEME "lantern-save-seal-1"
#define LANTERN_SAVE_BLOCK_MAX 1024 /* the block's JSON, in bytes */
#define LANTERN_SAVE_SEALED_MAX 1536 /* the sealed block, in Base64 */

/* What a sealed block says. `sha256` and `parents` are those the backup is
 * sent with (of an encrypted upload: lantern_encrypting_source_describe()'s
 * `sha256`). `person` (for a save of kind "account": lantern_new_person_id())
 * and `name` are "" (or NULL) when absent. */
typedef struct lantern_save_block_info
{
    size_t struct_size;
    uint8_t sha256[32];
    bool has_parents;
    const char* const* parents;
    size_t parent_count;
    const char* person;
    const char* name;
    bool has_content_sha256;
    uint8_t content_sha256[32];
    /* Since 65. The copy the backup is, 32 lower-case hex digits drawn at
     * random when the copy is made and kept for it (L-9.6-11); "" (or NULL)
     * when absent. `copy_parents`: those it was made from, the newest first.
     * Sealing keeps the 8 newest, and drops the oldest, then the field, rather
     * than pass LANTERN_SAVE_BLOCK_MAX bytes (L-9.6-12). One of another form
     * is LANTERN_ERROR_USAGE to seal, and absent when read (L-9.6-13). */
    const char* copy;
    bool has_copy_parents;
    const char* const* copy_parents;
    size_t copy_parent_count;
} lantern_save_block_info;
/* Seals a block for a backup of that platform and title: NUL-terminated
 * Base64 into `out`, a new file key and nonce each time. LANTERN_ERROR_LIMIT
 * for a block above LANTERN_SAVE_BLOCK_MAX bytes. */
LANTERN_API lantern_status lantern_seal_save_block(const lantern_save_key* key, lantern_random* random,
    const char* platform, const char* title_id, const lantern_save_block_info* block,
    char out[LANTERN_SAVE_SEALED_MAX + 1], lantern_error* error);
/* The same with the file key and nonce given: the test vectors' way. */
LANTERN_API lantern_status lantern_seal_save_block_with(const lantern_save_key* key,
    const uint8_t file_key[32], const uint8_t wrap_nonce[24], const char* platform, const char* title_id,
    const lantern_save_block_info* block, char out[LANTERN_SAVE_SEALED_MAX + 1], lantern_error* error);
/* What the block of a listed backup says, to free. LANTERN_ABSENT and *out
 * NULL when it has none or a reader ignores it (L-9.6-7: it does not open
 * with this key for its platform and title, is of another schema, its
 * `sha256` or `parents` are not the backup's, or it is malformed): go on with
 * the listing. */
typedef struct lantern_save_block lantern_save_block;
LANTERN_API lantern_status lantern_read_save_block(const lantern_save_key* key, const lantern_save* save,
    const lantern_allocator* allocator, lantern_save_block** out, lantern_error* error);
/* Its fields, borrowed from the block; NULL for NULL. */
LANTERN_API const lantern_save_block_info* lantern_save_block_get(const lantern_save_block* block);
LANTERN_API void lantern_save_block_free(lantern_save_block* block);
/* A new person's identifier: 32 lower-case hex digits from the secure random
 * source, never from an account or a device (L-9.6-6). */
LANTERN_API lantern_status lantern_new_person_id(lantern_random* random, char out[33], lantern_error* error);

/* A file of a save: its path from the save's root, names joined by '/'. */
typedef struct lantern_save_file
{
    const char* path;
    uint64_t size;
    uint8_t sha256[32];
} lantern_save_file;
/* The `content_sha256` of a save of those files, given in any order. */
LANTERN_API lantern_status lantern_save_content_sha256(
    const lantern_save_file* files, size_t count, uint8_t out[32], lantern_error* error);

typedef int32_t lantern_save_state;
enum
{
    LANTERN_SAVE_SAME  = 0, /* nothing newer than the base: ids[0] is it */
    LANTERN_SAVE_NEWER = 1, /* ids[0] was made from the base: offer it */
    LANTERN_SAVE_ASK   = 2 /* ids are the heads, newest first: the user picks */
};
/* What a client concludes of the backups of one person, kind and slot of a
 * title, newest first as listed, given the save_id of the console's save's
 * base (NULL or "": none). `ids` (at least `count` of them, borrowed from the
 * backups) takes `*id_count` of them; LANTERN_ERROR_USAGE when `capacity` is
 * too small, `*id_count` then saying how many there are. */
LANTERN_API lantern_status lantern_conclude_saves(const lantern_save* const* saves, size_t count,
    const char* base, lantern_save_state* state, lantern_str* ids, size_t capacity, size_t* id_count,
    lantern_error* error);

/* --------------- An app's own encrypted backups (§ 9.5, e2e-1; API 30) */

/* What an app holds of its user and no game's save does (a play history, its
 * settings), sealed on the device under the same save key, key id and phrase
 * as § 9.4's, with a wrapping key of each homebrew's own: a backup made for
 * one opens neither for another nor as a save's. `homebrew` is the homebrew's
 * own id ("org.example.frostline"); NULL, empty or malformed is a USAGE error.
 * lantern_encrypted_save_size() says the size of the encrypted backup.
 *
 *     lantern_make_app_backup_header(key, random, self, header, &error);
 *     lantern_app_backup_source_create(key, header, self, content, size, NULL, &sealed, &error);
 *     lantern_client_send_app_backup(client, self, sealed, lantern_encrypted_save_size(size),
 *         NULL, &kept, &error);
 */
#define LANTERN_APP_BACKUP_SCHEME "lantern-app-e2e-1"
/* The largest one a server may take, encrypted: 64 MiB. */
#define LANTERN_MAX_APP_BACKUP_SIZE 67108864
/* A new backup's header (a new file key per backup): kept, with the content,
 * until it is sent, to send the same bytes again after a cut. */
LANTERN_API lantern_status lantern_make_app_backup_header(const lantern_save_key* key, lantern_random* random,
    const char* homebrew, uint8_t out[LANTERN_SAVE_HEADER_SIZE], lantern_error* error);
/* The same, the file key and wrap nonce given: the test vectors' way. */
LANTERN_API lantern_status lantern_make_app_backup_header_with(const lantern_save_key* key,
    const uint8_t file_key[32], const uint8_t wrap_nonce[24], const char* homebrew,
    uint8_t out[LANTERN_SAVE_HEADER_SIZE], lantern_error* error);
/* The key id an app's backup needs, from its first 16 bytes at least. An
 * error for a save's. */
LANTERN_API lantern_status lantern_app_backup_key_id(
    const uint8_t* backup, size_t size, char out[17], lantern_error* error);
/* The content's encrypted bytes, for lantern_client_send_app_backup(), a
 * chunk of 64 KiB in memory at a time. `content` (in clear, `content_size`
 * bytes) is borrowed and must outlive it, and must not change; the key is
 * copied. lantern_encrypting_source_describe() is for a save's alone: USAGE. */
LANTERN_API lantern_status lantern_app_backup_source_create(const lantern_save_key* key,
    const uint8_t header[LANTERN_SAVE_HEADER_SIZE], const char* homebrew, lantern_upload_source* content,
    uint64_t content_size, const lantern_allocator* allocator, lantern_upload_source** out,
    lantern_error* error);
/* A whole one in memory, both ways (its bytes in a lantern_string). What
 * `out` got is the content only on LANTERN_OK. */
LANTERN_API lantern_status lantern_encrypt_app_backup(const lantern_save_key* key,
    const uint8_t header[LANTERN_SAVE_HEADER_SIZE], const char* homebrew, const uint8_t* content, size_t size,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_decrypt_app_backup(const lantern_save_key* key, const char* homebrew,
    const uint8_t* backup, size_t size, lantern_download_sink* out, lantern_error* error);

/* Since API 62. A backup read in part (§ 9.5). Each chunk of the scheme opens
 * alone: of a backup of `size` bytes (its entry's), how many there are, and the
 * first and last byte of chunk `index` (from 0), as a Range asks for them.
 * REFUSED for a size no backup has, USAGE for a chunk it has not. */
LANTERN_API lantern_status lantern_app_backup_chunk_count(
    uint64_t size, uint64_t* count, lantern_error* error);
LANTERN_API lantern_status lantern_app_backup_chunk_range(
    uint64_t size, uint64_t index, uint64_t* first, uint64_t* last, lantern_error* error);
/* What opens those chunks: made of the backup's header (its first 88 bytes,
 * more is ignored), its entry's `size` and its last chunk, sealed, which must
 * open as the one marked last, so that a backup cut short, or longer than it
 * was, is refused like a whole one (L-9.5-24). A part is restored only once it
 * is known to be whole, by a digest read from inside the backup (L-9.5-25):
 * that is the app's format. */
typedef struct lantern_app_backup_chunks lantern_app_backup_chunks;
LANTERN_API lantern_status lantern_app_backup_chunks_create(const lantern_save_key* key,
    const uint8_t* header, size_t header_size, uint64_t size, const uint8_t* last, size_t last_size,
    const char* homebrew, const lantern_allocator* allocator, lantern_app_backup_chunks** out,
    lantern_error* error);
/* The bytes the backup holds, decrypted. */
LANTERN_API uint64_t lantern_app_backup_chunks_content_size(const lantern_app_backup_chunks* chunks);
/* The last chunk, opened, borrowed; `*size` is set to its length, which may be 0. */
LANTERN_API const uint8_t* lantern_app_backup_chunks_last(
    const lantern_app_backup_chunks* chunks, size_t* size);
/* Chunk `index` into `out`, of `capacity` bytes (LANTERN_SAVE_CHUNK_SIZE hold
 * any); `*written` is what it opened to. INTEGRITY when it is not of its size
 * or does not open, and from then on: restore nothing of the backup. */
LANTERN_API lantern_status lantern_app_backup_chunks_open(lantern_app_backup_chunks* chunks, uint64_t index,
    const uint8_t* sealed, size_t sealed_size, uint8_t* out, size_t capacity, size_t* written,
    lantern_error* error);
LANTERN_API void lantern_app_backup_chunks_free(lantern_app_backup_chunks* chunks);

/* Since API 62. How a server asks what an app's backup holds
 * (`limits.app_backup_parts`): a value this library does not know is NONE. */
typedef int32_t lantern_app_backup_parts;
enum
{
    LANTERN_APP_BACKUP_PARTS_NONE     = 0, /* it takes none of it: offer nothing, nothing is sent */
    LANTERN_APP_BACKUP_PARTS_OPTIONAL = 1, /* offer it, nothing ticked */
    LANTERN_APP_BACKUP_PARTS_PROPOSED = 2, /* it may be shown ticked, saying the server proposes it */
    LANTERN_APP_BACKUP_PARTS_REQUIRED = 3 /* without it, no new backup on this server */
};
/* Since API 62. What a backup holds, as the user agreed to say for this server
 * (L-9.5-26, L-9.5-30): `parts`, 1 to 32 ids of kinds of data, each once,
 * `[a-z][a-z0-9_]{0,31}`, never the name of a game, a person or a profile, nor
 * a count or a size; `app_version`, 1 to 64 printable ASCII characters with no
 * space at an end. Both or neither (L-9.5-31). */
typedef struct lantern_app_backup_told
{
    size_t struct_size;
    const char* const* parts;
    size_t part_count;
    const char* app_version;
} lantern_app_backup_told;

/* The account's, the newest first, from every device (scope `app_backups`: a
 * device paired without it pairs again to get it). */
typedef struct lantern_app_backups_query
{
    size_t struct_size;
    const char* homebrew; /* that homebrew's alone; NULL or "": all */
    const char* platform; /* overrides the configuration's */
    uint32_t page_size; /* 0: the server's */
    const char* cursor;
} lantern_app_backups_query;
/* `query` may be NULL: the first page of all. */
LANTERN_API lantern_status lantern_client_app_backups(lantern_client* client,
    const lantern_app_backups_query* query, lantern_app_backups** out, lantern_error* error);
/* Whether the server takes new ones from this caller: false where it does not
 * offer them, and where it is closed to new ones, which
 * lantern_client_offers(LANTERN_FAMILY_APP_BACKUPS) above 0 then tells: those
 * it has are still read and erased. */
LANTERN_API bool lantern_client_app_backups_open(const lantern_client* client);
/* Sends one, already encrypted: never the content nor the key. Ask the user
 * before the first one, naming the server (L-9.5-12), and put no token and no
 * key in the content (L-9.5-13). After a cut, send the same bytes again, never
 * a new encryption: the server answers with the entry it has (L-9.5-9).
 * Nothing leaves when the server takes none, when the bytes are not an app's
 * encrypted backup (UNSUPPORTED both), or above `limits.app_backup_size`
 * (LIMIT). `size` is that of the encrypted bytes `sealed` gives; `platform`
 * (NULL or "") overrides the configuration's. The library's own transports
 * send it a piece at a time; one of lantern_transport_create() is given the
 * whole body, in memory. LANTERN_ABSENT: sent, and the answer is of a newer
 * schema. */
LANTERN_API lantern_status lantern_client_send_app_backup(lantern_client* client, const char* homebrew,
    lantern_upload_source* sealed, uint64_t size, const char* platform, lantern_app_backup** out,
    lantern_error* error);
/* Since API 62. How the server asks what an app's backup holds, as the last
 * handshake said (NONE before one). Where it asks, say that the server will
 * read the kinds of data and the app's version, and name the kinds (L-9.5-27);
 * ask again before the next backup once it asks more than when the user
 * answered (L-9.5-29). */
LANTERN_API lantern_app_backup_parts lantern_client_app_backup_parts(const lantern_client* client);
/* Since API 62. lantern_client_send_app_backup() with what the backup holds
 * (`told`, NULL: nothing), given only once the user agreed. It leaves only when
 * lantern_client_app_backup_parts() is not NONE; one of its two alone, or a
 * wrong form, is USAGE. At REQUIRED nothing is sent without it (UNSUPPORTED).
 * After a 403 `forbidden`, the handshake is read again, the server perhaps
 * asking more now. */
LANTERN_API lantern_status lantern_client_send_app_backup_told(lantern_client* client, const char* homebrew,
    lantern_upload_source* sealed, uint64_t size, const char* platform, const lantern_app_backup_told* told,
    lantern_app_backup** out, lantern_error* error);
/* Since API 62. A backup read in part, to restore one kind of data without the
 * rest: the header and the last chunk are fetched by ranges and opened first
 * (L-9.5-24), after the same checks as lantern_client_open_app_backup(). The
 * reader borrows `client`, which must outlive it; the key is copied. */
typedef struct lantern_app_backup_reader lantern_app_backup_reader;
LANTERN_API lantern_status lantern_client_app_backup_reader(lantern_client* client, const char* homebrew,
    const lantern_app_backup* backup, const lantern_save_key* key, lantern_app_backup_reader** out,
    lantern_error* error);
/* The bytes the backup holds. */
LANTERN_API uint64_t lantern_app_backup_reader_size(const lantern_app_backup_reader* reader);
/* What the backup holds from `offset` on, into `out`; `*read` is how many
 * bytes, fewer than `size` at the end alone. Only the chunks that hold them are
 * fetched, contiguous ones in one Range request, and kept until the reader is
 * freed. On an error `out` is left as it was; once a chunk did not open
 * (INTEGRITY) every read fails, and nothing of the backup is to be restored. */
LANTERN_API lantern_status lantern_app_backup_reader_read(lantern_app_backup_reader* reader, uint64_t offset,
    uint8_t* out, size_t size, size_t* read, lantern_error* error);
LANTERN_API void lantern_app_backup_reader_free(lantern_app_backup_reader* reader);
/* Downloads a backup of `homebrew` and gives what it holds to `out`, a chunk
 * at a time. One of another homebrew than `homebrew`, of another scheme or
 * key is REFUSED before anything is downloaded (L-9.5-15). Only on LANTERN_OK does `out` hold the content:
 * on an error it is told to restart, and nothing of it is to be used. Ask the
 * user again before it replaces what the device holds (L-9.5-18). */
LANTERN_API lantern_status lantern_client_open_app_backup(lantern_client* client, const char* homebrew,
    const lantern_app_backup* backup, const lantern_save_key* key, lantern_download_sink* out,
    lantern_error* error);
LANTERN_API lantern_status lantern_client_delete_app_backup(
    lantern_client* client, const lantern_app_backup* backup, lantern_error* error);
/* Erases all the account has of a homebrew, from every device: on `platform`
 * (or the configuration's), or on all when neither is given. No error when
 * there was none. */
LANTERN_API lantern_status lantern_client_delete_app_backups(
    lantern_client* client, const char* homebrew, const char* platform, lantern_error* error);

/* The primitives, for the test vectors. */
LANTERN_API bool lantern_hkdf_sha256(const uint8_t* salt, size_t salt_size, const uint8_t* ikm,
    size_t ikm_size, const uint8_t* info, size_t info_size, uint8_t* out, size_t out_size);
LANTERN_API void lantern_hchacha20(const uint8_t key[32], const uint8_t nonce[16], uint8_t out[32]);
/* `sealed` gets size + 16 bytes; `plain` of open() sealed_size - 16. */
LANTERN_API lantern_status lantern_xchacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t* aad, size_t aad_size, const uint8_t* plain, size_t size, uint8_t* sealed,
    lantern_error* error);
LANTERN_API lantern_status lantern_xchacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t* aad, size_t aad_size, const uint8_t* sealed, size_t sealed_size, uint8_t* plain,
    lantern_error* error);

/* A sink's own functions, for a source that pushes into one (a static
 * library's files, below). */
LANTERN_API lantern_status lantern_download_sink_write(
    lantern_download_sink* sink, const uint8_t* bytes, size_t size, lantern_error* error);
LANTERN_API lantern_status lantern_download_sink_restart(lantern_download_sink* sink, lantern_error* error);

/* ------------------------------------------- Static libraries (§ 21) */

/* Where a static library's files come from: over HTTP, or the app's own
 * files (a USB key, an SD card). */
typedef struct lantern_static_files_callbacks
{
    size_t struct_size;
    void* user;
    /* Streams the file at `path` (relative to the root, checked) into
     * `sink` from `offset` on (or calls lantern_download_sink_restart()
     * and gives it whole); *found false when there is no such file. */
    lantern_status (*read)(
        void* user, lantern_str path, uint64_t offset, lantern_download_sink* sink, bool* found);
    void (*release)(void* user);
} lantern_static_files_callbacks;
typedef struct lantern_static_files lantern_static_files;
LANTERN_API lantern_status lantern_static_files_create(const lantern_static_files_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_static_files** out, lantern_error* error);
/* `root`: "https://lea.example.org/library/" (HTTP on loopback only),
 * through `transport` (borrowed): no token, no signature. */
LANTERN_API lantern_status lantern_static_files_create_http(lantern_transport* transport, const char* root,
    const char* user_agent, const lantern_allocator* allocator, lantern_static_files** out,
    lantern_error* error);
LANTERN_API void lantern_static_files_free(lantern_static_files* files);
/* § 21.1: a path relative to the root. */
LANTERN_API bool lantern_is_static_path(const char* path);

/* A library of files, read as a server is (`files` borrowed). */
typedef struct lantern_static_library lantern_static_library;
/* Reads lantern.json: LANTERN_ABSENT for a newer schema. */
LANTERN_API lantern_status lantern_static_library_open(lantern_static_files* files,
    const lantern_limits* limits, const lantern_allocator* allocator, lantern_static_library** out,
    lantern_error* error);
LANTERN_API void lantern_static_library_free(lantern_static_library* library);
/* Borrowed. */
LANTERN_API const lantern_handshake* lantern_static_library_handshake(const lantern_static_library* library);
/* Since API 27. The library's icon, as lantern_client_server_icon() gives a
 * server's: LANTERN_ABSENT when it has none, or one that fails the check. */
LANTERN_API lantern_status lantern_static_library_server_icon(
    lantern_static_library* library, lantern_string** out, lantern_error* error);
/* A page, from the first (cursor NULL) or the previous page's `next`. */
LANTERN_API lantern_status lantern_static_library_apps(lantern_static_library* library, const char* platform,
    const char* cursor, lantern_apps_page** out, lantern_error* error);
LANTERN_API lantern_status lantern_static_library_titles(lantern_static_library* library,
    const char* platform, const char* cursor, lantern_titles** out, lantern_error* error);
LANTERN_API lantern_status lantern_static_library_homebrew(lantern_static_library* library,
    const char* platform, const char* cursor, lantern_homebrew_page** out, lantern_error* error);
LANTERN_API lantern_status lantern_static_library_title(lantern_static_library* library, const char* platform,
    const char* title_id, lantern_title** out, lantern_error* error);
LANTERN_API lantern_status lantern_static_library_homebrew_entry(lantern_static_library* library,
    const char* platform, const char* id, lantern_homebrew** out, lantern_error* error);
/* None when the title has no file of them. */
LANTERN_API lantern_status lantern_static_library_cheats(lantern_static_library* library,
    const char* platform, const char* title_id, lantern_cheat_sets** out, lantern_error* error);
LANTERN_API lantern_status lantern_static_library_cheat_text(lantern_static_library* library,
    const lantern_cheat_set* set, lantern_string** out, lantern_error* error);
/* A file (`target.url` the document's relative `file`), checked. */
LANTERN_API lantern_status lantern_static_library_download(lantern_static_library* library,
    const lantern_download_target* target, lantern_download_state* state, lantern_download_sink* sink,
    lantern_error* error);
/* Lists of documents a static library computes. */
typedef struct lantern_app_list lantern_app_list;
LANTERN_API size_t lantern_app_list_count(const lantern_app_list* list);
LANTERN_API const lantern_app* lantern_app_list_at(const lantern_app_list* list, size_t index);
LANTERN_API void lantern_app_list_free(lantern_app_list* list);
typedef struct lantern_homebrew_list lantern_homebrew_list;
LANTERN_API size_t lantern_homebrew_list_count(const lantern_homebrew_list* list);
LANTERN_API const lantern_homebrew* lantern_homebrew_list_at(const lantern_homebrew_list* list, size_t index);
LANTERN_API void lantern_homebrew_list_free(lantern_homebrew_list* list);
/* § 6.3 over the whole listing of `platform`, on the device (L-21.3-2). */
LANTERN_API lantern_status lantern_static_library_missing(lantern_static_library* library,
    const char* platform, const lantern_missing_request* request, lantern_app_list** out,
    lantern_error* error);
/* § 8.5: the entries whose build is above the one installed. */
LANTERN_API lantern_status lantern_static_library_homebrew_updates(lantern_static_library* library,
    const char* platform, const lantern_homebrew_updates_request* request, lantern_homebrew_list** out,
    lantern_error* error);

/* § 22 over files: the index at `chunks`'s path (a path below the root),
 * and the update put together from `seeds` and the ranges of the library's
 * file; any failure reads the whole file. Only `gap` of `options` is used.
 * Since API 6. */
LANTERN_API lantern_status lantern_static_library_chunk_index(lantern_static_library* library,
    const lantern_app_chunks* chunks, const lantern_download_target* target, lantern_chunk_index** out,
    lantern_error* error);
LANTERN_API lantern_status lantern_static_library_download_with_seeds(lantern_static_library* library,
    const lantern_download_target* target, const lantern_app_chunks* chunks, const lantern_seed* seeds,
    size_t seed_count, lantern_download_sink* sink, const lantern_delta_options* options,
    lantern_delta_report* report, lantern_error* error);

/* § 21.3: what an address is. The origin's /.well-known/lantern, when it
 * answers a server's handshake (one without `static`), makes it that
 * server; else <address>/lantern.json, when it answers a handshake with
 * `static`, makes it a static library whose root is the address. Errors,
 * documents of a newer schema or not JSON, and a document of the other kind
 * are passed over (L-21.3-3): LANTERN_ABSENT when it is neither. Since
 * API 6. */
typedef int32_t lantern_library_kind;
enum
{
    LANTERN_LIBRARY_SERVER = 0,
    LANTERN_LIBRARY_STATIC = 1
};
typedef struct lantern_found_library lantern_found_library;
LANTERN_API lantern_status lantern_find_library(lantern_transport* transport, const char* address,
    const char* user_agent, const lantern_limits* limits, const lantern_allocator* allocator,
    lantern_found_library** out, lantern_error* error);
LANTERN_API void lantern_found_library_free(lantern_found_library* found);
LANTERN_API lantern_library_kind lantern_found_library_kind(const lantern_found_library* found);
/* A server's origin; a static library's root, ending with "/". Borrowed. */
LANTERN_API lantern_str lantern_found_library_root(const lantern_found_library* found);
/* Borrowed. */
LANTERN_API const lantern_handshake* lantern_found_library_handshake(const lantern_found_library* found);

/* ------------------------------------------------- Canonical JSON (§ 2.3) */

/* One JSON number, as the document wrote it, written as ECMAScript writes
 * numbers (RFC 8785): `1.0` is `1`, `1e21` is `1e+21`. An error for text
 * that is not a JSON number, or one beyond a double's range. See also
 * lantern_canonical_json(). Since API 6. */
LANTERN_API lantern_status lantern_canonical_number(
    const char* number, const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

/* ------------------------------------------ Deleting an account (§ 5.7) */

/* Everything the account holds goes (L-5.7-7): `confirm` is its name as
 * the user typed it again; the caller's own is refused (409). */
LANTERN_API lantern_status lantern_client_admin_delete_user(
    lantern_client* client, const char* name, const char* confirm, lantern_error* error);

/* ----------------------------- The account of a device (§ 5.8; API 27) */

/* The account this device is of, and the device itself, for any active token,
 * with the counts and the scopes its scopes let it read. */
LANTERN_API lantern_status lantern_client_account(
    lantern_client* client, lantern_account_details** out, lantern_error* error);
/* The account's devices, the last paired first; `current` is true on this one
 * alone (scope `account`). `page` may be NULL: the first. */
LANTERN_API lantern_status lantern_client_account_devices(lantern_client* client,
    const lantern_page_query* page, lantern_account_devices** out, lantern_error* error);
typedef struct lantern_account_device_update
{
    size_t struct_size;
    const char* device; /* its new name; NULL or "": kept */
    const lantern_client_app_input* app; /* what it runs now; NULL: kept */
} lantern_account_device_update;
/* Renames this device, says which app it runs now, or both; its token stays. */
LANTERN_API lantern_status lantern_client_update_current_device(lantern_client* client,
    const lantern_account_device_update* change, lantern_account_device** out, lantern_error* error);
/* Signs this device out: asks the server to revoke its token, whatever its
 * `features.account` says, then forgets the token and the key here and in
 * `store` (NULL: none), whatever the answer and even without one (L-5.8-8).
 * `*revoked` is true when no access is left on the server; false when it may
 * still exist: tell the user, and where to remove it (L-5.8-9). An error only
 * when the store could not forget them, or before any handshake. */
LANTERN_API lantern_status lantern_client_sign_out(
    lantern_client* client, lantern_credential_store* store, bool* revoked, lantern_error* error);
/* What the account's devices did, the newest first, for
 * `limits.activity_days` days (scope `account`). Skip an item whose kind
 * lantern_is_activity_kind() does not know (L-5.8-10). */
LANTERN_API lantern_status lantern_client_account_activity(lantern_client* client,
    const lantern_page_query* page, lantern_account_activity** out, lantern_error* error);
/* Erases it, for every device, at once. */
LANTERN_API lantern_status lantern_client_erase_activity(lantern_client* client, lantern_error* error);
/* "download", "save", "request", "signed_in" or "signed_out". */
LANTERN_API bool lantern_is_activity_kind(const char* kind);

/* ----------------------------------------- Messages (§ 5.9; API 27) */

/* The conversation with the administrators and their announcements, the newest
 * first, with the count of those not read (scope `messages`). Show `body` and
 * `author` as plain text, open no address they hold unless the user asks, and
 * do nothing because of what they say (L-5.9-21 to L-5.9-23). */
LANTERN_API lantern_status lantern_client_messages(
    lantern_client* client, const lantern_page_query* page, lantern_messages** out, lantern_error* error);
/* The bytes of a client_id, its NUL included. */
#define LANTERN_CLIENT_ID_SIZE 65
/* A message's `client_id`, drawn once per message and NUL-terminated (needs
 * the configuration's `random`). */
LANTERN_API lantern_status lantern_client_new_client_id(
    lantern_client* client, char out[LANTERN_CLIENT_ID_SIZE], lantern_error* error);
/* 16 to 64 letters, digits, '_' and '-'. */
LANTERN_API bool lantern_is_client_id(const char* text);
/* A message's text: UTF-8, not blank, the line feed its only control character. */
LANTERN_API bool lantern_is_message_text(const char* text);
/* What a message is about: a title (`platform` and `title_id`) or a homebrew
 * (`platform` and `homebrew`, its id). */
typedef struct lantern_message_subject_input
{
    size_t struct_size;
    const char* kind; /* "title" or "homebrew" */
    const char* platform;
    const char* title_id;
    const char* homebrew;
} lantern_message_subject_input;
typedef struct lantern_message_create
{
    size_t struct_size;
    const char* client_id; /* lantern_client_new_client_id() */
    const char* body;
    const char* language; /* of the body; may be NULL */
    const char* reply_to; /* a message's id; may be NULL */
    const lantern_message_subject_input* subject; /* may be NULL */
} lantern_message_create;
/* Writes to the administrators. After a cut, send again with the same
 * `client_id`: the server keeps one message (L-5.9-8). A 409
 * (LANTERN_CODE_CONFLICT) when it is another message's, a 429
 * (LANTERN_CODE_SLOW_DOWN) past the server's limits. */
LANTERN_API lantern_status lantern_client_send_message(lantern_client* client,
    const lantern_message_create* message, lantern_message** out, lantern_error* error);
/* Marks as read the message `up_to` and all before it, on every device of the
 * account. */
LANTERN_API lantern_status lantern_client_mark_messages_read(
    lantern_client* client, const char* up_to, lantern_error* error);
/* Removes a message from the account's view, on every device; the
 * administrators keep theirs. */
LANTERN_API lantern_status lantern_client_remove_message(
    lantern_client* client, const char* id, lantern_error* error);
/* Scope `admin`: every conversation and the announcements, the newest first,
 * or that of `user` alone (NULL or "": all). */
LANTERN_API lantern_status lantern_client_admin_messages(lantern_client* client, const char* user,
    const lantern_page_query* page, lantern_admin_messages** out, lantern_error* error);
/* What an administrator's message holds beyond its text; see below. */
typedef struct lantern_message_content lantern_message_content;
typedef struct lantern_admin_message_create
{
    size_t struct_size;
    const char* client_id;
    const char* body;
    const char* language;
    const char* reply_to;
    const lantern_message_subject_input* subject;
    const char* user; /* the account written to, or … */
    bool everyone; /* … every account there is now */
    const char* level; /* "info" (NULL or ""), "important", or "quiet" where the server takes it */
    const char* expires; /* a UTC time; NULL or "": never */
    const char* author; /* the name to sign with; may be NULL */
    /* Since API 33. What it holds beyond its text (NULL: nothing), borrowed for
     * the call. With a text in blocks, `body` may be NULL: it is then their
     * plain text. What the server does not announce is refused here (USAGE),
     * because an older one would drop it in silence (L-5.9-27). */
    const lantern_message_content* content;
} lantern_admin_message_create;
/* Writes as the administrators, to one account or to everyone. */
LANTERN_API lantern_status lantern_client_send_admin_message(lantern_client* client,
    const lantern_admin_message_create* message, lantern_message** out, lantern_error* error);

/* -------------------------------------- Rich messages (§ 5.9; API 33) */

/* A message of the server may ask to be shown in a way, and hold its text in
 * blocks, an image and buttons, read with the accessors of lantern_message.
 * `body` is always the whole text: a part that is not known, not wanted or not
 * well formed is left out, never the text (L-5.9-28). Nothing here draws or
 * opens anything; show every text as plain text (L-5.9-21). */

/* The ways to be shown, from the least to the most; each a bit of a set. */
enum
{
    LANTERN_MESSAGE_LIST   = 1, /* in the list alone */
    LANTERN_MESSAGE_BRIEF  = 2,
    LANTERN_MESSAGE_BANNER = 4,
    LANTERN_MESSAGE_POSTER = 8
};
/* The kinds of buttons, as bits. */
enum
{
    LANTERN_MESSAGE_OPEN_TITLE    = 1,
    LANTERN_MESSAGE_OPEN_HOMEBREW = 2,
    LANTERN_MESSAGE_GET_TITLE     = 4,
    LANTERN_MESSAGE_OPEN_SCREEN   = 8,
    LANTERN_MESSAGE_ANSWER        = 16,
    LANTERN_MESSAGE_LINK          = 32
};
/* The screens the button `open_screen` opens, as bits. */
enum
{
    LANTERN_MESSAGE_SCREEN_UPDATES   = 1,
    LANTERN_MESSAGE_SCREEN_DOWNLOADS = 2,
    LANTERN_MESSAGE_SCREEN_REQUESTS  = 4,
    LANTERN_MESSAGE_SCREEN_ACCOUNT   = 8,
    LANTERN_MESSAGE_SCREEN_TELEMETRY = 16
};
/* The most buttons of a message. */
#define LANTERN_MESSAGE_ACTIONS_MAX 3
/* The largest image of a message, in bytes; it is 1280x720 pixels at most. */
#define LANTERN_MESSAGE_IMAGE_MAX 524288

/* What an app can do with a message, now. */
typedef struct lantern_message_abilities
{
    size_t struct_size;
    /* The kinds of buttons it has, without GET_TITLE when it downloads nothing. */
    uint32_t actions;
    /* The screens it has, for this device and this user. */
    uint32_t screens;
    /* The most its user lets this server show (0: BANNER): never POSTER until
     * they allow one for it (L-5.9-30). */
    uint32_t most;
    bool opening; /* the app is opening, the only moment for a poster */
    bool playing; /* a game runs: nothing is shown over it (L-5.9-32) */
} lantern_message_abilities;
/* What to show of a message. */
typedef struct lantern_shown_message
{
    size_t struct_size;
    const char* level; /* "quiet", "info" (one that is not known too) or "important"; static */
    bool badge; /* it counts among the unread ones */
    uint32_t display; /* how to show it, at most: one of the ways above */
    bool rich; /* show its blocks, and not its `body` */
    /* The places in the message's `actions` of the buttons to show. */
    size_t actions[LANTERN_MESSAGE_ACTIONS_MAX];
    size_t action_count;
    /* Say that telemetry chose it, and lead to stopping that (L-5.9-50). */
    bool stop;
} lantern_shown_message;
/* What an app shows of a message of the server: never more than the message
 * asks, nor than its user allows (L-5.9-29). `*out` with its struct_size set.
 * False for a NULL argument. */
LANTERN_API bool lantern_show_message(
    const lantern_message* message, const lantern_message_abilities* abilities, lantern_shown_message* out);
/* The plain text of a message's blocks (L-5.9-34). LANTERN_ABSENT when it has
 * none, or one that is not known or not well formed: `body` is shown. */
LANTERN_API lantern_status lantern_message_blocks_text(const lantern_message* message,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* The host of a link, in lower case and with its port when it has one, to show
 * beside its label before anything opens (L-5.9-44). LANTERN_ABSENT for an
 * address that is not HTTPS, in ASCII, without a user or a password: show no
 * button for it (L-5.9-45). */
LANTERN_API lantern_status lantern_link_host(
    const char* url, const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

/* A message's image, checked before anything decodes it: from this server's
 * origin alone, no redirect followed, its size, its SHA-256, its type and its
 * dimensions as said (L-5.9-38). LANTERN_ABSENT when anything differs: show the
 * message without it, and no error. The bytes are the string's. */
LANTERN_API lantern_status lantern_client_message_image(
    lantern_client* client, const lantern_message_image* image, lantern_string** out, lantern_error* error);
/* The same check for bytes the app read by itself; DIMENSIONS: not those said,
 * or not of 64x64 to 1280x720 pixels. A NULL image has no size: SIZE. */
LANTERN_API lantern_icon_problem lantern_check_message_image(
    const lantern_message_image* image, const uint8_t* bytes, size_t size);
/* Answers a message whose button is `answer`: the id of one of its choices. The
 * last answer is the account's, on every device, and the administrators see it
 * (L-5.9-46, L-5.9-47). */
LANTERN_API lantern_status lantern_client_answer_message(
    lantern_client* client, const char* id, const char* choice, lantern_error* error);
/* Agrees, for the whole account, that the administrators know which of their
 * messages were seen, or takes it back, which erases what was kept of it
 * (L-5.9-55). The account's `views` says it, and has no value where the server
 * does not keep it: ask nothing then. Ask the user first, false by default. */
LANTERN_API lantern_status lantern_client_share_views(
    lantern_client* client, bool share, lantern_account_details** out, lantern_error* error);
/* Says that these messages were seen: their whole text was on the screen,
 * opened and read to its end, or in a poster; never one that was a notice, a
 * banner or a line of the list, or that was seen before its user agreed
 * (L-5.9-52, L-5.9-56). `*shared` (may be NULL) is false when the account does
 * not share them any more, and nothing was sent: erase those you kept. */
LANTERN_API lantern_status lantern_client_say_seen(
    lantern_client* client, const char* const* ids, size_t count, bool* shared, lantern_error* error);
/* Scope `admin`. Sends an image for the messages to come, and gives its SHA-256
 * for lantern_message_content_set_image(): a PNG or a JPEG, not animated, of
 * 64x64 to 1280x720 pixels, `limits.message_image` bytes at most. The server
 * keeps it for a day at least. */
LANTERN_API lantern_status lantern_client_keep_message_image(
    lantern_client* client, const uint8_t* bytes, size_t size, uint8_t sha256[32], lantern_error* error);
/* Scope `admin`. Whom a message of the server went to, by name, with their
 * answers. `views` false says that the account does not share what it saw,
 * never that it did not see the message (L-5.9-59). */
LANTERN_API lantern_status lantern_client_admin_message_recipients(lantern_client* client, const char* id,
    const lantern_page_query* page, lantern_admin_message_recipients** out, lantern_error* error);

/* What an administrator's app, or a server's own page, writes beyond a text: a
 * way to be shown, blocks, an image, buttons. Every string is copied. A block
 * or a button goes after those there; USAGE, and nothing changed, for one that
 * no reader could show. The rest is checked as the message is sent. */
/* A piece of a block's text. Frozen: it is passed in an array. */
typedef struct lantern_text_run
{
    const char* text;
    bool bold;
} lantern_text_run;
/* An item of a list. Frozen too. */
typedef struct lantern_text_item
{
    const lantern_text_run* runs;
    size_t run_count;
} lantern_text_item;
/* A choice of an answer. Frozen too. */
typedef struct lantern_text_choice
{
    const char* id;
    const char* label;
} lantern_text_choice;
LANTERN_API lantern_status lantern_message_content_create(
    const lantern_allocator* allocator, lantern_message_content** out, lantern_error* error);
LANTERN_API void lantern_message_content_free(lantern_message_content* content);
/* A heading, of one line. */
LANTERN_API lantern_status lantern_message_content_add_heading(
    lantern_message_content* content, const lantern_text_run* runs, size_t run_count, lantern_error* error);
/* A paragraph, whose runs may hold line feeds. */
LANTERN_API lantern_status lantern_message_content_add_paragraph(
    lantern_message_content* content, const lantern_text_run* runs, size_t run_count, lantern_error* error);
/* A list, of items of one line. */
LANTERN_API lantern_status lantern_message_content_add_list(lantern_message_content* content,
    const lantern_text_item* items, size_t item_count, lantern_error* error);
/* The plain text of the blocks, "" without any: the message's `body`. Borrowed
 * until the next block. */
LANTERN_API lantern_str lantern_message_content_text(const lantern_message_content* content);
/* The most it asks to be shown: one of the ways above, or 0 for none said. A
 * banner and a poster need the message to expire. */
LANTERN_API lantern_status lantern_message_content_set_display(
    lantern_message_content* content, uint32_t display, lantern_error* error);
/* An image, by what lantern_client_keep_message_image() or
 * lantern_server_keep_message_image() gave; NULL: none. */
LANTERN_API lantern_status lantern_message_content_set_image(
    lantern_message_content* content, const uint8_t* sha256, lantern_error* error);
/* The buttons, LANTERN_MESSAGE_ACTIONS_MAX at most. Opens a title's page, or a
 * homebrew's. */
LANTERN_API lantern_status lantern_message_content_add_open_title(
    lantern_message_content* content, const char* platform, const char* title_id, lantern_error* error);
LANTERN_API lantern_status lantern_message_content_add_open_homebrew(
    lantern_message_content* content, const char* platform, const char* homebrew, lantern_error* error);
/* Offers to download a title, or one of its apps (`app_id`, may be NULL). */
LANTERN_API lantern_status lantern_message_content_add_get_title(lantern_message_content* content,
    const char* platform, const char* title_id, const char* app_id, lantern_error* error);
/* Opens one of LANTERN_MESSAGE_SCREEN_*. */
LANTERN_API lantern_status lantern_message_content_add_open_screen(
    lantern_message_content* content, uint32_t screen, lantern_error* error);
/* Asks for one of 2 to 4 choices. */
LANTERN_API lantern_status lantern_message_content_add_answer(lantern_message_content* content,
    const lantern_text_choice* choices, size_t choice_count, lantern_error* error);
/* Opens an HTTPS address elsewhere, whose host the app shows; `label` may be
 * NULL. */
LANTERN_API lantern_status lantern_message_content_add_link(
    lantern_message_content* content, const char* url, const char* label, lantern_error* error);

/* ----------------------------------------- Telemetry (§ 5.10; API 34) */

/* What a console tells a server about itself (LANTERN_FAMILY_TELEMETRY), once its
 * user agreed to it: its system, its games, its homebrew and the minutes played
 * by week. The server reads all of it. In order:
 *
 *   1. lantern_client_plan_telemetry(), with the agreement the app kept, says
 *      what to ask the user, and what may leave;
 *   2. the app asks: it names the server, each section, each use, the history
 *      and from how many accounts a game is ranked, with nothing ticked
 *      beforehand, and refusing as easy as accepting (L-5.10-6 to L-5.10-8);
 *   3. lantern_telemetry_plan_answer() makes the agreement, which the app keeps
 *      for this server, this account and this app alone (L-5.10-13), and
 *      forgets when the user signs out;
 *   4. then, once a day at most, the app plans again, fills a
 *      lantern_telemetry_draft, prepares it and sends it.
 *
 * Never put in a document a day or an hour, a user's name or which user played,
 * a serial number, an address, a region, a language or the space left
 * (L-5.10-18). */

/* The sections and the uses, each a bit of a set. */
enum
{
    LANTERN_TELEMETRY_SECTION_SYSTEM   = 1,
    LANTERN_TELEMETRY_SECTION_APPS     = 2,
    LANTERN_TELEMETRY_SECTION_HOMEBREW = 4,
    LANTERN_TELEMETRY_SECTION_PLAY     = 8,
    /* What slows the console's downloads (since version 38): lantern_measured_download, below. An app that
     * does not measure them leaves it out of what it asks its user for. */
    LANTERN_TELEMETRY_SECTION_TRANSFERS = 16
};
enum
{
    LANTERN_TELEMETRY_USE_VIEW       = 1, /* shown to the administrators, console by console */
    LANTERN_TELEMETRY_USE_STATISTICS = 2, /* counted with the other consoles' */
    LANTERN_TELEMETRY_USE_MESSAGES   = 4, /* chooses whom an administrator's message goes to */
    /* Counts the account's games in lists that every user of the server sees. */
    LANTERN_TELEMETRY_USE_RANKINGS  = 8,
    LANTERN_TELEMETRY_USE_DOWNLOADS = 16, /* for the uses above, looks at its downloads too */
    LANTERN_TELEMETRY_USE_HISTORY   = 32 /* keeps what changed, not only the last state */
};
/* The word a document has for one of them ("" for another value), and back (0
 * for a word this library does not know). */
LANTERN_API const char* lantern_telemetry_section_word(uint32_t section);
LANTERN_API uint32_t lantern_find_telemetry_section(const char* word);
LANTERN_API const char* lantern_telemetry_use_word(uint32_t use);
LANTERN_API uint32_t lantern_find_telemetry_use(const char* word);

typedef struct lantern_telemetry_choice
{
    size_t struct_size;
    uint32_t sections;
    uint32_t uses;
    /* With the use `history`: how long it is kept. The screen says so when there
     * is no limit (L-5.10-35). */
    bool history_without_limit;
    uint64_t history_days;
    /* With the use `rankings`: how many accounts a game needs to be in a list; 0
     * without it. The screen says that every user of the server sees these
     * lists, and this number; at 1 or 2, that others may guess who plays
     * (L-5.10-58). */
    uint64_t rankings_accounts;
} lantern_telemetry_choice;

/* What a user agreed to, or refused. It only shrinks, but for the answer to a
 * new question. */
typedef struct lantern_telemetry_agreement lantern_telemetry_agreement;
/* To keep it, as JSON with a `schema`, and to read it back. LANTERN_ABSENT for
 * what a newer version wrote: nothing is agreed then, and it is not to be
 * written over. */
LANTERN_API lantern_status lantern_telemetry_agreement_write(const lantern_telemetry_agreement* agreed,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_telemetry_agreement_read(const char* text, size_t size,
    const lantern_allocator* allocator, lantern_telemetry_agreement** out, lantern_error* error);
LANTERN_API void lantern_telemetry_agreement_free(lantern_telemetry_agreement* agreed);
/* What the screen named, and what they accepted of it. False for NULL. */
LANTERN_API bool lantern_telemetry_agreement_told(
    const lantern_telemetry_agreement* agreed, lantern_telemetry_choice* out);
LANTERN_API bool lantern_telemetry_agreement_accepted(
    const lantern_telemetry_agreement* agreed, lantern_telemetry_choice* out);
/* Its user stopped these uses, these sections, or all of it: they are not asked
 * again. Tell the server too, before anything else is sent, with
 * lantern_client_stop_telemetry() (L-5.10-11, L-5.10-12). */
LANTERN_API void lantern_telemetry_agreement_stop(
    lantern_telemetry_agreement* agreed, uint32_t sections, uint32_t uses);
LANTERN_API void lantern_telemetry_agreement_stop_all(lantern_telemetry_agreement* agreed);
/* What its user stopped at the server, as its answer says: their own choice too
 * (L-5.10-32). */
LANTERN_API void lantern_telemetry_agreement_take(
    lantern_telemetry_agreement* agreed, const lantern_telemetry_entry* entry);

/* What an app asks its user, and what it may send. */
typedef struct lantern_telemetry_plan lantern_telemetry_plan;
/* From what the server announced and the agreement the app kept (NULL: never
 * asked). Nothing to ask nor to send where it does not offer the family. After
 * the handshake. */
LANTERN_API lantern_status lantern_client_plan_telemetry(lantern_client* client,
    const lantern_telemetry_agreement* agreed, lantern_telemetry_plan** out, lantern_error* error);
/* The same from a handshake the app holds. */
LANTERN_API lantern_status lantern_plan_telemetry(const lantern_handshake* handshake,
    const lantern_telemetry_agreement* agreed, const lantern_allocator* allocator,
    lantern_telemetry_plan** out, lantern_error* error);
LANTERN_API void lantern_telemetry_plan_free(lantern_telemetry_plan* plan);
/* What to ask, and what may leave: false, and nothing filled, for nothing. */
LANTERN_API bool lantern_telemetry_plan_ask(
    const lantern_telemetry_plan* plan, lantern_telemetry_choice* out);
LANTERN_API bool lantern_telemetry_plan_send(
    const lantern_telemetry_plan* plan, lantern_telemetry_choice* out);
/* The agreement once the user answered what the plan asks: what they accepted
 * of it, or 0 and 0 when they refused, which is not asked again (L-5.10-9).
 * What they agreed to before stands. USAGE when there was nothing to ask, or
 * for what the plan does not name. */
LANTERN_API lantern_status lantern_telemetry_plan_answer(const lantern_telemetry_plan* plan,
    uint32_t sections, uint32_t uses, lantern_random* random, const lantern_allocator* allocator,
    lantern_telemetry_agreement** out, lantern_error* error);

/* The document an app fills, with what it could read: a section it could not
 * stays out, which says that it is not known; one with nothing in it is there,
 * and empty (L-5.10-16). Every string is copied; filling a section again
 * replaces it. */
typedef struct lantern_telemetry_draft lantern_telemetry_draft;
LANTERN_API lantern_status lantern_telemetry_draft_create(const lantern_client_app_input* app,
    const lantern_allocator* allocator, lantern_telemetry_draft** out, lantern_error* error);
LANTERN_API void lantern_telemetry_draft_free(lantern_telemetry_draft* draft);
/* What runs in the background of a console. Frozen: it is passed in an array. */
typedef struct lantern_telemetry_module_input
{
    const char* id; /* its homebrew's id; may be NULL */
    const char* name;
    const char* version; /* may be NULL */
} lantern_telemetry_module_input;
typedef struct lantern_telemetry_system_input
{
    size_t struct_size;
    const char* model; /* a word of the profile ("switch-oled") */
    const char* version;
    const char* custom_name; /* the modified system, a word of the profile; NULL: none */
    const char* custom_version;
    bool has_modules; /* false: not known */
    const lantern_telemetry_module_input* modules;
    size_t module_count;
} lantern_telemetry_system_input;
LANTERN_API lantern_status lantern_telemetry_draft_set_system(
    lantern_telemetry_draft* draft, const lantern_telemetry_system_input* system, lantern_error* error);
/* An app installed on the console. Frozen too. */
typedef struct lantern_telemetry_app_input
{
    const char* title_id;
    const char* app_id;
    const char* type; /* "base", "update" or "dlc" */
    uint64_t version_code;
    const char* version_name; /* may be NULL */
} lantern_telemetry_app_input;
LANTERN_API lantern_status lantern_telemetry_draft_set_apps(lantern_telemetry_draft* draft,
    const lantern_telemetry_app_input* apps, size_t count, lantern_error* error);
/* A homebrew on the console. Frozen too. */
typedef struct lantern_telemetry_homebrew_input
{
    const char* id; /* may be NULL: not known */
    const char* name;
    const char* version; /* may be NULL */
    bool has_build;
    uint64_t build;
    const char* source; /* a word of § 5.10 ("manual"); may be NULL */
} lantern_telemetry_homebrew_input;
LANTERN_API lantern_status lantern_telemetry_draft_set_homebrew(lantern_telemetry_draft* draft,
    const lantern_telemetry_homebrew_input* homebrew, size_t count, lantern_error* error);
/* The minutes of a game in a week. Frozen too. */
typedef struct lantern_telemetry_minutes
{
    const char* title_id;
    const char* week; /* lantern_iso_week() */
    uint64_t minutes;
} lantern_telemetry_minutes;
/* The weeks covered, LANTERN_TELEMETRY_WEEKS at most, and the minutes played in
 * them: a game that is not there was not played. `partial`: the weeks the
 * console does not know whole. */
#define LANTERN_TELEMETRY_WEEKS 12
LANTERN_API lantern_status lantern_telemetry_draft_set_play(lantern_telemetry_draft* draft,
    const char* first_week, const char* last_week, const char* const* partial, size_t partial_count,
    const lantern_telemetry_minutes* played, size_t played_count, lantern_error* error);

/* Since API 40. What slowed a download; also its place in `spent_ms`, below. */
typedef int32_t lantern_slow_cause;
enum
{
    LANTERN_SLOW_NETWORK    = 0, /* it waited for bytes, and the server said nothing of itself */
    LANTERN_SLOW_LIMITED    = 1,
    LANTERN_SLOW_BUSY       = 2,
    LANTERN_SLOW_COLD       = 3,
    LANTERN_SLOW_PROCESSING = 4, /* it decrypted, decompressed or checked */
    LANTERN_SLOW_STORAGE    = 5 /* it wrote */
};
#define LANTERN_SLOW_CAUSES 6
/* The word a document has for it; "" for another value. */
LANTERN_API const char* lantern_slow_cause_word(lantern_slow_cause cause);
/* What the time spent waiting for bytes counts as, after what their server or
 * mirror said last; NULL: nothing. */
LANTERN_API lantern_slow_cause lantern_slow_cause_of(const lantern_pace* pace);

typedef int32_t lantern_transfer_link;
enum
{
    LANTERN_TRANSFER_LINK_UNKNOWN = 0, /* or it changed during the download */
    LANTERN_TRANSFER_LINK_WIFI    = 1,
    LANTERN_TRANSFER_LINK_WIRED   = 2
};
typedef int32_t lantern_transfer_storage;
enum
{
    LANTERN_TRANSFER_STORAGE_UNKNOWN  = 0, /* or it changed during the download */
    LANTERN_TRANSFER_STORAGE_INTERNAL = 1,
    LANTERN_TRANSFER_STORAGE_CARD     = 2
};
/* A download that ended, as its app measured it. Frozen: it is passed in an array. */
typedef struct lantern_measured_download
{
    /* What this server and the mirrors it names gave, never a peer (L-5.10-59). */
    uint64_t bytes;
    /* From its first request to its last byte written, without the pauses, the
     * console's sleep and the waits the server asked for. */
    uint64_t lasted_ms;
    /* The part of it that went to each lantern_slow_cause. */
    uint64_t spent_ms[LANTERN_SLOW_CAUSES];
    /* The week it ended, of lantern_iso_week(): keep no more of the day. */
    const char* week;
    lantern_transfer_link link;
    lantern_transfer_storage storage;
    bool has_bars;
    uint8_t bars; /* the Wi-Fi's, 0 to 3 */
} lantern_measured_download;
/* Whether a download is long enough to say something, 200 MB and 60 s at least
 * (L-5.10-60): keep those, on the device, for LANTERN_TRANSFER_WEEKS. */
LANTERN_API bool lantern_download_counts(const lantern_measured_download* download);
/* The cause that took 70 % of the time or more (L-5.10-62), for the app's own
 * advice too; false when none did. */
LANTERN_API bool lantern_download_slowed_by(
    const lantern_measured_download* download, lantern_slow_cause* out);
/* The section `transfers`: the week `this_week`, of lantern_iso_week(), and the
 * ones before it. The downloads that do not count, or of other weeks, are left
 * out. USAGE for a week that is not one, or a link, a storage or bars that are
 * not those above. */
#define LANTERN_TRANSFER_WEEKS 4
LANTERN_API lantern_status lantern_telemetry_draft_set_transfers(lantern_telemetry_draft* draft,
    const char* this_week, const lantern_measured_download* downloads, size_t count, lantern_error* error);

/* Writes what the user agreed to, and removes each section they did not, or
 * that the server does not want. `*may_send` false when nothing may leave: every
 * section is then removed. USAGE for what a server would refuse. */
LANTERN_API lantern_status lantern_telemetry_plan_prepare(
    const lantern_telemetry_plan* plan, lantern_telemetry_draft* draft, bool* may_send, lantern_error* error);
/* The document, borrowed until the draft changes: to show its user what leaves,
 * and to send it. */
LANTERN_API const lantern_telemetry* lantern_telemetry_draft_document(const lantern_telemetry_draft* draft);
/* The first way a document breaks § 5.10's form (L-5.10-20); "" when it does not. */
LANTERN_API const char* lantern_telemetry_problem(const lantern_telemetry* document);
/* The document as JSON, as it is sent: what an app shows of it, or keeps. */
LANTERN_API lantern_status lantern_write_telemetry(const lantern_telemetry* document,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

/* The bytes of a console's id, its NUL included. */
#define LANTERN_CONSOLE_ID_SIZE 23
/* A console's id (L-5.10-19): draw one for each server and each account of it,
 * never from the hardware nor from the account, and keep it. */
LANTERN_API lantern_status lantern_new_console_id(
    lantern_random* random, char out[LANTERN_CONSOLE_ID_SIZE], lantern_error* error);
LANTERN_API bool lantern_is_console_id(const char* text);
/* The ISO 8601 week of a day ("2026-W52"), its NUL included; give the day in the
 * console's own time zone. False for a day that is not. */
#define LANTERN_WEEK_SIZE 9
LANTERN_API bool lantern_iso_week(int32_t year, uint32_t month, uint32_t day, char out[LANTERN_WEEK_SIZE]);
/* The Monday of such a week, each `out` may be NULL; false when there is no such
 * week. */
LANTERN_API bool lantern_iso_week_start(const char* week, int32_t* year, uint32_t* month, uint32_t* day);
/* What a document says of a game in a week (L-5.10-17). False: not known, never
 * to be shown nor counted as 0. `*whole` (may be NULL): whether the week is
 * covered whole. */
LANTERN_API bool lantern_minutes_played(const lantern_telemetry* document, const char* title_id,
    const char* week, uint64_t* minutes, bool* whole);

/* Sends a document that lantern_telemetry_plan_prepare() completed, in place of
 * the last one: once a day at most, unless the user changed a choice
 * (L-5.10-24). Nothing leaves where the server does not announce telemetry
 * (UNSUPPORTED), for more than `agreed` holds (REFUSED), of another form than
 * § 5.10's (USAGE), or above `limits.telemetry_size` (LIMIT). `homebrew`: the
 * app's own id; `platform` NULL: the client's.
 *
 * Then lantern_telemetry_agreement_take() what it answers, and keep the
 * agreement. LANTERN_CODE_GONE says that they stopped it all:
 * lantern_telemetry_agreement_stop_all(), and nothing asks again (L-5.10-32). */
LANTERN_API lantern_status lantern_client_send_telemetry(lantern_client* client, const char* console,
    const char* homebrew, const lantern_telemetry* document, const lantern_telemetry_agreement* agreed,
    const char* platform, lantern_telemetry_entry** out, lantern_error* error);
/* What the server keeps of the account's consoles, the last received first,
 * without the documents; and one of them with its document (scope `account`). */
LANTERN_API lantern_status lantern_client_telemetry(lantern_client* client, const lantern_page_query* page,
    lantern_telemetry_entries** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_telemetry_entry(lantern_client* client, const char* console,
    const char* homebrew, lantern_telemetry_entry** out, lantern_error* error);
/* Stops one use or one section of a console for an app, by its word
 * (lantern_telemetry_use_word(), lantern_telemetry_section_word()), or all of it
 * for NULL, and erases what the server kept. Send nothing before the server was
 * told (L-5.10-12). */
LANTERN_API lantern_status lantern_client_stop_telemetry(lantern_client* client, const char* console,
    const char* homebrew, const char* word, lantern_error* error);
/* The same for every console and every app of the account. */
LANTERN_API lantern_status lantern_client_stop_all_telemetry(lantern_client* client, lantern_error* error);

/* The lists of games a server may give among its sections (§ 6.5), each a bit of
 * a set. */
typedef uint32_t lantern_ranking;
enum
{
    LANTERN_RANKING_NONE            = 0,
    LANTERN_RANKING_MOST_PLAYED     = 1,
    LANTERN_RANKING_RISING          = 2,
    LANTERN_RANKING_MOST_INSTALLED  = 4,
    LANTERN_RANKING_MOST_DOWNLOADED = 8
};
/* Which list a section is, for an app that shows it under its own words, its
 * first app being the first of the list. NONE for any other, a kind of a later
 * version included: a shelf like another, with its title (L-6.5-2). Keep the
 * order of its `apps` in both cases (L-6.5-1). */
LANTERN_API lantern_ranking lantern_section_ranking(const lantern_section* section);

/* ------------------------------------------------------ The server (§ 17) */

/* Lantern Core, served: the server core of the C++ library, no HTTP framework
 * and no socket of its own (cpp/include/lantern/server.hpp). An HTTP server of
 * the app's (a console's, an embedded one, libmicrohttpd, a few lines of
 * sockets: examples/demo_server.c) hands lantern_server_handle() each request
 * as it parsed it, and sends the answer it gets back.
 *
 * What it serves is the handshake (`/.well-known/lantern` and <base>/v1),
 * the platforms, the apps with their filters, sorts, pages and cursors, what
 * a device is missing, and the files with `Range` and `Repr-Digest`, errors
 * as problem+json, validators and caching headers, gzip, CORS and
 * Strict-Transport-Security. The library, the apps and their files, is the
 * app's: callbacks, as for a client's stores. Since API 10, with an account
 * store (below) it also takes tokens, pairs devices (a code, an invitation, a
 * device key), checks signed requests and offers the administration API with
 * its invitations; without one every caller is anonymous and the server
 * offers `library` alone. Titles (with their images) and sections, when the
 * library's callbacks give them, since API 11. Since API 8; accounts since
 * API 10. */

/* What lantern_library_callbacks.apps() is asked for (§ 6.2). The server
 * applies every one itself, so a library may ignore them; empty strings: not
 * narrowed. */
typedef struct lantern_apps_filter
{
    size_t struct_size;
    lantern_str platform;
    lantern_str type;
    lantern_str format;
    lantern_str title_id;
    lantern_str q; /* a part of the name, ignoring case */
} lantern_apps_filter;

/* An app (§ 6.1) the library serves: the document's members, as the library
 * knows them. `file_name` is where its package is read from: the file
 * callback is asked for it, and the app's `file` becomes
 * <base>/v1/files/<file_name> (letters, digits and `.`, `_`, `-`, `~` only). */
typedef struct lantern_app_include
{
    const char* app_id;
    uint64_t version_code;
} lantern_app_include;
typedef struct lantern_app_entry
{
    size_t struct_size;
    const char* id; /* what the server's `missing` and cursors say; stable */
    const char* platform;
    const char* title_id;
    const char* app_id;
    const char* type; /* "base", "update" or "dlc" */
    uint64_t version_code;
    const char* version_name;
    const char* name;
    uint64_t size; /* the package's bytes */
    const char* format;
    const char* const* requires_; /* the tokens a device must provide, 8 at most */
    size_t requires_count;
    const lantern_app_include* includes; /* the versions it contains, 16 at most */
    size_t include_count;
    uint8_t sha256[32]; /* of the package */
    const char* added; /* a UTC time: 2026-10-10T12:00:00Z */
    const char* file_name;
    bool has_installed_size;
    uint64_t installed_size;
    /* Since API 17. Other addresses of the package's bytes (§ 19.2), 8 at
     * most: "https://mirror.example.org/pack.nsp", or HTTP on a private
     * network; no token in them. */
    const char* const* mirrors;
    size_t mirror_count;
    /* Since API 17. Differential updates (§ 22): the app's package has a chunk
     * index, the library's `chunk_index` callback gives its bytes; `chunks_size`
     * and `chunks_sha256` are theirs. The server gives the index's address,
     * <base>/v1/chunks/sha256/<the package's SHA-256>, and serves it when the
     * server's option `deltas` is set (lantern_chunk_index_cut() makes one). */
    bool has_chunks;
    uint64_t chunks_size;
    uint8_t chunks_sha256[32];
    /* Since API 27. The consoles the package is made for (§ 6.1), 8 at most,
     * each once: "switch1", "switch2", those of the platform's profile. Only
     * what the file states (lantern_package_consoles()), never a guess; none:
     * not known. */
    const char* const* consoles;
    size_t console_count;
} lantern_app_entry;

/* Where a library's callbacks put what they answer (copied at once). */
typedef struct lantern_platform_sink lantern_platform_sink;
/* One platform the library has something for, a served one (not `web`),
 * each once. */
LANTERN_API lantern_status lantern_platform_sink_add(lantern_platform_sink* sink, const char* platform);
typedef struct lantern_app_sink lantern_app_sink;
/* One app, every variant of every game: at least those the filter keeps.
 * USAGE (a document's member that § 6.1 or § 13 refuses) leaves the sink as
 * it was. */
LANTERN_API lantern_status lantern_app_sink_add(lantern_app_sink* sink, const lantern_app_entry* app);

/* How a file is read, where it is (a drive, a card, memory): a large file is
 * never held whole. `read` fills `out` from `offset` on as far as the file
 * goes, `*read` the bytes put, fewer than `size` only at the file's end (0
 * beyond it). `release`, when set, is called with `user` when the server is
 * done with the file. It may be called after the callback that gave the file
 * returned, from lantern_server_response_read_file(), on that call's thread. */
typedef struct lantern_file_reader_callbacks
{
    size_t struct_size;
    void* user;
    lantern_status (*read)(
        void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error);
    void (*release)(void* user);
} lantern_file_reader_callbacks;
/* A file the library serves: its size and SHA-256 are known beforehand (a
 * server hashes a file before it lists it, § 6.1). */
typedef struct lantern_file_info
{
    size_t struct_size;
    uint64_t size;
    uint8_t sha256[32];
    const char* content_type; /* NULL: "application/octet-stream" */
} lantern_file_info;
typedef struct lantern_file_sink lantern_file_sink;
/* The file asked for; not called, nothing is there under that name (404). */
LANTERN_API lantern_status lantern_file_sink_set(
    lantern_file_sink* sink, const lantern_file_info* info, const lantern_file_reader_callbacks* reader);

/* Since API 17. § 22.1, § 22.2: the chunk index of the file `reader` gives
 * (`size` bytes, read by pieces: the file is never held whole), cut by
 * lantern-cdc-1 with a chunker of `chunker_size` (a power of two from 65536
 * to 4194304; 0 chooses the smallest that keeps its chunks about 16384 at
 * most), in canonical JSON, the document a library's `chunk_index` callback
 * gives: its SHA-256 (lantern_sha256()) is the `chunks_sha256` of the apps
 * and packages of that file, its size their `chunks_size`. Make it once per
 * file and keep it. LANTERN_ERROR_USAGE for a chunker's size that is not
 * one, or a file too large for any chunker; the reader's own failure is
 * returned. */
LANTERN_API lantern_status lantern_chunk_index_cut(const lantern_file_reader_callbacks* reader, uint64_t size,
    uint64_t chunker_size, const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

/* An image of a title (§ 7.1): where it is, and what is known of it. */
typedef struct lantern_image_entry
{
    size_t struct_size;
    const char* url; /* required; <base>/v1/media/<name> for an image of the library */
    bool has_width;
    uint64_t width;
    bool has_height;
    uint64_t height;
    bool has_sha256;
    uint8_t sha256[32];
    bool has_external; /* the image lives on another origin */
    bool external;
} lantern_image_entry;
typedef struct lantern_rating_entry
{
    const char* system; /* "esrb", "pegi", ... */
    const char* rating;
} lantern_rating_entry;
/* Since API 56. One source's score of a game (§ 7.1): `source` is the name a
 * person reads, `by` `critics`, `players` or another word, `score` 0 to 100.
 * Passed in an array: frozen, like the two that follow. */
typedef struct lantern_title_score_entry
{
    const char* source;
    const char* by;
    uint64_t score;
    bool has_count; /* how many reviews or votes it comes from */
    uint64_t count;
} lantern_title_score_entry;
/* Since API 56. Another store that sells the game: `store` a lower-case word,
 * `url` (NULL: none) the game's https page there. */
typedef struct lantern_title_store_entry
{
    const char* store;
    const char* name;
    const char* url;
} lantern_title_store_entry;
/* Since API 56. Whom a part of the sheet comes from: `about` the field it
 * credits, `source` the name to show, `url` and `license` (SPDX) NULL when
 * none. */
typedef struct lantern_title_credit_entry
{
    const char* about;
    const char* source;
    const char* url;
    const char* license;
} lantern_title_credit_entry;
/* A title (§ 7.1) the library serves, its texts in the language it chose for
 * the request (`language`: what the caller's Accept-Language got). `platform`,
 * `title_id` and `name` are required. */
typedef struct lantern_title_entry
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
    const char* language;
    const char* name;
    const char* publisher;
    const char* developer;
    const char* release; /* a date: 2026-10-10 */
    const char* updated; /* a UTC time */
    const char* const* genres;
    size_t genre_count;
    const char* const* tags;
    size_t tag_count;
    bool has_players;
    bool has_players_min;
    uint64_t players_min;
    bool has_players_max;
    uint64_t players_max;
    bool has_players_online;
    bool players_online;
    bool has_players_online_max;
    uint64_t players_online_max;
    const lantern_rating_entry* ratings;
    size_t rating_count;
    const char* const* languages; /* the languages its texts exist in */
    size_t language_count;
    const char* summary;
    const char* description;
    const lantern_image_entry* icon; /* NULL: none */
    const lantern_image_entry* banner;
    const lantern_image_entry* screenshots;
    size_t screenshot_count;
    const char* video_url; /* NULL: none */
    bool video_external;
    const char* atlas;
    /* Since API 56: the fuller sheet. */
    const lantern_title_score_entry* scores;
    size_t score_count;
    bool has_popularity; /* `popularity_score` is 1 to 100 */
    uint64_t popularity_score;
    bool has_popularity_trend; /* in percent, -100 at least */
    int64_t popularity_trend;
    const char* const* similar; /* title ids; the server keeps those it serves to the caller */
    size_t similar_count;
    const lantern_title_store_entry* also_on;
    size_t also_on_count;
    const lantern_title_credit_entry* credits;
    size_t credit_count;
} lantern_title_entry;
/* A shelf (§ 6.5): its id, its title and its apps' ids in order. */
typedef struct lantern_section_entry
{
    size_t struct_size;
    const char* id;
    const char* title;
    const char* const* apps;
    size_t app_count;
} lantern_section_entry;
typedef struct lantern_title_sink lantern_title_sink;
/* One title, copied at once. USAGE (a missing platform, title_id, name or
 * image url) leaves the sink as it was. */
LANTERN_API lantern_status lantern_title_sink_add(lantern_title_sink* sink, const lantern_title_entry* title);
typedef struct lantern_section_sink lantern_section_sink;
LANTERN_API lantern_status lantern_section_sink_add(
    lantern_section_sink* sink, const lantern_section_entry* section);

/* A homebrew (§ 8) the library serves, its texts in the language it chose for
 * the request (`language`). `id`, `platform`, `name`, `version`, `updated`
 * and `package` are required. */
typedef struct lantern_manifest_item
{
    const char* path; /* "/switch/app/app.nro": where the file lands */
    uint64_t size;
    uint8_t sha256[32];
} lantern_manifest_item;
typedef struct lantern_signature_entry
{
    const char* alg; /* NULL: "ed25519" */
    const char* public_key; /* base64 */
    const char* value; /* base64 */
} lantern_signature_entry;
/* One package: its bytes are the file `file_name` of <base>/v1/files/ (the
 * library's `file` callback gives them). A single file has no manifest and a
 * `path`; an archive has its manifest and no `path`. `manifest_sha256` is
 * worked out from the manifest (or the single file) when not given. */
typedef struct lantern_package_entry
{
    size_t struct_size;
    const char* format; /* "zip", "nro", ... */
    const char* file_name;
    uint64_t size;
    uint8_t sha256[32];
    bool has_manifest_sha256;
    uint8_t manifest_sha256[32];
    const char* path; /* NULL: none */
    const lantern_manifest_item* manifest;
    size_t manifest_count;
    const char* const* arch; /* NULL: every architecture */
    size_t arch_count;
    const lantern_signature_entry* signature; /* NULL: unsigned */
    bool has_signer_sha256;
    uint8_t signer_sha256[32];
    bool has_installed_size;
    uint64_t installed_size;
} lantern_package_entry;
/* Since API 20. What a package has besides `lantern_package_entry`, whose
 * struct is frozen (the others of an entry are an array, which a larger
 * struct would break): other addresses of its bytes (§ 19.2) and its chunk
 * index (§ 22.1), as `lantern_app_entry` has them. Frozen too: a new member
 * makes a new struct. */
typedef struct lantern_package_extra
{
    const char* const* mirrors; /* 8 at most, no token in them */
    size_t mirror_count;
    /* The library's `chunk_index` callback gives the index of the package's
     * SHA-256; `chunks_size` and `chunks_sha256` are the index's. The server
     * gives its address, <base>/v1/chunks/sha256/<the package's SHA-256>. */
    bool has_chunks;
    uint64_t chunks_size;
    uint8_t chunks_sha256[32];
} lantern_package_extra;
/* Since API 27. The consoles a package is made for (§ 8.2), as
 * `lantern_app_entry` has them; frozen. */
typedef struct lantern_consoles
{
    const char* const* names;
    size_t count;
} lantern_consoles;
/* One member of `requires.min` (§ 8.7): its key and its value as JSON text
 * ("\"1.7.0\"", "512"). */
typedef struct lantern_requires_pair
{
    const char* key; /* "atmosphere" */
    const char* value;
} lantern_requires_pair;
typedef struct lantern_dependency_entry
{
    const char* id;
    uint64_t min_build;
} lantern_dependency_entry;
typedef struct lantern_store_entry
{
    const char* store;
    const char* id;
    const char* url;
} lantern_store_entry;
typedef struct lantern_accepted_entry
{
    bool has_sha256;
    uint8_t sha256[32];
    const char* sha1; /* NULL: none */
    const char* md5;
    const char* label;
} lantern_accepted_entry;
/* A file a port needs from the user's own copy. */
typedef struct lantern_required_data_entry
{
    const char* path;
    bool has_size;
    uint64_t size;
    const lantern_accepted_entry* accept;
    size_t accept_count;
    const char* hint;
    bool has_optional;
    bool optional;
} lantern_required_data_entry;
typedef struct lantern_port_entry
{
    const char* original_name;
    bool has_original_year;
    uint64_t original_year;
    const char* original_developer;
    const lantern_store_entry* stores;
    size_t store_count;
    const char* original_title_platform; /* NULL: no title */
    const char* original_title_id;
    const char* engine_name;
    const char* engine_version;
    const char* engine_source;
    const char* engine_license;
    const char* data_root;
    const char* assets;
    const lantern_required_data_entry* requires_data;
    size_t requires_data_count;
} lantern_port_entry;
typedef struct lantern_homebrew_entry
{
    size_t struct_size;
    const char* id;
    const char* system_id;
    const char* platform;
    const char* kind; /* "app", "port", ... (NULL: "app") */
    const char* name;
    const char* author;
    const char* const* genres;
    size_t genre_count;
    const char* const* tags;
    size_t tag_count;
    const char* version;
    uint64_t build;
    const char* license;
    const char* assets_license;
    const char* source;
    const char* language;
    const char* summary;
    const char* description;
    const lantern_image_entry* icon; /* NULL: none */
    const lantern_image_entry* screenshots;
    size_t screenshot_count;
    const char* requires_text;
    const lantern_requires_pair* requires_min;
    size_t requires_min_count;
    const char* const* requires_gpu;
    size_t requires_gpu_count;
    const lantern_dependency_entry* requires_homebrew;
    size_t requires_homebrew_count;
    const char* updated; /* a UTC time */
    const lantern_package_entry* package; /* required */
    const lantern_package_entry* packages; /* the others, one per architecture */
    size_t package_count;
    const lantern_signature_entry* signature; /* NULL: unsigned */
    const lantern_port_entry* port; /* NULL: not a port */
    const char* atlas;
    const lantern_rating_entry* ratings;
    size_t rating_count;
    /* Since API 20. The mirrors and the chunk index of `package` (NULL:
     * none) and of `packages`, one per package of it and in its order (NULL:
     * none for any; `package_count` of them otherwise). */
    const lantern_package_extra* package_extra;
    const lantern_package_extra* packages_extra;
    /* Since API 27. The consoles of `package` (NULL: not known) and of
     * `packages`, one per package of it and in its order (NULL: not known for
     * any). */
    const lantern_consoles* package_consoles;
    const lantern_consoles* packages_consoles;
    /* Since API 27. The same program built for other consoles than
     * `package`'s (§ 8.2, L-8.2-11), 8 at most, with their mirrors and chunk
     * index (NULL: none for any) and the consoles of each (required). */
    const lantern_package_entry* console_packages;
    size_t console_package_count;
    const lantern_package_extra* console_packages_extra;
    const lantern_consoles* console_packages_consoles;
} lantern_homebrew_entry;
typedef struct lantern_homebrew_sink lantern_homebrew_sink;
/* One entry, copied at once, with its manifests. USAGE (a missing required
 * member, a file name or a digest § 8 refuses) leaves the sink as it was. */
LANTERN_API lantern_status lantern_homebrew_sink_add(
    lantern_homebrew_sink* sink, const lantern_homebrew_entry* entry);

/* A cheat set (§ 10) the library keeps: which game and build it is for, whose
 * it is, and what its text weighs. `id`, `platform`, `title_id`, `source` and
 * `updated` are required (`build_id` and `note` may be NULL or empty); `size`
 * and `sha256` are those of the text, the file `cheat_file` gives. */
typedef struct lantern_cheat_entry
{
    size_t struct_size;
    const char* id; /* "cs_" and letters or digits: what <base>/v1/cheats/<id> names */
    const char* platform;
    const char* title_id;
    const char* build_id; /* NULL or "": a platform whose sets have none (Annex A) */
    const char* source;
    const char* note;
    const char* updated; /* a UTC time */
    uint64_t size;
    uint8_t sha256[32];
} lantern_cheat_entry;
typedef struct lantern_cheat_sink lantern_cheat_sink;
/* One set, copied at once. USAGE (a missing required member) leaves the sink
 * as it was. */
LANTERN_API lantern_status lantern_cheat_sink_add(lantern_cheat_sink* sink, const lantern_cheat_entry* set);

/* Where the library's change journal stands (§ 6.4): the epoch changes when
 * the journal starts over (a token of another epoch is too old), positions
 * grow with each change, and `oldest` is the oldest one it still answers from.
 * Copied at once; `epoch` is required (USAGE otherwise). */
typedef struct lantern_journal_position_sink lantern_journal_position_sink;
LANTERN_API lantern_status lantern_journal_position_set(
    lantern_journal_position_sink* sink, const char* epoch, uint64_t position, uint64_t oldest);
/* What changed in the apps since a position (§ 6.4): the apps added and still
 * there (as `lantern_app_sink_add` takes them), and the ids of those removed. */
typedef struct lantern_app_changes_sink lantern_app_changes_sink;
LANTERN_API lantern_status lantern_app_changes_sink_added(
    lantern_app_changes_sink* sink, const lantern_app_entry* app);
LANTERN_API lantern_status lantern_app_changes_sink_removed(lantern_app_changes_sink* sink, const char* id);
/* What changed in the titles since a position (§ 7.3): the titles added or
 * changed (as `lantern_title_sink_add` takes them) and those removed. With
 * `more` the journal gives only a part: `through` is the position that part
 * reaches, which the server seals into the `since` it gives. */
typedef struct lantern_title_changes_sink lantern_title_changes_sink;
LANTERN_API lantern_status lantern_title_changes_sink_added(
    lantern_title_changes_sink* sink, const lantern_title_entry* title);
LANTERN_API lantern_status lantern_title_changes_sink_removed(
    lantern_title_changes_sink* sink, const char* platform, const char* title_id);
LANTERN_API lantern_status lantern_title_changes_sink_more(
    lantern_title_changes_sink* sink, uint64_t through);

/* What a server serves. Every callback is called per request, from whichever
 * thread calls lantern_server_handle(): answer with what is there now. */
/* Since API 18. What changed in a library, for the event `library` (§ 18.2):
 * the `family` (`apps`, `titles`, `homebrew` or `cheats`), the platform, and
 * what a caller's rating cap reads it by: the `title_id` (apps, titles and
 * cheat sets; empty: none), or, for a homebrew entry that has no title, its own
 * `ratings`. A caller gets the event only for the changes it may see. Borrowed
 * for the call. */
typedef struct lantern_library_change
{
    size_t struct_size;
    lantern_str family;
    lantern_str platform;
    lantern_str title_id;
    const lantern_rating_entry* ratings;
    size_t rating_count;
} lantern_library_change;
/* Since API 18. Whom a library tells its changes to: the server, which hands
 * it to the library's `observe` callback while it offers events. */
typedef struct lantern_library_observer lantern_library_observer;
/* Tells the server that the library changed (§ 18.2): the event `library` goes
 * to the callers who may see a change. From any thread the library changes on,
 * but never from one of the server's own callbacks, and never once `observe`
 * has been called with NULL. */
LANTERN_API void lantern_library_observer_changed(
    lantern_library_observer* observer, const lantern_library_change* changes, size_t count);

typedef struct lantern_library_callbacks
{
    size_t struct_size;
    void* user;
    /* The platforms the library has something for (§ 4.3). */
    lantern_status (*platforms)(void* user, lantern_platform_sink* sink, lantern_error* error);
    /* The apps (§ 6.1). */
    lantern_status (*apps)(
        void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error);
    /* The package of <base>/v1/files/<name> (`name` as a client wrote it,
     * decoded): put with lantern_file_sink_set(), or nothing for a name it
     * does not have. */
    lantern_status (*file)(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error);
    void (*release)(void* user);
    /* Since API 11. Titles (§ 7), the family `titles`, offered when this is
     * set: every title, its texts in the best of `languages` it has (the
     * request's Accept-Language as written, or empty). The server narrows them
     * by platform and id itself. */
    lantern_status (*titles)(
        void* user, lantern_str languages, lantern_title_sink* sink, lantern_error* error);
    /* The image of <base>/v1/media/<name> (as `file`); not called, no image. */
    lantern_status (*media)(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error);
    /* Sections (§ 6.5), the family `sections`, offered when this is set: every
     * shelf the library curates, its title in the best of `languages`. The
     * server leaves out the apps a caller does not see and empty shelves. */
    lantern_status (*sections)(
        void* user, lantern_str languages, lantern_section_sink* sink, lantern_error* error);
    /* Since API 12. The change journal (§ 6.4), the family `changes` and the
     * `titles/changes` of the titles: offered when all three are set (without
     * them, `titles/changes` answers 410 to any token). The server seals the
     * positions into the `since` tokens it gives. */
    lantern_status (*journal_position)(void* user, lantern_journal_position_sink* sink, lantern_error* error);
    /* The apps' changes after position `after`; `platform` empty: every platform. */
    lantern_status (*app_changes)(void* user, uint64_t after, lantern_str platform,
        lantern_app_changes_sink* sink, lantern_error* error);
    /* The titles' changes after `after`, their texts in the best of `languages`. */
    lantern_status (*title_changes)(void* user, uint64_t after, lantern_str platform, lantern_str languages,
        lantern_title_changes_sink* sink, lantern_error* error);
    /* Since API 13. Homebrew (§ 8), the family `homebrew`, offered when this
     * is set: every entry with the manifests of its packages, its texts in the
     * best of `languages`. The packages are files of <base>/v1/files/, which
     * `file` gives like an app's. The server narrows the entries by platform,
     * kind, genre and name itself. */
    lantern_status (*homebrew)(
        void* user, lantern_str languages, lantern_homebrew_sink* sink, lantern_error* error);
    /* Since API 14. Cheat sets (§ 10), the family `cheats`, offered when
     * `cheats` is set: every set, whatever its platform and title (the server
     * narrows them by platform, title and build, and by the caller's rating
     * cap). `cheat_file` gives the text of the set of that id (as `file`;
     * not called, no text: a 404). Required with `cheats`. The server calls
     * these (and the two below) one at a time. */
    lantern_status (*cheats)(void* user, lantern_cheat_sink* sink, lantern_error* error);
    lantern_status (*cheat_file)(void* user, lantern_str id, lantern_file_sink* sink, lantern_error* error);
    /* Writes (scope `cheats.write`), taken when both are set; a library
     * without them answers 405. `write_cheat` keeps a set the server has
     * checked (§ 10, Annex A: `source` is never empty, `build_id` and `note`
     * may be empty, `text` has no control characters but tab, CR and LF): a
     * new one when `replacing` is empty, or, as the text and note of the set
     * of that id, a replacement. It puts the set kept in `sink` once, with the
     * id, the size, the SHA-256 and the time of what it keeps (the server
     * checked that no set has the same platform, title, build and source). */
    lantern_status (*write_cheat)(void* user, const lantern_cheat_write* set, lantern_str replacing,
        lantern_cheat_sink* sink, lantern_error* error);
    /* Forgets the set of that id: `*found` tells whether there was one. */
    lantern_status (*delete_cheat)(void* user, lantern_str id, bool* found, lantern_error* error);
    /* Since API 17. Differential updates (§ 22): the chunk index, in canonical
     * JSON, of the file whose SHA-256 is `sha256` (an app's or a package's
     * that has `chunks`), put with lantern_file_sink_set() (its size and
     * SHA-256 are those of the index); not called, no index (404). Only
     * asked when the server's option `deltas` is set, for a file the caller
     * may read. */
    lantern_status (*chunk_index)(
        void* user, const uint8_t sha256[32], lantern_file_sink* sink, lantern_error* error);
    /* Since API 18. Events (§ 18.2): who the library tells its changes to, when
     * it changes by itself. Called with the observer when a server that offers
     * `events` (or settles requests by itself) is made of the library, and with
     * NULL when that server is freed: the app keeps the observer and calls
     * lantern_library_observer_changed() until then, and stops before it
     * returns NULL's call. Not called: a library that never changes by itself,
     * or whose app calls lantern_server_library_changed(). */
    void (*observe)(void* user, lantern_library_observer* observer);
    /* Since API 69. True for a server with no library (§ 6), which keeps saves or serves homebrew and holds no
     * game: the handshake then gives `library`, `changes` and `sections` at 0 and their routes answer 404. The
     * files of its homebrew are still served, with their line, grants and permits: give no app from `apps` nor
     * an app's file from `file` then. */
    bool no_library;
} lantern_library_callbacks;
typedef struct lantern_library lantern_library;
LANTERN_API lantern_status lantern_library_create(const lantern_library_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_library** out, lantern_error* error);
LANTERN_API void lantern_library_free(lantern_library* library);

/* ------------------------------------------- Accounts and devices (§ 5) */

/* Where a server keeps its accounts, the devices paired to them (each with
 * the SHA-256 of its token: the server never hands a token to the store but
 * in a pairing it keeps for one collection), the pairings waiting for their
 * user and the invitations. Either the library's own, in memory
 * (lantern_account_store_create_memory(): the app sets the accounts up), or
 * the app's callbacks over its database. A store is called from whichever
 * thread calls lantern_server_handle(): make it safe for that. Every string
 * and array a callback is given is borrowed for the call; every one it puts
 * in a sink is copied at once. A callback that fails (a status other than
 * LANTERN_OK) makes the request a 500. */

/* Since API 61. Why an access is suspended and until when (§ 5.11). `reason` is what the person who runs the
 * server wrote for the one suspended to read: plain text of 512 bytes at most, a line feed its only control
 * character, never a private note; NULL or "": none. `language`: the tag of the language it is in; NULL or
 * "": unsaid. A suspension with `has_until` is lifted at `until`. `closes_messages` closes their messages,
 * which a suspension keeps open otherwise. */
typedef struct lantern_suspension_input
{
    size_t struct_size;
    const char* reason;
    const char* language;
    bool has_until;
    int64_t until; /* Unix seconds */
    bool closes_messages;
} lantern_suspension_input;

/* An account (§ 5.7): its name, its scopes (§ 4.2) and whether it may do
 * nothing. Signing in belongs to the app: an account has no password. */
typedef struct lantern_account_info
{
    size_t struct_size;
    const char* name; /* 1 to 64 letters, digits, '.', '_' and '-' */
    const char* const* scopes;
    size_t scope_count;
    bool frozen;
    int64_t created; /* Unix seconds */
    /* Since API 61. Why, with `frozen` (NULL: nothing said): a store keeps it with the account. */
    const lantern_suspension_input* suspension;
} lantern_account_info;

/* A paired device and its token (§ 5.1), as kept: the token itself is not. */
typedef struct lantern_device_info
{
    size_t struct_size;
    const char* id; /* "d_" and 16 hex digits */
    const char* user; /* the account's name */
    const char* name; /* what the user calls the device */
    const char* const* scopes;
    size_t scope_count;
    bool has_key; /* the token is bound to this device key (§ 5.4) */
    uint8_t key[32];
    int64_t created; /* Unix seconds */
    bool has_expires;
    int64_t expires; /* Unix seconds */
    const lantern_rating_cap_input* rating_cap; /* NULL: none (§ 5.6) */
    const char* invitation; /* the invitation ("i_…") it came by; NULL or "": none */
    /* Since API 27 (§ 5.8). What it runs, when it says so (NULL: it did not),
     * and when its token last came, to the minute. */
    const lantern_client_app_input* app;
    bool has_last_used;
    int64_t last_used; /* Unix seconds */
} lantern_device_info;

typedef int32_t lantern_pairing_state;
enum
{
    LANTERN_PAIRING_WAITING  = 0,
    LANTERN_PAIRING_APPROVED = 1, /* decided, the token not yet collected */
    LANTERN_PAIRING_REFUSED  = 2
};

/* A pairing waiting for its user, or decided and not yet collected (§ 5.2). */
typedef struct lantern_pairing_info
{
    size_t struct_size;
    const char* poll; /* the secret address's last part: whoever has it collects the token */
    const char* id; /* names the pairing for an administrator ("pr_…"); not a secret */
    const char* code; /* "KQ4M-7TXD" */
    const char* device;
    const char* const* scopes; /* the ones asked for, known ones only */
    size_t scope_count;
    bool has_key;
    uint8_t key[32];
    int64_t created; /* Unix seconds */
    int64_t expires; /* Unix seconds: the code is good until then */
    uint32_t interval; /* seconds between two polls */
    lantern_pairing_state state;
    /* Once approved: the account, the scopes granted and the token, which only
     * waits here for its one collection (at most the code's lifetime). A secret. */
    const char* user;
    const char* const* granted;
    size_t granted_count;
    const char* token;
    bool has_token_lifetime;
    int64_t token_lifetime; /* seconds */
    bool has_polled;
    int64_t polled; /* Unix seconds of the last poll answered 202 or 200 (L-5.2-15) */
    /* Since API 27. What the device runs, when it says so; NULL: it did not. */
    const lantern_client_app_input* app;
    /* Since API 59. The choices the server requires that the device's user agreed
     * to (§ 5.10), shown to who approves: a store keeps them with the pairing. */
    lantern_telemetry_choices agreed;
    /* Since API 66. The required services that the device's user agreed to (§ 5.12),
     * bits of LANTERN_SERVICE_*, shown to who approves: a store keeps them with the
     * pairing. 64 bits, so that it never falls in the padding of an older struct. */
    uint64_t agreed_services;
} lantern_pairing_info;

/* An invitation (§ 5.5), as kept: the code is a secret while it can be redeemed. */
typedef struct lantern_invitation_info
{
    size_t struct_size;
    const char* id; /* "i_" and letters, digits, '_' and '-' */
    const char* code; /* "MZ7Q-4KHP-XW2N-8TRD" */
    const char* user; /* the account the devices join */
    const char* const* scopes; /* a subset of the account's */
    size_t scope_count;
    int64_t expires; /* Unix seconds */
    uint32_t devices; /* how many devices may redeem it */
    uint32_t used; /* how many did */
    const lantern_rating_cap_input* rating_cap; /* NULL: none */
    const char* note;
    int64_t created; /* Unix seconds */
} lantern_invitation_info;

/* What add_pairing() answered. */
typedef int32_t lantern_pairing_added;
enum
{
    LANTERN_PAIRING_ADDED      = 0,
    LANTERN_PAIRING_FULL       = 1, /* too many are waiting: the server answers 429 */
    LANTERN_PAIRING_CODE_TAKEN = 2 /* another waiting pairing has this code: the server draws another */
};

/* What a poll of a pairing finds (§ 5.2). */
typedef int32_t lantern_pairing_poll_kind;
enum
{
    LANTERN_PAIRING_POLL_UNKNOWN  = 0, /* refused, expired, already collected or never given: 410 */
    LANTERN_PAIRING_POLL_REFUSED  = 1, /* the user said no (the pairing is forgotten): 410 */
    LANTERN_PAIRING_POLL_TOO_SOON = 2, /* polled before `interval` passed since the last answered poll: 429 */
    LANTERN_PAIRING_POLL_PENDING  = 3, /* 202 */
    LANTERN_PAIRING_POLL_APPROVED = 4 /* 200, once: the pairing is forgotten */
};
typedef struct lantern_pairing_poll_info
{
    size_t struct_size;
    lantern_pairing_poll_kind kind;
    int64_t retry_after; /* TOO_SOON: seconds until the poll is answered */
    const char* token; /* APPROVED: a secret, handed over this once */
    const char* const* scopes;
    size_t scope_count;
    bool bound; /* the token is bound to a device key */
    bool has_token_lifetime;
    int64_t token_lifetime; /* seconds */
} lantern_pairing_poll_info;

/* Where a store's callbacks put what they answer (copied at once). A call
 * that expects one answer (account(), device_of(), pairing()…) takes one add. */
typedef struct lantern_account_sink lantern_account_sink;
LANTERN_API lantern_status lantern_account_sink_add(
    lantern_account_sink* sink, const lantern_account_info* account);
typedef struct lantern_device_sink lantern_device_sink;
LANTERN_API lantern_status lantern_device_sink_add(
    lantern_device_sink* sink, const lantern_device_info* device);
typedef struct lantern_pairing_sink lantern_pairing_sink;
LANTERN_API lantern_status lantern_pairing_sink_add(
    lantern_pairing_sink* sink, const lantern_pairing_info* pairing);
typedef struct lantern_invitation_sink lantern_invitation_sink;
LANTERN_API lantern_status lantern_invitation_sink_add(
    lantern_invitation_sink* sink, const lantern_invitation_info* invitation);
typedef struct lantern_pairing_poll_sink lantern_pairing_poll_sink;
LANTERN_API lantern_status lantern_pairing_poll_sink_set(
    lantern_pairing_poll_sink* sink, const lantern_pairing_poll_info* poll);

typedef struct lantern_account_callbacks
{
    size_t struct_size;
    void* user;
    /* The accounts, the devices and the pairings: required. A callback that
     * finds nothing returns LANTERN_OK and adds nothing. */
    /* The account of that name. */
    lantern_status (*account)(void* user, lantern_str name, lantern_account_sink* sink, lantern_error* error);
    /* The device whose token has this SHA-256, unless it is unknown, revoked
     * or expired at `now` (Unix seconds). */
    lantern_status (*device_of)(void* user, const uint8_t token_sha256[32], int64_t now,
        lantern_device_sink* sink, lantern_error* error);
    /* Keeps a device and the SHA-256 of its token. */
    lantern_status (*add_device)(
        void* user, const lantern_device_info* device, const uint8_t token_sha256[32], lantern_error* error);
    /* The live devices of an account, oldest first. */
    lantern_status (*devices)(
        void* user, lantern_str account, int64_t now, lantern_device_sink* sink, lantern_error* error);
    /* Revokes a device's token at once (§ 5.1); `*found` is false when there is none. */
    lantern_status (*revoke_device)(void* user, lantern_str id, bool* found, lantern_error* error);
    /* Keeps a pairing that waits; the store also forgets those past `expires`. */
    lantern_status (*add_pairing)(void* user, const lantern_pairing_info* pairing, int64_t now,
        lantern_pairing_added* result, lantern_error* error);
    /* The pairing at this poll address (a secret: compare it in constant time). */
    lantern_status (*pairing)(
        void* user, lantern_str poll, int64_t now, lantern_pairing_sink* sink, lantern_error* error);
    /* The pairing waiting with this code, as the user typed it (case, spaces and
     * dashes ignored). */
    lantern_status (*pairing_by_code)(
        void* user, lantern_str code, int64_t now, lantern_pairing_sink* sink, lantern_error* error);
    /* Marks the pairing at `poll` approved: the account, the scopes granted and
     * the token to give once. `*done` is false when it is no longer waiting. */
    lantern_status (*approve_pairing)(void* user, lantern_str poll, lantern_str account,
        const char* const* granted, size_t granted_count, lantern_str token, bool has_token_lifetime,
        int64_t token_lifetime, int64_t now, bool* done, lantern_error* error);
    /* Marks the pairing at `poll` refused. `*done` is false when it is no longer waiting. */
    lantern_status (*refuse_pairing)(
        void* user, lantern_str poll, int64_t now, bool* done, lantern_error* error);
    /* A poll (§ 5.2): counts `interval` from the last poll it answered, never
     * from one it refused (L-5.2-15), and gives the token once. */
    lantern_status (*poll_pairing)(
        void* user, lantern_str poll, int64_t now, lantern_pairing_poll_sink* sink, lantern_error* error);
    /* Forgets the pairings approved for an account that was deleted, before they were collected. */
    lantern_status (*forget_user)(void* user, lantern_str account, lantern_error* error);

    /* The administration API (§ 5.7) and the invitations (§ 5.5): all of the
     * following or none (NULL `accounts`: the store administers nothing, the
     * server offers neither and calls none of them). */
    /* Every account, by name. */
    lantern_status (*accounts)(void* user, lantern_account_sink* sink, lantern_error* error);
    /* Keeps a new account; `*created` is false when the name is taken. */
    lantern_status (*create_account)(
        void* user, const lantern_account_info* account, bool* created, lantern_error* error);
    /* Changes an account's state (`has_frozen`) and its scopes (`scopes`, not NULL: the
     * devices' are cut back at every request); `*found` is false when there is no such account. Since API 61,
     * a state given, frozen or not, also erases the suspension kept (L-5.11-13); without one, it stays. */
    lantern_status (*change_account)(void* user, lantern_str name, bool has_frozen, bool frozen,
        const char* const* scopes, size_t scope_count, bool* found, lantern_error* error);
    /* Forgets an account at once and whole: its devices, its invitations and the pairings
     * approved for it. `*found` is false when there is none. */
    lantern_status (*delete_account)(void* user, lantern_str name, bool* found, lantern_error* error);
    /* The live devices, oldest first; of one account, or of all when `account` is empty. */
    lantern_status (*all_devices)(
        void* user, lantern_str account, int64_t now, lantern_device_sink* sink, lantern_error* error);
    /* The pairings still waiting for a decision, oldest first. */
    lantern_status (*waiting_pairings)(
        void* user, int64_t now, lantern_pairing_sink* sink, lantern_error* error);
    /* The pairing waiting under that administrator's id ("pr_…"). */
    lantern_status (*pairing_by_id)(
        void* user, lantern_str id, int64_t now, lantern_pairing_sink* sink, lantern_error* error);
    /* Keeps an invitation. */
    lantern_status (*add_invitation)(
        void* user, const lantern_invitation_info* invitation, lantern_error* error);
    /* The invitations that can still be redeemed at `now`, oldest first. */
    lantern_status (*invitations)(
        void* user, int64_t now, lantern_invitation_sink* sink, lantern_error* error);
    /* Revokes an invitation; `*found` is false when there is none. */
    lantern_status (*revoke_invitation)(void* user, lantern_str id, bool* found, lantern_error* error);
    /* Counts one more device on the invitation of that code (as a user typed it) and adds it as it
     * is then; nothing when it is unknown, expired, revoked or used up. Atomic: devices redeeming at
     * once never get past `devices` (L-5.5-2). */
    lantern_status (*redeem_invitation)(
        void* user, lantern_str code, int64_t now, lantern_invitation_sink* sink, lantern_error* error);
    void (*release)(void* user);
    /* Since API 27. Changes a device's name (`name`, not NULL) and the app it
     * says it runs (`app`, not NULL), and adds the device as it is then;
     * nothing when there is none. NULL: a device that renames itself (§ 5.8)
     * gets a 500. */
    lantern_status (*update_device)(void* user, lantern_str id, const char* name,
        const lantern_client_app_input* app, lantern_device_sink* sink, lantern_error* error);
    /* Since API 27. Notes when the device's token last came (Unix seconds, to
     * the minute): called once a minute at most per device. An unknown device
     * is nothing to say. NULL: no such time is kept. */
    lantern_status (*used)(void* user, lantern_str id, int64_t when, lantern_error* error);
    /* Since API 61. Freezes an account and keeps why (`suspension`, not NULL) in place of any former one,
     * with its scopes when `scopes` is not NULL, all at once; `*found` is false when there is no such
     * account. account() and accounts() then give it back in `lantern_account_info.suspension`. NULL: the
     * store keeps none, and an administrator who gives one gets a 500. */
    lantern_status (*suspend_account)(void* user, lantern_str name,
        const lantern_suspension_input* suspension, const char* const* scopes, size_t scope_count,
        bool* found, lantern_error* error);
} lantern_account_callbacks;
typedef struct lantern_account_store lantern_account_store;
LANTERN_API lantern_status lantern_account_store_create(const lantern_account_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_account_store** out, lantern_error* error);
/* The accounts, the devices, the pairings and the invitations in memory, behind a mutex, and
 * administering: the app sets the accounts up with the two functions below, and the server adds the
 * devices and the pairings. They are lost with the store. */
LANTERN_API lantern_status lantern_account_store_create_memory(
    const lantern_allocator* allocator, lantern_account_store** out, lantern_error* error);
LANTERN_API void lantern_account_store_free(lantern_account_store* store);
/* A new account of a store of the library's own, in memory or durable (USAGE for a name that is not § 5.7's,
 * a scope that is not § 4.2's, a name already taken, or a store of callbacks). `created`: Unix seconds. */
LANTERN_API lantern_status lantern_account_store_add_account(
    lantern_account_store* store, const lantern_account_info* account, lantern_error* error);
/* Since API 61. Suspends an account of a store of the library's own (§ 5.11): frozen, with `suspension` in
 * place of any former one; NULL: no reason, no end, its messages open. USAGE for no such account, a reason or
 * a language that is not § 5.11's, or a store of callbacks. */
LANTERN_API lantern_status lantern_account_store_suspend(lantern_account_store* store, lantern_str account,
    const lantern_suspension_input* suspension, lantern_error* error);
/* Since API 61. Lifts an account's suspension and erases it, the reason included (L-5.11-13). The same
 * stores; USAGE for no such account. */
LANTERN_API lantern_status lantern_account_store_unsuspend(
    lantern_account_store* store, lantern_str account, lantern_error* error);
/* A token this store did not issue (a demo's, one moved from another store) to an account of a
 * store of the library's own, kept as its hash; `key` (32 bytes) binds it to a device key (§ 5.4), NULL: not
 * bound. `expires`: NULL for a token until it is revoked. The device's id comes from the hash. */
LANTERN_API lantern_status lantern_account_store_add_token(lantern_account_store* store, lantern_str token,
    lantern_str account, lantern_str device_name, const char* const* scopes, size_t scope_count,
    const uint8_t* key, int64_t created, const int64_t* expires, lantern_error* error);

/* ------------------------------------------- Requests for games (§ 11) */

/* A request for a game, as kept (§ 11): the account that made it beside what
 * clients read. `status` is "open", "done" or "declined" (the last two are
 * final); `name` is the title's name when the library knew it, `reason` the
 * administrator's words on a declined one (both may be ""). */
typedef struct lantern_request_info
{
    size_t struct_size;
    const char* id; /* "r_" and letters, digits, '_' and '-' */
    const char* user; /* the account's name */
    const char* platform;
    const char* title_id;
    const char* name;
    const char* status;
    int64_t created; /* Unix seconds */
    int64_t updated; /* when the status last changed */
    const char* reason;
} lantern_request_info;

/* What the request store's callbacks put into: each request is copied at
 * once. A call that expects one answer takes one add. */
typedef struct lantern_request_sink lantern_request_sink;
/* LANTERN_ERROR_USAGE for a request without its id, its account, its
 * platform, its title id or its status, or a second one where one is
 * expected. */
LANTERN_API lantern_status lantern_request_sink_add(
    lantern_request_sink* sink, const lantern_request_info* request);

/* Where a server keeps the requests for games, for the accounts with the
 * scope `requests` (§ 11): the library's own, in memory
 * (lantern_request_store_create_memory()), or the app's callbacks over its
 * database. The server does the protocol's work (the platform and the title
 * id, a request per open title, withdrawing, the states of the table, the
 * limit of open requests per account); a store keeps the documents, per
 * account. Every call is atomic, and several threads make them. A callback
 * that fails (a status other than LANTERN_OK) makes the request a 500. Every
 * string a callback is given is borrowed for the call. */
typedef struct lantern_request_callbacks
{
    size_t struct_size;
    void* user;
    /* An account's requests, or everyone's when `account` is empty, in the
     * order they were made. */
    lantern_status (*requests)(
        void* user, lantern_str account, lantern_request_sink* sink, lantern_error* error);
    /* The request of that id, whoever made it; a request that is not there:
     * LANTERN_OK and nothing added. */
    lantern_status (*request)(void* user, lantern_str id, lantern_request_sink* sink, lantern_error* error);
    /* Keeps a new request. */
    lantern_status (*add)(void* user, const lantern_request_info* request, lantern_error* error);
    /* Sets the status, the reason and the time of the request of that id;
     * `*found` is false when there is none. */
    lantern_status (*set_status)(void* user, lantern_str id, lantern_str status, lantern_str reason,
        int64_t updated, bool* found, lantern_error* error);
    /* Removes the account's own request, and puts it in the sink as it was;
     * nothing when the account has none of that id. */
    lantern_status (*remove)(
        void* user, lantern_str account, lantern_str id, lantern_request_sink* sink, lantern_error* error);
    /* Erases an account's requests (§ 5.7). */
    lantern_status (*forget)(void* user, lantern_str account, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
} lantern_request_callbacks;
typedef struct lantern_request_store lantern_request_store;
LANTERN_API lantern_status lantern_request_store_create(const lantern_request_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_request_store** out, lantern_error* error);
/* The requests in memory, behind a mutex: lost with the store. */
LANTERN_API lantern_status lantern_request_store_create_memory(
    const lantern_allocator* allocator, lantern_request_store** out, lantern_error* error);
LANTERN_API void lantern_request_store_free(lantern_request_store* store);

/* ------------------------------ Stores kept across a restart (API 27) */

/* Named blobs: where the library's own stores (the accounts, the requests, the
 * sync data, the activity, the messages, the telemetry, the apps' backups), the
 * event log and the server's secret are kept. A store writes its snapshot after
 * every change. A name is 1 to 96 letters, digits,
 * '.', '_' and '-', not starting with '.': it may be a file's. A store makes
 * its calls one at a time, but two stores over one lantern_blob_store call
 * from two threads. */
typedef struct lantern_blob_sink lantern_blob_sink;
/* The blob's bytes, copied at once. LANTERN_ERROR_LIMIT when there are more
 * than the reader takes (the read then fails), USAGE when set twice. */
LANTERN_API lantern_status lantern_blob_sink_set(lantern_blob_sink* sink, const uint8_t* bytes, size_t size);
typedef struct lantern_blob_callbacks
{
    size_t struct_size;
    void* user;
    /* The blob's bytes; one that is not there: LANTERN_OK and nothing set. */
    lantern_status (*read)(
        void* user, lantern_str name, size_t max_bytes, lantern_blob_sink* sink, lantern_error* error);
    /* Replaces the blob whole, all or nothing: a reader (after a crash too)
     * sees the old bytes or the new ones, never a mix (write another file, then
     * rename it). It holds people's messages, their accounts and the server's
     * secret: keep it readable by the server alone. */
    lantern_status (*write)(
        void* user, lantern_str name, const uint8_t* bytes, size_t size, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
    /* Since API 32. Removes the blob; one that is not there is LANTERN_OK.
     * Only the stores that keep one blob per thing need it, and refuse blobs
     * without it: lantern_app_backup_store_create_durable(),
     * lantern_telemetry_store_create_durable(),
     * lantern_offline_store_create_durable() and
     * lantern_sync_store_create_durable(). */
    lantern_status (*remove)(void* user, lantern_str name, lantern_error* error);
    /* Since API 36. Adds the bytes to the end of the blob, creating it. After a
     * crash a blob may end in part of what was appended: its reader copes. Only
     * lantern_event_log_create_durable() needs it, and refuses blobs without
     * it. */
    lantern_status (*append)(
        void* user, lantern_str name, const uint8_t* bytes, size_t size, lantern_error* error);
} lantern_blob_callbacks;
typedef struct lantern_blob_store lantern_blob_store;
LANTERN_API lantern_status lantern_blob_store_create(const lantern_blob_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_blob_store** out, lantern_error* error);
LANTERN_API void lantern_blob_store_free(lantern_blob_store* store);
/* What a store found where it keeps its data. */
typedef int32_t lantern_durable_state;
enum
{
    LANTERN_DURABLE_NOTHING = 0, /* no blob yet, or a store that is not kept */
    LANTERN_DURABLE_LOADED  = 1,
    /* Written by a later version of the format: treated as absent, and never
     * written over; every change fails (STORAGE). */
    LANTERN_DURABLE_NEWER = 2
};

/* Since API 36. The accounts, the devices (with the SHA-256 of their token,
 * never the token) and the invitations, whose code is a secret while it can be
 * redeemed, in the blob `name` (NULL: "accounts"). They answer as
 * lantern_account_store_create_memory()'s do, and take accounts and tokens with
 * the same functions: a store that is LOADED has its accounts already. The
 * pairings are not kept: a restart cuts them, and the device starts again.
 * STORAGE for a blob that is not the library's or cannot be read. `blobs` is
 * borrowed: it outlives the store. */
LANTERN_API lantern_status lantern_account_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_account_store** out, lantern_error* error);
LANTERN_API lantern_durable_state lantern_account_store_state(const lantern_account_store* store);
/* Since API 36. The requests for games, in the blob `name` (NULL: "requests"),
 * as above. */
LANTERN_API lantern_status lantern_request_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_request_store** out, lantern_error* error);
LANTERN_API lantern_durable_state lantern_request_store_state(const lantern_request_store* store);

/* Since API 36. The journal of a server's events (§ 18), so that an event id
 * outlives a restart (lantern_server_options.event_log, with `secret`): a
 * header, then a line per event, appended to the blob `name` (NULL: "events").
 * A last line that a crash cut short is dropped. An event that could not be kept
 * fails nothing: only a restart loses it. `blobs` needs `append`, and is
 * borrowed: it outlives the log. A log serves one server at a time. */
typedef struct lantern_event_log lantern_event_log;
LANTERN_API lantern_status lantern_event_log_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_event_log** out, lantern_error* error);
/* What the server found there: NOTHING until lantern_server_create() read it. */
LANTERN_API lantern_durable_state lantern_event_log_state(const lantern_event_log* log);
LANTERN_API void lantern_event_log_free(lantern_event_log* log);
/* Since API 36. The secret for lantern_server_options.secret: read from the
 * blob `name` (NULL: "secret"), or drawn from `random` and written there.
 * `*kept` (may be NULL) is false when a later version's is there, which is
 * never written over: the secret is then good for this run alone. Wipe `secret`
 * once the server is made. */
LANTERN_API lantern_status lantern_durable_secret(lantern_blob_store* blobs, const char* name,
    lantern_random* random, uint8_t secret[32], bool* kept, lantern_error* error);

/* --------------------- What an account's devices did (§ 5.8; API 27) */

/* An item, as kept: `user`, `device_id` and `seq` beside what clients read. It
 * holds no address, key or token. A text it has not is "" (NULL is taken as
 * ""). */
typedef struct lantern_activity_info
{
    size_t struct_size;
    const char* id; /* "a_" and letters, digits, '_' and '-' */
    const char* user; /* the account's name */
    const char* kind; /* "download", "save", "request", "signed_in" or "signed_out" */
    int64_t time; /* Unix seconds */
    const char* device; /* the device's name, as it was then */
    const char* device_id;
    const char* platform;
    const char* title_id;
    const char* homebrew; /* the homebrew's id */
    const char* name; /* of the title or of the homebrew, when the library knew it */
    uint64_t seq; /* its order, which the store gives (0 in `add`) */
} lantern_activity_info;
typedef struct lantern_activity_sink lantern_activity_sink;
/* USAGE for an item without its id, its account or its kind. */
LANTERN_API lantern_status lantern_activity_sink_add(
    lantern_activity_sink* sink, const lantern_activity_info* item);

/* Where a server keeps the accounts' activity: the library's own, in memory or
 * over blobs, or the app's callbacks over its database. The server notes the
 * items as they happen, says what is too old and answers the clients. Every
 * call is atomic, and several threads make them. A callback that fails makes
 * the request that reads or erases the activity a 500; an item that could not
 * be kept fails nothing. */
typedef struct lantern_activity_callbacks
{
    size_t struct_size;
    void* user;
    /* Keeps an item as its account's newest (the store gives its `seq`);
     * `*kept` false, and nothing kept, for a "download" the account already has
     * after `since` of the same `device_id`, `platform`, `title_id` and
     * `homebrew` (L-5.8-11). Beyond 1000 items, the account's oldest go. */
    lantern_status (*add)(
        void* user, const lantern_activity_info* item, int64_t since, bool* kept, lantern_error* error);
    /* An account's items of after `since`, the newest first. */
    lantern_status (*activity)(
        void* user, lantern_str account, int64_t since, lantern_activity_sink* sink, lantern_error* error);
    /* Erases every account's items of `until` or before (L-5.8-12). */
    lantern_status (*purge)(void* user, int64_t until, lantern_error* error);
    /* Erases an account's items (it asked, or it is deleted). */
    lantern_status (*forget)(void* user, lantern_str account, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
} lantern_activity_callbacks;
typedef struct lantern_activity_store lantern_activity_store;
LANTERN_API lantern_status lantern_activity_store_create(const lantern_activity_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_activity_store** out, lantern_error* error);
/* In memory, behind a mutex: lost with the store. */
LANTERN_API lantern_status lantern_activity_store_create_memory(
    const lantern_allocator* allocator, lantern_activity_store** out, lantern_error* error);
/* In memory, with a snapshot written to the blob `name` (NULL: "activity")
 * before the change that made it returns, and read back here. `blobs` is
 * borrowed: it outlives the store. STORAGE when the blob cannot be read, or is
 * not one of the library's. */
LANTERN_API lantern_status lantern_activity_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_activity_store** out, lantern_error* error);
LANTERN_API lantern_durable_state lantern_activity_store_state(const lantern_activity_store* store);
LANTERN_API void lantern_activity_store_free(lantern_activity_store* store);

/* ------------------ Messages with the administrators (§ 5.9; API 27) */

/* Since API 35. A console a message was chosen for by the telemetry its account
 * shares (L-5.9-48): its entry's console and app, and the name of the device
 * that sent it. Frozen. */
typedef struct lantern_kept_target
{
    const char* console;
    const char* homebrew;
    const char* device;
} lantern_kept_target;
/* A message, as kept. A text it has not is "" (NULL is taken as ""). */
typedef struct lantern_message_info
{
    size_t struct_size;
    const char* id; /* "m_" and letters, digits, '_' and '-' */
    bool from_server; /* written by the administrators, not by the account */
    const char* by; /* the account that wrote it; never shown for the server's */
    const char* user; /* the account whose conversation it is in; "": an announcement */
    const char* client_id;
    int64_t created; /* Unix seconds */
    const char* body;
    const char* language;
    const char* reply_to;
    const char* subject_kind; /* "title" or "homebrew"; "": about nothing */
    const char* subject_platform;
    const char* subject_ident; /* the title's id, or the homebrew's */
    const char* level; /* the server's: "info" or "important" */
    bool has_expires;
    int64_t expires; /* Unix seconds */
    const char* author; /* the name the administrators sign with */
    const char* device; /* the name of the device that sent it */
    uint64_t seq; /* its order, 1 or more, which the store gives (0 in `add`) */
    /* Since API 33. What an administrator's holds beyond its text. A store keeps
     * `rich` and `actions` as they are: its blocks and its buttons, each a JSON
     * array as in § 5.9's document. */
    const char* display; /* "list", "brief", "banner" or "poster" */
    const char* rich;
    const char* actions;
    bool has_image;
    uint8_t image[32]; /* the SHA-256 of its image, one the store keeps */
    /* Since API 35. Whether telemetry chose its account, and for which consoles:
     * none once all of them stopped (L-5.9-51). */
    bool targeted;
    const lantern_kept_target* targets;
    size_t target_count;
} lantern_message_info;
typedef struct lantern_message_sink lantern_message_sink;
/* USAGE for a message without its id, its body or its `seq`, for a `rich` or an
 * `actions` that is not what the store was given, or for a second one where one
 * is expected. */
LANTERN_API lantern_status lantern_message_sink_add(
    lantern_message_sink* sink, const lantern_message_info* message);

/* Since API 33. An account a message of the server was written to. Times are
 * Unix seconds, to the minute. */
typedef struct lantern_recipient_info
{
    size_t struct_size;
    const char* user;
    bool views; /* it says which messages it saw */
    bool has_seen;
    int64_t seen; /* when it first saw this one */
    const char* choice; /* that of its last answer; "" (or NULL): none */
    int64_t answered; /* when it gave it */
} lantern_recipient_info;
/* Since API 33. What is known of an image a message may name. */
typedef struct lantern_message_image_info
{
    size_t struct_size;
    uint8_t sha256[32];
    const char* type; /* "image/png" or "image/jpeg" */
    uint64_t width;
    uint64_t height;
    uint64_t size;
} lantern_message_image_info;
/* What the callbacks below put into, each copied at once. USAGE for an answer
 * without its message or its choice, an account without its name, an image
 * without its type or its size, or a second image. */
typedef struct lantern_answer_sink lantern_answer_sink;
LANTERN_API lantern_status lantern_answer_sink_add(
    lantern_answer_sink* sink, const char* message_id, const char* choice);
typedef struct lantern_recipient_sink lantern_recipient_sink;
LANTERN_API lantern_status lantern_recipient_sink_add(
    lantern_recipient_sink* sink, const lantern_recipient_info* recipient);
typedef struct lantern_message_image_sink lantern_message_image_sink;
LANTERN_API lantern_status lantern_message_image_sink_set(
    lantern_message_image_sink* sink, const lantern_message_image_info* image);

/* Where a server keeps the messages: the library's own, in memory or over
 * blobs, or the app's callbacks over its database. The server does the
 * protocol's work (the text's form, the limits, the events, what is too old);
 * a store keeps the messages, what each account removed from its view and up
 * to where it read. Every call is atomic, and several threads make them. A
 * callback that fails makes the request a 500. */
typedef struct lantern_message_callbacks
{
    size_t struct_size;
    void* user;
    /* Keeps a message as the newest, and adds it with its `seq`. `to`: the
     * accounts an announcement reaches, those that exist now (L-5.9-17). When
     * the same writer (`from_server` and `by`) already has one with this
     * `client_id`, adds that one and keeps nothing. */
    lantern_status (*add)(void* user, const lantern_message_info* message, const char* const* to,
        size_t to_count, lantern_message_sink* sink, lantern_error* error);
    /* The message a writer wrote with this `client_id`; none: nothing added. */
    lantern_status (*find)(void* user, bool from_server, lantern_str by, lantern_str client_id,
        lantern_message_sink* sink, lantern_error* error);
    /* What an account sees, the oldest first: its conversation without what it
     * removed, and the announcements that reached it. */
    lantern_status (*view)(void* user, lantern_str account, lantern_message_sink* sink, lantern_error* error);
    /* What the administrators see, the oldest first: everything when `account`
     * is empty, or that account's conversation (without the announcements),
     * with what it removed from its own view. */
    lantern_status (*every)(
        void* user, lantern_str account, lantern_message_sink* sink, lantern_error* error);
    /* The `seq` up to which an account has read; 0 at first. */
    lantern_status (*read_up_to)(void* user, lantern_str account, uint64_t* seq, lantern_error* error);
    /* Read up to `seq`; `*moved` false, and nothing changed, when the account
     * had read as far (L-5.9-14). */
    lantern_status (*mark_read)(
        void* user, lantern_str account, uint64_t seq, bool* moved, lantern_error* error);
    /* Removes a message from the account's view alone (L-5.9-15). */
    lantern_status (*hide)(void* user, lantern_str account, lantern_str id, lantern_error* error);
    /* Erases the oldest beyond `kept` of an account's conversation, or of the
     * announcements (`account` empty). */
    lantern_status (*trim)(void* user, lantern_str account, size_t kept, lantern_error* error);
    /* Erases what was created at `until` or before, and what expired at `now`
     * or before (L-5.9-19). */
    lantern_status (*purge)(void* user, int64_t until, int64_t now, lantern_error* error);
    /* Erases an account's conversation, what it read and its place among an
     * announcement's accounts: one made later with its name sees none of it. */
    lantern_status (*forget)(void* user, lantern_str account, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
    /* Since API 33. What a message holds beyond its text
     * (lantern_server_options.message_parts): give every one of these, or none,
     * and the server then offers no part. The store also keeps the last members
     * of lantern_message_info; its `add` gives USAGE, and keeps nothing, for an
     * `image` it does not have. Answers and views go with their message, and
     * with their account (`forget`). */
    /* Keeps the account's answer to a message in place of the one before
     * (L-5.9-46); `*changed` false, and nothing changed, when it is the same
     * choice or there is no such message. */
    lantern_status (*answer)(void* user, lantern_str account, lantern_str id, lantern_str choice,
        int64_t time, bool* changed, lantern_error* error);
    /* The account's choices, one per message it answered. */
    lantern_status (*answers)(
        void* user, lantern_str account, lantern_answer_sink* sink, lantern_error* error);
    /* The account agrees to say which messages it saw, or stops: every view of
     * it is then erased (L-5.9-58). */
    lantern_status (*share_views)(void* user, lantern_str account, bool share, lantern_error* error);
    /* Whether it agreed; false at first (L-5.9-53). */
    lantern_status (*shares_views)(void* user, lantern_str account, bool* shares, lantern_error* error);
    /* Erases every view, and every agreement to give them (L-5.9-58). */
    lantern_status (*stop_views)(void* user, lantern_error* error);
    /* Keeps when the account first saw these messages, all of its view; nothing
     * for one that does not share it (L-5.9-57). */
    lantern_status (*saw)(void* user, lantern_str account, const char* const* ids, size_t count, int64_t time,
        lantern_error* error);
    /* The accounts a message was written to, by name, those that removed it
     * included. */
    lantern_status (*recipients)(
        void* user, lantern_str id, lantern_recipient_sink* sink, lantern_error* error);
    /* Keeps an image a message may name; one already kept has just come again
     * (L-5.9-36). */
    lantern_status (*keep_image)(void* user, const lantern_message_image_info* image, const uint8_t* bytes,
        size_t size, int64_t time, lantern_error* error);
    /* What is kept of an image, and its bytes; none: nothing set. */
    lantern_status (*image)(
        void* user, const uint8_t* sha256, lantern_message_image_sink* sink, lantern_error* error);
    lantern_status (*image_data)(
        void* user, const uint8_t* sha256, lantern_blob_sink* sink, lantern_error* error);
    /* Erases the images whose last message is gone, and those that came before
     * `before` and that no message ever named. */
    lantern_status (*sweep_images)(void* user, int64_t before, lantern_error* error);
    /* Since API 35. Takes a console, by its entry, out of the `targets` of its
     * account's messages, which stay (L-5.9-51); with an empty `account`, every
     * console of everyone's. NULL: the store does not keep `targeted` and
     * `targets`, and no message is chosen by telemetry
     * (lantern_server_write_to_consoles()). */
    lantern_status (*untarget)(
        void* user, lantern_str account, lantern_str console, lantern_str homebrew, lantern_error* error);
} lantern_message_callbacks;
typedef struct lantern_message_store lantern_message_store;
LANTERN_API lantern_status lantern_message_store_create(const lantern_message_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_message_store** out, lantern_error* error);
/* In memory, behind a mutex: lost with the store. */
LANTERN_API lantern_status lantern_message_store_create_memory(
    const lantern_allocator* allocator, lantern_message_store** out, lantern_error* error);
/* As lantern_activity_store_create_durable(), in the blob `name` (NULL:
 * "messages"). Each image of a message is a blob of its own,
 * `<name>.<its SHA-256>`: a server offers images over blobs with their `remove`
 * alone. */
LANTERN_API lantern_status lantern_message_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_message_store** out, lantern_error* error);
LANTERN_API lantern_durable_state lantern_message_store_state(const lantern_message_store* store);
LANTERN_API void lantern_message_store_free(lantern_message_store* store);

/* ------------------------------------------------ Save backups (§ 9) */

/* A backup as a store keeps it (§ 9.1): the fields of the document the server
 * lists, `sha256` and `size` those of the archive as kept (an encrypted one
 * is kept as sent, § 9.4, and never decrypted). `slot`, `kind`, `profile`,
 * `note`, `device` and `created` are "" (or NULL) when absent;
 * `encryption_scheme` is "" (or NULL) for a backup that is not encrypted. */
typedef struct lantern_stored_save
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
    const char* save_id;
    const char* created; /* RFC 3339 */
    uint64_t size;
    uint8_t sha256[32];
    const char* slot;
    const char* kind;
    bool has_game_version_code;
    uint64_t game_version_code;
    const char* profile;
    const char* note;
    const char* device;
    const char* encryption_scheme;
    const char* encryption_key_id;
    /* Since API 63 (§ 9.6). `has_parents` tells an empty list from none;
     * `sealed` is "" (or NULL) when absent. `device_id` is the paired device
     * that sent it ("" or NULL without one), never given to a client. A store
     * that says `keeps_lineage` keeps all of them and gives them back. */
    bool has_parents;
    const char* const* parents;
    size_t parent_count;
    const char* sealed;
    const char* device_id;
} lantern_stored_save;

/* An upload under way (§ 9.3): the backup it will make (`save`: its platform,
 * title and fields, the `size` and `sha256` announced; `save_id` and `created`
 * are "" until it ends), the account that opened it, when it is gone (Unix
 * seconds) and how many bytes the store holds (`offset`). */
typedef struct lantern_stored_upload
{
    size_t struct_size;
    const char* id; /* "u_" and letters, digits, '_' and '-' */
    const char* user; /* the account's name */
    const lantern_stored_save* save;
    int64_t expires;
    uint64_t offset;
} lantern_stored_upload;

/* What the bytes of an upload hold now: their SHA-256 and their first 16
 * (`head_size` fewer for a shorter upload). */
typedef struct lantern_upload_state
{
    size_t struct_size;
    uint8_t sha256[32];
    uint8_t head[16];
    size_t head_size;
} lantern_upload_state;

/* What the save store's callbacks put into: each backup, or upload, is
 * copied at once. A call that expects one answer takes one add. */
typedef struct lantern_save_sink lantern_save_sink;
typedef struct lantern_upload_sink lantern_upload_sink;
/* LANTERN_ERROR_USAGE for a backup without its platform, its title id, its
 * id or its `created`, or a second one where one is expected. */
LANTERN_API lantern_status lantern_save_sink_add(lantern_save_sink* sink, const lantern_stored_save* save);
/* LANTERN_ERROR_USAGE for an upload without its id, its account or its
 * platform and title id, or a second one where one is expected. */
LANTERN_API lantern_status lantern_upload_sink_add(
    lantern_upload_sink* sink, const lantern_stored_upload* upload);

/* Where a server keeps the save backups and the resumable uploads under way,
 * for the accounts with the scope `saves` (§ 9): the library's own, in memory
 * (lantern_save_store_create_memory()), or the app's callbacks over its disk
 * or database. The server does the protocol's work (the platform and the
 * fields, the Content-Digest of a request and the SHA-256 of the whole
 * archive, the limits, the backups kept per title, the encrypted backups kept
 * as sent); a store keeps bytes and documents, per account, and never sees a
 * whole archive at once: a body reaches it piece by piece (`append`), so a
 * large save is never held in memory by the server. A save sent in one
 * request goes through the same calls as an upload. Every call is atomic, and
 * several threads make them (the server never writes one upload from two at
 * once). A callback that fails (a status other than LANTERN_OK) makes the
 * request a 500. Every string a callback is given is borrowed for the call. */
typedef struct lantern_save_callbacks
{
    size_t struct_size;
    void* user;
    /* The account's backups, the oldest kept first. */
    lantern_status (*saves)(void* user, lantern_str account, lantern_save_sink* sink, lantern_error* error);
    /* A backup's bytes, as kept: put with lantern_file_sink_set(), `size` and
     * `sha256` those of the save, "application/octet-stream" for an encrypted
     * one and "application/zip" otherwise. Nothing put: the account has none
     * of that id. */
    lantern_status (*archive)(
        void* user, lantern_str account, lantern_str save_id, lantern_file_sink* sink, lantern_error* error);
    /* Removes a backup; `*found` is false when the account has none of that id. */
    lantern_status (*drop)(
        void* user, lantern_str account, lantern_str save_id, bool* found, lantern_error* error);
    /* Starts an upload with no byte yet (`offset` is ignored). */
    lantern_status (*open_upload)(void* user, const lantern_stored_upload* upload, lantern_error* error);
    /* The upload of that id, with the bytes held now as its `offset`; nothing
     * added: there is none. */
    lantern_status (*upload)(void* user, lantern_str id, lantern_upload_sink* sink, lantern_error* error);
    /* Every upload under way, whoever opened it. */
    lantern_status (*uploads)(void* user, lantern_upload_sink* sink, lantern_error* error);
    /* Adds bytes at the end of the upload; `*offset` is its new size. */
    lantern_status (*append)(void* user, lantern_str id, const uint8_t* bytes, size_t size, uint64_t* offset,
        lantern_error* error);
    /* Cuts the upload back to `size` bytes (a chunk that did not check out). */
    lantern_status (*truncate)(void* user, lantern_str id, uint64_t size, lantern_error* error);
    /* The SHA-256 and the first bytes of what the upload holds. */
    lantern_status (*upload_state)(
        void* user, lantern_str id, lantern_upload_state* out, lantern_error* error);
    /* The upload's bytes become the backup `save` (of the upload's account);
     * the upload is gone. */
    lantern_status (*keep_upload)(
        void* user, lantern_str id, const lantern_stored_save* save, lantern_error* error);
    /* Drops an upload and its bytes. */
    lantern_status (*abandon)(void* user, lantern_str id, lantern_error* error);
    /* Erases an account's backups and uploads (§ 5.7). */
    lantern_status (*forget)(void* user, lantern_str account, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
    /* Since API 63. The store keeps lantern_stored_save's `has_parents`,
     * `parents`, `sealed` and `device_id`, for backups and uploads (§ 9.6):
     * only then does the server say `limits.save_lineage`, and beyond the
     * limit per title drop neither a head nor a device's newest. false: the
     * two fields a client sends are ignored. */
    bool keeps_lineage;
} lantern_save_callbacks;
typedef struct lantern_save_store lantern_save_store;
LANTERN_API lantern_status lantern_save_store_create(const lantern_save_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_save_store** out, lantern_error* error);
/* The backups and uploads in memory, behind a mutex: lost with the store. */
LANTERN_API lantern_status lantern_save_store_create_memory(
    const lantern_allocator* allocator, lantern_save_store** out, lantern_error* error);
LANTERN_API void lantern_save_store_free(lantern_save_store* store);

/* ------------------- The apps' own backups, on a server (§ 9.5; API 32) */

/* A backup as a store keeps it (§ 9.5): the entry the server lists, `sha256`
 * and `size` those of the bytes as sent, which nobody but the user's devices
 * can open. `device` and `device_id` are "" (or NULL) when absent. */
typedef struct lantern_stored_app_backup
{
    size_t struct_size;
    const char* platform;
    const char* homebrew; /* the homebrew's id: "org.example.frostline" */
    const char* backup_id;
    const char* created; /* RFC 3339 */
    uint64_t size;
    uint8_t sha256[32];
    const char* device; /* the name of the device that sent it, and its id */
    const char* device_id;
    const char* encryption_scheme;
    const char* encryption_key_id;
    uint64_t seq; /* its order, 1 or more, which the store gives and never gives again (0 in `keep`) */
    /* Since API 62. The kinds of data it holds and the app's version, where the
     * server was told (part_count 0 and `app_version` NULL or "" otherwise): a
     * store keeps them with the entry. */
    const char* const* parts;
    size_t part_count;
    const char* app_version;
} lantern_stored_app_backup;
/* What the callback `backups` puts into: each one is copied at once. USAGE for
 * a backup without its platform, its homebrew, its id, its `created`, its
 * encryption or its `seq`. */
typedef struct lantern_app_backup_sink lantern_app_backup_sink;
LANTERN_API lantern_status lantern_app_backup_sink_add(
    lantern_app_backup_sink* sink, const lantern_stored_app_backup* backup);

/* Where a server keeps the apps' own backups, for the accounts with the scope
 * `app_backups`: the library's own, in memory or over blobs, or the app's
 * callbacks over its disk or database. The server does the protocol's work
 * (the scheme and the key id a backup begins with, the Content-Digest, the
 * limits, the same bytes sent again, the oldest dropped); a store keeps bytes
 * and entries, and has nothing to open them with. The server makes its checks
 * and the change they lead to one step; several threads call. A callback that
 * fails makes the request a 500. */
typedef struct lantern_app_backup_callbacks
{
    size_t struct_size;
    void* user;
    /* The account's backups, of every homebrew, the oldest kept first. */
    lantern_status (*backups)(
        void* user, lantern_str account, lantern_app_backup_sink* sink, lantern_error* error);
    /* A backup's bytes, as sent: put with lantern_file_sink_set(), `size` and
     * `sha256` those of its entry, "application/octet-stream". Nothing put: the
     * account has none of that id. */
    lantern_status (*archive)(void* user, lantern_str account, lantern_str backup_id, lantern_file_sink* sink,
        lantern_error* error);
    /* Keeps a new backup as the account's newest, whole or not at all. */
    lantern_status (*keep)(void* user, lantern_str account, const lantern_stored_app_backup* backup,
        const uint8_t* bytes, size_t size, lantern_error* error);
    /* Erases backups of the account, their bytes with them; an id it has not is
     * nothing. */
    lantern_status (*drop)(
        void* user, lantern_str account, const lantern_str* backup_ids, size_t count, lantern_error* error);
    /* Erases every backup of an account (§ 5.7). */
    lantern_status (*forget)(void* user, lantern_str account, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
    /* Since API 62. Erases the parts and versions kept of every backup, of every
     * account; the backups stay (§ 9.5). Never write over what a later version
     * wrote and yours cannot read. NULL: the store keeps none, and a server over
     * it cannot ask what backups hold. */
    lantern_status (*forget_parts)(void* user, lantern_error* error);
} lantern_app_backup_callbacks;
typedef struct lantern_app_backup_store lantern_app_backup_store;
LANTERN_API lantern_status lantern_app_backup_store_create(const lantern_app_backup_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_app_backup_store** out, lantern_error* error);
/* In memory, behind a mutex: lost with the store. */
LANTERN_API lantern_status lantern_app_backup_store_create_memory(
    const lantern_allocator* allocator, lantern_app_backup_store** out, lantern_error* error);
/* The list in the blob `name` (NULL: "app_backups"; 24 bytes at most), read
 * back here, and each backup in a blob of its own, `<name>.<backup id>`.
 * `blobs` is borrowed: it outlives the store. USAGE when it has no `remove`;
 * STORAGE when the list cannot be read, or is not one of the library's. */
LANTERN_API lantern_status lantern_app_backup_store_create_durable(lantern_blob_store* blobs,
    const char* name, const lantern_allocator* allocator, lantern_app_backup_store** out,
    lantern_error* error);
LANTERN_API lantern_durable_state lantern_app_backup_store_state(const lantern_app_backup_store* store);
LANTERN_API void lantern_app_backup_store_free(lantern_app_backup_store* store);
/* What the server's owner says of them (L-9.5-1). */
typedef int32_t lantern_app_backups_mode;
enum
{
    LANTERN_APP_BACKUPS_OFF    = 0, /* not offered; what is kept stays, and is given to nobody */
    LANTERN_APP_BACKUPS_OPEN   = 1,
    LANTERN_APP_BACKUPS_CLOSED = 2 /* no new one; those kept are listed, given and erased */
};

/* What an account keeps of its sync data (§ 20), as the sync store's callbacks
 * give or are given it: an item with its key, its JSON `value` ("" for a
 * deletion, which has `deleted` instead), its `updated` (a sync time as kept)
 * and the `rev` of the collection at which it was last written. Borrowed for
 * the call. */
typedef struct lantern_stored_sync_item
{
    size_t struct_size;
    const char* key;
    const char* value;
    bool deleted;
    const char* updated;
    uint64_t rev;
} lantern_stored_sync_item;

/* What the sync store's callbacks put into: the generation, the collections
 * of an overview, a collection's revision, floor and items. Each is copied at
 * once. LANTERN_ERROR_USAGE for a call the callback's question does not take
 * (an item for an overview), a generation or collection that is empty, or an
 * item without its key or its `updated`. */
typedef struct lantern_sync_sink lantern_sync_sink;
/* The account's generation (§ 20.5): what `overview`, `read` and `erase` answer. */
LANTERN_API lantern_status lantern_sync_sink_set_generation(lantern_sync_sink* sink, lantern_str generation);
/* `overview`: a collection the account holds items in, with its revision and
 * its live items; the others are empty, at revision 0. */
LANTERN_API lantern_status lantern_sync_sink_add_collection(
    lantern_sync_sink* sink, lantern_str name, uint64_t rev, uint64_t items);
/* `read`: the collection's revision and its floor, the revision up to which
 * deletions were dropped (0: none; a read after an older revision is a 410). */
LANTERN_API lantern_status lantern_sync_sink_set_rev(lantern_sync_sink* sink, uint64_t rev, uint64_t floor);
/* `read`: an item, deletions included, in any order. */
LANTERN_API lantern_status lantern_sync_sink_add_item(
    lantern_sync_sink* sink, const lantern_stored_sync_item* item);

/* Where a server keeps the sync data (§ 20), for the accounts with the scopes
 * `sync.read` and `sync.write`: the library's own, in memory
 * (lantern_sync_store_create_memory()), or the app's callbacks over its disk
 * or database. The server does the protocol's work (the collections and the
 * form of their items, § 20.4's merge item by item, the revisions, If-Match,
 * the generation, the limit of items, the events); a store keeps each
 * account's collections of items, deletions included, a revision per
 * collection and a generation that changes only when the data is erased.
 * A deletion is kept at least 30 days (L-20.5-2); a store that drops the
 * older ones tells up to which revision (`floor`). Every call is atomic and
 * several threads make them. A callback that fails (a status other than
 * LANTERN_OK) makes the request a 500. Every string a callback is given is
 * borrowed for the call. `account` is the account's name, `now` Unix seconds. */
typedef struct lantern_sync_callbacks
{
    size_t struct_size;
    void* user;
    /* How many items a collection holds at most (`limits.sync_items`,
     * L-20.5-4), 1 to 100000 (0: 10000). */
    uint32_t item_limit;
    /* The account's generation (a new one when it has none yet, which the
     * store keeps) and the collections it holds items in. */
    lantern_status (*overview)(
        void* user, lantern_str account, int64_t now, lantern_sync_sink* sink, lantern_error* error);
    /* A collection whole (empty at revision 0 when the account has none, with
     * the generation). */
    lantern_status (*read)(void* user, lantern_str account, lantern_str collection, int64_t now,
        lantern_sync_sink* sink, lantern_error* error);
    /* Keeps `items` (each item replaces the one of its key) and sets the
     * collection's revision to `rev`. */
    lantern_status (*write)(void* user, lantern_str account, lantern_str collection,
        const lantern_stored_sync_item* items, size_t count, uint64_t rev, int64_t now, lantern_error* error);
    /* Erases a collection, or every one when `collection` is empty, deletions
     * included, and gives the account a new generation (L-20.5-1), which it
     * puts with lantern_sync_sink_set_generation(). */
    lantern_status (*erase)(void* user, lantern_str account, lantern_str collection, lantern_sync_sink* sink,
        lantern_error* error);
    /* Erases an account's data, the account being deleted (L-20.5-3). */
    lantern_status (*forget)(void* user, lantern_str account, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
} lantern_sync_callbacks;
typedef struct lantern_sync_store lantern_sync_store;
LANTERN_API lantern_status lantern_sync_store_create(const lantern_sync_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_sync_store** out, lantern_error* error);
/* The sync data in memory, behind a mutex: lost with the store. `random`
 * draws the generations and outlives the store; `item_limit` is 1 to 100000
 * (0: 10000). */
LANTERN_API lantern_status lantern_sync_store_create_memory(lantern_random* random, uint32_t item_limit,
    const lantern_allocator* allocator, lantern_sync_store** out, lantern_error* error);
LANTERN_API void lantern_sync_store_free(lantern_sync_store* store);
/* Since API 36. The same, kept across a restart: each account's data in the blob
 * `<name>.<account>` (NULL: "sync"; 31 bytes at most), read the first time it is
 * asked for. `blobs` needs `remove`; like `random`, it outlives the store. */
LANTERN_API lantern_status lantern_sync_store_create_durable(lantern_blob_store* blobs, const char* name,
    lantern_random* random, uint32_t item_limit, const lantern_allocator* allocator, lantern_sync_store** out,
    lantern_error* error);
/* What the store found where it keeps the account's data, when it last read it:
 * NEWER for data a later version wrote, whose changes fail (STORAGE) while the
 * other accounts' go on; NOTHING otherwise. */
LANTERN_API lantern_durable_state lantern_sync_store_state(
    const lantern_sync_store* store, lantern_str account);

/* Since API 27. A text in one of the languages it is written in ("fr",
 * "pt-BR"). Frozen. */
typedef struct lantern_localized_text
{
    const char* language;
    const char* text;
} lantern_localized_text;
/* Since API 27. What a server says of itself in its handshake (§ 4.2,
 * `about`); every member may be left empty. It is public, with or without a
 * token (L-4.2-11): put in it only what the server's owner chose to publish
 * (L-4.2-12). Copied when the server is made. */
typedef struct lantern_server_about
{
    size_t struct_size;
    const char* provider; /* who provides the server: 512 bytes at most, one line */
    /* A text of 4096 bytes at most, in the options' `language`; or, when
     * `texts` holds some, one per language. */
    const char* text;
    const lantern_localized_text* texts;
    size_t text_count;
    /* The bytes of a PNG or a JPEG, not animated, square, of 64 to 512 pixels a
     * side and 256 KiB at most (L-4.2-13), which the server serves. */
    const uint8_t* icon;
    size_t icon_size;
    const char* website; /* HTTPS addresses: the server's website, … */
    const char* account_url; /* … and where a person signs in to their account */
} lantern_server_about;

/* ------------------- Telemetry, on a server (§ 5.10; API 35) */

/* What names an entry: one for each account, console and app. Frozen. */
typedef struct lantern_telemetry_key
{
    const char* user; /* the account */
    const char* console;
    const char* homebrew; /* the app's id */
} lantern_telemetry_key;
/* An entry as a store keeps it, without its document. A text it has not is ""
 * (NULL is taken as ""); the sections and the uses are bits
 * (LANTERN_TELEMETRY_SECTION_*, LANTERN_TELEMETRY_USE_*). */
typedef struct lantern_telemetry_info
{
    size_t struct_size;
    const char* user;
    const char* console;
    const char* homebrew;
    const char* platform;
    const char* consent; /* names the agreement it was sent under */
    int64_t received; /* Unix seconds, on a minute */
    const char* device; /* the name of the device that sent it, as it was then, and its id */
    const char* device_id;
    uint32_t uses; /* those in effect */
    uint32_t sections; /* those kept */
    uint32_t refused; /* the sections its user refused */
    uint32_t stopped_uses; /* what they stopped at the server under this agreement */
    uint32_t stopped_sections;
    uint64_t rankings_accounts; /* how many accounts they were told, with that use; 0: none */
    uint64_t size; /* the document's, in bytes */
    const char* since; /* the first day of its history ("2026-12-23"); "": it has none */
    bool history_without_limit;
    uint64_t history_days; /* those its user agreed to */
    uint64_t history_size;
    uint64_t seq; /* the order it was received in, 1 or more, which the store gives (0 in `save`) */
} lantern_telemetry_info;
/* What the callback `entries` puts into, each copied at once. USAGE for an entry
 * without its account, its console, its app or its `seq`, or with a bit that is
 * none. */
typedef struct lantern_telemetry_sink lantern_telemetry_sink;
LANTERN_API lantern_status lantern_telemetry_sink_add(
    lantern_telemetry_sink* sink, const lantern_telemetry_info* entry);

/* Where a server keeps the telemetry: the library's own, in memory or over
 * blobs, or the app's callbacks over its database. The server does the
 * protocol's work (the uses in effect, what was stopped, the history, and what
 * goes by itself: too old, sent by a device that is gone, no longer offered); a
 * store keeps entries, texts it never reads, and the agreements that ended. The
 * server calls it one call at a time. A callback that fails makes the request a
 * 500. What it is told to erase must be gone for good. */
typedef struct lantern_telemetry_callbacks
{
    size_t struct_size;
    void* user;
    /* The account's entries, or everyone's (`account` empty), the first received
     * first. */
    lantern_status (*entries)(
        void* user, lantern_str account, lantern_telemetry_sink* sink, lantern_error* error);
    /* An entry's document, and its history, as saved: put with
     * lantern_blob_sink_set(). Nothing put: there is none. */
    lantern_status (*document)(
        void* user, const lantern_telemetry_key* key, lantern_blob_sink* sink, lantern_error* error);
    lantern_status (*history)(
        void* user, const lantern_telemetry_key* key, lantern_blob_sink* sink, lantern_error* error);
    /* Keeps an entry whole or not at all, in place of the one of the same key,
     * and forgets that an agreement had ended for it. `history` is empty when it
     * has none: the one before goes. An `entry->seq` of 0 asks for the next one,
     * never given twice; another is kept. Gives the entry's in `*seq`. */
    lantern_status (*save)(void* user, const lantern_telemetry_info* entry, lantern_str document,
        lantern_str history, uint64_t* seq, lantern_error* error);
    /* Erases an entry, its document and its history. With `ended`, a consent, that
     * alone is remembered (L-5.10-29). */
    lantern_status (*drop)(
        void* user, const lantern_telemetry_key* key, lantern_str ended, lantern_error* error);
    /* The consent of the agreement that ended for this key; nothing put: none
     * did. */
    lantern_status (*ended)(
        void* user, const lantern_telemetry_key* key, lantern_blob_sink* sink, lantern_error* error);
    /* Erases all of an account, what it stopped included (§ 5.7). The rankings
     * stay: they name nobody. */
    lantern_status (*forget)(void* user, lantern_str account, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
    /* The lists of games of the week, which the server counts once and reads back,
     * after a restart too: give both, or none, and the server then takes no use
     * `rankings`. What was kept last, nothing put when there is nothing; and
     * keeping a text in place of it, an empty one erasing it. */
    lantern_status (*rankings)(void* user, lantern_blob_sink* sink, lantern_error* error);
    lantern_status (*keep_rankings)(void* user, lantern_str rankings, lantern_error* error);
} lantern_telemetry_callbacks;
typedef struct lantern_telemetry_store lantern_telemetry_store;
LANTERN_API lantern_status lantern_telemetry_store_create(const lantern_telemetry_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_telemetry_store** out, lantern_error* error);
/* In memory, behind a mutex: lost with the store. */
LANTERN_API lantern_status lantern_telemetry_store_create_memory(
    const lantern_allocator* allocator, lantern_telemetry_store** out, lantern_error* error);
/* The list, with the rankings, in the blob `name` (NULL: "telemetry"), read back
 * here, and each document and each history in a blob of its own. `blobs` is
 * borrowed: it outlives the store. USAGE when it has no `remove`, which erasing
 * needs; STORAGE when the list cannot be read, or is not one of the
 * library's. */
LANTERN_API lantern_status lantern_telemetry_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_telemetry_store** out, lantern_error* error);
LANTERN_API lantern_durable_state lantern_telemetry_store_state(const lantern_telemetry_store* store);
LANTERN_API void lantern_telemetry_store_free(lantern_telemetry_store* store);

/* A game, as the lists name it. Frozen. */
typedef struct lantern_ranked_game
{
    const char* platform;
    const char* title_id;
} lantern_ranked_game;
/* What the server's owner decides of telemetry (L-5.10-3). */
typedef struct lantern_telemetry_settings
{
    size_t struct_size;
    /* The sections the server wants (0: all of them), and what it does with
     * them: name each use it makes and none that it does not (L-5.10-2). Without
     * a use, telemetry is off. DOWNLOADS and HISTORY only add to the others.
     * RANKINGS makes the lists of games that every account sees (§ 6.5): it needs
     * APPS or PLAY, and a store that keeps them. */
    uint32_t sections;
    uint32_t uses;
    uint64_t size; /* the largest document, 64 KiB to 4 MiB (0: 1 MiB): the HTTP server must take it */
    uint32_t days; /* an entry lives after it was last received, 30 to 366 (0: 180) */
    bool history_without_limit;
    uint64_t history_days; /* 0: 365 */
    uint32_t entries; /* an account may have; a 413 beyond, and none is dropped (0: 64) */
    /* How many accounts a game needs to be in a list (0: 5). At 1 or 2 others may
     * guess who plays, and the apps say so to whoever they ask (L-5.10-48).
     * Lowered, those who were told more are not counted until they are asked
     * again (L-5.10-49). */
    uint32_t rankings_accounts;
    uint32_t rankings; /* the lists given, bits of LANTERN_RANKING_* (0: all of them) */
    const lantern_ranked_game* unranked; /* the games left out of them */
    size_t unranked_count;
} lantern_telemetry_settings;
/* Why a server takes no such settings; "" when it does. */
LANTERN_API const char* lantern_telemetry_settings_problem(const lantern_telemetry_settings* settings);
/* Since API 59. What the server asks for (L-5.10-65 to L-5.10-83): `required`,
 * the sections and uses without which no device uses the server, and
 * `proposed`, those an app may show as already chosen, saying that the server
 * proposes them. Both are empty until the owner sets them: every choice is
 * then optional, as before. Each names sections and uses that the settings
 * offer, none is in both, and `required` holds one of VIEW, STATISTICS,
 * MESSAGES and RANKINGS at least (L-5.10-68). An app that does not know the
 * handshake's `asks` cannot pair with a server that requires something: its
 * owner chose so. In European law a box ticked in advance is no consent, nor
 * is one that access depends on: these are the owner's to decide, and to
 * answer for. */
typedef struct lantern_telemetry_asks
{
    size_t struct_size;
    lantern_telemetry_choices required;
    lantern_telemetry_choices proposed;
    /* Unix seconds: the devices paired by then are held to what is required only
     * from then. Give it where a choice becomes required on a server that already
     * has devices (L-5.10-78). */
    bool has_held_from;
    int64_t held_from;
} lantern_telemetry_asks;
/* Why a server with these settings does not ask for this; "" when it does. */
LANTERN_API const char* lantern_telemetry_asks_problem(
    const lantern_telemetry_settings* settings, const lantern_telemetry_asks* asks);
/* What a list is called, one line of 512 bytes at most: `title` in the options'
 * `language`, or, when `texts` holds some, one per language. Frozen. */
typedef struct lantern_ranking_title
{
    lantern_ranking ranking;
    const char* title;
    const lantern_localized_text* texts;
    size_t text_count;
} lantern_ranking_title;

/* Since API 33. What the administrators' messages may hold beyond a text
 * (§ 5.9), each part of which the server's owner turns on or off (L-5.9-24). */
typedef struct lantern_message_parts
{
    size_t struct_size;
    bool quiet; /* the level "quiet" */
    uint32_t displays; /* the ways to be shown: LANTERN_MESSAGE_LIST and the others */
    uint32_t rich; /* the most blocks of a text in blocks, 1 to 64; 0: none */
    uint32_t image; /* the most bytes of an image, 65536 to LANTERN_MESSAGE_IMAGE_MAX; 0: none */
    uint32_t actions; /* the kinds of buttons: LANTERN_MESSAGE_OPEN_TITLE and the others */
    bool views; /* the accounts that agree may say which messages they saw */
} lantern_message_parts;
/* Every part, with 32 blocks and the largest images; `*out` with its struct_size
 * set. */
LANTERN_API void lantern_message_parts_all(lantern_message_parts* out);

/* --------------------- The line for a server's files (§ 25; API 51) */

/* Who asks. Borrowed for the call. */
typedef struct lantern_line_caller
{
    size_t struct_size;
    /* Names its device, and holds no address nor token: it can be kept, and
     * given to lantern_server_turn_came(). */
    lantern_str key;
    /* Whose places are served in turn (L-25.3-3), and its paired device; empty
     * for a caller without a token. */
    lantern_str account;
    lantern_str device_id;
    lantern_str address; /* the caller's network address */
} lantern_line_caller;

/* What it asks for. Borrowed for the call. */
typedef struct lantern_line_file
{
    size_t struct_size;
    const uint8_t* sha256; /* 32 bytes */
    uint64_t size;
    uint64_t length; /* the bytes of it to be sent */
    /* Whether its client can wait. One older than the line takes its place like
     * another, but is never told: its bytes are sent, and holding them back until
     * its turn is the app's, as it reads the file (L-25.1-5). */
    bool can_wait;
} lantern_line_file;

/* Where a device stands (§ 25.2). */
typedef enum lantern_place_state
{
    LANTERN_PLACE_FREE    = 0, /* no place, and a file asked now is sent */
    LANTERN_PLACE_FULL    = 1, /* no place, and a file asked now would wait */
    LANTERN_PLACE_WAITING = 2,
    LANTERN_PLACE_TURN    = 3 /* its turn has come */
} lantern_place_state;

/* What the line says of it. The callbacks are given one that is free and says
 * nothing. Nothing of the others is told but `position` and `wait`. */
typedef struct lantern_line_place
{
    size_t struct_size;
    lantern_place_state state;
    uint64_t position; /* from 1; 0: not said */
    bool has_wait;
    uint64_t wait; /* the seconds it may still wait, an estimate */
    uint32_t retry; /* when to ask again, 1 to 300 seconds (0: 60) */
    uint32_t keep; /* how long a silent device keeps its place, in seconds (0: twice `retry`) */
    bool priority; /* it goes before the others, for a pass */
    bool has_passes;
    uint32_t passes; /* those its account has left */
} lantern_line_place;

/* An app's line for its files: who waits, for how long and who goes first are its
 * own, and the server decides nothing. A device has one place, whatever it opens.
 * An answer that began goes on to its end, which the app knows by the response it
 * frees. The callbacks are called from the threads that handle requests, several
 * at once. One that fails with an `http_status` of 400 or more in `error` gives
 * the answer: that status, its `detail` and its `retry_after`. */
typedef struct lantern_file_line_callbacks
{
    size_t struct_size;
    void* user;
    /* Asked when a device wants the bytes of a file. They are sent now unless
     * `place->state` is WAITING: the device then took a place, and a client that
     * can wait is told it (503 `queued`). The file is sent too when it fails
     * without an `http_status`. Required. */
    lantern_status (*place)(void* user, const lantern_line_caller* caller, const lantern_line_file* file,
        lantern_line_place* place, lantern_error* error);
    /* Where a device stands. It takes no place, and keeps the one it has.
     * Required. */
    lantern_status (*look)(
        void* user, const lantern_line_caller* caller, lantern_line_place* place, lantern_error* error);
    /* Gives its place or its turn back, if it has one. Required. */
    lantern_status (*leave)(void* user, const lantern_line_caller* caller, lantern_error* error);
    /* Has its place go before the others, for one of its account's passes, and
     * none when it does already. LANTERN_ABSENT when it has no place, when its
     * turn has come, or when no pass is left. NULL: there are no passes. */
    lantern_status (*use_pass)(
        void* user, const lantern_line_caller* caller, lantern_line_place* place, lantern_error* error);
    void (*release)(void* user);
} lantern_file_line_callbacks;

typedef struct lantern_file_line lantern_file_line;
LANTERN_API lantern_status lantern_file_line_create(const lantern_file_line_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_file_line** out, lantern_error* error);
LANTERN_API void lantern_file_line_free(lantern_file_line* line);

/* ------------ What a server signs for when it is away (§ 27; API 52) */

/* Where a server keeps what it signed. A permit cannot be called back: the
 * server remembers those that are still good, compares them at each request of
 * the family with what their device may read now, and withdraws what changed,
 * whatever took the right away (L-27.3-1). A server that forgot them would never
 * withdraw any (L-27.3-2): a real one keeps them with a durable store. Two
 * servers do not share one. */
typedef struct lantern_offline_store lantern_offline_store;
/* In memory, behind a mutex: lost with the store. For tests and demos. */
LANTERN_API lantern_status lantern_offline_store_create_memory(
    const lantern_allocator* allocator, lantern_offline_store** out, lantern_error* error);
/* In the blob `name` (NULL: "offline"; 31 bytes at most), read back here, and the
 * list of each permit in a blob of its own. `blobs`, which may be an app's
 * database, is borrowed: it outlives the store. USAGE when it has no `remove`,
 * which forgetting a list needs; STORAGE when what it holds cannot be read, or is
 * not the library's. What a later version wrote is never written over, and the
 * server then signs nothing. */
LANTERN_API lantern_status lantern_offline_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_offline_store** out, lantern_error* error);
LANTERN_API lantern_durable_state lantern_offline_store_state(const lantern_offline_store* store);
LANTERN_API void lantern_offline_store_free(lantern_offline_store* store);

/* What the server's owner chose of the permits. */
typedef struct lantern_offline_settings
{
    size_t struct_size;
    bool off; /* offers the family to nobody */
    /* How many seconds a permit is good, 3600 to 2592000 (0: 604800, 7 days): the
     * longest that a right withdrawn can last at a holder cut off from the
     * server. Say so to an owner where they set it (L-27.7-1). */
    uint32_t lifetime;
    bool peers; /* consoles may give files on a permit too (§ 27.5) */
} lantern_offline_settings;

/* Who asks for a permit. Borrowed for the call. */
typedef struct lantern_offline_query
{
    size_t struct_size;
    lantern_str platform; /* the one the caller named; empty: none */
    lantern_str address; /* the caller's network address */
    lantern_str account;
    lantern_str device_id;
} lantern_offline_query;

/* Adds a mirror; `spki`, 32 bytes, is the SHA-256 of its certificate's key, NULL
 * when a certificate authority vouches for it. Both are copied. */
typedef struct lantern_offline_mirror_sink lantern_offline_mirror_sink;
LANTERN_API lantern_status lantern_offline_mirror_sink_add(
    lantern_offline_mirror_sink* sink, const char* url, const uint8_t* spki);
/* Adds a file by its SHA-256, 32 bytes. */
typedef struct lantern_offline_file_sink lantern_offline_file_sink;
LANTERN_API lantern_status lantern_offline_file_sink_add(
    lantern_offline_file_sink* sink, const uint8_t* sha256);

/* What a server asks of its app for the permits, each optional (NULL). Called
 * from the threads that handle requests, one at a time for `away`: answer from
 * what is already known, and call no function of the server. */
typedef struct lantern_offline_app_callbacks
{
    size_t struct_size;
    void* user;
    /* The mirrors that take permits (§ 27.1), in the order to try them: each
     * checks them with a lantern_offline_holder. The server names 8 at most, and
     * one at a private address to a caller of a private network alone. A failure
     * costs no permit: it goes without any. */
    lantern_status (*mirrors)(void* user, const lantern_offline_query* query,
        lantern_offline_mirror_sink* sink, lantern_error* error);
    /* One that is not named, because its address is not HTTPS or is not one: a
     * mistake in the app's settings, for its log. */
    void (*left_out)(void* user, lantern_str url);
    /* The files that are away for a moment, on a disk that was unplugged, in any
     * order: the library does not list them now, and their permits stay good.
     * When it fails nothing is withdrawn, and an `http_status` of 400 or more in
     * `error` gives the answer, with its `retry_after`; a 500 otherwise. */
    lantern_status (*away)(void* user, lantern_offline_file_sink* sink, lantern_error* error);
    void (*release)(void* user);
} lantern_offline_app_callbacks;

typedef struct lantern_offline_app lantern_offline_app;
LANTERN_API lantern_status lantern_offline_app_create(const lantern_offline_app_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_offline_app** out, lantern_error* error);
LANTERN_API void lantern_offline_app_free(lantern_offline_app* app);

/* ------------------- One account's devices together (§ 28; since API 68) */

/* What a device seals for the others of its account, and what it concludes
 * from what it reads. The server is a letterbox that reads nothing: each
 * device seals its documents with the group key, sends what changed with
 * lantern_client_group_exchange(), and takes the others'.
 *
 *     lantern_group_key_from_save_key(save_key, self, NULL, &key, &error);
 *     seq = lantern_next_group_seq(last, now);
 *     lantern_group_presence(member, 60, NULL, &text, &error);
 *     lantern_group_seal(key, random, device_id, "presence", seq, bytes, size,
 *         NULL, &sealed, &error);
 *     lantern_client_group_exchange(client, self, &document, 1, since, &answer, &error);
 *     // each document of each device but this one:
 *     lantern_group_open_text(key, device_id, name, seq, sealed, NULL, &plain, &error);
 *     // an error: drop it (L-28-18)
 *
 * A process that only exchanges, such as a background one, is given the group
 * key and the key id alone (lantern_group_key_create()), never the save key
 * nor its phrase (L-28-15), and needs nothing else of this header's save
 * keys. Never send the group key anywhere (L-28-14). The library keeps
 * nothing: the highest `seq` taken of each member and name (L-28-22), the
 * device under which a member was first taken (L-28-28) and the largest count
 * of a period (L-28-31) are the app's to keep across restarts. */
#define LANTERN_GROUP_SCHEME "lantern-group-e2e-1"
/* The largest sealed document, and the smallest. */
#define LANTERN_GROUP_SEALED_MAX 16384
#define LANTERN_GROUP_SEALED_MIN 56
/* The most names a device keeps for one homebrew, and the most homebrews (L-28-10). */
#define LANTERN_GROUP_NAMES_MAX 16
#define LANTERN_GROUP_HOMEBREWS_MAX 8
/* Seconds between two exchanges while what is shared is in use, otherwise,
 * and at the least (L-28-35, L-28-36). */
#define LANTERN_GROUP_IN_USE_SECONDS 60
#define LANTERN_GROUP_AT_REST_SECONDS 300
#define LANTERN_GROUP_LEAST_SECONDS 30

/* The key of one homebrew's group, and its key id. A secret; wiped when freed. */
typedef struct lantern_group_key lantern_group_key;
/* What a process that only exchanges is given. `key_id`: 16 lower-case hex
 * digits (lantern_group_key_id_text()). USAGE for a homebrew id or a key id of
 * another form. */
LANTERN_API lantern_status lantern_group_key_create(const char* homebrew, const uint8_t key[32],
    const char* key_id, const lantern_allocator* allocator, lantern_group_key** out, lantern_error* error);
/* The group key of a homebrew, made from the save key of § 9.4. */
LANTERN_API lantern_status lantern_group_key_from_save_key(const lantern_save_key* save_key,
    const char* homebrew, const lantern_allocator* allocator, lantern_group_key** out, lantern_error* error);
LANTERN_API void lantern_group_key_free(lantern_group_key* key);
/* The 32 bytes a process that only exchanges keeps (never sent anywhere). */
LANTERN_API void lantern_group_key_bytes(const lantern_group_key* key, uint8_t out[32]);
LANTERN_API void lantern_group_key_id_text(const lantern_group_key* key, char out[17]);
/* Borrowed from the key. */
LANTERN_API lantern_str lantern_group_key_homebrew(const lantern_group_key* key);
/* The key id of a sealed document, in clear (L-28-19). INTEGRITY for anything else. */
LANTERN_API lantern_status lantern_group_sealed_key_id(
    const uint8_t* sealed, size_t size, char out[17], lantern_error* error);
/* Whether `name` names a document of a group: [a-z][a-z0-9_]{0,31}. */
LANTERN_API bool lantern_is_group_name(const char* name);

/* Seals `size` bytes as this device's document `name` of turn `seq`, with a
 * new nonce from `random` each time (L-28-16); `*out` holds the sealed bytes.
 * USAGE for a name or a turn out of bounds, LIMIT above
 * LANTERN_GROUP_SEALED_MAX bytes once sealed. */
LANTERN_API lantern_status lantern_group_seal(const lantern_group_key* key, lantern_random* random,
    const char* device_id, const char* name, uint64_t seq, const uint8_t* plaintext, size_t size,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* The same with the nonce given: the test vectors' way. */
LANTERN_API lantern_status lantern_group_seal_with(const lantern_group_key* key, const uint8_t wrap_nonce[24],
    const char* device_id, const char* name, uint64_t seq, const uint8_t* plaintext, size_t size,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* Its plaintext. INTEGRITY for another key, another device, name, homebrew or
 * turn, or a changed byte: take nothing of it (L-28-18). */
LANTERN_API lantern_status lantern_group_open(const lantern_group_key* key, const char* device_id,
    const char* name, uint64_t seq, const uint8_t* sealed, size_t size, const lantern_allocator* allocator,
    lantern_string** out, lantern_error* error);
/* The same of the Base64 that an answer gives. */
LANTERN_API lantern_status lantern_group_open_text(const lantern_group_key* key, const char* device_id,
    const char* name, uint64_t seq, const char* sealed, const lantern_allocator* allocator,
    lantern_string** out, lantern_error* error);

/* The plaintext of the document `presence`, sent anew at each exchange
 * (L-28-23): JSON into `*out`. USAGE unless `member` is 1 to 32 of
 * [0-9a-z_-] and `every` 30 to 900. */
LANTERN_API lantern_status lantern_group_presence(const char* member, uint32_t every,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* The plaintext of any other document: `doc` is a JSON object that carries its
 * own `schema`, or NULL once the app withdraws it. Put no password, PIN, token
 * or key in it (L-28-17). */
LANTERN_API lantern_status lantern_group_document(const char* member, const char* doc,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* What an open document says. LANTERN_ABSENT and *out NULL, without an error,
 * for a newer schema or another form (L-28-20). Read the `schema` of its `doc`
 * the same way: it is the app's. */
typedef struct lantern_group_plaintext lantern_group_plaintext;
LANTERN_API lantern_status lantern_read_group_plaintext(const char* name, const uint8_t* plaintext,
    size_t size, const lantern_allocator* allocator, lantern_group_plaintext** out, lantern_error* error);
/* Texts borrowed from it. */
LANTERN_API lantern_str lantern_group_plaintext_member(const lantern_group_plaintext* plaintext);
/* Of the document `presence` alone: the seconds to the member's next exchange. */
LANTERN_API bool lantern_group_plaintext_every(const lantern_group_plaintext* plaintext, uint32_t* out);
/* The app's document, in JSON; empty once withdrawn, and for `presence`. */
LANTERN_API lantern_str lantern_group_plaintext_doc(const lantern_group_plaintext* plaintext);
LANTERN_API void lantern_group_plaintext_free(lantern_group_plaintext* plaintext);

/* The `seq` to send for a name (L-28-21): above `last`, the highest sent (or
 * the one the server says it keeps, when higher; 0: none), and no less than
 * the clock's Unix time `now`. */
LANTERN_API uint64_t lantern_next_group_seq(uint64_t last, int64_t now);
/* Whether a document of turn `seq` is taken, `highest` being the highest taken
 * for its member and name, 0 for none (L-28-22). */
LANTERN_API bool lantern_group_takes(uint64_t highest, uint64_t seq);
/* Whether a member is away (L-28-24). `quiet`: the seconds, by this device's
 * own clock, since its `presence` last took a higher `seq` than an earlier
 * exchange gave since this process started; NULL when it never did. */
LANTERN_API bool lantern_group_member_away(uint32_t every, const uint64_t* quiet);

/* A name and a turn: what was sent, or what an answer lists of this device. */
typedef struct lantern_group_turn
{
    const char* name;
    uint64_t seq;
} lantern_group_turn;
/* The names to send again, with a higher `seq`: those `listed` has not at the
 * `seq` last sent (L-28-40). `names` (of `capacity`) are borrowed from `sent`;
 * `*count` is set to how many there are, USAGE when `capacity` is too small. */
LANTERN_API lantern_status lantern_group_to_resend(const lantern_group_turn* sent, size_t sent_count,
    const lantern_group_turn* listed, size_t listed_count, lantern_str* names, size_t capacity, size_t* count,
    lantern_error* error);

/* What an exchange's answer is to a client (L-28-33, L-28-34). Once withdrawn,
 * stop applying what came by this channel alone, and say so. */
typedef int32_t lantern_group_answer;
enum
{
    LANTERN_GROUP_ANSWER_OK          = 0,
    LANTERN_GROUP_ANSWER_UNREACHABLE = 1,
    LANTERN_GROUP_ANSWER_WITHDRAWN   = 2
};
/* `status`: the HTTP status, 0 when the server was not reached; `code`: the
 * problem's, NULL for none; `took_part`: whether this device kept something
 * there before; `offered`: `features.groups` of a handshake taken with that
 * token, NULL when none was. */
LANTERN_API lantern_group_answer lantern_read_group_answer(
    uint16_t status, const char* code, bool took_part, const uint64_t* offered);
/* The same from the error of lantern_client_group_exchange(). */
LANTERN_API lantern_group_answer lantern_group_answer_of(
    const lantern_error* failure, bool took_part, const uint64_t* offered);

/* What to do with a member's document (L-28-26 to L-28-28). */
typedef int32_t lantern_group_member;
enum
{
    LANTERN_GROUP_MEMBER_TAKE    = 0,
    LANTERN_GROUP_MEMBER_ASK     = 1, /* ask its user to confirm it, and apply nothing */
    LANTERN_GROUP_MEMBER_CHANGED = 2, /* its device changed: take nothing until confirmed again */
    LANTERN_GROUP_MEMBER_IGNORE  = 3 /* this device's own member */
};
/* A confirmed member, and the `device_id` it was first taken under. */
typedef struct lantern_group_binding
{
    const char* member;
    const char* device_id;
} lantern_group_binding;
LANTERN_API lantern_group_member lantern_judge_group_member(const char* const* confirmed,
    size_t confirmed_count, const lantern_group_binding* devices, size_t device_count, const char* own,
    const char* member, const char* device_id);
/* A count that only grows within a period, such as the minutes played in a
 * day: the largest of `taken` and of those told, never their sum (L-28-30,
 * L-28-31). NULL entries say nothing; false when nothing does. */
LANTERN_API bool lantern_group_day_count(
    const uint64_t* taken, const uint64_t* const* told, size_t told_count, uint64_t* out);

/* A sealed document as it is sent (lantern_group_seal()'s bytes). */
typedef struct lantern_sealed_group_document
{
    const char* name;
    uint64_t seq;
    const uint8_t* sealed;
    size_t size;
} lantern_sealed_group_document;
/* POST <base>/v1/groups/{homebrew} (scope `groups`): sends what changed, 16
 * documents at most, and gives what the account's devices keep; `since` (NULL
 * or "": everything) is an earlier answer's. Only what is sealed is sent:
 * anything else is a USAGE error (L-28-9). `documents` may be NULL when there
 * are none. Freed with lantern_group_exchange_free(). */
LANTERN_API lantern_status lantern_client_group_exchange(lantern_client* client, const char* homebrew,
    const lantern_sealed_group_document* documents, size_t count, const char* since,
    lantern_group_exchange** out, lantern_error* error);
/* Erases what this device keeps in the group, as when its user turns the
 * service off (L-28-38). */
LANTERN_API lantern_status lantern_client_group_leave(
    lantern_client* client, const char* homebrew, lantern_error* error);
/* Erases what every device of the account keeps in the group. */
LANTERN_API lantern_status lantern_client_group_erase(
    lantern_client* client, const char* homebrew, lantern_error* error);
/* Whether the server takes a device that keeps nothing in a group yet (L-28-5). */
LANTERN_API bool lantern_client_groups_open(const lantern_client* client);

/* What a server keeps of its accounts' groups: each device's last sealed
 * document by name, as sent, which it cannot read. The library's own stores,
 * in memory or over the app's blobs, or the app's callbacks. */

/* A kept document: `sealed` its Base64, `change` the store's count when it
 * was kept, which an answer's `since` is compared with. */
typedef struct lantern_stored_group_document
{
    size_t struct_size;
    const char* user;
    const char* homebrew;
    const char* device; /* its `device_id` */
    const char* name;
    uint64_t seq;
    const char* sealed;
    uint64_t change;
} lantern_stored_group_document;

/* What `documents` and `users` put their answers into: each is copied at once. */
typedef struct lantern_group_sink lantern_group_sink;
LANTERN_API lantern_status lantern_group_sink_add(
    lantern_group_sink* sink, const lantern_stored_group_document* document);
LANTERN_API lantern_status lantern_group_sink_add_user(lantern_group_sink* sink, const char* user);

/* Called from several threads; the server makes its checks and the change
 * they lead to one step. A status other than LANTERN_OK makes the request a
 * 500. All are required. */
typedef struct lantern_group_callbacks
{
    size_t struct_size;
    void* user;
    /* What an account's devices keep, every homebrew. */
    lantern_status (*documents)(
        void* user, lantern_str account, lantern_group_sink* sink, lantern_error* error);
    /* Keeps each, all or none, in place of the one of its account, homebrew,
     * device and name, with the next `change`, set by the store. */
    lantern_status (*keep)(
        void* user, const lantern_stored_group_document* documents, size_t count, lantern_error* error);
    /* The `change` of the last document kept, never one given before; 0 at first. */
    lantern_status (*change)(void* user, uint64_t* change, lantern_error* error);
    /* Notes when a device last passed, Unix seconds to the minute. */
    lantern_status (*saw)(void* user, lantern_str device, int64_t at, lantern_error* error);
    /* Sets `*known` and `*at` when it was noted. */
    lantern_status (*seen)(void* user, lantern_str device, bool* known, int64_t* at, lantern_error* error);
    /* The accounts whose devices keep something, each once. */
    lantern_status (*users)(void* user, lantern_group_sink* sink, lantern_error* error);
    /* Erases documents: of `account`, of one homebrew or of all (empty), of one
     * device or of all (empty). With `account` empty, `device` is not: all that
     * device keeps, whosever it is. */
    lantern_status (*erase)(
        void* user, lantern_str account, lantern_str homebrew, lantern_str device, lantern_error* error);
    /* Erases everything: the server's owner turned the family off (L-28-12). */
    lantern_status (*clear)(void* user, lantern_error* error);
    /* Called once the store is gone; may be NULL. */
    void (*release)(void* user);
} lantern_group_callbacks;

typedef struct lantern_group_store lantern_group_store;
LANTERN_API lantern_status lantern_group_store_create(const lantern_group_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_group_store** out, lantern_error* error);
/* Gone with the process: the devices then send again (L-28-40). */
LANTERN_API lantern_status lantern_group_store_create_memory(
    const lantern_allocator* allocator, lantern_group_store** out, lantern_error* error);
/* Kept in the app's blobs under `name` (NULL: "groups"). */
LANTERN_API lantern_status lantern_group_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_group_store** out, lantern_error* error);
LANTERN_API lantern_durable_state lantern_group_store_state(const lantern_group_store* store);
LANTERN_API void lantern_group_store_free(lantern_group_store* store);

/* What a server is: zero (or NULL) members keep the defaults. */
/* Since API 66. The level of a service that may be required (§ 5.12). Disabled
 * is the family at 0. */
typedef int32_t lantern_service_level;
enum
{
    LANTERN_SERVICE_LEVEL_OPTIONAL = 0, /* said nowhere */
    LANTERN_SERVICE_LEVEL_PROPOSED = 1, /* an app may show it as chosen */
    LANTERN_SERVICE_LEVEL_REQUIRED = 2 /* a device that offers it does not pair without it */
};

typedef struct lantern_server_options
{
    size_t struct_size;
    /* The server's UUID, which never changes: lower case, version 4 or 7 (§ 4.2). */
    const char* uid;
    /* What clients show: 1 to 512 bytes. */
    const char* name;
    /* The routes' prefix: a path. "/api/lantern". */
    const char* base;
    /* The scheme a request came by when its own says none: "https" (the
     * default) or "http". */
    const char* scheme;
    /* The origins whose pages may read this server (§ 2.5): "https://app.example.org",
     * or "*" for every one; none by default. */
    const char* const* cors_origins;
    size_t cors_origin_count;
    /* Strict-Transport-Security (§ 2) goes on every answer that came over
     * HTTPS; `hsts` sends it too when TLS ends before the server (a proxy).
     * `hsts_max_age` in seconds, 15552000 (six months) or more; 0: a year. */
    bool hsts;
    uint32_t hsts_max_age;
    /* JSON answers of `compression_min` bytes or more (0: 256) go out coded
     * to a client whose Accept-Encoding allows it (§ 2.1): br, zstd or gzip,
     * the one the client weighs highest (a tie: br, then zstd, then gzip).
     * br and zstd are there when the library was built with libbrotli and
     * libzstd, gzip always; the ETag carries the coding (`"…-gzip"`), and
     * a body that does not shrink goes out plain. `no_compression`
     * turns all of it off. */
    bool no_compression;
    uint32_t compression_min;
    /* The largest page, 1 to 1000 (0: 500), and the default one (0: 100). */
    uint32_t page_limit;
    uint32_t default_page_size;
    /* How long a cursor lives, in seconds (0: an hour); then 410. */
    uint32_t cursor_lifetime;
    /* The handshake's `software` and `motd` (whose language is `language`). */
    const char* software_name;
    const char* software_version;
    const char* motd;
    /* Since API 10. Tokens, pairing and signatures (§ 5): the store of the
     * accounts, the devices and the pairings. NULL: the server is anonymous,
     * takes no token and offers neither `pairing` nor `signatures`. Borrowed:
     * it outlives the server. */
    lantern_account_store* accounts;
    /* A server that is private answers a call without a token with 401 on the
     * routes that need one; the handshake and pairing stay open (§ 4.2).
     * Public: an anonymous caller reads the library. Needs `accounts`. */
    bool require_auth;
    /* Issue and take only tokens bound to a device key (§ 5.4): a pairing
     * without a key is a 400 `key_required`, a token without one a 401
     * `signature_required`. Needs `accounts`. */
    bool bound_only;
    /* The administration API (§ 5.7) and the invitations (§ 5.5) are offered
     * when the store administers; `no_admin` leaves them out. */
    bool no_admin;
    /* How many seconds a signature's `created` may differ from the clock
     * (`auth.skew`), 60 to 900 (0: 60). A nonce is kept twice as long. */
    uint32_t skew;
    /* The most nonces kept at once, then a signed request is a 429 until the
     * oldest expire (0: 200000). A device key holds a tenth of it at most, and
     * a network (an IPv4 address, an IPv6 /64) a quarter. */
    uint32_t nonce_limit;
    /* The approval page (§ 5.2, § 5.3): a path of this server, which shows the
     * code and the short fingerprint of `spki` and approves nothing, or an
     * absolute URL of the app's own page. NULL: "/pair". */
    const char* verify;
    /* The SHA-256 of the server's TLS key, its DER SubjectPublicKeyInfo
     * (§ 5.3): the approval page shows its short form. NULL: none (plain HTTP
     * on loopback, or a CA vouches for it); else 32 bytes. */
    const uint8_t* spki;
    /* Seconds a new token lives (0: until it is revoked). */
    uint32_t token_lifetime;
    /* A pairing's code: seconds between two polls (1 to 60; 0: 5), seconds it
     * lives (1 to 600; 0: 600). */
    uint32_t pairing_interval;
    uint32_t pairing_expires;
    /* Pairing requests per address in a window of seconds, then 429
     * (L-5.2-8; 0: 30 in 60), and wrong invitation codes per address in a
     * window, then 429 (0: 10 in 600). */
    uint32_t pairing_requests;
    uint32_t pairing_window;
    uint32_t invitation_attempts;
    uint32_t invitation_window;
    /* Since API 15. Requests for games (§ 11), for the accounts with the scope
     * `requests`: where they are kept. NULL: the server offers no `requests`;
     * it also needs `accounts`. With them, an administrator reads and decides
     * every account's requests (§ 5.7), and deleting an account erases its
     * own. Borrowed: it outlives the server. */
    lantern_request_store* requests;
    /* Mark `done` by itself the open requests whose title has an app in the
     * library, at the first request after the server is made and after each
     * change of the library it learns of; `no_settle_requests`: only
     * lantern_server_settle_requests() does. */
    bool no_settle_requests;
    /* Since API 16. Save backups (§ 9), for the accounts with the scope
     * `saves`: where they are kept. NULL: the server offers no `saves`; it
     * also needs `accounts`. Borrowed: it outlives the server. */
    lantern_save_store* saves;
    /* The limits of the saves (handshake `limits`); 0 keeps the default: the
     * largest save sent in one request (8 MiB), the largest save at all
     * (1 GiB), an upload's chunk size (1 MiB), the backups kept per title,
     * platform and account (10, the oldest beyond are dropped) and the hours
     * an upload may take before it is gone (24). */
    uint64_t save_body;
    uint64_t save_size;
    uint64_t save_chunk;
    uint32_t saves_kept;
    uint32_t upload_hours;
    /* Keep no backup encrypted on the device (§ 9.4, `encrypted_saves`): a
     * backup sent with an `encryption` is a 400 (L-9.4-5). */
    bool no_encrypted_saves;
    /* Since API 17. Differential updates (§ 22): the route
     * <base>/v1/chunks/sha256/<hex>, for the scope `library`, and
     * `features.deltas` in the handshake. The library gives its files their
     * `chunks` and its `chunk_index` callback their indexes; without the
     * option, a file that carries `chunks` names an index that is a 404. */
    bool deltas;
    /* Peers (§ 19.3): the seed of the server's grant key, 32 bytes of an
     * Ed25519 key (NULL: no `peers`). Keep it, for grants alone: peers learn
     * the public key from the handshake. `grant_lifetime`: the seconds a
     * grant lives, 1 to 900 (0: 600). */
    const uint8_t* grant_seed;
    uint32_t grant_lifetime;
    /* Since API 18. Events (§ 18): the stream at <base>/v1/events and the long
     * poll of `changes?since=&wait=`, for a caller with a scope that reads one
     * kind of them; the handshake's `features.events` and `limits`. The app's
     * HTTP server steps the streams and holds the long polls (see
     * lantern_server_response_hold() and lantern_server_response_step()).
     * Streams and held requests use the library and the account store while
     * they last: drop them before either. The journal is kept in memory (an
     * event id of a previous run is a 410), and in `event_log` when given. */
    bool events;
    /* The most seconds between two lines of a stream, 5 to 60 (0: 15). */
    uint32_t heartbeat;
    /* The streams a token may hold at once (an anonymous caller: an address),
     * 1 or more (0: 2). */
    uint32_t event_streams;
    /* The longest wait of a long poll, in seconds, 30 to 300 (0: 60). */
    uint32_t wait_limit;
    /* The events kept for resuming, 1 to 1000000 (0: 10000); an id older than
     * the last of them is a 410. */
    uint32_t events_kept;
    /* How long a stream lives before the server ends it (the client resumes
     * with the last id it read), in seconds, 60 or more (0: 3600). */
    uint32_t stream_lifetime;
    /* Since API 19. Sync (§ 20), for the accounts with the scopes `sync.read`
     * and `sync.write`: where it is kept. NULL: the server offers no `sync`;
     * it also needs `accounts`. Deleting an account erases its sync data, and
     * a change tells the account's devices with the event `sync` when
     * `events` is on. Borrowed: it outlives the server. */
    lantern_sync_store* sync;
    /* Since API 27. What the server says of itself (§ 4.2); NULL: nothing. */
    const lantern_server_about* about;
    /* Since API 27. The message of the day in several languages, instead of
     * `motd`: the caller gets the best for its Accept-Language. */
    const lantern_localized_text* motds;
    size_t motd_count;
    /* Since API 27. The language of `motd` and of `about->text`; NULL: "en". */
    const char* language;
    /* Since API 27. What the accounts' devices did (§ 5.8), for each account to
     * read and erase: where it is kept (NULL: nothing is noted), and for how
     * many days, 1 to 90 (0: 30). It needs `accounts`. Borrowed: it outlives
     * the server. */
    lantern_activity_store* activity;
    uint32_t activity_days;
    /* Since API 27. Messages between an account and the administrators (§ 5.9),
     * for the accounts with the scope `messages`: where they are kept (NULL:
     * the server offers none). It needs `accounts`. Borrowed: it outlives the
     * server. */
    lantern_message_store* messages;
    uint32_t message_size; /* bytes of a body, 512 to 4096 (0: 2048) */
    /* What one account may write, all its devices together (0: 10 and 100). */
    uint32_t messages_per_minute;
    uint32_t messages_per_day;
    uint32_t messages_kept; /* per conversation, and as many announcements (0: 500) */
    uint32_t message_days; /* 1 to 365 (0: 90) */
    /* Since API 32. The apps' own backups (§ 9.5), for the accounts with the
     * scope `app_backups`: where they are kept (NULL: the server offers none),
     * and whether it offers them, which its owner alone decides: OFF until they
     * say so; lantern_server_set_app_backups_mode() changes it while the server
     * runs. Whatever the mode, an account deleted takes its backups along. It
     * needs `accounts`. Borrowed: it outlives the server. */
    lantern_app_backup_store* app_backups;
    lantern_app_backups_mode app_backups_mode;
    /* The backups kept per homebrew, platform and device, the oldest beyond
     * being dropped (0: 10). */
    uint32_t app_backups_kept;
    /* The largest backup, 1 to 64 MiB (0: 8 MiB): the HTTP server must take a
     * body of that size. And the bytes one account keeps in all, that size at
     * least (0: 256 MiB): beyond, a 413, and nothing is dropped to make room. */
    uint64_t app_backup_size;
    uint64_t app_backups_total;
    /* Since API 33. What the administrators' messages may hold beyond a text;
     * NULL: nothing. It needs `messages`, a store that keeps them;
     * lantern_server_set_message_parts() changes it while the server runs.
     * Without `views`, those the store has are erased (L-5.9-58). */
    const lantern_message_parts* message_parts;
    /* Since API 35. The telemetry of the accounts' consoles, once their user
     * agreed to it (§ 5.10), for the scope `account`: where it is kept (NULL:
     * the server offers none), and what its owner decides (NULL: off, and what is
     * kept is still listed, given and erased by its user, L-5.10-5), copied;
     * lantern_server_set_telemetry_settings() changes it while the server runs.
     * It needs `accounts`. Borrowed: it outlives the server. */
    lantern_telemetry_store* telemetry;
    const lantern_telemetry_settings* telemetry_settings;
    /* What the lists of games are called: "Most played", "Rising", "Most
     * installed" and "Most downloaded" otherwise. Copied. */
    const lantern_ranking_title* ranking_titles;
    size_t ranking_title_count;
    /* Since API 36. What the cursors, the `since` tokens and the event ids are
     * sealed with, 32 bytes, copied (NULL: drawn from `random`, and all of them
     * die with the server). A secret: lantern_durable_secret() keeps one. */
    const uint8_t* secret;
    /* Since API 36. Where the journal of the events is kept, for a client to
     * resume after a restart with an id of the run before; it needs `events`,
     * and the same `secret` at each start. NULL: in memory alone. Borrowed: it
     * outlives the server. */
    lantern_event_log* event_log;
    /* Since API 50. Told of a maintenance of the server (§ 4.4,
     * lantern_server_plan_maintenance()) that is planned, changed, begun, ended
     * or called off, before any answer says so: whether it is under way, and over
     * how many seconds the consoles come back. NULL: the streams of events alone
     * are told. From any thread that asks the server something, one at a time; it
     * must call no function of this server but lantern_server_event_mark(). */
    void (*maintenance_told)(void* user, bool active, uint32_t spread);
    void* maintenance_user;
    /* Since API 51. The line for the files of the apps and of the homebrews
     * (§ 25), which offers the family `queue`. NULL: none.
     * lantern_server_set_line() changes it while the server runs. Borrowed: it
     * outlives the server. */
    lantern_file_line* line;
    /* Since API 52. The permits of a device whose token is bound to a key (§ 27),
     * which offers the family `offline`: where they are kept, what the owner
     * chose (NULL: the defaults; copied) and what the app adds (NULL: nothing).
     * `offline` needs `accounts` and `grant_seed`, which signs, and both others
     * need `offline`. lantern_server_set_offline_settings() changes the settings
     * while the server runs. The store and the app are borrowed: they outlive the
     * server. */
    lantern_offline_store* offline;
    const lantern_offline_settings* offline_settings;
    lantern_offline_app* offline_app;
    /* Since API 59. What the server requires or proposes of telemetry (NULL:
     * nothing; copied), among what `telemetry_settings` offers.
     * lantern_server_set_telemetry_asks() changes it while the server runs. */
    const lantern_telemetry_asks* telemetry_asks;
    /* Since API 62. How it asks what an app's backup holds (§ 9.5); NONE takes
     * none of it, and erases what the store kept when the server is made.
     * Anything else needs `app_backups`, a store that can forget them.
     * lantern_server_set_app_backup_parts() changes it while the server runs. */
    lantern_app_backup_parts app_backup_parts;
    /* Since API 63. The bytes an account's save backups take in all
     * (`limits.saves_total_size`, § 9.6); 0 keeps the default, 2 GiB; a value
     * below the largest save counts as it. Beyond: a 413, nothing dropped. */
    uint64_t saves_total_size;
    /* Since API 66. True: closed to new saves (§ 9.1): those kept are listed, given
     * and erased, the handshake says `limits.saves_new`, and a new one is a 403
     * `forbidden`. lantern_server_set_saves_new() changes it while the server runs. */
    bool saves_closed;
    /* Since API 66. What the server proposes or requires of an app's backups and of
     * saves (§ 5.12): said in `asks.services` while offered and taking new ones, and
     * a required one is agreed to at pairing. No paired device is held for it. A
     * level other than OPTIONAL needs the service's store.
     * lantern_server_set_service_levels() changes them while the server runs. */
    lantern_service_level app_backups_level;
    lantern_service_level saves_level;
    /* Since API 68. One account's devices together (§ 28): the store, borrowed;
     * needs `accounts`. Offered to a device with the scope `groups` where
     * encrypted saves are. */
    lantern_group_store* groups;
    /* The owner turned it off: everything kept is erased (L-28-12). */
    bool groups_off;
    /* Closed to devices that keep nothing yet: `limits.groups_new`, and a 403
     * on their first document (L-28-5). */
    bool groups_closed;
    /* The level of the service `groups`: OPTIONAL or PROPOSED, never REQUIRED. */
    lantern_service_level groups_level;
} lantern_server_options;

typedef struct lantern_server lantern_server;
/* `library`, `random` (which draws the cursors' secret when none is given) and `clock` are
 * borrowed: they outlive the server. A library serves one server. */
LANTERN_API lantern_status lantern_server_create(const lantern_server_options* options,
    lantern_library* library, lantern_random* random, lantern_clock* clock,
    const lantern_allocator* allocator, lantern_server** out, lantern_error* error);
LANTERN_API void lantern_server_free(lantern_server* server);
/* The routes' prefix, without a trailing "/". Borrowed. */
LANTERN_API lantern_str lantern_server_base(const lantern_server* server);
/* Since API 15. Marks `done` the open requests (§ 11) whose title has an app
 * in the library, and says how many (`*settled` may be NULL). USAGE without
 * `requests`. */
LANTERN_API lantern_status lantern_server_settle_requests(
    const lantern_server* server, size_t* settled, lantern_error* error);

/* A request, as the HTTP server parsed it: borrowed for the call. */
typedef struct lantern_server_request
{
    size_t struct_size;
    lantern_str method; /* upper case: "GET" */
    /* The request target as sent, the path and the query, percent-encoded
     * ("/api/lantern/v1/apps?platform=switch"): the server decodes it, and
     * answers 400 for one that is not a path or has a bad escape. */
    lantern_str target;
    const lantern_header* headers;
    size_t header_count;
    const uint8_t* body; /* only the routes that take one read it */
    size_t body_size;
    lantern_str scheme; /* "https" or "http", the one the request came by; empty: the options' */
    lantern_str remote; /* the caller's address, as text */
    /* Since API 18. A request the server held (lantern_server_response_hold())
     * and that is handed to it again, unchanged: `resumed` is true and
     * `waited_ms` the milliseconds it was held so far. Never set for a new
     * request. */
    bool resumed;
    uint64_t waited_ms;
} lantern_server_request;

typedef struct lantern_server_response lantern_server_response;
/* The answer to `request`, never an error but for a misuse (USAGE): a
 * failure of the library is a 500 `internal` (§ 12). Safe to call from
 * several threads when the library's callbacks are. */
LANTERN_API lantern_status lantern_server_handle(const lantern_server* server,
    const lantern_server_request* request, lantern_server_response** out, lantern_error* error);
LANTERN_API void lantern_server_response_free(lantern_server_response* response);
LANTERN_API uint16_t lantern_server_response_status(const lantern_server_response* response);
/* The headers, in the order they were set. `Content-Length` is always among
 * them (HEAD's and 304's included, whose body is empty); `Date` and the
 * connection's own headers are the HTTP server's. Borrowed. */
LANTERN_API size_t lantern_server_response_header_count(const lantern_server_response* response);
LANTERN_API lantern_header lantern_server_response_header(
    const lantern_server_response* response, size_t index);
/* The body held in memory (a JSON document, an error); empty for a file's
 * answer. Borrowed. */
LANTERN_API lantern_str lantern_server_response_body(const lantern_server_response* response);
/* A file's answer (a package, whole or a range): the bytes to send after the
 * head, `*length` of them. False when the answer has no file. */
LANTERN_API bool lantern_server_response_file(const lantern_server_response* response, uint64_t* length);
/* The file's bytes from `position` (0 to length - 1) on: calls the library's
 * reader, `*read` the bytes put in `out` (up to `size` and to the file's end;
 * 0 at its end). A reader's failure is its status (STORAGE by default). */
LANTERN_API lantern_status lantern_server_response_read_file(lantern_server_response* response,
    uint64_t position, uint8_t* out, size_t size, size_t* read, lantern_error* error);
/* Since API 50, down to lantern_server_check_open(). A maintenance as the
 * server's owner plans it (§ 4.4). LANTERN_INIT() gives one that starts now, for
 * a day at most, with the events open. Copied by the call it is given to. */
typedef struct lantern_planned_maintenance
{
    size_t struct_size;
    int64_t start; /* when it begins, in Unix seconds (0: now) */
    /* When the server expects to be back, in Unix seconds; 0 when nobody knows:
     * it then ends `longest` after its start. */
    int64_t end;
    /* A few words for the server's people, 512 bytes at most, in the options'
     * `language`; or, when `texts` holds some, one per language. */
    const char* text;
    const lantern_localized_text* texts;
    size_t text_count;
    /* The families that go on, words of the handshake's `features` ("peers"
     * leaves the grants, and so the mirrors). NULL: "events"; not NULL with a
     * count of 0: none. */
    const char* const* open;
    size_t open_count;
    /* How long after the start the files begun before it still go on, in seconds
     * (0: 900); `no_grace`: not at all. */
    uint32_t grace;
    bool no_grace;
    /* The time over which the consoles come back, 60 to 3600 seconds (0: 60): a
     * minute suits a few consoles, 15 minutes a thousand. */
    uint32_t spread;
    /* How long it lasts without an `end`, in seconds (0: a day). */
    uint32_t longest;
    /* True: it closes to the scope `admin` too. By default everything goes on for
     * it, so that the owner looks before the others come back. */
    bool closed_to_admin;
    /* True: the accounts cannot be read (they are being restored). A token is
     * then answered 503, never 401, on the handshake too, and nobody is known to
     * be an administrator (L-4.4-5). */
    bool accounts_unread;
} lantern_planned_maintenance;
/* Plans a maintenance, or changes the one there is. The handshake says it; while
 * it lasts, the routes of the families it closes answer 503 `maintenance` with
 * when to come back, and the files begun before go on for a while. `*start` (may
 * be NULL) gets when it begins: keep it with the plan, and plan it again when the
 * server starts, for a restart neither to end a maintenance nor to make it longer
 * (L-4.4-11). Each process of a server has its own: plan it in every one, with
 * the same `start`. USAGE, and nothing changes, for what § 4.4 does not allow. */
LANTERN_API lantern_status lantern_server_plan_maintenance(const lantern_server* server,
    const lantern_planned_maintenance* plan, int64_t* start, lantern_error* error);
/* Says that it is over, or called off. One ends by itself too. */
LANTERN_API void lantern_server_stop_maintenance(const lantern_server* server);
/* Whether a maintenance is planned or under way; `*active` says which, `*start`
 * when it begins and `*end` when the server expects to be back (0: nobody
 * knows). Each may be NULL. False without one, or once it is over. */
LANTERN_API bool lantern_server_planned_maintenance(
    const lantern_server* server, bool* active, int64_t* start, int64_t* end);
/* Tells the streams and `maintenance_told` what began or ended since. The server
 * does it at each request, at each step of a stream and while a long poll waits;
 * it has no timer: an app whose `maintenance_told` must hear of the time with
 * nobody there calls this from one of its own. */
LANTERN_API void lantern_server_follow_maintenance(const lantern_server* server);
/* For the routes an app adds beside the server's: whether a maintenance closes
 * `family` (a word of the handshake's `features`) to who sent `request`. `*out`
 * is NULL when the route may answer, or else the answer to send in its place: the
 * 503, or the 401 of a token the server does not know. Ask it once the caller was
 * checked. `file` (empty: none) names a file about to be sent, and `length` how
 * many bytes of it: one begun before the maintenance goes on for a while. */
LANTERN_API lantern_status lantern_server_check_open(const lantern_server* server,
    const lantern_server_request* request, lantern_str family, lantern_str file, uint64_t length,
    lantern_server_response** out, lantern_error* error);
/* Since API 51. The line for the files (§ 25), from the next request on; NULL:
 * none. Borrowed: the line before outlives the requests that began with it. */
LANTERN_API void lantern_server_set_line(const lantern_server* server, lantern_file_line* line);
/* Since API 51. Says that its turn has come to the device the line knows as `key`
 * (lantern_line_caller): the event `turn`, to it alone, when the server has
 * events. `hold` is how long the turn waits for it, 10 to 600 seconds
 * (LANTERN_ERROR_USAGE otherwise). The line's callbacks may call it. */
LANTERN_API lantern_status lantern_server_turn_came(
    const lantern_server* server, lantern_str key, uint32_t hold, lantern_error* error);
/* Since API 52. What the server's owner says of the permits (§ 27), from the next
 * request on. A shorter lifetime ends no permit already given. USAGE for a
 * lifetime out of bounds, or without `offline`. The first gives them as they are
 * now, `off` for a server that signs none. */
LANTERN_API void lantern_server_offline_settings(const lantern_server* server, lantern_offline_settings* out);
LANTERN_API lantern_status lantern_server_set_offline_settings(
    const lantern_server* server, const lantern_offline_settings* settings, lantern_error* error);
/* Since API 18. Events (§ 18), for a server made with the option `events`.
 * The server stops on purpose (L-18.2-2): every stream gives `shutdown` and
 * ends, and the held long polls answer at once; later streams begin with
 * `shutdown`. Call it before closing the connections. */
LANTERN_API void lantern_server_shutdown(const lantern_server* server);
/* The library changed, for a library whose app does not give its callback
 * `observe`: the event `library` goes to the callers who may see a change.
 * Nothing without `events`. Same rules as lantern_library_observer_changed(). */
LANTERN_API void lantern_server_library_changed(
    const lantern_server* server, const lantern_library_change* changes, size_t count);
/* A number that changes whenever an event is recorded, a device is revoked, an
 * account is changed or deleted, or the server shuts down: a held request waits
 * until it is not the response's mark any more. */
LANTERN_API uint64_t lantern_server_event_mark(const lantern_server* server);
/* A long poll with nothing to say yet is not an answer (§ 18.3): hold the
 * request until lantern_server_event_mark() is not `*mark` any more, or `*ms`
 * milliseconds have passed (the server closing ends it too), then hand the same
 * request to lantern_server_handle() again with `resumed` and `waited_ms` set;
 * the new response may hold again. False: an answer. */
LANTERN_API bool lantern_server_response_hold(
    const lantern_server_response* response, uint32_t* ms, uint64_t* mark);
/* A stream (§ 18.1) is an answer of status 200 with no `Content-Length` and no
 * body: after the head, step it as often as the HTTP server's clock lets it
 * (every few tens of milliseconds gives events in good time, and at the least
 * once in a tenth of the heartbeat, or its comment comes too late) and write
 * what it says, until it gives false or the client leaves, then close the
 * connection. */
LANTERN_API bool lantern_server_response_is_stream(const lantern_server_response* response);
/* Steps a stream at `now_ms`, milliseconds of a steady clock of the app's (any
 * origin, never going back). `*out` is what it says now (borrowed until the
 * next step or the response is freed; empty: nothing). The result is false
 * once the stream is over: `*out` then holds its last bytes. USAGE for a
 * response that is no stream. */
LANTERN_API bool lantern_server_response_step(
    lantern_server_response* response, uint64_t now_ms, lantern_str* out, lantern_error* error);
/* "OK", "Not Found"…: the reason phrase of a status. */
LANTERN_API const char* lantern_server_status_text(uint16_t status);

/* The app's side of a pairing (§ 5.2): its approval page, once the user is
 * signed in there, looks the code up as the user typed it (case, spaces and
 * dashes ignored), shows the device, the scopes it asks for and this server's
 * fingerprint, and approves or refuses. Needs an account store; USAGE
 * without one. */
typedef struct lantern_waiting_pairing lantern_waiting_pairing;
/* LANTERN_ABSENT when nothing waits under that code. */
LANTERN_API lantern_status lantern_server_waiting_pairing(
    const lantern_server* server, lantern_str code, lantern_waiting_pairing** out, lantern_error* error);
LANTERN_API void lantern_waiting_pairing_free(lantern_waiting_pairing* pairing);
LANTERN_API lantern_str lantern_waiting_pairing_get_code(const lantern_waiting_pairing* pairing);
/* The device's name, as it asked. */
LANTERN_API lantern_str lantern_waiting_pairing_get_device(const lantern_waiting_pairing* pairing);
/* The scopes it asks for, known ones only. */
LANTERN_API size_t lantern_waiting_pairing_get_scope_count(const lantern_waiting_pairing* pairing);
LANTERN_API lantern_str lantern_waiting_pairing_get_scope_at(
    const lantern_waiting_pairing* pairing, size_t index);
/* Whether the token will be bound to a device key (§ 5.4). */
LANTERN_API bool lantern_waiting_pairing_get_bound(const lantern_waiting_pairing* pairing);
/* Approves it for the account `account`: the scopes it asked for (those of
 * `scopes` among them, or all when `scope_count` is zero) that the account
 * holds. The token waits for the device's next poll. `granted`, when given,
 * gets the scopes granted. LANTERN_ABSENT when nothing waits under that code;
 * USAGE for an account that does not exist. */
LANTERN_API lantern_status lantern_server_approve_pairing(const lantern_server* server, lantern_str code,
    lantern_str account, const char* const* scopes, size_t scope_count, const lantern_allocator* allocator,
    lantern_strings** granted, lantern_error* error);
/* Refuses it: the device's next poll is a 410. LANTERN_ABSENT when nothing waits under that code. */
LANTERN_API lantern_status lantern_server_refuse_pairing(
    const lantern_server* server, lantern_str code, lantern_error* error);
/* Since API 59. The choices the server requires that the device's user agreed
 * to (§ 5.10): show them to who approves. */
LANTERN_API lantern_telemetry_choices lantern_waiting_pairing_get_agreed(
    const lantern_waiting_pairing* pairing);
/* Since API 66. The required services that the device's user agreed to (§ 5.12),
 * bits of LANTERN_SERVICE_*: show them to who approves. */
LANTERN_API uint32_t lantern_waiting_pairing_get_agreed_services(const lantern_waiting_pairing* pairing);
/* Since API 66. Whether the server takes new saves (§ 9.1), from the next request on. */
LANTERN_API bool lantern_server_saves_new(const lantern_server* server);
LANTERN_API lantern_status lantern_server_set_saves_new(
    const lantern_server* server, bool taken, lantern_error* error);
/* Since API 66. The levels of an app's backups and of saves (§ 5.12), from the next
 * request on. USAGE for a value that is none of LANTERN_SERVICE_LEVEL_*, or for a
 * level other than OPTIONAL without the service's store. */
LANTERN_API lantern_status lantern_server_set_service_levels(const lantern_server* server,
    lantern_service_level app_backups, lantern_service_level saves, lantern_error* error);
/* Since API 68. Whether the family of § 28 is on, and whether it takes a
 * device that keeps nothing yet, from the next request on. Turning it off
 * erases everything kept (L-28-12). */
LANTERN_API bool lantern_server_groups_on(const lantern_server* server);
LANTERN_API lantern_status lantern_server_set_groups_on(
    const lantern_server* server, bool on, lantern_error* error);
LANTERN_API bool lantern_server_groups_new(const lantern_server* server);
LANTERN_API lantern_status lantern_server_set_groups_new(
    const lantern_server* server, bool taken, lantern_error* error);
/* The level of the service `groups`, as lantern_server_set_service_levels()
 * sets the two others: USAGE for REQUIRED, or for PROPOSED without the store. */
LANTERN_API lantern_status lantern_server_set_groups_level(
    const lantern_server* server, lantern_service_level level, lantern_error* error);
/* Since API 59. Someone gave this pairing's code on the server's side, and
 * decides: the device's polls say `seen` from now, and nothing of who they are
 * nor from where (L-5.2-19). Call it where the approval page shows the pairing
 * to a signed-in user. LANTERN_ABSENT when nothing waits under that code. */
LANTERN_API lantern_status lantern_server_saw_pairing(
    const lantern_server* server, lantern_str code, lantern_error* error);
/* Since API 59. The seconds left to the code, for the page to show the same
 * time as the device. LANTERN_ABSENT when nothing waits under that code. */
LANTERN_API lantern_status lantern_server_pairing_left(
    const lantern_server* server, lantern_str code, uint32_t* seconds, lantern_error* error);
/* Since API 59. The ids of the devices, of the account `user` or of every one
 * when it is empty, that the server holds now to what it requires
 * (lantern_telemetry_settings.required, L-5.10-75), for its own pages. Each is
 * answered 403 `agreement_required` everywhere but on the handshake, the
 * account's routes and telemetry, until it meets what is required again;
 * holding erases nothing and revokes nothing. Every one needs a store that
 * lists them. */
LANTERN_API lantern_status lantern_server_held_devices(const lantern_server* server, lantern_str user,
    const lantern_allocator* allocator, lantern_strings** ids, lantern_error* error);

/* Since API 27. Revokes a device's token at once (§ 5.8), for the app's own
 * pages: its next request is a 401, its streams end, and its account's activity
 * says it signed out. LANTERN_ABSENT when there is no such device. */
LANTERN_API lantern_status lantern_server_revoke_device(
    const lantern_server* server, const char* id, lantern_error* error);
/* Since API 32. Deletes an account with all the server keeps of it, as the
 * administration API does (§ 5.7) without its checks: for the app's own pages,
 * in place of the store's own `delete_account`, which knows nothing of the
 * other stores. LANTERN_ABSENT for an account the store does not have, what is
 * left of it being erased all the same: call it after an account was deleted
 * straight in your database, or again after an error. USAGE without
 * `accounts`, and for an account that a store which does not administer still
 * has. It waits for the requests being handled: never call it from a
 * callback. */
LANTERN_API lantern_status lantern_server_delete_account(
    const lantern_server* server, const char* name, lantern_error* error);
/* Since API 32. What the server's owner says of the apps' own backups (§ 9.5),
 * from the next request on. USAGE for a mode other than OFF without
 * `app_backups`. */
LANTERN_API lantern_app_backups_mode lantern_server_app_backups_mode(const lantern_server* server);
LANTERN_API lantern_status lantern_server_set_app_backups_mode(
    const lantern_server* server, lantern_app_backups_mode mode, lantern_error* error);
/* Since API 62. How the server asks what an app's backup holds, from the next
 * request on; at NONE what the store kept of it is erased (L-9.5-36), and an
 * error says that it could not be: calling again tries again. USAGE for a value
 * that is none of LANTERN_APP_BACKUP_PARTS_*, or without a store that can
 * forget them. */
LANTERN_API lantern_app_backup_parts lantern_server_app_backup_parts(const lantern_server* server);
LANTERN_API lantern_status lantern_server_set_app_backup_parts(
    const lantern_server* server, lantern_app_backup_parts asked, lantern_error* error);
/* Since API 27. A message the administrators write from the app's own pages: to
 * one account, `user`, or to `everyone` there is now. */
typedef struct lantern_server_message
{
    size_t struct_size;
    const char* body; /* plain text, not blank, of `message_size` bytes at most */
    const char* user;
    bool everyone;
    const char* by; /* the administrator's account, when there is one: never shown */
    const char* client_id; /* lantern_is_client_id(); NULL or "": one is drawn */
    const char* language;
    const char* reply_to; /* a message of that account's conversation */
    const char* subject_kind; /* "title" or "homebrew"; NULL or "": about nothing */
    const char* subject_platform;
    const char* subject_ident; /* the title's id, or the homebrew's */
    const char* level; /* "info" (NULL or ""), "important", or "quiet" where message_parts has it */
    bool has_expires;
    int64_t expires; /* Unix seconds, in the future */
    const char* author; /* the name to sign with */
    /* Since API 33. What it holds beyond its text, of what message_parts offers
     * (NULL: nothing), borrowed for the call. With a text in blocks, `body` may
     * be NULL: it is then their plain text. */
    const lantern_message_content* content;
} lantern_server_message;
/* Messages as the server's store keeps them. */
typedef struct lantern_kept_messages lantern_kept_messages;
LANTERN_API size_t lantern_kept_messages_count(const lantern_kept_messages* messages);
/* Fills `*out` (its struct_size set) with the message at `index`, its texts
 * borrowed from `messages`; false beyond the end. */
LANTERN_API bool lantern_kept_messages_at(
    const lantern_kept_messages* messages, size_t index, lantern_message_info* out);
LANTERN_API void lantern_kept_messages_free(lantern_kept_messages* messages);
/* Writes it (§ 5.9): the account's devices and the administrators' get the
 * event `message`. The same `client_id` again gives the message already kept.
 * `out` (may be NULL) gets the one message. USAGE for what POST
 * /admin/messages refuses, and without `messages`. */
LANTERN_API lantern_status lantern_server_write_message(const lantern_server* server,
    const lantern_server_message* message, const lantern_allocator* allocator, lantern_kept_messages** out,
    lantern_error* error);
/* What the administrators see, the oldest first: every conversation and the
 * announcements (`user` NULL or ""), or that account's conversation. USAGE
 * without `messages`. */
LANTERN_API lantern_status lantern_server_messages(const lantern_server* server, const char* user,
    const lantern_allocator* allocator, lantern_kept_messages** out, lantern_error* error);
/* Since API 33. What the administrators' messages may hold beyond a text, from
 * the next request on: a part turned off leaves every message, those written
 * before included (L-5.9-25), and turning `views` off erases every view and
 * every agreement to give them (L-5.9-58). USAGE for a part that is not of
 * § 5.9, or that the store does not keep. The first gives them as they are now,
 * `*out` with its struct_size set. */
LANTERN_API void lantern_server_message_parts(const lantern_server* server, lantern_message_parts* out);
LANTERN_API lantern_status lantern_server_set_message_parts(
    const lantern_server* server, const lantern_message_parts* parts, lantern_error* error);
/* Since API 33. Keeps an image for the messages to come, for a day at least, and
 * gives its SHA-256 for lantern_message_content_set_image() (L-5.9-36): a PNG
 * or a JPEG, whole, not animated, of 64x64 to 1280x720 pixels. */
LANTERN_API lantern_status lantern_server_keep_message_image(const lantern_server* server,
    const uint8_t* bytes, size_t size, uint8_t sha256[32], lantern_error* error);
/* Since API 33. Whom a message of the server was written to, of the accounts
 * there still are, by name: their answers, and what those that agreed say they
 * saw. Never show as "not seen" an account whose `views` is false
 * (L-5.9-59). */
typedef struct lantern_kept_recipients lantern_kept_recipients;
LANTERN_API lantern_status lantern_server_message_recipients(const lantern_server* server, const char* id,
    const lantern_allocator* allocator, lantern_kept_recipients** out, lantern_error* error);
LANTERN_API size_t lantern_kept_recipients_count(const lantern_kept_recipients* recipients);
/* Fills `*out` (its struct_size set) with the account at `index`, its texts
 * borrowed from `recipients`; false beyond the end. */
LANTERN_API bool lantern_kept_recipients_at(
    const lantern_kept_recipients* recipients, size_t index, lantern_recipient_info* out);
LANTERN_API void lantern_kept_recipients_free(lantern_kept_recipients* recipients);

/* Since API 35. What the server's owner says of telemetry (§ 5.10), from the next
 * request on: what is no longer offered is erased at once (L-5.10-42). USAGE for
 * settings that have a problem, or without `telemetry`. The first gives a copy
 * of them as they are now, every default written out. */
typedef struct lantern_kept_telemetry_settings lantern_kept_telemetry_settings;
LANTERN_API lantern_status lantern_server_telemetry_settings(const lantern_server* server,
    const lantern_allocator* allocator, lantern_kept_telemetry_settings** out, lantern_error* error);
LANTERN_API const lantern_telemetry_settings* lantern_kept_telemetry_settings_get(
    const lantern_kept_telemetry_settings* settings);
LANTERN_API void lantern_kept_telemetry_settings_free(lantern_kept_telemetry_settings* settings);
/* Since API 59. What the server asks for now, and a change of it while it runs
 * (NULL: it asks for nothing). USAGE for what has a problem
 * (lantern_telemetry_asks_problem()). lantern_server_set_telemetry_settings()
 * keeps what is asked for: settings that no longer offer a choice the server
 * requires or proposes are refused, so change this first. */
LANTERN_API lantern_status lantern_server_get_telemetry_asks(
    const lantern_server* server, lantern_telemetry_asks* asks, lantern_error* error);
LANTERN_API lantern_status lantern_server_set_telemetry_asks(
    const lantern_server* server, const lantern_telemetry_asks* asks, lantern_error* error);
LANTERN_API lantern_status lantern_server_set_telemetry_settings(
    const lantern_server* server, const lantern_telemetry_settings* settings, lantern_error* error);
/* Erases what is too old, and what a device that is gone sent. Reading and
 * sending do too: call it once a day, for a server that nobody asks. */
LANTERN_API lantern_status lantern_server_sweep_telemetry(const lantern_server* server, lantern_error* error);
/* For the app's own pages, which read telemetry for a use, one of
 * LANTERN_TELEMETRY_USE_*, and get only what that use is in effect for
 * (L-5.10-27): VIEW for what is shown console by console, STATISTICS for what is
 * counted with the others', MESSAGES to choose whom to write to, RANKINGS for
 * what they are counted from. USAGE for another. The entries of an account, or
 * of everyone (`user` NULL or ""), the last received first. */
typedef struct lantern_kept_telemetry lantern_kept_telemetry;
LANTERN_API lantern_status lantern_server_telemetry(const lantern_server* server, uint32_t use,
    const char* user, const lantern_allocator* allocator, lantern_kept_telemetry** out, lantern_error* error);
LANTERN_API size_t lantern_kept_telemetry_count(const lantern_kept_telemetry* entries);
/* Fills `*out` (its struct_size set) with the entry at `index`, its texts
 * borrowed from `entries`; false beyond the end. */
LANTERN_API bool lantern_kept_telemetry_at(
    const lantern_kept_telemetry* entries, size_t index, lantern_telemetry_info* out);
LANTERN_API void lantern_kept_telemetry_free(lantern_kept_telemetry* entries);
/* An entry's document, its uses those in effect. LANTERN_ABSENT when there is
 * none for that use. */
LANTERN_API lantern_status lantern_server_telemetry_document(const lantern_server* server, uint32_t use,
    const lantern_telemetry_key* key, const lantern_allocator* allocator, lantern_telemetry** out,
    lantern_error* error);
/* What changed on a console, by the day the server learned of it (L-5.10-38). */
typedef struct lantern_telemetry_change
{
    size_t struct_size;
    const char* day; /* "2026-12-23" */
    const char* part; /* "app", "system", "apps" or "homebrew" */
    bool known; /* false from when the part is not known any more: no `before` nor `after` then */
    /* The app, the system, the game or the homebrew, as the document has it, in
     * JSON; "" when there was none, or is none any more. */
    const char* before;
    const char* after;
} lantern_telemetry_change;
/* An entry's history: its changes, the oldest first; and the minutes played in
 * the weeks that were over, in their order, a game that was not played being
 * left out. LANTERN_ABSENT when it has none for that use. */
typedef struct lantern_telemetry_history lantern_telemetry_history;
LANTERN_API lantern_status lantern_server_telemetry_history(const lantern_server* server, uint32_t use,
    const lantern_telemetry_key* key, const lantern_allocator* allocator, lantern_telemetry_history** out,
    lantern_error* error);
LANTERN_API size_t lantern_telemetry_history_change_count(const lantern_telemetry_history* history);
LANTERN_API bool lantern_telemetry_history_change_at(
    const lantern_telemetry_history* history, size_t index, lantern_telemetry_change* out);
LANTERN_API size_t lantern_telemetry_history_played_count(const lantern_telemetry_history* history);
LANTERN_API bool lantern_telemetry_history_played_at(
    const lantern_telemetry_history* history, size_t index, lantern_telemetry_minutes* out);
LANTERN_API void lantern_telemetry_history_free(lantern_telemetry_history* history);
/* Since API 35. The lists of games of the week (§ 6.5), whole, for the server's
 * own pages: a caller gets of each the 20 first apps it may see, and none of
 * fewer than 3. LANTERN_ABSENT without the use RANKINGS. The first call of a week
 * counts them, here or for a caller: make one each Monday (UTC), or the
 * activity may no longer hold the four weeks that MOST_DOWNLOADED needs. The
 * editions of a game are games of their own: nothing here groups them. */
typedef struct lantern_kept_rankings lantern_kept_rankings;
LANTERN_API lantern_status lantern_server_rankings(const lantern_server* server,
    const lantern_allocator* allocator, lantern_kept_rankings** out, lantern_error* error);
/* The day they were counted, the weeks they are of ("2026-W48"), and how many
 * accounts each game had at least. */
LANTERN_API lantern_str lantern_kept_rankings_get_calculated(const lantern_kept_rankings* rankings);
LANTERN_API lantern_str lantern_kept_rankings_get_first_week(const lantern_kept_rankings* rankings);
LANTERN_API lantern_str lantern_kept_rankings_get_last_week(const lantern_kept_rankings* rankings);
LANTERN_API uint32_t lantern_kept_rankings_get_accounts(const lantern_kept_rankings* rankings);
/* The games of one list, the first of it first; none for a list that is not
 * given. */
LANTERN_API size_t lantern_kept_rankings_count(
    const lantern_kept_rankings* rankings, lantern_ranking ranking);
LANTERN_API bool lantern_kept_rankings_at(
    const lantern_kept_rankings* rankings, lantern_ranking ranking, size_t index, lantern_ranked_game* out);
LANTERN_API void lantern_kept_rankings_free(lantern_kept_rankings* rankings);
/* Since API 35. Writes to the accounts of consoles chosen by their telemetry, as
 * lantern_server_write_message() does: one message for each account, by name,
 * that says it was chosen and for which consoles (L-5.9-48). `entries` is what
 * lantern_server_telemetry() gave for MESSAGES, the only agreement to be chosen;
 * `chosen` the indexes of those to write to (NULL: all of them). One that
 * stopped it since, or agreed anew, is left out, and an account with none left
 * gets nothing (L-5.9-51): compare `*out` (which may be NULL) with what was
 * asked. The same `client_id` again gives the same messages, and writes those
 * that an error kept from being written. USAGE for a `user`, `everyone` or
 * `reply_to`, for what lantern_server_write_message() refuses, and without
 * `telemetry`, or a message store that has `untarget`. */
LANTERN_API lantern_status lantern_server_write_to_consoles(const lantern_server* server,
    const lantern_server_message* message, const lantern_kept_telemetry* entries, const size_t* chosen,
    size_t chosen_count, const lantern_allocator* allocator, lantern_kept_messages** out,
    lantern_error* error);

/* ------------------------------------------ Writing a static library (§ 21) */

/* A library of callbacks (lantern_library_create()) written as a static
 * library: lantern.json and v1/, for a web host's folder, a USB key or an SD
 * card, with no server at all. The documents are those a server answers
 * (the apps sorted by name as § 2.3 compares names, then by id; pages whose
 * cursors are fixed; every package by its SHA-256 at
 * v1/blobs/sha256/<hex>, its chunk index at v1/chunks/sha256/<hex>.json), the
 * same bytes as the C++ library's export and the other languages' for the
 * same library, but for `generated`. A package is copied as it is and
 * checked again once copied (§ 6.6): one that is not the file of its
 * SHA-256 is never left in the library. An export replaces the lantern.json
 * and v1/ of an earlier one and nothing else of the folder; v1/ is written
 * whole, lantern.json last. It writes nothing over a lantern.json of a
 * newer schema (§ 3.2: UNSUPPORTED), nor beside a v1/ no earlier export
 * wrote (USAGE), and keeps the members of the lantern.json it replaces that
 * it does not know. A library of callbacks offers the apps: the other
 * families are empty pages and `features` says 0 for them (§ 21.2). Since
 * API 9. */

/* Where a static library is written: a folder, a card, memory. The export
 * calls it from one thread, one file at a time: begin(), append() as many
 * times as needed, then end(). */
typedef struct lantern_static_handshake_sink lantern_static_handshake_sink;
/* From read_handshake(): the bytes of the lantern.json that is there (copied
 * at once). Not called, there is none. */
LANTERN_API lantern_status lantern_static_handshake_sink_set(
    lantern_static_handshake_sink* sink, const uint8_t* bytes, size_t size);
typedef struct lantern_static_sink_callbacks
{
    size_t struct_size;
    void* user;
    /* The lantern.json that is there, if any. */
    lantern_status (*read_handshake)(void* user, lantern_static_handshake_sink* sink, lantern_error* error);
    /* Whether a v1/ is there. */
    lantern_status (*has_tree)(void* user, bool* present, lantern_error* error);
    /* Removes v1/ and everything in it. */
    lantern_status (*remove_tree)(void* user, lantern_error* error);
    /* Starts the file at `path`, relative to the root ("lantern.json",
     * "v1/blobs/sha256/<hex>"), its folders made when they are not there.
     * A reader must see it only once end(keep = true) was called: write it
     * under another name, then rename it (lantern.json especially). */
    lantern_status (*begin)(void* user, lantern_str path, lantern_error* error);
    lantern_status (*append)(void* user, const uint8_t* bytes, size_t size, lantern_error* error);
    /* Ends the file; `keep` false throws what was written away (a file that
     * did not check). */
    lantern_status (*end)(void* user, bool keep, lantern_error* error);
    void (*release)(void* user);
} lantern_static_sink_callbacks;
typedef struct lantern_static_sink lantern_static_sink;
LANTERN_API lantern_status lantern_static_sink_create(const lantern_static_sink_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_static_sink** out, lantern_error* error);
LANTERN_API void lantern_static_sink_free(lantern_static_sink* sink);

typedef struct lantern_static_export_options
{
    size_t struct_size;
    /* The library's uid, which never changes (§ 4.2: version 4 or 7, lower
     * case), and its name. */
    const char* uid;
    const char* name;
    /* The language of its texts; NULL: "en". */
    const char* language;
    /* When it was generated, UTC ("2026-12-04T10:00:00Z"): the core has no
     * clock, the app gives the time. */
    const char* generated;
    /* The software that wrote it; the SDK's own when NULL. */
    const char* software_name;
    const char* software_version;
    /* The platforms to write; none: every one the library has something for. */
    const char* const* platforms;
    size_t platform_count;
    /* Items per page, 1 to 1000; 0: 100 (§ 21.2). */
    uint32_t page_size;
    /* Since API 27. What the library says of itself (§ 4.2), its icon among its
     * files; `account_url` is a server's, and left out. NULL: nothing. */
    const lantern_server_about* about;
} lantern_static_export_options;

/* What was written. */
typedef struct lantern_static_export_summary lantern_static_export_summary;
LANTERN_API void lantern_static_export_summary_free(lantern_static_export_summary* summary);
/* The JSON documents, lantern.json included; the packages copied; the chunk
 * indexes. */
LANTERN_API size_t lantern_static_export_summary_documents(const lantern_static_export_summary* summary);
LANTERN_API size_t lantern_static_export_summary_files(const lantern_static_export_summary* summary);
LANTERN_API size_t lantern_static_export_summary_indexes(const lantern_static_export_summary* summary);
/* The platforms written, sorted. */
LANTERN_API size_t lantern_static_export_summary_platform_count(const lantern_static_export_summary* summary);
LANTERN_API lantern_str lantern_static_export_summary_platform_at(
    const lantern_static_export_summary* summary, size_t index);

/* Writes `library` into `sink`. Nothing is written until every document is
 * built. Errors: USAGE for options the protocol does not allow, a package
 * the library does not have (or of another size or SHA-256) or a v1/ no
 * earlier export wrote; UNSUPPORTED for a lantern.json of a newer schema;
 * INTEGRITY for a file that did not check once copied; the library's and the sink's own errors as
 * they are. `library` is read through its callbacks, once or more, from this
 * thread. */
LANTERN_API lantern_status lantern_export_static_library(lantern_library* library, lantern_static_sink* sink,
    const lantern_static_export_options* options, const lantern_allocator* allocator,
    lantern_static_export_summary** out, lantern_error* error);

#ifdef __cplusplus
}
#endif

#endif /* LANTERN_LANTERN_H */
