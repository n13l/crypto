# Intrusive Crypto Library

An intrusive cryptographic library designed to maximize performance and
efficiency by applying the same principles used in high-performance computing,
offensive security research, and embedded systems programming.

## Why Intrusive?

Writing high-performance code, researching small-footprint cryptographic
prototypes, and developing for embedded systems are fundamentally similar
disciplines. They all demand:

- **Intrusive operations** that embed crypto state directly into caller
  structures, eliminating indirection and pointer chasing.
- **Lock-free design** that avoids synchronization overhead and delegates
  concurrency responsibility to the caller who understands the access pattern.
- **Contiguous memory layout** that prefers flat, cache-friendly structures over
  scattered allocations for better caching and data locality.
- **No random memory access** so that sequential access patterns enable hardware
  prefetching and reduce cache misses.
- **Caller-owned security** where the caller manages buffer lifetimes,
  zeroization, and side-channel mitigations, because the library does not
  impose policy.

These are the same constraints that make small-footprint cryptographic payloads
efficient, make embedded firmware fit in constrained memory, and make HPC
kernels saturate hardware throughput. This library is designed around them.

## Build System

The build system is based on Kbuild, the same infrastructure known from the
Linux kernel. It provides strong, well-documented dependency tracking for all
capabilities and algorithms. Every feature, every algorithm backend, and every
platform-specific optimization is expressed as a Kconfig symbol with explicit
dependencies, so the build always pulls in exactly what is needed and nothing
more.

This means a minimal static build configured with a single algorithm contains
no dead code, no unused backends, and no unnecessary abstractions. The result
can be as small as a few kilobytes of machine code. Combined with freestanding
support (no C library required), the library can target bare-metal and deeply
embedded environments where every byte counts.

## Build Modes

An algorithm gets into a program in one of two ways, and Kconfig says which
for each implementation: built in (`=y`) or as a loadable module (`=m`, with
`CONFIG_MODULES=y`). The model is written down in
[`crypto/module.h`](crypto/module.h).

### Built in

What is built in is the program's own code, and a caller names it:

```c
struct sha1 c;                          /* the family, by name */
sha1_160_init(&c);
sha1_160_update(&c, msg, len);
sha1_160_final(&c, out);

/* or by the structure that an id finds */
crypto_digest_hash(crypto_digest_by_id(ALGORITHM_SHA2_256), msg, len, out);
crypto_hmac(crypto_hmac_by_id(HMAC_SHA256), key, key_len, msg, len, mac, mac_len);

x25519_keygen(priv, pub);               /* a group, by name */
crypto_group_derive(crypto_group_by_id(GROUP_X25519), priv, peer, 32, secret);
```

- The call is bound where it is written: a direct call, or the body itself
  when optimizing for speed. No pointer to a function is loaded or called.
- Given a structure, the call is a `switch` over the id in it and uses none of
  its functions. Where nothing can be loaded it has none: it is a constant, and
  a constant id folds to the one case.
- What is built over another algorithm calls it the same way: HMAC its
  digest, a hybrid group its curve and its ML-KEM.
- One implementation of an algorithm is built in. A second one that is `=y`
  is a compile error that says so.

With `CONFIG_MODULES` off this is the whole library, and nothing in it calls
through a pointer but `crypto_group_enum()`, which calls the function it is
given. `make check` disassembles the build to hold it to that
(`tools/testing/selftests/units/static.c`).

### Loaded

A module is a shared object with nothing in it to name, so it describes what
it has in a structure of function pointers (`struct digest_algorithm`,
`struct hmac_algorithm`, `struct hkdf_algorithm`, `struct prf_algorithm`,
`struct cipher_algorithm`, `struct group_algorithm`) and registers it. A
caller does not see that. It asks for the algorithm and passes on what it is
given, and the calls are the same ones: of a built-in structure they use the id,
and of a loaded one its functions.

```c
struct crypto_module *mod;
int rc = crypto_module_load("/path/sha2-aws-armv8.so", &mod);

/* now the module's; before, and after it is unloaded, the built-in one or NULL */
const struct digest_algorithm *sha = crypto_digest_by_id(ALGORITHM_SHA2_256);

rc = crypto_digest_hash(sha, msg, len, out);
rc = crypto_module_unload(mod);
```

| Given the structure | Built in it is |
|---|---|
| `crypto_digest_hash(algo, ...)` | `sha256_init()`, `_update()`, `_final()` |
| `crypto_digest_init(d, algo)`, `digest_update()`, `digest_final()` | the same, in parts |
| `crypto_hmac(algo, ...)` | `hmac_sha256(...)` |
| `hmac_init(c, algo, ...)`, `hmac_update()`, `hmac_final()` | the same, in parts |
| `crypto_hkdf(algo, ...)`, `_extract`, `_expand` | `hkdf_sha256(...)` and its steps |
| `crypto_prf(algo, ...)` | `prf_sha256(...)` |
| `crypto_cipher_encrypt(algo, ...)`, `crypto_cipher_decrypt(algo, ...)` | `aes_gcm_encrypt_aad(...)` and so on |
| `cipher_init(c, algo, ...)`, `cipher_set_iv()`, `cipher_encrypt()`, `cipher_decrypt()` | the same, keyed once |
| `crypto_group_keygen(algo, ...)`, `_derive`, `_encaps` | `x25519_keygen(...)` and so on |

They return -1 for `NULL`, which is the answer of `crypto_<family>_by_id()` for
an algorithm that is neither built in nor loaded. `digest_init()` takes the id
itself and prefers what is built in. `crypto_group_by_id()` also finds groups
that only have a name: `crypto_group_available(algo)` tells whether one computes.

A cipher is found by `crypto_cipher_mkid(C_AES256, M_CCM8, C_DIALECT_NONE)`, a
cipher and a mode, and all of them are called alike:

```c
const struct cipher_algorithm *gcm = crypto_cipher_by_id(
        crypto_cipher_mkid(C_AES128, M_GCM, C_DIALECT_NONE));

crypto_cipher_encrypt(gcm, key, 16, iv, 12, aad, aad_len, msg, len,
                      out, &out_len);
```

The tag of an AEAD follows the ciphertext, and associated data given to a cipher
that has no use for it is refused. So are a key or an IV of the wrong size, a
length that is not whole blocks in CBC, a second message encrypted under one
nonce in the same context, and a tag that does not match. One call cannot know
what another was given: with `crypto_cipher_encrypt()` a nonce that is not used
twice is the caller's to see to.

`crypto_digest_by_id()` is a look and holds nothing. A program that unloads a
module while other threads may be computing with it holds the algorithm for as
long as they do:

```c
struct digest_algorithm *sha = crypto_digest_get(ALGORITHM_SHA2_256);
rc = crypto_digest_hash(sha, msg, len, out);
crypto_digest_put(sha);                 /* until then unloading is refused,
                                           -CRYPTO_E_BUSY */
```

- Every family has the same six calls: `crypto_<family>_register`,
  `_unregister`, `_by_id`, `_get`, `_put` and `_enum`.
- Several implementations of one algorithm can be registered at once. Each
  has a priority (`CRYPTO_PRIORITY_GENERIC`, `_ASM`, `_CPU`); a lookup answers
  the highest, and of two as high the one registered later.
- A lookup takes no lock and never waits, also while another thread loads or
  unloads.
- A module built over another algorithm (an HMAC over its digest) registers
  only if that algorithm is registered, and holds it: the digest's module is
  not unloaded under it. Loading the HMAC first answers `-CRYPTO_E_EMPTY`.
- A module written for one kind of CPU registers only on that kind, and
  loading it elsewhere answers `-CRYPTO_E_EMPTY`.

### Both at once

What is built in registers as well, so a build can have a portable SHA-1 built
in and load an accelerated one beside it:

- `crypto_digest_by_id(ALGORITHM_SHA1_160)` answers the accelerated one while
  it is loaded, and the built-in one again when it is unloaded. Everything
  that dispatches follows: the HMAC, HKDF and PRF modules, and any caller that
  asks the registry.
- A call that named SHA-1 when the program was compiled, or that is given the
  built-in structure, stays the built-in code. That is what built in means; a program that wants the choice made
  while it runs asks the registry.
- A context is finished by the implementation that began it, whatever is
  loaded or unloaded meanwhile.

`tools/testing/selftests/units/modules.c` loads every module of the build,
checks each against known answers, and unloads them again: in order and out
of it, held and not, before and after what they are built over, and beside a
built-in implementation of the same algorithm.

## Freestanding Support

The library can be built without any C library dependency. A minimal `nolibc`
layer provides raw syscall wrappers for supported architectures (x86_64,
ARM64, ARM, i386, s390, PowerPC), making it suitable for bare-metal firmware,
bootloaders, and constrained embedded targets.

## Async-Signal-Safe

All code in this library is async-signal-safe, including all tracing and
logging capabilities. Every function can be safely called from signal handlers,
async callbacks, and concurrent contexts without risking deadlocks, undefined
behavior, or corrupted state. No internal locks, heap allocations, or
non-reentrant calls are used in any code path.

The exceptions are the TLS key log reader (`modules/transform/keylog`) and the
JSON transform (`modules/transform/json`, the vendored yyjson, off by default).
The key log reader reads files and allocates memory; yyjson allocates every
document it reads with `malloc()`. Neither is async-signal-safe: load the key
log before lookups begin, and call neither from a signal handler.

## Minimal Overhead Interface

- No buffer copies. The caller provides input and output buffers directly.
- No dynamic allocation. All state is stack or caller allocated, avoiding
  heap fragmentation and allocation latency.

While dynamic allocation supports handling integers of any size, it may affect
performance and introduce potential side-channel vulnerabilities.

## Hardware Acceleration with Software Fallback

- Leverages platform-specific assembly (ARM64, x86_64) for optimized
  permutations and transforms.
- Multiple implementation backends: aws-lc verified assembly, OpenSSL
  platform-optimized assembly, and generic C fallback.
- The implementation is chosen at build time via Kconfig. With
  `CONFIG_CC_CPU_ACCEL_RUNTIME` the chosen one also checks the CPU when it runs
  and uses C, or older instructions, where the ones it wants are missing.

## Constant Time

The assembly backends, the elliptic curves and ML-KEM do not branch on or index
by secrets. An accelerated AES build stays constant-time on a CPU without AES
instructions: it falls back to aws-lc's bitsliced C, not to lookup tables.

The generic C AES (`CONFIG_CRYPTO_CIPHER_AES_SEL_GENERIC`), SM4, ARIA, Camellia,
3DES and RC4 use lookup tables, and so can leak key material to code sharing the
CPU cache.

## Cryptographic Hooks

Implements cryptographic and entropy-level hooks based on different types of
signatures that are independent of specific implementations and act as a crypto
operation state machine. This supports research, proof of concept development,
and prototyping of focused crypto primitives without any additional
complexities.

## Supported Algorithms

| Family | Implementations |
|--------|----------------|
| SHA-3 (Keccak) | Generic C, OpenSSL assembly, aws-lc assembly |
| SHA-2 (256/512) | Generic C, OpenSSL assembly, aws-lc assembly |
| SHA-1 | Generic C, OpenSSL assembly, aws-lc assembly |
| MD5, SM3 | Generic C, off by default |
| HMAC, HKDF, PRF | Over the digests above |
| AES-128/256 (CBC, GCM, CCM) | Generic C, aws-lc assembly |
| ChaCha20-Poly1305 | Generic C, aws-lc assembly |
| SM4 (CBC, GCM, CCM), ARIA and Camellia (CBC, GCM) | Generic C, off by default |
| 3DES (CBC), RC4 | Generic C, off by default, for reading TLS 1.0/1.1 |
| ML-KEM-512/768/1024 (FIPS 203) | aws-lc mlkem-native: portable C, x86_64 AVX2, ARMv8 NEON |
| Key exchange groups | X25519, P-256, P-384 (aws-lc s2n-bignum), curveSM2 (generic C); X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 hybrids |

## Architecture Support

| Architecture | Assembly Backends |
|-------------|-------------------|
| x86_64 | OpenSSL, aws-lc |
| ARM64 | OpenSSL, aws-lc |
| Others | Generic C fallback |

## Project Structure

```
crypto/          core headers and inline hot-path API
  internal/      what those headers are made of: backend selection, inline bodies;
                 not to be included by a program
modules/         algorithm implementations (static or dynamic)
  cipher/        AES, ChaCha20-Poly1305, SM4, ARIA, Camellia, 3DES, RC4
  digest/        SHA-1, SHA-2, SHA-3, MD5, SM3 implementations
  hmac/          HMAC constructions
  hkdf/          HKDF key derivation
  prf/           pseudo-random functions
  kem/           key encapsulation (ML-KEM)
  group/         TLS key-exchange groups, ECDHE and ML-KEM hybrids
  transform/     encodings and file formats: HPACK, QPACK, JSON, ASN.1, X.509,
                 TLS key log
arch/            architecture-specific support (x86, arm64, ...)
hpc/             high-performance computing primitives (compiler, memory, data structures)
vendor/          third-party sources (aws-lc, OpenSSL, rustls, yyjson) and their options
tools/           correctness tools, and tests under tools/testing/
scripts/         build system support scripts
```

## Verified Cryptography

When `CONFIG_CRYPTO_VERIFIED=y` (menuconfig: "Crypto options"), only formally
verified or audited implementations are available for selection, whichever vendor
they come from. Currently that is what aws-lc provides: its assembly, much of
which is formally verified, and for a CPU without AES instructions its
constant-time C, which is not.

## Vendor Libraries

How the vendored OpenSSL and rustls are configured and built, and the benchmarks
that need them, is set under "Vendor options" in menuconfig (`vendor/Kconfig`).
Which library's code an algorithm uses is chosen with the algorithm itself.

yyjson is the JSON library behind `crypto/json.h`. It has no entry there: it is
one C file compiled into the JSON transform, and what is built of it — the
nesting limit, the writer, JSON Pointer, non-standard input and the rest — is
set with that transform, under "Crypto modules" → "Transforms"
(`CONFIG_CRYPTO_TRANSFORM_JSON`, off by default).

`tools/update-vendor.sh` moves aws-lc, OpenSSL, rustls and yyjson to their
latest upstream release and kbuild and hpc to the head of their branch, and
`--check` says what it would do. A pin with commits the new version has not is
left alone unless `--force` is given. It changes the checkouts only: testing and
committing the new pins is up to you.

## ASN.1

`crypto/asn1.h` reads DER the way `crypto/json.h` reads JSON: the schema is
written out as nested visitors, each one the element it names and a block that
runs when that element is next.

```c
struct asn1_doc doc;

VISIT_ASN1_DOC(doc, sig, len, {
        VISIT_ASN1_SEQ(doc, seq, {              /* Ecdsa-Sig-Value */
                VISIT_ASN1_BIGNUM(seq, r, rlen, { ... });
                VISIT_ASN1_BIGNUM(seq, s, slen, { ... });
        });
});
if (doc.err)
        return -EBADMSG;
```

The document is the outermost visitor in both headers, `VISIT_ASN1_DOC` here
and `VISIT_JSON_DOC` there, and it is a structure of the caller's, `struct
asn1_doc` and `struct json_doc`. The visitor is worth nothing: what was wrong
with a document is kept in the document, `doc.err`, 0 for nothing, with
`doc.at` for where. Nothing is released after it.

Where a block ends, what it was handed has ended: the closing brace of a
SEQUENCE, a SET, a tag's contents or the document is where the visitor checks
that nothing is left unread, so a schema has no check of its own after its
last member, and bytes after a signature fail it without being asked about.
A block that means to leave the rest, the extensions of a type that may grow
or members it has no use for, says so with `ASN1_SKIP_REST(seq)`.

It is a header of inline functions and macros: no callbacks, no allocation, no
copies, and nothing to link. `VISIT_ASN1_*` is for a member that has to be
there, and its `VISIT_ASN1_*_OPTIONAL` twin for one that may be absent, as the
schema in an RFC writes it; the first thing wrong with a document is kept, in
the document. Only DER is read. BER's other ways of writing the same value are
refused, not tolerated. `crypto/json.h` has no such pair: a key that is absent
is a block that does not run.

A block that would only assign need not be written. `ASN1_INT` and its like
put the value into a variable or a member of a structure, whatever its integer
type, and one that does not fit fails the document instead of being cut short.
With `_OPTIONAL` an absent element leaves the target as it was, which is how a
DEFAULT is written:

```c
key->version = 1;
VISIT_ASN1_SEQ(doc, seq, {
        ASN1_INT_OPTIONAL(seq, key->version);
        ASN1_BIGNUM(seq, key->n, key->n_len);
});
```

What has to hold beyond the schema goes last, a condition and a code of the
caller's own, from `ASN1_E_CALLER` on. When the condition is false the document
fails at that element, and `doc.err` is the code, or `ASN1_E_REFUSED` without
one. `ASN1_ENSURE` is the same for what takes more than one element to tell:

```c
ASN1_INT(seq, key->version, key->version <= 2, E_VERSION);
ASN1_BIGNUM(seq, r, r_len, r_len > 1 || r[0], E_ZERO);  /* may be 0 otherwise */
ASN1_BIGNUM(seq, s, s_len, s_len > 1 || s[0], E_ZERO);
ASN1_ENSURE(seq, r_len <= size && s_len <= size, E_SIZE);
```

Neither evaluates its condition once the document has failed, so nothing is
read that a missing element left unset.

What is too large to inline — `asn1_check()` for a whole document, times, and
OIDs and elements as text — is the transform module
(`CONFIG_CRYPTO_TRANSFORM_ASN1`, off by default, about 5 KB, no libc).
`tools/testing/perf/asn1` times the visitors against a callback walk of the
same certificate.

## X.509

`crypto/x509.h` is the same interface for a certificate, over `crypto/asn1.h`.
The parts of a certificate have names, so it is asked by name, in any order:

```c
enum { E_EXPIRED = ASN1_E_CALLER, E_LIFETIME, E_USAGE, E_CA };

struct x509_doc doc;

VISIT_X509_DOC(doc, der, len, {
        X509_VALIDITY(doc, from, until, now >= from && now <= until, E_EXPIRED);
        X509_ENSURE(doc, until - from <= 398 * 86400, E_LIFETIME);
        X509_KEY_USAGE(doc, usage, usage & X509_KU_DIGITAL_SIGNATURE, E_USAGE);
        X509_BASIC_CONSTRAINTS_OPTIONAL(doc, ca, pathlen, !ca, E_CA);
        X509_KEY(doc, peer->key, peer->key_len);
        VISIT_X509_ALT_NAME_OPTIONAL(doc, type, val, size, { ... });
});
if (doc.err)
        return -EBADMSG;
```

What a caller accepts is its policy, and goes last, as in `crypto/asn1.h`: a
condition on what was just assigned, and the code that `doc.err` is when it is
false. Without a code it is `ASN1_E_REFUSED`, and without a condition, as for
the key, any value will do. With `_OPTIONAL` the condition is for an extension
that is there. `X509_ENSURE` is a condition by itself.

Every assignment has a `VISIT_` form, with a block, for what takes more than
one condition. The alternative names have only that form, as there may be
several, and `X509_FAIL(doc)` is how a block refuses.

The block runs only on what is a certificate, checked whole, names and the list
of extensions included. Where it ends, a critical extension it did not ask for
fails the document (`X509_E_CRITICAL`), which is what RFC 5280 wants of a reader
that does not know one; `X509_SKIP_CRITICAL(doc)` leaves them to somebody else.
An extension that is asked for and absent fails it too, unless the visitor is
the `_OPTIONAL` one. An extension without a visitor of its own is read with
`VISIT_X509_EXT` and the visitors of `crypto/asn1.h`.

The header itself reads and does not decide: no signature is verified, no chain
is followed, no host name is matched and no clock is read. PEM, CRLs and
requests are not read either. It is a transform module too
(`CONFIG_CRYPTO_TRANSFORM_X509`, off by default, about 16 KB, no allocation, no
libc).

## TLV

`crypto/tlv.h` is the same interface for type, length and value as other
protocols write them. No two do it alike, so the visitor is told the format, a
constant:

```c
struct tlv_doc doc;

VISIT_TLV_DOC(doc, opts, len, {
        VISIT_TLV_CASES(doc, TLV_TCP_OPTION, val, {
                TLV_CASE(2, TLV_BE16(val, peer->mss, peer->mss >= 536, E_MSS));
                TLV_CASE(3, TLV_U8(val, peer->scale, peer->scale <= 14, E_SCALE));
        });
});
if (doc.err)
        return -EBADMSG;
```

| Format | Type, length | What is different |
|---|---|---|
| `TLV_TLS_EXTENSION`, `TLV_DHCP6_OPTION`, `TLV_EDNS_OPTION` | 16, 16 | |
| `TLV_TLS_HANDSHAKE` | 8, 24 | |
| `TLV_PROXY2` | 8, 16 | |
| `TLV_QUIC_PARAM`, `TLV_HTTP3_FRAME` | varints | |
| `TLV_TCP_OPTION`, `TLV_IP_OPTION` | 8, 8 | length counts the header; 1 has no length, 0 ends |
| `TLV_IP6_OPTION` | 8, 8 | 0 has no length |
| `TLV_DHCP_OPTION` | 8, 8 | 0 has no length, 255 ends |
| `TLV_ND_OPTION` | 8, 8 | length counts the header, in units of 8 |
| `TLV_RADIUS` | 8, 8 | length counts the header |
| `TLV_STUN` | 16, 16 | padded to 4 |
| `TLV_SCTP_CHUNK`, `TLV_SCTP_PARAM` | 8, 16 and 16, 16 | length counts the header; padded to 4; a chunk has flags |
| `TLV_DIAMETER` | 32, 24 | length counts the header; padded to 4; flags |
| `TLV_LLDP` | 7 bits, 9 bits | 0 ends |
| `TLV_NETLINK` | 16, 16 | length first and counting the header; native; padded to 4 |
| `TLV_BLUETOOTH` | 8, 8 | length first and counting the type; length 0 ends |
| `TLV_BER`, `TLV_EMV` | BER | in EMV, bytes of 0 in between |

Any other is put together from the same parts, `TLV_8_16 | TLV_LE | TLV_PAD(2)`:
the widths `TLV_8_8` to `TLV_32_32`, and the flags in the header.

`VISIT_TLV_CASES` walks the elements and passes over those that have no
`TLV_CASE`, or gives them to `TLV_DEFAULT(type, ...)`. `VISIT_TLV_EACH(doc, fmt,
type, val, ...)` is the walk underneath, with a block that runs for every
element. `VISIT_TLV` and `TLV_BUF` are for a format whose order is given: the next
element has to be of the type, or with `_OPTIONAL` may be another.
`VISIT_TLV_VEC` and `TLV_VEC` are a length without a type, `TLV_L8` to
`TLV_L32`, and `TLV_U8`, `TLV_BE16`, `TLV_LE32`, `TLV_VARINT`, `TLV_BYTES` and
`TLV_REST` read what is inside a value or in front of the elements. Conditions,
codes and `TLV_ENSURE` are as in `crypto/asn1.h`. Once a document has failed,
nothing more of it is read.

It is a header and nothing to link. It does not look for an element by its
type, or for one that is there twice: a block keeps what it has seen.

## Testing What Is Logged

Both headers can trace what their visitors take
(`CONFIG_CRYPTO_TRANSFORM_JSON_TRACE`, `CONFIG_CRYPTO_TRANSFORM_ASN1_TRACE`),
through `debug1()` of `hpc/log.h`. What is logged is tested like anything
else. `tools/testing/selftests/units/log-capture.h` is the other end of the
log macros for a unit test: the test hands it a buffer when it starts, every
message from `error()` down to `trace4()` and the hex dumps beside them is a
line in that buffer, and the test compares it event by event.

```c
static char logged[1024];

log_capture(logged, sizeof(logged));
VISIT_ASN1_SEQ(doc, seq, {
        assert_logged(TRACED("asn1 SEQUENCE(29)\n"));
        VISIT_ASN1_OID(seq, oid, size, { });
        assert_logged(TRACED("asn1 OBJECT IDENTIFIER(3) 2.5.4.3\n"));
});
log_release();
```

`assert_logged()` wants the text to the byte and empties the buffer for the
next event; a line the buffer had no room for fails it instead of going
missing. `log_capture_caps()` puts the level and the function in front of each
line (`debug1: visit_null: asn1 NULL(0)`), and `log_verbose` and `log_silent`
gate what arrives exactly as they do in a program. `LOGGED()` is the expected
text in a build that logs and `""` in one without `CONFIG_LOGGING`, so the
same test shows that such a build says nothing; `TRACED()` above is the ASN.1
test's own, the same for a build whose visitors do not trace. `test_log` is
the header's own test.

## Comparing With Other Libraries

`tools/testing/perf/compare/run.sh` times `crypto/json.h` and `crypto/asn1.h`
against the libraries a program would otherwise use: yyjson, jansson and
simdjson for JSON, OpenSSL and AWS-LC's CBS for DER. It builds from whichever
of them the machine has and leaves the rest out, so it is not part of
`make`.

```
tools/testing/perf/compare/run.sh                 # both, as O=obj is configured
CPU=2 SIMDJSON_DIR=~/simdjson/singleheader tools/testing/perf/compare/run.sh json
tools/testing/perf/compare/run.sh asn1 -o cert chain.der
tools/testing/perf/compare/run.sh --help
```

Every contestant returns a checksum of what it read, and all that answer the
same question over the same document have to agree: a run in which one does
not exits non-zero. The JSON tables also carry a prototype of a simdjson
backend for `crypto/json.h` (`json-tape.h`), in the shapes such a backend could
take.

## Cleansing Sensitive Data

`CONFIG_CRYPTO_CLEANSE` (menuconfig: "Cleanse sensitive data after use")
zeroes keys, scalars and intermediate secrets once an operation is done with
them. It is on by default; the performance profiles turn it off:

```
make defconfig perf.config      # also perf-native.config, perf-rt.config
```

Plaintext that fails authentication is cleared either way.

## Build in Action

```
git clone git@github.com:n13l/crypto.git
cd crypto/
./bootstrap.sh          # init submodules (kbuild, hpc, openssl, aws-lc, rustls, yyjson, bats)
make menuconfig         # or: make defconfig
make -j$(nproc)
make check
```

`bootstrap.sh` initializes what a standalone build needs: `vendor/kbuild` (the
build system — `scripts/`, `arch/` and `os/` are committed symlinks into it),
`vendor/hpc` (the shared runtime, reached through the `hpc/` symlink), the
OpenSSL and aws-lc sources the default backends build against, yyjson for the
JSON transform and its unit test, rustls for the TLS benchmark, and the bats
framework for `make check` (`vendor/bats-*` are symlinks to the copies kbuild
pins).

![Demo](.github/assets/demo.gif)
