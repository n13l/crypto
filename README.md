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

struct digest d;                        /* any digest of the build, by id */
digest_init(&d, ALGORITHM_SHA2_256);

x25519_keygen(priv, pub);               /* a group, by name */
group_derive(GROUP_X25519, priv, peer, 32, secret);    /* or by code point */
```

- The call is bound where it is written: a direct call, or the body itself
  when optimizing for speed. No pointer to a function is loaded or called.
- By id it is a `switch` over the algorithms of the build, which a constant id
  folds to the one case.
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
caller asks the family's registry and calls through the answer:

```c
struct crypto_module *mod;
int rc = crypto_module_load("/path/sha2-aws-armv8.so", &mod);

struct digest_algorithm *sha = crypto_digest_get(ALGORITHM_SHA2_256);
sha->hash(msg, len, out);
crypto_digest_put(sha);

rc = crypto_module_unload(mod);         /* -CRYPTO_E_BUSY while it is held */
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
- `digest_init()`, `group_keygen()` and the other calls by id reach a loaded
  algorithm too: what the build does not have is looked up in the registry.

### Both at once

What is built in registers as well, so a build can have a portable SHA-1 built
in and load an accelerated one beside it:

- `crypto_digest_by_id(ALGORITHM_SHA1_160)` answers the accelerated one while
  it is loaded, and the built-in one again when it is unloaded. Everything
  that dispatches follows: the HMAC, HKDF and PRF modules, and any caller that
  asks the registry.
- A call that named SHA-1 when the program was compiled stays the built-in
  code. That is what built in means; a program that wants the choice made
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
  transform/     encodings and file formats: HPACK, QPACK, JSON, ASN.1, TLS key log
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
        REQUIRE_ASN1_SEQ(doc, seq, {            /* Ecdsa-Sig-Value */
                REQUIRE_ASN1_BIGNUM(seq, r, rlen, { ... });
                REQUIRE_ASN1_BIGNUM(seq, s, slen, { ... });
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
copies, and nothing to link. A `VISIT_ASN1_*` visitor is for a member that may
be absent, its `REQUIRE_ASN1_*` twin for one that may not; the first thing
wrong with a document is kept, in the document. Only DER is read. BER's other
ways of writing the same value are refused, not tolerated.

What is too large to inline — `asn1_check()` for a whole document, times, and
OIDs and elements as text — is the transform module
(`CONFIG_CRYPTO_TRANSFORM_ASN1`, off by default, about 5 KB, no libc).
`tools/testing/perf/asn1` times the visitors against a callback walk of the
same certificate.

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
REQUIRE_ASN1_SEQ(doc, seq, {
        assert_logged(TRACED("asn1 SEQUENCE(29)\n"));
        REQUIRE_ASN1_OID(seq, oid, size, { });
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
