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

The Kconfig/Kbuild system supports two distinct build strategies that serve
opposite ends of the flexibility and performance spectrum:

### Dynamic Modules (`CONFIG_MODULES=y`)

When configured for dynamic module support, the library provides maximum
modularity and flexibility:

- Algorithm implementations are built as loadable shared objects (`.so`).
- Selected algorithms can still be built statically and inlined into the
  caller, retaining full optimization even when dynamic module support is
  enabled.
- Multiple implementations can coexist and be loaded at runtime.

### Static Build (`CONFIG_MODULES` disabled)

When everything is built statically, there is no additional cost:

- A single algorithm implementation is selected at configure time.
- Hot paths use branchless, constant-time access.
- Algorithms can be inlined directly into the caller, eliminating function call
  overhead entirely.
- A minimal build may still use regular function calls, but when optimized for
  speed the compiler is free to inline the full algorithm into the hot path,
  removing all branches and indirection.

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

The exception is the TLS key log reader (`modules/transform/keylog`). It reads
files and allocates memory, so it is not async-signal-safe: load it before
lookups begin, and do not call it from a signal handler.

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
- Architecture selection is handled at build time via Kconfig, not at runtime.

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
| HMAC | Via modules |
| HKDF | Via modules |
| PRF | Via modules |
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
modules/         algorithm implementations (static or dynamic)
  digest/        SHA-1, SHA-2, SHA-3 implementations
  hmac/          HMAC constructions
  hkdf/          HKDF key derivation
  prf/           pseudo-random functions
  kem/           key encapsulation (ML-KEM)
  group/         TLS key-exchange groups, ECDHE and ML-KEM hybrids
  transform/     symmetric transforms
arch/            architecture-specific support (x86, arm64, ...)
hpc/             high-performance computing primitives (compiler, memory, data structures)
vendor/          third-party sources (aws-lc, OpenSSL, rustls) and their options
tools/           correctness tools, and tests under tools/testing/
scripts/         build system support scripts
```

## Verified Cryptography

When `CONFIG_CRYPTO_VERIFIED=y` (menuconfig: "Crypto options"), only formally
verified or audited implementations are available for selection, whichever vendor
they come from. Currently that is the assembly aws-lc provides. This ensures that
the cryptographic core has been through rigorous formal verification.

## Vendor Libraries

How the vendored OpenSSL and rustls are configured and built, and the benchmarks
that need them, is set under "Vendor options" in menuconfig (`vendor/Kconfig`).
Which library's code an algorithm uses is chosen with the algorithm itself.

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
./bootstrap.sh          # init submodules (kbuild, hpc, openssl, aws-lc, rustls, bats)
make menuconfig         # or: make defconfig
make -j$(nproc)
make check
```

`bootstrap.sh` initializes what a standalone build needs: `vendor/kbuild` (the
build system — `scripts/`, `arch/` and `os/` are committed symlinks into it),
`vendor/hpc` (the shared runtime, reached through the `hpc/` symlink), the
OpenSSL and aws-lc sources the default backends build against, rustls for the
TLS benchmark, and the bats framework for `make check`.

![Demo](.github/assets/demo.gif)
