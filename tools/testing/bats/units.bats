#!/usr/bin/env bats
#
# One bats case per cmocka unit binary (tools/testing/selftests/units/Kbuild).
#
# Driving the units through bats keeps every result in the single TAP stream
# the shared runner (vendor/kbuild scripts/run-check.sh) aggregates: the runner
# discovers the built binaries and exports each as <NAME>_BIN; this suite is
# where they are run, reported and counted.
#
# The fallbacks below cover both layouts the crypto package is built in:
# standalone, where the object tree is ./obj, and hosted under a parent
# project, where it is <parent>/obj/crypto.

setup_file() {
    CRYPTO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../../.." && pwd)"
    export CRYPTO_ROOT
}

# unit_bin <TEST_NAME> - echo the path to a built unit binary, or nothing.
unit_bin() {
    local name="$1" var candidate
    var="$(echo "${name}" | tr '[:lower:]' '[:upper:]')_BIN"
    for candidate in \
        "${!var:-}" \
        "${CRYPTO_ROOT}/obj/tools/testing/selftests/units/${name}" \
        "${CRYPTO_ROOT}/../../obj/crypto/tools/testing/selftests/units/${name}"
    do
        [ -n "${candidate}" ] && [ -x "${candidate}" ] || continue
        echo "${candidate}"
        return 0
    done
    return 0
}

# run_unit <TEST_NAME> - run one cmocka group binary. On failure the cmocka
# output is forwarded to fd 3 so the failing group and assertion reach the
# check log; a passing unit stays quiet.
run_unit() {
    local bin
    bin="$(unit_bin "$1")"
    [ -n "${bin}" ] || skip "not built (make test)"

    run "${bin}"
    if [ "${status}" -ne 0 ]; then
        echo "${output}" >&3
    fi
    [ "${status}" -eq 0 ]
    [[ "${output}" != *"FAILED"* ]]
}

@test "units: wire cmocka group (crypto/wire.h bounds, guard-page backed)" {
    run_unit test_wire
}

@test "units: chachapoly cmocka group" {
    run_unit test_chachapoly
}

@test "units: gcm cmocka group" {
    run_unit test_gcm
}

@test "units: ccm cmocka group" {
    run_unit test_ccm
}

@test "units: group cmocka group" {
    run_unit test_group
}

@test "units: mlkem cmocka group (FIPS 203, aws-lc known answers)" {
    run_unit test_mlkem
}

@test "units: cipher_aes cmocka group" {
    run_unit test_cipher_aes
}

@test "units: cipher_chacha cmocka group" {
    run_unit test_cipher_chacha
}

@test "units: cipher_registry cmocka group" {
    run_unit test_cipher_registry
}

@test "units: cipher_sm4 cmocka group" {
    run_unit test_cipher_sm4
}

@test "units: cipher_aria cmocka group" {
    run_unit test_cipher_aria
}

@test "units: cipher_camellia cmocka group" {
    run_unit test_cipher_camellia
}

@test "units: cipher_legacy cmocka group" {
    run_unit test_cipher_legacy
}

@test "units: lv cmocka group" {
    run_unit test_lv
}

@test "units: tlv cmocka group (crypto/tlv.h, type-length-value formats)" {
    run_unit test_tlv
}

@test "units: unaligned cmocka group (byte order helpers)" {
    run_unit test_unaligned
}

@test "units: encoding cmocka group (base16, base64, CRC)" {
    run_unit test_encoding
}

@test "units: hpack cmocka group" {
    run_unit test_hpack
}

@test "units: qpack cmocka group" {
    run_unit test_qpack
}

@test "units: log cmocka group (log-capture.h, what a test reads the log with)" {
    run_unit test_log
}

@test "units: json cmocka group (crypto/json.h over yyjson)" {
    run_unit test_json
}

@test "units: asn1 cmocka group (crypto/asn1.h, DER)" {
    run_unit test_asn1
}

@test "units: x509 cmocka group (crypto/x509.h, certificates)" {
    run_unit test_x509
}

@test "units: keylog cmocka group" {
    run_unit test_keylog
}

@test "units: digest cmocka group" {
    run_unit test_digest
}

@test "units: hmac cmocka group" {
    run_unit test_hmac
}

@test "units: hkdf cmocka group" {
    run_unit test_hkdf
}

@test "units: prf cmocka group" {
    run_unit test_prf
}

@test "units: cleanse cmocka group (secrets left on the stack)" {
    run_unit test_cleanse
}

@test "units: modules cmocka group (every loadable module: loaded, checked, unloaded)" {
    run_unit test_modules
}

@test "units: registry cmocka group (what the families register with, looked up while written)" {
    run_unit test_registry
}

@test "units: static cmocka group (the built-in interface, against known answers)" {
    run_unit test_static
}

# indirect <object> [function-regex] - the functions of an object that call
# or jump through a register or through memory, which is what a pointer to a
# function is called with. The table of a switch is a jump of that kind too
# and is told apart by the scaled index that computes it. Only what the
# symbol table calls a function is looked at: assembly keeps its constants
# beside its code, and those disassemble into anything.
indirect() {
    local od="${OBJDUMP:-${CROSS_COMPILE:-}objdump}"
    {
        "${od}" -t "$1" 2>/dev/null | awk '$3 == "F" || $2 ~ /F$/ { print "F", $NF }'
        "${od}" -d --no-show-raw-insn "$1" 2>/dev/null
    } | awk -v want="${2:-}" '
        $1 == "F" && NF == 2 { isf[$2] = 1; next }
        /^[0-9a-f]+ <[^>]+>:$/ { fn = substr($2, 2, length($2) - 3); p1 = p2 = p3 = cur = ""; next }
        !isf[fn] || (want != "" && fn !~ want) { next }
        { p3 = p2; p2 = p1; p1 = cur; cur = $0 }
        # s390, which returns with br %r14, calls nothing with basr to %r0,
        # and jumps through a table with b and two registers
        /\tbr\t%r14[ \t]*$/ { next }
        /\tbasr\t%r[0-9]+,%r[1-9]/ { print fn; next }
        # aarch64, with its pointer-authenticating forms, and x86
        /\t(blr|blraa|blrab|blraaz|blrabz)\t/ || /\tcall[a-z]*[ \t]+\*/ { print fn; next }
        /\t(br|braa|brab|braaz|brabz)\t/ {
            if ((p1 p2 p3) !~ /(sxt[bhw]|uxt[bhw]) #2/) print fn
            next
        }
        /\tjmp[a-z]*[ \t]+\*/ {
            if ($0 !~ /\*[-0-9a-fx]*\(,%[a-z0-9]+,[48]\)/ &&
                (p1 p2 p3) !~ /movs[lw]q[ \t].*\(%[a-z0-9]+,%[a-z0-9]+,4\)/) print fn
        }
    ' | sort -u
}

# probes <binary> <prefix> - the probe functions of test_static, by prefix
probes() {
    "${OBJDUMP:-${CROSS_COMPILE:-}objdump}" -d --no-show-raw-insn "$1" 2>/dev/null |
    awk -v want="^$2" '/^[0-9a-f]+ <[^>]+>:$/ { fn = substr($2, 2, length($2) - 3); if (fn ~ want) print fn }'
}

@test "static: what is built in is called through no pointer to a function" {
    local bin found
    bin="$(unit_bin test_static)"
    [ -n "${bin}" ] || skip "not built (make test)"
    [ -n "$(probes "${bin}" main)" ] || skip "no objdump that reads this build"
    [ -n "$(probes "${bin}" static_)" ] || skip "nothing is built in"

    found="$(indirect "${bin}" '^static_')"
    if [ -n "${found}" ]; then
        echo "through a register: ${found}" >&3
    fi
    [ -z "${found}" ]
}

@test "static: what is not built in is dispatched, and only that" {
    local bin found
    bin="$(unit_bin test_static)"
    [ -n "${bin}" ] || skip "not built (make test)"
    [ -n "$(probes "${bin}" main)" ] || skip "no objdump that reads this build"
    [ -n "$(probes "${bin}" dispatch_)" ] || skip "nothing can be loaded: there is no dispatch"

    # the check above holds of something: each of these probes may be given an
    # algorithm that was loaded, and each has the call through its pointer
    found="$(indirect "${bin}" '^dispatch_')"
    [ "${found}" = "$(probes "${bin}" dispatch_ | sort -u)" ]
}

# Where nothing can be loaded the library itself calls through no pointer:
# what an algorithm is built over it calls by name - an HMAC its digest, a
# hybrid group its curve and its ML-KEM. The one call that is left is an
# enumeration of the registry calling the function it was given. transform/ is
# not looked at: it has no algorithms to dispatch to, and what it calls through
# a pointer is its caller's, the allocators of HPACK, QPACK and yyjson.
@test "static: the library calls through no pointer where nothing is loaded" {
    local bin dir lib found
    bin="$(unit_bin test_static)"
    [ -n "${bin}" ] || skip "not built (make test)"
    [ -n "$(probes "${bin}" main)" ] || skip "no objdump that reads this build"
    [ -z "$(probes "${bin}" dispatch_)" ] || skip "modules can be loaded: the registries dispatch"
    dir="$(dirname "${bin}")/../../../../modules"
    [ -f "${dir}/digest/built-in.o" ] || skip "no library beside the test"

    found="$(
        for lib in "${dir}"/*.o "${dir}"/*/built-in.o; do
            case "${lib}" in
            "${dir}/built-in.o" | "${dir}/transform/"*) continue ;;
            esac
            [ -f "${lib}" ] && indirect "${lib}"
        done | grep -v -x -e crypto_group_enum | sort -u || true
    )"
    if [ -n "${found}" ]; then
        echo "through a register: ${found}" >&3
    fi
    [ -z "${found}" ]
}
