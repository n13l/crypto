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

@test "units: modules cmocka group (every loadable module)" {
    run_unit test_modules
}
