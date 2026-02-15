/*
 * s2n-bignum's Keccak-f[1600] (HOL Light proved), renamed so that it can be
 * linked next to the aws-lc SHA-3 digest backend, which assembles the same file
 * under its own name.
 */
#define sha3_keccak_f1600 mlkem_keccak_f1600
#include "../../../../../vendor/aws-lc/third_party/s2n-bignum/s2n-bignum-imported/x86_att/sha3/sha3_keccak_f1600.S"
