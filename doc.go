// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

/*
Package jose aims to provide an implementation of the Javascript Object Signing
and Encryption set of standards. It implements encryption and signing based on
the JSON Web Encryption and JSON Web Signature standards, with optional JSON Web
Token support available in a sub-package. The library supports both the compact
and JWS/JWE JSON Serialization formats, and has optional support for multiple
recipients.

ML-DSA (FIPS 204) signing and verification, and the AKP JSON Web Key type, are
defined by RFC 9964 and require Go 1.27 or later. On earlier toolchains the
ML-DSA algorithms are recognized but unusable, and AKP keys fail to parse with
ErrUnsupportedKeyType.

The HPKE-0-KE, HPKE-1-KE, HPKE-2-KE and HPKE-7-KE key management algorithms use
HPKE with EC keys, and HPKE-3-KE uses it with X25519 keys. The HPKE-0, HPKE-1,
HPKE-2, HPKE-3, HPKE-4 and HPKE-7 algorithms use the same keys, but encrypt the
plaintext itself rather than a content encryption key, so they are used without a
ContentEncryption. A key should be used with only one of these algorithms, and
not with others such as ECDH-ES as well. They are experimental: they implement
draft-ietf-jose-hpke-encrypt-22, which is not yet an RFC, and may change
incompatibly or be removed in any release.

The HPKE-8-KE, HPKE-9-KE, HPKE-10-KE, HPKE-12-KE and HPKE-13-KE key management
algorithms provide post-quantum encryption with ML-KEM, alone or combined with an
elliptic curve, using the keys of the crypto/hpke package. They are experimental:
they implement draft-ietf-jose-hpke-pq-pqt-02, which is not yet an RFC, and may
change incompatibly or be removed in any release.

# Untrusted input

This package does not limit the size of the messages, tokens, keys or key sets it
parses. All of the input is decoded before any signature is verified or anything
is decrypted, so the time and memory this takes is chosen by whoever sent it. An
application which accepts input from an untrusted source should limit its size
before parsing it, for example with http.MaxBytesReader, to the largest it
expects to receive.
*/
package jose
