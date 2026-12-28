// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

/*
Package jose aims to provide an implementation of the JSON Object Signing and
Encryption (JOSE) set of standards. It implements encryption and signing based on
the JSON Web Encryption and JSON Web Signature standards, with optional JSON Web
Token support available in a sub-package. The library supports both the compact
and JWS/JWE JSON Serialization formats, and has optional support for multiple
recipients.

It aims to accept anything it produces, and to refuse anything a specification
does not permit, both when parsing and when producing a token or key. This makes
it stricter than many other implementations, so it may reject input which they
accept.

# Serializations

A JWS can have a detached payload in either serialization, as RFC 7515 Appendix F
describes, or an unencoded one with the "b64" header parameter of RFC 7797. That
is the only critical extension which is supported in a JWS, and there is none in
a JWE. A JWE can have additional authenticated data, but not in the compact
serialization, and can be compressed with DEFLATE.

# Signature algorithms

These are defined by RFC 7518 unless another specification is named:

  - HS256, HS384 and HS512 need a key at least as long as the output of the hash.
  - RS256, RS384, RS512, PS256, PS384 and PS512 need an RSA modulus of
    2048 to 8192 bits, which are the default [Limits].
  - ES256, ES384 and ES512 need a key on P-256, P-384 and P-521 respectively.
  - Ed25519 is defined by RFC 9864, and is preferred for new integrations. EdDSA
    is defined by RFC 8037 and deprecated by RFC 9864. It is supported for
    compatibility, with Ed25519 keys only.
  - ML-DSA-44, ML-DSA-65 and ML-DSA-87 are defined by RFC 9964.

An unsecured JWS, which has the algorithm "none", is not supported by design.
Neither are ES256K of RFC 8812 and Ed448.

# Key management algorithms

These are defined by RFC 7518 unless another specification is named:

  - RSA1_5, RSA-OAEP and RSA-OAEP-256 need an RSA modulus of 2048 to 8192 bits, as
    do RSA-OAEP-384 and RSA-OAEP-512, which the Web Cryptography API defines.
  - A128KW, A192KW, A256KW, A128GCMKW, A192GCMKW and A256GCMKW.
  - dir is for a single recipient.
  - ECDH-ES is for a single recipient, and ECDH-ES+A128KW, ECDH-ES+A192KW and
    ECDH-ES+A256KW are for any number. They need a key on P-256, P-384 or P-521,
    or an X25519 key as defined by RFC 8037. X448 is not supported.
  - PBES2-HS256+A128KW, PBES2-HS384+A192KW and PBES2-HS512+A256KW need a "p2c"
    from 1,000 to 1,000,000.
  - Those which use HPKE are experimental, and are described below. Integrated
    encryption with ML-KEM, such as HPKE-8, is not supported.

The content encryption algorithms are A128CBC-HS256, A192CBC-HS384,
A256CBC-HS512, A128GCM, A192GCM and A256GCM.

# Keys

A JWK can have an RSA key with two primes, an EC key on P-256, P-384 or P-521, an
OKP key for Ed25519 or X25519, an oct key, or an AKP key for ML-DSA or HPKE. An
AKP key for HPKE needs its Algorithm to be set. The "use", "key_ops" and "alg" of
a JWK are enforced when it is used. Its certificate chain and thumbprints are
checked against each other, but "x5u" is not dereferenced. The JWK Thumbprint of
RFC 7638 is not computed for oct keys.

A key which is held elsewhere, such as by hardware, is used through interfaces
such as [OpaqueSigner]. The cryptosigner package has one for a [crypto.Signer].

# ML-DSA and HPKE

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
incompatibly or be removed in any release. HPKE-5, HPKE-6 and HPKE-5-KE are not
supported, as they need X448.

The HPKE-8-KE, HPKE-9-KE, HPKE-10-KE, HPKE-12-KE and HPKE-13-KE key management
algorithms provide post-quantum encryption with ML-KEM, alone or combined with an
elliptic curve, using the keys of the crypto/hpke package. They are experimental:
they implement draft-ietf-jose-hpke-pq-pqt-02, which is not yet an RFC, and may
change incompatibly or be removed in any release.

# Limits

These limits are enforced by default, and can be changed for each use with the
[Limits] type. A field which is not set has its default:

  - MinRSAModulusBits is 2048: the bits in the modulus of any RSA key, or of a
    certificate of a verified chain.
  - MaxRSAModulusBits is 8192: the bits in the modulus of any RSA public or
    private key, or certificate.
  - MaxCertificateChainDepth is 10: the certificates in an "x5c" value or a
    verified chain, including the leaf and the root.
  - MaxSignatures is 32: the signatures in a JWS.
  - MaxRecipients is 32: the recipients of a JWE.
  - MaxRSADecryptions is 32, or MaxRecipients if that is larger: the RSA
    operations to decrypt a JWE. One with an 8192-bit key counts as 8.

The options of [NewSigner], [NewEncrypter] and [ParseJSONWebKeySet] have a Limits
field, and the other functions accept [WithLimits]. The limits a message is
parsed with also apply to verifying or decrypting it:

	token, err := jwt.ParseSigned(raw, algorithms, jose.WithLimits(jose.Limits{MaxRSAModulusBits: 4096}))

A key does not keep the limits it was parsed with. [UnmarshalJSONWebKey] and
[MarshalJSONWebKey] accept limits for a single key, as the methods used by
encoding/json cannot.

# Untrusted input

This package does not limit the size of the messages, tokens, keys or key sets it
parses. All of the input is decoded before any signature is verified or anything
is decrypted, so the time and memory this takes is chosen by whoever sent it. An
application which accepts input from an untrusted source should limit its size
before parsing it, for example with [http.MaxBytesReader], to the largest it
expects to receive.
*/
package jose
