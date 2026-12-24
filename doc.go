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
*/
package jose
