<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: Apache-2.0
-->

# JSON Object Signing and Encryption (JOSE)

<p align="center">
  <a href="https://pkg.go.dev/authelia.com/provider/jose"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Reference" src="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/authelia/jose-provider/actions/workflows/go.yml"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fauthelia%2Fjose-provider%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=dark&size=sm&variant=outline"><img alt="Build" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fauthelia%2Fjose-provider%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/authelia/jose-provider/tags"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fauthelia%2Fjose-provider.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=dark&size=sm&variant=outline"><img alt="GitHub Tag" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fauthelia%2Fjose-provider.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/authelia/jose-provider/blob/master/go.mod"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fauthelia%2Fjose-provider.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Version" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fauthelia%2Fjose-provider.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://codecov.io/gh/authelia/jose-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fauthelia%2Fjose-provider.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=dark&size=sm&variant=outline"><img alt="Codecov" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fauthelia%2Fjose-provider.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/authelia/jose-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fauthelia%2Fjose-provider.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=dark&size=sm&variant=outline"><img alt="OpenSSF Scorecard" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fauthelia%2Fjose-provider.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://www.apache.org/licenses/LICENSE-2.0"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/authelia/jose-provider/license.svg?logo=apache&logoColor=%23d22128&mode=dark&size=sm&variant=outline"><img alt="License" src="https://shieldcn.dev/github/authelia/jose-provider/license.svg?logo=apache&logoColor=%23d22128&mode=light&size=sm&variant=outline"></picture></a>
</p>

<p align="center">
  <img src=".github/assets/gopher.svg" alt="A gopher standing on a three part JSON Web Token, holding a sealed envelope and a key" width="280">
</p>

This library signs, verifies, encrypts and decrypts messages for Go with JSON Web Signature
([RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515)) and JSON Web Encryption
([RFC 7516](https://datatracker.ietf.org/doc/html/rfc7516)), and has their keys and JSON Web Tokens. It leaves finding,
storing and rotating keys to the application. It has no dependencies outside the standard library, apart from testify in
its tests. It is maintained by the [Authelia](https://www.authelia.com) team.

It is a fork of [go-jose](https://github.com/go-jose/go-jose) at commit
[8d4e64d](https://github.com/go-jose/go-jose/commit/8d4e64dd6193f330ff4babb4038c99c56974abff) which follows the
specifications closely, and the guidance for them such as the JSON Web Token Best Current Practices
([RFC 8725](https://datatracker.ietf.org/doc/html/rfc8725)). It is stricter than many other implementations, so it may
refuse input which they accept.

## Installation

```shell
go get authelia.com/provider/jose
```

The API may change until v1.0.0: before then a minor version may have breaking changes.

## Usage

### Tokens

Sign a JSON Web Token:

```go
signer, err := jose.NewSigner(
	jose.SigningKey{Algorithm: jose.ES256, Key: privateKey},
	(&jose.SignerOptions{}).WithType("JWT"),
)

raw, err := jwt.Signed(signer).Claims(jwt.Claims{
	Issuer:   "https://auth.example.com",
	Subject:  "john",
	Audience: jwt.Audience{"https://app.example.com"},
	Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
}).Serialize()
```

Verify it, and then check its claims. The algorithms which you accept are always yours to choose:

```go
token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
if err != nil {
	return err
}

var claims jwt.Claims

if err = token.Claims(publicKey, &claims); err != nil {
	return err
}

return claims.Validate(jwt.Expected{
	Issuer:      "https://auth.example.com",
	AnyAudience: jwt.Audience{"https://app.example.com"},
})
```

### Signatures

```go
object, err := signer.Sign([]byte("a message"))

serialized, err := object.CompactSerialize()

object, err = jose.ParseSignedCompact(serialized, []jose.SignatureAlgorithm{jose.ES256})

payload, err := object.Verify(publicKey)
```

### Encryption

```go
encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.ECDH_ES_A256KW, Key: publicKey}, nil)

object, err := encrypter.Encrypt([]byte("a secret"))

serialized, err := object.CompactSerialize()

object, err = jose.ParseEncryptedCompact(
	serialized,
	[]jose.KeyAlgorithm{jose.ECDH_ES_A256KW},
	[]jose.ContentEncryption{jose.A256GCM},
)

plaintext, err := object.Decrypt(privateKey)
```

### Keys

A `JSONWebKey` can be used wherever a key is needed, and a `JSONWebKeySet` to verify or decrypt. In a set, the key is
found by the `kid` of the message:

```go
set, err := jose.ParseJSONWebKeySet(data, nil)

err = token.Claims(set, &claims)
```

## Documentation

The official documentation of this library is its
[Go package documentation](https://pkg.go.dev/authelia.com/provider/jose). This README is only an overview.

| Subject                                                | Package                                                                          |
| ------------------------------------------------------ | -------------------------------------------------------------------------------- |
| Signatures, encryption and keys                        | [`jose`](https://pkg.go.dev/authelia.com/provider/jose)                          |
| What each algorithm needs                              | [`jose`](https://pkg.go.dev/authelia.com/provider/jose#hdr-Signature_algorithms) |
| JSON Web Tokens                                        | [`jwt`](https://pkg.go.dev/authelia.com/provider/jose/jwt)                       |
| Signing with a `crypto.Signer`, such as a hardware key | [`cryptosigner`](https://pkg.go.dev/authelia.com/provider/jose/cryptosigner)     |
| Messages on the command line                           | [`jose-util`](jose-util/README.md)                                               |

The packages have examples, such as [those of tokens](https://pkg.go.dev/authelia.com/provider/jose/jwt#pkg-examples).

## Interoperability

The tests read keys and messages which were made with [jose](https://github.com/panva/jose),
[jwcrypto](https://github.com/latchset/jwcrypto), [joserfc](https://github.com/authlib/joserfc),
[josekit](https://github.com/hidekatsu-izuno/josekit-rs) and [@hpke/jose](https://github.com/dajiaji/hpke-js), and the
examples of the specifications. The [documentation of the fixtures](test/fixtures/README.md) has the versions. Whether
those implementations can read what this library makes is not tested.

## Security

- Choose the algorithms you accept for each use, as few as possible. Never take them from the message.
- `Claims` of a token verifies its signature, but not its claims. Call `Validate` as well, with the issuer and audience
  you expect: a field of `Expected` which is empty is not checked, except that an empty `Time` is the current time.
- `UnsafeClaimsWithoutVerification` and the headers of a message which is not yet verified have what the sender wrote.
- Limit the size of untrusted input before you parse it, as this library does not. The size of RSA keys, and the number
  of certificates, signatures and recipients, have
  [limits](https://pkg.go.dev/authelia.com/provider/jose#hdr-Limits) which you can change.
- Never verify a message with a key it has itself, unless you trust that key for another reason.
- `RSA1_5`, `EdDSA` and compression are for compatibility. For something new use `RSA-OAEP-256` or `ECDH-ES`, and
  `Ed25519`.

## Go Version Support Policy

This library officially supports only the latest minor version of go. Older versions of go are not supported and are not
tested. This rule applies at the time of a published release.

This library is intended to be used with [Go Toolchains](https://go.dev/doc/toolchain) as indicated by the `toolchain`
directive in the `go.mod`. Go's own [compatibility promise](https://go.dev/doc/go1compat) usually makes upgrading the
toolchain painless.

This library handles a critical element of security in dependent projects, so we prefer security over backwards
compatibility wherever the two conflict.

## Feature Support

Legend: ✅ supported, 🟡 partially supported, ❌ not supported.

The Draft column names the revision implemented for a specification which is still a draft. It is empty for a published
one. Support for a draft is experimental: it may change incompatibly or be removed in any release. The
[package documentation](https://pkg.go.dev/authelia.com/provider/jose#hdr-Signature_algorithms) has each algorithm.

### JOSE

| Specification                                                                                       | Status | Draft      | Notes                                                                                            |
| --------------------------------------------------------------------------------------------------- | :----: | ---------- | ------------------------------------------------------------------------------------------------ |
| [RFC 7515: JSON Web Signature (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)                 |   ✅   |            | Compact and JSON, with several signatures and a detached payload                                 |
| [RFC 7516: JSON Web Encryption (JWE)](https://datatracker.ietf.org/doc/html/rfc7516)                |   ✅   |            | Compact and JSON, with several recipients, additional data and compression                       |
| [RFC 7517: JSON Web Key (JWK)](https://datatracker.ietf.org/doc/html/rfc7517)                       |   ✅   |            | Keys, sets and certificate chains. An `x5u` is not fetched                                       |
| [RFC 7518: JSON Web Algorithms (JWA)](https://datatracker.ietf.org/doc/html/rfc7518)                |   🟡   |            | No `none`, by design, and no RSA keys with more than two primes                                  |
| [RFC 7638: JWK Thumbprint](https://datatracker.ietf.org/doc/html/rfc7638)                           |   🟡   |            | Not for `oct` keys                                                                               |
| [RFC 7797: JWS Unencoded Payload Option](https://datatracker.ietf.org/doc/html/rfc7797)             |   ✅   |            |                                                                                                  |
| [RFC 8037: CFRG Elliptic Curves for JOSE](https://datatracker.ietf.org/doc/html/rfc8037)            |   🟡   |            | Ed25519 and X25519. No Ed448 or X448                                                             |
| [RFC 9864: Fully-Specified Algorithms](https://datatracker.ietf.org/doc/html/rfc9864)               |   🟡   |            | `Ed25519`. No `Ed448`                                                                            |
| [RFC 9964: ML-DSA for JOSE and COSE](https://datatracker.ietf.org/doc/html/rfc9964)                 |   ✅   |            | `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`                                                         |
| [Web Cryptography API](https://www.w3.org/TR/WebCryptoAPI/)                                         |   🟡   |            | Only the algorithms `RSA-OAEP-384` and `RSA-OAEP-512`                                            |
| [HPKE with JOSE](https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22)             |   🟡   | `draft-22` | `HPKE-0` to `HPKE-4` and `HPKE-7`, and with `-KE` except `HPKE-4-KE`. No X448                    |
| [Post-Quantum HPKE with JOSE](https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-pq-pqt-02) |   🟡   | `draft-02` | `HPKE-8-KE`, `HPKE-9-KE`, `HPKE-10-KE`, `HPKE-12-KE` and `HPKE-13-KE`. Not integrated encryption |

### Tokens

| Specification                                                                   | Status | Draft | Notes                                                                         |
| ------------------------------------------------------------------------------- | :----: | ----- | ----------------------------------------------------------------------------- |
| [RFC 7519: JSON Web Token (JWT)](https://datatracker.ietf.org/doc/html/rfc7519) |   ✅   |       | Signed, encrypted, and signed then encrypted. Registered claims are validated |

### Not Yet Supported: Published

| Specification                                                                      | Status | Draft | Notes    |
| ---------------------------------------------------------------------------------- | :----: | ----- | -------- |
| [RFC 8812: Algorithms for WebAuthn](https://datatracker.ietf.org/doc/html/rfc8812) |   ❌   |       | `ES256K` |

## Development

- `scripts/lint.sh` runs the linters.
- `go test ./...` runs the tests.
- The tests of `jose-util` need [cram](https://pypi.org/project/cram/). Its
  [README](jose-util/README.md#testing) has the command.

## License

[Apache-2.0](LICENSE)

This library is a derivative work of [go-jose](https://github.com/go-jose/go-jose), which is also under the Apache
License 2.0. Its license is kept in [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt), its copyright holders are listed
in [LICENSES/Apache-2.0.txt.license](LICENSES/Apache-2.0.txt.license), and their notices are kept in the files they
apply to. Every file states its copyright holders and license by the [REUSE](https://reuse.software) specification.

The examples from specifications in [test/fixtures](test/fixtures/README.md), which only tests use, are under the
[Revised BSD License](LICENSES/BSD-3-Clause.txt).

## Thanks

The mascot is based on the Go gopher, designed by [Renée French](https://reneefrench.blogspot.com/) and licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
