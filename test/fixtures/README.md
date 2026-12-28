<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: Apache-2.0
-->

# Fixtures

Keys and messages for the tests, in a directory for what they come from. The layout of the JSON files is our own. Those
with a `source` say what they were taken from or made with.

## Specifications

The examples are under the [Revised BSD License](../../LICENSES/BSD-3-Clause.txt), as the
[Trust Legal Provisions](https://trustee.ietf.org/documents/trust-legal-provisions/) of the IETF have it for code.

| Directory                         | From                                                                                                        |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `rfc7515`                         | [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515) Appendices A and E                                |
| `rfc7516`                         | [RFC 7516](https://datatracker.ietf.org/doc/html/rfc7516) Appendix A                                        |
| `rfc7517`                         | [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517) Section 3 and Appendices A, B and C               |
| `rfc7519`                         | [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519) Sections 3.1 and 6.1, and Appendix A              |
| `rfc7520`                         | [RFC 7520](https://datatracker.ietf.org/doc/html/rfc7520), from the [JOSE cookbook][cookbook]               |
| `rfc7638`                         | [RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638) Section 3.1                                       |
| `rfc7797`                         | [RFC 7797](https://datatracker.ietf.org/doc/html/rfc7797) Section 4                                         |
| `rfc8037`                         | [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037) Appendix A                                        |
| `rfc9964`                         | [RFC 9964](https://datatracker.ietf.org/doc/html/rfc9964) Appendix A.1                                      |
| `draft-ietf-jose-hpke-encrypt-22` | [The draft](https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22) Appendix A, unfolded     |
| `draft-ietf-jose-hpke-pq-pqt-02`  | The [vectors][pq-pqt] which [the draft][pq-pqt-02] refers to in Appendix A, which are those there, unfolded |

## Implementations

Keys and messages which were made with another implementation, to test that this library can read them.

| Directory    | Made with                                                           |
| ------------ | ------------------------------------------------------------------- |
| `hpke-jose`  | `@hpke/jose` 0.1.0 of [hpke-js](https://github.com/dajiaji/hpke-js) |
| `josekit`    | [josekit](https://github.com/hidekatsu-izuno/josekit-rs) 0.11.1     |
| `joserfc`    | [joserfc](https://github.com/authlib/joserfc) 1.8.0                 |
| `jwcrypto`   | [jwcrypto](https://github.com/latchset/jwcrypto) 1.6.4              |
| `panva-jose` | [jose](https://github.com/panva/jose) 6.3.1                         |

`panva-jose/leading-zeros.json` has keys, signatures and shared secrets which were searched for until they started with
a zero octet, as those are prone to mistakes in the padding.

The programs which made these files were not kept, so there is no script to make them again. No test runs another
implementation, and what these implementations make of the output of this library is not recorded.

[cookbook]: https://github.com/ietf-jose/cookbook
[pq-pqt]: https://github.com/panva/draft-jose-hpke-pq-pqt/blob/main/examples/jose-vectors.json
[pq-pqt-02]: https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-pq-pqt-02
