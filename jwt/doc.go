// SPDX-FileCopyrightText: 2017 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

/*
Package jwt provides an implementation of the JSON Web Token standard.

A token is signed, encrypted, or signed and then encrypted, which is a nested
token. Parsing a token and reading its claims with a key does not validate the
claims. [Claims.Validate] does, for the registered claims "iss", "sub", "aud",
"exp", "nbf", "iat" and "jti".
*/
package jwt
