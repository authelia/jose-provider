// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package json is the JSON encoding used for JOSE messages and JWT claims.
//
// It is encoding/json/v2 with the strict parsing that version defaults to, and the Go type representations of
// encoding/json. The strictness is what JOSE needs: RFC 7515 Section 4 and RFC 7519 Section 4 have a repeated member
// name rejected, names compare case-sensitively, and a string which is not valid Unicode is an error rather than being
// replaced, which would let distinct strings on the wire decode as the same value. The type representations are kept
// because callers supply their own claims and header types, and under the version 2 rules for "omitempty", nil slices
// and durations those types would silently produce different tokens.
package json

import (
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

// Number is a JSON number literal.
type Number = jsonv1.Number

// RawMessage is a raw encoded JSON value.
type RawMessage = jsontext.Value

var options = json.JoinOptions(
	jsonv1.DefaultOptionsV1(),
	json.MatchCaseInsensitiveNames(false),
	jsontext.AllowDuplicateNames(false),
	jsontext.AllowInvalidUTF8(false),
)

var useNumber = json.WithUnmarshalers(json.UnmarshalFromFunc(func(dec *jsontext.Decoder, v *any) error {
	if dec.PeekKind() != '0' {
		return errors.ErrUnsupported
	}

	number, err := dec.ReadValue()
	if err != nil {
		return err
	}

	*v = Number(number)

	return nil
}))

// Marshal returns the JSON encoding of v. The members of a map are sorted, so equal values have equal encodings.
func Marshal(v any) ([]byte, error) {
	return json.Marshal(v, options)
}

// Unmarshal parses the JSON encoded data into v.
func Unmarshal(data []byte, v any) error {
	return json.Unmarshal(data, v, options)
}

// UnmarshalUseNumber is Unmarshal, except that a number decoded into an interface value is a Number rather than a
// float64, so that it keeps its precision.
func UnmarshalUseNumber(data []byte, v any) error {
	return json.Unmarshal(data, v, options, useNumber)
}
