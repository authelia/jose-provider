// SPDX-FileCopyrightText: 2019 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"

	"authelia.com/provider/jose"
)

func expand(args []string) error {
	fs := flag.NewFlagSet("expand", flag.ExitOnError)
	expandFormatFlag := fs.String("format", "", "Type of message to expand (JWS or JWE, defaults to JWE)")
	registerCommon(fs)
	_ = fs.Parse(args)

	bytes, err := readInput(*inFile)
	if err != nil {
		return err
	}

	input := string(bytes)

	var serialized string

	switch *expandFormatFlag {
	case "", "JWE":
		var jwe *jose.JSONWebEncryption

		jwe, err = jose.ParseEncrypted(input, allKeyAlgorithms, allContentEncryption)
		if err == nil {
			serialized = jwe.FullSerialize()
		}
	case "JWS":
		var jws *jose.JSONWebSignature

		jws, err = jose.ParseSigned(input, allSignatureAlgorithms)
		if err == nil {
			serialized = jws.FullSerialize()
		}
	default:
		return fmt.Errorf("unknown format %q, expected JWS or JWE", *expandFormatFlag)
	}

	if err != nil {
		return fmt.Errorf("unable to expand message: %w", err)
	}

	return writeOutput(*outFile, []byte(serialized+"\n"))
}
