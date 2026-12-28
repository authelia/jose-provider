// SPDX-FileCopyrightText: 2019 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
)

var (
	// Util-wide flags.
	keyFile *string
	inFile  *string
	outFile *string
)

func registerCommon(fs *flag.FlagSet) {
	keyFile = fs.String("key", "", "Path to key file (if applicable, PEM, DER or JWK format)")
	inFile = fs.String("in", "", "Path to input file (if applicable, stdin if missing)")
	outFile = fs.String("out", "", "Path to output file (if applicable, stdout if missing)")
}

func main() {
	subCommands := map[string]struct {
		desc string
		run  func(args []string) error
	}{
		"encrypt": {
			desc: "Encrypt a plaintext, output ciphertext",
			run:  encrypt,
		},
		"decrypt": {
			desc: "Decrypt a ciphertext, output plaintext",
			run:  decrypt,
		},
		"sign": {
			desc: "Sign a payload, output signed message",
			run:  sign,
		},
		"verify": {
			desc: "Verify a signed message, output payload",
			run:  verify,
		},
		"expand": {
			desc: "Expand JOSE object to JSON Serialization format",
			run:  expand,
		},
		"generate-key": {
			desc: "Generate a public/private key pair in JWK format",
			run:  generate,
		},
	}

	usage := func() {
		fmt.Fprintf(os.Stdout, "Usage: jose-utils [subcommand]\nSubcommands:\n")

		for name, command := range subCommands {
			fmt.Fprintf(os.Stdout, "  %s\n", name)
			fmt.Fprintf(os.Stdout, "\t%s\n", command.desc)
		}

		fmt.Fprintf(os.Stdout, "Pass -h to each subcommand for more information")
		os.Exit(1)
	}

	if len(os.Args) < 2 {
		usage()
	}

	cmd, ok := subCommands[os.Args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, "invalid subcommand %s\n", os.Args[1])
		usage()
	}

	err := cmd.run(os.Args[2:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error running command: %s\n", err)
		os.Exit(1)
	}
}
