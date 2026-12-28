// SPDX-FileCopyrightText: 2019 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"
)

// Read input from file or stdin.
func readInput(path string) ([]byte, error) {
	var (
		bytes []byte
		err   error
	)

	if path != "" {
		bytes, err = os.ReadFile(path)
	} else {
		bytes, err = io.ReadAll(os.Stdin)
	}

	if err != nil {
		return nil, fmt.Errorf("unable to read input: %w", err)
	}

	return bytes, nil
}

// Write output to file or stdin.
func writeOutput(path string, data []byte) error {
	var err error

	if path != "" {
		err = os.WriteFile(path, data, 0644) //nolint:gosec // G306: keys are not written here, and others may read the messages.
	} else {
		_, err = os.Stdout.Write(data)
	}

	if err != nil {
		return fmt.Errorf("unable to write output: %w", err)
	}

	return nil
}

// Byte contents of key file.
func keyBytes() ([]byte, error) {
	if *keyFile == "" {
		return nil, fmt.Errorf("no key file provided. See -h for usage")
	}

	keyBytes, err := os.ReadFile(*keyFile)
	if err != nil {
		return nil, fmt.Errorf("unable to read key file: %w", err)
	}

	return keyBytes, nil
}

// Write new file to current dir.
func writeNewFile(filename string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}

	n, err := f.Write(data)
	if err == nil && n < len(data) {
		err = io.ErrShortWrite
	}

	if err1 := f.Close(); err == nil {
		err = err1
	}

	return err
}
