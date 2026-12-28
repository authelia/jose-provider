// SPDX-FileCopyrightText: 2019 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package generator

import "io"

// Base64Reader wraps an input stream consisting of either standard or url-safe
// base64 data, and maps it to a raw (unpadded) standard encoding. This can be used
// to read any base64-encoded data as input, whether padded, unpadded, standard or
// url-safe.
type Base64Reader struct {
	In io.Reader
}

func (r Base64Reader) Read(p []byte) (n int, err error) {
	n, err = r.In.Read(p)

	for i := 0; i < n; i++ {
		switch p[i] {
		// Map - to +.
		case 0x2D:
			p[i] = 0x2B
		// Map _ to /.
		case 0x5F:
			p[i] = 0x2F
		// Strip =.
		case 0x3D:
			n = i
			break
		default:
		}
	}

	if n == 0 {
		err = io.EOF
	}

	return
}
