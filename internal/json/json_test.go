// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package json

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnmarshalMatchesNamesCaseSensitively(t *testing.T) {
	type target struct {
		Alpha string `json:"alpha"`
		Beta  string
	}

	testCases := []struct {
		name     string
		have     string
		expected target
	}{
		{"ShouldMatchTag", `{"alpha":"a"}`, target{Alpha: "a"}},
		{"ShouldMatchFieldName", `{"Beta":"b"}`, target{Beta: "b"}},
		{"ShouldNotMatchUpperTag", `{"ALPHA":"a"}`, target{}},
		{"ShouldNotMatchTitleTag", `{"Alpha":"a"}`, target{}},
		{"ShouldNotMatchLowerFieldName", `{"beta":"b"}`, target{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual target

			require.NoError(t, Unmarshal([]byte(tc.have), &actual))
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestUnmarshalRejects(t *testing.T) {
	type target struct {
		A   RawMessage
		Map map[int]string
	}

	const duplicate = "duplicate object member name"

	testCases := []struct {
		name string
		have string
		err  string
	}{
		{"ShouldRejectDuplicate", `{"k":1,"k":2}`, duplicate},
		{"ShouldRejectDuplicateNull", `{"k":1,"k":null}`, duplicate},
		{"ShouldRejectDuplicateField", `{"A":1,"A":2}`, duplicate},
		{"ShouldRejectDuplicateEscaped", `{"k":1,"\u006b":2}`, duplicate},
		{"ShouldRejectDuplicateInUnknownField", `{"x":[{"k":1,"k":2}]}`, duplicate},
		{"ShouldRejectDuplicateInRawMessage", `{"A":[{"k":1,"k":2}]}`, duplicate},
		{"ShouldRejectKeysConvertingToTheSameKey", `{"Map":{"1":"a","01":"b"}}`, ""},
		{"ShouldRejectInvalidUTF8", "{\"x\":\"a\xffb\"}", ""},
		{"ShouldRejectInvalidUTF8InRawMessage", "{\"A\":\"a\xffb\"}", ""},
		{"ShouldRejectLoneSurrogate", `{"x":"\ud800"}`, ""},
		{"ShouldRejectLoneSurrogateInName", `{"x":{"\udc00":1}}`, ""},
		{"ShouldRejectLoneSurrogateInRawMessage", `{"A":"\ud83dx"}`, ""},
		{"ShouldRejectTrailingData", `{} {}`, ""},
		{"ShouldRejectTooDeep", `{"x":` + strings.Repeat("[", 10000) + strings.Repeat("]", 10000) + `}`, ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := Unmarshal([]byte(tc.have), &target{})
			assert.ErrorContains(t, err, tc.err)
		})
	}

	assert.NoError(t, Unmarshal([]byte(`{"k":{"k":1},"x":[{"k":1},{"k":2}],"A":"\ud83d\ude00"}`), &target{}))
}

func TestUnmarshalNumbers(t *testing.T) {
	const have = `{"a":9007199254740993,"b":[1.50],"c":"1"}`

	var actual map[string]any

	require.NoError(t, UnmarshalUseNumber([]byte(have), &actual))
	assert.Equal(t, map[string]any{"a": Number("9007199254740993"), "b": []any{Number("1.50")}, "c": "1"}, actual)

	actual = nil

	require.NoError(t, Unmarshal([]byte(`{"a":2}`), &actual))
	assert.Equal(t, map[string]any{"a": float64(2)}, actual)

	assert.Error(t, UnmarshalUseNumber([]byte(`{"a":{"k":1,"k":2}}`), &actual))
}

// The representation of the types callers supply is part of the tokens they produce, so it must not follow the version 2
// defaults.
func TestMarshalKeepsTypeRepresentations(t *testing.T) {
	type claims struct {
		Int      int            `json:"int,omitempty"`
		Bool     bool           `json:"bool,omitempty"`
		Slice    []string       `json:"slice"`
		Map      map[string]int `json:"map"`
		Array    [2]byte        `json:"array"`
		Duration time.Duration  `json:"duration"`
		HTML     string         `json:"html"`
	}

	actual, err := Marshal(claims{HTML: "<&>"})
	require.NoError(t, err)
	assert.Equal(t, `{"slice":null,"map":null,"array":[0,0],"duration":0,"html":"\u003c\u0026\u003e"}`, string(actual))
}

func TestMarshalSortsMaps(t *testing.T) {
	for range 20 {
		actual, err := Marshal(map[string]int{"d": 4, "b": 2, "a": 1, "c": 3, "e": 5})
		require.NoError(t, err)
		require.Equal(t, `{"a":1,"b":2,"c":3,"d":4,"e":5}`, string(actual))
	}
}

func TestMarshalRejects(t *testing.T) {
	testCases := []struct {
		name string
		have any
	}{
		{"ShouldRejectInvalidUTF8", "a\xffb"},
		{"ShouldRejectInvalidUTF8Key", map[string]int{"a\xffb": 1}},
		{"ShouldRejectDuplicateInRawMessage", RawMessage(`{"k":1,"k":2}`)},
		{"ShouldRejectInvalidNumber", Number("1x")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Marshal(tc.have)
			assert.Error(t, err)
		})
	}
}
