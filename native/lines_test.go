package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestLines(t *testing.T) {
	for _, c := range []struct {
		src                string
		first, last, limit int
		want               string
	}{
		{"", 1, 0, 100, "(empty range 1-0 of 0 lines)"},
		{"a\r\n\r\n汉字\n", 2, 0, 100, "2: \n3: 汉字\n[lines 2-3 of 3]"},
		{"a\nb\nc", 1, 2, 100, "1: a\n2: b\n[lines 1-2 of 3]"},
		{"a\n", 10, 0, 100, "(empty range 10-1 of 1 lines)"},
		{"😀中x", 1, 0, 4, "1: 😀\n... [truncated 2 chars]\n[lines 1-1 of 1]"},
	} {
		var out bytes.Buffer
		if err := render(strings.NewReader(c.src), &out, c.first, c.last, c.limit); err != nil || out.String() != c.want {
			t.Errorf("render: %v, got %q, want %q", err, out.String(), c.want)
		}
	}
}

func TestFallback(t *testing.T) {
	for _, src := range []string{"a\rb", "a\u2028b", "\xff", strings.Repeat("x", 180000)} {
		var out bytes.Buffer
		if render(strings.NewReader(src), &out, 1, 0, 100) == nil || out.Len() != 0 {
			t.Error("must return to the reference reader without partial output")
		}
	}
}
