package piidetect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// A value straddling a read or a window edge is masked once, whole: the
// stream's output is Redact's on the whole text, at every offset across the
// edges, whatever size the reads come in.
func TestRedactStreamAcrossWindowEdges(t *testing.T) {
	ctx := context.Background()
	chain := New()
	const chunk, reach = 256, 128
	filler := strings.Repeat("lorem ipsum dolor sit amet, ", 40) // 1120 bytes
	readers := map[string]func(string) io.Reader{
		"whole":    func(s string) io.Reader { return strings.NewReader(s) },
		"one byte": func(s string) io.Reader { return iotest.OneByteReader(strings.NewReader(s)) },
		"halves":   func(s string) io.Reader { return iotest.HalfReader(strings.NewReader(s)) },
	}
	step := 1
	if raceEnabled {
		step = 5
	}
	for _, tc := range []struct{ value, placeholder string }{
		{"SSN 078 05 1120", "[SSN]"}, // label-cued, spaced: the label is read from context
		{"4111 1111 1111 1111", "[CREDIT_CARD]"},
		{"jane.doe@example.org", "[EMAIL]"},
	} {
		for k := 0; k < chunk+2*reach+len(tc.value); k += step {
			text := filler[:k] + " " + tc.value + " " + filler[:300]
			want, err := chain.Redact(ctx, text)
			if err != nil || strings.Count(want, tc.placeholder) != 1 {
				t.Fatalf("Redact at %d: %q, %v", k, want, err)
			}
			for name, r := range readers {
				var out strings.Builder
				if err := chain.redactStream(ctx, &out, r(text), nil, chunk, reach); err != nil {
					t.Fatalf("%s at %d: %v", name, k, err)
				}
				if out.String() != want {
					t.Fatalf("%s reads, %q at %d:\n got %q\nwant %q", name, tc.value, k, out.String(), want)
				}
			}
		}
	}

	// The real window sizes, over values at many offsets around each edge.
	var doc strings.Builder
	for i := 0; doc.Len() < 2*streamChunk+3*StreamReach; i++ {
		fmt.Fprintf(&doc, "row %d: SSN 078-05-1120, mail jane.doe@example.org, card 4111 1111 1111 1111\n", i)
	}
	want, _ := chain.Redact(ctx, doc.String())
	var out strings.Builder
	if err := chain.RedactStream(ctx, &out, iotest.HalfReader(strings.NewReader(doc.String()))); err != nil {
		t.Fatal(err)
	}
	if out.String() != want {
		t.Fatal("RedactStream over three windows differs from Redact")
	}

	// A value longer than the reach, found only after its start went out, is
	// masked from the edge on and reported.
	if err := chain.SetPatternPack([]PatternRule{{ID: "long", Type: "LONG_KEY", Regex: `KEY-A{300}`, Confidence: 0.9}}); err != nil {
		t.Fatal(err)
	}
	text := strings.Repeat("x ", 150) + "KEY-" + strings.Repeat("A", 300) + strings.Repeat(" y", 200)
	out.Reset()
	err := chain.redactStream(ctx, &out, strings.NewReader(text), nil, chunk, reach)
	if !errors.Is(err, ErrValueAcrossWindow) {
		t.Fatalf("value longer than the reach: err %v, want ErrValueAcrossWindow", err)
	}
	// The first window wrote through byte 384: the label and 80 of the A's.
	if !strings.Contains(out.String(), "KEY-"+strings.Repeat("A", 80)+"[LONG_KEY] y") {
		t.Fatalf("value longer than the reach: not masked from the edge on: %q", out.String())
	}
}
