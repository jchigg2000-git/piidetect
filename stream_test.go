package piidetect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"testing/iotest"
)

// streamed runs redactStream with the given window sizes (0 for the real
// ones) over text read through r.
func streamed(t *testing.T, chain *Chain, r io.Reader, chunk, reach int) (string, error) {
	t.Helper()
	if chunk == 0 {
		chunk, reach = streamChunk, streamReach
	}
	var out strings.Builder
	err := chain.redactStream(context.Background(), &out, r, nil, chunk, reach)
	if err != nil && !errors.Is(err, ErrNoSafeBoundary) {
		t.Fatalf("stream failed for another reason: %v", err)
	}
	return out.String(), err
}

// A stream's output is Redact's on the whole text, or its error says it may
// not be: never a value written in the clear with a nil error. Exact wherever
// a safe boundary occurs, at every offset across the window edges and
// whatever size the reads come in.
func TestRedactStreamMatchesRedact(t *testing.T) {
	ctx := context.Background()
	chain := New()
	redact := func(text string) string {
		want, err := chain.Redact(ctx, text)
		if err != nil {
			t.Fatal(err)
		}
		return want
	}
	readers := []func(string) io.Reader{
		func(s string) io.Reader { return strings.NewReader(s) },
		func(s string) io.Reader { return iotest.OneByteReader(strings.NewReader(s)) },
		func(s string) io.Reader { return iotest.HalfReader(strings.NewReader(s)) },
	}
	const chunk, reach = 512, 256

	t.Run("value at every offset", func(t *testing.T) {
		filler := strings.Repeat("lorem ipsum dolor sit amet\n", 60)
		step := 1
		if raceEnabled {
			step = 7
		}
		for _, value := range []string{"SSN 078 05 1120", "4111 1111 1111 1111", "jane.doe@example.org", "MRN:\n4481920"} {
			for k := 0; k < chunk+2*reach; k += step {
				text := filler[:k] + " " + value + " " + filler[:400]
				want := redact(text)
				for i, r := range readers {
					got, err := streamed(t, chain, r(text), chunk, reach)
					if err != nil || got != want {
						t.Fatalf("reader %d, %q at %d: err %v\n got %q\nwant %q", i, value, k, err, got, want)
					}
				}
			}
		}
	})

	// The foreman's two leaks, at the real window sizes: a card inside a run
	// of four-digit groups, which pair up by where a scan starts, and an
	// escaped line break behind a run of backslashes, which pair up the same
	// way. On one line there is no safe boundary, and the stream says so;
	// split into lines, it is exact.
	groups := strings.Repeat("1234 ", 2000)
	card := groups + "4111 1111 1111 1111 " + groups
	slash := "x" + strings.Repeat(`\`, 10001) + "n078-05-1120"
	for name, tc := range map[string]struct{ text, mark string }{
		"card in digit groups":    {strings.Repeat("a ", 30000) + card + strings.Repeat("b ", 30000), "[CREDIT_CARD]"},
		"backslash parity":        {strings.Repeat("a ", 30000) + slash + strings.Repeat(" b", 30000), "[SSN]"},
		"card in digit groups/nl": {strings.Repeat("a a a\n", 10000) + card + "\n" + strings.Repeat("b b b\n", 10000), "[CREDIT_CARD]"},
		"backslash parity/nl":     {strings.Repeat("a a a\n", 10000) + slash + "\n" + strings.Repeat("b b b\n", 10000), "[SSN]"},
	} {
		t.Run(name, func(t *testing.T) {
			want := redact(tc.text)
			if !strings.Contains(want, tc.mark) {
				t.Fatalf("Redact itself misses the value")
			}
			got, err := streamed(t, chain, iotest.HalfReader(strings.NewReader(tc.text)), 0, 0)
			if strings.HasSuffix(name, "/nl") && err != nil {
				t.Fatalf("lines: %v", err)
			}
			if err == nil && got != want {
				t.Fatalf("nil error, output differs from Redact; has %s: %v", tc.mark, strings.Contains(got, tc.mark))
			}
		})
	}

	// Adversarial streams from a fixed seed: runs that chain matches or
	// escapes, values with their labels, separators before line breaks, and
	// encodings, each read in small windows.
	t.Run("generated", func(t *testing.T) {
		pieces := []string{
			"lorem ", "ipsum ", " ", "  ", "\t", "\n", "\n\n", "\r\n", ":", "-", "=", "#", ">", "{", "}", "|", "[", "!",
			"MRN", "SSN", "DOB", "NPI", "Phone", "card ", "&amp;", "&#64;", "%40", "%2540", "+", `\`, `\n`, `\\`, `@`,
			"078-05-1120", "078 05 1120", "078051120", "4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111",
			"jane.doe@example.org", "jane.doe%40example.org", "jane.doe&#64;example.org", "git@github.com:org/repo.git",
			"415-555-0173", "415 555 0173", "+1 415 555 0173", "MRN: 4481920", "MRN:\n4481920", "MRN:-\n 4481920",
			"DOB: 03/14/1985", "03/14/1985 - 03/20/1985", "NPI: 1234567893", "1EG4-TE5-MK73", "GB82 WEST 1234 5698 7654 32",
			"192.168.1.20", "2001:db8:85a3::8a2e:370:7334", `\n078-05-1120`, `{"ssn":"078-05-1120"}`, "ssn%3D078-05-1120",
			// A separator that is one only once decoded carries an MRN over
			// the line break.
			"MRN%3A\n4481920", "MRN&gt;\n4481920", `MRN:` + "\n4481920",
		}
		rng := rand.New(rand.NewPCG(20261204, 1))
		cases := 300
		if raceEnabled {
			cases = 60
		}
		exact := 0
		for n := range cases {
			var b strings.Builder
			for size := 1500 + rng.IntN(4000); b.Len() < size; {
				// Runs are mostly shorter than a window; one in five outgrows it.
				long := 1
				if rng.IntN(5) == 0 {
					long = 5
				}
				switch k := rng.IntN(26); {
				case k == 0:
					b.WriteString(strings.Repeat("1234 ", 1+rng.IntN(60*long)))
				case k == 1:
					b.WriteString(strings.Repeat(`\`, 1+rng.IntN(200*long)))
				case k == 2:
					b.WriteString(strings.Repeat(" ", 1+rng.IntN(100*long)))
				case k == 3:
					// The label reads after a line break only when the run's
					// pairing leaves \n an escape; a window starting inside
					// the run pairs it its own way.
					b.WriteString("x" + strings.Repeat(`\`, 100+rng.IntN(300)) + "nsocial security|078051120\n")
				case k == 4:
					// emailValid reads an address's ':' path to its end, past
					// any boundary byte in it.
					b.WriteString("git@github.com:org{" + strings.Repeat("a", 40+rng.IntN(100)) + "/repo.git ")
				case k < 16:
					b.WriteString(pieces[rng.IntN(len(pieces))])
				default: // plain prose lines, where the safe boundaries are
					b.WriteString("the patient was seen today\n")
				}
			}
			text := b.String()
			want := redact(text)
			got, err := streamed(t, chain, readers[n%len(readers)](text), chunk, reach)
			if err == nil {
				exact++
				if got != want {
					t.Fatalf("case %d: nil error, output differs from Redact\ntext %q\n got %q\nwant %q", n, text, got, want)
				}
			}
		}
		if exact < cases/10 {
			t.Fatalf("only %d of %d cases found safe boundaries; the test is not exercising the exact path", exact, cases)
		}
		t.Logf("%d of %d cases exact, the rest reported ErrNoSafeBoundary", exact, cases)
	})

	t.Run("three windows of records", func(t *testing.T) {
		var doc strings.Builder
		for i := 0; doc.Len() < 2*streamChunk+3*streamReach; i++ {
			fmt.Fprintf(&doc, "row %d: SSN 078-05-1120, mail jane.doe@example.org, card 4111 1111 1111 1111\n", i)
		}
		var out strings.Builder
		if err := chain.RedactStream(ctx, &out, iotest.HalfReader(strings.NewReader(doc.String()))); err != nil {
			t.Fatal(err)
		}
		if out.String() != redact(doc.String()) {
			t.Fatal("RedactStream over three windows differs from Redact")
		}
	})
}
