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
	if err != nil && !errors.Is(err, ErrNoSafeBoundary) && !errors.Is(err, ErrWindowedDetector) {
		t.Fatalf("stream failed for another reason: %v", err)
	}
	return out.String(), err
}

// streamedSpans is streamed, also returning the spans the stream masked, with
// stream offsets; its output is the same as streamed's.
func streamedSpans(t *testing.T, chain *Chain, r io.Reader, chunk, reach int) (string, []Span, error) {
	t.Helper()
	if chunk == 0 {
		chunk, reach = streamChunk, streamReach
	}
	var out strings.Builder
	var spans []Span
	record := func(sp Span, _ string) string {
		spans = append(spans, sp)
		return "[" + sp.Type + "]"
	}
	err := chain.redactStream(context.Background(), &out, r, record, chunk, reach)
	if err != nil && !errors.Is(err, ErrNoSafeBoundary) && !errors.Is(err, ErrWindowedDetector) {
		t.Fatalf("stream failed for another reason: %v", err)
	}
	return out.String(), spans, err
}

// coversRedact fails unless every byte a span of Run on the whole text claims
// lies in a span the stream masked.
func coversRedact(t *testing.T, chain *Chain, text string, masked []Span) {
	t.Helper()
	want, err := chain.Run(context.Background(), text)
	if err != nil {
		t.Fatal(err)
	}
	covered := make([]bool, len(text)+1)
	for _, sp := range masked {
		for i := sp.Start; i < sp.End; i++ {
			covered[i] = true
		}
	}
	for _, sp := range want {
		for i := sp.Start; i < sp.End; i++ {
			if !covered[i] {
				t.Fatalf("Redact masks %s at %d-%d (%q); the stream leaves byte %d", sp.Type, sp.Start, sp.End, text[sp.Start:sp.End], i)
			}
		}
	}
}

// formPlus reports whether text holds a '+' as given or escaped, where the
// stream may mask more than Redact.
func formPlus(text string) bool {
	return strings.Contains(text, "+") || strings.Contains(strings.ToLower(text), `+`) || strings.Contains(text, "&#43;")
}

// streamValues are the values the stream tests plant.
var streamValues = []string{
	"078-05-1120", "078 05 1120", "078051120", "4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111",
	"jane.doe@example.org", "415-555-0173", "415 555 0173", "4481920", "03/14/1985", "1234567893", "1EG4-TE5-MK73",
	"GB82 WEST 1234 5698 7654 32", "192.168.1.20", "2001:db8:85a3::8a2e:370:7334",
}

// noMoreInClear fails when got shows a planted value in the clear more often
// than want, Redact's output, does: what a stream writes despite an error.
func noMoreInClear(t *testing.T, got, want string) {
	t.Helper()
	for _, v := range streamValues {
		if g, w := strings.Count(got, v), strings.Count(want, v); g > w {
			t.Fatalf("%q in the clear %d times, Redact leaves it %d", v, g, w)
		}
	}
}

// sentenceDetector stands in for a detector that reads a whole sentence: it
// claims "Jordan" as a PERSON only when the sentence ends "patient.".
type sentenceDetector struct{}

func (sentenceDetector) Name() string { return "sentence" }

func (sentenceDetector) Detect(_ context.Context, text string) ([]Span, error) {
	var spans []Span
	for i := 0; ; {
		j := strings.Index(text[i:], "Jordan")
		if j < 0 {
			return spans, nil
		}
		at := i + j
		end := strings.IndexByte(text[at:], '.')
		if end >= 0 && strings.HasSuffix(text[at:at+end+1], "patient.") {
			spans = append(spans, Span{Start: at, End: at + 6, Type: TypePersonName, Confidence: 0.9, Detector: "sentence"})
		}
		i = at + 6
	}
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
			step = 17
		}
		// The MRN forms carry the value over a line break only as the view
		// reads them: an escape, look-alike or '+' that ends the line right
		// at the break turns into the separator or space before it. The
		// stream must not cut at such a break. With a '+', Redact reads it
		// as a space only once the text is form-encoded, so those run with a
		// form-encoded first line, where both readings agree with Redact's.
		bs := `\`
		for _, value := range []string{"SSN 078 05 1120", "4111 1111 1111 1111", "jane.doe@example.org", "MRN:\n4481920",
			"MRN:\r\n4481920", "MRN" + string(rune(0xFF1A)) + "\n4481920", "MRN:" + string(rune(0xA0)) + "\n4481920",
			"MRN:%20\n4481920", "MRN%3A\r\n4481920", "MRN&#58;\n4481920", "MRN:&nbsp;\n4481920", "MRN" + bs + "u003a\n4481920",
			"MRN:" + bs + "r\n4481920", "MRN:" + bs + "t\n4481920", "MRN" + bs + "u003a" + bs + "u0020\r\n4481920",
			"MRN:+\n4481920", "MRN:+\r\n4481920", "MRN+:+\n4481920", "Medical+Record:\n4481920"} {
			plus := formPlus(value)
			for k := 0; k < chunk+2*reach; k += step {
				text := filler[:k] + " " + value + " " + filler[:400]
				if plus {
					text = "q=a+b\n" + text
				}
				want := redact(text)
				if strings.Contains(value, "4481920") && strings.Contains(want, "4481920") {
					t.Fatalf("Redact itself leaves the MRN in %q", value)
				}
				for i, r := range readers {
					got, masked, err := streamedSpans(t, chain, r(text), chunk, reach)
					if err != nil || got != want {
						t.Fatalf("reader %d, %q at %d: err %v\n got %q\nwant %q", i, value, k, err, got, want)
					}
					coversRedact(t, chain, text, masked)
				}
			}
		}
	})

	// Lines that end in a '+', '%', '&' or '\' that cannot carry anything
	// over the break are safe boundaries: 3 MB of each, LF and CRLF, comes
	// out with no error and no [REDACTED]; with no '+', exactly as Redact.
	t.Run("ordinary line endings", func(t *testing.T) {
		size := 3 << 20
		if raceEnabled {
			size = 300 << 10
		}
		rows := map[string]func(i int) string{
			"ISO timestamp +00:00": func(i int) string {
				return fmt.Sprintf("%d,login,user%d@example.com,2026-12-04T10:%02d:00+00:00", i, i, i%60)
			},
			"phone +1":     func(i int) string { return fmt.Sprintf("%d,Jane Doe,+1 555-234-%04d", i, i%10000) },
			"100%":         func(i int) string { return fmt.Sprintf("job %d ssn 078-05-1120 progress 100%%", i) },
			"R&D":          func(i int) string { return fmt.Sprintf("%d,jane.doe@example.org,R&D", i) },
			"Windows path": func(i int) string { return fmt.Sprintf(`%d ssn=078-05-1120 wrote C:\logs\app%d.log`, i, i%10) },
			"URL query":    func(i int) string { return fmt.Sprintf("GET /r/%d?a=b&c=d%%20e", i) },
		}
		for name, row := range rows {
			for _, eol := range []string{"\n", "\r\n"} {
				var b strings.Builder
				for i := 0; b.Len() < size; i++ {
					b.WriteString(row(i) + eol)
				}
				text := b.String()
				got, masked, err := streamedSpans(t, chain, strings.NewReader(text), 0, 0)
				if err != nil || strings.Contains(got, streamUnsafe) {
					t.Fatalf("%s %q: err %v, [REDACTED] written %v", name, eol, err, strings.Contains(got, streamUnsafe))
				}
				if formPlus(text) {
					coversRedact(t, chain, text, masked)
				} else if got != redact(text) {
					t.Fatalf("%s %q: output differs from Redact", name, eol)
				}
			}
		}
	})

	// At the real window sizes. One line with no safe boundary: a card inside
	// a run of four-digit groups, which pair up by where a scan starts, and an
	// escaped line break behind a run of backslashes, which pair up the same
	// way. The stream reports ErrNoSafeBoundary and, for a caller who ignores
	// it, writes the stretch as [REDACTED] rather than any of it in the clear.
	// Every other case must come out exactly as Redact's, with no error:
	// the same runs split into lines, CRLF CSV, and log or YAML lines that
	// end in "key: ".
	groups := strings.Repeat("1234 ", 2000)
	card := groups + "4111 1111 1111 1111 " + groups
	slash := "x" + strings.Repeat(`\`, 10001) + "n078-05-1120"
	var csv, colons strings.Builder
	csv.WriteString("id,name,ssn,email,card,note\r\n")
	for i := 0; csv.Len() < 200<<10; i++ {
		fmt.Fprintf(&csv, "%d,Jane Doe,078-05-1120,jane.doe@example.org,4111 1111 1111 1111,\"MRN:\r\n4481920\"\r\n", i)
	}
	for i := 0; colons.Len() < 200<<10; i++ {
		fmt.Fprintf(&colons, "2026-12-04 10:00:%02d INFO request %d: \n  user: jane.doe@example.org\n  ssn = \n  078-05-1120\nmrn: \n  4481920\n", i%60, i)
	}
	for name, tc := range map[string]struct {
		text, mark string
		exact      bool
	}{
		"card in digit groups":     {strings.Repeat("a ", 30000) + card + strings.Repeat("b ", 30000), "4111 1111 1111 1111", false},
		"backslash parity":         {strings.Repeat("a ", 30000) + slash + strings.Repeat(" b", 30000), "078-05-1120", false},
		"card in digit groups, nl": {strings.Repeat("a a a\n", 10000) + card + "\n" + strings.Repeat("b b b\n", 10000), "4111 1111 1111 1111", true},
		"backslash parity, nl":     {strings.Repeat("a a a\n", 10000) + slash + "\n" + strings.Repeat("b b b\n", 10000), "078-05-1120", true},
		"CRLF CSV":                 {csv.String(), "4481920", true},
		"lines ending key: ":       {colons.String(), "4481920", true},
	} {
		t.Run(name, func(t *testing.T) {
			want := redact(tc.text)
			if strings.Contains(want, tc.mark) {
				t.Fatalf("Redact itself leaves %q", tc.mark)
			}
			got, err := streamed(t, chain, iotest.HalfReader(strings.NewReader(tc.text)), 0, 0)
			if tc.exact {
				if err != nil || got != want {
					t.Fatalf("want Redact's output with no error; err %v, equal %v", err, got == want)
				}
				return
			}
			if !errors.Is(err, ErrNoSafeBoundary) {
				t.Fatalf("no safe boundary: err %v", err)
			}
			if strings.Contains(got, tc.mark) || !strings.Contains(got, streamUnsafe) {
				t.Fatalf("error ignored: %q in the clear %v, %s written %v", tc.mark, strings.Contains(got, tc.mark), streamUnsafe, strings.Contains(got, streamUnsafe))
			}
		})
	}

	// Redact reads every '+' as a space once a %XX or a '+' between letters
	// or digits occurs anywhere, before the value or 240 KB after it. The
	// stream reads a window holding a '+' both ways: no error, and every
	// span Redact masks is masked.
	lines := func(n int, eol string) string { return strings.Repeat("ok line"+eol, n) }
	for name, tc := range map[string]struct{ text, value string }{
		"plus trigger before, LF":    {"query a+b ok\n" + lines(30000, "\n") + "SSN:+078051120\n" + lines(30000, "\n"), "078051120"},
		"plus trigger before, CRLF":  {"query a+b ok\r\n" + lines(30000, "\r\n") + "SSN:+078051120\r\n" + lines(30000, "\r\n"), "078051120"},
		"percent trigger before":     {"path /a%20b\n" + lines(30000, "\n") + "SSN:+078051120\n" + lines(30000, "\n"), "078051120"},
		"plus trigger after the MRN": {"MRN:+12345678\n" + lines(30000, "\n") + "query a+b ok\n" + lines(100, "\n"), "12345678"},
	} {
		t.Run(name, func(t *testing.T) {
			if want := redact(tc.text); strings.Contains(want, tc.value) {
				t.Fatalf("Redact itself leaves %q", tc.value)
			}
			for i, r := range []func(string) io.Reader{readers[0], readers[1]} {
				got, masked, err := streamedSpans(t, chain, r(tc.text), 0, 0)
				if err != nil || strings.Contains(got, tc.value) {
					t.Fatalf("reader %d: err %v, %q in the clear %v", i, err, tc.value, strings.Contains(got, tc.value))
				}
				coversRedact(t, chain, tc.text, masked)
			}
		})
	}

	// A detector that reads more than a bounded context: one window is the
	// whole text, so it is exact; over several, it is flagged.
	t.Run("other detector", func(t *testing.T) {
		mixed := &Chain{Detectors: []Detector{NewRegex(), sentenceDetector{}}}
		sentence := "Jordan | " + strings.Repeat("seen in clinic, ", 14) + "patient.\n"
		small := "intro\n" + sentence
		want, _ := mixed.Redact(ctx, small)
		got, err := streamed(t, mixed, strings.NewReader(small), 0, 0)
		if err != nil || got != want || !strings.Contains(want, "["+TypePersonName+"]") {
			t.Fatalf("one window: err %v, equal %v, masked %v", err, got == want, strings.Contains(want, "["+TypePersonName+"]"))
		}
		big := strings.Repeat("lorem ipsum dolor sit amet\n", 6000) + sentence + strings.Repeat("lorem ipsum\n", 100)
		if _, err := streamed(t, mixed, strings.NewReader(big), 0, 0); !errors.Is(err, ErrWindowedDetector) {
			t.Fatalf("several windows: err %v, want ErrWindowedDetector", err)
		}
	})

	// Adversarial streams from a fixed seed: runs that chain matches or
	// escapes, values with their labels, separators before line breaks, and
	// encodings, each read in small windows.
	t.Run("generated", func(t *testing.T) {
		pieces := []string{
			"lorem ", "ipsum ", " ", "  ", "\t", "\n", "\n\n", "\r\n", ":", "-", "=", "#", ">", "{", "}", "|", "[", "!",
			"MRN", "SSN", "DOB", "NPI", "Phone", "card ", "&amp;", "&#64;", "%40", "%2540", "+", `\`, `\n`, `\\`, `\` + "u0040",
			"078-05-1120", "078 05 1120", "078051120", "4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111",
			"jane.doe@example.org", "jane.doe%40example.org", "jane.doe&#64;example.org", "git@github.com:org/repo.git",
			"415-555-0173", "415 555 0173", "+1 415 555 0173", "MRN: 4481920", "MRN:\n4481920", "MRN:-\n 4481920",
			"DOB: 03/14/1985", "03/14/1985 - 03/20/1985", "NPI: 1234567893", "1EG4-TE5-MK73", "GB82 WEST 1234 5698 7654 32",
			"192.168.1.20", "2001:db8:85a3::8a2e:370:7334", `\n078-05-1120`, `{"ssn":"078-05-1120"}`, "ssn%3D078-05-1120",
			// A separator that is one only once decoded carries an MRN over
			// the line break.
			"MRN%3A\n4481920", "MRN&gt;\n4481920", "MRN" + `\` + "u003a\n4481920",
			// CRLF, and lines ending in a separator and a space, with and
			// without an MRN label before it.
			"MRN:\r\n4481920", "MRN: \r\n 4481920", "Medical Record No. -\n4481920", "mrn = \n4481920",
			"MR%4E:\n4481920", "MRN&#58;\n4481920", "MRN:%20\n4481920",
			// Look-alikes before the break: a fullwidth colon, a no-break
			// space and a zero-width space fold or drop; a CJK line ends
			// in a letter.
			"MRN" + string(rune(0xFF1A)) + "\n4481920", "MRN:" + string(rune(0xA0)) + "\n4481920",
			"MRN:" + string(rune(0x200B)) + "\n4481920", string([]rune{0x60A3, 0x8005}) + "\n",
			"key: \n", "note: \r\n", "a,b,c\r\n", "x = \n", "status: ok\r\n",
			// Form encoding: one %XX or letter+letter anywhere makes every
			// '+' a space for Redact.
			"a+b", "q=a+b&ssn=078-05-1120", "SSN:+078051120", "MRN:+12345678", "x=1&y=2", "%20", "%2B",
			"+1+415+555+0173", `\` + "u002b", "&#43;", "jane+doe@example.org", "DOB:+03/14/1985", "card+4111+1111+1111+1111",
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
					// Half the cases hold no '+', where the output must be
					// Redact's exactly.
					if piece := pieces[rng.IntN(len(pieces))]; n%2 == 1 || !formPlus(piece) {
						b.WriteString(piece)
					}
				default: // plain prose lines, where the safe boundaries are
					b.WriteString("the patient was seen today\n")
				}
			}
			text := b.String()
			want := redact(text)
			got, masked, err := streamedSpans(t, chain, readers[n%len(readers)](text), chunk, reach)
			if err == nil {
				exact++
				coversRedact(t, chain, text, masked)
				if !formPlus(text) && got != want {
					t.Fatalf("case %d: no '+', nil error, output differs from Redact\ntext %q\n got %q\nwant %q", n, text, got, want)
				}
				continue
			}
			if !errors.Is(err, ErrNoSafeBoundary) {
				t.Fatalf("case %d: %v", n, err)
			}
			noMoreInClear(t, got, want)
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
