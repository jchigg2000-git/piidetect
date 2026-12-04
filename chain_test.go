package piidetect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeDetector struct {
	name  string
	spans []Span
	err   error
}

func (f fakeDetector) Name() string { return f.name }
func (f fakeDetector) Detect(context.Context, string) ([]Span, error) {
	return f.spans, f.err
}

func TestChainMergesOverlapsHigherConfidenceWins(t *testing.T) {
	c := &Chain{Timeout: time.Second, Detectors: []Detector{
		fakeDetector{name: "a", spans: []Span{{Start: 10, End: 21, Type: "SSN", Confidence: 0.9, Detector: "a"}}},
		fakeDetector{name: "b", spans: []Span{{Start: 8, End: 21, Type: "US_SSN_CTX", Confidence: 0.95, Detector: "b"}}},
	}}
	spans, errs := c.Run(context.Background(), "text long enough for both spans")
	if errs != nil {
		t.Fatalf("errs = %v", errs)
	}
	if len(spans) != 1 {
		t.Fatalf("spans = %+v, want 1 merged", spans)
	}
	sp := spans[0]
	if sp.Start != 8 || sp.End != 21 {
		t.Errorf("extent = [%d,%d), want union [8,21)", sp.Start, sp.End)
	}
	if sp.Type != "US_SSN_CTX" || sp.Detector != "b" {
		t.Errorf("winner = %s/%s, want higher-confidence b/US_SSN_CTX", sp.Detector, sp.Type)
	}
}

func TestChainCollectsErrorsAndKeepsGoodSpans(t *testing.T) {
	c := &Chain{Timeout: time.Second, Detectors: []Detector{
		fakeDetector{name: "regex", spans: []Span{{Start: 0, End: 5, Type: "EMAIL", Confidence: 0.9}}},
		fakeDetector{name: "presidio", err: errors.New("connection refused")},
	}}
	spans, errs := c.Run(context.Background(), "a@b.co")
	if len(spans) != 1 {
		t.Errorf("good detector's spans lost: %+v", spans)
	}
	if errs == nil {
		t.Errorf("errs = %v, want the presidio failure surfaced", errs)
	}
}

// Any engine claiming SSN glued to a hyphenated identifier is overruled by
// the chain-level type guard — the ORD-123-45-6789 trap, engine-independent.
func TestChainTypeGuardsOverruleAnyEngine(t *testing.T) {
	text := "Where is order ORD-483-92-5714? It shipped."
	c := &Chain{Timeout: time.Second, Detectors: []Detector{
		fakeDetector{name: "presidio", spans: []Span{{Start: 19, End: 30, Type: "SSN", Confidence: 0.5, Detector: "presidio"}}},
	}}
	spans, _ := c.Run(context.Background(), text)
	if len(spans) != 0 {
		t.Errorf("hyphen-adjacent SSN claim survived the type guard: %+v", spans)
	}
}

// The guards validate what another engine claimed, in the forms that engine
// claims it: a printed (spaced) or lowercase IBAN, an IPv6 address or a CIDR
// block. Guards written for the regex floor's own shapes used to drop these.
func TestChainTypeGuardsKeepOtherEnginesForms(t *testing.T) {
	keep := []struct{ typ, value string }{
		{"IBAN", "DE89 3704 0044 0532 0130 00"},
		{"IBAN", "gb82west12345698765432"},
		{"IBAN", "DE89-3704-0044-0532-0130-00"},
		{"IP", "2001:db8::1"},
		{"IP", "192.168.1.0/24"},
	}
	for _, k := range keep {
		text := "value: " + k.value + " end"
		c := &Chain{Timeout: time.Second, Detectors: []Detector{
			fakeDetector{name: "presidio", spans: []Span{{Start: 7, End: 7 + len(k.value), Type: k.typ, Confidence: 0.6, Detector: "presidio"}}},
		}}
		if spans, _ := c.Run(context.Background(), text); len(spans) != 1 {
			t.Errorf("%s %q dropped by its type guard", k.typ, k.value)
		}
	}
	text := "at 10:30:00 sharp"
	c := &Chain{Timeout: time.Second, Detectors: []Detector{
		fakeDetector{name: "presidio", spans: []Span{{Start: 3, End: 11, Type: "IP", Confidence: 0.6, Detector: "presidio"}}},
	}}
	if spans, _ := c.Run(context.Background(), text); len(spans) != 0 {
		t.Errorf("a clock time passed the IP guard: %+v", spans)
	}
}

func TestMergeKeepsDisjointSpans(t *testing.T) {
	spans := merge([]Span{
		{Start: 20, End: 30, Type: "EMAIL"},
		{Start: 0, End: 10, Type: "SSN"},
	})
	if len(spans) != 2 || spans[0].Start != 0 || spans[1].Start != 20 {
		t.Errorf("merge broke disjoint spans: %+v", spans)
	}
}

// A span outside the text must not panic a type guard, and must not merge
// with the floor's valid spans into a union Mask skips — which left the SSN
// below in the clear with no error at all.
func TestChainDropsOutOfRangeSpansAndReportsThem(t *testing.T) {
	text := "SSN 078-05-1120 here"
	c := &Chain{Timeout: time.Second, Detectors: []Detector{
		NewRegex(),
		fakeDetector{name: "buggy", spans: []Span{
			{Start: 2, End: 99, Type: "PERSON_NAME", Confidence: 0.5},
			{Start: 0, End: 99, Type: "CREDIT_CARD", Confidence: 0.5},
		}},
	}}
	clean, errs := c.Redact(context.Background(), text)
	if want := "SSN [SSN] here"; clean != want {
		t.Errorf("got %q, want %q", clean, want)
	}
	if !errors.Is(errs, ErrSpanOutOfRange) {
		t.Errorf("errs = %v, want the buggy engine's bad spans reported", errs)
	}
}

// The zero Timeout used to hand every engine an already-expired context, so a
// Chain literal without one could never reach its sidecar.
func TestChainZeroTimeoutUsesDefault(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[]`)
	}))
	defer stub.Close()
	c := &Chain{Detectors: []Detector{NewPresidio(stub.URL)}}
	if _, errs := c.Run(context.Background(), "hi"); errs != nil {
		t.Errorf("errs = %v", errs)
	}
}

// Luhn passes one random run in ten, so the guard also asks whether a network
// could have issued the number: timestamps, snowflake IDs and placeholders
// are overruled whichever engine claimed them, and an image asset name is not
// an address. The boundaries of the Mir and Mastercard 2-series ranges hold.
func TestChainGuardsRejectNumbersNoNetworkIssues(t *testing.T) {
	for _, c := range []struct {
		typ, value string
		keep       bool
	}{
		{"CREDIT_CARD", "1727049600007000000", false}, // epoch nanoseconds
		{"CREDIT_CARD", "1445078208190291973", false}, // snowflake ID
		{"CREDIT_CARD", "1727049600007006", false},    // epoch microseconds
		{"CREDIT_CARD", "20260922143017", false},      // compact timestamp
		{"CREDIT_CARD", "0000 0000 0000 0000", false}, // placeholder
		{"CREDIT_CARD", "2205000000000009", false},    // between Mir and Mastercard
		{"CREDIT_CARD", "2721000000000004", false},    // above Mastercard
		{"CREDIT_CARD", "2204000000000000", true},     // Mir, top
		{"CREDIT_CARD", "2221000000000009", true},     // Mastercard, bottom
		{"CREDIT_CARD", "2720000000000005", true},     // Mastercard, top
		{"CREDIT_CARD", "135410014004955", true},      // UATP
		{"EMAIL", "logo@2x.png", false},
		{"EMAIL", "hero@3X.WebP", false},
		{"EMAIL", "a@2x.com", true},
	} {
		text := "value: " + c.value + " end"
		ch := &Chain{Timeout: time.Second, Detectors: []Detector{
			fakeDetector{name: "presidio", spans: []Span{{Start: 7, End: 7 + len(c.value), Type: c.typ, Confidence: 0.6, Detector: "presidio"}}},
		}}
		if spans, _ := ch.Run(context.Background(), text); (len(spans) == 1) != c.keep {
			t.Errorf("%s %q: kept = %v, want %v", c.typ, c.value, len(spans) == 1, c.keep)
		}
	}
}

// Run returns one error: each failing detector's *DetectorError, found with
// errors.As, while the floor still redacts. A well-formed pack one detector
// rejects is that detector's *DetectorError from SetPatternPack, and Run
// reports it the same way on every call.
func TestChainJoinsDetectorErrorsAndFloorStillRedacts(t *testing.T) {
	boom := errors.New("connection refused")
	p := NewPresidio("http://127.0.0.1:0")
	c := &Chain{Timeout: time.Second, Detectors: []Detector{
		NewRegex(),
		fakeDetector{name: "sidecar", err: boom},
		fakeDetector{name: "buggy", spans: []Span{{Start: 0, End: 99, Type: "PERSON_NAME"}}},
		p,
	}}
	// A lookbehind is Python regex, not RE2: the sidecar takes the rule, the
	// Regex rejects it.
	pack := []PatternRule{{ID: "x", Type: "MRN", Regex: `(?<=MRN)\d+`}}
	var de *DetectorError
	if err := c.SetPatternPack(pack); !errors.As(err, &de) || de.Detector != "regex" || !strings.Contains(err.Error(), "pattern x (MRN)") {
		t.Errorf("SetPatternPack = %v, want the regex's rejection naming the rule", err)
	}
	if got := len(p.pack.Load().rules); got != 1 {
		t.Errorf("the Presidio that accepted the pack holds %d rules, want 1", got)
	}
	clean, err := c.Redact(context.Background(), "ssn 078-05-1120")
	if want := "ssn [SSN]"; clean != want {
		t.Errorf("got %q, want %q: the floor must redact when a detector fails", clean, want)
	}
	if !errors.As(err, &de) || de.Detector != "regex" || !strings.Contains(de.Error(), "pattern pack not applied") {
		t.Errorf("first DetectorError = %v, want the regex's pack rejection", de)
	}
	if !errors.Is(err, boom) || !errors.Is(err, ErrSpanOutOfRange) {
		t.Errorf("err = %v, want the sidecar failure and the out-of-range spans", err)
	}
}

// A pack with a malformed rule is rejected whole by the chain: nothing it
// carries is applied, the previous pack stays, the error names the rule, and
// Run reports it until a well-formed pack replaces it.
func TestChainRejectsMalformedPackWhole(t *testing.T) {
	ctx := context.Background()
	c := &Chain{Detectors: []Detector{NewRegex()}}
	good := []PatternRule{
		{ID: "emp", Type: "EMPLOYEE_ID", Regex: `\bEMP\d{6}\b`},
		{ID: "ours", Type: TypeEmail, Kind: KindAllowList, AllowList: []string{"support@example.com"}},
	}
	if err := c.SetPatternPack(good); err != nil {
		t.Fatalf("good pack: %v", err)
	}
	bad := []PatternRule{
		{ID: "emp2", Type: "EMPLOYEE_ID", Regex: `\bE\d{6}\b`},
		{ID: "typo", Type: TypeEmail, Kind: "alow_list", AllowList: []string{"jane.doe@example.org"}},
	}
	err := c.SetPatternPack(bad)
	if err == nil || !strings.Contains(err.Error(), `pattern typo (EMAIL): unknown kind "alow_list"`) {
		t.Fatalf("SetPatternPack = %v, want the typo named", err)
	}
	var de *DetectorError
	if errors.As(err, &de) {
		t.Errorf("a malformed pack is the chain's rejection, not %s's", de.Detector)
	}
	text := "EMP123456 wrote support@example.com and E123456"
	got, runErr := c.Redact(ctx, text)
	if want := "[EMPLOYEE_ID] wrote support@example.com and E123456"; got != want {
		t.Errorf("after a rejected pack Redact = %q, want the previous pack's %q", got, want)
	}
	if runErr == nil || !strings.Contains(runErr.Error(), "alow_list") {
		t.Errorf("Run = %v, want the rejection reported", runErr)
	}
	if err := c.SetPatternPack(good); err != nil {
		t.Fatal(err)
	}
	if _, runErr := c.Run(ctx, text); runErr != nil {
		t.Errorf("a well-formed pack must clear the rejection, got %v", runErr)
	}
}

// A zero DetectorError, or one with no cause, prints rather than panics.
func TestDetectorErrorZeroValue(t *testing.T) {
	if got := (&DetectorError{}).Error(); got == "" {
		t.Error("empty message")
	}
	if got := (&DetectorError{Detector: "x"}).Error(); got != "x: failed" {
		t.Errorf("Error = %q", got)
	}
	if (&DetectorError{}).Unwrap() != nil {
		t.Error("Unwrap of no cause must be nil")
	}
}

// A span found in the normalized text (here behind an en dash) comes back from
// Run and Regex.Detect equal to the Span a caller would write, and prints as
// its exported fields alone: Span carries no internal state.
func TestReturnedSpansCompareEqual(t *testing.T) {
	text := "ssn 219–09–9999"
	want := Span{Start: 4, End: len(text), Type: TypeSSN, Confidence: 0.9, Detector: "regex"}
	spans, err := New().Run(context.Background(), text)
	if err != nil || len(spans) != 1 || spans[0] != want {
		t.Errorf("Run = %+v, %v; want [%+v]", spans, err, want)
	}
	spans, _ = NewRegex().Detect(context.Background(), text)
	if len(spans) != 1 || spans[0] != want {
		t.Errorf("Regex.Detect = %+v, want [%+v]", spans, want)
	}
	if got := fmt.Sprint(want); got != "{4 19 SSN 0.9 regex}" {
		t.Errorf("Span prints %s, want its five exported fields", got)
	}
}
