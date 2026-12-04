package piidetect_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/jchigg2000-git/piidetect"
)

// The README quickstart: the regex floor alone, no network, no configuration.
func ExampleChain_Redact() {
	clean, err := piidetect.New().Redact(context.Background(),
		"Member 078-05-1120 paid with 4111 1111 1111 1111; reach her at jane.doe@example.org.")
	if err != nil {
		// Fail closed: a value may have been missed.
		fmt.Println("dropped")
		return
	}
	fmt.Println(clean)
	// Output: Member [SSN] paid with [CREDIT_CARD]; reach her at [EMAIL].
}

// Healthcare identifiers: an NPI is claimed only behind its label and when
// its CMS check digit holds, so the same ten digits unlabelled stay; an MBI
// printed as on the card is claimed anywhere.
func ExampleChain_Redact_healthcare() {
	clean, err := piidetect.New().Redact(context.Background(),
		`{"billingNpi":"1234567893","mbi":"1EG4-TE5-MK73","dob":"1985-03-14"} ref 1234567893`)
	if err != nil {
		fmt.Println("dropped")
		return
	}
	fmt.Println(clean)
	// Output: {"billingNpi":"[NPI]","mbi":"[MBI]","dob":"[DOB]"} ref 1234567893
}

// Run returns spans rather than masked text: byte offsets, type, score and
// the detector that claimed each, never the value itself.
func ExampleChain_Run() {
	text := "NPI: 1234567893, SSN 078-05-1120"
	spans, err := piidetect.New().Run(context.Background(), text)
	if err != nil {
		fmt.Println("dropped")
		return
	}
	for _, sp := range spans {
		fmt.Printf("%d-%d %s by %s\n", sp.Start, sp.End, sp.Type, sp.Detector)
	}
	// Output:
	// 5-15 NPI by regex
	// 21-32 SSN by regex
}

// Mask applies spans from any source, merging overlaps first so no fragment of
// either claim survives.
func ExampleMask() {
	text := "call 415-555-0173 now"
	spans := []piidetect.Span{
		{Start: 5, End: 12, Type: "PHONE"},
		{Start: 9, End: 17, Type: "PHONE"},
	}
	fmt.Println(piidetect.Mask(text, spans))
	// Output: call [PHONE] now
}

// A MaskFunc keyed with HMAC-SHA256 pseudonymizes: the same address always
// becomes the same token, so records can still be joined on it, and different
// addresses differ. Only the key holder can test a guess, and nothing here
// reverses a token; keep your own table if you need to.
func ExampleChain_RedactWith() {
	key := []byte("load-this-from-your-secret-store")
	pseudonym := func(sp piidetect.Span, value string) string {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(sp.Type + "\x00" + strings.ToLower(value)))
		return fmt.Sprintf("[%s:%x]", sp.Type, mac.Sum(nil)[:3])
	}
	clean, err := piidetect.New().RedactWith(context.Background(),
		"jane.doe@example.org wrote to bob@example.com; cc Jane.Doe@example.org", pseudonym)
	if err != nil {
		fmt.Println("dropped")
		return
	}
	fmt.Println(clean)
	// Output: [EMAIL:a9c778] wrote to [EMAIL:4be684]; cc [EMAIL:a9c778]
}

// RedactStream masks a reader of any length into a writer, holding a window
// of it at a time and cutting windows only where nothing it reads can cross,
// here at line breaks.
func ExampleChain_RedactStream() {
	src := strings.NewReader("2026-12-04 login ok user=jane.doe@example.org\n" +
		"2026-12-04 payment ssn=078-05-1120 card=4111-1111-1111-1111\n")
	var dst strings.Builder // a file, a pipe, a network connection
	if err := piidetect.New().RedactStream(context.Background(), &dst, src); err != nil {
		// Fail closed: discard what dst received. errors.Is(err,
		// piidetect.ErrNoSafeBoundary) means a stretch with no safe
		// boundary was written as [REDACTED].
		fmt.Println("dropped")
		return
	}
	fmt.Print(dst.String())
	// Output:
	// 2026-12-04 login ok user=[EMAIL]
	// 2026-12-04 payment ssn=[SSN] card=[CREDIT_CARD]
}

// RedactStreamWith chooses each replacement, as RedactWith does; a span's
// offsets count bytes from the start of the stream.
func ExampleChain_RedactStreamWith() {
	src := strings.NewReader("from jane.doe@example.org to bob@example.com")
	tag := func(sp piidetect.Span, value string) string {
		return fmt.Sprintf("<%s@%d>", sp.Type, sp.Start)
	}
	if err := piidetect.New().RedactStreamWith(context.Background(), os.Stdout, src, tag); err != nil {
		fmt.Println("dropped")
	}
	// Output: from <EMAIL@5> to <EMAIL@29>
}

// A pattern pack adds recognizers to the floor at runtime, swapped in
// atomically with no restart.
func ExampleRegex_SetPatternPack() {
	regex := piidetect.NewRegex()
	err := regex.SetPatternPack([]piidetect.PatternRule{
		{ID: "emp-id", Type: "EMPLOYEE_ID", Regex: `\bEMP\d{6}\b`, Confidence: 0.9},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	text := "badge EMP123456 issued"
	spans, _ := regex.Detect(context.Background(), text)
	fmt.Println(piidetect.Mask(text, spans))
	// Output: badge [EMPLOYEE_ID] issued
}

// An allow list rules a term a false positive for one type, whichever
// detector claimed it. It suppresses that term only: the address beside it is
// still masked.
func ExampleChain_SetPatternPack() {
	chain := piidetect.New()
	err := chain.SetPatternPack([]piidetect.PatternRule{
		{ID: "not-ours", Type: piidetect.TypeEmail, Kind: piidetect.KindAllowList, AllowList: []string{"support@example.com"}},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	clean, _ := chain.Redact(context.Background(),
		"Write to support@example.com, not jane.doe@example.org.")
	fmt.Println(clean)
	// Output: Write to support@example.com, not [EMAIL].
}

// A pattern pack can be kept as JSON and loaded at runtime. "kind" is one of
// the RuleKind strings, and a regex rule may leave it out.
func ExamplePatternRule() {
	stored := `[
		{"id": "emp-id", "type": "EMPLOYEE_ID", "regex": "\\bEMP\\d{6}\\b", "confidence": 0.9},
		{"id": "not-ours", "type": "EMAIL", "kind": "allow_list", "allow_list": ["support@example.com"]}
	]`
	var pack []piidetect.PatternRule
	if err := json.Unmarshal([]byte(stored), &pack); err != nil {
		fmt.Println(err)
		return
	}
	chain := piidetect.New()
	if err := chain.SetPatternPack(pack); err != nil {
		fmt.Println(err)
		return
	}
	clean, _ := chain.Redact(context.Background(), "EMP123456 wrote support@example.com")
	fmt.Println(pack[1].Kind == piidetect.KindAllowList)
	fmt.Println(clean)
	// Output:
	// true
	// [EMPLOYEE_ID] wrote support@example.com
}
