package piidetect

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// The G2 acceptance gate on regex-detectable corpus entries, scored by the
// rules at the top of corpus_test.go: every value found and fully covered by a
// span of its type, no trap fired, nothing else claimed. Each failure fails on
// its own, so the old 0.95 recall / 0.97 precision floors could never trip and
// are gone. In their place, every type the built-in recognizers emit must be
// exercised by at least one marked value, so dropping or mis-tagging a type's
// entries cannot quietly empty its row. This test is also the enforcing half of the
// recall ratchet — a pattern change that regresses a type fails here.
func TestRegexCorpusFloors(t *testing.T) {
	det := NewRegex()
	score := map[string]*typeScore{}
	var results []entryResult
	for _, e := range loadCorpus(t) {
		if !hasEngine(e, "regex") {
			continue
		}
		spans, err := det.Detect(context.Background(), e.Text)
		if err != nil {
			t.Fatalf("%s: %v", e.Name, err)
		}
		results = append(results, scoreRegexEntry(t, e, spans, score))
	}
	logScoreTable(t, "regex corpus, per type:", score)
	logShapeTable(t, results)
	writeCorpusResults(t, "regex", results)
	for _, r := range builtinRecognizers() {
		if s := score[r.typ]; s == nil || s.found+s.missed == 0 {
			t.Errorf("built-in type %s has no marked value in the corpus", r.typ)
		}
	}
}

// Bare 9-digit SSNs are a deliberate v0 miss; a pattern-pack rule closes the
// gap without a restart, and clearing the pack reopens it (the flywheel
// hot-reload contract).
func TestPatternPackHotSwap(t *testing.T) {
	det := NewRegex()
	text := "For verification the SSN on record is 123456789, per the intake call."

	spans, _ := det.Detect(context.Background(), text)
	for _, sp := range spans {
		if sp.Type == "SSN" {
			t.Fatalf("bare SSN unexpectedly caught by builtin: %+v (update this test's premise)", sp)
		}
	}

	err := det.SetPatternPack([]PatternRule{{
		ID: "ssn-bare-context", Type: "SSN",
		Regex:      `(?i)\bSSN(?: on record)?(?: is|:)? ?(\d{9})\b`,
		Confidence: 0.7,
	}})
	if err != nil {
		t.Fatalf("SetPatternPack: %v", err)
	}
	spans, _ = det.Detect(context.Background(), text)
	found := false
	for _, sp := range spans {
		if sp.Type == "SSN" {
			found = true
		}
	}
	if !found {
		t.Error("pattern pack rule did not catch the bare SSN")
	}

	if err := det.SetPatternPack(nil); err != nil {
		t.Fatalf("clear pack: %v", err)
	}
	spans, _ = det.Detect(context.Background(), text)
	for _, sp := range spans {
		if sp.Type == "SSN" {
			t.Error("cleared pack still detecting")
		}
	}
}

func TestPatternPackRejectsBadRegex(t *testing.T) {
	det := NewRegex()
	if err := det.SetPatternPack([]PatternRule{{ID: "bad", Type: "X", Regex: "("}}); err == nil {
		t.Error("want compile error for invalid pattern")
	}
}

// Extent matters as much as detection: the value must be masked whole, and
// must not absorb the text around it. The corpus test checks coverage; this
// checks the exact result.
func TestRedactExactExtent(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		// RE2's \b is ASCII-only: "mü" used to survive in front of the mask.
		{"Schreiben an müller@münchen.de bitte", "Schreiben an [EMAIL] bitte"},
		// No spaces around the address in Japanese; it must not take the words.
		{"連絡先はjane@example.comまで", "連絡先は[EMAIL]まで"},
		{"'jane@example.com' <a@b.co>", "'[EMAIL]' <[EMAIL]>"},
		// The first printed IBAN's greedy match used to swallow the second.
		{"BE68 5390 0754 7034 NL91 ABNA 0417 1643 00", "[IBAN] [IBAN]"},
	} {
		if got, _ := New().Redact(context.Background(), c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A +1 number is NANP: ten digits after the +1. Signed counters and offsets
// in logs used to be claimed as E.164 phones; real +1 numbers, encoded or not,
// and other country codes still count.
func TestSignedCountersAreNotPhones(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"delta=+1500000000 bytes", "delta=+1500000000 bytes"},
		{"offset +1048576000 reached", "offset +1048576000 reached"},
		{"ts +1727049600007", "ts +1727049600007"},
		{"area code +11234567890", "area code +11234567890"},
		{"SMS +14155550173 nightly", "SMS [PHONE] nightly"},
		{"tel=%2B14155550173", "tel=[PHONE]"},
		{"UK +442079460958", "UK [PHONE]"},
	} {
		if got, _ := New().Redact(context.Background(), c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A card is claimed in the layouts cards are printed in, not in any spacing
// of digits: a Luhn-passing list of ids used to be masked as a card. A CVV
// after a card still does not hide it.
func TestCardLayouts(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"ids 42 17 88 93 12 55 61", "ids 42 17 88 93 12 55 61"},
		{"ids 4 5 6 7 8 9 0 1 2 3 4 5 6 7", "ids 4 5 6 7 8 9 0 1 2 3 4 5 6 7"},
		{"card 6011 0000 0000 0000 001 ok", "card [CREDIT_CARD] ok"},
		{"Amex 3782 822463 10005 ok", "Amex [CREDIT_CARD] ok"},
		{"Diners 3056-930902-5904 ok", "Diners [CREDIT_CARD] ok"},
		{"card 4111 1111 1111 1111 123 ok", "card [CREDIT_CARD] 123 ok"},
	} {
		if got, _ := New().Redact(context.Background(), c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Fifteen Luhn-valid digits are a card only from a network that issues
// fifteen, or after a card label: an IMEI passes Luhn by design. Sixteen
// digits from 35 (JCB) are untouched.
func TestFifteenDigitCards(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ in, want string }{
		// IMEIs: reporting bodies 35, 44, 45, 49, 51–54, and 81 and 9792.
		{"IMEI 352099001761481 ok", "IMEI 352099001761481 ok"},
		{"imei=356938035643809", "imei=356938035643809"},
		{"device 490154203237518", "device 490154203237518"},
		{"device 441234567890126", "device 441234567890126"},
		{"device 456789012345671", "device 456789012345671"},
		{"device 512345678901232", "device 512345678901232"},
		{"device 523456789012343", "device 523456789012343"},
		{"device 539876543210986", "device 539876543210986"},
		{"device 541234567890125", "device 541234567890125"},
		{"device 811234567890128", "device 811234567890128"},
		{"device 979212345678906", "device 979212345678906"},
		// Every kept fifteen-digit prefix.
		{"x 135410014004955 ok", "x [CREDIT_CARD] ok"},
		{"x 301234567890125 ok", "x [CREDIT_CARD] ok"},
		{"x 340000000000009 ok", "x [CREDIT_CARD] ok"},
		{"x 364185296307415 ok", "x [CREDIT_CARD] ok"},
		{"x 378282246310005 ok", "x [CREDIT_CARD] ok"},
		{"x 3782 822463 10005 ok", "x [CREDIT_CARD] ok"},
		{"x 381234567890128 ok", "x [CREDIT_CARD] ok"},
		{"x 391234567890126 ok", "x [CREDIT_CARD] ok"},
		{"x 501234567890123 ok", "x [CREDIT_CARD] ok"},
		{"x 561234567890120 ok", "x [CREDIT_CARD] ok"},
		{"x 581234567890126 ok", "x [CREDIT_CARD] ok"},
		{"x 601234567890122 ok", "x [CREDIT_CARD] ok"},
		{"x 621234567890128 ok", "x [CREDIT_CARD] ok"},
		{"x 651234567890121 ok", "x [CREDIT_CARD] ok"},
		// A card label claims any prefix.
		{"card 352099001761481 ok", "card [CREDIT_CARD] ok"},
		{"Card number: 490154203237518", "Card number: [CREDIT_CARD]"},
		{"cc=541234567890125", "cc=[CREDIT_CARD]"},
		{`{"cardNumber":"356938035643809"}`, `{"cardNumber":"[CREDIT_CARD]"}`},
		{"amex 523456789012343 ok", "amex [CREDIT_CARD] ok"},
		{`{"cardNo":"352099001761481"}`, `{"cardNo":"[CREDIT_CARD]"}`},
		{`{"ccNumber":"490154203237518"}`, `{"ccNumber":"[CREDIT_CARD]"}`},
		{`{"cardNum":"541234567890125"}`, `{"cardNum":"[CREDIT_CARD]"}`},
		{"creditcard=352099001761481", "creditcard=[CREDIT_CARD]"},
		{"card-number: 352099001761481", "card-number: [CREDIT_CARD]"},
		{"card_num=352099001761481 cc_num=490154203237518", "card_num=[CREDIT_CARD] cc_num=[CREDIT_CARD]"},
		{"ccn: 352099001761481", "ccn: [CREDIT_CARD]"},
		{"pan_number=352099001761481", "pan_number=[CREDIT_CARD]"},
		{"primaryAccountNumber=352099001761481", "primaryAccountNumber=[CREDIT_CARD]"},
		{"Mastercard 541234567890125", "Mastercard [CREDIT_CARD]"},
		{"Visa 490154203237518", "Visa [CREDIT_CARD]"},
		// More forms v1.1.1 masked: cc + no, and a network name + no or number.
		{"ccNo: 415555017300007", "ccNo: [CREDIT_CARD]"},
		{"cc_no=415555017300007", "cc_no=[CREDIT_CARD]"},
		{"ccno=415555017300007 cc-no=490154203237518", "ccno=[CREDIT_CARD] cc-no=[CREDIT_CARD]"},
		{`{"billing_cc_no":"415555017300007"}`, `{"billing_cc_no":"[CREDIT_CARD]"}`},
		{"Visa number 415555017300007", "Visa number [CREDIT_CARD]"},
		{"Visa no. 415555017300007", "Visa no. [CREDIT_CARD]"},
		{"Mastercard no. 415555017300007", "Mastercard no. [CREDIT_CARD]"},
		{"Mastercard number: 541234567890125", "Mastercard number: [CREDIT_CARD]"},
		{"Amex number 415555017300007", "Amex number [CREDIT_CARD]"},
		{"JCB no 352099001761481", "JCB no [CREDIT_CARD]"},
		{"Troy number: 415555017300007", "Troy number: [CREDIT_CARD]"},
		{"Troy no 415555017300007", "Troy no [CREDIT_CARD]"},
		// A network name written as one key with no, num or number.
		{"visa_number=415555017300007", "visa_number=[CREDIT_CARD]"},
		{"visaNumber: 415555017300007", "visaNumber: [CREDIT_CARD]"},
		{"VisaNo: 415555017300007", "VisaNo: [CREDIT_CARD]"},
		{`{"VisaNumber":"415555017300007"}`, `{"VisaNumber":"[CREDIT_CARD]"}`},
		{"billing_visa_no=415555017300007", "billing_visa_no=[CREDIT_CARD]"},
		{"amex-num=415555017300007 jcb_no=352099001761481", "amex-num=[CREDIT_CARD] jcb_no=[CREDIT_CARD]"},
		{"american_express_number=415555017300007", "american_express_number=[CREDIT_CARD]"},
		{"dinersClubNumber=415555017300007", "dinersClubNumber=[CREDIT_CARD]"},
		// An HTML form field named as a card by the attribute before value.
		{`<input name="cardNumber" value="415555017300007">`, `<input name="cardNumber" value="[CREDIT_CARD]">`},
		{`<input type="text" name="payment[card_number]" value='415555017300007'>`, `<input type="text" name="payment[card_number]" value='[CREDIT_CARD]'>`},
		{`<input autocomplete="cc-number" value="415555017300007">`, `<input autocomplete="cc-number" value="[CREDIT_CARD]">`},
		{"<input id=\"visaNumber\"\n       value=\"415555017300007\"/>", "<input id=\"visaNumber\"\n       value=\"[CREDIT_CARD]\"/>"},
		{`<input placeholder="Card number" value=415555017300007>`, `<input placeholder="Card number" value=[CREDIT_CARD]>`},
		{`<input aria-label="Credit card number" value="415555017300007">`, `<input aria-label="Credit card number" value="[CREDIT_CARD]">`},
		{`<INPUT NAME="CC" VALUE = "415555017300007">`, `<INPUT NAME="CC" VALUE = "[CREDIT_CARD]">`},
		{`name="cardNumber" value="415555017300007"`, `name="cardNumber" value="[CREDIT_CARD]"`},
		{`<input placeholder="Card  number" value="415555017300007">`, `<input placeholder="Card  number" value="[CREDIT_CARD]">`},
		// A field that names no card, names it in an attribute that is no
		// name, or has another attribute before value, is no card field.
		{`<input type="text" value="415555017300007">`, `<input type="text" value="415555017300007">`},
		{`<input name="imei" value="352099001761481">`, `<input name="imei" value="352099001761481">`},
		{`<input data-name="card" value="415555017300007">`, `<input data-name="card" value="415555017300007">`},
		{`<input class="card" value="415555017300007">`, `<input class="card" value="415555017300007">`},
		{`<input name="discard" value="415555017300007">`, `<input name="discard" value="415555017300007">`},
		{`<input name="card" class="x" value="415555017300007">`, `<input name="card" class="x" value="415555017300007">`},
		{`<input name="card"value="415555017300007">`, `<input name="card"value="415555017300007">`},
		{`<input name="card" total="415555017300007">`, `<input name="card" total="415555017300007">`},
		{`<input xname="card" value="415555017300007">`, `<input xname="card" value="415555017300007">`},
		// A network name is no label inside a longer phrase or glued to a
		// key, and Troy alone is a name; neither is cc in another word.
		{"studentVisaNumber=415555017300007", "studentVisaNumber=415555017300007"},
		{"studentvisa_no=415555017300007", "studentvisa_no=415555017300007"},
		{"visa application number 415555017300007", "visa application number 415555017300007"},
		{"visa ref 415555017300007", "visa ref 415555017300007"},
		{"studentVisa number 415555017300007", "studentVisa number 415555017300007"},
		{"Troy 415555017300007", "Troy 415555017300007"},
		{"acc_no=415555017300007", "acc_no=415555017300007"},
		{"accNo: 415555017300007", "accNo: 415555017300007"},
		{"device 415555017300007", "device 415555017300007"},
		// Other lengths are unchanged.
		{"x 3530111333300000 ok", "x [CREDIT_CARD] ok"},
		{"x 4111111111111111 ok", "x [CREDIT_CARD] ok"},
		{"x 5555555555554444 ok", "x [CREDIT_CARD] ok"},
		{"x 30569309025904 ok", "x [CREDIT_CARD] ok"},
	} {
		got, err := New().Redact(ctx, c.in)
		if err != nil || got != c.want {
			t.Errorf("Redact(%q) = %q, %v, want %q", c.in, got, err, c.want)
		}
		var b strings.Builder
		if err := New().RedactStream(ctx, &b, strings.NewReader(c.in)); err != nil || b.String() != c.want {
			t.Errorf("RedactStream(%q) = %q, %v, want %q", c.in, b.String(), err, c.want)
		}
	}
}

// A Medicare MBI is claimed dashed anywhere (uppercase, as CMS issues it) and
// unformatted or lowercase only after an MBI or Medicare label; a value that
// breaks a position rule, or is glued to a hyphenated identifier, is not one.
func TestMBIForms(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"card 1EG4-TE5-MK73 ok", "card [MBI] ok"},
		{"req 1EG4TE5MK73 done", "req 1EG4TE5MK73 done"},
		{"MBI: 1EG4TE5MK73", "MBI: [MBI]"},
		{"MBI-1EG4TE5MK73", "MBI-[MBI]"},
		{"Medicare ID is 1EG4TE5MK73", "Medicare ID is [MBI]"},
		{`{"medicareId":"1EG4TE5MK73"}`, `{"medicareId":"[MBI]"}`},
		{"mbi_number=1eg4te5mk73", "mbi_number=[MBI]"},
		{"Medicare: 1eg4-te5-mk73", "Medicare: [MBI]"},
		{"Medicare: 1EG4–TE5–MK73", "Medicare: [MBI]"},
		{"key 1eg4-te5-mk73", "key 1eg4-te5-mk73"},
		{"SMBI 1EG4TE5MK73", "SMBI 1EG4TE5MK73"},
		{"part 1SB4-TE5-MK73", "part 1SB4-TE5-MK73"},
		{"part 0EG4-TE5-MK73", "part 0EG4-TE5-MK73"},
		{"part 1EG4-TE5-M173", "part 1EG4-TE5-M173"},
		{"lot AB-1EG4-TE5-MK73", "lot AB-1EG4-TE5-MK73"},
		{"MBI 1EG4TE5MK73", "MBI 1EG4TE5MK73"},
	} {
		if got, _ := New().Redact(context.Background(), c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// An NPI is claimed only after an NPI label and only when its check digit,
// Luhn over the value prefixed with 80840, holds; 1234567893 is the worked
// example in the CMS check-digit description. Unlabelled, a failed check, a
// leading digit other than 1 or 2, or a value glued to a hyphenated
// identifier is not one.
func TestNPIForms(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"NPI: 1234567893", "NPI: [NPI]"},
		{"NPI 1234567893 on file", "NPI [NPI] on file"},
		{"NPI#1111111112", "NPI#[NPI]"},
		{"NPI-1234567893", "NPI-[NPI]"},
		{"NPI is 2000000002", "NPI is [NPI]"},
		{`{"billingNpi":"2222222228"}`, `{"billingNpi":"[NPI]"}`},
		{"rendering_npi=1000000004", "rendering_npi=[NPI]"},
		{"National Provider Identifier: 1987654328", "National Provider Identifier: [NPI]"},
		{"<npi>1231231238</npi>", "<npi>[NPI]</npi>"},
		{"NPI: １２３４５６７８９３", "NPI: [NPI]"},
		{"NPI: 1234567894", "NPI: 1234567894"},
		{"NPI: 3000000000", "NPI: 3000000000"},
		{"job 1234567893 queued", "job 1234567893 queued"},
		{"SNPI 1234567893", "SNPI 1234567893"},
		{"NPI 1234567893-01", "NPI 1234567893-01"},
		{"NPI: ORD-1234567893", "NPI: ORD-1234567893"},
	} {
		if got, _ := New().Redact(context.Background(), c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// An SSN or NANP number spaced only, with no label, has the shape of log
// counters and size lists, and a run of port numbers passes Luhn with an
// issuer prefix no network uses. Labelled, cued ("call", "text"), dashed,
// dotted and bracketed forms still count, as do 81/82 and 9792 cards.
func TestSpacedShapesAndCardIssuers(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		// FP-2: spaced SSN needs an SSN label.
		{`"GET /api HTTP/1.1" 200 12 4096`, `"GET /api HTTP/1.1" 200 12 4096`},
		{"n=123+45+6789", "n=123+45+6789"},
		{"SSN: 123 45 6789 ok", "SSN: [SSN] ok"},
		{"ssn=123+45+6789", "ssn=[SSN]"},
		{"ref 123-45-6789 ok", "ref [SSN] ok"},
		// FP-4: spaced 3-3-4 needs a phone cue.
		{"sizes 512 768 1024", "sizes 512 768 1024"},
		{"dims 640 480 1920", "dims 640 480 1920"},
		{"recall 415 555 0173", "recall 415 555 0173"},
		{"call me at 415 555 0173", "call me at [PHONE]"},
		{"text 415 555 0173", "text [PHONE]"},
		{"Phone: 415 555 0173", "Phone: [PHONE]"},
		{"ring 415-555-0173 or 415.555.0173", "ring [PHONE] or [PHONE]"},
		{"ring (415) 555 0173 or +1 415 555 0173", "ring [PHONE] or [PHONE]"},
		// FP-6: issuer prefixes.
		{"ports 8080 8443 9090 3000", "ports 8080 8443 9090 3000"},
		{"id 7000000000000005", "id 7000000000000005"},
		{"id 3100000000000003", "id 3100000000000003"},
		{"UnionPay 8100 0000 0000 0002", "UnionPay [CREDIT_CARD]"},
		{"Troy 9792 0000 0000 0003", "Troy [CREDIT_CARD]"},
	} {
		if got, _ := New().Redact(context.Background(), c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A label may be joined to its value by "is" or "was", and the label lists
// cover the camelCase, snake_case and abbreviated keys real records use. The
// title "Mr" and a bare "number" are still not labels.
func TestLabelVerbsAndAliases(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		// One "is"/"was" (or "is:") between label and value.
		{"My SSN is 078051120", "My SSN is [SSN]"},
		{"ssn was: 078051120", "ssn was: [SSN]"},
		{"MRN is 4481920", "[MRN]"},
		{"her date of birth is 1985-03-14", "her date of birth is [DOB]"},
		{"DOB is 3/14/85", "DOB is [DOB]"},
		{"my phone number is 4155550173", "my phone number is [PHONE]"},
		// The added labels.
		{"patientDob: 1985-03-14", "patientDob: [DOB]"},
		{`{"memberDOB":"3/14/85"}`, `{"memberDOB":"[DOB]"}`},
		{"SS#: 078051120", "SS#: [SSN]"},
		{"SS # is 078051120", "SS # is [SSN]"},
		{"Soc Sec #: 078051120", "Soc Sec #: [SSN]"},
		{"ssnNumber=078051120", "ssnNumber=[SSN]"},
		{`{"ssn_number":"078051120"}`, `{"ssn_number":"[SSN]"}`},
		{"Ph: 4155550173", "Ph: [PHONE]"},
		{"cellphone 4155550173", "cellphone [PHONE]"},
		{"mobileNo=4155550173", "mobileNo=[PHONE]"},
		{`{"contactNumber":"4155550173"}`, `{"contactNumber":"[PHONE]"}`},
		{"MR#: 4481920", "[MRN]"},
		// Still not labels.
		{"Your confirmation number is 483920571", "Your confirmation number is 483920571"},
		{"SS 078051120", "SS 078051120"},
		{"Mr 4481920 and MR. 4481920", "Mr 4481920 and MR. 4481920"},
		{"SSN island 078051120", "SSN island 078051120"},
		{"MRN island 4481920", "MRN island 4481920"},
	} {
		if got, _ := New().Redact(context.Background(), c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A label set in Markdown emphasis ("**SSN:** …", "**DOB**: …"), as notes and
// generated summaries write a field, still labels the value after it.
func TestMarkdownEmphasizedLabels(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"**SSN:** 078051120", "**SSN:** [SSN]"},
		{"**SSN**: 078 05 1120", "**SSN**: [SSN]"},
		{"- **Phone:** 4155550173", "- **Phone:** [PHONE]"},
		{"*Phone:* 415 555 0173", "*Phone:* [PHONE]"},
		{"**DOB:** 1985-03-14", "**DOB:** [DOB]"},
		{"**Date of birth**: 14th March 1985", "**Date of birth**: [DOB]"},
		{"**MBI:** 1EG4TE5MK73", "**MBI:** [MBI]"},
		{"**NPI:** 1234567893", "**NPI:** [NPI]"},
		{"**SS#** 078051120", "**SS#** [SSN]"},
		// The value on the next line, as after a plain "SSN:".
		{"**SSN:**\n078051120", "**SSN:**\n[SSN]"},
		{"**DOB:**  \r\n1985-03-14", "**DOB:**  \r\n[DOB]"},
		{"**SSN**\n078051120", "**SSN**\n078051120"},
		// Emphasis is no label of its own.
		{"**Order:** 078051120", "**Order:** 078051120"},
		{"**Build:** 1985-03-14", "**Build:** 1985-03-14"},
		{"SS** 078051120", "SS** 078051120"},
	} {
		if got, _ := New().Redact(context.Background(), c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A dotted quad right after a version label is a version, not an address:
// every .NET stack trace names assemblies with "Version=7.0.0.0". A real
// address after a word that merely ends in "version" is still one.
func TestVersionLabelIsNotIP(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"System.Private.CoreLib, Version=7.0.0.0, Culture=neutral", "System.Private.CoreLib, Version=7.0.0.0, Culture=neutral"},
		{`[assembly: AssemblyVersion("1.0.0.0")]`, `[assembly: AssemblyVersion("1.0.0.0")]`},
		{"<FileVersion>2.1.3.4</FileVersion>", "<FileVersion>2.1.3.4</FileVersion>"},
		{`{"version":"1.2.3.4"}`, `{"version":"1.2.3.4"}`},
		{"OS version: 10.0.0.1", "OS version: 10.0.0.1"},
		{"os_version = 4.18.2.1", "os_version = 4.18.2.1"},
		// After a non-ASCII character that is no letter or digit.
		{"Culture, Version=7.0.0.0, Culture=neutral", "Culture, Version=7.0.0.0, Culture=neutral"},
		{"“Version=7.0.0.0”", "“Version=7.0.0.0”"},
		{"”Version=7.0.0.0", "”Version=7.0.0.0"},
		{"‘Version=7.0.0.0’", "‘Version=7.0.0.0’"},
		{"’version: 1.2.3.4", "’version: 1.2.3.4"},
		{"—version 1.2.3.4", "—version 1.2.3.4"},
		{"　Version=7.0.0.0", "　Version=7.0.0.0"},
		// Still addresses.
		{"conversion 10.1.2.3", "conversion [IP]"},
		{"réversion 10.1.2.3", "réversion [IP]"},
		{"PRÉVERSION: 10.1.2.3", "PRÉVERSION: [IP]"},
		// A word ending in "version" in any script: a letter, combining mark
		// or digit before it, or bytes that are no character.
		{"ﬁversion 10.1.2.3", "ﬁversion [IP]"},
		{"réversion 10.1.2.3", "réversion [IP]"},
		{"Ωversion 10.1.2.3", "Ωversion [IP]"},
		{"дversion 10.1.2.3", "дversion [IP]"},
		{"字version 10.1.2.3", "字version [IP]"},
		{"٣version 10.1.2.3", "٣version [IP]"},
		{"2version 10.1.2.3", "2version [IP]"},
		{"\xa0version 10.1.2.3", "\xa0version [IP]"},
		{"version 2 from 10.1.2.3", "version 2 from [IP]"},
		{"Version= ok, host=10.1.2.3", "Version= ok, host=[IP]"},
		{"server 10.1.2.3 down", "server [IP] down"},
		// Camel case after a lowercase letter or digit in any script.
		{"Win32Version=10.0.0.1", "Win32Version=10.0.0.1"},
		{"préVersion: 1.2.3.4", "préVersion: 1.2.3.4"},
	} {
		if got, _ := New().Redact(context.Background(), c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
		var out strings.Builder
		if err := New().RedactStream(context.Background(), &out, strings.NewReader(c.in)); err != nil || out.String() != c.want {
			t.Errorf("RedactStream(%q) = %q, %v, want %q", c.in, out.String(), err, c.want)
		}
	}
}

// After a birth cue a DOB may be a timestamp (masked whole, time and zone
// included) or compact YYYYMMDD; after the MRN label the value may carry a
// letter prefix or internal hyphens. Unlabelled, neither date shape is claimed.
func TestLabelledDOBAndMRNShapes(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"dob":"1985-03-14T00:00:00Z"}`, `{"dob":"[DOB]"}`},
		{`{"dob":"1985-03-14T09:30:00.123456789-05:00"}`, `{"dob":"[DOB]"}`},
		{"DOB: 1985-03-14 00:00:00 on file", "DOB: [DOB] on file"},
		{`{"dob":"19850314"}`, `{"dob":"[DOB]"}`},
		{"DOB: 19851314 typo", "DOB: 19851314 typo"},
		{"build 19850314 at 2026-10-22T14:30:00Z", "build 19850314 at 2026-10-22T14:30:00Z"},
		{"MRN: E1234567 seen", "[MRN] seen"},
		{"MRN: AB-1234567 seen", "[MRN] seen"},
		{"MRN: 12-345-678 seen", "[MRN] seen"},
		{"MRN: 4481920-2026", "[MRN]-2026"},
		{"MRN: 12-34 seen", "MRN: 12-34 seen"},
		{"MRN: 12345678901", "MRN: 12345678901"},
		{"MRN: 4481920 12 visits", "[MRN] 12 visits"},
	} {
		if got, _ := New().Redact(context.Background(), c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A recognizer is skipped when the text lacks its required literal (PERF-1),
// and that check runs on the normalized view too: a cue or "@" that is only
// fullwidth, percent-encoded or escaped as given must still let it fire. Over
// the corpus, as given and normalized, skipping must change nothing.
func TestSkippedRecognizersStillReadEncodedCues(t *testing.T) {
	cases := []struct{ text, typ, value string }{
		{"ＭＲＮ：４４８１９２０", "MRN", "ＭＲＮ：４４８１９２０"},
		{"q=ssn%3A078051120", "SSN", "078051120"},
		{`{"note":"Phone:\u00204155550173"}`, "PHONE", "4155550173"},
		{"d=b%69rth%3A%201985-03-14", "DOB", "1985-03-14"},
		{"to=jane.doe%40example.org", "EMAIL", "jane.doe%40example.org"},
		{"jane.doe＠example.org", "EMAIL", "jane.doe＠example.org"},
	}
	for _, c := range cases {
		spans, err := NewRegex().Detect(context.Background(), c.text)
		if err != nil {
			t.Fatal(err)
		}
		want := strings.Index(c.text, c.value)
		if !slices.ContainsFunc(spans, func(s Span) bool {
			return s.Type == c.typ && s.Start <= want && s.End >= want+len(c.value)
		}) {
			t.Errorf("%q: want %s over %q, got %+v", c.text, c.typ, c.value, spans)
		}
	}

	ungated := slices.Clone(builtins)
	for i := range ungated {
		ungated[i].needs = nil
	}
	for _, e := range loadCorpus(t) {
		texts := []string{e.Text}
		if dec, _, ok := normalizedView(e.Text); ok {
			texts = append(texts, dec)
		}
		for _, text := range texts {
			got, want := scan(context.Background(), builtins, text), scan(context.Background(), ungated, text)
			if !slices.Equal(got, want) {
				t.Errorf("%s: skipping changed the hits on %q:\n got %+v\nwant %+v", e.Name, text, got, want)
			}
		}
	}
}
