# piidetect

[![Go Reference](https://pkg.go.dev/badge/github.com/jchigg2000-git/piidetect.svg)](https://pkg.go.dev/github.com/jchigg2000-git/piidetect)

Find and redact PII/PHI in text, in Go, with no dependencies.

Microsoft Presidio is the standard tool for this and it is Python. If your service is Go, your
options have been to stand up a Python sidecar for every redaction, or to write regexes and hope.
This is the third option: a fast in-process floor that validates what it finds, with the sidecar
demoted to optional.

```bash
go get github.com/jchigg2000-git/piidetect
```

## Quickstart

```go
package main

import (
	"context"
	"fmt"

	"github.com/jchigg2000-git/piidetect"
)

func main() {
	clean, _ := piidetect.New().Redact(context.Background(),
		"Member 078-05-1120 paid with 4111 1111 1111 1111; reach her at jane.doe@example.org.")
	fmt.Println(clean)
}
```

```
Member [SSN] paid with [CREDIT_CARD]; reach her at [EMAIL].
```

No network, no configuration, no sidecar. That example is a test (`TestReadmeQuickstart`), so if it
ever stops producing that string, `go test` fails.

## What it detects, and what confirms it

A regex that matches the *shape* of an SSN will happily claim an order number, so every built-in
type whose validity is checkable gets a validator. The `SSN`, `CREDIT_CARD`, `IBAN`, `IP`, `MBI` and `NPI`
checks are applied to every span regardless of which detector claimed it; the `PHONE`, `MRN` and `DOB`
checks belong to the regex floor's own recognizers:

| Type | Recognized | Confirmed by |
|---|---|---|
| `SSN` | `123-45-6789`, `SSN-123-45-6789`; spaced (`123 45 6789`) or unformatted (`078051120`) only after an SSN label (`SSN:`, `"ssn":`, `memberSsn=`, `ssn_number`, `Social Security Number`, `Soc Sec #`, `SS#`; never a bare `SS`), optionally followed by `is` or `was` (`My SSN is 078051120`) | never-issued numbers (area `000`/`666`, group `00`, serial `0000`) rejected; not glued to a hyphenated identifier other than a label (`SSN-`, `Tel-`, `CC-`) |
| `CREDIT_CARD` | 13–19 digits unformatted, or printed 4-4-4-4, 4-4-4-4-3, 4-6-5 (Amex) or 4-6-4 (Diners) with spaces or hyphens; a following expiry or CVV does not hide it | Luhn checksum + hyphen adjacency + a network that could have issued it: a leading `0`, a leading `1` (other than 15-digit UATP), a leading `2` outside the Mir and Mastercard ranges, a leading `31`–`33`, a leading `7`, a leading `8` other than UnionPay's `81`/`82`, or a leading `9` other than Troy's `9792` is not a card; fifteen digits are a card only from UATP (`1`), American Express (`34`/`37`), Diners Club (`30`/`36`/`38`/`39`) or Maestro (`50`, `56`–`59`, `6`) unless a card label (`card`, `cc`, `amex`, `card number`) comes right before them. This keeps 15-digit IMEIs, epoch timestamps, snowflake IDs, compact timestamps (`20260922143015`), port lists (`8080 8443 9090 3000`) and `0000 0000 0000 0000` out |
| `IBAN` | electronic (`DE89370400440532013000`, any case) and printed (`DE89 3704 0044 0532 0130 00`); hyphen-grouped when the Presidio tier claims it | mod-97 check digits + the country's registered length |
| `IP` | dotted quad; IPv6 of three or more groups, full or `::`-compressed (`2001:db8:85a3::8a2e:370:7334`, `[IPv6:2606:4700:4700::1111]`, `::ffff:192.0.2.1`), found by a linear scan; CIDR when the Presidio tier claims it | octet range, no leading zeros, not part of a longer dotted run such as an OID, not a User-Agent product version (`Chrome/120.0.0.0`) nor a version after a version label (`Version=7.0.0.0`, `AssemblyVersion("1.0.0.0")`, `"version":"1.2.3.4"`); IPv6 must parse, and a MAC or WWN, a C++ scope (`std::string`), a clock time or `::1` is not one |
| `EMAIL` | RFC-ish `local@domain.tld`, in Latin, Greek or Cyrillic letters (`müller@münchen.de`) | an image asset name (`logo@2x.png`), a method call (`A@np.linalg.inv(B)`) and an SSH remote followed by `:` and a path are not addresses |
| `PHONE` | NANP (with or without `+1` / `1-`), E.164, and international numbers as printed (`+44 20 7946 0958`, `+55 (11) 91234-5678`); NANP spaced only (`415 555 0173`) or unformatted (`4155550173`) only after a phone label (`Phone:`, `Ph:`, `"mobile":`, `homePhone=`, `cellphone`, `mobileNo`, `contactNumber`, `Fax`) or `call` / `text` (`call me at 415 555 0173`, `text 415 555 0173`), optionally followed by `is` or `was` | NANP: area code and exchange start 2–9, not part of a longer digit run, hyphen adjacency; a `+1` number has exactly ten digits after the `+1` |
| `MRN` | the `MRN`, `Medical Record`, `Med Rec` or `MR#` label, optionally followed by `is` or `was`, then 6–10 digits, optionally after a one- or two-letter prefix or joined by single hyphens (`MRN: E1234567`, `MRN: 12-345-678`; no spaces inside the value): `MRN-1234567`, `MRN: 1234567`, `MRN# 1234567`, `MR#: 1234567`, `MRN is 1234567`, `MRN No. 1234567`, `"mrn": "1234567"`, `mrn=1234567`, `patientMrn: 1234567`, `Medical Record Number: 1234567`, `"medicalRecordNumber": "1234567"` | the label must start a word or a camelCase hump; `MR` needs its `#`, so the title `Mr` never counts; a line break is crossed only after a separator |
| `DOB` | `MM/DD/YYYY` anywhere; after a birth label (`DOB:`, `patientDob`, `date of birth`, `born`, `birthDate`, `<dob>`, `<birthDate value="…">`, any of them optionally followed by `is` or `was`) also unpadded, `-` or `.` separated, day-first, two-digit years, ISO, ISO with a time and zone (`1985-03-14T00:00:00Z`, `1985-03-14 00:00:00`, masked whole), compact `YYYYMMDD` (`19850314`), and month names (`14-Mar-1985`, `14th March 1985`) | month 01–12, day 01–31 (range only, not calendar-aware); unlabelled, not followed by a clock time or one end of a date range; the label for the other forms |
| `MBI` | the Medicare Beneficiary Identifier: dashed as printed on the card (`1EG4-TE5-MK73`) anywhere; unformatted (`1EG4TE5MK73`) only after an MBI or Medicare label (`MBI:`, `MBI-`, `Medicare ID`, `Medicare Number`, `Medicare Beneficiary Identifier`, `"medicareId":`, `patientMbi=`, `mbi_number`), optionally followed by `is` or `was`. Uppercase as CMS issues it; a lowercase or mixed-case value is accepted only after such a label, since a lowercase hex key can share the shape | each of the 11 positions: 1 a digit 1–9; 2, 5, 8, 9 a letter; 3, 6 a letter or digit; 4, 7, 10, 11 a digit; letters exclude `S`, `L`, `O`, `I`, `B`, `Z`; dashes only after positions 4 and 7; not glued to a hyphenated identifier other than an `MBI-` label |
| `NPI` | the National Provider Identifier, ten digits, only after an NPI label (`NPI:`, `NPI#`, `NPI-`, `National Provider Identifier`, `"billingNpi":`, `renderingProviderNPI`, `referring_npi=`, `<npi>`), optionally followed by `is` or `was` | the CMS check digit: Luhn over the ten digits prefixed with `80840`; the first digit 1 or 2; not glued to a hyphenated identifier other than an `NPI-` label |

The SSN, phone, DOB, MBI and NPI labels also count set in Markdown emphasis (`**SSN:** 078051120`,
`**DOB**: 1985-03-14`, `*Phone:* 415 555 0173`), as notes and generated summaries write a field.

Text that carries JSON string escapes, HTML character references, percent-encoding or look-alike
punctuation is read twice, as given and normalized: JSON escapes are decoded, so a value in a logged
body is read as the string it encodes (`"Email:\njane.doe@example.org"`, `03\/14\/1985`,
`m\u00fcller@example.de`, `{"body":"{\"ssn\":\"078051120\"}"}`; `\\n` stays a backslash and an
`n`), then HTML character references with their `;` (`jane&#64;example.org`, `&#x40;`, and
`&nbsp; &ndash; &minus; &hyphen; &commat; &period; &lt; &gt; &amp; &quot;`, so
`4111&nbsp;1111&nbsp;1111&nbsp;1111` and `&lt;dob&gt;3/14/1985` are read; `&amp;#64;` stays an
ampersand and `#64;`), then `%XX` escapes, with `+` between letters or digits a space (query
strings and form bodies: `mailto:jane.doe%40example.org`, `card=4111+1111+1111+1111`,
`q=DOB%3A%203%2F14%2F1985`), decoded again while an escape remains, up to three rounds
(`jane.doe%2540example.org`, a `redirect=` URL's own `ssn%3D219%252D09%252D9999`), and what a
document pasted from a word processor or PDF carries is folded onto ASCII: the Unicode dashes that
stand for a hyphen (`219–09–9999`, `415‑555‑0173`), non-breaking, thin and ideographic spaces
(`4111 1111 1111 1111`), fullwidth forms (`ＳＳＮ：２１９－０９－９９９９`), and the digits of other scripts
(`٢١٩-٠٩-٩٩٩٩`, `४१५-५५५-०१७३`). Zero-width characters and soft hyphens are dropped, so a value they
split (`jane.<U+200B>doe@example.org`) is read whole. Spans are mapped back onto the text as given,
so `Mask` replaces the whole value. The price is that a `+` is a space there: `ssn=123+45+6789`
reads as an SSN (without the label, a spaced SSN is not claimed); a literal `%` written `%25` before two hex digits is decoded again (`100%2540` reads
`100@`); and a backslash before a letter is an escape there: in a Windows path
(`C:\temp\nancy@example.org`) the `n` stays and `ancy@example.org` is masked. Text with none of
these is read once.

So these are left alone:

```go
"Order ORD-123-45-6789 shipped"      // identifier, not an SSN
"ref 4111111111111112"               // fails Luhn, not a card
"version 10.0.256.1"                 // octet out of range, not an IP
```

Detection is RE2 — linear time, no catastrophic backtracking, safe to run on input you did not
author.

What it costs, on an Apple M5 (`go test -bench .`, `bench_test.go`): text with few values runs at
about 8–9 MB/s (100 KB of JSON in 12 ms, 1 MB of prose in 120 ms), text dense with values at about
3 MB/s, and a 1 KB log line takes 0.2–0.4 ms. An escape or look-alike costs a re-read of only the
text around it. In a request path, budget up to a third of a millisecond per KB.

## Optional: the Presidio tier

Regex cannot find names, street addresses, or PHI buried in narrative text. When you need those,
point the chain at a self-hosted [presidio-analyzer](https://microsoft.github.io/presidio/):

```go
c := piidetect.NewWithPresidio("http://localhost:5002")
clean, err := c.Redact(ctx, text)
```

The regex floor still runs first and still runs if the sidecar is down — a dead sidecar degrades to
regex-only and reports the error alongside the spans it did find. It never fails open and silently
returns your text unredacted.

The sidecar client is the package's only network code, and it runs on your Go toolchain's
`net/http` and `crypto/tls`. Build with a patched Go release: `govulncheck ./...` in your module
flags the standard-library advisories it reaches.

To configure the client, build the chain yourself. Each field's zero value is the default:

```go
p := piidetect.NewPresidio("http://localhost:5002")
p.Language = "de"            // default "en"; the sidecar needs a model for it
p.HTTPClient = myClient      // default http.DefaultClient
p.MaxChars = 200_000         // default 1,000,000 (spaCy's max_length); negative for no limit
p.EntityMap = piidetect.DefaultPresidioEntityMap() // default; a copy, yours to change
p.EntityMap["US_PASSPORT"] = "PASSPORT"            // accept an entity type the default drops
c := &piidetect.Chain{Detectors: []piidetect.Detector{piidetect.NewRegex(), p}}
```

Text over `MaxChars` is not sent: the sidecar would fail it anyway, so `Detect` reports an error
without the round trip and your fail-closed path takes over. A non-200 reply is reported with the start of its body
(the sidecar's own message), so a missing language model reads as one rather than as a bare `500`.

## Errors mean fail closed

`Run` and `Redact` return every span they found, but an error means one may have been missed: a
sidecar was down, a detector timed out, the caller's context ended (the floor stops between
recognizers once it is done, so a cancelled request comes back partly read), or the chain was
misconfigured. Where a leak matters, treat any error as failure — drop the text or mask all of it —
rather than send on the partial result. `Chain.Timeout` bounds the other detectors, not the regex
floor: several megabytes are read to the end however long that takes.

The error is one value, nil when nothing failed, joining every failure with `errors.Join`. Each
detector's failure is a `*DetectorError` naming the detector; spans a detector returned outside the
text are dropped and reported as its `DetectorError` wrapping `ErrSpanOutOfRange`:

```go
clean, err := chain.Redact(ctx, text)
if err != nil {
	var de *piidetect.DetectorError
	if errors.As(err, &de) {
		log.Printf("detector %s failed: %v", de.Detector, de.Err)
	}
	return errRedactionIncomplete // fail closed: clean may hold a missed value
}
```

A cancelled or expired `ctx` comes back inside the floor's `DetectorError`, so
`errors.Is(err, context.Canceled)` matches it, as `errors.Is(err, piidetect.ErrNoDetectors)` matches
a chain with no detectors.

Zero values are safe: a `Chain{}` with no detectors runs the built-in floor in their place and
reports `ErrNoDetectors`, so `(&Chain{}).Redact(ctx, "ssn 078-05-1120")` gives `ssn [SSN]` and the
error, never the SSN. A zero `Regex` reads with the built-ins; a zero `Presidio` reports an error.

Presidio entity types are normalized onto this package's vocabulary through each `Presidio`'s
`EntityMap` (nil means `DefaultPresidioEntityMap()`, which returns a fresh copy each call, so no
caller can change what another `Presidio` reads), and its results are gated at
`DefaultPresidioScoreGate` (0.4) unless a threshold rule sets another gate for a type.

## Choosing types

Every type is on by default. To drop one entirely, list it in `Chain.Disable`; the `Type…`
constants name the built-ins (`TypeSSN`, `TypeCreditCard`, `TypeIBAN`, `TypeIP`, `TypeEmail`,
`TypePhone`, `TypeMRN`, `TypeDOB`, `TypeMBI`, `TypeNPI`, and the Presidio tier's `TypePersonName`,
`TypeAddress` and `TypeMedicalLicense`):

```go
chain := piidetect.New()
chain.Disable = []string{piidetect.TypeDOB} // a report's own MM/DD/YYYY dates stay
```

A disabled type never comes back from `Run`, whichever detector or pattern rule claimed it, and the
regex floor does not scan for it at all. Set it before the first `Run`.

## Extending it at runtime

`SetPatternPack` swaps in additional recognizers atomically, with no restart — regex rules, deny
lists, per-type score thresholds, and allow lists:

```go
chain := piidetect.NewWithPresidio("http://localhost:5002")
err := chain.SetPatternPack([]piidetect.PatternRule{
	{ID: "emp-id", Type: "EMPLOYEE_ID", Regex: `\bEMP\d{6}\b`, Confidence: 0.9},
	{ID: "not-ours", Type: piidetect.TypeEmail, Kind: piidetect.KindAllowList, AllowList: []string{"support@example.com"}},
})
```

`Kind` is one of `KindRegex` (the default when empty), `KindDenyList`, `KindThreshold` and
`KindAllowList`; stored as JSON, a pack carries them as `"regex"`, `"deny_list"`, `"threshold"` and
`"allow_list"`. `Chain.SetPatternPack` hands the pack to each detector that takes one, replacing the
pack it held, and keeps the allow lists for itself, so one call configures the chain. The chain's
pack is the whole pack: an allow-list-only pack leaves the detectors with no rules of their own, and
an empty or nil pack clears everything. Calls apply one at a time, so the last to finish is in force.

Every `SetPatternPack` returns an error and holds a rule to the same terms. A pack with a malformed
rule — an unknown kind, no type, an empty regex, deny list or allow list, a confidence outside
[0, 1] or a threshold outside (0, 1] — is rejected whole, and the error carries one `*RuleError`
per such rule. A detector that rejects a well-formed pack (the regex engine, on a rule RE2 cannot
compile) keeps its previous one, and the error carries one `*DetectorError` per detector that did;
`errors.As` tells the two cases apart. A custom detector whose `SetPatternPack` returns no error is
not given the pack and is reported the same way. Either way `Run` reports the rejection on every
call until a pack is accepted, so a caller who drops the error still fails closed.

Presidio compiles a pack's regex rules with its own default flags, case-insensitive among them,
so the same rule can match more there than in the regex engine (`\bEMP\d{6}\b` also matches
`emp123456`). Write rules that mean the same thing under both.

Allow-list entries suppress a specific term for a specific type, matched case-insensitively on the
span's own text. They suppress the term, never a region of the document — so an allow-listed value
cannot be used to smuggle real PII past the filter by sitting next to it. A claim of the same type
lying wholly inside the allowed term goes with it: the floor reads `support+billing@example.com` with
`+` as a space too, and `billing@example.com` there is the term's own characters, not another value.

### Custom replacements

`Redact` and `Mask` write `[TYPE]`. `RedactWith` and `MaskWith` take a `MaskFunc` instead, called
once per merged span with the span and the original text it covers. Keyed with HMAC, it
pseudonymizes: the same address always becomes the same token, so records still join on it.

```go
pseudonym := func(sp piidetect.Span, value string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(sp.Type + "\x00" + strings.ToLower(value)))
	return fmt.Sprintf("[%s:%x]", sp.Type, mac.Sum(nil)[:3])
}
clean, err := piidetect.New().RedactWith(ctx, text, pseudonym)
// jane.doe@example.org … Jane.Doe@example.org  →  [EMAIL:a9c778] … [EMAIL:a9c778]
```

When claims overlap, the merged span takes the type of the highest-confidence one; on a tie, the one
that starts first, then the longer, then the lower type name. Whatever the function returns goes into
the output as is, so a short or unkeyed hash of a low-entropy value (an SSN, a date) can be reversed
by guessing.

## Streams

`RedactStream` masks an `io.Reader` of any length into an `io.Writer` — a log file, a pipe, an
upload — holding about 72 KiB of it at a time. `RedactStreamWith` takes a `MaskFunc`, with each
span's offsets counted from the start of the stream.

```go
err := piidetect.New().RedactStream(ctx, dst, src)
```

It reads the stream a window at a time and writes each window only up to a safe boundary: a byte no
recognizer's match can hold and no escape can contain, with enough text after it in the window for
every check that reads past a value. Nothing the regex floor reads crosses one except a bounded
look back, which the next window rereads. With the built-in types, a safe boundary is:

- a line break, LF or CRLF, unless the line before it ends in an MRN label and a separator or
  space (`MRN:`, `Medical Record No. -`), where the MRN may continue onto the next line. The line is
  judged as decoded — escapes, look-alikes, and `+` both as given and as a space — so `MRN%3A`,
  `MRN&#58;` and `MRN:+` count, while `+00:00`, `100%`, `R&D`, `C:\logs\app.log` and `?a=b&c=d%20e`
  at the end of a line do not stop it being a boundary. Decoding starts at the last byte no escape
  can hold (any ASCII byte but a letter, digit, `\ / " & # ; %`), at most 128 bytes back;
- any of ``! $ * < ? [ ] ^ ` { | } ~`` and the ASCII control characters other than tab and CR.

**The guarantee:** with a chain of `Regex` detectors, wherever a safe boundary occurs at least every
64 KiB, the stream masks every span `Redact` masks on the whole text, and may mask more where a `+`
could be a form-encoded space; when the input holds no `+`, as given or JSON- or HTML-escaped, its
output is exactly `Redact`'s. Safe boundaries occur that often in logs (LF or CRLF), JSON, JSON
Lines, CSV, YAML and prose written in lines. The `+` caveat exists because `Redact` reads every `+`
as a space once a `%XX` escape or a `+` between letters or digits occurs anywhere in the text — a
fact about text a window may not have read yet — so a window holding a `+` is read both ways and
every span either reading finds is masked. A pattern rule that can hold one of the boundary bytes
removes it from the set, and one that can match the empty string or any ASCII byte leaves none.

**Where there is no safe boundary** (64 KiB on one line with none of those bytes, a run of thousands
of backslashes or of digit groups), how matches and escapes pair up depends on text the window no
longer holds. That stretch, from the last safe boundary to the next, is not written: one
`[REDACTED]` stands for it, and the error includes `ErrNoSafeBoundary`. A caller that ignores the
error loses that text but leaks none of it.

**A detector other than a `Regex`**, such as Presidio, reads each window as a text of its own, and
nothing bounds what it would find in the whole input. A chain holding one gets `ErrWindowedDetector`
from every stream longer than one window.

Errors mean what they mean for `Redact`: on any error, fail closed. A read or write error, or a done
`ctx`, stops the stream; any other error does not, and each is reported once however many windows it
hit.

## What it does not do

Stated plainly, because the failure mode of a redaction library is silent under-detection:

- **Bare 9-digit SSNs** (`078051120`) are not matched unless an SSN label sits right before them.
  The false-positive rate against order numbers, account numbers, and zip+4 runs was not worth it.
- **Bare MRNs** without an `MRN` prefix are not matched, for the same reason. Neither is an `MRN`
  label with its value on the next line and no separator between them: a table header ending in
  `MRN` would otherwise claim the first number of the next row.
- **Unformatted MBIs** (`1EG4TE5MK73`) are not matched unless an MBI or Medicare label sits right
  before them: unlabelled, an uppercase request or trace ID of 11 characters can fit the shape.
  Presidio has no MBI entity, so only the regex floor claims the type.
- **Unlabelled NPIs** (`1234567893`) are not matched: ten digits are as often a phone number,
  a timestamp or an account number, and one ten-digit number in ten that starts with 1 or 2 passes
  the check digit by chance, so the check alone cannot tell them apart. A FHIR identifier
  (`"system":"http://hl7.org/fhir/sid/us-npi","value":"…"`) and an X12 `XX` qualifier are not read
  as labels. Behind a label, a ten-digit value that is not an NPI still passes the check one time
  in ten.
  Presidio has no NPI entity, so only the regex floor claims the type.
- **Dates other than `MM/DD/YYYY`** (`3/14/1985`, `1985-03-14`, `14.03.1985`, `19850314`,
  `1985-03-14T00:00:00Z`) are only claimed as `DOB` right after a birth label. Unlabeled, they are
  almost always appointment, invoice, or log dates.
- **Bare 10-digit phone numbers** (`4155550173`) are not matched unless a phone label sits right
  before them, for the same reason as bare SSNs. As for MRN, a label's value on the next line is
  claimed only after a separator.
- **SSNs and NANP numbers separated by spaces only** (`123 45 6789`, `415 555 0173`) are not
  matched unless an SSN label, or a phone label or `call` / `text`, sits right before them: an
  access log's `200 12 4096` and a size list's `512 768 1024` have the same shape. A label further
  back (`SSN on file 123 45 6789`) does not count. Dashed, dotted, bracketed and `+1` forms need none.
- **Cards from a few issuer ranges** are not matched: fleet cards (leading `7`), and leading `8`
  or `9` cards other than UnionPay's `81`/`82` and Troy's `9792`. A run of port numbers passes Luhn
  as often as they do.
- **Fifteen-digit cards from other prefixes** are matched only after a card label: an IMEI is
  fifteen digits that pass Luhn, from `35`, `4` or `51`–`54`. The old enRoute (`2014`, `2149`) and
  JCB `2131` fifteen-digit ranges are not matched at all. A network's name is a label alone
  (`Visa`) or with `no`/`num`/`number` (`Visa number`, `visa_number`, `visaNumber`), not inside a
  longer phrase (`visa application number`); `Troy` only in the pair, as alone it is a name. An
  HTML form field counts when the attribute right before `value` names a card
  (`name="cardNumber" value="…"`), not with another attribute between them or `value` first. A
  Presidio or pattern-pack 15-digit card span from those prefixes with no label is dropped too.
- **The em dash and the horizontal bar** (U+2014, U+2015) are not folded: they are a sentence's
  punctuation, and `219—09—9999` stays.
- **Base64, quoted-printable and line-wrapped values** (`amFuZS5kb2VAZXhhbXBsZS5vcmc=`,
  `jane.doe=40example.org`, a number split across a line break) are not decoded or joined.
- **HTML entities past a short list, and encodings past their depth** are not decoded: named
  references other than the ten above (`&copy;`, `&apos;`), a reference without its `;`
  (`jane&#64example.org`), a value percent-encoded four times, and JSON escapes past one level (a
  body escaped twice, `{\\\"ssn\\\":…}`). A `+` that a second percent round finds came from `%2B`
  and stays a plus, so a form space encoded twice (`ssn%3D219%2B09%2B9999`) is not a space.
  The Presidio tier reads the text as given.
- **Email addresses written in scripts without spaces** (Chinese, Japanese, Thai) are not matched
  in those scripts: the address would absorb the words around it. ASCII addresses inside such
  text are.
- **IPv6 of fewer than three groups** (`::1`, `fe80::1`, `2001:db8::/32`) is not matched: with
  that few, `a::b` and `Bad::Dad` in code are indistinguishable from addresses. Loopback and
  link-local are not people.
- **Names, addresses, and free-text PHI** are not matched by the regex floor at all. That is what
  the Presidio tier is for.
- **Presidio entity types not in the `EntityMap` are dropped**, among them `US_PASSPORT`,
  `US_BANK_NUMBER`, `US_DRIVER_LICENSE`, `UK_NHS` and `CRYPTO` by default, and so is `DATE_TIME`: an
  unmapped type would bypass the type guards. Add a type to a `Presidio`'s `EntityMap` to accept it.
- **Spans are byte offsets.** Presidio results are converted from codepoints on the way in.
- **Masking is not reversible.** `Mask` replaces a span with `[TYPE]`; there is no detokenization.
  A `MaskFunc` token is not reversible either, unless you keep your own key or table.

If you need a guarantee rather than a filter, do not use a filter.

## Status

Extracted from the redaction gateway in
[air-traffic](https://github.com/jchigg2000-git/air-traffic), where it runs inline on proxied
requests. Zero external module requirements — `go list -m all` returns only this module, and a test
(`TestNoModuleRequirements`) enforces that. Test coverage is over 90%, including a golden corpus of marked-up cases with explicit
traps that must *not* be detected. Every corpus value must be found and fully covered by a span of
its own type and be gone from `Redact` output, and nothing else may be claimed; one miss fails `go test`.
`go test -v -run Corpus` prints the per-type table.

## Versioning

Releases follow [semantic versioning](https://semver.org). Within a major version, a release does
not break:

- the exported Go API: names, signatures, and the documented meaning of zero values and errors;
- the JSON shape of `Span` (`start`, `end`, `type`, `confidence`, `detector`) and of `PatternRule`;
- the type names (`SSN`, `CREDIT_CARD`, `NPI`, …) and the `[TYPE]` placeholders `Mask` writes.

It does not promise exactly which strings are detected. Recall and precision improve in minor and
patch releases: a value missed today may be masked tomorrow, and a false positive may stop being
masked. The type a Presidio entity is reported as may also change in a minor release when a
mapping is corrected. Every such change is listed in [CHANGELOG.md](CHANGELOG.md).

To pin behavior, require an exact version in your `go.mod` (Go builds with that version unless
another module requires a newer one), keep your own golden test of the strings you depend on, and
read the changelog before you upgrade. To pin the Presidio types, give each `Presidio` an
`EntityMap` of your own rather than the default.

## License

[MIT](LICENSE)
