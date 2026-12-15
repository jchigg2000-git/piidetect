# piidetect — ROADMAP

> ⭐ **SINGLE SOURCE OF TRUTH.** On any handoff or fresh session, **read this first and follow
> only this** for what's left, what's next, phases, acceptance criteria, and decisions. There are
> **no other `*_PLAN` / handoff / decision-log docs** — they were consolidated into this file. If another doc's
> status ever conflicts with this one, **this wins.**
>
> - **Reference / spec** (opened on demand, never as "the plan"): `README.md` (what it detects and
>   what it deliberately does not), `CHANGELOG.md` (what shipped).

> **Closed work is not in this file.** An item is deleted at the edit that closes it — there is
> no ✅ status. What shipped is recorded by the closing commit and `CHANGELOG.md`. To resurrect
> or cite a deleted item: `git log -S'<ID>' -- ROADMAP.md`, then `git show <sha>:ROADMAP.md`.

**Legend:** ⏳ in progress · ⬜ not started · 🔶 shipped but UNVERIFIED · 🔬 verification owed ·
⛔ **BLOCKS** — the only marker that gates anything. Superseded/rejected work survives only as a
one-line struck entry in the open-decisions index.

> **Backlog items are not blockers.** No item under a `BACKLOG` / `PARKED` status may be cited as
> gating, blocking, or holding up any other work unless it carries a `⛔ BLOCKS:` line with the
> owner's verbatim instruction. Absent that line, treat it as non-blocking. An agent that reports
> a parked item as a blocker is misreading this file.

**Contents:** §0 Do next · §1 Encodings (ENC) · §2 Precision (FP) · §3 Recall (REC) ·
§4 Robustness & API (API) · §5 Performance (PERF) · §6 Measurement (MEAS) · §7 Release (REL) ·
§8 Open-decisions index · Appendix

Every item below came from the 2026-10-30 survey (five read-only reviewers, one lens each:
recall, precision, encodings, API/perf, measurement). Each finding was reproduced by running it
against a temp copy at `8b02d83`; the input quoted on an item is the reproduction.

---

## §0 Do next

> ### ▶ RESUME HERE — session handoff 2026-12-03
>
> **State:** released `v0.5.0` (NPI) 2026-12-03. On local `main`, not yet pushed: the v1 API pass
> and the fixes from its review (CHANGELOG `Unreleased`, breaking; regex corpus unchanged), awaiting
> the foreman's check before push. Go floor 1.26; CI (GitHub Actions) is back since 2026-12-15 and runs `go test -race` on every push to `main` and every PR. Listed on pkg.go.dev; its "Stable
> version" check stays unticked until a `v1` tag.
>
> **▶ NEXT ACTION: fixes sit on `main` untagged (CHANGELOG `Unreleased`: a version label after a
> non-breaking space or curly quote no longer lets its version be masked as `IP`; a 15-digit IMEI is
> no longer a `CREDIT_CARD`, 2026-12-05; `ccNo`, `cc_no`, `Visa number`, `Mastercard no.` are card
> labels again, and a Presidio result outside the text is reported as `ErrSpanOutOfRange`, not dropped
> silently, 2026-12-15); tagging them is the
> owner's call. `v1.1.1` is tagged (2026-12-04): labels in Markdown emphasis are read, and a
> version number after a version label is no longer an `IP` (CHANGELOG `v1.1.1`). `v1.1.0` (same day) added
> `Chain.RedactStream` / `RedactStreamWith`. Parked: JSON value walking (§4), NPI context labels (§3).**
>
> #### What shipped
> v1 API pass (owner: *"yeah go fix everything and clear v1"*): `Presidio.EntityMap` +
> `DefaultPresidioEntityMap()` replace the global; `DefaultPresidioScoreGate`; every
> `SetPatternPack` returns `error` and validates rules alike (the `Regex` rejects an unknown kind);
> `RuleKind` + `Kind…` constants; `Merge` unexported; README Versioning; concurrency stated and
> race-tested; returned spans compare equal. Review round: `SetPatternPack` calls serialized (they
> could interleave and leave detectors on different packs with no error); the chain's pack is always
> forwarded, so an empty pack clears; an old-shape detector is reported; `*RuleError` vs
> `*DetectorError`; `MEDICAL_LICENSE` is its own type; `Span` has no hidden field. Corpus 181
> values, 0 missed, 0 FP, 0 traps fired.
> pkg.go.dev pass: doc comments on every exported field and method, package overview names the
> entry points; examples for `Chain.Run`, NPI/MBI and failing closed on `*DetectorError`; README badge.
> NPI: `TypeNPI` — ten digits after an NPI label, validated by the CMS check digit (Luhn with the
> `80840` prefix, leading 1 or 2); type guard for pattern rules; corpus 181 values, 0 missed, 0 FP.
> REC-5: `MBI` type (`TypeMBI`) — dashed uppercase anywhere, undashed or lowercase only after an
> MBI/Medicare label; per-position validator; corpus 176 values, 0 missed, 0 FP. Released in `v0.4.0`.
> Round 4: FP-2/FP-4 spaced SSN and phone shapes need a label (`call`/`text` added as phone cues);
> FP-6 card issuers 31–33, 7, 8 (not 81/82), 9 (not 9792) rejected; API-6 one `error` from
> `Run`/`Redact`/`RedactWith` via `errors.Join` of `*DetectorError`, `ErrSpanOutOfRange`; API-7b
> `Presidio.SetPatternPack` returns `error`, `RuneToByteOffsets` unexported, `WithPresidio` →
> `NewWithPresidio`. Corpus 171 values, 0 missed, 0 FP, 0 traps fired.
>
> #### What I found by reading that nobody reported
> `Presidio.SetPatternPack` now rejects empty deny lists and zero thresholds that were skipped
> silently before; a chain forwarding such a pack fails every `Run` until it is fixed (fail closed).
>
> #### What I deliberately did NOT do, and why
> Nothing held back.
>
> #### Questions — each one line from you
> - None open.

---

## §1 Encodings (ENC)

The decode pass (`decode.go`) reads text twice — as given and normalized — and maps spans back.
Every stage added here must compose into `orig` the way `percentDecoded` does, and text with none
of the triggers is still read once. Stages today: JSON escapes → HTML references → percent (≤3
rounds) → fold.

No open items. Known edge kept on purpose: a Windows path `C:\temp\nancy@…` masks `ancy@…`
(the `\n` reads as an escape); see README.

## §2 Precision (FP)

Each fix only removes claims and ships with its trap entry in `seed.json`.

No open items.

## §3 Recall (REC)

Label-cued only; none of these widens an unlabelled shape.

- **REC — card label forms still not recognised** (open since `9df8107`, 2026-12-05, unreleased). An
  unlabelled 15-digit Luhn-valid number from a network that issues no 15-digit cards (prefix 35, 4,
  51 to 55 and others) is no longer `CREDIT_CARD` unless a card label precedes it, and an HTML
  `name="cardNumber" value="…"` pair is not read as one, so such a value is left in the clear where
  `v1.1.1` masked it. Nor is a network name written as one key with `no`/`number` and no space:
  `visa_number=`, `visaNumber:`, `VisaNo:` leave it in the clear too (`mastercard_number` is caught,
  by the `card_number` cue). The spaced forms and `cc` + `no` are recognised (CHANGELOG
  `Unreleased`); `Troy` alone stays no label on purpose (a given name, a city). A fix failed
  review: its HTML rule let any
  quoted attribute act as a label for every type (`<input type="text" value="4155550173">` became a
  phone number). It is under the local tag `archive/oracle/card-label-forms` (not pushed). A fix
  must tie the pair to a card `name` and to `CREDIT_CARD` only. Settle this before the next tag.

### Parked ideas
- 💭 NPI by context rather than label: a FHIR identifier whose `system` is
  `http://hl7.org/fhir/sid/us-npi` (either key order) and an X12 `NM1` segment's `XX` qualifier.

## §4 Robustness & API (API)

No open items.

### Parked ideas
- 💭 Walking JSON document values. Large.

## §5 Performance (PERF)

`bench_test.go` holds the benchmarks; README "What it costs" states them for users. After PERF-1
and PERF-2 (Apple M5, clean / dirty / one escape): 100 KB JSON 11 / 32 / 12 ms; 1 MB prose 117 /
324 / 124 ms. Dense text is the slow case: its cue words are present, so their recognizers run.

No open items.

## §6 Measurement (MEAS)

Corpus now: 188 floor values, 0 missed, 0 FP, 0 traps fired; per-type and per-shape tables in
`go test -v -run Corpus`; `PIIDETECT_CORPUS_RESULTS=path` writes per-entry JSON for the TypeScript
port. `go test ./...` enforces the corpus, the README quickstart and a `go.mod` with no
requirements. CI (`.github/workflows/ci.yml`, restored 2026-12-15 on the owner's word after its
removal in `8583b3e`) runs that with `-race` on Go 1.26 and stable, plus gofmt, vet, the over-90%
coverage floor, and staticcheck and govulncheck on stable.

No open items. 🔬 OWED — the ask-meadowlark port's parity claim (55/55 at `d04df64`) is stale; that
repo's session re-scores with the results file.

## §7 Release (REL)

No open items. `v1.1.1` is tagged. Left as they are at v1, each changeable later without breaking
callers: `LOCATION` → `ADDRESS` in the default entity map (a reported type may change in a minor
release; callers pin it with their own `EntityMap`); a `Presidio`'s URL is unexported, so only
`NewPresidio` makes a usable one; no typed error yet for text over `MaxChars`. The `Type…` constants
stay plain strings by design: the set is open-ended.

## §8 Open-decisions index

- ~~**REL-2** tag `v1.0.0`?~~ **CLOSED 2026-12-03 (owner):** yes, after the v1 API pass and its review ("go fix everything and clear v1"; "push it yourself").
- ~~**REL-1** tag `v0.2.0` now, or after the breaking batch?~~ **CLOSED 2026-10-31 (owner):** tag `v0.2.0` now; breaking batch is `v0.3.0`.
- ~~**FP-2 / FP-4** label required for space-only SSN and phone shapes?~~ **CLOSED 2026-10-31 (owner):** yes.
- ~~**FP-6** tighter card issuer prefixes?~~ **CLOSED 2026-10-31 (owner):** yes.
- ~~**API-6 / API-7b** open v0.2 for breaking changes?~~ **CLOSED 2026-10-31 (owner):** yes, after the `v0.2.0` tag.
- ~~**REC-5** add MBI as a type?~~ **CLOSED 2026-10-31 (owner):** yes.
- ~~**v0.3.0** tag now that the breaking batch is on main?~~ **CLOSED 2026-10-31 (owner):** yes, tagged.
- ~~Bare line break between label and value, column-gap exception~~ **killed 2026-09-27:** unsafe; sends double-spaced and list wordings (folded TODO.md).
- ~~Bare 9-digit SSN, 10-digit phone, bare MRN, uncued non-MM/DD dates~~ **killed 2026-10-30:** existing traps show the precision cost.
- ~~Fold em dash / U+2015~~ **killed 2026-10-30:** sentence punctuation.
- ~~`(at)`/`dot` email obfuscation, dotted cards/SSNs~~ **killed 2026-10-30:** precision cost too high.
- ~~`Patient ID` / `Acct #` labels~~ **killed 2026-10-30:** nothing to validate; pattern-pack territory.
- ~~Retries in the Presidio client~~ **killed 2026-10-30:** runs inline under a 2 s budget.

## Appendix — consolidation history

- `TODO.md` (59 lines, notes from the ask-meadowlark TypeScript port; live item → MEAS-4, withdrawn
  column-gap suggestion → §8 struck line, divergences are port-side reference) — `git show 8b02d83:TODO.md`
- Not migrated: the port's divergence notes (uncued DOB removed there, comma after DOB cue, ZIP
  recognizer, fail-closed on out-of-range spans) — reference about another repo, recoverable above.
- Stays separate: `README.md` (spec of behavior and deliberate gaps), `CHANGELOG.md` (history).
