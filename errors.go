package piidetect

import "errors"

// ErrNoDetectors is reported by a Chain with no Detectors. Such a Chain runs
// the built-in regex floor in their place rather than return text unredacted.
var ErrNoDetectors = errors.New("piidetect: chain has no detectors; ran the built-in regex floor")

// ErrSpanOutOfRange is reported, inside the detector's DetectorError, when a
// detector returns spans with offsets outside the text. Run drops those spans:
// kept, they would panic a type guard or merge with valid neighbours into a
// union Mask cannot apply. Match it with errors.Is.
var ErrSpanOutOfRange = errors.New("piidetect: span offsets outside the text")

// DetectorError is one detector's failure: its Detect failed, it returned
// spans outside the text, or it rejected the chain's pattern pack. Run, and
// Chain.SetPatternPack for a rejected pack, join one per failure; find them
// with errors.As. Detector is the failing detector's Name and Err the cause.
type DetectorError struct {
	Detector string
	Err      error
}

// Error returns the detector's name and its cause: "presidio: …".
func (e *DetectorError) Error() string {
	if e.Err == nil {
		return e.Detector + ": failed"
	}
	return e.Detector + ": " + e.Err.Error()
}

// Unwrap returns the cause, so errors.Is and errors.As see through it.
func (e *DetectorError) Unwrap() error { return e.Err }

// RuleError is one pattern rule a SetPatternPack rejected: a rule that is not
// well formed (see PatternRule), or a regex the Regex cannot compile. Every
// SetPatternPack joins one per rejected rule; find them with errors.As. From
// Chain.SetPatternPack, a RuleError on its own means the chain rejected a
// malformed pack whole; one inside a *DetectorError means that detector
// rejected a well-formed pack.
type RuleError struct {
	ID   string // the rule's ID
	Type string // the rule's Type
	Err  error  // what is wrong with it
}

// Error returns the rule and the cause: "pattern emp-id (EMPLOYEE_ID): …".
func (e *RuleError) Error() string {
	why := "rejected"
	if e.Err != nil {
		why = e.Err.Error()
	}
	return "pattern " + e.ID + " (" + e.Type + "): " + why
}

// Unwrap returns the cause, such as a regexp/syntax error.
func (e *RuleError) Unwrap() error { return e.Err }
