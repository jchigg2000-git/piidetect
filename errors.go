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
