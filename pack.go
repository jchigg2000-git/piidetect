package piidetect

import (
	"errors"
	"fmt"
	"slices"
)

// RuleKind is how a PatternRule is applied. Its values are the strings a
// pattern pack stored as JSON carries in "kind".
type RuleKind string

// The rule kinds. The zero RuleKind, "", is KindRegex, so a stored pack may
// leave "kind" out of its regex rules.
const (
	// KindRegex is a recognizer: compiled by the Regex, sent to Presidio.
	KindRegex RuleKind = "regex"
	// KindDenyList is a list of terms Presidio claims as the rule's Type.
	KindDenyList RuleKind = "deny_list"
	// KindThreshold sets Presidio's score gate for the rule's Type.
	KindThreshold RuleKind = "threshold"
	// KindAllowList is a list of terms the Chain never reports as the
	// rule's Type, whichever detector claimed them.
	KindAllowList RuleKind = "allow_list"
)

// PatternRule is one rule of a pattern pack, the runtime addition to the
// built-in recognizers that Chain.SetPatternPack installs. Kind selects how
// the rule is applied: a regex rule is a recognizer, compiled by the Regex and
// sent to Presidio; deny-list and threshold rules are Presidio configuration
// the Regex skips; allow-list rules are the Chain's own. The JSON tags let a
// pack be stored as a JSON array.
//
// A rule is well formed when its Kind is one of the RuleKind constants or "",
// it has a Type, and the field its kind uses is set: a non-empty Regex with a
// Confidence in [0, 1], a non-empty DenyList or AllowList, or a Threshold in
// (0, 1]. Every SetPatternPack rejects a pack holding a rule that is not.
type PatternRule struct {
	// ID names the rule in the errors that reject it and in the recognizer
	// Presidio is sent.
	ID string `json:"id"`
	// Type is the Span.Type the rule's hits get; for an allow-list or
	// threshold rule, the type it applies to.
	Type string `json:"type"`
	// Kind is how the rule is applied; "" is KindRegex.
	Kind RuleKind `json:"kind,omitempty"`
	// Regex is a regex rule's pattern: RE2 in the Regex, Python's dialect in
	// Presidio, so write it to mean the same under both.
	Regex string `json:"regex,omitempty"`
	// DenyList is a deny-list rule's terms, matched by Presidio.
	DenyList []string `json:"deny_list,omitempty"`
	// AllowList is an allow-list rule's terms: the Chain suppresses a span of
	// Type whose text is one of them, matched case-insensitively.
	AllowList []string `json:"allow_list,omitempty"`
	// Threshold is a threshold rule's score gate for Type in Presidio
	// results, in (0, 1].
	Threshold float64 `json:"threshold,omitempty"`
	// Context lists words that, near a regex rule's hit, raise its score in
	// Presidio.
	Context []string `json:"context,omitempty"`
	// Confidence is a regex rule's score, in [0, 1]; zero means 0.75.
	Confidence float64 `json:"confidence,omitempty"`
}

func (r PatternRule) isRegex() bool { return r.Kind == "" || r.Kind == KindRegex }

// confidence is the rule's score, 0.75 when unset. Both engines use it: sent to
// Presidio as 0, an unscored rule's hits would all fall under the score gate.
func (r PatternRule) confidence() float64 {
	if r.Confidence == 0 {
		return 0.75
	}
	return r.Confidence
}

// check returns a *RuleError saying why r is not well formed, or nil.
func (r PatternRule) check() error {
	var why string
	switch {
	case r.isRegex():
		if r.Regex == "" {
			why = "empty regex"
		} else if r.Confidence < 0 || r.Confidence > 1 {
			why = fmt.Sprintf("confidence %v outside [0, 1]", r.Confidence)
		}
	case r.Kind == KindDenyList:
		if len(r.DenyList) == 0 {
			why = "empty deny list"
		}
	case r.Kind == KindThreshold:
		if r.Threshold <= 0 || r.Threshold > 1 {
			why = fmt.Sprintf("threshold %v outside (0, 1]", r.Threshold)
		}
	case r.Kind == KindAllowList:
		if len(r.AllowList) == 0 {
			why = "empty allow list"
		}
	default:
		why = fmt.Sprintf("unknown kind %q", r.Kind)
	}
	if why == "" && r.Type == "" {
		why = "no type"
	}
	if why == "" {
		return nil
	}
	return &RuleError{ID: r.ID, Type: r.Type, Err: errors.New(why)}
}

// checkRules returns one *RuleError per rule of a pack that is not well
// formed, joined, or nil.
func checkRules(rules []PatternRule) error {
	var errs []error
	for _, r := range rules {
		if err := r.check(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// clonePack copies rules and the lists they hold, so a pack kept past the
// call does not share memory the caller may go on to change.
func clonePack(rules []PatternRule) []PatternRule {
	out := slices.Clone(rules)
	for i := range out {
		out[i].DenyList = slices.Clone(out[i].DenyList)
		out[i].AllowList = slices.Clone(out[i].AllowList)
		out[i].Context = slices.Clone(out[i].Context)
	}
	return out
}
