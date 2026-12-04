package piidetect

import "maps"

// The built-in type names: the Span.Type the regex floor and the mapped
// Presidio entities claim, and so the placeholder Mask writes ("[SSN]"). Use
// them for Chain.Disable, pattern rules and switches on Span.Type; a pattern
// pack may add types of its own beside them.
const (
	TypeSSN        = "SSN"
	TypeCreditCard = "CREDIT_CARD"
	TypeIBAN       = "IBAN"
	TypeIP         = "IP"
	TypeEmail      = "EMAIL"
	TypePhone      = "PHONE"
	TypeMRN        = "MRN"
	TypeDOB        = "DOB"
	TypeMBI        = "MBI" // Medicare Beneficiary Identifier
	TypeNPI        = "NPI" // National Provider Identifier
	// The Presidio tier's alone: the regex floor claims none of these.
	TypePersonName     = "PERSON_NAME"
	TypeAddress        = "ADDRESS"
	TypeMedicalLicense = "MEDICAL_LICENSE" // a clinician's license or DEA registration number
)

// DefaultPresidioScoreGate is the score a Presidio result must reach to be
// kept, unless a threshold rule sets another for its type.
const DefaultPresidioScoreGate = 0.4

// presidioEntities is the default entity map. It is never modified:
// DefaultPresidioEntityMap hands out copies, and a Presidio with no EntityMap
// reads it directly.
var presidioEntities = map[string]string{
	"PERSON":          TypePersonName,
	"LOCATION":        TypeAddress,
	"EMAIL_ADDRESS":   TypeEmail,
	"PHONE_NUMBER":    TypePhone,
	"US_SSN":          TypeSSN,
	"US_ITIN":         TypeSSN, // SSN-shaped tax id; inherits the SSN hyphen guard
	"CREDIT_CARD":     TypeCreditCard,
	"IP_ADDRESS":      TypeIP,
	"IBAN_CODE":       TypeIBAN,
	"MEDICAL_LICENSE": TypeMedicalLicense,
	"DATE_TIME":       "",
	"URL":             "",
	"NRP":             "",
}

// DefaultPresidioEntityMap returns a new copy of the map a Presidio uses when
// its EntityMap is nil: presidio-analyzer entity types to this package's
// types. A type mapped to "" is dropped: DATE_TIME in particular is
// false-positive noise against semver strings and order numbers. Change the
// copy and set it as a Presidio's EntityMap to accept another entity type:
//
//	p := piidetect.NewPresidio("http://localhost:5002")
//	p.EntityMap = piidetect.DefaultPresidioEntityMap()
//	p.EntityMap["US_PASSPORT"] = "PASSPORT"
//
// A type this package has no validator for, such as one added this way, is
// accepted on the sidecar's score alone.
func DefaultPresidioEntityMap() map[string]string {
	return maps.Clone(presidioEntities)
}

// runeToByteOffsets maps each rune index (plus one past the end) to its byte
// offset. Presidio speaks unicode codepoints; Span offsets are bytes.
func runeToByteOffsets(s string) []int {
	offs := make([]int, 0, len(s)+1)
	for i := range s {
		offs = append(offs, i)
	}
	offs = append(offs, len(s))
	return offs
}
