package piidetect_test

import (
	"context"
	"errors"
	"fmt"

	"github.com/jchigg2000-git/piidetect"
)

// sidecarDown stands in for a detector that fails: a Presidio sidecar that
// is down, or a Detector of your own.
type sidecarDown struct{}

func (sidecarDown) Name() string { return "sidecar" }

func (sidecarDown) Detect(context.Context, string) ([]piidetect.Span, error) {
	return nil, errors.New("connection refused")
}

// A failed detector does not stop the chain: the regex floor's spans are still
// masked, and the error names the detector that failed. What that detector
// would have caught (here, the name) is still in the text, so a non-nil error
// means fail closed: drop the text or mask all of it.
func ExampleDetectorError() {
	chain := &piidetect.Chain{Detectors: []piidetect.Detector{piidetect.NewRegex(), sidecarDown{}}}
	clean, err := chain.Redact(context.Background(), "Patient Jane Roe, SSN 078-05-1120")
	fmt.Println(clean)
	var de *piidetect.DetectorError
	if errors.As(err, &de) {
		fmt.Printf("%s failed: %v\n", de.Detector, de.Err)
	}
	if err != nil {
		fmt.Println("fail closed: the text is not sent")
	}
	// Output:
	// Patient Jane Roe, SSN [SSN]
	// sidecar failed: connection refused
	// fail closed: the text is not sent
}
