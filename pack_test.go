package piidetect

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// A pack stored as JSON in the format every release has read — "kind" left
// out of a regex rule, or one of the four strings — still loads, every
// detector and the chain accept it, and it writes back with the same strings.
func TestPackFileLoads(t *testing.T) {
	raw, err := os.ReadFile("testdata/pack.json")
	if err != nil {
		t.Fatal(err)
	}
	var pack []PatternRule
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	kinds := []RuleKind{"", KindRegex, KindDenyList, KindThreshold, KindAllowList}
	for i, r := range pack {
		if r.Kind != kinds[i] {
			t.Errorf("rule %s: Kind = %q, want %q", r.ID, r.Kind, kinds[i])
		}
	}
	chain := NewWithPresidio("http://127.0.0.1:0")
	if err := chain.SetPatternPack(pack); err != nil {
		t.Fatalf("Chain.SetPatternPack: %v", err)
	}
	rx := chain.Detectors[0].(*Regex)
	if spans, _ := rx.Detect(context.Background(), "badge EMP123456"); len(spans) != 1 || spans[0].Type != "EMPLOYEE_ID" {
		t.Errorf("the file's regex rule did not reach the Regex: %v", spans)
	}

	out, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	var before, after []map[string]any
	if err := json.Unmarshal(raw, &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &after); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Errorf("round trip changed the pack:\n got %s\nwant %s", out, raw)
	}
}

// Every SetPatternPack holds a rule to the same terms and rejects the pack
// with the same message, naming the rule and what is wrong with it.
func TestMalformedRulesRejectedAlike(t *testing.T) {
	cases := []struct {
		rule PatternRule
		want string
	}{
		{PatternRule{ID: "k", Type: "MRN", Kind: "regexp", Regex: `MRN\d+`}, `pattern k (MRN): unknown kind "regexp"`},
		{PatternRule{ID: "e", Type: "MRN"}, `pattern e (MRN): empty regex`},
		{PatternRule{ID: "t", Regex: `X\d+`}, `pattern t (): no type`},
		{PatternRule{ID: "c", Type: "X", Regex: `X\d+`, Confidence: 1.5}, `pattern c (X): confidence 1.5 outside [0, 1]`},
		{PatternRule{ID: "d", Type: "X", Kind: KindDenyList}, `pattern d (X): empty deny list`},
		{PatternRule{ID: "g", Type: "X", Kind: KindThreshold}, `pattern g (X): threshold 0 outside (0, 1]`},
		{PatternRule{ID: "a", Type: "X", Kind: KindAllowList}, `pattern a (X): empty allow list`},
	}
	good := []PatternRule{{ID: "emp", Type: "EMPLOYEE_ID", Regex: `\bEMP\d{6}\b`}}
	for _, c := range cases {
		rx, p := NewRegex(), NewPresidio("http://127.0.0.1:0")
		chain := &Chain{Detectors: []Detector{NewRegex()}}
		for name, set := range map[string]func([]PatternRule) error{
			"Regex": rx.SetPatternPack, "Presidio": p.SetPatternPack, "Chain": chain.SetPatternPack,
		} {
			if err := set(good); err != nil {
				t.Fatalf("%s: good pack: %v", name, err)
			}
			if err := set(append(good, c.rule)); err == nil || err.Error() != c.want {
				t.Errorf("%s.SetPatternPack = %v, want %q", name, err, c.want)
			}
		}
		// The previous pack stays in force.
		if spans, _ := rx.Detect(context.Background(), "EMP123456"); len(spans) != 1 {
			t.Errorf("%s: the Regex lost its previous pack", c.rule.ID)
		}
		if got := len(p.pack.Load().rules); got != 1 {
			t.Errorf("%s: the Presidio holds %d rules, want its previous 1", c.rule.ID, got)
		}
	}
}

// The default entity map is handed out as a copy, so no caller can change
// what another Presidio reads; a Presidio's own EntityMap replaces it. A
// clinician's MEDICAL_LICENSE is its own type, not a patient's MRN.
func TestPresidioEntityMapIsPerInstance(t *testing.T) {
	m := DefaultPresidioEntityMap()
	m["PERSON"] = "CHANGED"
	m["US_PASSPORT"] = "PASSPORT"
	if got := DefaultPresidioEntityMap()["PERSON"]; got != TypePersonName {
		t.Fatalf("editing a copy reached the default: PERSON -> %q", got)
	}

	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `[
			{"entity_type":"PERSON","start":0,"end":8,"score":0.9},
			{"entity_type":"US_PASSPORT","start":13,"end":22,"score":0.9},
			{"entity_type":"MEDICAL_LICENSE","start":27,"end":36,"score":0.9}
		]`)
	}))
	defer stub.Close()
	text := "Jane Roe pp. 912803456 DEA AB1234563"
	types := func(p *Presidio) string {
		spans, err := p.Detect(context.Background(), text)
		if err != nil {
			t.Fatal(err)
		}
		var ts []string
		for _, sp := range spans {
			ts = append(ts, sp.Type)
		}
		return strings.Join(ts, ",")
	}
	if got := types(NewPresidio(stub.URL)); got != "PERSON_NAME,MEDICAL_LICENSE" {
		t.Errorf("default map: %s, want PERSON_NAME,MEDICAL_LICENSE (US_PASSPORT unmapped)", got)
	}
	custom := NewPresidio(stub.URL)
	custom.EntityMap = DefaultPresidioEntityMap()
	custom.EntityMap["US_PASSPORT"] = "PASSPORT"
	if got := types(custom); got != "PERSON_NAME,PASSPORT,MEDICAL_LICENSE" {
		t.Errorf("custom map: %s, want PERSON_NAME,PASSPORT,MEDICAL_LICENSE", got)
	}
	if got := types(&Presidio{url: stub.URL}); got != "PERSON_NAME,MEDICAL_LICENSE" {
		t.Errorf("zero EntityMap: %s, want the default's PERSON_NAME,MEDICAL_LICENSE", got)
	}
}

// A pack Presidio keeps is its own copy: a caller reusing the slices it
// passed does not change what the next request sends.
func TestPresidioPackIsCopied(t *testing.T) {
	deny := []string{"Diego Mensah"}
	pack := []PatternRule{{ID: "d", Type: TypePersonName, Kind: KindDenyList, DenyList: deny}}
	p := NewPresidio("http://127.0.0.1:0")
	if err := p.SetPatternPack(pack); err != nil {
		t.Fatal(err)
	}
	deny[0] = "changed"
	pack[0].Type = "changed"
	kept := p.pack.Load()
	if kept.rules[0].Type != TypePersonName || kept.rules[0].DenyList[0] != "Diego Mensah" {
		t.Errorf("the kept pack shares the caller's memory: %+v", kept.rules[0])
	}
	if got := kept.adhoc[0]["deny_list"].([]string)[0]; got != "Diego Mensah" {
		t.Errorf("the request payload shares the caller's memory: %q", got)
	}
}

// The docs say a Chain may Run on many goroutines while its pack is swapped;
// go test -race holds them to it.
func TestChainConcurrentRunAndSetPatternPack(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `[]`)
	}))
	defer stub.Close()
	c := NewWithPresidio(stub.URL)
	packs := [][]PatternRule{
		{{ID: "emp", Type: "EMPLOYEE_ID", Regex: `\bEMP\d{6}\b`}, {ID: "g", Type: TypePersonName, Kind: KindThreshold, Threshold: 0.3}},
		{{ID: "ours", Type: TypeEmail, Kind: KindAllowList, AllowList: []string{"support@example.com"}}},
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 20 {
				if i%2 == 0 {
					if err := c.SetPatternPack(packs[j%2]); err != nil {
						t.Error(err)
					}
				} else if _, err := c.Redact(context.Background(), "EMP123456 ssn 078-05-1120 support@example.com"); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
}

// gateDetector takes packs like a real detector, records the one it holds,
// rejects packs whose first rule has ID reject, and on a pack whose first
// rule has ID block signals entered and waits for release.
type gateDetector struct {
	name             string
	reject, block    string
	entered, release chan struct{}
	mu               sync.Mutex
	held             string
}

func (g *gateDetector) Name() string                                   { return g.name }
func (g *gateDetector) Detect(context.Context, string) ([]Span, error) { return nil, nil }
func (g *gateDetector) holds() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.held
}
func (g *gateDetector) SetPatternPack(rules []PatternRule) error {
	id := rules[0].ID
	if id == g.reject {
		return errors.New("rejected " + id)
	}
	if id == g.block {
		close(g.entered)
		<-g.release
	}
	g.mu.Lock()
	g.held = id
	g.mu.Unlock()
	return nil
}

// Two SetPatternPack calls at once apply one after the other. Without that,
// p2 reached R and S and waited in B while p1 ran through (R rejecting it, S
// taking it); p2 then finished with nil and left R and B on p2, S on p1, and
// Run reporting nothing.
func TestChainSetPatternPackCallsDoNotInterleave(t *testing.T) {
	p1 := []PatternRule{{ID: "p1", Type: "X", Regex: `X\d+`}}
	p2 := []PatternRule{{ID: "p2", Type: "X", Regex: `X\d+`}}
	r := &gateDetector{name: "R", reject: "p1"}
	s := &gateDetector{name: "S"}
	b := &gateDetector{name: "B", block: "p2", entered: make(chan struct{}), release: make(chan struct{})}
	c := &Chain{Detectors: []Detector{r, s, b}}

	done2 := make(chan error)
	go func() { done2 <- c.SetPatternPack(p2) }()
	<-b.entered
	done1 := make(chan error)
	go func() { done1 <- c.SetPatternPack(p1) }()
	// Without the fix p1 runs to the end now; with it, it waits for p2.
	select {
	case <-done1:
		done1 = nil
	case <-time.After(200 * time.Millisecond):
	}
	close(b.release)
	if err := <-done2; err != nil {
		t.Errorf("p2: %v", err)
	}
	if done1 != nil {
		if err := <-done1; err == nil {
			t.Error("p1: R rejected it, want an error")
		}
	}
	_, err := c.Run(context.Background(), "x")
	same := r.holds() == s.holds() && s.holds() == b.holds()
	if !same && err == nil {
		t.Errorf("R holds %s, S %s, B %s, and Run reports nothing", r.holds(), s.holds(), b.holds())
	}
	if s.holds() != "p1" || b.holds() != "p1" || err == nil || !strings.Contains(err.Error(), "rejected p1") {
		t.Errorf("want p1, the last to finish, in S and B and R's rejection of it reported; S %s, B %s, Run %v", s.holds(), b.holds(), err)
	}
}

// An empty or nil pack clears every pack rule and every recorded rejection.
func TestChainEmptyPackClears(t *testing.T) {
	ctx := context.Background()
	for name, empty := range map[string][]PatternRule{"nil": nil, "empty": {}} {
		rx := NewRegex()
		c := &Chain{Detectors: []Detector{rx}}
		if err := c.SetPatternPack([]PatternRule{{ID: "emp", Type: "EMPLOYEE_ID", Regex: `\bEMP\d{6}\b`}}); err != nil {
			t.Fatal(err)
		}
		if err := c.SetPatternPack([]PatternRule{{ID: "bad", Type: "X", Regex: `(`}}); err == nil {
			t.Fatal("want the Regex's rejection")
		}
		if err := c.SetPatternPack([]PatternRule{{ID: "typo", Type: "X", Kind: "regexp", Regex: `X`}}); err == nil {
			t.Fatal("want the chain's rejection")
		}
		if _, err := c.Run(ctx, "EMP123456"); err == nil {
			t.Fatalf("%s: both rejections should be reported before clearing", name)
		}
		if err := c.SetPatternPack(empty); err != nil {
			t.Fatalf("%s pack: %v", name, err)
		}
		got, err := c.Redact(ctx, "EMP123456")
		if err != nil || got != "EMP123456" {
			t.Errorf("%s pack: Redact = %q, %v; want the rule gone and no rejection", name, got, err)
		}
	}
}

// A detector with the old SetPatternPack, which cannot report an error, is
// named in the error rather than silently left on no pack.
func TestChainReportsDetectorWithOldPackMethod(t *testing.T) {
	c := &Chain{Detectors: []Detector{NewRegex(), oldPackDetector{}}}
	err := c.SetPatternPack([]PatternRule{{ID: "emp", Type: "EMPLOYEE_ID", Regex: `\bEMP\d{6}\b`}})
	var de *DetectorError
	if !errors.As(err, &de) || de.Detector != "old" || !strings.Contains(err.Error(), "must return an error") {
		t.Errorf("SetPatternPack = %v, want the old-shape detector named", err)
	}
	if _, err := c.Run(context.Background(), "x"); !errors.As(err, &de) || de.Detector != "old" {
		t.Errorf("Run = %v, want it reported until fixed", err)
	}
}

type oldPackDetector struct{}

func (oldPackDetector) Name() string                                   { return "old" }
func (oldPackDetector) Detect(context.Context, string) ([]Span, error) { return nil, nil }
func (oldPackDetector) SetPatternPack([]PatternRule)                   {}

// errors.As tells a malformed pack (rule errors only) from one a detector
// rejected (a *DetectorError, with the rule error inside it).
func TestChainPackErrorsTellApart(t *testing.T) {
	c := &Chain{Detectors: []Detector{NewRegex()}}
	var de *DetectorError
	var re *RuleError

	err := c.SetPatternPack([]PatternRule{{ID: "typo", Type: "X", Kind: "alow_list", AllowList: []string{"x"}}})
	if errors.As(err, &de) || !errors.As(err, &re) || re.ID != "typo" {
		t.Errorf("malformed pack: %v, want a *RuleError for typo and no *DetectorError", err)
	}
	err = c.SetPatternPack([]PatternRule{{ID: "re2", Type: "X", Regex: `(?<=x)y`}})
	if !errors.As(err, &de) || de.Detector != "regex" || !errors.As(err, &re) || re.ID != "re2" {
		t.Errorf("rejected pack: %v, want the regex's *DetectorError holding the *RuleError for re2", err)
	}
}
