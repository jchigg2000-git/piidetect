package piidetect

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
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
// what another Presidio reads; a Presidio's own EntityMap replaces it.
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
			{"entity_type":"US_PASSPORT","start":13,"end":22,"score":0.9}
		]`)
	}))
	defer stub.Close()
	text := "Jane Roe pp. 912803456"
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
	if got := types(NewPresidio(stub.URL)); got != "PERSON_NAME" {
		t.Errorf("default map: %s, want PERSON_NAME (US_PASSPORT unmapped)", got)
	}
	custom := NewPresidio(stub.URL)
	custom.EntityMap = DefaultPresidioEntityMap()
	custom.EntityMap["US_PASSPORT"] = "PASSPORT"
	if got := types(custom); got != "PERSON_NAME,PASSPORT" {
		t.Errorf("custom map: %s, want PERSON_NAME,PASSPORT", got)
	}
	if got := types(&Presidio{url: stub.URL}); got != "PERSON_NAME" {
		t.Errorf("zero EntityMap: %s, want the default's PERSON_NAME", got)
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
