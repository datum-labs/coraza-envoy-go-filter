// Copyright © 2026 Datum Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	xds "github.com/cncf/xds/go/xds/type/v3"
	"github.com/envoyproxy/envoy/contrib/golang/common/go/api"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
)

const crsDirectives = "Include @coraza-setup\nInclude @crs-setup\nInclude @owasp_crs/*.conf"

type stubCAPI struct{}

func (stubCAPI) Log(api.LogType, string) {}
func (stubCAPI) LogLevel() api.LogType   { return api.Critical }

func countingValidator() (*ruleSetValidator, *int) {
	calls := 0
	return newRuleSetValidator(func(string) (bool, error) {
		calls++
		return false, nil
	}), &calls
}

func parseConfig(t *testing.T, directives string) (any, error) {
	t.Helper()
	value, err := structpb.NewStruct(map[string]any{
		"directives":        directives,
		"default_directive": "waf1",
	})
	if err != nil {
		t.Fatalf("build config: %v", err)
	}
	packed, err := anypb.New(&xds.TypedStruct{Value: value})
	if err != nil {
		t.Fatalf("pack config: %v", err)
	}
	return Parser{}.Parse(packed, nil)
}

func TestParseCompilesAnUnchangedRuleSetOnce(t *testing.T) {
	api.SetCommonCAPI(stubCAPI{})
	original := ruleSets
	t.Cleanup(func() { ruleSets = original })
	validator, calls := countingValidator()
	ruleSets = validator

	for range 3 {
		parsed, err := parseConfig(t, `{"waf1":{"simple_directives":["SecRuleEngine On"]}}`)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if ref := parsed.(*Configuration).WafInstanceRefs["waf1"]; ref == "" {
			t.Fatal("parsed config has no cache key for waf1")
		}
	}
	if *calls != 1 {
		t.Fatalf("compiled %d times for one rule set, want 1", *calls)
	}

	if _, err := parseConfig(t, `{"waf1":{"simple_directives":["SecRuleEngine DetectionOnly"]}}`); err != nil {
		t.Fatalf("parse changed rule set: %v", err)
	}
	if *calls != 2 {
		t.Fatalf("compiled %d times for two rule sets, want 2", *calls)
	}
}

func TestParseRejectsAMalformedRuleSetEveryTime(t *testing.T) {
	for i := range 2 {
		if _, err := parseConfig(t, `{"waf1":{"simple_directives":["SecRule ARGS \"@rx (\" \"id:1,phase:1,deny\""]}}`); err == nil {
			t.Fatalf("parse %d accepted a malformed rule set", i+1)
		}
	}
}

func TestValidatorDoesNotRememberAFailure(t *testing.T) {
	fail := true
	v := newRuleSetValidator(func(string) (bool, error) {
		if fail {
			return false, errors.New("broken")
		}
		return false, nil
	})
	if err := v.Validate("a", ""); err == nil {
		t.Fatal("first validation passed, want an error")
	}
	fail = false
	if err := v.Validate("a", ""); err != nil {
		t.Fatalf("second validation: %v", err)
	}
}

func TestValidatorStaysBounded(t *testing.T) {
	v, _ := countingValidator()
	for i := range 3*maxValidatedRuleSets + 1 {
		if err := v.Validate(fmt.Sprint(i), ""); err != nil {
			t.Fatalf("validate: %v", err)
		}
		if len(v.passed) > maxValidatedRuleSets {
			t.Fatalf("remembers %d rule sets, limit is %d", len(v.passed), maxValidatedRuleSets)
		}
	}
	if len(v.passed) != maxValidatedRuleSets {
		t.Fatalf("remembers %d rule sets after eviction, want %d", len(v.passed), maxValidatedRuleSets)
	}
}

func TestCompileRuleSetReportsDiskReads(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "extra.conf")
	words := filepath.Join(dir, "words.data")
	for path, content := range map[string]string{rules: "SecRuleEngine On\n", words: "bad\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for name, tc := range map[string]struct {
		directives string
		want       bool
	}{
		"embedded rules":    {crsDirectives, false},
		"legacy aliases":    {"Include @crs-setup-conf\nInclude @recommended-conf\nInclude @owasp_crs/*.conf", false},
		"included file":     {"Include " + rules, true},
		"included glob":     {"Include " + filepath.Join(dir, "*.conf"), true},
		"empty glob":        {"Include " + filepath.Join(dir, "none-*.conf"), true},
		"operator data":     {`SecRule ARGS "@pmFromFile ` + words + `" "id:1,phase:1,deny"`, true},
		"no files involved": {"SecRuleEngine On", false},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := compileRuleSet(tc.directives)
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			if got != tc.want {
				t.Fatalf("readsDisk = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestValidatorRechecksARuleSetReadFromDisk(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "extra.conf")
	if err := os.WriteFile(rules, []byte("SecRuleEngine On\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v := newRuleSetValidator(compileRuleSet)
	if err := v.Validate("a", "Include "+rules); err != nil {
		t.Fatalf("valid file: %v", err)
	}
	if err := os.WriteFile(rules, []byte("NotADirective\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := v.Validate("a", "Include "+rules); err == nil {
		t.Fatal("accepted a rule set whose file on disk no longer compiles")
	}
}

func BenchmarkValidateUnchangedCRS(b *testing.B) {
	v := newRuleSetValidator(compileRuleSet)
	for b.Loop() {
		if err := v.Validate("crs", crsDirectives); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompileCRS(b *testing.B) {
	for b.Loop() {
		if _, err := compileRuleSet(crsDirectives); err != nil {
			b.Fatal(err)
		}
	}
}
