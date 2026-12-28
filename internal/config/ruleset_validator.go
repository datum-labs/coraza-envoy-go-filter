// Copyright © 2026 Datum Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"io"
	"io/fs"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3"
)

// maxValidatedRuleSets bounds the remembered hashes. At the limit, one
// arbitrary hash makes room for the new one.
const maxValidatedRuleSets = 1000

// ruleSetValidator compiles a rule set to check it and remembers the hash of
// each one that passed, so an unchanged rule set is compiled once and not on
// every configuration update.
//
// A rule set that reads a file from disk is compiled every time, because its
// hash does not change when the file does.
type ruleSetValidator struct {
	compile func(directives string) (readsDisk bool, err error)

	mu     sync.Mutex
	passed map[string]struct{}
}

func newRuleSetValidator(compile func(directives string) (readsDisk bool, err error)) *ruleSetValidator {
	return &ruleSetValidator{compile: compile, passed: make(map[string]struct{})}
}

// Validate returns the compile error of the rule set, or nil when it compiles
// or has compiled before. A failure is not remembered.
func (v *ruleSetValidator) Validate(hash, directives string) error {
	if v.hasPassed(hash) {
		return nil
	}
	readsDisk, err := v.compile(directives)
	if err != nil {
		return err
	}
	if !readsDisk {
		v.remember(hash)
	}
	return nil
}

func (v *ruleSetValidator) hasPassed(hash string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.passed[hash]
	return ok
}

func (v *ruleSetValidator) remember(hash string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.passed) >= maxValidatedRuleSets {
		for old := range v.passed {
			delete(v.passed, old)
			break
		}
	}
	v.passed[hash] = struct{}{}
}

// compileRuleSet builds a WAF from the directives and releases it at once. The
// request path builds its own through WafCache, so keeping this one was
// retention with no reader. Closing is what returns coraza's memoized patterns;
// the public coraza.WAF exposes no Close, so it is reached through io.Closer.
func compileRuleSet(directives string) (readsDisk bool, err error) {
	root := &diskReadRecorder{root: Root}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithErrorCallback(ErrorCallback).
		WithRootFS(root).
		WithDirectives(directives))
	if err != nil {
		return root.readsDisk, err
	}
	if closer, ok := waf.(io.Closer); ok {
		_ = closer.Close()
	}
	return root.readsDisk, nil
}

// diskReadRecorder notes whether anything outside the embedded rules, which
// rulesFS serves under "@", was read through it.
type diskReadRecorder struct {
	root      fs.FS
	readsDisk bool
}

func (r *diskReadRecorder) note(name string) {
	if !strings.HasPrefix(name, "@") {
		r.readsDisk = true
	}
}

func (r *diskReadRecorder) Open(name string) (fs.File, error) {
	r.note(name)
	return r.root.Open(name)
}

func (r *diskReadRecorder) ReadDir(name string) ([]fs.DirEntry, error) {
	r.note(name)
	return fs.ReadDir(r.root, name)
}

func (r *diskReadRecorder) ReadFile(name string) ([]byte, error) {
	r.note(name)
	return fs.ReadFile(r.root, name)
}
