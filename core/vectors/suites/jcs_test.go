// SAGE - Secure Agent Guarantee Engine
// Copyright (C) 2025 SAGE-X-project
//
// This file is part of SAGE.
//
// SAGE is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// SAGE is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with SAGE. If not, see <https://www.gnu.org/licenses/>.

package suites

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/vectors"
)

var update = flag.Bool("update", false, "rewrite testdata/<suite>.json from the suites")

const (
	spec = "0.9.0-draft.1.1"
	// The published files (sage-spec a69e901 v1/vectors), pinned by
	// vectors.TestPublishedFiles.
	published          = "../testdata/v1"
	publishedGenerator = "sage-vectors 1.5.2"
	publishedJCSDesc   = "RFC 8785 JSON Canonicalization Scheme as applied to HPKE response envelopes and A2A agent-card proofs."
)

func runner(t *testing.T, s vectors.Suite, gen string) *vectors.Runner {
	t.Helper()
	r, err := vectors.New(gen, []vectors.Suite{s}, core.WithSpecVersion(spec))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestJCSReproducesPublished regenerates the published jcs.json from the
// cases that existed in draft.1 and requires identical bytes.
func TestJCSReproducesPublished(t *testing.T) {
	s := jcsSuite()
	s.Description = publishedJCSDesc
	s.Cases = s.Cases[:4]
	files, err := runner(t, s, publishedGenerator).Generate(nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(published + "/jcs.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(files["jcs.json"], want) {
		t.Fatalf("regenerated jcs.json differs from the published file:\n%s", files["jcs.json"])
	}
}

// TestSuiteFiles checks testdata/<suite>.json with the runner and requires
// that regeneration reproduces it byte for byte. Run with -update to
// rewrite the files after a deliberate change.
func TestSuiteFiles(t *testing.T) {
	all, err := NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all.Suites() {
		r := runner(t, s, generator)
		name := vectors.FileName(s.Name)
		// Verify-mode outputs come from the previous file: this suite's own
		// file once it exists, the published one before that, so a new file
		// keeps the published randomised signatures.
		prev := os.DirFS("testdata")
		if _, err := os.Stat("testdata/" + name); errors.Is(err, os.ErrNotExist) {
			prev = os.DirFS(published)
		}
		files, err := r.Generate(prev)
		if err != nil {
			t.Fatal(err)
		}
		if *update {
			if err := os.WriteFile("testdata/"+name, files[name], 0o644); err != nil {
				t.Fatal(err)
			}
		}
		stored, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(stored, files[name]) {
			t.Errorf("%s: regeneration changes the file; run go test -update", name)
		}
		if err := r.Check(fstest.MapFS{name: {Data: stored}}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	paths, err := filepath.Glob("testdata/*.json")
	if err != nil || len(paths) != len(all.Suites()) {
		t.Errorf("%d files for %d suites, %v", len(paths), len(all.Suites()), err)
	}
}

// TestDescriptionsNameNoFunction: the vectors are for every implementation, so
// their descriptions name no function of a Go package. A published vector keeps
// the description that it was published with.
func TestDescriptionsNameNoFunction(t *testing.T) {
	type file struct {
		Description string
		Vectors     []struct{ Name, Description string }
	}
	read := func(name string) (f file) {
		data, err := os.ReadFile(name)
		if errors.Is(err, os.ErrNotExist) {
			return f // transport.json has no published file
		}
		if err := errors.Join(err, json.Unmarshal(data, &f)); err != nil {
			t.Fatal(err)
		}
		return f
	}
	function := regexp.MustCompile(`\b[a-z][a-z0-9]*\.[A-Z]\w*`)
	for _, suite := range []string{"jcs", "crypto", "did", "rfc9421", "session", "transport", "hpke"} {
		old := map[string]string{}
		for _, v := range read(published + "/" + suite + ".json").Vectors {
			old[v.Name] = v.Description
		}
		f := read("testdata/" + suite + ".json")
		if len(f.Vectors) == 0 || function.MatchString(f.Description) {
			t.Errorf("%s: %q", suite, f.Description)
		}
		for _, v := range f.Vectors {
			if got := function.FindString(v.Description); got != "" && v.Description != old[v.Name] {
				t.Errorf("%s/%s names %s", suite, v.Name, got)
			}
		}
	}
}

// TestRejectDescriptionsNameStage: the README of the vectors promises that the
// description of a reject vector names the stage at which the input is
// refused, with the place of the specification that has the rule.
func TestRejectDescriptionsNameStage(t *testing.T) {
	r, err := NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	stage := regexp.MustCompile(`; rejected when [^;()]+ \(0\d §\d+(\.\d+)?( step \d+)?\)\.( |$)`)
	for _, s := range r.Suites() {
		rejects := 0
		for _, c := range s.Cases {
			if c.Mode != vectors.ModeReject {
				continue
			}
			rejects++
			if s.Name == "rfc9421" && c.Name == "signature-input-too-large" {
				// 03 §5 has no step for the size of a field.
				if !strings.HasSuffix(c.Description, "; rejected by the field size limit before parsing (E03-21).") {
					t.Errorf("%s/%s: %q", s.Name, c.Name, c.Description)
				}
				continue
			}
			if n := len(stage.FindAllString(c.Description, -1)); n != 1 {
				t.Errorf("%s/%s names %d stages: %q", s.Name, c.Name, n, c.Description)
			}
		}
		if rejects == 0 {
			t.Errorf("%s has no reject vector", s.Name)
		}
	}
}

// TestRejectInputsAreStrict makes sure a reject vector cannot pass for the
// wrong reason, such as an input map the case cannot read.
func TestRejectInputsAreStrict(t *testing.T) {
	for _, in := range []map[string]any{
		{},
		{"json": "{}", "json_hex": "7b7d"},
		{"json": 1},
		{"json_hex": "7B7D"},
		{"json_hex": "7"},
	} {
		if err := rejectSigned(in); err == nil {
			t.Errorf("%v accepted", in)
		} else if r := (*core.Rejection)(nil); errors.As(err, &r) {
			t.Errorf("%v: unreadable input must not be a rejection", in)
		}
	}
	if err := rejectSigned(map[string]any{"json": cardJSON}); err != nil {
		t.Fatalf("the base card must be accepted: %v", err)
	}
	if err := rejectSigned(map[string]any{"json": hpkeResponseJSON}); err != nil {
		t.Fatalf("the base HPKE response must be accepted: %v", err)
	}
}

func isRejection(err error) bool {
	var r *core.Rejection
	return errors.As(err, &r)
}
