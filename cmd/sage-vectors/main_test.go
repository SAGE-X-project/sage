package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The files of sage-spec v1/vectors; CI compares the two.
const stored = "../../core/vectors/suites/testdata"

func sageVectors(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, err bytes.Buffer
	code = run(args, &out, &err)
	return code, out.String(), err.String()
}

func TestCheck(t *testing.T) {
	code, out, errs := sageVectors(t, "check", "-dir", stored)
	if code != 0 || errs != "" || !strings.Contains(out, "211 vectors in 7 suites") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

func TestCheckRefuses(t *testing.T) {
	files := copyStored(t)
	edit := func(name, old, new string) func(string) {
		return func(dir string) {
			data := strings.Replace(files[name], old, new, 1)
			if data == files[name] {
				t.Fatalf("%s does not hold %q", name, old)
			}
			write(t, dir, name, data)
		}
	}
	for name, change := range map[string]func(dir string){
		"a file that is missing": func(dir string) {
			if err := os.Remove(filepath.Join(dir, "transport.json")); err != nil {
				t.Fatal(err)
			}
		},
		"another specification": edit("jcs.json", "0.9.0-draft.1.1", "0.9.0-draft.1"),
		"another output":        edit("crypto.json", `"reject": true`, `"reject": false`),
	} {
		dir := t.TempDir()
		for file, data := range files {
			write(t, dir, file, data)
		}
		change(dir)
		if code, out, errs := sageVectors(t, "check", "-dir", dir); code != 1 || out != "" || !strings.Contains(errs, dir) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errs)
		}
	}
}

func TestGenerateChangesNothing(t *testing.T) {
	want := copyStored(t)
	dir := t.TempDir()
	for file, data := range want {
		write(t, dir, file, data)
	}
	if code, out, errs := sageVectors(t, "gen", "-dir", dir); code != 0 || errs != "" || !strings.Contains(out, "7 files") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
	for file, data := range want {
		got, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != data {
			t.Errorf("%s changed", file)
		}
	}
	// In an empty directory the random outputs are new, and they verify.
	empty := t.TempDir()
	if code, _, errs := sageVectors(t, "gen", "-dir", empty); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if code, _, errs := sageVectors(t, "check", "-dir", empty); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
}

func TestGenerateNeedsTheDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "typo")
	if code, _, errs := sageVectors(t, "gen", "-dir", dir); code != 1 || errs == "" {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("the directory was made")
	}
}

func TestGenerateStaysInTheDirectory(t *testing.T) {
	dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "outside")
	if err := os.Symlink(outside, filepath.Join(dir, "transport.json")); err != nil {
		t.Skip(err)
	}
	if code, out, errs := sageVectors(t, "gen", "-dir", dir); code != 1 || out != "" || !strings.Contains(errs, dir) {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
	if _, err := os.Lstat(outside); err == nil {
		t.Error("a file outside of the directory was written")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("%d entries, %v: some files were written before the refusal", len(entries), err)
	}
}

func TestList(t *testing.T) {
	code, out, _ := sageVectors(t, "list")
	if code != 0 || strings.Count(out, "\n") != 211+7 || !strings.Contains(out, "transport\n") {
		t.Fatalf("exit %d, %d lines", code, strings.Count(out, "\n"))
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		nil, {"nonsense"}, {"check"}, {"gen"}, {"check", "-dir", stored, "-nonsense"}, {"check", "-dir", stored, "extra"},
		{"list", "-dir", stored}, {"verify"}, {"verify", "-dir", stored},
	} {
		if code, out, errs := sageVectors(t, args...); code != 2 || out != "" || errs == "" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
	if code, out, _ := sageVectors(t, "version"); code != 0 || !strings.Contains(out, "0.9.0-draft.1.1") {
		t.Errorf("version: exit %d, %q", code, out)
	}
}

func copyStored(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(stored, "*.json"))
	if err != nil || len(paths) != 7 {
		t.Fatalf("%d files, %v", len(paths), err)
	}
	files := map[string]string{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(path)] = string(data)
	}
	return files
}

func write(t *testing.T, dir, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}
