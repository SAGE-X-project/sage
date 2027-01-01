//go:build ignore

// Command third-party-licenses prints the license texts of everything that the
// named commands contain on the platforms of a release. MIT, BSD, ISC and
// Apache-2.0 ask to pass on these texts with a binary. A module without a
// license is an error.
//
//	go run tools/scripts/third-party-licenses.go ./cmd/... ./examples/...
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const own = "github.com/sage-x-project/sage"

var (
	licenseFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents)([.-].*)?$`)
	licenseText = regexp.MustCompile(`(?i)^(licen[cs]e|copying)`)
)

type pkg struct {
	Dir      string
	Standard bool
	CgoFiles []string
	Module   *struct{ Path, Version, Dir string }
}

// module has the folder of a module and its license files, by their full names.
type module struct {
	dir   string
	files []string
}

func main() {
	log.SetFlags(0)
	if err := run(os.Stdout, os.Args[1:]); err != nil {
		log.Fatal("third-party-licenses: ", err)
	}
}

func run(w io.Writer, patterns []string) error {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return fmt.Errorf("go env: %w", err)
	}
	goroot := strings.TrimSpace(string(out))
	files, err := licenses(goroot)
	if err != nil {
		return err
	}
	modules := map[string]module{"Go standard library": {goroot, files}}
	for _, platform := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"} {
		// The archives are built without cgo, the image with it.
		for _, cgo := range []string{"0", "1"} {
			if err := collect(modules, platform, cgo, patterns); err != nil {
				return fmt.Errorf("%s CGO_ENABLED=%s: %w", platform, cgo, err)
			}
		}
	}
	return write(w, modules)
}

// collect adds the license files that apply to the packages of a build: those
// in the folder of a package and in every folder above it in its module. A
// package with cgo can have a C library with its own license below it.
func collect(modules map[string]module, platform, cgo string, patterns []string) error {
	goos, goarch, _ := strings.Cut(platform, "/")
	cmd := exec.Command("go", append([]string{"list", "-deps", "-json=Dir,Standard,CgoFiles,Module", "--"}, patterns...)...)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED="+cgo)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("go list: %w", err)
	}
	for dec := json.NewDecoder(strings.NewReader(string(out))); ; {
		var p pkg
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return fmt.Errorf("go list: %w", err)
		}
		if p.Standard || p.Module == nil || p.Module.Path == own || strings.HasPrefix(p.Module.Path, own+"/") {
			continue
		}
		var found []string
		add := func(dir string) error {
			files, err := licenses(dir)
			found = append(found, files...)
			return err
		}
		if len(p.CgoFiles) > 0 {
			err := filepath.WalkDir(p.Dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || !d.IsDir() {
					return err
				}
				return add(path)
			})
			if err != nil {
				return err
			}
		}
		for dir := p.Dir; ; dir = filepath.Dir(dir) {
			if err := add(dir); err != nil {
				return err
			}
			if dir == p.Module.Dir {
				break
			}
		}
		name := p.Module.Path + " " + p.Module.Version
		modules[name] = module{p.Module.Dir, append(modules[name].files, found...)}
	}
}

// licenses returns the license files in dir itself.
func licenses(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if e.Type().IsRegular() && licenseFile.MatchString(e.Name()) && filepath.Ext(e.Name()) != ".go" {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	return files, nil
}

func write(w io.Writer, modules map[string]module) error {
	names := make([]string, 0, len(modules))
	for name := range modules {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		m := modules[name]
		if !slices.ContainsFunc(m.files, func(f string) bool { return licenseText.MatchString(filepath.Base(f)) }) {
			return fmt.Errorf("%s has no license", name)
		}
		slices.Sort(m.files)
		for _, file := range slices.Compact(m.files) {
			text, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			short, err := filepath.Rel(m.dir, file)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "%s\n%s: %s\n\n%s\n", strings.Repeat("=", 80), name, filepath.ToSlash(short), text); err != nil {
				return err
			}
		}
	}
	return nil
}
