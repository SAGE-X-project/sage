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

package core

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// source is a package of the core, without its tests, and its types.
type source struct {
	path  string
	files []*ast.File
	pkg   *types.Package
	info  *types.Info
}

// exportFiles finds the compiled export data of the packages that the core
// uses, so that imports resolve exactly as the go command builds them.
var exportFiles = sync.OnceValues(func() (map[string]string, error) { return listExports("-deps", "./...") })

func listExports(args ...string) (map[string]string, error) {
	out, err := exec.Command("go", append([]string{"list", "-export", "-f", "{{.ImportPath}}\t{{.Export}}"}, args...)...).Output()
	if err != nil {
		return nil, fmt.Errorf("go list -export: %w", err)
	}
	files := map[string]string{}
	for line := range strings.Lines(string(out)) {
		path, file, _ := strings.Cut(strings.TrimSpace(line), "\t")
		files[path] = file
	}
	return files, nil
}

func openExport(path string) (io.ReadCloser, error) {
	files, err := exportFiles()
	if err != nil {
		return nil, err
	}
	file := files[path]
	if file == "" { // only a fixture imports it
		if files, err = listExports(path); err != nil {
			return nil, err
		}
		file = files[path]
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

// load type-checks the files of dir, or returns nil if it has none.
func load(imp types.Importer, dir, path string) (*source, error) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	p := &source{path: path, info: &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{},
		Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{},
	}}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		p.files = append(p.files, f)
	}
	if len(p.files) == 0 {
		return nil, nil
	}
	p.pkg, err = (&types.Config{Importer: imp}).Check(path, fset, p.files, p.info)
	return p, err
}

var corePackages = sync.OnceValues(func() (all []*source, err error) {
	imp := importer.ForCompiler(token.NewFileSet(), "gc", openExport)
	err = filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		if path != "." && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".")) {
			return filepath.SkipDir
		}
		importPath := modulePath
		if path != "." {
			importPath += "/" + filepath.ToSlash(path)
		}
		p, err := load(imp, path, importPath)
		if p != nil {
			all = append(all, p)
		}
		return err
	})
	if err == nil && len(all) < 10 {
		err = errors.New("most packages were not found")
	}
	return all, err
})

// loadCore returns every package of the module.
func loadCore(t *testing.T) []*source {
	t.Helper()
	all, err := corePackages()
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// loadFixture returns the package in dir, which the go command ignores.
func loadFixture(t *testing.T, dir string) *source {
	t.Helper()
	p, err := load(importer.ForCompiler(token.NewFileSet(), "gc", openExport), dir, modulePath+"/"+dir)
	if err != nil || p == nil {
		t.Fatalf("%s: %v", dir, err)
	}
	return p
}
