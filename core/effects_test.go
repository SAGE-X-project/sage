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
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A host embeds the core and its adapters in a process that is not theirs, such
// as an MCP server that speaks JSON-RPC over its standard output. So they write
// nothing there, read nothing from the environment, have no variable that
// another package can change, and start nothing before the host asks for it
// (S-04, M7).

// background lists the constructors that lead to something that runs later,
// with the reason.
var background = map[string]string{
	"session.NewPeer":  "a timer erases an abandoned session (D39)",
	"session.NewLocal": "a timer erases an abandoned session (D39)",
}

// processWide names what belongs to the process and not to a library.
var processWide = map[string][]string{
	"os":  {"Stdin", "Stdout", "Stderr", "Getenv", "LookupEnv", "Environ", "ExpandEnv", "Expand", "Setenv", "Unsetenv", "Clearenv", "Exit", "Args", "Chdir"},
	"fmt": {"Print", "Printf", "Println", "Scan", "Scanf", "Scanln"},
	"log/slog": {"Default", "SetDefault", "SetLogLoggerLevel", "Debug", "Info", "Warn", "Error", "Log", "LogAttrs",
		"DebugContext", "InfoContext", "WarnContext", "ErrorContext", "With"},
	"syscall":   {"Getenv", "Setenv", "Environ", "Stdout", "Stderr", "Exit", "Kill"},
	"net/http":  {"DefaultClient", "DefaultTransport", "DefaultServeMux", "Handle", "HandleFunc", "Get", "Post", "PostForm", "Head"},
	"os/signal": {"Notify", "NotifyContext", "Ignore", "Reset"},
}

// pkg is what the check needs of the non-test files of one directory.
type pkg struct {
	name  string
	files []*ast.File
}

// effects returns the faults of p. inner says that no host can import p.
func effects(p pkg, inner bool) (faults []string) {
	add := func(s string) { faults = append(faults, p.name+": "+s) }
	runs, calls := map[string]bool{}, map[string][]string{}
	for _, f := range p.files {
		imports := map[string]string{}
		for _, i := range f.Imports {
			path := strings.Trim(i.Path.Value, `"`)
			name := path[strings.LastIndex(path, "/")+1:]
			if i.Name != nil {
				name = i.Name.Name
			}
			imports[name] = path
			if path == "log" {
				add("imports log, whose default logger writes to the standard error")
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok && slices.Contains(processWide[imports[x.Name]], n.Sel.Name) {
					add("uses " + x.Name + "." + n.Sel.Name)
				}
			case *ast.CallExpr:
				if x, ok := n.Fun.(*ast.Ident); ok && (x.Name == "print" || x.Name == "println") {
					add("uses " + x.Name)
				}
			}
			return true
		})
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				for _, name := range variables(d) {
					if ast.IsExported(name) && !strings.HasPrefix(name, "Err") && !inner {
						add("has the exported variable " + name)
					}
				}
			case *ast.FuncDecl:
				if d.Name.Name == "init" && d.Recv == nil {
					add("has an init function")
				}
				if d.Body == nil {
					continue
				}
				started, called := inspectBody(d.Body)
				runs[d.Name.Name] = runs[d.Name.Name] || started
				calls[d.Name.Name] = append(calls[d.Name.Name], called...)
			}
		}
	}
	for name := range calls {
		if strings.HasPrefix(name, "New") && reaches(name, runs, calls, map[string]bool{}) && background[p.name+"."+name] == "" {
			add(name + " starts something that runs in the background")
		}
	}
	slices.Sort(faults)
	return faults
}

func variables(d *ast.GenDecl) (names []string) {
	if d.Tok != token.VAR {
		return nil
	}
	for _, s := range d.Specs {
		if v, ok := s.(*ast.ValueSpec); ok {
			for _, n := range v.Names {
				names = append(names, n.Name)
			}
		}
	}
	return names
}

// inspectBody reports whether b starts a goroutine or a timer, and the names of
// the functions and methods that it calls.
func inspectBody(b *ast.BlockStmt) (started bool, called []string) {
	ast.Inspect(b, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.GoStmt:
			started = true
		case *ast.CallExpr:
			switch f := n.Fun.(type) {
			case *ast.Ident:
				called = append(called, f.Name)
			case *ast.SelectorExpr:
				called = append(called, f.Sel.Name)
				started = started || slices.Contains([]string{"AfterFunc", "Go", "NewTimer", "NewTicker", "Tick"}, f.Sel.Name)
			}
		}
		return true
	})
	return started, called
}

// reaches follows the calls within a package by name, so it can only find too
// much.
func reaches(name string, runs map[string]bool, calls map[string][]string, seen map[string]bool) bool {
	if seen[name] {
		return false
	}
	seen[name] = true
	return runs[name] || slices.ContainsFunc(calls[name], func(c string) bool { return reaches(c, runs, calls, seen) })
}

// TestNoSideEffects checks every package of the core, and of the adapters when
// they lie next to it, as in the repository.
func TestNoSideEffects(t *testing.T) {
	n := 0
	for _, root := range []string{".", "../adapters"} {
		if _, err := os.Stat(root); err != nil {
			continue
		}
		dirs := map[string]*pkg{}
		fset := token.NewFileSet()
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			dir := filepath.Dir(path)
			if dirs[dir] == nil {
				dirs[dir] = &pkg{name: f.Name.Name}
			}
			dirs[dir].files = append(dirs[dir].files, f)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		for dir, p := range dirs {
			n++
			for _, fault := range effects(*p, slices.Contains(strings.Split(filepath.ToSlash(dir), "/"), "internal")) {
				t.Errorf("%s: %s", dir, fault)
			}
		}
	}
	if n < 15 {
		t.Errorf("only %d packages were found", n)
	}
}

// TestEffects: the check finds what it is for.
func TestEffects(t *testing.T) {
	const src = `package a
import ("fmt"; "log"; "net/http"; o "os"; "log/slog"; "time")
var Default = 1
var ErrA, hidden error
var _ T = nil
func init() {}
func NewA() { helper() }
func helper() { go func() {}() }
func NewB() { (&T{}).start() }
func (t *T) start() { time.AfterFunc(1, nil) }
func NewC() { slog.New(nil); fmt.Fprintln(nil); fmt.Sprint(1) }
func Run() { go NewC() }
func Print() { fmt.Println(); println(); o.Stdout.Write(nil); slog.Info(""); http.DefaultClient.Do(nil) }
`
	f, err := parser.ParseFile(token.NewFileSet(), "a.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"a: NewA starts something that runs in the background",
		"a: NewB starts something that runs in the background",
		"a: has an init function",
		"a: has the exported variable Default",
		"a: imports log, whose default logger writes to the standard error",
		"a: uses fmt.Println",
		"a: uses http.DefaultClient",
		"a: uses o.Stdout",
		"a: uses println",
		"a: uses slog.Info",
	}
	if got := effects(pkg{"a", []*ast.File{f}}, false); !slices.Equal(got, want) {
		t.Errorf("%s", strings.Join(got, "\n"))
	}
	if got := effects(pkg{"a", []*ast.File{f}}, true); len(got) != len(want)-1 {
		t.Errorf("an internal package: %s", strings.Join(got, "\n"))
	}
}
