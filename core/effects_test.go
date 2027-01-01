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
	"path"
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
//
// The check reads the source without its types, because the adapters are modules
// of their own. It is there for a mistake and not for someone who hides one: it
// does not follow a method of another package or a function that a variable holds.

// background lists the functions that lead to something that runs later, with the
// reason.
var background = map[string]string{
	"session.NewPeer":  "a timer erases an abandoned session (D39)",
	"session.NewLocal": "a timer erases an abandoned session (D39)",
	"suites.NewRunner": "makes test vectors with session.NewLocal",
}

// starts are the functions, by import path, that make something run later.
var starts = map[string][]string{
	"time":    {"After", "AfterFunc", "NewTicker", "NewTimer", "Tick"},
	"context": {"AfterFunc", "WithDeadline", "WithDeadlineCause", "WithTimeout", "WithTimeoutCause"},
	"runtime": {"AddCleanup", "SetFinalizer"},
}

// processWide names what belongs to the process and not to a library.
var processWide = map[string][]string{
	"fmt": {"Print", "Printf", "Println", "Scan", "Scanf", "Scanln"},
	"log/slog": {"Default", "SetDefault", "SetLogLoggerLevel", "Debug", "Info", "Warn", "Error", "Log", "LogAttrs",
		"DebugContext", "InfoContext", "WarnContext", "ErrorContext", "With"},
	"net/http": {"DefaultClient", "DefaultTransport", "DefaultServeMux", "Handle", "HandleFunc", "Get", "Post", "PostForm", "Head",
		"ListenAndServe", "ListenAndServeTLS", "ProxyFromEnvironment", "Serve", "ServeTLS"},
}

// allowed names all that may be used of a package that is mostly process-wide:
// here files that the host names.
var allowed = map[string][]string{
	"os": {"ErrExist", "ErrNotExist", "File", "FileInfo", "FileMode", "Geteuid", "Lstat", "Mkdir", "ModePerm", "Open", "OpenRoot",
		"O_CREATE", "O_EXCL", "O_RDONLY", "O_RDWR", "O_WRONLY", "PathSeparator", "Root", "SameFile"},
	"syscall": {"O_NOFOLLOW", "O_NONBLOCK", "RawConn", "Stat_t"},
	"runtime": {"AddCleanup", "GOOS", "KeepAlive", "SetFinalizer"},
}

// wholly lists the packages that no library may import, with the reason.
var wholly = map[string]string{
	"expvar":         "it adds a handler to http.DefaultServeMux",
	"flag":           "the command line belongs to the host",
	"log":            "its default logger writes to the standard error",
	"net/http/pprof": "it adds a handler to http.DefaultServeMux",
	"os/exec":        "it starts another process",
	"os/signal":      "signals belong to the host",
	"runtime/debug":  "it changes the process or writes to the standard error",
}

// pkg is what the check needs of the non-test files of one directory.
type pkg struct {
	path, name string
	files      []*ast.File
}

// calls holds, for each function by "import path.name" and each method by
// "import path.().name", whether it starts something and to what it refers. The
// methods and fields of one name count as one.
type calls struct {
	runs map[string]bool
	refs map[string][]string
}

// imports returns the import path for each name that f uses for a package.
func imports(f *ast.File) map[string]string {
	names := map[string]string{}
	for _, i := range f.Imports {
		path := strings.Trim(i.Path.Value, `"`)
		name := path[strings.LastIndex(path, "/")+1:]
		if i.Name != nil {
			name = i.Name.Name
		}
		names[name] = path
	}
	return names
}

// add reads the functions of p.
func (c calls) add(p pkg) {
	for _, f := range p.files {
		names := imports(f)
		for _, d := range f.Decls {
			d, ok := d.(*ast.FuncDecl)
			if !ok || d.Body == nil {
				continue
			}
			key := p.path + "." + d.Name.Name
			if d.Recv != nil {
				key = p.path + ".()." + d.Name.Name
			}
			skip := bounded(d.Body)
			ast.Inspect(d.Body, func(n ast.Node) bool {
				if skip[n] {
					return false
				}
				switch n := n.(type) {
				case *ast.GoStmt:
					c.runs[key] = true
				case *ast.KeyValueExpr:
					_, field := n.Key.(*ast.Ident)
					skip[n.Key] = field
				case *ast.SelectorExpr:
					skip[n.Sel] = true
					if x, ok := n.X.(*ast.Ident); ok && names[x.Name] != "" {
						path := names[x.Name]
						c.runs[key] = c.runs[key] || slices.Contains(starts[path], n.Sel.Name)
						c.refs[key] = append(c.refs[key], path+"."+n.Sel.Name)
						return false
					}
					c.runs[key] = c.runs[key] || n.Sel.Name == "Go" // of a group
					c.refs[key] = append(c.refs[key], p.path+".()."+n.Sel.Name)
				case *ast.Ident: // also a function that is not called here but handed on
					c.refs[key] = append(c.refs[key], p.path+"."+n.Name)
				}
				return true
			})
		}
	}
}

// bounded returns the calls such as context.WithTimeout whose timer ends with
// the function, because it defers the cancel function that they return.
func bounded(b *ast.BlockStmt) map[ast.Node]bool {
	deferred, calls := map[string]bool{}, map[ast.Node]bool{}
	ast.Inspect(b, func(n ast.Node) bool {
		if n, ok := n.(*ast.DeferStmt); ok {
			if f, ok := n.Call.Fun.(*ast.Ident); ok {
				deferred[f.Name] = true
			}
		}
		return true
	})
	ast.Inspect(b, func(n ast.Node) bool {
		if n, ok := n.(*ast.AssignStmt); ok && len(n.Lhs) == 2 && len(n.Rhs) == 1 {
			cancel, ok := n.Lhs[1].(*ast.Ident)
			call, isCall := n.Rhs[0].(*ast.CallExpr)
			if ok && isCall && deferred[cancel.Name] {
				calls[call.Fun] = true
			}
		}
		return true
	})
	return calls
}

// reaches reports whether the function key leads to something that runs later.
func (c calls) reaches(key string, seen map[string]bool) bool {
	if seen[key] {
		return false
	}
	seen[key] = true
	return c.runs[key] || slices.ContainsFunc(c.refs[key], func(k string) bool { return c.reaches(k, seen) })
}

// effects returns the faults of p. inner says that no host can import p.
func effects(p pkg, inner bool, c calls) (faults []string) {
	add := func(s string) { faults = append(faults, p.name+": "+s) }
	for _, f := range p.files {
		names := imports(f)
		for name, path := range names {
			if why := wholly[path]; why != "" {
				add("imports " + path + ": " + why)
			}
			if name == "." || name == "_" {
				add("imports " + path + " as " + name)
			}
		}
		careful := map[ast.Node]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.StarExpr:
				careful[n.X] = true // a pointer to one that somebody else has made
			case *ast.CompositeLit:
				if t, ok := n.Type.(*ast.SelectorExpr); ok && t.Sel.Name == "Client" {
					careful[t] = slices.ContainsFunc(n.Elts, func(e ast.Expr) bool {
						kv, ok := e.(*ast.KeyValueExpr)
						if !ok {
							return false
						}
						k, ok := kv.Key.(*ast.Ident)
						return ok && k.Name == "Transport"
					})
				}
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok {
					path := names[x.Name]
					if list, ok := allowed[path]; slices.Contains(processWide[path], n.Sel.Name) || ok && !slices.Contains(list, n.Sel.Name) {
						add("uses " + x.Name + "." + n.Sel.Name)
					}
					// These print to the default logger, or use http.DefaultTransport,
					// unless they are set up with care, as in package fetch.
					if path == "net/http" && !careful[n] && p.path != modulePath+"/fetch" && slices.Contains([]string{"Client", "Server", "Transport"}, n.Sel.Name) {
						add("uses " + x.Name + "." + n.Sel.Name)
					}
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
				if d.Tok == token.VAR {
					variables(d, inner, add)
				}
			case *ast.FuncDecl:
				if d.Name.Name == "init" && d.Recv == nil {
					add("has an init function")
				}
				name := p.name + "." + d.Name.Name
				if d.Recv == nil && d.Name.IsExported() && background[name] == "" && c.reaches(p.path+"."+d.Name.Name, map[string]bool{}) {
					add(d.Name.Name + " starts something that runs in the background")
				}
			}
		}
	}
	slices.Sort(faults)
	return faults
}

// variables finds the variables that another package could change, and those
// whose value comes from a call that runs when the program starts.
func variables(d *ast.GenDecl, inner bool, add func(string)) {
	for _, s := range d.Specs {
		s := s.(*ast.ValueSpec)
		sentinel := len(s.Values) == len(s.Names)
		for _, v := range s.Values {
			call, ok := v.(*ast.CallExpr)
			sentinel = sentinel && ok && len(call.Args) == 1 && isErrorsNew(call.Fun)
		}
		for _, n := range s.Names {
			if n.IsExported() && !inner && (!sentinel || !sentinelName(n.Name)) {
				add("has the exported variable " + n.Name)
			}
		}
		for _, v := range s.Values {
			ast.Inspect(v, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && !isErrorsNew(call.Fun) {
					if _, conversion := call.Fun.(*ast.ParenExpr); !conversion { // (*T)(nil)
						add("calls a function for the variable " + s.Names[0].Name)
						return false
					}
				}
				return true
			})
		}
	}
}

// sentinelName reports whether the name is ErrX and not, for example, ErrorOutput.
func sentinelName(name string) bool {
	rest, ok := strings.CutPrefix(name, "Err")
	return ok && rest != "" && ast.IsExported(rest)
}

func isErrorsNew(e ast.Expr) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	x, ok := s.X.(*ast.Ident)
	return ok && x.Name == "errors" && s.Sel.Name == "New"
}

// TestNoSideEffects checks every package of the core, and of the adapters when
// they lie next to it, as in the repository.
func TestNoSideEffects(t *testing.T) {
	all := map[string]*pkg{}
	fset := token.NewFileSet()
	for _, root := range []string{".", "../adapters"} {
		if _, err := os.Stat(root); err != nil {
			continue
		}
		err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			dir := path.Join(modulePath, filepath.ToSlash(filepath.Dir(file)))
			if all[dir] == nil {
				all[dir] = &pkg{path: dir, name: f.Name.Name}
			}
			all[dir].files = append(all[dir].files, f)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(all) < 15 {
		t.Errorf("only %d packages were found", len(all))
	}
	c := calls{runs: map[string]bool{}, refs: map[string][]string{}}
	for _, p := range all {
		c.add(*p)
	}
	for dir, p := range all {
		for name := range background {
			if function, ok := strings.CutPrefix(name, p.name+"."); ok && !c.reaches(dir+"."+function, map[string]bool{}) {
				t.Errorf("%s starts nothing any more", name)
			}
		}
		for _, fault := range effects(*p, slices.Contains(strings.Split(dir, "/"), "internal"), c) {
			t.Errorf("%s: %s", dir, fault)
		}
	}
}

// TestEffects: the check finds what it is for.
func TestEffects(t *testing.T) {
	const other = `package b
func Start() { go func() {}() }
func Quiet() { local := 1; _ = local }
`
	const src = `package a
import ("context"; "errors"; "flag"; "fmt"; "log"; "net/http"; o "os"; "log/slog"; "runtime"; "sync"; "syscall"; "time"
	. "strings"; _ "net/http/pprof"; "example/b")
var Default = 1
var ErrA, hidden error
var ErrB = errors.New("b")
var ErrorOutput = errors.New("c")
var _ T = nil
var _ I = (*T)(nil)
var started = func() int { return 1 }()
func init() {}
func helper() { go func() {}() }
func generic[E any]() { helper() }
func (t *T) start() { time.AfterFunc(1, nil) }
func NewCall() { helper() }
func NewMethod() { (&T{}).start() }
func NewMethodValue() { f := (&T{}).start; f() }
func NewArgument() { sync.OnceFunc(helper)() }
func NewField() { _ = T{f: helper} }
func NewGeneric() { generic[int]() }
func NewParen() { (helper)() }
func NewOther() { b.Start() }
func NewGroup() { var g sync.WaitGroup; g.Go(nil) }
func NewTimeout() { _, cancel := context.WithTimeout(nil, 1); cancel() }
func NewCleanup() { runtime.SetFinalizer(nil, nil) }
func Open() { helper() }
func NewBounded(start int) { ctx, cancel := context.WithTimeout(nil, 1); defer cancel(); _ = start }
func NewQuiet() { _ = T{helper: 1}; slog.New(nil); fmt.Fprintln(nil); fmt.Sprint(1); b.Quiet(); o.Open("") }
func later() { go NewQuiet() }
func Print() { fmt.Println(); println(); o.Stdout.Write(nil); slog.Info(""); http.DefaultClient.Do(nil) }
func System() { o.UserHomeDir(); o.NewFile(1, ""); syscall.Write(1, nil); runtime.GOMAXPROCS(1); http.ProxyFromEnvironment(nil) }
func Clients() { _ = http.Client{}; _ = new(http.Transport); var _ http.Server }
func Careful(*http.Client, *http.Server) { _ = &http.Client{Transport: nil} }
`
	parse := func(name, src string) pkg {
		f, err := parser.ParseFile(token.NewFileSet(), name+".go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		return pkg{"example/" + name, name, []*ast.File{f}}
	}
	a, b := parse("a", src), parse("b", other)
	c := calls{runs: map[string]bool{}, refs: map[string][]string{}}
	c.add(a)
	c.add(b)
	const later = " starts something that runs in the background"
	want := []string{
		"a: NewArgument" + later, "a: NewCall" + later, "a: NewCleanup" + later, "a: NewField" + later, "a: NewGeneric" + later,
		"a: NewGroup" + later, "a: NewMethod" + later, "a: NewMethodValue" + later, "a: NewOther" + later, "a: NewParen" + later,
		"a: NewTimeout" + later, "a: Open" + later,
		"a: calls a function for the variable started",
		"a: has an init function",
		"a: has the exported variable Default",
		"a: has the exported variable ErrA",
		"a: has the exported variable ErrorOutput",
		"a: imports flag: the command line belongs to the host",
		"a: imports log: its default logger writes to the standard error",
		"a: imports net/http/pprof as _",
		"a: imports net/http/pprof: it adds a handler to http.DefaultServeMux",
		"a: imports strings as .",
		"a: uses fmt.Println",
		"a: uses http.Client",
		"a: uses http.DefaultClient",
		"a: uses http.ProxyFromEnvironment",
		"a: uses http.Server",
		"a: uses http.Transport",
		"a: uses o.NewFile",
		"a: uses o.Stdout",
		"a: uses o.UserHomeDir",
		"a: uses println",
		"a: uses runtime.GOMAXPROCS",
		"a: uses slog.Info",
		"a: uses syscall.Write",
	}
	got := effects(a, false, c)
	compare(t, "effects", got, want)
	if len(got) != len(want) {
		t.Errorf("%d effects, want %d", len(got), len(want))
	}
	compare(t, "effects of an internal package", effects(a, true, c), slices.DeleteFunc(want, func(s string) bool {
		return strings.Contains(s, "exported variable")
	}))
	compare(t, "effects of b", effects(b, false, c), []string{"b: Start" + later})
}
