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
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// deliveries lists every function of the core that makes or hands out what a
// host may take for authenticated: a value of a type whose name begins with
// Verified, or a Provenance. "makes" stands before the functions that fill in
// such a value; each of them does it after the last check of its chapter.
// "gives" stands before the exported functions that return one; those that make
// none pass on what a verifier made. A new entry needs a review (DP-2.5, D24).
var deliveries = []string{
	"gives httpsig.Verifier.VerifyRequest VerifiedRequest",
	"gives httpsig.Verifier.VerifyResponse VerifiedResponse",
	"gives httpwire.Client.Send VerifiedResponse",
	"gives httpwire.RequestFrom VerifiedRequest",
	"gives seal.New Provenance", // internal: no host can call it
	"gives wire.Verifier.VerifyMessage VerifiedMessage",
	"gives wire.Verifier.VerifyResponse VerifiedResponse",
	"makes httpsig.Verifier.VerifyRequest VerifiedRequest",
	"makes httpsig.Verifier.VerifyResponse VerifiedResponse",
	"makes httpsig.Verifier.verify Provenance",
	"makes wire.Verifier.VerifyMessage VerifiedMessage",
	"makes wire.Verifier.VerifyResponse VerifiedResponse",
	"makes wire.Verifier.verify Provenance",
	"makes wire.Verifier.verifyResponse Provenance",
}

// typeName returns the name of the type that e denotes, without its package.
func typeName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.StarExpr:
		return typeName(e.X)
	}
	return ""
}

func delivers(name string) bool { return strings.HasPrefix(name, "Verified") }

// deliveriesOf returns the entries of f, and faults that no entry can excuse.
func deliveriesOf(f *ast.File) (found, faults []string) {
	pkg := f.Name.Name + "."
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.GenDecl:
			for _, s := range d.Specs {
				if v, ok := s.(*ast.ValueSpec); ok {
					for _, m := range made(v) {
						faults = append(faults, pkg+m+" is made outside a function")
					}
				}
				t, ok := s.(*ast.TypeSpec)
				if !ok || !delivers(t.Name.Name) {
					continue
				}
				st, ok := t.Type.(*ast.StructType)
				if !ok {
					faults = append(faults, pkg+t.Name.Name+" is not a struct")
					continue
				}
				for _, field := range st.Fields.List {
					if len(field.Names) == 0 || slices.ContainsFunc(field.Names, func(n *ast.Ident) bool { return n.IsExported() }) {
						faults = append(faults, pkg+t.Name.Name+" has an exported or embedded field")
					}
				}
			}
		case *ast.FuncDecl:
			name, recv := d.Name.Name, ""
			if d.Recv != nil {
				recv = typeName(d.Recv.List[0].Type)
				name = recv + "." + name
			}
			for _, m := range made(d) {
				found = append(found, "makes "+pkg+name+" "+m)
			}
			if d.Type.Results == nil || !d.Name.IsExported() || delivers(recv) {
				continue
			}
			for _, r := range d.Type.Results.List {
				if t := typeName(r.Type); delivers(t) || t == "Provenance" {
					found = append(found, "gives "+pkg+name+" "+t)
				}
			}
		}
	}
	return found, faults
}

// made returns what n fills in: a literal with content, a conversion to such a
// type, or a call of seal.New.
func made(n ast.Node) (out []string) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			if t := typeName(n.Type); delivers(t) && len(n.Elts) > 0 {
				out = append(out, t)
			}
		case *ast.CallExpr:
			if t := typeName(n.Fun); delivers(t) {
				if _, ok := n.Fun.(*ast.Ident); ok {
					out = append(out, t)
				}
			}
			if s, ok := n.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "New" && typeName(s.X) == "seal" {
				out = append(out, "Provenance")
			}
		}
		return true
	})
	return out
}

// TestDeliveries: no path but a verification makes a value that says who sent
// it, in the whole module.
func TestDeliveries(t *testing.T) {
	var found []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		names, faults := deliveriesOf(f)
		found = append(found, names...)
		for _, fault := range faults {
			t.Errorf("%s: %s", path, fault)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(found)
	for _, f := range slices.Compact(found) {
		if !slices.Contains(deliveries, f) {
			t.Errorf("not reviewed: %s", f)
		}
	}
	for _, d := range deliveries {
		if !slices.Contains(found, d) {
			t.Errorf("in the list but not in the code: %s", d)
		}
	}
}

// TestDeliveriesOf: the check finds each way around a verifier.
func TestDeliveriesOf(t *testing.T) {
	const src = `package a
type VerifiedA struct{ m *int }
type VerifiedB struct{ M *int }
type VerifiedC struct{ d }
type VerifiedD int
var x = VerifiedA{m: new(int)}
func Make() any { return VerifiedA{m: new(int)} }
func (r *T) point() any { return &b.VerifiedA{m: nil} }
func convert(o other) any { return VerifiedA(o) }
func stamp() any { return seal.New(seal.Claims{}) }
func Give() (*b.VerifiedA, error) { return nil, nil }
func Origin() Provenance { return Provenance{} }
func (v VerifiedA) Copy() VerifiedA { return v }
func zero() VerifiedA { return VerifiedA{} }
func use(v VerifiedA) { v.Get(); b.VerifiedAt() }
`
	f, err := parser.ParseFile(token.NewFileSet(), "a.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	found, faults := deliveriesOf(f)
	want := []string{"makes a.Make VerifiedA", "makes a.T.point VerifiedA", "makes a.convert VerifiedA", "makes a.stamp Provenance",
		"gives a.Give VerifiedA", "gives a.Origin Provenance"}
	if !slices.Equal(found, want) {
		t.Errorf("found %q", found)
	}
	if len(faults) != 4 {
		t.Errorf("faults %q", faults)
	}
}
