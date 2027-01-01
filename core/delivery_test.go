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
	"go/token"
	"go/types"
	"slices"
	"strings"
	"testing"
)

// deliveries lists every function of the core that makes or gives what a host
// may take for authenticated: a value of a type whose name begins with
// Verified, the unexported content of one, or a Provenance.
//
// "makes" stands before the functions that fill in such a value or write to
// it; each of them does it after the last check of its chapter. "gives" stands
// before the exported functions with a result that is or holds one; those that
// make none pass on what a verifier made.
//
// A new entry needs a review (DP-2.5, D24). The check does not see what a
// function in the list does wrong, so every change of one needs a review too.
// Nor does it follow a value: a slice of the content that was put in a variable
// before it is written to, or a pointer handed to a function of another package
// such as json.Unmarshal.
var deliveries = []string{
	"gives card.Verifier.Verify VerifiedCard",
	"gives httpsig.Verifier.VerifyRequest VerifiedRequest",
	"gives httpsig.Verifier.VerifyResponse VerifiedResponse",
	"gives httpwire.Client.Send VerifiedResponse",
	"gives httpwire.RequestFrom VerifiedRequest",
	"gives seal.New Provenance", // internal: no host can call it
	"gives wire.Verifier.VerifyMessage VerifiedMessage",
	"gives wire.Verifier.VerifyResponse VerifiedResponse",
	"makes card.VerifiedCard.get verified", // the zero value
	"makes card.Verifier.Verify VerifiedCard",
	"makes card.Verifier.verify Provenance",
	"makes card.Verifier.verify verified",
	"makes httpsig.Verifier.VerifyRequest VerifiedRequest",
	"makes httpsig.Verifier.VerifyResponse VerifiedResponse",
	"makes httpsig.Verifier.verify Provenance",
	"makes httpsig.Verifier.verify verified",
	"makes seal.New Provenance",
	"makes wire.VerifiedMessage.get verified",          // the zero value
	"makes wire.VerifiedResponse.get verifiedResponse", // the zero value
	"makes wire.Verifier.VerifyMessage VerifiedMessage",
	"makes wire.Verifier.VerifyResponse VerifiedResponse",
	"makes wire.Verifier.verify Provenance",
	"makes wire.Verifier.verify verified",
	"makes wire.Verifier.verifyResponse Provenance",
	"makes wire.Verifier.verifyResponse verifiedResponse",
}

const provenance = modulePath + "/internal/seal.Provenance"

// deliveryCheck knows the types to look for.
type deliveryCheck struct {
	content map[string]bool // the unexported types that a Verified type holds
	structs []*types.Named  // all marked types that are a struct with fields
	found   []string
	faults  []string
}

func newDeliveryCheck(all []*source) *deliveryCheck {
	c := &deliveryCheck{content: map[string]bool{}}
	for _, p := range all {
		scope := p.pkg.Scope()
		for _, name := range scope.Names() {
			tn, ok := scope.Lookup(name).(*types.TypeName)
			if ok && !tn.IsAlias() && strings.HasPrefix(name, "Verified") {
				c.addContent(p, tn)
			}
		}
	}
	return c
}

// addContent looks at the fields of a type whose name begins with Verified.
func (c *deliveryCheck) addContent(p *source, tn *types.TypeName) {
	where := p.pkg.Name() + "." + tn.Name()
	st, ok := tn.Type().Underlying().(*types.Struct)
	if !ok {
		c.faults = append(c.faults, where+" is not a struct")
		return
	}
	for i := range st.NumFields() {
		f := st.Field(i)
		if f.Exported() || f.Embedded() {
			c.faults = append(c.faults, where+" has an exported or embedded field")
		}
		if n := named(f.Type()); n != nil && n.Obj().Pkg() == p.pkg && !n.Obj().Exported() {
			c.content[typeKey(n)] = true
			c.addStruct(n)
		}
	}
	c.addStruct(named(tn.Type()))
}

func (c *deliveryCheck) addStruct(n *types.Named) {
	if st, ok := n.Underlying().(*types.Struct); ok && st.NumFields() > 0 {
		c.structs = append(c.structs, n)
	}
}

// likeMarked returns the marks of t, or of the types that t can become without
// a conversion in the source: those with the same fields for a struct without a
// name, and those that a type parameter allows.
func (c *deliveryCheck) likeMarked(t types.Type) (out []string) {
	if m := c.mark(t); m != "" {
		return []string{m}
	}
	t = types.Unalias(t)
	if p, ok := t.(*types.TypeParam); ok {
		for i := range p.Constraint().Underlying().(*types.Interface).NumEmbeddeds() {
			switch e := types.Unalias(p.Constraint().Underlying().(*types.Interface).EmbeddedType(i)).(type) {
			case *types.Union:
				for j := range e.Len() {
					out = append(out, c.sameFields(e.Term(j).Type())...)
				}
			default:
				out = append(out, c.sameFields(e)...)
			}
		}
		return out
	}
	if _, ok := t.(*types.Struct); ok {
		return c.sameFields(t)
	}
	return nil
}

func (c *deliveryCheck) sameFields(t types.Type) (out []string) {
	for _, n := range c.structs {
		if types.Identical(t.Underlying(), n.Underlying()) {
			out = append(out, n.Obj().Name())
		}
	}
	return out
}

// named returns the named type that t is or points to, or nil.
func named(t types.Type) *types.Named {
	for {
		switch u := types.Unalias(t).(type) {
		case *types.Pointer:
			t = u.Elem()
		case *types.Named:
			return u
		default:
			return nil
		}
	}
}

func inCore(n *types.Named) bool {
	return n.Obj().Pkg() != nil && strings.HasPrefix(n.Obj().Pkg().Path(), modulePath)
}

// mark returns the name of the type that t is or points to if it is one to
// look for, or "".
func (c *deliveryCheck) mark(t types.Type) string {
	n := named(t)
	if n == nil || !inCore(n) {
		return ""
	}
	if name := n.Obj().Name(); strings.HasPrefix(name, "Verified") || typeKey(n) == provenance || c.content[typeKey(n)] {
		return name
	}
	return ""
}

// holds returns the marks of everything that a host can reach from a value of
// type t, and of everything that is only stored in it.
func (c *deliveryCheck) holds(t types.Type, seen map[types.Type]bool) (out []string) {
	t = types.Unalias(t)
	if seen[t] {
		return nil
	}
	seen[t] = true
	if m := c.mark(t); m != "" {
		return []string{m}
	}
	switch t := t.(type) {
	case *types.Named:
		for i := range t.TypeArgs().Len() {
			out = append(out, c.holds(t.TypeArgs().At(i), seen)...)
		}
		if inCore(t) {
			out = append(out, c.holds(t.Underlying(), seen)...)
		}
	case interface{ Elem() types.Type }: // pointer, slice, array, map, channel
		out = c.holds(t.Elem(), seen)
		if m, ok := t.(*types.Map); ok {
			out = append(out, c.holds(m.Key(), seen)...)
		}
	case *types.Struct:
		for i := range t.NumFields() {
			out = append(out, c.holds(t.Field(i).Type(), seen)...)
		}
	case *types.Interface:
		for i := range t.NumMethods() {
			out = append(out, c.holds(t.Method(i).Type(), seen)...)
		}
	case *types.Signature:
		for i := range t.Results().Len() {
			out = append(out, c.holds(t.Results().At(i).Type(), seen)...)
		}
	}
	return out
}

// makes returns the marks of the values that n fills in or writes to: a
// literal with content, a conversion of another type, a use of seal.New, or an
// assignment to a field, however deep, or its address.
func (c *deliveryCheck) makes(p *source, n ast.Node) (out []string) {
	add := func(mark string) {
		if mark != "" {
			out = append(out, mark)
		}
	}
	typeOf := func(e ast.Expr) string {
		if t := p.info.TypeOf(e); t != nil {
			return c.mark(t)
		}
		return ""
	}
	written := func(e ast.Expr) {
		for e != nil {
			switch x := e.(type) {
			case *ast.ParenExpr:
				e = x.X
			case *ast.IndexExpr:
				e = x.X
			case *ast.SliceExpr:
				e = x.X
			case *ast.StarExpr:
				add(typeOf(x))
				e = x.X
			case *ast.SelectorExpr:
				if s := p.info.Selections[x]; s != nil && s.Kind() == types.FieldVal {
					add(typeOf(x.X))
				}
				e = x.X
			default:
				return
			}
		}
	}
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			if t := p.info.TypeOf(n); t != nil && len(n.Elts) > 0 {
				out = append(out, c.likeMarked(t)...)
			}
		case *ast.Ident:
			if f, ok := p.info.Uses[n].(*types.Func); ok && f.FullName() == modulePath+"/internal/seal.New" {
				add("Provenance")
			}
		case *ast.CallExpr:
			switch f := p.info.Types[n.Fun]; {
			case f.IsType() && len(n.Args) == 1 && (c.mark(f.Type) == "" || typeOf(n.Args[0]) != c.mark(f.Type)):
				out = append(out, c.likeMarked(f.Type)...)
			case f.IsBuiltin() && len(n.Args) > 0:
				if id, ok := n.Fun.(*ast.Ident); ok && slices.Contains([]string{"append", "clear", "copy"}, id.Name) {
					written(n.Args[0])
				}
			}
		case *ast.AssignStmt:
			if n.Tok != token.DEFINE {
				for _, e := range n.Lhs {
					written(e)
				}
			}
		case *ast.RangeStmt:
			if n.Tok == token.ASSIGN {
				written(n.Key)
				written(n.Value)
			}
		case *ast.IncDecStmt:
			written(n.X)
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				written(n.X)
			}
		}
		return true
	})
	return out
}

func (c *deliveryCheck) run(p *source) {
	pkg := p.pkg.Name() + "."
	for _, f := range p.files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				for _, m := range c.makes(p, d) {
					c.faults = append(c.faults, pkg+m+" is made outside a function")
				}
				for _, s := range d.Specs {
					c.declares(p, s)
				}
			case *ast.FuncDecl:
				c.function(p, d)
			}
		}
	}
}

// declares finds the declarations that no entry of the list can excuse.
func (c *deliveryCheck) declares(p *source, s ast.Spec) {
	switch s := s.(type) {
	case *ast.TypeSpec:
		if m := c.mark(p.info.TypeOf(s.Type)); m != "" && !s.Assign.IsValid() {
			c.faults = append(c.faults, p.pkg.Name()+"."+s.Name.Name+" is another name for "+m)
		}
	case *ast.ValueSpec:
		for _, name := range s.Names {
			if o := p.info.Defs[name]; o != nil && len(c.holds(o.Type(), map[types.Type]bool{})) > 0 {
				c.faults = append(c.faults, p.pkg.Name()+"."+name.Name+" is a variable that holds one")
			}
		}
	case *ast.ImportSpec:
		if path := strings.Trim(s.Path.Value, `"`); (path == "unsafe" || path == "reflect") && c.declaresMark(p) {
			c.faults = append(c.faults, p.pkg.Name()+" imports "+path)
		}
	}
}

func (c *deliveryCheck) declaresMark(p *source) bool {
	return slices.ContainsFunc(p.pkg.Scope().Names(), func(name string) bool {
		tn, ok := p.pkg.Scope().Lookup(name).(*types.TypeName)
		return ok && c.mark(tn.Type()) != ""
	})
}

func (c *deliveryCheck) function(p *source, d *ast.FuncDecl) {
	sig := p.info.Defs[d.Name].Type().(*types.Signature)
	name, ofMarked := p.pkg.Name()+"."+d.Name.Name, false
	if r := sig.Recv(); r != nil {
		if n := named(r.Type()); n != nil {
			name = p.pkg.Name() + "." + n.Obj().Name() + "." + d.Name.Name
			ofMarked = c.mark(n) != ""
		}
	}
	for _, m := range c.makes(p, d) {
		c.found = append(c.found, "makes "+name+" "+m)
	}
	if !d.Name.IsExported() || ofMarked {
		return
	}
	given := c.holds(sig, map[types.Type]bool{})
	for i := range sig.Params().Len() { // where the caller can read what f puts there
		switch t := types.Unalias(sig.Params().At(i).Type()).(type) {
		case *types.Pointer, *types.Chan, *types.Map, *types.Slice:
			given = append(given, c.holds(t, map[types.Type]bool{})...)
		}
	}
	for _, m := range given {
		c.found = append(c.found, "gives "+name+" "+m)
	}
}

func (c *deliveryCheck) results() (found, faults []string) {
	slices.Sort(c.found)
	slices.Sort(c.faults)
	return slices.Compact(c.found), slices.Compact(c.faults)
}

// TestDeliveries: no path but a verification makes a value that says who sent
// it, in the whole module.
func TestDeliveries(t *testing.T) {
	all := loadCore(t)
	c := newDeliveryCheck(all)
	for _, p := range all {
		c.run(p)
	}
	found, faults := c.results()
	for _, f := range faults {
		t.Error(f)
	}
	for _, f := range found {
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

// TestDeliveryCheck: the check finds each way around a verifier that the
// fixture has.
func TestDeliveryCheck(t *testing.T) {
	p := loadFixture(t, "testdata/delivery")
	c := newDeliveryCheck([]*source{p})
	c.run(p)
	found, faults := c.results()
	compare(t, "found", found, []string{
		"gives delivery.Give VerifiedA",
		"gives delivery.GiveAlias VerifiedA",
		"gives delivery.GiveChannel VerifiedA",
		"gives delivery.GiveFunc VerifiedA",
		"gives delivery.GiveHeld VerifiedA",
		"gives delivery.GiveInterface VerifiedA",
		"gives delivery.GiveMap VerifiedA",
		"gives delivery.GiveOther a",
		"gives delivery.GiveParameter VerifiedA",
		"gives delivery.GivePointer VerifiedA",
		"gives delivery.GiveSlice VerifiedA",
		"gives delivery.GiveProvenance Provenance",
		"makes delivery.T.method VerifiedA",
		"makes delivery.VerifiedA.change VerifiedA",
		"makes delivery.VerifiedA.change a",
		"makes delivery.address VerifiedA",
		"makes delivery.address a",
		"makes delivery.anonymous VerifiedA",
		"makes delivery.anonymousConversion VerifiedA",
		"makes delivery.anonymousContent a",
		"makes delivery.appends VerifiedA",
		"makes delivery.appends a",
		"makes delivery.assign VerifiedA",
		"makes delivery.assignContent VerifiedA",
		"makes delivery.assignContent a",
		"makes delivery.closure VerifiedA",
		"makes delivery.convert VerifiedA",
		"makes delivery.copies VerifiedA",
		"makes delivery.copies a",
		"makes delivery.count VerifiedA",
		"makes delivery.count a",
		"makes delivery.elided VerifiedA",
		"makes delivery.elidedPointer VerifiedA",
		"makes delivery.generic VerifiedA",
		"makes delivery.genericConversion VerifiedA",
		"makes delivery.literal VerifiedA",
		"makes delivery.literalContent a",
		"makes delivery.ranges VerifiedA",
		"makes delivery.ranges a",
		"makes delivery.replace VerifiedA",
		"makes delivery.replaceContent VerifiedA",
		"makes delivery.replaceContent a",
		"makes delivery.stamp Provenance",
		"makes delivery.stampLater Provenance",
		"makes delivery.throughAlias VerifiedA",
	})
	compare(t, "faults", faults, []string{
		"delivery imports unsafe",
		"delivery.Renamed is another name for VerifiedA",
		"delivery.VerifiedA is made outside a function",
		"delivery.VerifiedEmbeds has an exported or embedded field",
		"delivery.VerifiedExports has an exported or embedded field",
		"delivery.VerifiedNumber is not a struct",
		"delivery.made is a variable that holds one",
		"delivery.stored is a variable that holds one",
	})
}

func compare(t *testing.T, what string, got, want []string) {
	t.Helper()
	for _, g := range got {
		if !slices.Contains(want, g) {
			t.Errorf("%s, but not wanted: %s", what, g)
		}
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("not in %s: %s", what, w)
		}
	}
}
