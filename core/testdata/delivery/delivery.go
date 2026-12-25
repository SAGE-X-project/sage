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

// Package delivery has every way around a verifier that TestDeliveryCheck
// must find, and some code that it must not complain about.
package delivery

import (
	"unsafe"

	"github.com/sage-x-project/sage/core/internal/seal"
)

type a struct {
	n     int
	bytes []byte
	array [4]byte
}

type VerifiedA struct{ a *a }

type VerifiedExports struct{ A int }

type embedded struct{ n int }

type VerifiedEmbeds struct{ embedded }

type VerifiedNumber int

type Alias = VerifiedA

type Renamed VerifiedA

type Other struct{ content *a }

type holder struct{ list []VerifiedA }

type T struct{}

var made = VerifiedA{a: nil}

var stored *VerifiedA

func literal() any          { return VerifiedA{a: nil} }
func literalContent() any   { return &a{n: 1} }
func (T) method() any       { return &VerifiedA{a: nil} }
func elided() any           { return []VerifiedA{{a: nil}} }
func elidedPointer() any    { return map[int]*VerifiedA{1: {a: nil}} }
func throughAlias() any     { return Alias{a: nil} }
func convert(o Renamed) any { return VerifiedA(o) }
func stamp() any            { return seal.New(seal.Claims{}) }
func stampLater() any       { f := seal.New; return f(seal.Claims{}) }
func closure() func() any   { return func() any { return VerifiedA{a: nil} } }

func assign(v *VerifiedA, x *a)  { v.a = x }
func assignContent(v VerifiedA)  { (*v.a).n = 1 }
func count(v VerifiedA)          { v.a.n++ }
func address(v VerifiedA) *int   { return &v.a.n }
func copies(v VerifiedA)         { copy(v.a.array[1:], "x") }
func appends(v VerifiedA) []byte { return append(v.a.bytes[:0], 1) }
func (v VerifiedA) change()      { v.a.bytes[0] = 1 }

func replace(p, q *VerifiedA)         { *p = *q }
func replaceContent(v VerifiedA, x a) { *v.a = x }

func anonymous() (v VerifiedA) {
	v = struct{ a *a }{a: nil}
	return v
}

func anonymousContent() *a {
	x := struct {
		n     int
		bytes []byte
		array [4]byte
	}{n: 1}
	return (*a)(&x)
}

func anonymousConversion(o Renamed) VerifiedA { return struct{ a *a }(o) }

func generic[S ~struct{ a *a }]() S { return S{a: nil} }

func genericConversion[S VerifiedA | Renamed](o Renamed) S { return S(o) }

func ranges(v VerifiedA) {
	for v.a.n = range 3 {
	}
}

func Give() (int, error, VerifiedA)               { return 0, nil, VerifiedA{} }
func GiveAlias() Alias                            { return Alias{} }
func GivePointer() []*VerifiedA                   { return nil }
func GiveMap() map[VerifiedA]int                  { return nil }
func GiveHeld() *holder                           { return nil }
func GiveOther() Other                            { return Other{} }
func GiveFunc() func() VerifiedA                  { return nil }
func GiveInterface() interface{ Get() VerifiedA } { return nil }
func GiveProvenance() seal.Provenance             { return seal.Provenance{} }
func GiveParameter(p *VerifiedA)                  {}
func GiveChannel(c chan<- VerifiedA)              {}
func GiveSlice(s []VerifiedA)                     {}

// What follows is allowed.

func (v VerifiedA) Copy() VerifiedA { return v }

func (v VerifiedA) Bytes() []byte { return append([]byte(nil), v.a.bytes...) }

func (v VerifiedA) Size() uintptr { return unsafe.Sizeof(v) }

func Take(v VerifiedA, f func(VerifiedA)) { f(v) }

func zero() (v VerifiedA) {
	w := VerifiedA(v)
	v = w
	n := w.a.n
	n++
	return VerifiedA{}
}
