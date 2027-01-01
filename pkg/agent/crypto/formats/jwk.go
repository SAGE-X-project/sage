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

package formats

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"

	"filippo.io/edwards25519"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	sagecrypto "github.com/sage-x-project/sage/pkg/agent/crypto"
	"github.com/sage-x-project/sage/pkg/agent/crypto/keys"
)

// JWK represents a JSON Web Key
type JWK struct {
	Kty string `json:"kty"`           // Key Type
	Crv string `json:"crv,omitempty"` // Curve (for EC and OKP)
	N   string `json:"n,omitempty"`   // Modulus for RSA
	E   string `json:"e,omitempty"`   // Exponent for RSA
	X   string `json:"x,omitempty"`   // X coordinate (for EC) or public key (for OKP)
	Y   string `json:"y,omitempty"`   // Y coordinate (for EC)
	D   string `json:"d,omitempty"`   // Private key
	Kid string `json:"kid,omitempty"` // Key ID
	Use string `json:"use,omitempty"` // Key use
	Alg string `json:"alg,omitempty"` // Algorithm
}

// jwkExporter implements KeyExporter for JWK format
type jwkExporter struct{}

// NewJWKExporter creates a new JWK exporter
func NewJWKExporter() sagecrypto.KeyExporter {
	return &jwkExporter{}
}

// Export exports the key pair in JWK format
func (e *jwkExporter) Export(keyPair sagecrypto.KeyPair, format sagecrypto.KeyFormat) ([]byte, error) {
	if format != sagecrypto.KeyFormatJWK {
		return nil, sagecrypto.ErrInvalidKeyFormat
	}

	jwk := &JWK{
		Kid: keyPair.ID(),
		Use: "sig",
	}

	switch keyPair.Type() {
	case sagecrypto.KeyTypeEd25519:
		privateKey, ok := keyPair.PrivateKey().(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("invalid Ed25519 private key type")
		}
		publicKey := privateKey.Public().(ed25519.PublicKey)

		jwk.Kty = "OKP"
		jwk.Crv = "Ed25519"
		jwk.X = base64.RawURLEncoding.EncodeToString(publicKey)
		jwk.D = base64.RawURLEncoding.EncodeToString(privateKey.Seed())
		jwk.Alg = "EdDSA"

	case sagecrypto.KeyTypeSecp256k1:
		privateKey, ok := keyPair.PrivateKey().(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("invalid Secp256k1 private key type")
		}

		x, y, err := keys.ECDSAPublicCoordinates(&privateKey.PublicKey)
		if err != nil {
			return nil, err
		}
		d, err := keys.ECDSAPrivateScalar(privateKey)
		if err != nil {
			return nil, err
		}
		jwk.Kty = "EC"
		jwk.Crv = "secp256k1"
		jwk.X = base64.RawURLEncoding.EncodeToString(x)
		jwk.Y = base64.RawURLEncoding.EncodeToString(y)
		jwk.D = base64.RawURLEncoding.EncodeToString(d)
		jwk.Alg = "ES256K"

	case sagecrypto.KeyTypeP256:
		privateKey, ok := keyPair.PrivateKey().(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("invalid P-256 private key type")
		}

		x, y, err := keys.ECDSAPublicCoordinates(&privateKey.PublicKey)
		if err != nil {
			return nil, err
		}
		d, err := keys.ECDSAPrivateScalar(privateKey)
		if err != nil {
			return nil, err
		}
		jwk.Kty = "EC"
		jwk.Crv = "P-256"
		jwk.X = base64.RawURLEncoding.EncodeToString(x)
		jwk.Y = base64.RawURLEncoding.EncodeToString(y)
		jwk.D = base64.RawURLEncoding.EncodeToString(d)
		jwk.Alg = "ES256"

	case sagecrypto.KeyTypeX25519:
		// X25519 key agreement keys
		privKey, ok := keyPair.PrivateKey().(*ecdh.PrivateKey)
		if !ok {
			return nil, errors.New("invalid X25519 private key type")
		}
		pubKey := privKey.Public().(*ecdh.PublicKey)

		jwk.Use = "enc" // key agreement / encryption use
		jwk.Kty = "OKP"
		jwk.Crv = "X25519"
		jwk.X = base64.RawURLEncoding.EncodeToString(pubKey.Bytes())
		jwk.D = base64.RawURLEncoding.EncodeToString(privKey.Bytes())
		jwk.Alg = "ECDH-ES" // or other appropriate alg identifier

	case sagecrypto.KeyTypeRSA:
		priv, ok := keyPair.PrivateKey().(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("invalid RSA private key")
		}
		jwk.Kty = "RSA"
		jwk.Alg = "RS256"
		nBytes := priv.N.Bytes()
		eBytes := big.NewInt(int64(priv.E)).Bytes()
		jwk.N = base64.RawURLEncoding.EncodeToString(nBytes)
		jwk.E = base64.RawURLEncoding.EncodeToString(eBytes)
		// include private exponent
		jwk.D = base64.RawURLEncoding.EncodeToString(priv.D.Bytes())
	default:
		return nil, sagecrypto.ErrInvalidKeyType
	}

	return json.Marshal(jwk)
}

// ExportPublic exports only the public key in JWK format
func (e *jwkExporter) ExportPublic(keyPair sagecrypto.KeyPair, format sagecrypto.KeyFormat) ([]byte, error) {
	if format != sagecrypto.KeyFormatJWK {
		return nil, sagecrypto.ErrInvalidKeyFormat
	}

	jwk := &JWK{
		Kid: keyPair.ID(),
		Use: "sig",
	}

	switch keyPair.Type() {
	case sagecrypto.KeyTypeEd25519:
		publicKey, ok := keyPair.PublicKey().(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("invalid Ed25519 public key type")
		}

		jwk.Kty = "OKP"
		jwk.Crv = "Ed25519"
		jwk.X = base64.RawURLEncoding.EncodeToString(publicKey)
		jwk.Alg = "EdDSA"

	case sagecrypto.KeyTypeSecp256k1:
		publicKey, ok := keyPair.PublicKey().(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("invalid Secp256k1 public key type")
		}

		x, y, err := keys.ECDSAPublicCoordinates(publicKey)
		if err != nil {
			return nil, err
		}
		jwk.Kty = "EC"
		jwk.Crv = "secp256k1"
		jwk.X = base64.RawURLEncoding.EncodeToString(x)
		jwk.Y = base64.RawURLEncoding.EncodeToString(y)
		jwk.Alg = "ES256K"

	case sagecrypto.KeyTypeP256:
		publicKey, ok := keyPair.PublicKey().(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("invalid P-256 public key type")
		}

		x, y, err := keys.ECDSAPublicCoordinates(publicKey)
		if err != nil {
			return nil, err
		}
		jwk.Kty = "EC"
		jwk.Crv = "P-256"
		jwk.X = base64.RawURLEncoding.EncodeToString(x)
		jwk.Y = base64.RawURLEncoding.EncodeToString(y)
		jwk.Alg = "ES256"

	case sagecrypto.KeyTypeX25519:
		pubKey, ok := keyPair.PublicKey().(*ecdh.PublicKey)
		if !ok {
			return nil, errors.New("invalid X25519 public key type")
		}

		jwk.Use = "enc" // key agreement / encryption use
		jwk.Kty = "OKP"
		jwk.Crv = "X25519"
		jwk.X = base64.RawURLEncoding.EncodeToString(pubKey.Bytes())
		jwk.Alg = "ECDH-ES"

	case sagecrypto.KeyTypeRSA:
		pub, ok := keyPair.PublicKey().(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("invalid RSA public key")
		}
		jwk.Kty = "RSA"
		jwk.Alg = "RS256"
		nBytes := pub.N.Bytes()
		eBytes := big.NewInt(int64(pub.E)).Bytes()
		jwk.N = base64.RawURLEncoding.EncodeToString(nBytes)
		jwk.E = base64.RawURLEncoding.EncodeToString(eBytes)

	default:
		return nil, sagecrypto.ErrInvalidKeyType
	}

	return json.Marshal(jwk)
}

var (
	errMissingPrivateKey = errors.New("missing private key component")
	errZeroPrivateKey    = errors.New("private key is zero")

	// kty and crv come from the file, so these errors do not repeat them.
	errUnsupportedKeyType  = errors.New("unsupported key type (supported: EC, OKP, RSA)")
	errUnsupportedOKPCurve = errors.New("unsupported OKP curve (supported: Ed25519, X25519)")
	errUnsupportedECCurve  = errors.New("unsupported EC curve (supported: secp256k1, P-256)")

	errShortECMember = errors.New("SAGE releases up to 1.5.2 left out leading zero bytes; " +
		"the key is not lost, pad the decoded value with zero bytes on the left to 32 bytes and encode it again")
)

// jwkImporter implements KeyImporter for JWK format
type jwkImporter struct{}

// NewJWKImporter creates a new JWK importer
func NewJWKImporter() sagecrypto.KeyImporter {
	return &jwkImporter{}
}

// Import imports a key pair from JWK format. The private key d must not be
// zero. Except for RSA, d and the public members must have their exact length,
// and the public members must belong to d. The id of the key pair is computed
// from the public key; the kid of the JWK is not used.
func (i *jwkImporter) Import(data []byte, format sagecrypto.KeyFormat) (sagecrypto.KeyPair, error) {
	if format != sagecrypto.KeyFormatJWK {
		return nil, sagecrypto.ErrInvalidKeyFormat
	}

	var jwk JWK
	if err := json.Unmarshal(data, &jwk); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JWK: %w", err)
	}

	switch jwk.Kty {
	case "OKP":
		switch jwk.Crv {
		case "Ed25519":
			return i.importEd25519(&jwk)
		case "X25519":
			return i.importX25519(&jwk)
		default:
			return nil, errUnsupportedOKPCurve
		}

	case "EC":
		switch jwk.Crv {
		case "secp256k1":
			return i.importSecp256k1(&jwk)
		case "P-256":
			return i.importP256(&jwk)
		default:
			return nil, errUnsupportedECCurve
		}

	case "RSA":
		_, err := base64.RawURLEncoding.DecodeString(jwk.N)
		if err != nil {
			return nil, err
		}
		_, err = base64.RawURLEncoding.DecodeString(jwk.E)
		if err != nil {
			return nil, err
		}
		return i.importRSA(&jwk)

	default:
		return nil, errUnsupportedKeyType
	}
}

// ImportPublic imports only a public key from JWK format. Except for RSA, the
// public members must have their exact length. An EC key must be a point on its
// curve, and an Ed25519 key a canonical point that is not of small order.
func (i *jwkImporter) ImportPublic(data []byte, format sagecrypto.KeyFormat) (crypto.PublicKey, error) {
	if format != sagecrypto.KeyFormatJWK {
		return nil, sagecrypto.ErrInvalidKeyFormat
	}

	var jwk JWK
	if err := json.Unmarshal(data, &jwk); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JWK: %w", err)
	}

	switch jwk.Kty {
	case "OKP":
		switch jwk.Crv {
		case "Ed25519":
			publicKeyBytes, err := decodeJWKMember(jwk.Kty, "x", jwk.X)
			if err != nil {
				return nil, err
			}
			if err := checkEd25519Point(publicKeyBytes); err != nil {
				return nil, err
			}
			return ed25519.PublicKey(publicKeyBytes), nil

		case "X25519":
			publicKeyBytes, err := decodeJWKMember(jwk.Kty, "x", jwk.X)
			if err != nil {
				return nil, err
			}
			publicKey, err := ecdh.X25519().NewPublicKey(publicKeyBytes)
			if err != nil {
				return nil, fmt.Errorf("failed to create X25519 public key: %w", err)
			}
			return publicKey, nil

		default:
			return nil, errUnsupportedOKPCurve
		}

	case "EC":
		var curve elliptic.Curve
		switch jwk.Crv {
		case "secp256k1":
			curve = keys.Secp256k1Curve()
		case "P-256":
			curve = elliptic.P256()
		default:
			return nil, errUnsupportedECCurve
		}
		xBytes, err := decodeJWKMember(jwk.Kty, "x", jwk.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := decodeJWKMember(jwk.Kty, "y", jwk.Y)
		if err != nil {
			return nil, err
		}
		pubKey, err := keys.ParseECDSAPublicKey(curve, xBytes, yBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid %s public key: %w", jwk.Crv, err)
		}
		return pubKey, nil

	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
		if err != nil {
			return nil, err
		}
		eInt := new(big.Int).SetBytes(eBytes).Int64()
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(eInt),
		}, nil

	default:
		return nil, errUnsupportedKeyType
	}
}

// jwkMemberSize is the length of d, x and y for every key type but RSA: the
// curves are Ed25519, X25519, secp256k1 and P-256.
const jwkMemberSize = 32

// decodeJWKMember decodes a member that holds exactly 32 bytes. The decoder
// skips line breaks, so the length of the text is checked as well. A short
// member of an EC key is refused with the way to repair it.
func decodeJWKMember(kty, name, value string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("failed to decode JWK member %s: %w", name, err)
	}
	if kty == "EC" && len(b) > 0 && len(b) < jwkMemberSize {
		return nil, fmt.Errorf("JWK member %s is shorter than %d bytes: %w", name, jwkMemberSize, errShortECMember)
	}
	if len(b) != jwkMemberSize || len(value) != base64.RawURLEncoding.EncodedLen(jwkMemberSize) {
		return nil, fmt.Errorf("JWK member %s is not %d bytes", name, jwkMemberSize)
	}
	return b, nil
}

// decodeJWKPrivateKey decodes d and refuses zero.
func decodeJWKPrivateKey(jwk *JWK) ([]byte, error) {
	if jwk.D == "" {
		return nil, errMissingPrivateKey
	}
	d, err := decodeJWKMember(jwk.Kty, "d", jwk.D)
	if err != nil {
		return nil, err
	}
	if isZero(d) {
		return nil, errZeroPrivateKey
	}
	return d, nil
}

func isZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// checkJWKPublicMember checks that a public member of a private JWK is the
// one derived from d.
func checkJWKPublicMember(kty, name, value string, derived []byte) error {
	b, err := decodeJWKMember(kty, name, value)
	if err != nil {
		return err
	}
	if !bytes.Equal(b, derived) {
		return fmt.Errorf("JWK member %s does not match the private key", name)
	}
	return nil
}

// checkJWKCoordinates checks x and y of a private EC JWK.
func checkJWKCoordinates(jwk *JWK, publicKey *ecdsa.PublicKey) error {
	x, y, err := keys.ECDSAPublicCoordinates(publicKey)
	if err != nil {
		return err
	}
	if err := checkJWKPublicMember(jwk.Kty, "x", jwk.X, x); err != nil {
		return err
	}
	return checkJWKPublicMember(jwk.Kty, "y", jwk.Y, y)
}

// checkEd25519Point refuses a public key that is not the canonical encoding of
// a point on the curve or that is of small order (01-crypto.md, section 2).
func checkEd25519Point(b []byte) error {
	point, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		return errors.New("Ed25519 public key is not on the curve")
	}
	if !bytes.Equal(point.Bytes(), b) {
		return errors.New("Ed25519 public key encoding is not canonical")
	}
	if new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return errors.New("Ed25519 public key is of small order")
	}
	return nil
}

func (i *jwkImporter) importEd25519(jwk *JWK) (sagecrypto.KeyPair, error) {
	seed, err := decodeJWKPrivateKey(jwk)
	if err != nil {
		return nil, err
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	if err := checkJWKPublicMember(jwk.Kty, "x", jwk.X, privateKey[ed25519.SeedSize:]); err != nil {
		return nil, err
	}
	return keys.NewEd25519KeyPair(privateKey, "")
}

func (i *jwkImporter) importSecp256k1(jwk *JWK) (sagecrypto.KeyPair, error) {
	d, err := decodeJWKPrivateKey(jwk)
	if err != nil {
		return nil, err
	}
	// PrivKeyFromBytes would reduce a scalar above the group order.
	var scalar secp256k1.ModNScalar
	if overflow := scalar.SetByteSlice(d); overflow {
		return nil, errors.New("secp256k1 private key is not below the group order")
	}
	privateKey := secp256k1.NewPrivateKey(&scalar)
	if err := checkJWKCoordinates(jwk, privateKey.PubKey().ToECDSA()); err != nil {
		return nil, err
	}
	return keys.NewSecp256k1KeyPair(privateKey, "")
}

func (i *jwkImporter) importP256(jwk *JWK) (sagecrypto.KeyPair, error) {
	d, err := decodeJWKPrivateKey(jwk)
	if err != nil {
		return nil, err
	}
	privateKey, err := keys.ParseP256PrivateKey(d)
	if err != nil {
		return nil, fmt.Errorf("invalid P-256 private key: %w", err)
	}
	if err := checkJWKCoordinates(jwk, &privateKey.PublicKey); err != nil {
		return nil, err
	}
	return keys.NewP256KeyPair(privateKey, "")
}

func (i *jwkImporter) importX25519(jwk *JWK) (sagecrypto.KeyPair, error) {
	d, err := decodeJWKPrivateKey(jwk)
	if err != nil {
		return nil, err
	}
	privateKey, err := ecdh.X25519().NewPrivateKey(d)
	if err != nil {
		return nil, fmt.Errorf("failed to create X25519 private key: %w", err)
	}
	if err := checkJWKPublicMember(jwk.Kty, "x", jwk.X, privateKey.PublicKey().Bytes()); err != nil {
		return nil, err
	}
	return keys.NewX25519KeyPair(privateKey, "")
}

func (i *jwkImporter) importRSA(jwk *JWK) (sagecrypto.KeyPair, error) {
	if jwk.D == "" {
		return nil, errMissingPrivateKey
	}
	dBytes, err := base64.RawURLEncoding.DecodeString(jwk.D)
	if err != nil {
		return nil, err
	}
	if isZero(dBytes) {
		return nil, errZeroPrivateKey
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil {
		return nil, err
	}
	eInt := int(new(big.Int).SetBytes(eBytes).Int64())
	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: eInt,
		},
		D: new(big.Int).SetBytes(dBytes),
		// CRTValues omitted for simplicity; not required for verification
	}
	return keys.NewRSAKeyPair(priv, "")
}

// ComputeKeyIDRFC9421 generate kid based on RFC-9421/7638 thumbprint
func (jwk JWK) ComputeKeyIDRFC9421() (string, error) {
	m := map[string]string{
		"kty": jwk.Kty,
	}
	if jwk.Crv != "" {
		m["crv"] = jwk.Crv
	}
	if jwk.X != "" {
		m["x"] = jwk.X
	}
	if jwk.Y != "" {
		m["y"] = jwk.Y
	}

	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	buf := []byte{'{'}
	for i, k := range keys {
		if i > 0 {
			buf = append(buf, ',')
		}
		valueJSON, err := json.Marshal(m[k])
		if err != nil {
			return "", fmt.Errorf("failed to marshal JWK thumbprint value: %w", err)
		}
		buf = append(buf, fmt.Sprintf("%q:%s", k, valueJSON)...)
	}
	buf = append(buf, '}')

	sum := sha256.Sum256(buf)

	kid := base64.RawURLEncoding.EncodeToString(sum[:])
	return kid, nil
}
