// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package localjwtauthority

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"go.ate.dev/substrate/internal/actoridjwt"
)

// verifyJWTWithKeys verifies a compact JWS against keys at time now and decodes
// its Substrate actor identity claims. It verifies the header, algorithm, key
// ID, cryptographic signature, exp/nbf window, and that exactly one Substrate
// identity claim block is present. Callers are responsible for checking issuer,
// audience, token kind, and actor identity.
func verifyJWTWithKeys(keys []*VerificationKey, token string, now time.Time) (*actoridjwt.Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, errors.New("malformed JWT: expected three non-empty segments")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decoding JWT header: %w", err)
	}
	var hdr wireHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("parsing JWT header: %w", err)
	}
	if hdr.Type != "" && hdr.Type != "JWT" {
		return nil, fmt.Errorf("unsupported JWT typ %q", hdr.Type)
	}
	if hdr.KeyID == "" {
		return nil, errors.New("JWT header is missing kid")
	}

	var matchedKey *VerificationKey
	for _, k := range keys {
		if k.KeyID == hdr.KeyID && k.Algorithm == hdr.Algorithm {
			matchedKey = k
			break
		}
	}
	if matchedKey == nil {
		return nil, fmt.Errorf("no verification key matches kid %q and alg %q", hdr.KeyID, hdr.Algorithm)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decoding JWT signature: %w", err)
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifySignature(signingInput, sigBytes, matchedKey.PublicKey, matchedKey.Algorithm); err != nil {
		return nil, err
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decoding JWT payload: %w", err)
	}
	var wire actoridjwt.WireClaims
	if err := json.Unmarshal(payloadBytes, &wire); err != nil {
		return nil, fmt.Errorf("parsing JWT claims: %w", err)
	}

	audiences, err := decodeAudiences(wire.Audiences)
	if err != nil {
		return nil, fmt.Errorf("parsing JWT aud claim: %w", err)
	}

	if wire.Expiration <= 0 {
		return nil, errors.New("JWT is missing exp claim")
	}
	exp := time.Unix(int64(wire.Expiration), 0)
	if !now.Before(exp) {
		return nil, errors.New("JWT is expired")
	}
	var nbf time.Time
	if wire.NotBefore > 0 {
		nbf = time.Unix(int64(wire.NotBefore), 0)
		if now.Before(nbf) {
			return nil, errors.New("JWT is not yet valid")
		}
	}
	var iat time.Time
	if wire.IssuedAt > 0 {
		iat = time.Unix(int64(wire.IssuedAt), 0)
	}

	kind, sub, ok := wire.Substrate()
	if !ok {
		return nil, errors.New("JWT must carry exactly one Substrate identity claim")
	}

	var certSHA256 []byte
	if wire.Confirmation != nil {
		certSHA256, err = base64.RawURLEncoding.DecodeString(wire.Confirmation.CertificateThumbprint)
		if err != nil || len(certSHA256) != sha256.Size {
			return nil, errors.New("JWT cnf claim has no valid x5t#S256 thumbprint")
		}
	}

	return &actoridjwt.Claims{
		Kind:       kind,
		Issuer:     wire.Issuer,
		Subject:    wire.Subject,
		Audiences:  audiences,
		Expiration: exp,
		NotBefore:  nbf,
		IssuedAt:   iat,
		JTI:        wire.JTI,

		ClientCertificateSHA256: certSHA256,

		Substrate: actoridjwt.SubstrateClaims{
			Atespace:  sub.Atespace,
			ActorName: sub.ActorName,
			ActorUID:  sub.ActorUID,
			Node:      sub.Node,
		},
	}, nil
}

func verifySignature(signingInput, sigBytes []byte, pub crypto.PublicKey, algorithm string) error {
	switch algorithm {
	case "RS256":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("RS256 verification key is not RSA")
		}
		digest := hashBytes(crypto.SHA256.New(), signingInput)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest, sigBytes); err != nil {
			return errors.New("invalid RS256 signature")
		}
		return nil
	case "RS384":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("RS384 verification key is not RSA")
		}
		digest := hashBytes(crypto.SHA384.New(), signingInput)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA384, digest, sigBytes); err != nil {
			return errors.New("invalid RS384 signature")
		}
		return nil
	case "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("RS512 verification key is not RSA")
		}
		digest := hashBytes(crypto.SHA512.New(), signingInput)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA512, digest, sigBytes); err != nil {
			return errors.New("invalid RS512 signature")
		}
		return nil
	case "ES256":
		ecdsaPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecdsaPub.Curve != elliptic.P256() {
			return errors.New("ES256 verification key is not P-256 ECDSA")
		}
		if len(sigBytes) != 64 {
			return errors.New("invalid ES256 signature length")
		}
		digest := hashBytes(crypto.SHA256.New(), signingInput)
		r := new(big.Int).SetBytes(sigBytes[:32])
		s := new(big.Int).SetBytes(sigBytes[32:])
		if !ecdsa.Verify(ecdsaPub, digest, r, s) {
			return errors.New("invalid ES256 signature")
		}
		return nil
	case "ES384":
		ecdsaPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecdsaPub.Curve != elliptic.P384() {
			return errors.New("ES384 verification key is not P-384 ECDSA")
		}
		if len(sigBytes) != 96 {
			return errors.New("invalid ES384 signature length")
		}
		digest := hashBytes(crypto.SHA384.New(), signingInput)
		r := new(big.Int).SetBytes(sigBytes[:48])
		s := new(big.Int).SetBytes(sigBytes[48:])
		if !ecdsa.Verify(ecdsaPub, digest, r, s) {
			return errors.New("invalid ES384 signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported JWT algorithm %q", algorithm)
	}
}

func decodeAudiences(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}, nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return many, nil
	}
	return nil, errors.New("aud must be a string or string array")
}
