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
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.ate.dev/substrate/internal/actoridjwt"
)

func TestPoolVerifyJWT(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	for _, alg := range []string{"ES256", "RS256"} {
		t.Run(alg, func(t *testing.T) {
			auth, err := GenerateAuthority(alg, "key-1")
			if err != nil {
				t.Fatalf("GenerateAuthority: %v", err)
			}
			otherAuth, err := GenerateAuthority(alg, "key-1")
			if err != nil {
				t.Fatalf("GenerateAuthority(other): %v", err)
			}
			pool := &ConcretePool{
				Authorities:      []*Authority{auth},
				ActiveForSigning: auth.ID,
			}
			otherPool := &ConcretePool{
				Authorities:      []*Authority{otherAuth},
				ActiveForSigning: otherAuth.ID,
			}

			want := &actoridjwt.Claims{
				Kind:       actoridjwt.KindActor,
				Issuer:     "https://idp.example.com",
				Subject:    "actor/team-a/agent-1",
				Audiences:  []string{"substrate-fork-parent"},
				Expiration: now.Add(5 * time.Minute),
				NotBefore:  now.Add(-time.Minute),
				IssuedAt:   now,
				JTI:        "jti-123",
				Substrate: actoridjwt.SubstrateClaims{
					Atespace:  "team-a",
					ActorName: "agent-1",
					ActorUID:  "01234567-89ab-cdef-0123-456789abcdef",
				},
			}
			token, err := pool.SignJWT(want)
			if err != nil {
				t.Fatalf("SignJWT: %v", err)
			}

			got, err := pool.VerifyJWT(token, now)
			if err != nil {
				t.Fatalf("VerifyJWT(valid): %v", err)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Fatalf("VerifyJWT claims mismatch (-want +got):\n%s", diff)
			}

			// Expired token is rejected.
			if _, err := pool.VerifyJWT(token, want.Expiration); err == nil {
				t.Error("VerifyJWT(at exp) = nil, want error")
			}

			// Not-yet-valid token is rejected.
			if _, err := pool.VerifyJWT(token, want.NotBefore.Add(-time.Second)); err == nil {
				t.Error("VerifyJWT(before nbf) = nil, want error")
			}

			// Token signed by a different key with the same kid is rejected.
			badToken, err := otherPool.SignJWT(want)
			if err != nil {
				t.Fatalf("otherPool.SignJWT: %v", err)
			}
			if _, err := pool.VerifyJWT(badToken, now); err == nil {
				t.Error("VerifyJWT(wrong key) = nil, want error")
			}

			// Tampered payload is rejected.
			parts := strings.Split(token, ".")
			payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
			tampered := strings.Replace(string(payload), "agent-1", "agent-2", 1)
			tamperedToken := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(tampered)) + "." + parts[2]
			if _, err := pool.VerifyJWT(tamperedToken, now); err == nil {
				t.Error("VerifyJWT(tampered payload) = nil, want error")
			}

			// Worker-for-actor token decodes with KindWorkerForActor so callers can refuse it.
			workerClaims := &actoridjwt.Claims{
				Kind:       actoridjwt.KindWorkerForActor,
				Issuer:     "https://idp.example.com",
				Subject:    "worker-for-actor/team-a/agent-1",
				Audiences:  []string{"substrate-fork-parent"},
				Expiration: now.Add(5 * time.Minute),
				NotBefore:  now.Add(-time.Minute),
				IssuedAt:   now,
				Substrate: actoridjwt.SubstrateClaims{
					Atespace:  "team-a",
					ActorName: "agent-1",
					ActorUID:  "01234567-89ab-cdef-0123-456789abcdef",
					Node:      "node-1",
				},
			}
			workerToken, err := pool.SignJWT(workerClaims)
			if err != nil {
				t.Fatalf("SignJWT(worker): %v", err)
			}
			gotWorker, err := pool.VerifyJWT(workerToken, now)
			if err != nil {
				t.Fatalf("VerifyJWT(worker): %v", err)
			}
			if gotWorker.Kind != actoridjwt.KindWorkerForActor {
				t.Errorf("gotWorker.Kind = %v, want KindWorkerForActor", gotWorker.Kind)
			}
		})
	}
}

func TestVerifyJWT_ES384(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P-384): %v", err)
	}
	wireClaims, err := actoridjwt.ClaimsToWire(&actoridjwt.Claims{
		Kind:       actoridjwt.KindActor,
		Issuer:     "https://idp.example.com",
		Subject:    "actor/team-a/agent-1",
		Audiences:  []string{"factory-run"},
		Expiration: now.Add(5 * time.Minute),
		NotBefore:  now.Add(-time.Minute),
		IssuedAt:   now,
		Substrate: actoridjwt.SubstrateClaims{
			Atespace:  "team-a",
			ActorName: "agent-1",
			ActorUID:  "01234567-89ab-cdef-0123-456789abcdef",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	hdrBytes, _ := json.Marshal(wireHeader{Type: "JWT", Algorithm: "ES384", KeyID: "p384-1"})
	payBytes, _ := json.Marshal(wireClaims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	digest := hashBytes(crypto.SHA384.New(), []byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	keys := []*VerificationKey{{KeyID: "p384-1", Algorithm: "ES384", PublicKey: key.Public()}}
	got, err := verifyJWTWithKeys(keys, token, now)
	if err != nil {
		t.Fatalf("verifyJWTWithKeys(ES384): %v", err)
	}
	if got.Substrate.ActorName != "agent-1" {
		t.Errorf("ActorName = %q, want agent-1", got.Substrate.ActorName)
	}
}
