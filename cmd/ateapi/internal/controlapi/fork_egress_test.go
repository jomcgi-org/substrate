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

package controlapi

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/ateapi/internal/store"
	"go.ate.dev/substrate/cmd/ateapi/internal/store/storetest"
	"go.ate.dev/substrate/internal/actoridjwt"
	"go.ate.dev/substrate/internal/apierror"
	"go.ate.dev/substrate/internal/egresspolicy"
	"go.ate.dev/substrate/internal/localjwtauthority"
	"go.ate.dev/substrate/internal/preview"
	"go.ate.dev/substrate/internal/protoredact"
	"go.ate.dev/substrate/internal/resources"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
)

const testForkIssuer = "https://idp.substrate.test"

type forkEgressTestEnv struct {
	t           *testing.T
	st          store.Interface
	svc         *RPCService
	pool        *localjwtauthority.ConcretePool
	otherPool   *localjwtauthority.ConcretePool
	now         time.Time
	gatewayTmpl *ateapi.ActorTemplate
	noEgressTmp *ateapi.ActorTemplate
	plainTmpl   *ateapi.ActorTemplate
}

func newForkEgressTestEnv(t *testing.T, allowedHosts []string, workersAISecretURI string) *forkEgressTestEnv {
	t.Helper()
	gates := preview.NewForTest(t, string(preview.GateForkSeed), string(preview.GatePerTemplateSnapshotLocation), string(preview.GateEgressClientCertificates))

	st := newTestPersistence(t)
	ctx := t.Context()
	for _, ns := range []string{"code-runner", "factory-r-homelab", "factory-other"} {
		storetest.MustCreateAtespace(t, ctx, st, ns)
	}

	auth, err := localjwtauthority.GenerateAuthority("ES256", "key-1")
	if err != nil {
		t.Fatalf("GenerateAuthority: %v", err)
	}
	pool := &localjwtauthority.ConcretePool{
		Authorities:      []*localjwtauthority.Authority{auth},
		ActiveForSigning: auth.ID,
	}
	otherAuth, err := localjwtauthority.GenerateAuthority("ES256", "key-1")
	if err != nil {
		t.Fatalf("GenerateAuthority(other): %v", err)
	}
	otherPool := &localjwtauthority.ConcretePool{
		Authorities:      []*localjwtauthority.Authority{otherAuth},
		ActiveForSigning: otherAuth.ID,
	}

	now := time.Now().Truncate(time.Second)
	svc, _ := NewRPCService(st, nil, nil, nil, "egress.ate-system.svc:8443", nil, nil, testForkIssuer, pool, nil, testStorageLocation, gates)
	parsedHosts, err := ParseForkAllowedMCPHosts(allowedHosts)
	if err != nil {
		t.Fatalf("ParseForkAllowedMCPHosts: %v", err)
	}
	svc.SetForkEgressConfig(ForkEgressConfig{
		ParentJWTAudiences: []string{DefaultForkParentJWTAudience, "factory-run"},
		AllowedMCPHosts:    parsedHosts,
		WorkersAIHost:      DefaultForkWorkersAIHost,
		WorkersAISecretURI: workersAISecretURI,
	})
	svc.serviceImpl().clock = func() time.Time { return now }

	gatewayTmpl, err := st.CreateActorTemplate(ctx, forkTemplateSpec(func(tmpl *ateapi.ActorTemplate) {
		tmpl.Metadata.Atespace = "code-runner"
		tmpl.Metadata.Name = "code-runner"
		tmpl.ForkConfig.Egress = ateapi.ForkEgress_FORK_EGRESS_GATEWAY
	}))
	if err != nil {
		t.Fatalf("CreateActorTemplate(gateway): %v", err)
	}
	noEgressTmpl, err := st.CreateActorTemplate(ctx, forkTemplateSpec(func(tmpl *ateapi.ActorTemplate) {
		tmpl.Metadata.Atespace = "code-runner"
		tmpl.Metadata.Name = "code-runner-no-egress"
		tmpl.ForkConfig.Egress = ateapi.ForkEgress_FORK_EGRESS_NONE
	}))
	if err != nil {
		t.Fatalf("CreateActorTemplate(no-egress): %v", err)
	}
	plainTmpl, err := st.CreateActorTemplate(ctx, &ateapi.ActorTemplate{
		Metadata: &ateapi.ResourceMetadata{Atespace: "code-runner", Name: "plain"},
		Containers: []*ateapi.Container{{
			Name:  "main",
			Image: "example.com/app:v1@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		}},
		SnapshotConfig: &ateapi.SnapshotConfig{
			StorageLocation:      testStorageLocation,
			GoldenSnapshotConfig: &ateapi.GoldenSnapshotConfig{Mode: ateapi.GoldenSnapshotMode_GOLDEN_SNAPSHOT_MODE_DISABLED},
		},
		Resources: &ateapi.ResourceRequirements{Limits: resources.CPUMemory(500, 256<<20)},
	})
	if err != nil {
		t.Fatalf("CreateActorTemplate(plain): %v", err)
	}

	return &forkEgressTestEnv{
		t:           t,
		st:          st,
		svc:         svc,
		pool:        pool,
		otherPool:   otherPool,
		now:         now,
		gatewayTmpl: gatewayTmpl,
		noEgressTmp: noEgressTmpl,
		plainTmpl:   plainTmpl,
	}
}

func (e *forkEgressTestEnv) createParent(atespace, name string, rules []*ateapi.EgressRule) *ateapi.Actor {
	e.t.Helper()
	ctx := e.t.Context()
	actor := storetest.MustCreateActor(e.t, ctx, e.st, &ateapi.Actor{
		Metadata: &ateapi.ResourceMetadata{Atespace: atespace, Name: name},
		Status:   &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_RUNNING},
	})
	if rules != nil {
		_, err := e.svc.CreateActorEgressPolicy(ctx, &ateapi.CreateActorEgressPolicyRequest{
			Actor: &ateapi.ObjectRef{Atespace: atespace, Name: name},
			EgressPolicy: &ateapi.EgressPolicy{
				Metadata: &ateapi.ResourceMetadata{Atespace: atespace, Name: resources.SingletonName},
				Rules:    rules,
			},
		})
		if err != nil {
			e.t.Fatalf("CreateActorEgressPolicy(%s/%s): %v", atespace, name, err)
		}
	}
	return actor
}

func (e *forkEgressTestEnv) signActorJWT(pool localjwtauthority.Pool, actor *ateapi.Actor, kind actoridjwt.Kind, issuer string, auds []string, exp time.Time) string {
	e.t.Helper()
	claims := &actoridjwt.Claims{
		Kind:       kind,
		Issuer:     issuer,
		Subject:    kind.SubjectPrefix() + "/" + actor.GetMetadata().GetAtespace() + "/" + actor.GetMetadata().GetName(),
		Audiences:  auds,
		Expiration: exp,
		NotBefore:  e.now.Add(-time.Minute),
		IssuedAt:   e.now,
		JTI:        "test-jti",
		Substrate: actoridjwt.SubstrateClaims{
			Atespace:  actor.GetMetadata().GetAtespace(),
			ActorName: actor.GetMetadata().GetName(),
			ActorUID:  actor.GetMetadata().GetUid(),
		},
	}
	if kind == actoridjwt.KindWorkerForActor {
		claims.Substrate.Node = "node-1"
	}
	tok, err := pool.SignJWT(claims)
	if err != nil {
		e.t.Fatalf("SignJWT: %v", err)
	}
	return tok
}

func TestForkParentEgressInheritance_AllowedMCPAndWorkersAI(t *testing.T) {
	e := newForkEgressTestEnv(
		t,
		[]string{
			"factory-observe.factory.svc.cluster.local:8080",
			"bosun-history.factory.svc.cluster.local",
			"bosun-artifacts.factory.svc.cluster.local:8080",
			"browser-mcp.factory.svc.cluster.local:8080",
		},
		"ate-secret://k8s.io/default/{atespace}/factory-workers-ai/api-token",
	)
	ctx := t.Context()

	parentA := e.createParent("factory-r-homelab", "actor-a", []*ateapi.EgressRule{
		// Allowed MCP with actor_jwt, mixed with a disallowed non-MCP host in the same rule.
		{Http: &ateapi.HttpRule{
			Hostnames: []string{"factory-observe.factory.svc.cluster.local", "evil.example.com"},
			Ports:     &ateapi.Ports{Numbers: []int32{8080}},
			Effects: &ateapi.HttpRuleEffects{
				ReplaceHeaders: []*ateapi.CredentialHeader{{
					Header: "Authorization",
					Prefix: "Bearer ",
					ActorJwt: &ateapi.ActorJwtSource{
						Audiences:         []string{"factory-observe"},
						ExpirationSeconds: 300,
					},
				}},
			},
		}},
		// Allowed MCP via single-label wildcard in parent policy -> narrowed to exact host.
		{Http: &ateapi.HttpRule{
			Hostnames: []string{"*.factory.svc.cluster.local"},
			Ports:     &ateapi.Ports{Numbers: []int32{8081}},
			Effects: &ateapi.HttpRuleEffects{
				ReplaceHeaders: []*ateapi.CredentialHeader{{
					Header: "Authorization",
					Prefix: "Bearer ",
					ActorJwt: &ateapi.ActorJwtSource{
						Audiences:         []string{"bosun-history"},
						ExpirationSeconds: 300,
					},
				}},
			},
		}},
		// Port mismatch: allowlist pins bosun-artifacts to 8080, parent only allows 9090 -> denied.
		{Http: &ateapi.HttpRule{
			Hostnames: []string{"bosun-artifacts.factory.svc.cluster.local"},
			Ports:     &ateapi.Ports{Numbers: []int32{9090}},
			Effects: &ateapi.HttpRuleEffects{
				ReplaceHeaders: []*ateapi.CredentialHeader{{
					Header: "Authorization",
					Prefix: "Bearer ",
					ActorJwt: &ateapi.ActorJwtSource{
						Audiences:         []string{"bosun-artifacts"},
						ExpirationSeconds: 300,
					},
				}},
			},
		}},
		// Unauthenticated allowed MCP.
		{Http: &ateapi.HttpRule{
			Hostnames: []string{"browser-mcp.factory.svc.cluster.local"},
			Ports:     &ateapi.Ports{Numbers: []int32{8080}},
		}},
		// Non-MCP hosts that must NEVER be inherited.
		{Https: &ateapi.HttpsRule{
			Hostnames: []string{"github.com", "api.anthropic.com", "openrouter.ai", "api.openai.com"},
			Ports:     &ateapi.Ports{Numbers: []int32{443}},
			Effects: &ateapi.HttpRuleEffects{
				ReplaceHeaders: []*ateapi.CredentialHeader{{
					Header:        "Authorization",
					Prefix:        "Bearer ",
					CredentialUri: "ate-secret://k8s.io/default/factory-r-homelab/github/token",
				}},
			},
		}},
		// Catch-all "*" in parent must NEVER grant MCP hosts implicitly.
		{Http: &ateapi.HttpRule{
			Hostnames: []string{"*"},
			Ports:     &ateapi.Ports{Numbers: []int32{8080}},
		}},
	})

	parentB := e.createParent("factory-other", "actor-b", []*ateapi.EgressRule{
		{Http: &ateapi.HttpRule{
			Hostnames: []string{"browser-mcp.factory.svc.cluster.local"},
			Ports:     &ateapi.Ports{Numbers: []int32{8080}},
		}},
	})

	jwtA := e.signActorJWT(e.pool, parentA, actoridjwt.KindActor, testForkIssuer, []string{DefaultForkParentJWTAudience}, e.now.Add(5*time.Minute))
	createReqA := &ateapi.CreateActorRequest{
		Actor: &ateapi.Actor{
			Metadata:      &ateapi.ResourceMetadata{Atespace: "code-runner", Name: "child-a"},
			ActorTemplate: &ateapi.ObjectRef{Atespace: "code-runner", Name: "code-runner"},
		},
		ParentActor:    &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
		ParentActorJwt: jwtA,
	}

	// Verify protoredact masks parent_actor_jwt so it is never logged.
	redactedMsg, changed := protoredact.Redacted(createReqA)
	if !changed {
		t.Fatal("protoredact.Redacted(CreateActorRequest) reported no redaction")
	}
	if got := redactedMsg.(*ateapi.CreateActorRequest).GetParentActorJwt(); got != protoredact.Placeholder {
		t.Fatalf("redacted parent_actor_jwt = %q, want %q", got, protoredact.Placeholder)
	}

	childA, err := e.svc.CreateActor(ctx, createReqA)
	if err != nil {
		t.Fatalf("CreateActor(child-a): %v", err)
	}
	if got := childA.GetStatus().GetFork(); got.GetParentActor().GetAtespace() != "factory-r-homelab" ||
		got.GetParentActor().GetName() != "actor-a" ||
		got.GetParentActorUid() != parentA.GetMetadata().GetUid() {
		t.Fatalf("childA.status.fork = %+v, want parentA ref + UID %s", got, parentA.GetMetadata().GetUid())
	}

	// Fetch childA's synthesized EgressPolicy and compile it with the real egresspolicy engine.
	childARef := &ateapi.ObjectRef{Atespace: "code-runner", Name: "child-a"}
	policyA, err := e.svc.GetActorEgressPolicy(ctx, &ateapi.GetActorEgressPolicyRequest{
		Actor: childARef,
		Name:  resources.SingletonName,
	})
	if err != nil {
		t.Fatalf("GetActorEgressPolicy(child-a): %v", err)
	}
	compiledA, errs := egresspolicy.Compile(policyA)
	if len(errs) > 0 {
		t.Fatalf("Compile(policyA) errors: %v", errs)
	}

	// Allowed MCP origins + Workers AI succeed.
	if dec := compiledA.EvaluateRequest(egresspolicy.Destination{Hostname: "factory-observe.factory.svc.cluster.local", Port: 8080}, false); !dec.Allowed {
		t.Error("child-a should be allowed to call factory-observe:8080")
	} else if auds := dec.Effects.GetReplaceHeaders()[0].GetActorJwt().GetAudiences(); len(auds) != 1 || auds[0] != "factory-observe" {
		t.Errorf("factory-observe actor_jwt audiences = %v, want [factory-observe]", auds)
	}
	if dec := compiledA.EvaluateRequest(egresspolicy.Destination{Hostname: "bosun-history.factory.svc.cluster.local", Port: 8081}, false); !dec.Allowed {
		t.Error("child-a should be allowed to call bosun-history:8081 (narrowed from *.factory.svc.cluster.local)")
	}
	if dec := compiledA.EvaluateRequest(egresspolicy.Destination{Hostname: "browser-mcp.factory.svc.cluster.local", Port: 8080}, false); !dec.Allowed {
		t.Error("child-a should be allowed to call browser-mcp:8080")
	}
	if dec := compiledA.EvaluateRequest(egresspolicy.Destination{Hostname: "api.cloudflare.com", Port: 443}, true); !dec.Allowed {
		t.Error("child-a should be allowed to call Workers AI api.cloudflare.com:443")
	} else if got := dec.Effects.GetReplaceHeaders()[0].GetCredentialUri(); got != "ate-secret://k8s.io/default/code-runner/factory-workers-ai/api-token" {
		t.Errorf("Workers AI credential_uri = %q, want code-runner scoped URI", got)
	}

	// Non-MCP hosts, port-mismatched MCPs, and wildcard-only hosts are DENIED.
	denied := []struct {
		host      string
		port      uint16
		decrypted bool
	}{
		{"github.com", 443, true},
		{"api.anthropic.com", 443, true},
		{"openrouter.ai", 443, true},
		{"api.openai.com", 443, true},
		{"evil.example.com", 8080, false},
		{"bosun-artifacts.factory.svc.cluster.local", 8080, false},
		{"bosun-artifacts.factory.svc.cluster.local", 9090, false},
		{"other-svc.factory.svc.cluster.local", 8081, false},
	}
	for _, tc := range denied {
		if dec := compiledA.EvaluateRequest(egresspolicy.Destination{Hostname: tc.host, Port: tc.port}, tc.decrypted); dec.Allowed {
			t.Errorf("child-a unexpectedly allowed %s:%d (decrypted=%v)", tc.host, tc.port, tc.decrypted)
		}
	}

	// MintActorJwt(childA) mints with parentA's identity for permitted audiences only.
	mintResp, err := e.svc.MintActorJwt(ctx, &ateapi.MintActorJwtRequest{
		Actor:             childARef,
		Audiences:         []string{"factory-observe"},
		ExpirationSeconds: 300,
	})
	if err != nil {
		t.Fatalf("MintActorJwt(child-a, factory-observe): %v", err)
	}
	verified, err := e.pool.VerifyJWT(mintResp.GetActorJwt(), e.now)
	if err != nil {
		t.Fatalf("VerifyJWT(minted): %v", err)
	}
	if verified.Kind != actoridjwt.KindActor ||
		verified.Subject != "actor/factory-r-homelab/actor-a" ||
		verified.Substrate.Atespace != "factory-r-homelab" ||
		verified.Substrate.ActorName != "actor-a" ||
		verified.Substrate.ActorUID != parentA.GetMetadata().GetUid() {
		t.Fatalf("minted JWT claims = %+v, want parentA identity", verified)
	}

	// Unpermitted audiences are rejected.
	for _, badAuds := range [][]string{{"bosun-artifacts"}, {"factory-observe", "github"}, {"unknown"}} {
		if _, err := e.svc.MintActorJwt(ctx, &ateapi.MintActorJwtRequest{
			Actor:             childARef,
			Audiences:         badAuds,
			ExpirationSeconds: 300,
		}); apierror.Code(err) != codes.PermissionDenied {
			t.Errorf("MintActorJwt(child-a, %v) = %v, want PermissionDenied", badAuds, apierror.Code(err))
		}
	}

	// Child of actor B (which lacks factory-observe) cannot access factory-observe or mint its JWT.
	jwtB := e.signActorJWT(e.pool, parentB, actoridjwt.KindActor, testForkIssuer, []string{"factory-run"}, e.now.Add(5*time.Minute))
	if _, err := e.svc.CreateActor(ctx, &ateapi.CreateActorRequest{
		Actor: &ateapi.Actor{
			Metadata:      &ateapi.ResourceMetadata{Atespace: "code-runner", Name: "child-b"},
			ActorTemplate: &ateapi.ObjectRef{Atespace: "code-runner", Name: "code-runner"},
		},
		ParentActor:    &ateapi.ObjectRef{Atespace: "factory-other", Name: "actor-b"},
		ParentActorJwt: jwtB,
	}); err != nil {
		t.Fatalf("CreateActor(child-b): %v", err)
	}
	childBRef := &ateapi.ObjectRef{Atespace: "code-runner", Name: "child-b"}
	policyB, err := e.svc.GetActorEgressPolicy(ctx, &ateapi.GetActorEgressPolicyRequest{Actor: childBRef, Name: resources.SingletonName})
	if err != nil {
		t.Fatalf("GetActorEgressPolicy(child-b): %v", err)
	}
	compiledB, _ := egresspolicy.Compile(policyB)
	if compiledB.EvaluateRequest(egresspolicy.Destination{Hostname: "factory-observe.factory.svc.cluster.local", Port: 8080}, false).Allowed {
		t.Error("child-b should NOT inherit factory-observe because actor-b lacks it")
	}
	if !compiledB.EvaluateRequest(egresspolicy.Destination{Hostname: "browser-mcp.factory.svc.cluster.local", Port: 8080}, false).Allowed {
		t.Error("child-b should inherit browser-mcp")
	}
	if _, err := e.svc.MintActorJwt(ctx, &ateapi.MintActorJwtRequest{
		Actor:             childBRef,
		Audiences:         []string{"factory-observe"},
		ExpirationSeconds: 300,
	}); apierror.Code(err) != codes.PermissionDenied {
		t.Errorf("MintActorJwt(child-b, factory-observe) = %v, want PermissionDenied", apierror.Code(err))
	}

	// Fork child WITHOUT parent_actor keeps existing GetActorEgressPolicy and MintActorJwt behavior unchanged.
	plainChild, err := e.svc.CreateActor(ctx, &ateapi.CreateActorRequest{
		Actor: &ateapi.Actor{
			Metadata:      &ateapi.ResourceMetadata{Atespace: "code-runner", Name: "child-plain"},
			ActorTemplate: &ateapi.ObjectRef{Atespace: "code-runner", Name: "code-runner"},
		},
	})
	if err != nil {
		t.Fatalf("CreateActor(child-plain): %v", err)
	}
	plainChildRef := &ateapi.ObjectRef{Atespace: "code-runner", Name: "child-plain"}
	if _, err := e.svc.GetActorEgressPolicy(ctx, &ateapi.GetActorEgressPolicyRequest{Actor: plainChildRef, Name: resources.SingletonName}); apierror.Code(err) != codes.NotFound {
		t.Errorf("GetActorEgressPolicy(child-plain without stored policy) = %v, want NotFound", apierror.Code(err))
	}
	plainMint, err := e.svc.MintActorJwt(ctx, &ateapi.MintActorJwtRequest{
		Actor:             plainChildRef,
		Audiences:         []string{"custom-aud"},
		ExpirationSeconds: 300,
	})
	if err != nil {
		t.Fatalf("MintActorJwt(child-plain): %v", err)
	}
	plainClaims, err := e.pool.VerifyJWT(plainMint.GetActorJwt(), e.now)
	if err != nil {
		t.Fatalf("VerifyJWT(child-plain): %v", err)
	}
	if plainClaims.Substrate.ActorUID != plainChild.GetMetadata().GetUid() {
		t.Errorf("child-plain JWT UID = %s, want own UID %s", plainClaims.Substrate.ActorUID, plainChild.GetMetadata().GetUid())
	}
}

func TestForkParentCreateRefusals(t *testing.T) {
	e := newForkEgressTestEnv(t, []string{"factory-observe.factory.svc.cluster.local:8080"}, "")
	ctx := t.Context()

	parentA := e.createParent("factory-r-homelab", "actor-a", nil)
	parentB := e.createParent("factory-other", "actor-b", nil)
	deletingParent := e.createParent("factory-r-homelab", "actor-deleting", nil)
	if _, err := e.st.MarkActorForDeletion(ctx, resources.ActorRefFromActor(deletingParent), store.Precondition{}, func(a *ateapi.Actor) error {
		a.Status.State = ateapi.ActorState_ACTOR_STATE_DELETING
		return nil
	}); err != nil {
		t.Fatalf("MarkActorForDeletion: %v", err)
	}

	validJWTA := e.signActorJWT(e.pool, parentA, actoridjwt.KindActor, testForkIssuer, []string{DefaultForkParentJWTAudience}, e.now.Add(5*time.Minute))
	validJWTB := e.signActorJWT(e.pool, parentB, actoridjwt.KindActor, testForkIssuer, []string{DefaultForkParentJWTAudience}, e.now.Add(5*time.Minute))
	wrongAudJWT := e.signActorJWT(e.pool, parentA, actoridjwt.KindActor, testForkIssuer, []string{"other-aud"}, e.now.Add(5*time.Minute))
	wrongIssuerJWT := e.signActorJWT(e.pool, parentA, actoridjwt.KindActor, "https://evil.example.com", []string{DefaultForkParentJWTAudience}, e.now.Add(5*time.Minute))
	expiredJWT := e.signActorJWT(e.pool, parentA, actoridjwt.KindActor, testForkIssuer, []string{DefaultForkParentJWTAudience}, e.now.Add(-time.Second))
	wrongSigJWT := e.signActorJWT(e.otherPool, parentA, actoridjwt.KindActor, testForkIssuer, []string{DefaultForkParentJWTAudience}, e.now.Add(5*time.Minute))
	workerJWT := e.signActorJWT(e.pool, parentA, actoridjwt.KindWorkerForActor, testForkIssuer, []string{DefaultForkParentJWTAudience}, e.now.Add(5*time.Minute))
	deletingJWT := e.signActorJWT(e.pool, deletingParent, actoridjwt.KindActor, testForkIssuer, []string{DefaultForkParentJWTAudience}, e.now.Add(5*time.Minute))

	// Create and delete a parent to mint a stale-UID JWT, then recreate it with the same name.
	recreatedParent := e.createParent("factory-r-homelab", "actor-recreated", nil)
	staleUIDJWT := e.signActorJWT(e.pool, recreatedParent, actoridjwt.KindActor, testForkIssuer, []string{DefaultForkParentJWTAudience}, e.now.Add(5*time.Minute))
	if _, err := e.st.DeleteActor(ctx, resources.ActorRefFromActor(recreatedParent), store.Precondition{}); err != nil {
		t.Fatalf("DeleteActor(recreatedParent): %v", err)
	}
	e.createParent("factory-r-homelab", "actor-recreated", nil)

	tests := []struct {
		name     string
		template string
		parent   *ateapi.ObjectRef
		jwt      string
		want     codes.Code
	}{
		{
			name:     "parent_actor without jwt",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			want:     codes.InvalidArgument,
		},
		{
			name:     "jwt without parent_actor",
			template: "code-runner",
			jwt:      validJWTA,
			want:     codes.InvalidArgument,
		},
		{
			name:     "non-fork template",
			template: "plain",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			jwt:      validJWTA,
			want:     codes.InvalidArgument,
		},
		{
			name:     "fork template with FORK_EGRESS_NONE",
			template: "code-runner-no-egress",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			jwt:      validJWTA,
			want:     codes.InvalidArgument,
		},
		{
			name:     "malformed jwt",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			jwt:      "not-a-jwt",
			want:     codes.PermissionDenied,
		},
		{
			name:     "invalid signature",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			jwt:      wrongSigJWT,
			want:     codes.PermissionDenied,
		},
		{
			name:     "expired jwt",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			jwt:      expiredJWT,
			want:     codes.PermissionDenied,
		},
		{
			name:     "wrong audience",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			jwt:      wrongAudJWT,
			want:     codes.PermissionDenied,
		},
		{
			name:     "wrong issuer",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			jwt:      wrongIssuerJWT,
			want:     codes.PermissionDenied,
		},
		{
			name:     "worker-for-actor jwt refused",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			jwt:      workerJWT,
			want:     codes.PermissionDenied,
		},
		{
			name:     "wrong actor in jwt",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			jwt:      validJWTB,
			want:     codes.PermissionDenied,
		},
		{
			name:     "deleted/non-existent parent",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "missing"},
			jwt:      validJWTA,
			want:     codes.PermissionDenied,
		},
		{
			name:     "deleting parent refused",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-deleting"},
			jwt:      deletingJWT,
			want:     codes.PermissionDenied,
		},
		{
			name:     "stale uid after parent recreate refused",
			template: "code-runner",
			parent:   &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-recreated"},
			jwt:      staleUIDJWT,
			want:     codes.PermissionDenied,
		},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := e.svc.CreateActor(ctx, &ateapi.CreateActorRequest{
				Actor: &ateapi.Actor{
					Metadata:      &ateapi.ResourceMetadata{Atespace: "code-runner", Name: "bad-child-" + string(rune('a'+i))},
					ActorTemplate: &ateapi.ObjectRef{Atespace: "code-runner", Name: tt.template},
				},
				ParentActor:    tt.parent,
				ParentActorJwt: tt.jwt,
			})
			if got := apierror.Code(err); got != tt.want {
				t.Fatalf("CreateActor(%s) = %v (%v), want %v", tt.name, got, err, tt.want)
			}
		})
	}
}

func TestForkParentRevocationOnDelete(t *testing.T) {
	e := newForkEgressTestEnv(t, []string{"factory-observe.factory.svc.cluster.local:8080"}, "")
	ctx := t.Context()

	mcpRules := []*ateapi.EgressRule{{
		Http: &ateapi.HttpRule{
			Hostnames: []string{"factory-observe.factory.svc.cluster.local"},
			Ports:     &ateapi.Ports{Numbers: []int32{8080}},
			Effects: &ateapi.HttpRuleEffects{
				ReplaceHeaders: []*ateapi.CredentialHeader{{
					Header: "Authorization",
					Prefix: "Bearer ",
					ActorJwt: &ateapi.ActorJwtSource{
						Audiences:         []string{"factory-observe"},
						ExpirationSeconds: 300,
					},
				}},
			},
		},
	}}

	parent := e.createParent("factory-r-homelab", "actor-a", mcpRules)
	jwt := e.signActorJWT(e.pool, parent, actoridjwt.KindActor, testForkIssuer, []string{DefaultForkParentJWTAudience}, e.now.Add(5*time.Minute))

	createChild := func(name string) *ateapi.ObjectRef {
		if _, err := e.svc.CreateActor(ctx, &ateapi.CreateActorRequest{
			Actor: &ateapi.Actor{
				Metadata:      &ateapi.ResourceMetadata{Atespace: "code-runner", Name: name},
				ActorTemplate: &ateapi.ObjectRef{Atespace: "code-runner", Name: "code-runner"},
			},
			ParentActor:    &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"},
			ParentActorJwt: jwt,
		}); err != nil {
			t.Fatalf("CreateActor(%s): %v", name, err)
		}
		return &ateapi.ObjectRef{Atespace: "code-runner", Name: name}
	}

	// Part A: Deleting the child revokes GetActor, GetActorEgressPolicy, and MintActorJwt.
	child1 := createChild("child-del-1")
	if _, err := e.svc.DeleteActor(ctx, &ateapi.DeleteActorRequest{Actor: child1}); err != nil {
		t.Fatalf("DeleteActor(child1): %v", err)
	}
	if _, err := e.svc.GetActor(ctx, &ateapi.GetActorRequest{Actor: child1}); apierror.Code(err) != codes.NotFound {
		t.Errorf("GetActor(deleted child) = %v, want NotFound", apierror.Code(err))
	}
	if _, err := e.svc.GetActorEgressPolicy(ctx, &ateapi.GetActorEgressPolicyRequest{Actor: child1, Name: resources.SingletonName}); apierror.Code(err) != codes.NotFound {
		t.Errorf("GetActorEgressPolicy(deleted child) = %v, want NotFound", apierror.Code(err))
	}
	if _, err := e.svc.MintActorJwt(ctx, &ateapi.MintActorJwtRequest{Actor: child1, Audiences: []string{"factory-observe"}, ExpirationSeconds: 300}); apierror.Code(err) != codes.NotFound {
		t.Errorf("MintActorJwt(deleted child) = %v, want NotFound", apierror.Code(err))
	}

	// Part B: Deleting the parent revokes the surviving child's policy and JWT minting.
	child2 := createChild("child-del-2")
	if _, err := e.st.DeleteActor(ctx, resources.ActorRefFromActor(parent), store.Precondition{}); err != nil {
		t.Fatalf("DeleteActor(parent): %v", err)
	}
	if _, err := e.svc.GetActorEgressPolicy(ctx, &ateapi.GetActorEgressPolicyRequest{Actor: child2, Name: resources.SingletonName}); apierror.Code(err) != codes.NotFound {
		t.Errorf("GetActorEgressPolicy(after parent delete) = %v, want NotFound", apierror.Code(err))
	}
	if _, err := e.svc.MintActorJwt(ctx, &ateapi.MintActorJwtRequest{Actor: child2, Audiences: []string{"factory-observe"}, ExpirationSeconds: 300}); apierror.Code(err) != codes.NotFound {
		t.Errorf("MintActorJwt(after parent delete) = %v, want NotFound", apierror.Code(err))
	}

	// Part C: Recreating a parent with the same name (new UID) does NOT re-authorize child2.
	e.createParent("factory-r-homelab", "actor-a", mcpRules)
	if _, err := e.svc.GetActorEgressPolicy(ctx, &ateapi.GetActorEgressPolicyRequest{Actor: child2, Name: resources.SingletonName}); apierror.Code(err) != codes.NotFound {
		t.Errorf("GetActorEgressPolicy(after parent recreate with new UID) = %v, want NotFound", apierror.Code(err))
	}
	if _, err := e.svc.MintActorJwt(ctx, &ateapi.MintActorJwtRequest{Actor: child2, Audiences: []string{"factory-observe"}, ExpirationSeconds: 300}); apierror.Code(err) != codes.NotFound {
		t.Errorf("MintActorJwt(after parent recreate with new UID) = %v, want NotFound", apierror.Code(err))
	}
}

// A forked actor acts with its parent's identity only through actor_jwt header
// replacement. Certificates and token exchange do not follow the parent.
func TestForkParentIdentityStaysInActorJWT(t *testing.T) {
	e := newForkEgressTestEnv(t, []string{"mcp.example.com"}, "")
	verifiedPeer := peer.NewContext(t.Context(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{{}},
			VerifiedChains:   [][]*x509.Certificate{{{}}},
		}},
	})

	rule := &ateapi.EgressRule{Https: &ateapi.HttpsRule{
		Hostnames: []string{"mcp.example.com"},
		Effects: &ateapi.HttpRuleEffects{ReplaceHeaders: []*ateapi.CredentialHeader{{
			Header: "Authorization",
			Prefix: "Bearer ",
			TokenExchange: &ateapi.TokenExchangeSource{
				TokenUrl: "https://sts.example.com/token",
				SubjectActorJwt: &ateapi.ActorJwtSource{
					Audiences:         []string{"sts"},
					ExpirationSeconds: 300,
				},
			},
		}}},
		TlsEffects: &ateapi.HttpsUpstreamTlsEffects{ClientCertificate: &ateapi.ClientCertificateSource{
			ActorCertificate: &ateapi.ActorClientCertificateSource{
				KeyType: ateapi.ActorCertificateKeyType_ACTOR_CERTIFICATE_KEY_TYPE_ECDSA_P384,
			},
		}},
	}}
	parent := e.createParent("factory-r-homelab", "actor-a", []*ateapi.EgressRule{rule})
	parentRef := &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "actor-a"}
	create := func(name, jwt string) (*ateapi.Actor, error) {
		return e.svc.CreateActor(t.Context(), &ateapi.CreateActorRequest{
			Actor: &ateapi.Actor{
				Metadata:      &ateapi.ResourceMetadata{Atespace: "code-runner", Name: name},
				ActorTemplate: &ateapi.ObjectRef{Atespace: "code-runner", Name: "code-runner"},
			},
			ParentActor:    parentRef,
			ParentActorJwt: jwt,
		})
	}

	child, err := create("child", e.signActorJWT(e.pool, parent, actoridjwt.KindActor, testForkIssuer, []string{DefaultForkParentJWTAudience}, e.now.Add(5*time.Minute)))
	if err != nil {
		t.Fatalf("CreateActor: %v", err)
	}
	childRef := &ateapi.ObjectRef{Atespace: "code-runner", Name: "child"}

	// The rule keeps its effects, so the gateway does not send the request
	// without the certificate that the parent's rule requires.
	policy, err := e.svc.GetActorEgressPolicy(t.Context(), &ateapi.GetActorEgressPolicyRequest{Actor: childRef, Name: resources.SingletonName})
	if err != nil {
		t.Fatalf("GetActorEgressPolicy: %v", err)
	}
	if len(policy.GetRules()) != 1 || !proto.Equal(policy.GetRules()[0], rule) {
		t.Errorf("inherited rules = %v, want [%v]", policy.GetRules(), rule)
	}

	if _, err := e.svc.MintActorJwt(t.Context(), &ateapi.MintActorJwtRequest{Actor: childRef, Audiences: []string{"sts"}, ExpirationSeconds: 300}); apierror.Code(err) != codes.PermissionDenied {
		t.Errorf("MintActorJwt for a token exchange = %v, want PermissionDenied", err)
	}
	if _, err := e.svc.MintActorCertificate(verifiedPeer, &ateapi.MintActorCertificateRequest{
		Actor:                     childRef,
		ActorUid:                  child.GetMetadata().GetUid(),
		CertificateSigningRequest: []byte("csr"),
	}); apierror.Code(err) != codes.PermissionDenied {
		t.Errorf("MintActorCertificate = %v, want PermissionDenied", err)
	}

	// A certificate-bound token is no proof without its certificate.
	bound, err := e.pool.SignJWT(&actoridjwt.Claims{
		Kind:                    actoridjwt.KindActor,
		Issuer:                  testForkIssuer,
		Subject:                 actoridjwt.KindActor.SubjectPrefix() + "/factory-r-homelab/actor-a",
		Audiences:               []string{DefaultForkParentJWTAudience},
		Expiration:              e.now.Add(5 * time.Minute),
		NotBefore:               e.now.Add(-time.Minute),
		IssuedAt:                e.now,
		ClientCertificateSHA256: make([]byte, sha256.Size),
		Substrate: actoridjwt.SubstrateClaims{
			Atespace:  "factory-r-homelab",
			ActorName: "actor-a",
			ActorUID:  parent.GetMetadata().GetUid(),
		},
	})
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}
	if _, err := create("child-bound", bound); apierror.Code(err) != codes.PermissionDenied {
		t.Errorf("CreateActor with a certificate-bound parent JWT = %v, want PermissionDenied", err)
	}
}

func TestParseForkAllowedMCPHostsAndConfig(t *testing.T) {
	got, err := ParseForkAllowedMCPHosts([]string{
		"Factory-Observe.Factory.Svc.Cluster.Local.:8080",
		"bosun-history.factory.svc.cluster.local",
		"factory-observe.factory.svc.cluster.local:8080",
		"browser-mcp.factory-discord.svc:8080",
		"scotland-mcp.jomcgi.dev:443",
	})
	if err != nil {
		t.Fatalf("ParseForkAllowedMCPHosts(valid): %v", err)
	}
	want := []ForkAllowedHost{
		{Hostname: "factory-observe.factory.svc.cluster.local", Port: 8080},
		{Hostname: "bosun-history.factory.svc.cluster.local", Port: 0},
		{Hostname: "browser-mcp.factory-discord.svc", Port: 8080},
		{Hostname: "browser-mcp.factory-discord.svc.cluster.local", Port: 8080},
		{Hostname: "scotland-mcp.jomcgi.dev", Port: 443},
	}
	if len(got) != len(want) {
		t.Fatalf("ParseForkAllowedMCPHosts = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ParseForkAllowedMCPHosts[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}

	for _, bad := range []string{"*", "*.example.com", "127.0.0.1:8080", "example.com:0", "example.com:99999", "http://example.com"} {
		if _, err := ParseForkAllowedMCPHosts([]string{bad}); err == nil {
			t.Errorf("ParseForkAllowedMCPHosts(%q) = nil, want error", bad)
		}
	}

	if err := ValidateForkEgressConfig(ForkEgressConfig{
		WorkersAIHost:      "api.cloudflare.com",
		WorkersAISecretURI: "ate-secret://k8s.io/default/{atespace}/factory-workers-ai/api-token",
	}); err != nil {
		t.Errorf("ValidateForkEgressConfig(valid) = %v", err)
	}
	if err := ValidateForkEgressConfig(ForkEgressConfig{
		WorkersAIHost:      "api.cloudflare.com",
		WorkersAISecretURI: "https://not-a-secret-uri",
	}); err == nil {
		t.Error("ValidateForkEgressConfig(bad uri) = nil, want error")
	}
}

func TestForkAllowedMCPHostsShortSvcMatchesClusterLocal(t *testing.T) {
	allowed, err := ParseForkAllowedMCPHosts([]string{"factory-observe.factory-discord.svc:8080"})
	if err != nil {
		t.Fatalf("ParseForkAllowedMCPHosts: %v", err)
	}
	child := &ateapi.Actor{
		Metadata: &ateapi.ResourceMetadata{Atespace: "code-runner", Name: "child-1", Uid: "11111111-2222-3333-4444-555555555555"},
	}
	parentPolicy := &ateapi.EgressPolicy{
		Metadata: &ateapi.ResourceMetadata{Atespace: "factory-r-homelab", Name: resources.SingletonName, Uid: "22222222-2222-3333-4444-555555555555", Version: 1},
		Rules: []*ateapi.EgressRule{
			// Exact cluster.local parent rule on matching port 8080 -> allowed.
			{Http: &ateapi.HttpRule{
				Hostnames: []string{"factory-observe.factory-discord.svc.cluster.local"},
				Ports:     &ateapi.Ports{Numbers: []int32{8080}},
			}},
			// Short .svc parent rule on matching port 8080 -> allowed.
			{Http: &ateapi.HttpRule{
				Hostnames: []string{"factory-observe.factory-discord.svc"},
				Ports:     &ateapi.Ports{Numbers: []int32{8080}},
			}},
			// Wrong port -> rejected.
			{Http: &ateapi.HttpRule{
				Hostnames: []string{"factory-observe.factory-discord.svc.cluster.local"},
				Ports:     &ateapi.Ports{Numbers: []int32{9090}},
			}},
			// Wrong host -> rejected.
			{Http: &ateapi.HttpRule{
				Hostnames: []string{"other-service.factory-discord.svc.cluster.local"},
				Ports:     &ateapi.Ports{Numbers: []int32{8080}},
			}},
			// Wrong suffix -> rejected.
			{Http: &ateapi.HttpRule{
				Hostnames: []string{"factory-observe.factory-discord.svc.other.local"},
				Ports:     &ateapi.Ports{Numbers: []int32{8080}},
			}},
		},
	}

	got := filterParentEgressPolicy(child, parentPolicy, ForkEgressConfig{AllowedMCPHosts: allowed})
	compiled, errs := egresspolicy.Compile(got)
	if len(errs) > 0 {
		t.Fatalf("Compile: %v", errs)
	}

	if !compiled.EvaluateRequest(egresspolicy.Destination{Hostname: "factory-observe.factory-discord.svc.cluster.local", Port: 8080}, false).Allowed {
		t.Error("expected factory-observe.factory-discord.svc.cluster.local:8080 to be allowed")
	}
	if !compiled.EvaluateRequest(egresspolicy.Destination{Hostname: "factory-observe.factory-discord.svc", Port: 8080}, false).Allowed {
		t.Error("expected factory-observe.factory-discord.svc:8080 to be allowed")
	}
	for _, denied := range []egresspolicy.Destination{
		{Hostname: "factory-observe.factory-discord.svc.cluster.local", Port: 9090},
		{Hostname: "factory-observe.factory-discord.svc", Port: 9090},
		{Hostname: "other-service.factory-discord.svc.cluster.local", Port: 8080},
		{Hostname: "factory-observe.factory-discord.svc.other.local", Port: 8080},
	} {
		if compiled.EvaluateRequest(denied, false).Allowed {
			t.Errorf("unexpectedly allowed %s:%d", denied.Hostname, denied.Port)
		}
	}
}
