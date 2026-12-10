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

package main

import (
	"context"
	"testing"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/api/credprovider/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

type fakeControlClient struct {
	ateapi.ControlClient
	actors map[string]*ateapi.Actor
	calls  int
}

func (f *fakeControlClient) GetActor(_ context.Context, in *ateapi.GetActorRequest, _ ...grpc.CallOption) (*ateapi.Actor, error) {
	f.calls++
	key := in.GetActor().GetAtespace() + "/" + in.GetActor().GetName()
	a, ok := f.actors[key]
	if !ok {
		return nil, status.Error(codes.NotFound, "not found")
	}
	return a, nil
}

func TestFetchSecret_ForkParentResolution(t *testing.T) {
	kube := fake.NewClientset(
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "code-runner",
				Name:      "factory-workers-ai",
				Labels:    map[string]string{"substrate.ate.dev/egress": "true"},
			},
			Data: map[string][]byte{"api-token": []byte("workers-ai-tok")},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "factory-r-homelab",
				Name:      "hindsight-recall",
				Labels:    map[string]string{"substrate.ate.dev/egress": "true"},
			},
			Data: map[string][]byte{"token": []byte("hindsight-tok")},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "factory-r-homelab",
				Name:      "unlabeled-secret",
			},
			Data: map[string][]byte{"token": []byte("nope")},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "factory-other",
				Name:      "other-secret",
				Labels:    map[string]string{"substrate.ate.dev/egress": "true"},
			},
			Data: map[string][]byte{"token": []byte("other-tok")},
		},
	)

	nsAuth, err := newNamespaceAuthorizer(namespacePolicyFile{
		Policies: []atespaceNamespacePolicy{
			{
				Atespace:          "code-runner",
				AllowedNamespaces: []string{"code-runner"},
				SecretSelector:    &secretSelector{MatchLabels: map[string]string{"substrate.ate.dev/egress": "true"}},
			},
			{
				Atespace:          "factory-r-homelab",
				AllowedNamespaces: []string{"factory-r-homelab"},
				SecretSelector:    &secretSelector{MatchLabels: map[string]string{"substrate.ate.dev/egress": "true"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("newNamespaceAuthorizer: %v", err)
	}

	parentUID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	ctrl := &fakeControlClient{
		actors: map[string]*ateapi.Actor{
			"factory-r-homelab/parent-a": {
				Metadata: &ateapi.ResourceMetadata{Atespace: "factory-r-homelab", Name: "parent-a", Uid: parentUID},
				Status:   &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_RUNNING},
			},
			"code-runner/child-a": {
				Metadata: &ateapi.ResourceMetadata{Atespace: "code-runner", Name: "child-a", Uid: "11111111-2222-3333-4444-555555555555"},
				Status: &ateapi.ActorStatus{
					State: ateapi.ActorState_ACTOR_STATE_RUNNING,
					Fork: &ateapi.ActorFork{
						Role:           ateapi.ForkRole_FORK_ROLE_FORK,
						ParentActor:    &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "parent-a"},
						ParentActorUid: parentUID,
					},
				},
			},
			"code-runner/child-stale-parent": {
				Metadata: &ateapi.ResourceMetadata{Atespace: "code-runner", Name: "child-stale-parent", Uid: "22222222-2222-3333-4444-555555555555"},
				Status: &ateapi.ActorStatus{
					State: ateapi.ActorState_ACTOR_STATE_RUNNING,
					Fork: &ateapi.ActorFork{
						Role:           ateapi.ForkRole_FORK_ROLE_FORK,
						ParentActor:    &ateapi.ObjectRef{Atespace: "factory-r-homelab", Name: "parent-a"},
						ParentActorUid: "99999999-9999-9999-9999-999999999999",
					},
				},
			},
			"code-runner/plain-actor": {
				Metadata: &ateapi.ResourceMetadata{Atespace: "code-runner", Name: "plain-actor", Uid: "33333333-2222-3333-4444-555555555555"},
				Status:   &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_RUNNING},
			},
		},
	}

	srv := NewServer(kube, nsAuth, 0)
	srv.SetForkParentResolver(newATEAPIForkParentResolver(ctrl))

	ctx := t.Context()

	// 1. Same-atespace secret (Workers AI) succeeds WITHOUT calling ateapi.
	resp, err := srv.FetchSecret(ctx, &credprovider.FetchSecretRequest{
		Uri:           "ate-secret://k8s.io/default/code-runner/factory-workers-ai/api-token",
		ActorSpiffeId: "spiffe://substrate-actor.local/actor/code-runner/child-a",
	})
	if err != nil {
		t.Fatalf("FetchSecret(own ns): %v", err)
	}
	if string(resp.GetOpaqueBytes()) != "workers-ai-tok" {
		t.Errorf("own ns secret = %q, want workers-ai-tok", string(resp.GetOpaqueBytes()))
	}
	if ctrl.calls != 0 {
		t.Errorf("ateapi calls for own-namespace secret = %d, want 0", ctrl.calls)
	}

	// 2. Cross-atespace secret in parent's namespace succeeds via verified parent_actor.
	resp, err = srv.FetchSecret(ctx, &credprovider.FetchSecretRequest{
		Uri:           "ate-secret://k8s.io/default/factory-r-homelab/hindsight-recall/token",
		ActorSpiffeId: "spiffe://substrate-actor.local/actor/code-runner/child-a",
	})
	if err != nil {
		t.Fatalf("FetchSecret(parent ns): %v", err)
	}
	if string(resp.GetOpaqueBytes()) != "hindsight-tok" {
		t.Errorf("parent ns secret = %q, want hindsight-tok", string(resp.GetOpaqueBytes()))
	}

	// 3. Label selector on parent's grant is still enforced!
	if _, err := srv.FetchSecret(ctx, &credprovider.FetchSecretRequest{
		Uri:           "ate-secret://k8s.io/default/factory-r-homelab/unlabeled-secret/token",
		ActorSpiffeId: "spiffe://substrate-actor.local/actor/code-runner/child-a",
	}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("FetchSecret(unlabeled parent ns secret) = %v, want PermissionDenied", status.Code(err))
	}

	// 4. Secret in a third namespace that parent does not own is DENIED.
	if _, err := srv.FetchSecret(ctx, &credprovider.FetchSecretRequest{
		Uri:           "ate-secret://k8s.io/default/factory-other/other-secret/token",
		ActorSpiffeId: "spiffe://substrate-actor.local/actor/code-runner/child-a",
	}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("FetchSecret(other ns) = %v, want PermissionDenied", status.Code(err))
	}

	// 5. Stale parent UID is DENIED.
	if _, err := srv.FetchSecret(ctx, &credprovider.FetchSecretRequest{
		Uri:           "ate-secret://k8s.io/default/factory-r-homelab/hindsight-recall/token",
		ActorSpiffeId: "spiffe://substrate-actor.local/actor/code-runner/child-stale-parent",
	}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("FetchSecret(stale parent UID) = %v, want PermissionDenied", status.Code(err))
	}

	// 6. Non-fork actor in code-runner is DENIED.
	if _, err := srv.FetchSecret(ctx, &credprovider.FetchSecretRequest{
		Uri:           "ate-secret://k8s.io/default/factory-r-homelab/hindsight-recall/token",
		ActorSpiffeId: "spiffe://substrate-actor.local/actor/code-runner/plain-actor",
	}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("FetchSecret(plain actor) = %v, want PermissionDenied", status.Code(err))
	}

	// 7. Deleting parent revokes child's cross-atespace secret access.
	ctrl.actors["factory-r-homelab/parent-a"].Metadata.DeleteTime = timestamppb.Now()
	if _, err := srv.FetchSecret(ctx, &credprovider.FetchSecretRequest{
		Uri:           "ate-secret://k8s.io/default/factory-r-homelab/hindsight-recall/token",
		ActorSpiffeId: "spiffe://substrate-actor.local/actor/code-runner/child-a",
	}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("FetchSecret(deleting parent) = %v, want PermissionDenied", status.Code(err))
	}
}
