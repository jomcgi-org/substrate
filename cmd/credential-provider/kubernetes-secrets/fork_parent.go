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
	"crypto/tls"
	"fmt"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/credbundle"
	"go.ate.dev/substrate/internal/resources"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// ForkParentResolver resolves the verified parent actor's atespace for a
// forked child actor. Returning ok=false means the actor is not an active fork
// child with a verified active parent.
type ForkParentResolver interface {
	ResolveForkParentAtespace(ctx context.Context, child resources.ActorRef) (parentAtespace string, ok bool, err error)
}

type ateapiForkParentResolver struct {
	client ateapi.ControlClient
}

func newATEAPIForkParentResolver(client ateapi.ControlClient) *ateapiForkParentResolver {
	return &ateapiForkParentResolver{client: client}
}

func (r *ateapiForkParentResolver) ResolveForkParentAtespace(ctx context.Context, child resources.ActorRef) (string, bool, error) {
	childActor, err := r.client.GetActor(ctx, &ateapi.GetActorRequest{
		Actor: &ateapi.ObjectRef{
			Atespace: child.Atespace,
			Name:     child.Name,
		},
	})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return "", false, nil
		}
		return "", false, fmt.Errorf("getting child actor %s: %w", child, err)
	}
	if !isLiveActor(childActor) {
		return "", false, nil
	}
	fork := childActor.GetStatus().GetFork()
	if fork.GetRole() != ateapi.ForkRole_FORK_ROLE_FORK || fork.GetParentActor() == nil || fork.GetParentActorUid() == "" {
		return "", false, nil
	}

	parentRef := fork.GetParentActor()
	parentActor, err := r.client.GetActor(ctx, &ateapi.GetActorRequest{Actor: parentRef})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return "", false, nil
		}
		return "", false, fmt.Errorf("getting parent actor %s/%s: %w", parentRef.GetAtespace(), parentRef.GetName(), err)
	}
	if !isLiveActor(parentActor) || parentActor.GetMetadata().GetUid() != fork.GetParentActorUid() {
		return "", false, nil
	}
	return parentActor.GetMetadata().GetAtespace(), true, nil
}

func isLiveActor(actor *ateapi.Actor) bool {
	if actor == nil {
		return false
	}
	if actor.GetMetadata().GetDeleteTime() != nil {
		return false
	}
	return actor.GetStatus().GetState() != ateapi.ActorState_ACTOR_STATE_DELETING
}

func dialATEAPIForForkParents(address, caFile, clientCredBundle string) (*grpc.ClientConn, error) {
	if caFile == "" {
		return nil, fmt.Errorf("--ateapi-ca-file is required when --ateapi-address is set")
	}
	if clientCredBundle == "" {
		return nil, fmt.Errorf("--ateapi-client-cred-bundle (or --server-cred-bundle) is required when --ateapi-address is set")
	}
	loadCA := credbundle.PoolLoader(caFile)
	rootCAs, err := loadCA()
	if err != nil {
		return nil, fmt.Errorf("loading --ateapi-ca-file: %w", err)
	}
	clientCert := credbundle.Loader(clientCredBundle)
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    rootCAs,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return clientCert(nil)
		},
	}
	return grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
}
