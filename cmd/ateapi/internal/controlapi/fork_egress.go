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
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/ateapi/internal/store"
	"go.ate.dev/substrate/internal/actoridjwt"
	"go.ate.dev/substrate/internal/apierror"
	"go.ate.dev/substrate/internal/egresspolicy"
	"go.ate.dev/substrate/internal/resources"
	"google.golang.org/protobuf/proto"
)

const (
	// DefaultForkParentJWTAudience is the default aud claim accepted on
	// CreateActorRequest.parent_actor_jwt.
	DefaultForkParentJWTAudience = "substrate-fork-parent"

	// DefaultForkWorkersAIHost is the default HTTPS hostname for the optional
	// synthesized Workers AI egress rule on forked children with a verified
	// parent_actor.
	DefaultForkWorkersAIHost = "api.cloudflare.com"
)

// ForkAllowedHost is one entry of --fork-allowed-mcp-hosts: an exact normalized
// DNS hostname, optionally pinned to a single TCP port (Port == 0 allows any
// port authorized by the parent rule).
type ForkAllowedHost struct {
	Hostname string
	Port     uint16
}

// ParseForkAllowedMCPHosts parses raw "host" or "host:port" entries into
// normalized ForkAllowedHost values. A short Kubernetes Service hostname
// ending in ".svc" (e.g. "factory-observe.factory-discord.svc:8080") expands
// to match both "<name>.<ns>.svc" and "<name>.<ns>.svc.cluster.local" with the
// same port constraint.
func ParseForkAllowedMCPHosts(raw []string) ([]ForkAllowedHost, error) {
	var out []ForkAllowedHost
	seen := make(map[ForkAllowedHost]bool, len(raw))
	add := func(item ForkAllowedHost) {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	for _, entry := range raw {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		hostStr := entry
		var port uint16
		if h, p, err := net.SplitHostPort(entry); err == nil {
			n, err := strconv.ParseUint(p, 10, 16)
			if err != nil || n == 0 {
				return nil, fmt.Errorf("invalid fork allowed MCP host %q: port must be in 1..65535", entry)
			}
			hostStr = h
			port = uint16(n)
		}
		norm, ok := egresspolicy.NormalizeHostname(hostStr)
		if !ok {
			return nil, fmt.Errorf("invalid fork allowed MCP host %q: must be an exact DNS hostname or host:port", entry)
		}
		add(ForkAllowedHost{Hostname: norm, Port: port})
		if strings.HasSuffix(norm, ".svc") && strings.Count(norm, ".") >= 2 {
			add(ForkAllowedHost{Hostname: norm + ".cluster.local", Port: port})
		}
	}
	return out, nil
}

// ForkEgressConfig configures parent-inherited MCP egress synthesis and parent
// JWT verification for forked actors created with parent_actor.
type ForkEgressConfig struct {
	// ParentJWTAudiences lists accepted aud claims for CreateActorRequest.parent_actor_jwt.
	ParentJWTAudiences []string
	// AllowedMCPHosts restricts which destinations a forked child may inherit
	// from its parent's EgressPolicy. Any parent rule not matching this list is
	// dropped.
	AllowedMCPHosts []ForkAllowedHost
	// WorkersAIHost is the HTTPS host for the optional Workers AI rule
	// (defaults to DefaultForkWorkersAIHost when WorkersAISecretURI is set).
	WorkersAIHost string
	// WorkersAISecretURI, when non-empty, appends an HTTPS port 443 rule with
	// `Authorization: Bearer <secret>` for WorkersAIHost. The placeholder
	// `{atespace}` is replaced with the child actor's atespace.
	WorkersAISecretURI string
}

// DefaultForkEgressConfig returns the default ForkEgressConfig.
func DefaultForkEgressConfig() ForkEgressConfig {
	return ForkEgressConfig{
		ParentJWTAudiences: []string{DefaultForkParentJWTAudience},
		WorkersAIHost:      DefaultForkWorkersAIHost,
	}
}

// IsZero reports whether no field of cfg is set.
func (cfg ForkEgressConfig) IsZero() bool {
	return cfg.ParentJWTAudiences == nil && cfg.AllowedMCPHosts == nil &&
		cfg.WorkersAIHost == "" && cfg.WorkersAISecretURI == ""
}

// ValidateForkEgressConfig validates cfg for startup checks.
func ValidateForkEgressConfig(cfg ForkEgressConfig) error {
	if cfg.WorkersAISecretURI != "" {
		host := cfg.WorkersAIHost
		if host == "" {
			host = DefaultForkWorkersAIHost
		}
		if _, ok := egresspolicy.NormalizeHostname(host); !ok {
			return fmt.Errorf("invalid fork Workers AI host %q: must be a valid DNS hostname", host)
		}
		resolved := strings.ReplaceAll(cfg.WorkersAISecretURI, "{atespace}", "example")
		if !strings.HasPrefix(resolved, "ate-secret://") || strings.ContainsAny(resolved, " \t\r\n") {
			return fmt.Errorf("invalid fork Workers AI secret URI %q: must be an ate-secret:// URI", cfg.WorkersAISecretURI)
		}
	}
	return nil
}

func isActiveActor(actor *ateapi.Actor) bool {
	if actor == nil {
		return false
	}
	if actor.GetMetadata().GetDeleteTime() != nil {
		return false
	}
	return actor.GetStatus().GetState() != ateapi.ActorState_ACTOR_STATE_DELETING
}

func (s *ServiceImpl) nowTime() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// verifyForkParent validates that a CreateActor request with parent_actor and
// parent_actor_jwt targets a FORK_EGRESS_GATEWAY template, carries a valid
// KindActor JWT issued by this control plane for an accepted audience, and
// matches an existing non-deleting parent actor with the exact UID from the
// token. Never logs or returns the raw JWT string.
func (s *ServiceImpl) verifyForkParent(ctx context.Context, tmpl *ateapi.ActorTemplate, parentRef *ateapi.ObjectRef, parentJWT string) (*ateapi.Actor, error) {
	if tmpl.GetForkConfig() == nil {
		return nil, apierror.InvalidArgument("parent_actor is only supported for ActorTemplates with fork_config")
	}
	if tmpl.GetForkConfig().GetEgress() != ateapi.ForkEgress_FORK_EGRESS_GATEWAY {
		return nil, apierror.InvalidArgument("parent_actor requires fork_config.egress to be FORK_EGRESS_GATEWAY")
	}
	if s.actorIDJWTPool == nil || s.actorJWTIssuer == "" {
		return nil, apierror.FailedPrecondition("actor JWT verification is not configured on this server")
	}
	if len(s.forkEgressConfig.ParentJWTAudiences) == 0 {
		return nil, apierror.FailedPrecondition("no fork parent JWT audiences are configured")
	}

	claims, err := s.actorIDJWTPool.VerifyJWT(parentJWT, s.nowTime())
	if err != nil {
		return nil, apierror.PermissionDenied("invalid parent_actor_jwt: %v", err)
	}
	if claims.Kind != actoridjwt.KindActor {
		return nil, apierror.PermissionDenied("parent_actor_jwt must be an actor token")
	}
	// A certificate-bound token proves nothing without the certificate, and
	// this request does not carry one.
	if len(claims.ClientCertificateSHA256) != 0 {
		return nil, apierror.PermissionDenied("parent_actor_jwt must not be bound to a client certificate")
	}
	if claims.Issuer != s.actorJWTIssuer {
		return nil, apierror.PermissionDenied("parent_actor_jwt has untrusted issuer")
	}
	if !hasAudienceOverlap(claims.Audiences, s.forkEgressConfig.ParentJWTAudiences) {
		return nil, apierror.PermissionDenied("parent_actor_jwt does not carry an accepted audience")
	}

	wantSub := fmt.Sprintf("%s/%s/%s", actoridjwt.KindActor.SubjectPrefix(), parentRef.GetAtespace(), parentRef.GetName())
	if claims.Subject != wantSub ||
		claims.Substrate.Atespace != parentRef.GetAtespace() ||
		claims.Substrate.ActorName != parentRef.GetName() ||
		claims.Substrate.ActorUID == "" {
		return nil, apierror.PermissionDenied("parent_actor_jwt does not match parent_actor %s/%s", parentRef.GetAtespace(), parentRef.GetName())
	}

	parentActor, err := s.store.GetActor(ctx, resources.ActorRefFromObjectRef(parentRef))
	if errors.Is(err, store.ErrNotFound) {
		return nil, apierror.PermissionDenied("parent actor %s/%s does not exist", parentRef.GetAtespace(), parentRef.GetName())
	}
	if err != nil {
		return nil, fmt.Errorf("while looking up parent actor: %w", err)
	}
	if !isActiveActor(parentActor) {
		return nil, apierror.PermissionDenied("parent actor %s/%s is being deleted", parentRef.GetAtespace(), parentRef.GetName())
	}
	if parentActor.GetMetadata().GetUid() != claims.Substrate.ActorUID {
		return nil, apierror.PermissionDenied("parent_actor_jwt UID does not match current parent actor %s/%s", parentRef.GetAtespace(), parentRef.GetName())
	}
	if isSeedActor(parentActor) {
		return nil, apierror.InvalidArgument("parent_actor cannot be a seed actor")
	}
	return parentActor, nil
}

func hasAudienceOverlap(tokenAuds, allowedAuds []string) bool {
	for _, aud := range tokenAuds {
		if slices.Contains(allowedAuds, aud) {
			return true
		}
	}
	return false
}

// resolveLiveForkParent verifies that both child and its recorded parent_actor
// still exist, are not deleting, and that the parent's UID matches the UID
// recorded on the child at creation time.
func (s *ServiceImpl) resolveLiveForkParent(ctx context.Context, child *ateapi.Actor) (*ateapi.Actor, error) {
	if !isActiveActor(child) {
		return nil, apierror.NotFound("Actor %s/%s not found", child.GetMetadata().GetAtespace(), child.GetMetadata().GetName())
	}
	fork := child.GetStatus().GetFork()
	parentRef := fork.GetParentActor()
	if parentRef == nil || fork.GetParentActorUid() == "" {
		return nil, apierror.NotFound("Actor %s/%s has no verified parent actor", child.GetMetadata().GetAtespace(), child.GetMetadata().GetName())
	}
	parent, err := s.store.GetActor(ctx, resources.ActorRefFromObjectRef(parentRef))
	if errors.Is(err, store.ErrNotFound) {
		return nil, apierror.NotFound("parent Actor %s/%s not found", parentRef.GetAtespace(), parentRef.GetName())
	}
	if err != nil {
		return nil, fmt.Errorf("while getting parent actor: %w", err)
	}
	if !isActiveActor(parent) || parent.GetMetadata().GetUid() != fork.GetParentActorUid() {
		return nil, apierror.NotFound("parent Actor %s/%s is no longer active", parentRef.GetAtespace(), parentRef.GetName())
	}
	return parent, nil
}

// SynthesizeForkChildEgressPolicy verifies child and its parent are still live
// and builds the child's filtered EgressPolicy from the parent's EgressPolicy
// plus any configured Workers AI route.
func (s *ServiceImpl) SynthesizeForkChildEgressPolicy(ctx context.Context, child *ateapi.Actor) (*ateapi.EgressPolicy, *ateapi.Actor, error) {
	parent, err := s.resolveLiveForkParent(ctx, child)
	if err != nil {
		return nil, nil, err
	}
	parentPolicy, err := s.store.GetEgressPolicy(ctx, resources.ActorRefFromActor(parent))
	if errors.Is(err, store.ErrNotFound) {
		parentPolicy = nil
	} else if err != nil {
		return nil, nil, fmt.Errorf("while getting parent actor egress policy: %w", err)
	}
	return filterParentEgressPolicy(child, parentPolicy, s.forkEgressConfig), parent, nil
}

// filterParentEgressPolicy produces a new EgressPolicy for child containing:
//  1. Only rules from parentPolicy whose destination matches cfg.AllowedMCPHosts
//     (exact host or host:port, never widening a wildcard or passing non-MCP
//     hosts through).
//  2. An optional Workers AI HTTPS rule when cfg.WorkersAISecretURI is set.
func filterParentEgressPolicy(child *ateapi.Actor, parentPolicy *ateapi.EgressPolicy, cfg ForkEgressConfig) *ateapi.EgressPolicy {
	var rules []*ateapi.EgressRule
	if parentPolicy != nil && len(cfg.AllowedMCPHosts) > 0 {
		for _, rule := range parentPolicy.GetRules() {
			rules = append(rules, filterEgressRule(rule, cfg.AllowedMCPHosts)...)
		}
	}
	if cfg.WorkersAISecretURI != "" {
		host := cfg.WorkersAIHost
		if host == "" {
			host = DefaultForkWorkersAIHost
		}
		if norm, ok := egresspolicy.NormalizeHostname(host); ok {
			secretURI := strings.ReplaceAll(cfg.WorkersAISecretURI, "{atespace}", child.GetMetadata().GetAtespace())
			rules = append(rules, &ateapi.EgressRule{
				Https: &ateapi.HttpsRule{
					Hostnames: []string{norm},
					Ports:     &ateapi.Ports{Numbers: []int32{443}},
					Effects: &ateapi.HttpRuleEffects{
						ReplaceHeaders: []*ateapi.CredentialHeader{{
							Header:        "Authorization",
							Prefix:        "Bearer ",
							CredentialUri: secretURI,
						}},
					},
				},
			})
		}
	}

	md := &ateapi.ResourceMetadata{
		Atespace: child.GetMetadata().GetAtespace(),
		Name:     resources.SingletonName,
		Uid:      child.GetMetadata().GetUid(),
		Version:  1,
	}
	if parentPolicy != nil && parentPolicy.GetMetadata() != nil {
		md.Uid = parentPolicy.GetMetadata().GetUid()
		md.Version = parentPolicy.GetMetadata().GetVersion()
		md.CreateTime = proto.CloneOf(parentPolicy.GetMetadata().GetCreateTime())
		md.UpdateTime = proto.CloneOf(parentPolicy.GetMetadata().GetUpdateTime())
	} else if child.GetMetadata() != nil {
		md.CreateTime = proto.CloneOf(child.GetMetadata().GetCreateTime())
		md.UpdateTime = proto.CloneOf(child.GetMetadata().GetUpdateTime())
	}

	return &ateapi.EgressPolicy{
		Metadata: md,
		Rules:    rules,
	}
}

func filterEgressRule(rule *ateapi.EgressRule, allowed []ForkAllowedHost) []*ateapi.EgressRule {
	switch {
	case rule.GetHttp() != nil:
		h := rule.GetHttp()
		matches := matchRuleHosts(h.GetHostnames(), h.GetPorts(), 80, allowed)
		out := make([]*ateapi.EgressRule, 0, len(matches))
		for _, m := range matches {
			out = append(out, &ateapi.EgressRule{
				Http: &ateapi.HttpRule{
					Hostnames: []string{m.hostname},
					Ports:     m.ports,
					Effects:   proto.CloneOf(h.GetEffects()),
				},
			})
		}
		return out
	case rule.GetHttps() != nil:
		h := rule.GetHttps()
		matches := matchRuleHosts(h.GetHostnames(), h.GetPorts(), 443, allowed)
		out := make([]*ateapi.EgressRule, 0, len(matches))
		for _, m := range matches {
			out = append(out, &ateapi.EgressRule{
				Https: &ateapi.HttpsRule{
					Hostnames:  []string{m.hostname},
					Ports:      m.ports,
					Effects:    proto.CloneOf(h.GetEffects()),
					TlsEffects: proto.CloneOf(h.GetTlsEffects()),
				},
			})
		}
		return out
	case rule.GetTlsPassthrough() != nil:
		t := rule.GetTlsPassthrough()
		matches := matchRuleHosts(t.GetHostnames(), t.GetPorts(), 0, allowed)
		out := make([]*ateapi.EgressRule, 0, len(matches))
		for _, m := range matches {
			out = append(out, &ateapi.EgressRule{
				TlsPassthrough: &ateapi.TlsPassthroughRule{
					Hostnames: []string{m.hostname},
					Ports:     m.ports,
				},
			})
		}
		return out
	default:
		return nil
	}
}

type matchedRuleHost struct {
	hostname string
	ports    *ateapi.Ports
}

// matchRuleHosts intersects a rule's hostname patterns and ports with allowed.
// A bare "*" pattern in the parent policy never grants MCP hosts; exact host
// patterns and single-label "*.suffix" patterns match and are always narrowed
// to the exact allowlisted hostname.
func matchRuleHosts(rawPatterns []string, ports *ateapi.Ports, defaultPort int32, allowed []ForkAllowedHost) []matchedRuleHost {
	var patterns []egresspolicy.HostnamePattern
	for _, raw := range rawPatterns {
		if raw == "*" {
			continue
		}
		p, err := egresspolicy.ParseHostnamePattern(raw)
		if err != nil {
			continue
		}
		patterns = append(patterns, p)
	}
	if len(patterns) == 0 {
		return nil
	}

	var out []matchedRuleHost
	for _, entry := range allowed {
		matched := false
		for _, p := range patterns {
			if p.Matches(entry.Hostname) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if entry.Port > 0 {
			if !ruleAllowsPort(ports, defaultPort, int32(entry.Port)) {
				continue
			}
			out = append(out, matchedRuleHost{
				hostname: entry.Hostname,
				ports:    &ateapi.Ports{Numbers: []int32{int32(entry.Port)}},
			})
		} else {
			out = append(out, matchedRuleHost{
				hostname: entry.Hostname,
				ports:    proto.CloneOf(ports),
			})
		}
	}
	return out
}

func ruleAllowsPort(ports *ateapi.Ports, defaultPort, target int32) bool {
	if ports == nil {
		return defaultPort > 0 && target == defaultPort
	}
	if ports.GetAll() != nil {
		return true
	}
	return slices.Contains(ports.GetNumbers(), target)
}

// permittedActorJWTAudiences returns the set of all JWT audiences referenced by
// actor_jwt header replacements in policy. The subject token of a
// token_exchange replacement is not included, so a forked actor cannot exchange
// its parent's identity for a third-party token.
func permittedActorJWTAudiences(policy *ateapi.EgressPolicy) map[string]struct{} {
	allowed := map[string]struct{}{}
	for _, rule := range policy.GetRules() {
		var effects *ateapi.HttpRuleEffects
		switch {
		case rule.GetHttp() != nil:
			effects = rule.GetHttp().GetEffects()
		case rule.GetHttps() != nil:
			effects = rule.GetHttps().GetEffects()
		}
		for _, rh := range effects.GetReplaceHeaders() {
			for _, aud := range rh.GetActorJwt().GetAudiences() {
				allowed[aud] = struct{}{}
			}
		}
	}
	return allowed
}
