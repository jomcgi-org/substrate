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

// Package actorip holds the addresses of an actor's network link that atelet
// and the workers must agree on: atelet writes them into the read-only root
// filesystem of a seed, and the worker gives them to the sandbox.
package actorip

const (
	// Gateway is the worker's end of the link, where the actor's DNS is served.
	Gateway = "169.254.17.1"
	// Actor is the sandbox's end of the link.
	Actor = "169.254.17.2"
)

// Hosts maps localhost to loopback and hostname to ip, the way a container
// runtime fills in /etc/hosts.
func Hosts(hostname, ip string) []byte {
	return []byte("# Agent Substrate-managed hosts file.\n" +
		"127.0.0.1\tlocalhost\n" +
		"::1\tlocalhost ip6-localhost ip6-loopback\n" +
		ip + "\t" + hostname + "\n")
}
