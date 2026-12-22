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
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.ate.dev/substrate/cmd/atelet/internal/ateletpath"
)

func TestSeedGCSweepOnce(t *testing.T) {
	useTempNodeDirs(t)
	sockDir := t.TempDir()
	origSocketPath := workerSocketPath
	workerSocketPath = func(podUID string) string {
		return filepath.Join(sockDir, podUID+".sock")
	}
	t.Cleanup(func() { workerSocketPath = origSocketPath })

	livePodUID := "11111111-1111-1111-1111-111111111111"
	deadPodUID := "22222222-2222-2222-2222-222222222222"
	if err := os.WriteFile(workerSocketPath(livePodUID), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	oldTime := now.Add(-10 * time.Minute)
	freshTime := now.Add(-30 * time.Second)

	makeSeed := func(actorUID, content string, mtime time.Time) {
		t.Helper()
		rootfsDir := ateletpath.SeedRootfsDir(actorUID)
		if err := os.MkdirAll(rootfsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rootfsDir, rootfsImageName), []byte("erofs"), 0o600); err != nil {
			t.Fatal(err)
		}
		seedFile := ateletpath.SeedRecordFile(actorUID)
		if err := os.WriteFile(seedFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(seedFile, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}

	const (
		liveSeedUID    = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		orphanSeedUID  = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
		freshSeedUID   = "cccccccc-cccc-cccc-cccc-cccccccccccc"
		corruptSeedUID = "dddddddd-dddd-dddd-dddd-dddddddddddd"
		normalActorUID = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
	)

	makeSeed(liveSeedUID, `{"workerPodUid":"`+livePodUID+`"}`, oldTime)
	makeSeed(orphanSeedUID, `{"workerPodUid":"`+deadPodUID+`"}`, oldTime)
	makeSeed(freshSeedUID, `{"workerPodUid":"`+deadPodUID+`"}`, freshTime)
	makeSeed(corruptSeedUID, "", oldTime)

	// Non-seed actor directory (no seed.json) must never be touched.
	normalDir := ateletpath.ActorPath(normalActorUID)
	if err := os.MkdirAll(normalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(normalDir, "sandbox-assets.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	gc := newSeedGC(&Atelet{}, 5*time.Minute, 2*time.Minute)
	gc.now = func() time.Time { return now }

	removed, err := gc.sweepOnce(t.Context())
	if err != nil {
		t.Fatalf("sweepOnce() error = %v", err)
	}
	if removed != 2 {
		t.Errorf("sweepOnce() removed = %d, want 2 (orphan + corrupt)", removed)
	}

	for _, gone := range []string{orphanSeedUID, corruptSeedUID} {
		if _, err := os.Stat(ateletpath.ActorPath(gone)); !os.IsNotExist(err) {
			t.Errorf("seed %s should have been removed, stat err = %v", gone, err)
		}
	}
	for _, kept := range []string{liveSeedUID, freshSeedUID, normalActorUID} {
		if _, err := os.Stat(ateletpath.ActorPath(kept)); err != nil {
			t.Errorf("actor %s should stay, stat err = %v", kept, err)
		}
	}
}
