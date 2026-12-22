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
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/spf13/pflag"

	"go.ate.dev/substrate/cmd/atelet/internal/actordirs"
	"go.ate.dev/substrate/cmd/atelet/internal/ateletpath"
	"go.ate.dev/substrate/internal/nodepath"
)

var (
	seedGCPeriod = pflag.Duration("seed-gc-period", 5*time.Minute, "How often to sweep orphaned seed actor directories whose worker pod is gone. 0 disables the periodic sweep (startup sweep still runs once).")
	seedGCMinAge = pflag.Duration("seed-gc-min-age", 2*time.Minute, "Seed records younger than this are never swept, protecting seeds currently starting on a worker.")
)

func validateSeedGCFlags() error {
	if *seedGCPeriod < 0 {
		return fmt.Errorf("--seed-gc-period %v must be >= 0", *seedGCPeriod)
	}
	if *seedGCMinAge < 0 {
		return fmt.Errorf("--seed-gc-min-age %v must be >= 0", *seedGCMinAge)
	}
	return nil
}

// seedGC sweeps /var/lib/ate/actors/<uid> directories belonging to fork seeds
// whose worker pod is no longer present on this node (missing worker socket)
// or whose seed.json is unreadable/corrupt. Removing orphaned seed directories
// drops their hard links to sandbox-asset-cache EROFS rootfs entries so
// filecache GC can reclaim disk space when workers restart or DropSeed is
// missed during control-plane outages.
type seedGC struct {
	atelet *Atelet
	period time.Duration
	minAge time.Duration
	now    func() time.Time
}

func newSeedGC(atelet *Atelet, period, minAge time.Duration) *seedGC {
	return &seedGC{
		atelet: atelet,
		period: period,
		minAge: minAge,
		now:    time.Now,
	}
}

func (g *seedGC) Run(ctx context.Context) {
	g.runPass(ctx)
	if g.period <= 0 {
		return
	}
	ticker := time.NewTicker(g.period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.runPass(ctx)
		}
	}
}

func (g *seedGC) runPass(ctx context.Context) {
	removed, err := g.sweepOnce(ctx)
	if err != nil {
		slog.WarnContext(ctx, "Orphan seed GC pass finished with errors",
			slog.Int("removed", removed), slog.Any("err", err))
		return
	}
	if removed > 0 {
		slog.InfoContext(ctx, "Orphan seed GC removed stale seed directories",
			slog.Int("removed", removed))
	}
}

func (g *seedGC) sweepOnce(ctx context.Context) (int, error) {
	entries, err := os.ReadDir(nodepath.ActorsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("while listing actors dir: %w", err)
	}
	var removed int
	var errs []error
	for _, entry := range entries {
		if ctx.Err() != nil {
			return removed, ctx.Err()
		}
		if !entry.IsDir() {
			continue
		}
		actorUID := entry.Name()
		orphan, err := g.isOrphanSeed(actorUID)
		if err != nil {
			errs = append(errs, fmt.Errorf("checking seed %s: %w", actorUID, err))
			continue
		}
		if !orphan {
			continue
		}
		unlock, err := g.atelet.lockActor(ctx, actorUID)
		if err != nil {
			return removed, err
		}
		ok, err := g.removeIfStillOrphan(actorUID)
		unlock()
		if err != nil {
			errs = append(errs, fmt.Errorf("removing orphan seed %s: %w", actorUID, err))
			continue
		}
		if ok {
			removed++
		}
	}
	return removed, errors.Join(errs...)
}

func (g *seedGC) removeIfStillOrphan(actorUID string) (bool, error) {
	orphan, err := g.isOrphanSeed(actorUID)
	if err != nil || !orphan {
		return false, err
	}
	if err := actordirs.RemoveActorDirs(actorUID); err != nil {
		return false, err
	}
	return true, nil
}

// isOrphanSeed reports whether actorUID holds a seed.json older than minAge
// whose owning worker pod no longer has a socket on this node (or whose
// seed.json cannot be parsed). Non-seed actor directories return false.
func (g *seedGC) isOrphanSeed(actorUID string) (bool, error) {
	seedFile := ateletpath.SeedRecordFile(actorUID)
	info, err := os.Stat(seedFile)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if g.now().Sub(info.ModTime()) < g.minAge {
		return false, nil
	}
	data, err := os.ReadFile(seedFile)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var rec seedRecord
	if err := json.Unmarshal(data, &rec); err != nil || rec.WorkerPodUID == "" {
		// Unparseable or incomplete seed.json (for example from ENOSPC) can
		// never be forked and is safe to reclaim once past minAge.
		return true, nil
	}
	_, err = os.Stat(workerSocketPath(rec.WorkerPodUID))
	if err == nil {
		return false, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	return false, err
}
