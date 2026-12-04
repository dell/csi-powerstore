/*
 *
 * Copyright © 2026 Dell Inc. or its subsidiaries. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package node

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	nodefs "github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	"github.com/dell/gofsutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/record"
)

const (
	nodeSeedConfig = `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-SEED"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    blockProtocol: "ISCSI"
`
	nodeAddedConfig = nodeSeedConfig + `  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-NEW"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    blockProtocol: "ISCSI"
`
)

func writeNodeConfig(t *testing.T, body string) string {
	t.Helper()
	p := t.TempDir() + "/arrays.yaml"
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

// serviceWithSeedArray returns a node service that is past Init (flag maps allocated) and has already
// loaded the seed configuration.
func serviceWithSeedArray(t *testing.T, realFS *nodefs.Fs) *Service {
	t.Helper()
	s := &Service{
		useNVME:      make(map[string]bool),
		useFC:        make(map[string]bool),
		nvmeTargets:  make(map[string][]string),
		iscsiTargets: make(map[string][]string),
	}
	require.NoError(t, s.Locker.UpdateArrays(writeNodeConfig(t, nodeSeedConfig), realFS, nil))
	require.Contains(t, s.Arrays(), "PS-SEED")
	return s
}

func failingInitiators() ([]string, []string, []string, error) {
	return nil, nil, nil, errors.New("cannot read the node initiators")
}

// ISSUE-012: when the node initiators cannot be read for arrays added by a reload, those arrays are
// withdrawn and the failure is reported, instead of returning success with arrays whose protocol
// state was never set.
func TestUpdateArrays_InitiatorFailure_WithdrawsNewArrays_Issue012(t *testing.T) {
	realFS := &nodefs.Fs{Util: &gofsutil.FS{}}
	s := serviceWithSeedArray(t, realFS)
	s.getInitiatorsFunc = failingInitiators

	err := s.UpdateArrays(writeNodeConfig(t, nodeAddedConfig), realFS)

	require.Error(t, err)
	require.ErrorIs(t, err, errNewArrayInitFailed)
	assert.Contains(t, err.Error(), "PS-NEW")
	assert.NotContains(t, s.Arrays(), "PS-NEW", "an array that could not be set up must not stay published")
	assert.Contains(t, s.Arrays(), "PS-SEED", "arrays that were already working are kept")
	_, flagged := s.useNVME["PS-NEW"]
	assert.False(t, flagged, "no protocol flags are set for the withdrawn array")
}

// ISSUE-012: the node reload reports that failure as a Warning event, and the next reload retries.
func TestZoneAwareReload_InitiatorFailure_EmitsEventAndRetries_Issue012(t *testing.T) {
	t.Setenv(identifiers.EnvPodName, "node-pod")
	t.Setenv(identifiers.EnvDriverNamespace, "powerstore")
	realFS := &nodefs.Fs{Util: &gofsutil.FS{}}
	s := serviceWithSeedArray(t, realFS)
	recorder := record.NewFakeRecorder(10)
	s.eventRecorder = recorder
	s.getInitiatorsFunc = failingInitiators
	cfg := writeNodeConfig(t, nodeAddedConfig)

	require.ErrorIs(t, s.ZoneAwareReload(cfg, realFS), errNewArrayInitFailed)
	select {
	case e := <-recorder.Events:
		assert.Contains(t, e, EventReasonNewArrayInitFailed)
	default:
		t.Fatal("expected a Warning event for the withdrawn array")
	}

	// The next reload sees the array as new again and retries (still failing here).
	require.ErrorIs(t, s.ZoneAwareReload(cfg, realFS), errNewArrayInitFailed)
	assert.NotContains(t, s.Arrays(), "PS-NEW")
}

// probeRecorder is a probeRunner that records how probes are started and stopped, without using the
// network or the package-level probe state that other tests share.
type probeRecorder struct {
	mu      sync.Mutex
	started map[string]int // array ID -> probes started
	stopped map[string]int // array ID -> probes that were cancelled
}

func newProbeRecorder() *probeRecorder {
	return &probeRecorder{started: map[string]int{}, stopped: map[string]int{}}
}

func (r *probeRecorder) run(ctx context.Context, arr *array.PowerStoreArray) {
	r.mu.Lock()
	r.started[arr.GlobalID]++
	r.mu.Unlock()
	<-ctx.Done()
	r.mu.Lock()
	r.stopped[arr.GlobalID]++
	r.mu.Unlock()
}

func (r *probeRecorder) counts(id string) (started, stopped int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.started[id], r.stopped[id]
}

func (r *probeRecorder) is(id string, started, stopped int) bool {
	s, p := r.counts(id)
	return s == started && p == stopped
}

// waitForProbes cancels the probe context and waits for the probe goroutines to return.
func waitForProbes(t *testing.T, cancel context.CancelFunc, probes ...*connectivityProbe) {
	t.Helper()
	cancel()
	for _, p := range probes {
		select {
		case <-p.done:
		case <-time.After(10 * time.Second):
			t.Error("a connectivity probe goroutine did not stop after its context was cancelled")
		}
	}
}

func probeArray(id string) *array.PowerStoreArray {
	return &array.PowerStoreArray{GlobalID: id}
}

func probeIDs(s *Service) []string {
	s.probesMu.Lock()
	defer s.probesMu.Unlock()
	ids := make([]string, 0, len(s.probes))
	for id := range s.probes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func probeFor(s *Service, id string) *connectivityProbe {
	s.probesMu.Lock()
	defer s.probesMu.Unlock()
	return s.probes[id]
}

// ISSUE-014: the connectivity probes follow hot-reloads. A new array gets a probe, a removed array's
// probe stops and its status is cleared, and a replaced array object gets a fresh probe, so podmon
// never reads status for arrays the node no longer uses.
func TestReconcileConnectivityProbes_FollowsReloads_Issue014(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rec := newProbeRecorder()
	s := &Service{probeRunner: rec.run}
	a1, b1 := probeArray("A"), probeArray("B")
	s.SetArrays(map[string]*array.PowerStoreArray{"A": a1, "B": b1})
	s.probesMu.Lock()
	s.probeCtx = ctx
	s.probesMu.Unlock()

	s.reconcileConnectivityProbes()
	probeA, probeB := probeFor(s, "A"), probeFor(s, "B")
	all := []*connectivityProbe{probeA, probeB}
	defer func() { waitForProbes(t, cancel, all...) }()
	assert.Equal(t, []string{"A", "B"}, probeIDs(s))
	require.Eventually(t, func() bool { return rec.is("A", 1, 0) && rec.is("B", 1, 0) }, 5*time.Second, 5*time.Millisecond)

	// The status of an array that is removed is cleared (when the shared status map exists).
	if probeStatus != nil {
		probeStatus.Store("B", identifiers.ArrayConnectivityStatus{})
	}

	// A reload adds C and removes B.
	c1 := probeArray("C")
	s.SetArrays(map[string]*array.PowerStoreArray{"A": a1, "C": c1})
	s.reconcileConnectivityProbes()
	probeC := probeFor(s, "C")
	all = append(all, probeC)
	assert.Equal(t, []string{"A", "C"}, probeIDs(s), "added arrays get a probe, removed ones lose it")
	assert.Same(t, probeA, probeFor(s, "A"), "an unchanged array keeps its running probe")
	require.Eventually(t, func() bool { return rec.is("B", 1, 1) && rec.is("C", 1, 0) }, 5*time.Second, 5*time.Millisecond,
		"the removed array's probe is cancelled and the new array's probe is running")
	assert.True(t, rec.is("A", 1, 0), "an unchanged array's probe is not restarted")
	if probeStatus != nil {
		_, stillThere := probeStatus.Load("B")
		assert.False(t, stillThere, "a removed array's status is cleared")
	}

	// A reload replaces A's object (for example new credentials): its probe restarts on the new object.
	a2 := probeArray("A")
	s.SetArrays(map[string]*array.PowerStoreArray{"A": a2, "C": c1})
	s.reconcileConnectivityProbes()
	newA := probeFor(s, "A")
	all = append(all, newA)
	assert.NotSame(t, probeA, newA)
	assert.Same(t, a2, newA.arr, "the probe uses the current array object, not the old one")
	assert.Same(t, probeC, probeFor(s, "C"), "an unchanged array keeps its running probe")
	require.Eventually(t, func() bool { return rec.is("A", 2, 1) }, 5*time.Second, 5*time.Millisecond,
		"the old probe is cancelled and a new one started")
}

// ISSUE-014: before the probes have been started (podmon off, or before Init) a reload does nothing.
func TestReconcileConnectivityProbes_NotStarted_IsNoop_Issue014(t *testing.T) {
	s := &Service{}
	s.SetArrays(map[string]*array.PowerStoreArray{"A": probeArray("A")})

	assert.NotPanics(t, s.reconcileConnectivityProbes)
	assert.Empty(t, probeIDs(s))
}

// ISSUE-014: the probes are reconciled by the node reload, including when the reload reports a partial
// failure, because arrays may still have been added or withdrawn.
func TestZoneAwareReload_ReconcilesProbes_Issue014(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	realFS := &nodefs.Fs{Util: &gofsutil.FS{}}
	s := serviceWithSeedArray(t, realFS)
	s.probeRunner = newProbeRecorder().run
	s.probesMu.Lock()
	s.probeCtx = ctx
	s.probesMu.Unlock()
	s.getInitiatorsFunc = failingInitiators // the new array is withdrawn, the reload reports an error

	require.ErrorIs(t, s.ZoneAwareReload(writeNodeConfig(t, nodeAddedConfig), realFS), errNewArrayInitFailed)

	assert.Equal(t, []string{"PS-SEED"}, probeIDs(s), "probes match the arrays that are actually published")
	waitForProbes(t, cancel, probeFor(s, "PS-SEED"))
}
