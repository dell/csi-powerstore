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

package controller

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	"github.com/dell/gopowerstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8score "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// scriptedQuerier answers capacity queries from a script, so a test can hold one query in flight
// while others complete. started receives the 1-based number of each query as it begins.
type scriptedQuerier struct {
	mu      sync.Mutex
	steps   []func(ctx context.Context) (int64, int64, error)
	calls   int
	started chan int
}

func newScriptedQuerier(steps ...func(ctx context.Context) (int64, int64, error)) *scriptedQuerier {
	return &scriptedQuerier{steps: steps, started: make(chan int, 16)}
}

func (q *scriptedQuerier) QueryCapacity(ctx context.Context, _ gopowerstore.Client) (int64, int64, error) {
	q.mu.Lock()
	idx := q.calls
	q.calls++
	q.mu.Unlock()
	if idx >= len(q.steps) {
		return 0, 0, errors.New("unexpected capacity query")
	}
	q.started <- idx + 1
	return q.steps[idx](ctx)
}

// arraysWithZoneChange returns a copy of arrays in which system id is in zone (or, when zone is
// empty and drop is set, not present at all), as a hot-reload would publish it.
func arraysWithZoneChange(arrays map[string]*array.PowerStoreArray, id, zone string, drop bool) map[string]*array.PowerStoreArray {
	out := make(map[string]*array.PowerStoreArray, len(arrays))
	for gid, arr := range arrays {
		if gid == id && drop {
			continue
		}
		cp := &array.PowerStoreArray{
			GlobalID: arr.GlobalID, Endpoint: arr.Endpoint, BlockProtocol: arr.BlockProtocol,
			Zone: arr.Zone, Client: arr.Client, IP: arr.IP,
		}
		if gid == id {
			cp.Zone = zone
		}
		out[gid] = cp
	}
	return out
}

// ISSUE-005: a slow, older refresh must not overwrite the result of a newer one.
func TestRefreshSystemCapacity_StaleResultDoesNotOverwriteNewer_Issue005(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, _ := setupZonePoolManager(t, arrays)
	releaseOld := make(chan struct{})
	zpm.SetQuerier(newScriptedQuerier(
		func(context.Context) (int64, int64, error) { <-releaseOld; return 0, 0, errors.New("late failure") },
		func(context.Context) (int64, int64, error) { return 1000, 400, nil },
	))
	q := zpm.querier.(*scriptedQuerier)
	var notified atomic.Int32
	zpm.SetSystemUnavailableNotifier(func(string, string, string) { notified.Add(1) })

	done := make(chan struct{})
	go func() {
		defer close(done)
		zpm.RefreshSystemCapacity(context.Background(), "PS-001")
	}()
	require.Equal(t, 1, <-q.started, "the older query is in flight")

	zpm.RefreshSystemCapacity(context.Background(), "PS-001") // newer refresh completes and is applied
	require.Equal(t, 2, <-q.started)

	close(releaseOld)
	<-done

	assert.True(t, zpm.IsSystemReachable("PS-001"), "a stale failure must not mark a healthy system unavailable")
	c := zpm.GetCapacity("PS-001")
	require.NotNil(t, c)
	assert.Equal(t, int64(400), c.PhysicalUsed, "the newer result stays in the cache")
	assert.Zero(t, notified.Load(), "a discarded stale failure must not raise the unavailable event")
}

// A newer result is still applied when an older one finishes first, and later refreshes keep working.
func TestRefreshSystemCapacity_NewerResultAppliedAfterOlder_Issue005(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, _ := setupZonePoolManager(t, arrays)
	zpm.SetQuerier(newScriptedQuerier(
		func(context.Context) (int64, int64, error) { return 1000, 100, nil },
		func(context.Context) (int64, int64, error) { return 0, 0, errors.New("down") },
		func(context.Context) (int64, int64, error) { return 1000, 300, nil },
	))

	zpm.RefreshSystemCapacity(context.Background(), "PS-001")
	assert.True(t, zpm.IsSystemReachable("PS-001"))
	zpm.RefreshSystemCapacity(context.Background(), "PS-001")
	assert.False(t, zpm.IsSystemReachable("PS-001"), "a newer failure is applied")
	zpm.RefreshSystemCapacity(context.Background(), "PS-001")
	assert.True(t, zpm.IsSystemReachable("PS-001"), "a newer success clears it")
	assert.Equal(t, int64(300), zpm.GetCapacity("PS-001").PhysicalUsed)
}

// ISSUE-006: a refresh in flight when a hot-reload moves the system reports the zone the system is
// in now, not the zone of the array object captured before the query.
func TestRefreshSystemCapacity_ReportsCurrentZone_Issue006(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, _ := setupZonePoolManager(t, arrays)
	release := make(chan struct{})
	q := newScriptedQuerier(func(context.Context) (int64, int64, error) { <-release; return 0, 0, errors.New("down") })
	zpm.SetQuerier(q)
	var gotZone atomic.Value
	zpm.SetSystemUnavailableNotifier(func(zone, _, _ string) { gotZone.Store(zone) })

	done := make(chan struct{})
	go func() {
		defer close(done)
		zpm.RefreshSystemCapacity(context.Background(), "PS-001")
	}()
	<-q.started

	zpm.BuildPools(arraysWithZoneChange(arrays, "PS-001", "us-east-1c", false))
	close(release)
	<-done

	assert.Equal(t, "us-east-1c", gotZone.Load(), "the event must name the system's current zone")
}

// ISSUE-006: a refresh in flight when the system leaves every zone pool is dropped, so no gauge or
// cache entry is created for a system that is no longer pooled.
func TestRefreshSystemCapacity_SystemLeftPoolDuringQuery_ResultDropped_Issue006(t *testing.T) {
	for name, result := range map[string]func(context.Context) (int64, int64, error){
		"success": func(context.Context) (int64, int64, error) { return 1000, 400, nil },
		"failure": func(context.Context) (int64, int64, error) { return 0, 0, errors.New("down") },
	} {
		t.Run(name, func(t *testing.T) {
			arrays, _ := makeTestArrays()
			zpm, _ := setupZonePoolManager(t, arrays)
			release := make(chan struct{})
			q := newScriptedQuerier(func(ctx context.Context) (int64, int64, error) { <-release; return result(ctx) })
			zpm.SetQuerier(q)
			var notified atomic.Int32
			zpm.SetSystemUnavailableNotifier(func(string, string, string) { notified.Add(1) })

			done := make(chan struct{})
			go func() {
				defer close(done)
				zpm.RefreshSystemCapacity(context.Background(), "PS-001")
			}()
			<-q.started

			zpm.BuildPools(arraysWithZoneChange(arrays, "PS-001", "", true))
			close(release)
			<-done

			assert.Nil(t, zpm.GetCapacity("PS-001"), "no capacity entry for a system that left its pool")
			assert.Zero(t, notified.Load())
		})
	}
}

// ISSUE-008: Stop abandons a capacity query still in flight, waits for the refresh to finish, and
// does not report the abandoned query as an outage. Refreshes after Stop do nothing.
func TestZonePoolManager_StopAbandonsAndWaitsForInFlightRefresh_Issue008(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, _ := setupZonePoolManager(t, arrays)
	q := newScriptedQuerier(func(ctx context.Context) (int64, int64, error) {
		<-ctx.Done() // like a real client, give up when the context is cancelled
		return 0, 0, ctx.Err()
	})
	zpm.SetQuerier(q)
	var notified atomic.Int32
	zpm.SetSystemUnavailableNotifier(func(string, string, string) { notified.Add(1) })

	refreshDone := make(chan struct{})
	go func() {
		defer close(refreshDone)
		zpm.RefreshSystemCapacity(context.Background(), "PS-001")
	}()
	<-q.started

	stopped := make(chan struct{})
	go func() {
		zpm.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return: it must abandon the query in flight")
	}
	select {
	case <-refreshDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the in-flight refresh did not finish after Stop")
	}

	assert.True(t, zpm.IsSystemReachable("PS-001"), "an abandoned query is not an outage")
	assert.Zero(t, notified.Load())

	zpm.RefreshSystemCapacity(context.Background(), "PS-002") // would hit "unexpected capacity query" if it ran
	assert.Equal(t, 1, q.calls, "no query may start after Stop")
}

// ISSUE-008: Start runs the background loop at most once, and not at all after Stop.
func TestZonePoolManager_StartIsIdempotent_Issue008(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)
	querier.Set("PS-001", 1000, 400, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	zpm.Start(ctx)
	assert.Equal(t, 1, querier.GetCallCount("PS-001"), "Start runs the initial refresh")
	zpm.Start(ctx)
	assert.Equal(t, 1, querier.GetCallCount("PS-001"), "a second Start must not refresh or start another loop")

	zpm.Stop()
	zpm.Start(ctx)
	assert.Equal(t, 1, querier.GetCallCount("PS-001"), "Start after Stop does nothing")
}

func testPV(name, handle string) k8score.PersistentVolume {
	return k8score.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: k8score.PersistentVolumeSpec{PersistentVolumeSource: k8score.PersistentVolumeSource{
			CSI: &k8score.CSIPersistentVolumeSource{VolumeHandle: handle},
		}},
	}
}

// ISSUE-007: the PV listing follows pagination so volumes on later pages are found.
func TestListPVsForSystem_FollowsPagination_Issue007(t *testing.T) {
	cs := fake.NewSimpleClientset()
	var calls int
	cs.PrependReactor("list", "persistentvolumes", func(k8stesting.Action) (bool, runtime.Object, error) {
		calls++
		if calls == 1 {
			return true, &k8score.PersistentVolumeList{
				Items:    []k8score.PersistentVolume{testPV("pv-1", "vol-1/PS-001/scsi"), testPV("pv-2", "vol-2/PS-OTHER/scsi")},
				ListMeta: metav1.ListMeta{Continue: "page-2"},
			}, nil
		}
		return true, &k8score.PersistentVolumeList{Items: []k8score.PersistentVolume{testPV("pv-3", "vol-3/PS-001/nfs")}}, nil
	})

	assert.Equal(t, []string{"pv-1", "pv-3"}, listPVsForSystem(cs, "PS-001"))
	assert.Equal(t, 2, calls, "every page must be requested")
}

// ISSUE-007: a failure on any page gives no partial answer.
func TestListPVsForSystem_PageFailure_ReturnsNil_Issue007(t *testing.T) {
	cs := fake.NewSimpleClientset()
	var calls int
	cs.PrependReactor("list", "persistentvolumes", func(k8stesting.Action) (bool, runtime.Object, error) {
		calls++
		if calls == 1 {
			return true, &k8score.PersistentVolumeList{
				Items:    []k8score.PersistentVolume{testPV("pv-1", "vol-1/PS-001/scsi")},
				ListMeta: metav1.ListMeta{Continue: "page-2"},
			}, nil
		}
		return true, nil, errors.New("apiserver timeout")
	})

	assert.Nil(t, listPVsForSystem(cs, "PS-001"))
	assert.Equal(t, 2, calls)
}

// ISSUE-009: the one-time zone activation event is emitted exactly once even when the init and
// reload paths call it at the same time (run with -race).
func TestEmitZoneActivationEventIfNeeded_EmitsOnceUnderConcurrency_Issue009(t *testing.T) {
	t.Setenv(identifiers.EnvPodName, "controller-pod")
	t.Setenv(identifiers.EnvDriverNamespace, "powerstore")
	svc, events := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc.emitZoneActivationEventIfNeeded()
		}()
	}
	wg.Wait()

	got := drainEvents(events)
	require.Len(t, got, 1)
	assert.Contains(t, got[0], EventReasonZoneActivated)
}

// blockingPVCClient returns a clientset whose PVC lookups wait for release, and the count of lookups.
func blockingPVCClient(release <-chan struct{}) (*fake.Clientset, *atomic.Int32) {
	var lookups atomic.Int32
	cs := fake.NewSimpleClientset(&k8score.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc-1", Namespace: "ns-1", UID: "uid-1"},
	})
	cs.PrependReactor("get", "persistentvolumeclaims", func(k8stesting.Action) (bool, runtime.Object, error) {
		lookups.Add(1)
		<-release
		return false, nil, nil // fall through to the tracker, which returns the PVC
	})
	return cs, &lookups
}

// ISSUE-011: reporting a zone selection must not wait for the PVC lookup the event needs, and the
// background event must not depend on the shared Kubernetes client still being set.
func TestReportZoneSelection_DoesNotWaitForPVCLookup_Issue011(t *testing.T) {
	release := make(chan struct{})
	cs, lookups := blockingPVCClient(release)
	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: cs}

	svc, events := newEventTestService(t)
	arrays, _ := makeTestArrays()

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		svc.reportZoneSelection(context.Background(), pvcParams(), &SelectionResult{
			Zone: zA, Array: arrays["PS-001"], Evaluated: []string{"PS-001"},
			Reason: "lowest capacity utilization: 40%", Outcome: OutcomeSelected,
		})
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("reportZoneSelection waited for the PVC lookup")
	}

	k8sutils.Kubeclient = nil // changing the shared client afterwards must not affect the pending event
	close(release)

	got := drainEvents(events) // waits for the background event
	require.Len(t, got, 1)
	assert.Contains(t, got[0], EventReasonZoneSystemSelected)
	assert.Equal(t, int32(1), lookups.Load(), "the lookup still happens, in the background")
}

// ISSUE-011: Shutdown waits for events still being prepared, so they are not lost.
func TestShutdown_WaitsForPendingPVCEvents_Issue011(t *testing.T) {
	release := make(chan struct{})
	cs, lookups := blockingPVCClient(release)
	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: cs}

	svc, events := newEventTestService(t)
	svc.emitNAAPlacementEvent(context.Background(), k8score.EventTypeNormal, EventReasonXCOPYSuccess, "XCOPY eligible", "pvc-1", "ns-1")
	require.Eventually(t, func() bool { return lookups.Load() == 1 }, 2*time.Second, 5*time.Millisecond)

	shutDown := make(chan struct{})
	go func() {
		svc.Shutdown()
		close(shutDown)
	}()
	select {
	case <-shutDown:
		t.Fatal("Shutdown returned while an event was still being prepared")
	case <-time.After(150 * time.Millisecond):
	}

	close(release)
	select {
	case <-shutDown:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown did not return after the event was prepared")
	}
	require.Len(t, drainEvents(events), 1)
}

// ISSUE-011: with no event recorder nothing is scheduled and nothing is waited for.
func TestEmitPVCEventsAsync_NoRecorder_IsNoop_Issue011(t *testing.T) {
	var ran atomic.Bool
	(&Service{}).emitPVCEventsAsync(context.Background(), func(context.Context, *pvcEventSink) { ran.Store(true) })
	pvcEventsInFlight.wait()
	assert.False(t, ran.Load())
}

// Rishabh-R review #7148892 Finding 4: Shutdown must not block indefinitely when a PVC event
// goroutine is permanently stuck. waitWithDeadline returns false (and Shutdown logs a warning)
// rather than hanging forever.
func TestShutdown_PVCEventDeadline_DoesNotBlock(t *testing.T) {
	// Block a goroutine forever to simulate a hung Kubernetes API call.
	block := make(chan struct{})
	t.Cleanup(func() { close(block) }) // unblock on test exit to avoid goroutine leak

	p := newPendingEvents()
	p.add()
	go func() {
		<-block
		p.done()
	}()

	done := make(chan bool, 1)
	go func() {
		done <- p.waitWithDeadline(50 * time.Millisecond)
	}()

	select {
	case result := <-done:
		assert.False(t, result, "waitWithDeadline must return false when deadline elapses before all events drain")
	case <-time.After(2 * time.Second):
		t.Fatal("waitWithDeadline did not return within 2 s — it blocked indefinitely")
	}
}
