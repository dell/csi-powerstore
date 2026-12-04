/*
 *
 * Copyright © 2021-2026 Dell Inc. or its subsidiaries. All Rights Reserved.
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
	"bytes"
	"context"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	log "github.com/dell/csmlog"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// syncBuffer is a goroutine-safe log sink for asserting on driver log output.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLogs redirects driver logs into a buffer for the duration of the test.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	sink := &syncBuffer{}
	log.SetOutput(sink)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return sink
}

// logLinesContaining returns the captured log lines that contain every given substring.
func logLinesContaining(sink *syncBuffer, subs ...string) []string {
	var out []string
	for _, line := range strings.Split(sink.String(), "\n") {
		match := line != ""
		for _, sub := range subs {
			match = match && strings.Contains(line, sub)
		}
		if match {
			out = append(out, line)
		}
	}
	return out
}

func readyZone(t *testing.T) (*ZonePoolManager, *mockCapacityQuerierByID) {
	t.Helper()
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)
	querier.Set("PS-001", 1000, 400, nil)   // 40%
	querier.Set("PS-002", 10000, 6000, nil) // 60%, 4000 free
	querier.Set("PS-003", 500, 100, nil)
	zpm.RefreshCapacity(context.Background())
	return zpm, querier
}

// --- Phase 2, Task 1: failover to remaining available systems ---

func TestFailover_HealthyZoneIsOutcomeSelectedWithReason(t *testing.T) {
	zpm, _ := readyZone(t)

	res, err := zpm.SelectSystemDetailed(zA, nil, 10)
	require.NoError(t, err)
	assert.Equal(t, OutcomeSelected, res.Outcome)
	assert.Equal(t, "PS-001", res.Array.GlobalID)
	assert.Equal(t, zA, res.Zone)
	assert.Equal(t, []string{"PS-001", "PS-002"}, res.Evaluated)
	assert.Empty(t, res.Failures)
	assert.Equal(t, "lowest capacity utilization: 40%", res.Reason)
}

func TestFailover_OneSystemDown_ProvisionsOnRemainingWithoutError_AC003(t *testing.T) {
	zpm, querier := readyZone(t)
	sink := captureLogs(t)

	querier.Set("PS-001", 0, 0, assert.AnError)
	zpm.RefreshCapacity(context.Background())

	res, err := zpm.SelectSystemDetailed(zA, nil, 10)
	require.NoError(t, err, "partial zone failure must not raise an error (Req 7)")
	assert.Equal(t, OutcomeFailover, res.Outcome)
	assert.Equal(t, "PS-002", res.Array.GlobalID)
	assert.Equal(t, []SystemFailure{{SystemID: "PS-001", Reason: FailureReasonUnreachable}}, res.Failures)

	lines := logLinesContaining(sink, "PS-001", "PS-002", zA, FailureReasonUnreachable, "failover")
	require.NotEmpty(t, lines, "failover must be logged with zone, failed system, target and reason (NFR-4)")
	assert.Regexp(t, `(?i)warn`, lines[0], "failover is logged at WARN level")
}

func TestFailover_AtCapacitySystemSkipped_ReasonCapacityExhausted(t *testing.T) {
	zpm, querier := readyZone(t)

	querier.Set("PS-001", 1000, 500, nil) // 500 free
	zpm.RefreshCapacity(context.Background())

	res, err := zpm.SelectSystemDetailed(zA, nil, 600)
	require.NoError(t, err)
	assert.Equal(t, OutcomeFailover, res.Outcome)
	assert.Equal(t, "PS-002", res.Array.GlobalID)
	assert.Equal(t, []SystemFailure{{SystemID: "PS-001", Reason: FailureReasonCapacityExhausted}}, res.Failures)
}

// --- Phase 2, Task 2: all-systems-unavailable distinct error (AC-007, FG-10, FG-20) ---

var allUnavailableFormat = regexp.MustCompile(`^All systems in zone (\S+) unavailable \((\d+) attempted\): (.+)$`)

func TestAllUnavailable_DistinctErrorWithPerSystemReasons_AC007(t *testing.T) {
	zpm, querier := readyZone(t)
	sink := captureLogs(t)

	querier.Set("PS-001", 0, 0, assert.AnError) // offline
	querier.Set("PS-002", 1000, 1000, nil)      // full
	zpm.RefreshCapacity(context.Background())

	_, err := zpm.SelectSystemDetailed(zA, nil, 10)
	require.Error(t, err)

	assert.Equal(t,
		"All systems in zone us-east-1a unavailable (2 attempted): PS-001: system unreachable; PS-002: capacity exhausted",
		err.Error())

	unavailable, ok := AsAllSystemsUnavailable(err)
	require.True(t, ok, "error must be distinguishable from a single-system failure")
	assert.Equal(t, zA, unavailable.Zone)
	assert.Len(t, unavailable.Failures, 2)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))

	lines := logLinesContaining(sink, zA, "PS-001: system unreachable", "PS-002: capacity exhausted")
	require.NotEmpty(t, lines, "all-unavailable is logged with zone, count and per-system reasons (NFR-4)")
	assert.Regexp(t, `(?i)error`, lines[0], "all-unavailable is logged at ERROR level")
}

func TestAllUnavailable_OrdinaryErrorsAreNotAllUnavailable(t *testing.T) {
	zpm, _ := readyZone(t)

	_, err := zpm.SelectSystemDetailed("nonexistent-zone", nil, 0)
	require.Error(t, err)
	_, ok := AsAllSystemsUnavailable(err)
	assert.False(t, ok)
}

func TestAllUnavailable_DedicatedSingleSystemZoneOffline_IdenticalFormat_FG20(t *testing.T) {
	zpm, querier := readyZone(t)

	// Pooled zone: both offline.
	querier.Set("PS-001", 0, 0, assert.AnError)
	querier.Set("PS-002", 0, 0, assert.AnError)
	// Dedicated zone us-east-1b: its only system offline.
	querier.Set("PS-003", 0, 0, assert.AnError)
	zpm.RefreshCapacity(context.Background())

	_, pooledErr := zpm.SelectSystemDetailed(zA, nil, 10)
	_, dedicatedErr := zpm.SelectSystemDetailed("us-east-1b", nil, 10)
	require.Error(t, pooledErr)
	require.Error(t, dedicatedErr)

	pooled := allUnavailableFormat.FindStringSubmatch(pooledErr.Error())
	dedicated := allUnavailableFormat.FindStringSubmatch(dedicatedErr.Error())
	require.NotNil(t, pooled, "pooled error: %s", pooledErr)
	require.NotNil(t, dedicated, "dedicated error must use the pooled format: %s", dedicatedErr)

	assert.Equal(t, "us-east-1b", dedicated[1], "error carries the zone identity")
	assert.Equal(t, "1", dedicated[2], "error carries count 1")
	assert.Equal(t, "2", pooled[2])
	assert.Contains(t, dedicated[3], "PS-003: system unreachable")
	assert.Equal(t, codes.ResourceExhausted, status.Code(dedicatedErr))
}

func TestAllUnavailable_ProtocolIncompatibleSystemsAreNotCountedAsAttempted(t *testing.T) {
	zpm, querier := readyZone(t)
	zpm.arrays()["PS-002"].BlockProtocol = identifiers.FcTransport
	t.Cleanup(func() { zpm.arrays()["PS-002"].BlockProtocol = identifiers.ISCSITransport })

	querier.Set("PS-001", 0, 0, assert.AnError)
	zpm.RefreshCapacity(context.Background())

	_, err := zpm.SelectSystemDetailed(zA, connForArrays(identifiers.ISCSITransport, "10.0.0.1", "10.0.0.2"), 10)
	require.Error(t, err)
	unavailable, ok := AsAllSystemsUnavailable(err)
	require.True(t, ok)
	assert.Equal(t, []SystemFailure{{SystemID: "PS-001", Reason: FailureReasonUnreachable}}, unavailable.Failures)
}

func TestSelectArrayByZoneDetailed_DedicatedZoneOffline_ReturnsAllUnavailable(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)
	querier.Set("PS-003", 0, 0, assert.AnError)
	zpm.RefreshCapacity(context.Background())

	svc := &Service{zoneTopologyKey: "topology.kubernetes.io/zone"}
	svc.SetArrays(arrays)
	svc.ZonePoolMgr = zpm

	arr, res, err := svc.selectArrayByZoneDetailed("us-east-1b", 10, nil)
	require.Error(t, err)
	assert.Nil(t, arr)
	assert.Nil(t, res)
	unavailable, ok := AsAllSystemsUnavailable(err)
	require.True(t, ok)
	assert.Equal(t, "us-east-1b", unavailable.Zone)
}

func TestSelectArrayByZoneDetailed_DedicatedZoneHealthy_ReasonNamesDedicatedSystem(t *testing.T) {
	zpm, _ := readyZone(t)
	svc := &Service{zoneTopologyKey: "topology.kubernetes.io/zone"}
	svc.SetArrays(zpm.arrays())
	svc.ZonePoolMgr = zpm

	arr, res, err := svc.selectArrayByZoneDetailed("us-east-1b", 10, nil)
	require.NoError(t, err)
	assert.Equal(t, "PS-003", arr.GlobalID)
	assert.Equal(t, OutcomeSelected, res.Outcome)
	assert.Equal(t, "dedicated system", res.Reason)
}

func TestSelectArrayByZoneDetailed_NoPoolManager_FallsBackToFirstMatch(t *testing.T) {
	arrays, _ := makeTestArrays()
	svc := &Service{zoneTopologyKey: "topology.kubernetes.io/zone"}
	svc.SetArrays(arrays)

	arr, res, err := svc.selectArrayByZoneDetailed("us-east-1b", 10, nil)
	require.NoError(t, err)
	assert.Equal(t, "PS-003", arr.GlobalID)
	assert.Equal(t, OutcomeSelected, res.Outcome)

	_, _, err = svc.selectArrayByZoneDetailed("nowhere", 10, nil)
	require.Error(t, err)
}

func TestRequestedBytes(t *testing.T) {
	assert.Equal(t, int64(0), requestedBytes(nil))
	assert.Equal(t, int64(0), requestedBytes(&csi.CapacityRange{}))
	assert.Equal(t, 8*gib, requestedBytes(&csi.CapacityRange{RequiredBytes: 8 * gib, LimitBytes: 16 * gib}))
}

// ISSUE-005: pool selection must use the size CheckSize will allocate, not raw RequiredBytes.
func TestEffectiveRequestedBytes_MatchesCheckSize(t *testing.T) {
	ranges := []*csi.CapacityRange{
		nil,
		{},
		{RequiredBytes: 1},
		{RequiredBytes: VolumeSizeMultiple + 1},
		{RequiredBytes: 512 * 1024 * 1024},
		{RequiredBytes: 8 * gib},
	}
	ctx := context.Background()
	for _, cr := range ranges {
		scsiSize, err := (&SCSICreator{}).CheckSize(ctx, cr, true)
		require.NoError(t, err)
		assert.Equal(t, scsiSize, effectiveRequestedBytes(cr, false), "block: %v", cr)

		for _, autoRoundOff := range []bool{false, true} {
			nfsSize, err := (&NfsCreator{}).CheckSize(ctx, cr, autoRoundOff)
			require.NoError(t, err)
			assert.Equal(t, nfsSize, effectiveRequestedBytes(cr, autoRoundOff), "nfs autoRoundOff=%t: %v", autoRoundOff, cr)
		}
	}
}

func TestIsNFSRequest(t *testing.T) {
	mountCap := func(fsType string) []*csi.VolumeCapability {
		return []*csi.VolumeCapability{{AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{FsType: fsType}}}}
	}
	assert.True(t, isNFSRequest(&csi.CreateVolumeRequest{VolumeCapabilities: mountCap("nfs")}))
	assert.True(t, isNFSRequest(&csi.CreateVolumeRequest{VolumeCapabilities: mountCap("ext4"), Parameters: map[string]string{KeyFsType: "nfs"}}))
	// Legacy FsType key (KeyFsTypeOld) must also be recognised so that
	// extractNodeConnectivity behaves consistently (meghana-gm review finding).
	assert.True(t, isNFSRequest(&csi.CreateVolumeRequest{VolumeCapabilities: mountCap("ext4"), Parameters: map[string]string{KeyFsTypeOld: "nfs"}}))
	assert.False(t, isNFSRequest(&csi.CreateVolumeRequest{VolumeCapabilities: mountCap("ext4")}))
	assert.False(t, isNFSRequest(&csi.CreateVolumeRequest{VolumeCapabilities: []*csi.VolumeCapability{
		{AccessType: &csi.VolumeCapability_Block{Block: &csi.VolumeCapability_BlockVolume{}}},
	}}))
	assert.False(t, isNFSRequest(&csi.CreateVolumeRequest{}))
}

// --- Phase 2, Task 3: system recovery re-entry ---

func TestRecovery_UnreachableSystemReentersAtNextHealthCheck(t *testing.T) {
	zpm, querier := readyZone(t)
	ctx := context.Background()

	querier.Set("PS-001", 0, 0, assert.AnError)
	zpm.RefreshCapacity(ctx)
	res, err := zpm.SelectSystemDetailed(zA, nil, 10)
	require.NoError(t, err)
	require.Equal(t, "PS-002", res.Array.GlobalID)

	// PS-001 becomes reachable with capacity; no restart, just the next poll.
	querier.Set("PS-001", 1000, 400, nil)
	zpm.RefreshCapacity(ctx)

	res, err = zpm.SelectSystemDetailed(zA, nil, 10)
	require.NoError(t, err)
	assert.Equal(t, "PS-001", res.Array.GlobalID, "recovered system re-enters the pool and wins on utilization")
	assert.Equal(t, OutcomeSelected, res.Outcome)
	assert.True(t, zpm.IsSystemReachable("PS-001"))
}

func TestRecovery_AtCapacitySystemReentersWhenAPIReportsSufficientCapacity_FG16(t *testing.T) {
	zpm, querier := readyZone(t)
	ctx := context.Background()

	querier.Set("PS-001", 1000, 900, nil) // 100 free: at-capacity for a 600 request
	zpm.RefreshCapacity(ctx)
	res, err := zpm.SelectSystemDetailed(zA, nil, 600)
	require.NoError(t, err)
	require.Equal(t, "PS-002", res.Array.GlobalID)
	require.Equal(t, OutcomeFailover, res.Outcome)

	t.Run("re-evaluated on each request: a smaller request fits without any new poll", func(t *testing.T) {
		res, err := zpm.SelectSystemDetailed(zA, nil, 50)
		require.NoError(t, err)
		assert.Equal(t, OutcomeSelected, res.Outcome, "PS-001 is no longer skipped (no failures); PS-002 simply has lower utilization")
		assert.Empty(t, res.Failures)
		assert.Equal(t, "PS-002", res.Array.GlobalID)
	})

	t.Run("re-evaluated on each poll: freed capacity admits the original request size", func(t *testing.T) {
		querier.Set("PS-001", 1000, 100, nil) // 900 free
		zpm.RefreshCapacity(ctx)
		res, err := zpm.SelectSystemDetailed(zA, nil, 600)
		require.NoError(t, err)
		assert.Equal(t, OutcomeSelected, res.Outcome)
		assert.Equal(t, "PS-001", res.Array.GlobalID)
	})
}

// --- Phase 2, Task 4: Warning K8s event for single-system unavailability surfaced during provisioning ---

func newEventTestService(t *testing.T) (*Service, chan string) {
	t.Helper()
	return zlcTestService(t, nil)
}

func pvcParams() map[string]string {
	return map[string]string{KeyCSIPVCName: "pvc-1", KeyCSIPVCNamespace: "ns-1"}
}

func TestFailoverEvent_WarningNamesZoneUnavailableSystemAndReason(t *testing.T) {
	svc, events := newEventTestService(t)
	arrays, _ := makeTestArrays()

	svc.reportZoneSelection(context.Background(), pvcParams(), &SelectionResult{
		Zone:      zA,
		Array:     arrays["PS-002"],
		Evaluated: []string{"PS-001", "PS-002"},
		Failures:  []SystemFailure{{SystemID: "PS-001", Reason: FailureReasonUnreachable}},
		Outcome:   OutcomeFailover,
	})

	var warnings []string
	for _, e := range drainEvents(events) {
		if strings.HasPrefix(e, "Warning ") {
			warnings = append(warnings, e)
		}
	}
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], EventReasonZoneSystemUnavailable)
	assert.Contains(t, warnings[0], zA)
	assert.Contains(t, warnings[0], "PS-001")
	assert.Contains(t, warnings[0], FailureReasonUnreachable)
	assert.Contains(t, warnings[0], "PS-002", "names the system that took over")
}

func TestFailoverEvent_OneWarningPerUnavailableSystem(t *testing.T) {
	svc, events := newEventTestService(t)
	arrays, _ := makeTestArrays()

	svc.reportZoneSelection(context.Background(), pvcParams(), &SelectionResult{
		Zone:  zA,
		Array: arrays["PS-003"],
		Failures: []SystemFailure{
			{SystemID: "PS-001", Reason: FailureReasonUnreachable},
			{SystemID: "PS-002", Reason: FailureReasonCapacityExhausted},
		},
		Outcome: OutcomeFailover,
	})

	var warnings []string
	for _, e := range drainEvents(events) {
		if strings.HasPrefix(e, "Warning ") {
			warnings = append(warnings, e)
		}
	}
	require.Len(t, warnings, 2)
	assert.Contains(t, warnings[0], "PS-001")
	assert.Contains(t, warnings[1], "PS-002")
	assert.Contains(t, warnings[1], FailureReasonCapacityExhausted)
}

func TestFailoverEvent_HealthyZoneEmitsNoWarning(t *testing.T) {
	svc, events := newEventTestService(t)
	arrays, _ := makeTestArrays()

	svc.reportZoneSelection(context.Background(), pvcParams(), &SelectionResult{
		Zone: zA, Array: arrays["PS-001"], Evaluated: []string{"PS-001", "PS-002"}, Outcome: OutcomeSelected,
	})

	for _, e := range drainEvents(events) {
		assert.False(t, strings.HasPrefix(e, "Warning "), "healthy zone must not emit a Warning event: %s", e)
	}
}

func TestFailoverEvent_NoPVCNameOrNoRecorderIsANoop(t *testing.T) {
	arrays, _ := makeTestArrays()
	failover := &SelectionResult{
		Zone: zA, Array: arrays["PS-002"], Outcome: OutcomeFailover,
		Failures: []SystemFailure{{SystemID: "PS-001", Reason: FailureReasonUnreachable}},
	}

	svc, events := newEventTestService(t)
	svc.reportZoneSelection(context.Background(), map[string]string{}, failover)
	assert.Empty(t, drainEvents(events), "without PVC metadata there is no object to attach the event to")

	assert.NotPanics(t, func() {
		(&Service{}).reportZoneSelection(context.Background(), pvcParams(), failover)
	})
	assert.NotPanics(t, func() {
		svc.reportZoneSelection(context.Background(), pvcParams(), nil)
	})
}
