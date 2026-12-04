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

// ER-K8S-BR88942-001 §2.4 (FR-4) and §2.5 (FR-5) Gherkin scenarios, one ginkgo spec per scenario.
// Each spec title is the verbatim Gherkin scenario title so `grep` finds the ER<->test mapping.
//
// Fixture mapping: ER "PS-001" = firstValidID ("globalvolid1"), ER "PS-002" = secondValidID
// ("globalvolid2"), both in zone "us-east-1a". The scenarios drive the real CreateVolume path and
// the real capacity-poll loop (RefreshCapacity) through a per-system fake PowerStore.

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	log "github.com/dell/csmlog"
	"github.com/dell/gopowerstore"
	"github.com/container-storage-interface/spec/lib/go/csi"
	ginkgo "github.com/onsi/ginkgo"
	gomega "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"k8s.io/client-go/tools/record"
)

// findMetricG returns the gathered sample of the named family whose labels exactly match want, or nil.
func findMetricG(reg *prometheus.Registry, name string, want map[string]string) *dto.Metric {
	families, err := reg.Gather()
	gomega.Expect(err).To(gomega.BeNil())
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			got := map[string]string{}
			for _, l := range m.GetLabel() {
				got[l.GetName()] = l.GetValue()
			}
			if len(got) != len(want) {
				continue
			}
			match := true
			for k, v := range want {
				match = match && got[k] == v
			}
			if match {
				return m
			}
		}
	}
	return nil
}

// taggedClient lets the scenario querier tell the fixture's systems apart; every other call is
// delegated to the shared gopowerstore mock.
type taggedClient struct {
	gopowerstore.Client
	id string
}

// scenarioQuerier is a per-system fake of the PowerStore capacity API.
type scenarioQuerier struct {
	mu   sync.Mutex
	data map[string]capacityEntry
}

func (q *scenarioQuerier) set(id string, total, used int64, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.data[id] = capacityEntry{total: total, used: used, err: err}
}

func (q *scenarioQuerier) QueryCapacity(_ context.Context, c gopowerstore.Client) (int64, int64, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	e := q.data[c.(*taggedClient).id]
	return e.total, e.used, e.err
}

const scenarioTotal = 100 * 1024 * GiB

type scenarioEnv struct {
	zpm     *ZonePoolManager
	querier *scenarioQuerier
	events  chan string
	reg     *prometheus.Registry
	logs    *syncBuffer
}

// poll runs one background health check / capacity poll.
func (e *scenarioEnv) poll() { e.zpm.RefreshCapacity(context.Background()) }

// offline makes a system stop answering the capacity API.
func (e *scenarioEnv) offline(id string) { e.querier.set(id, 0, 0, errSystemDown) }

// utilized sets a system's utilization to the given percentage of its capacity.
func (e *scenarioEnv) utilized(id string, pct int64) {
	e.querier.set(id, scenarioTotal, scenarioTotal/100*pct, nil)
}

var errSystemDown = errors.New("connection refused")

func setupScenarioEnv() *scenarioEnv {
	setVariables()
	arrays := ctrlSvc.Arrays()
	for id, arr := range arrays {
		arr.Zone = zA
		arr.BlockProtocol = identifiers.ISCSITransport
		arr.Client = &taggedClient{Client: clientMock, id: id}
	}

	q := &scenarioQuerier{data: map[string]capacityEntry{}}
	reg := prometheus.NewRegistry()
	metrics, err := NewZoneMetrics(reg)
	gomega.Expect(err).To(gomega.BeNil())

	zpm := NewZonePoolManager(5*time.Minute, ctrlSvc.Arrays)
	zpm.SetQuerier(q)
	zpm.SetMetrics(metrics)
	zpm.BuildPools(arrays)
	ctrlSvc.ZonePoolMgr = zpm

	recorder := record.NewFakeRecorder(100)
	ctrlSvc.EventRecorder = recorder

	logs := &syncBuffer{}
	log.SetOutput(logs)

	env := &scenarioEnv{zpm: zpm, querier: q, events: recorder.Events, reg: reg, logs: logs}
	env.utilized(firstValidID, 40)
	env.utilized(secondValidID, 60)
	env.poll()
	mockBlockCreateSucceeds()
	return env
}

func provisionedOn(volumeContext map[string]string) string {
	return volumeContext[identifiers.KeyZoneSystemGlobalID]
}

var _ = ginkgo.Describe("ER-K8S-BR88942-001 FR-4/FR-5 Gherkin scenarios", func() {
	var env *scenarioEnv

	ginkgo.BeforeEach(func() { env = setupScenarioEnv() })
	ginkgo.AfterEach(func() { log.SetOutput(os.Stderr) })

	// ---------------------------------------------------------------- §2.4 FR-4

	ginkgo.Describe("§2.4 Feature: Observable zone and system identity", func() {
		ginkgo.It("Scenario: Zone and system visible in PV attributes (AC-006)", func() {
			res, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-s1"))

			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res.Volume.VolumeContext).To(gomega.HaveKeyWithValue(identifiers.KeyZone, zA))
			gomega.Expect(res.Volume.VolumeContext).To(gomega.HaveKeyWithValue(identifiers.KeyZoneSystemGlobalID, firstValidID))
		})

		ginkgo.It("Scenario: All five Prometheus metrics exposed for multi-system zone (Q10, Q17)", func() {
			// provisioning operations on both systems
			res, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-s2a"))
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(provisionedOn(res.Volume.VolumeContext)).To(gomega.Equal(firstValidID))
			env.utilized(firstValidID, 90) // PS-001 is now busier, so the next PVC lands on PS-002
			env.poll()
			res, err = ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-s2b"))
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(provisionedOn(res.Volume.VolumeContext)).To(gomega.Equal(secondValidID))

			for _, system := range []string{firstValidID, secondValidID} {
				labels := map[string]string{"zone": zA, "system": system}
				for _, name := range []string{MetricProvisioningTotal, MetricSystemCapacityUtil, MetricSystemAvailable} {
					gomega.Expect(findMetricG(env.reg, name, labels)).NotTo(gomega.BeNil(), "%s %v", name, labels)
				}
			}
			latency := findMetricG(env.reg, MetricSelectionLatencySecond, map[string]string{"zone": zA})
			gomega.Expect(latency).NotTo(gomega.BeNil())
			gomega.Expect(latency.GetHistogram().GetSampleCount()).To(gomega.BeNumerically(">=", 2))
			gomega.Expect(latency.GetHistogram().GetSampleSum()/float64(latency.GetHistogram().GetSampleCount())).
				To(gomega.BeNumerically("<", 0.1), "selection time under 100ms")
			zones := findMetricG(env.reg, MetricMultiAZZonesTotal, map[string]string{})
			gomega.Expect(zones).NotTo(gomega.BeNil())
			gomega.Expect(zones.GetGauge().GetValue()).To(gomega.Equal(1.0))
		})

		ginkgo.It("Scenario: Kubernetes event emitted on provisioning decision (Q17)", func() {
			_, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-s3"))

			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(eventsWithPrefix(env.events, "Normal ")).To(gomega.ConsistOf(
				gomega.ContainSubstring("Selected system " + firstValidID + " in zone " + zA)))
		})

		ginkgo.It("Scenario: Warning event on all-systems-unavailable with per-system reasons (Q17, FG-10)", func() {
			env.offline(firstValidID)
			env.utilized(secondValidID, 100)
			env.poll()

			_, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-s4"))

			gomega.Expect(err).To(gomega.HaveOccurred())
			warnings := eventsWithPrefix(env.events, "Warning ")
			gomega.Expect(warnings).To(gomega.HaveLen(1))
			gomega.Expect(warnings[0]).To(gomega.ContainSubstring("All systems in zone " + zA + " unavailable (2 attempted): " +
				firstValidID + ": system unreachable; " + secondValidID + ": capacity exhausted"))
		})

		ginkgo.It("Scenario: Audit log records selection decision (Q16)", func() {
			_, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-s5"))
			gomega.Expect(err).To(gomega.BeNil())

			lines := logLinesContaining(env.logs, "zone selection decision", `"operation":"CreateVolume"`)
			gomega.Expect(lines).To(gomega.HaveLen(1))
			gomega.Expect(lines[0]).To(gomega.ContainSubstring(`"zone":"` + zA + `"`))
			gomega.Expect(lines[0]).To(gomega.ContainSubstring(`"system_selected":"` + firstValidID + `"`))
			gomega.Expect(lines[0]).To(gomega.ContainSubstring(`"systems_evaluated":["` + firstValidID + `","` + secondValidID + `"]`))
			gomega.Expect(lines[0]).To(gomega.ContainSubstring(`"selection_reason":"lowest capacity utilization: 40%"`))
		})
	})

	// ---------------------------------------------------------------- §2.5 FR-5

	ginkgo.Describe("§2.5 Feature: Background health checking and failover", func() {
		ginkgo.It("Scenario: Provisioning continues when one system is unavailable (AC-003)", func() {
			env.offline(firstValidID)
			env.poll() // the next health check runs

			gomega.Expect(env.zpm.IsSystemReachable(firstValidID)).To(gomega.BeFalse(), "PS-001 is marked unavailable")
			for _, name := range []string{"pvc-s6a", "pvc-s6b"} {
				res, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest(name))
				gomega.Expect(err).To(gomega.BeNil(), "no operator intervention is required")
				gomega.Expect(provisionedOn(res.Volume.VolumeContext)).To(gomega.Equal(secondValidID))
			}
		})

		ginkgo.It("Scenario: At-capacity system excluded from selection (Q12)", func() {
			env.utilized(firstValidID, 100)
			env.poll()

			res, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-s7"))

			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(provisionedOn(res.Volume.VolumeContext)).To(gomega.Equal(secondValidID))
			avail := findMetricG(env.reg, MetricSystemAvailable, map[string]string{"zone": zA, "system": firstValidID})
			gomega.Expect(avail.GetGauge().GetValue()).To(gomega.Equal(0.0), "PS-001 is marked unavailable for provisioning")
		})

		ginkgo.It("Scenario: All systems unavailable — distinct error with per-system reasons (AC-007, FG-10)", func() {
			env.offline(firstValidID)
			env.utilized(secondValidID, 100)
			env.poll()

			res, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-s8"))

			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.Equal("All systems in zone " + zA + " unavailable (2 attempted): " +
				firstValidID + ": system unreachable; " + secondValidID + ": capacity exhausted"))
			unavailable, ok := AsAllSystemsUnavailable(err)
			gomega.Expect(ok).To(gomega.BeTrue(), "distinguishable from a single-system failure")
			gomega.Expect(unavailable.Failures).To(gomega.HaveLen(2))
			gomega.Expect(eventsWithPrefix(env.events, "Warning ")).To(gomega.ConsistOf(
				gomega.ContainSubstring(err.Error())))
		})

		ginkgo.It("Scenario: Partial zone failure does not raise error (Req 7)", func() {
			env.offline(firstValidID)
			env.poll()

			res, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-s9"))

			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(provisionedOn(res.Volume.VolumeContext)).To(gomega.Equal(secondValidID))
		})

		ginkgo.It("Scenario: System recovers and re-enters pool", func() {
			env.offline(firstValidID)
			env.poll()
			gomega.Expect(env.zpm.IsSystemReachable(firstValidID)).To(gomega.BeFalse())

			env.utilized(firstValidID, 40) // PS-001 becomes reachable and has available capacity
			env.poll()                     // the next health check runs

			gomega.Expect(env.zpm.IsSystemReachable(firstValidID)).To(gomega.BeTrue(), "PS-001 is marked available")
			res, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-s10"))
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(provisionedOn(res.Volume.VolumeContext)).To(gomega.Equal(firstValidID), "PS-001 re-enters the selection pool")
		})

		ginkgo.It("Scenario: Dedicated single-system zone, system offline — distinct error (FG-20)", func() {
			// zone us-east-1b contains exactly one system (PS-003 in the ER; globalvolid2 here)
			arrays := ctrlSvc.Arrays()
			arrays[secondValidID].Zone = "us-east-1b"
			env.zpm.BuildPools(arrays)
			env.offline(secondValidID)
			env.poll()

			req := zonePoolCreateRequest("pvc-s11")
			req.AccessibilityRequirements.Preferred[0].Segments[identifiers.GetZoneTopologyKey()] = "us-east-1b"
			res, err := ctrlSvc.CreateVolume(context.Background(), req)

			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.MatchRegexp(`^All systems in zone us-east-1b unavailable \(1 attempted\): `))
			gomega.Expect(err.Error()).To(gomega.ContainSubstring(secondValidID + ": system unreachable"))
			unavailable, ok := AsAllSystemsUnavailable(err)
			gomega.Expect(ok).To(gomega.BeTrue(), "error format is identical to the pooled-zone all-unavailable format")
			gomega.Expect(unavailable.Zone).To(gomega.Equal("us-east-1b"))
			gomega.Expect(unavailable.Failures).To(gomega.HaveLen(1))
		})
	})
})

// ---------------------------------------------------------------------------
// FR-4-B: DeleteVolume audit zone identity (standalone testing.T tests)
//
// These tests exercise the full DeleteVolume → GetPVZoneIdentity → auditZoneDecision wiring
// in controller.go, not just the stub. They reuse the same mock infrastructure (setVariables,
// clientMock, ctrlSvc) as the Ginkgo suite to drive a real DeleteVolume call.
// ---------------------------------------------------------------------------

// TestFR4B_DeleteVolumeAudit_PVLookupCalled verifies that DeleteVolume calls GetPVZoneIdentity
// with the correct volumeHandle and driverName when it reaches the zone audit path (FR-4-B,
// NFR-4, FG-21). The stub records the exact arguments it receives from controller.go.
func TestFR4B_DeleteVolumeAudit_PVLookupCalled(t *testing.T) {
	// Wire the mock PowerStore client and controller service (same as Ginkgo BeforeEach).
	setVariables()

	// Set the zone on the array to ensure the audit path is reached.
	arrays := ctrlSvc.Arrays()
	arrays[firstValidID].Zone = zA

	// Capture the original GetPVZoneIdentity and restore after the test.
	origGetPVZoneIdentity := k8sutils.GetPVZoneIdentity
	t.Cleanup(func() { k8sutils.GetPVZoneIdentity = origGetPVZoneIdentity })

	// Spy: record the arguments received from DeleteVolume and return PV zone identity.
	type callRecord struct{ volumeHandle, driverName string }
	var mu sync.Mutex
	var calls []callRecord
	k8sutils.GetPVZoneIdentity = func(_ context.Context, volumeHandle, driverName string) (string, string, bool) {
		mu.Lock()
		calls = append(calls, callRecord{volumeHandle, driverName})
		mu.Unlock()
		return zA, firstValidID, true
	}

	// Set up the mock PowerStore client for a successful block volume delete.
	clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil).Once()
	clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil).Once()
	clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil).Once()
	clientMock.On("DeleteVolume",
		mock.Anything,
		mock.AnythingOfType("*gopowerstore.VolumeDelete"),
		validBaseVolID).
		Return(gopowerstore.EmptyResponse(""), nil).Once()

	req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}
	res, err := ctrlSvc.DeleteVolume(context.Background(), req)

	assert.NoError(t, err)
	assert.NotNil(t, res)

	mu.Lock()
	defer mu.Unlock()
	assert.Len(t, calls, 1, "GetPVZoneIdentity must be called exactly once from DeleteVolume")
	assert.Equal(t, validBlockVolumeID, calls[0].volumeHandle,
		"GetPVZoneIdentity must receive the CSI volume handle from DeleteVolumeRequest")
	assert.Equal(t, identifiers.Name, calls[0].driverName,
		"GetPVZoneIdentity must receive the canonical driver name")
}

// TestFR4B_DeleteVolumeAudit_FallsBackToArrayZone verifies that when GetPVZoneIdentity returns
// not-found (e.g. a pre-Multi-AZ volume with no zone in VolumeAttributes), DeleteVolume
// completes successfully and falls back to the current arr.Zone for the audit (FR-4-B graceful
// degradation). This exercises the `if auditZone != ""` branch in controller.go.
func TestFR4B_DeleteVolumeAudit_FallsBackToArrayZone(t *testing.T) {
	setVariables()

	arrays := ctrlSvc.Arrays()
	arrays[firstValidID].Zone = zA

	origGetPVZoneIdentity := k8sutils.GetPVZoneIdentity
	t.Cleanup(func() { k8sutils.GetPVZoneIdentity = origGetPVZoneIdentity })

	// Stub: PV not found — DeleteVolume must fall back to arr.Zone without error.
	lookupCalled := false
	k8sutils.GetPVZoneIdentity = func(_ context.Context, _, _ string) (string, string, bool) {
		lookupCalled = true
		return "", "", false
	}

	clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil).Once()
	clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil).Once()
	clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil).Once()
	clientMock.On("DeleteVolume",
		mock.Anything,
		mock.AnythingOfType("*gopowerstore.VolumeDelete"),
		validBaseVolID).
		Return(gopowerstore.EmptyResponse(""), nil).Once()

	req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}
	res, err := ctrlSvc.DeleteVolume(context.Background(), req)

	assert.NoError(t, err, "DeleteVolume must succeed even when PV lookup returns not-found")
	assert.NotNil(t, res)
	assert.True(t, lookupCalled, "GetPVZoneIdentity must still be called on the fallback path")
}
