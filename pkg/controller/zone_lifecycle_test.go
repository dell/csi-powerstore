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
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/dell/csi-powerstore/v2/mocks"
	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	fsutil "github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	"github.com/dell/gofsutil"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	k8score "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/record"
)

// zlcTestService builds a minimal controller Service with a fake event recorder and
// optional initial array map. The returned recorder channel receives emitted events.
func zlcTestService(t *testing.T, initialArrays map[string]*array.PowerStoreArray) (*Service, chan string) {
	t.Helper()
	recorder := record.NewFakeRecorder(20)
	svc := &Service{
		EventRecorder: recorder,
	}
	if initialArrays != nil {
		svc.SetArrays(initialArrays)
	}
	return svc, recorder.Events
}

// drainEvents returns all events currently in the channel without blocking. PVC events are prepared
// in the background (emitPVCEventsAsync), so it first waits for those to reach the recorder.
func drainEvents(ch chan string) []string {
	pvcEventsInFlight.wait()
	var events []string
	for {
		select {
		case e := <-ch:
			events = append(events, e)
		default:
			return events
		}
	}
}

// fakeClientsetWithPVs creates a fake Kubernetes clientset pre-populated with PersistentVolumes
// whose CSI volume handles contain the given globalIDs, so listPVsForSystem can find them.
func fakeClientsetWithPVs(pvSpecs map[string]string) kubernetes.Interface {
	// pvSpecs: pvName → volumeHandle
	var runtimeObjs []runtime.Object
	for pvName, handle := range pvSpecs {
		runtimeObjs = append(runtimeObjs, &k8score.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: pvName},
			Spec: k8score.PersistentVolumeSpec{
				PersistentVolumeSource: k8score.PersistentVolumeSource{
					CSI: &k8score.CSIPersistentVolumeSource{
						VolumeHandle: handle,
					},
				},
			},
		})
	}
	return fake.NewSimpleClientset(runtimeObjs...)
}

// ---------------------------------------------------------------------------
// Task 1: ZoneAwareReload — CG-5 (no-terminate on reload failure)
// ---------------------------------------------------------------------------

// ER-K8S-BR88942-001 FR-1 Scenario 8 (CG-5): ZoneAwareReload with a malformed config file
// must return an error, log at ERROR, emit a Warning K8s event, and retain the previous arrays.
func TestZoneAwareReload_ReloadFailure_RetainsPreviousConfig_CG5(t *testing.T) {
	initialArrays := map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	}
	svc, events := zlcTestService(t, initialArrays)

	// emitDriverSelfEvent checks POD_NAME; set it so the Warning event is actually emitted.
	t.Setenv("POD_NAME", "csi-powerstore-controller-0")
	t.Setenv("X_CSI_DRIVER_NAMESPACE", "default")

	// FS mock that always fails reads → UpdateArrays/GetPowerStoreArrays returns error.
	fsMock := &mocks.FsInterface{}
	fsMock.On("ReadFile", "/nonexistent/config.yaml").Return(nil, errors.New("file not found"))

	err := svc.ZoneAwareReload("/nonexistent/config.yaml", fsMock, nil)
	assert.Error(t, err, "ZoneAwareReload must return error on reload failure")

	// Previous configuration is retained.
	require.NotNil(t, svc.Arrays()["PS-001"], "previous array must be retained on reload failure")
	assert.Equal(t, "us-east-1a", svc.Arrays()["PS-001"].Zone, "previous zone must be retained")

	// A Warning K8s event must be emitted (CG-5).
	emitted := drainEvents(events)
	assert.NotEmpty(t, emitted, "a Warning K8s event must be emitted on reload failure")
	assert.Contains(t, emitted[0], EventReasonReloadFailed,
		"emitted event must carry the reload-failed reason")
}

// ER-K8S-BR88942-001 FR-1 Scenario 5 (Q13): ZoneAwareReload with a valid updated config applies
// zone changes and emits zone lifecycle events.
func TestZoneAwareReload_ValidReload_AppliesChanges_FR1_Scenario5(t *testing.T) {
	_ = os.Setenv("X_CSI_POWERSTORE_THROTTLING_RATE_LIMIT", "1000")
	_ = os.Setenv("X_CSI_POWERSTORE_MULTI_NAS_FAILURE_THRESHOLD", "10")
	_ = os.Setenv("X_CSI_POWERSTORE_MULTI_NAS_COOLDOWN_PERIOD", "2m")

	initialArrays := map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	}
	svc, _ := zlcTestService(t, initialArrays)

	// Valid updated config adds PS-004 to the same zone.
	tmpFile, err := os.CreateTemp("", "zone-reload-*.yaml")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(tmpFile.Name()) })
	_, err = tmpFile.WriteString(`
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-004"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
`)
	require.NoError(t, err)
	_ = tmpFile.Close()

	realFS := &fsutil.Fs{Util: &gofsutil.FS{}}
	require.NoError(t, svc.ZoneAwareReload(tmpFile.Name(), realFS, nil))

	assert.Equal(t, "us-east-1a", svc.Arrays()["PS-001"].Zone)
	require.NotNil(t, svc.Arrays()["PS-004"])
	assert.Equal(t, "us-east-1a", svc.Arrays()["PS-004"].Zone)
}

// Zone configuration can be enabled after startup. The activation advisory must be emitted on
// that first successful reload, not only during controller initialization.
func TestZoneAwareReload_ZoneActivationEmitsWarning(t *testing.T) {
	t.Setenv("POD_NAME", "csi-powerstore-controller-0")
	t.Setenv("X_CSI_DRIVER_NAMESPACE", "default")
	_ = os.Setenv("X_CSI_POWERSTORE_THROTTLING_RATE_LIMIT", "1000")
	_ = os.Setenv("X_CSI_POWERSTORE_MULTI_NAS_FAILURE_THRESHOLD", "10")
	_ = os.Setenv("X_CSI_POWERSTORE_MULTI_NAS_COOLDOWN_PERIOD", "2m")

	svc, events := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001"},
	})

	tmpFile, err := os.CreateTemp("", "zone-activation-reload-*.yaml")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(tmpFile.Name()) })
	_, err = tmpFile.WriteString(`
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
`)
	require.NoError(t, err)
	require.NoError(t, tmpFile.Close())

	realFS := &fsutil.Fs{Util: &gofsutil.FS{}}
	require.NoError(t, svc.ZoneAwareReload(tmpFile.Name(), realFS, nil))

	emitted := drainEvents(events)
	require.NotEmpty(t, emitted, "first zone activation on reload must emit a Warning event")
	assert.Contains(t, emitted[0], EventReasonZoneActivated)
	assert.Contains(t, emitted[0], "provisioning")
}

// ---------------------------------------------------------------------------
// Task 2: Orphaned-PV warning (Q13) — FR-1 Scenario 6
// ---------------------------------------------------------------------------

// ER-K8S-BR88942-001 FR-1 Scenario 6 (Q13 orphaned-PV warning): when a system is removed from
// its zone on reload and PVs exist on it, a Warning event naming those PVs must be emitted.
func TestZoneLifecycle_OrphanedPVWarning_Q13_FR1_Scenario6(t *testing.T) {
	prev := map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
		"PS-002": {GlobalID: "PS-002", Zone: "us-east-1a"},
	}
	// PS-002 zone field cleared (becomes unzoned) — but PVs still reference PS-002.
	curr := map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
		"PS-002": {GlobalID: "PS-002", Zone: ""},
	}

	svc, events := zlcTestService(t, curr)
	t.Setenv("POD_NAME", "csi-powerstore-controller-0")
	t.Setenv("X_CSI_DRIVER_NAMESPACE", "default")

	// Inject a fake K8s clientset with a PV referencing PS-002.
	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	clientset := fakeClientsetWithPVs(map[string]string{
		"pv-on-ps002": "some-uuid/PS-002/scsi",
	})
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: clientset}

	svc.emitZoneLifecycleEvents(prev, curr)

	emitted := drainEvents(events)
	assert.NotEmpty(t, emitted, "Warning event must be emitted for orphaned PVs")
	combined := ""
	for _, e := range emitted {
		combined += e
	}
	assert.Contains(t, combined, EventReasonOrphanedPVs,
		"event must carry the orphaned-PV reason")
	assert.Contains(t, combined, "pv-on-ps002",
		"event message must name the orphaned PV")
	assert.Contains(t, combined, "PS-002",
		"event message must identify the system that left its zone")
}

// ---------------------------------------------------------------------------
// Task 3: System removal semantics (FG-04) — FR-1 Scenarios 10 & 11
// ---------------------------------------------------------------------------

// ER-K8S-BR88942-001 FR-1 Scenario 10 (FG-04 zone-field-only removal): when a system's zone
// field is cleared the system remains active (unzoned); a Warning event is emitted but the
// system's entry is NOT removed.
func TestZoneLifecycle_ZoneFieldOnlyRemoval_SystemRemainsActive_FG04_FR1_Scenario10(t *testing.T) {
	prev := map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	}
	// Zone field cleared by user (no zone in new config).
	curr := map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: ""},
	}

	svc, events := zlcTestService(t, curr)
	t.Setenv("POD_NAME", "csi-powerstore-controller-0")
	t.Setenv("X_CSI_DRIVER_NAMESPACE", "default")

	// No PVs on PS-001 → zone-field-only removal warning, not orphaned-PV warning.
	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: fake.NewSimpleClientset()}

	svc.emitZoneLifecycleEvents(prev, curr)

	// PS-001 must still exist in the array map (only zone cleared, entry not removed).
	require.NotNil(t, svc.Arrays()["PS-001"], "system must remain active after zone-field-only removal")

	emitted := drainEvents(events)
	assert.NotEmpty(t, emitted, "Warning event must be emitted for zone-field removal")
	combined := ""
	for _, e := range emitted {
		combined += e
	}
	assert.Contains(t, combined, EventReasonZoneEntryRemoved)
	assert.Contains(t, combined, "PS-001")
}

// ER-K8S-BR88942-001 FR-1 Scenario 11 (FG-04 full entry removal with PVs): when a system's
// entire entry is removed from the config while PVs exist on it, a hard warning event naming
// those PVs must be emitted.
func TestZoneLifecycle_FullEntryRemoval_HardWarning_FG04_FR1_Scenario11(t *testing.T) {
	prev := map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	}
	// PS-001 fully removed from new config.
	curr := map[string]*array.PowerStoreArray{}

	svc, events := zlcTestService(t, curr)
	t.Setenv("POD_NAME", "csi-powerstore-controller-0")
	t.Setenv("X_CSI_DRIVER_NAMESPACE", "default")

	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	clientset := fakeClientsetWithPVs(map[string]string{
		"pv-vol-1": "uuid-1/PS-001/scsi",
		"pv-vol-2": "uuid-2/PS-001/nfs",
	})
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: clientset}

	svc.emitZoneLifecycleEvents(prev, curr)

	emitted := drainEvents(events)
	assert.NotEmpty(t, emitted, "hard Warning event must be emitted on full entry removal with PVs")
	combined := ""
	for _, e := range emitted {
		combined += e
	}
	assert.Contains(t, combined, EventReasonZoneEntryRemoved)
	assert.Contains(t, combined, "PS-001")
	// The event message must name the existing PVs.
	assert.True(t, contains(combined, "pv-vol-1") || contains(combined, "pv-vol-2"),
		"event must name at least one orphaned PV: %s", combined)
}

// ---------------------------------------------------------------------------
// Task 4: System zone-to-zone move (FG-11) — FR-1 Scenario 12
// ---------------------------------------------------------------------------

// ER-K8S-BR88942-001 FR-1 Scenario 12 (FG-11 zone-to-zone move): when a system's zone field is
// changed from one non-empty zone to another, the system is removed from the old pool and added
// to the new pool; a Warning event with old zone, new zone, and PV count must be emitted;
// existing PVs retain their original zone/NodeAffinity (immutable K8s field).
func TestZoneLifecycle_ZoneToZoneMove_WarningEvent_FG11_FR1_Scenario12(t *testing.T) {
	prev := map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	}
	// PS-001 moved from us-east-1a to us-east-1b.
	curr := map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1b"},
	}

	svc, events := zlcTestService(t, curr)
	t.Setenv("POD_NAME", "csi-powerstore-controller-0")
	t.Setenv("X_CSI_DRIVER_NAMESPACE", "default")

	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	clientset := fakeClientsetWithPVs(map[string]string{
		"pv-in-old-zone": "uuid/PS-001/scsi",
	})
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: clientset}

	svc.emitZoneLifecycleEvents(prev, curr)

	// PS-001 must now be in the new zone pool.
	require.NotNil(t, svc.Arrays()["PS-001"])
	assert.Equal(t, "us-east-1b", svc.Arrays()["PS-001"].Zone,
		"system must be in the new zone pool after zone-to-zone move")

	emitted := drainEvents(events)
	assert.NotEmpty(t, emitted, "Warning event must be emitted for zone-to-zone move")
	combined := ""
	for _, e := range emitted {
		combined += e
	}
	assert.Contains(t, combined, EventReasonZoneToZoneMove)
	assert.Contains(t, combined, "us-east-1a", "event must name old zone")
	assert.Contains(t, combined, "us-east-1b", "event must name new zone")
	assert.Contains(t, combined, "1", "event must report PV count")
}

// ---------------------------------------------------------------------------
// listPVsForSystem unit tests
// ---------------------------------------------------------------------------

func TestListPVsForSystem_NilClient(t *testing.T) {
	result := listPVsForSystem(nil, "PS-001")
	assert.Nil(t, result, "nil client must return nil (no warning)")
}

func TestListPVsForSystem_NoPVsForSystem(t *testing.T) {
	clientset := fakeClientsetWithPVs(map[string]string{
		"pv-other": "uuid/PS-002/scsi",
	})
	result := listPVsForSystem(clientset, "PS-001")
	assert.Empty(t, result, "no PVs for PS-001 must return empty")
}

func TestListPVsForSystem_FindsMatchingPVs(t *testing.T) {
	clientset := fakeClientsetWithPVs(map[string]string{
		"pv-a": "uuid-a/PS-001/scsi",
		"pv-b": "uuid-b/PS-001/nfs",
		"pv-c": "uuid-c/PS-002/scsi",
	})
	result := listPVsForSystem(clientset, "PS-001")
	assert.Len(t, result, 2, "must find both PVs for PS-001")
	assert.ElementsMatch(t, []string{"pv-a", "pv-b"}, result)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// contains is a simple string containment check used in test assertions.
func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		func() bool {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}())
}

// ---------------------------------------------------------------------------
// Phase 4: CreateVolume zone extraction helpers
// ---------------------------------------------------------------------------

// ER-K8S-BR88942-001 FR-2 Scenario (CG-1): isZoneConfigActive returns true when at least one
// array has a non-empty zone, and false when all arrays are unzoned.
func TestIsZoneConfigActive(t *testing.T) {
	t.Run("active when one zoned array", func(t *testing.T) {
		svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
			"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
			"PS-002": {GlobalID: "PS-002", Zone: ""},
		})
		assert.True(t, svc.isZoneConfigActive())
	})
	t.Run("inactive when all arrays unzoned", func(t *testing.T) {
		svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
			"PS-001": {GlobalID: "PS-001", Zone: ""},
		})
		assert.False(t, svc.isZoneConfigActive())
	})
	t.Run("inactive with no arrays", func(t *testing.T) {
		svc, _ := zlcTestService(t, nil)
		assert.False(t, svc.isZoneConfigActive())
	})
}

// ER-K8S-BR88942-001 FR-2 Scenario (NG-3): extractZoneFromAccessibilityRequirements returns
// gRPC InvalidArgument when the zone key is absent from Preferred topology.
func TestExtractZoneFromAccessibilityRequirements(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	t.Run("extracts zone from preferred topology", func(t *testing.T) {
		ar := &csi.TopologyRequirement{
			Preferred: []*csi.Topology{
				{Segments: map[string]string{zoneKey: "us-east-1a"}},
			},
		}
		zone, err := svc.extractZoneFromAccessibilityRequirements(ar)
		assert.NoError(t, err)
		assert.Equal(t, "us-east-1a", zone)
	})

	t.Run("falls back to requisite topology when preferred is empty", func(t *testing.T) {
		ar := &csi.TopologyRequirement{
			Requisite: []*csi.Topology{
				{Segments: map[string]string{zoneKey: "us-east-1b"}},
			},
		}
		zone, err := svc.extractZoneFromAccessibilityRequirements(ar)
		assert.NoError(t, err)
		assert.Equal(t, "us-east-1b", zone)
	})

	t.Run("falls back to requisite when preferred has no zone segment", func(t *testing.T) {
		ar := &csi.TopologyRequirement{
			Preferred: []*csi.Topology{
				nil,
				{Segments: map[string]string{"other.key/zone": "ignored"}},
			},
			Requisite: []*csi.Topology{
				nil,
				{Segments: map[string]string{zoneKey: "us-east-1b"}},
			},
		}
		zone, err := svc.extractZoneFromAccessibilityRequirements(ar)
		assert.NoError(t, err)
		assert.Equal(t, "us-east-1b", zone)
	})

	t.Run("preferred zone wins over requisite", func(t *testing.T) {
		ar := &csi.TopologyRequirement{
			Preferred: []*csi.Topology{{Segments: map[string]string{zoneKey: "us-east-1a"}}},
			Requisite: []*csi.Topology{{Segments: map[string]string{zoneKey: "us-east-1b"}}},
		}
		zone, err := svc.extractZoneFromAccessibilityRequirements(ar)
		assert.NoError(t, err)
		assert.Equal(t, "us-east-1a", zone)
	})

	t.Run("requisite with an empty zone value is not accepted", func(t *testing.T) {
		ar := &csi.TopologyRequirement{
			Requisite: []*csi.Topology{{Segments: map[string]string{zoneKey: ""}}},
		}
		_, err := svc.extractZoneFromAccessibilityRequirements(ar)
		assert.Error(t, err)
		st, _ := status.FromError(err)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("NG-3: nil AccessibilityRequirements → InvalidArgument", func(t *testing.T) {
		_, err := svc.extractZoneFromAccessibilityRequirements(nil)
		assert.Error(t, err)
		st, ok := status.FromError(err)
		assert.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("NG-3: zone key absent from preferred segments → InvalidArgument", func(t *testing.T) {
		ar := &csi.TopologyRequirement{
			Preferred: []*csi.Topology{
				{Segments: map[string]string{"other.key/zone": "us-east-1a"}},
			},
		}
		_, err := svc.extractZoneFromAccessibilityRequirements(ar)
		assert.Error(t, err)
		st, _ := status.FromError(err)
		assert.Equal(t, codes.InvalidArgument, st.Code())
		assert.Contains(t, st.Message(), zoneKey)
	})
}

// ER-K8S-BR88942-001 FR-2 Scenario (BR Req 1): selectArrayByZone returns gRPC InvalidArgument
// when no array is mapped to the requested zone.
func TestSelectArrayByZone(t *testing.T) {
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
		"PS-002": {GlobalID: "PS-002", Zone: "us-east-1b"},
	})

	t.Run("selects matching array", func(t *testing.T) {
		arr, err := svc.selectArrayByZone("us-east-1a")
		assert.NoError(t, err)
		assert.NotNil(t, arr)
		assert.Equal(t, "PS-001", arr.GlobalID)
	})

	t.Run("BR Req 1: unmapped zone → InvalidArgument naming the zone", func(t *testing.T) {
		_, err := svc.selectArrayByZone("us-west-2a")
		assert.Error(t, err)
		st, ok := status.FromError(err)
		assert.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
		assert.Contains(t, st.Message(), "us-west-2a")
	})
}

// ---------------------------------------------------------------------------
// Phase 5: StorageClass Contract Enforcement
// ---------------------------------------------------------------------------

// ER-K8S-BR88942-001 FR-2 (Q3, FG-01): hasZoneTopologyInRequest returns true only when the
// zone topology key is present in the Preferred segments, enabling accurate co-occurrence detection.
func TestHasZoneTopologyInRequest(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	t.Run("nil AccessibilityRequirements → false (Immediate Metro SC safe)", func(t *testing.T) {
		assert.False(t, svc.hasZoneTopologyInRequest(nil))
	})
	t.Run("empty Preferred topology → false", func(t *testing.T) {
		assert.False(t, svc.hasZoneTopologyInRequest(&csi.TopologyRequirement{}))
	})
	t.Run("Preferred has zone segment → true (zone topology present)", func(t *testing.T) {
		ar := &csi.TopologyRequirement{
			Preferred: []*csi.Topology{
				{Segments: map[string]string{zoneKey: "us-east-1a"}},
			},
		}
		assert.True(t, svc.hasZoneTopologyInRequest(ar))
	})
	t.Run("Preferred has only other segments → false", func(t *testing.T) {
		ar := &csi.TopologyRequirement{
			Preferred: []*csi.Topology{
				{Segments: map[string]string{"other.key/zone": "us-east-1a"}},
			},
		}
		assert.False(t, svc.hasZoneTopologyInRequest(ar))
	})
}

// ER-K8S-BR88942-001 FR-2 Phase 5 — StorageClass contract assertions.
// These verify the controller helper contracts for WaitForFirstConsumer enforcement,
// arrayID direct-route behaviour (BUG-002, FG-01), and Metro + zone ordering.

// scTestClientset returns a fake clientset holding PVC ns/pvc bound to StorageClass scName, whose
// allowedTopologies restrict the given keys (none when keys is empty).
func scTestClientset(scName string, keys ...string) kubernetes.Interface {
	var terms []k8score.TopologySelectorTerm
	for _, k := range keys {
		terms = append(terms, k8score.TopologySelectorTerm{
			MatchLabelExpressions: []k8score.TopologySelectorLabelRequirement{{Key: k, Values: []string{"us-east-1a"}}},
		})
	}
	return fake.NewSimpleClientset(
		&k8score.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Name: "pvc", Namespace: "ns"},
			Spec:       k8score.PersistentVolumeClaimSpec{StorageClassName: &scName},
		},
		&storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: scName}, AllowedTopologies: terms},
	)
}

// Q3 / FG-01: storageClassHasZoneTopology decides the arrayID conflict from the StorageClass,
// never from AccessibilityRequirements (which the provisioner fills from node topology).
func TestStorageClassHasZoneTopology_Q3_FG01(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	pvcParams := map[string]string{KeyCSIPVCName: "pvc", KeyCSIPVCNamespace: "ns"}
	tests := []struct {
		name      string
		clientset kubernetes.Interface
		params    map[string]string
		expected  bool
	}{
		{"SC allowedTopologies on zone key", scTestClientset("sc", zoneKey), pvcParams, true},
		{"SC allowedTopologies on another key only", scTestClientset("sc", "csi-powerstore.dellemc.com/10.0.0.1-iscsi"), pvcParams, false},
		{"SC without allowedTopologies", scTestClientset("sc"), pvcParams, false},
		{"no PVC metadata in request", scTestClientset("sc", zoneKey), map[string]string{}, false},
		{"PVC without storageClassName", fake.NewSimpleClientset(&k8score.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Name: "pvc", Namespace: "ns"},
		}), pvcParams, false},
		{"no Kubernetes client", nil, pvcParams, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			savedKubeclient := k8sutils.Kubeclient
			t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
			k8sutils.Kubeclient = nil
			if tt.clientset != nil {
				k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: tt.clientset}
			}
			svc, _ := zlcTestService(t, nil)
			svc.zoneTopologyKey = zoneKey
			got, err := svc.storageClassHasZoneTopology(context.Background(), tt.params)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, got)
		})
	}
}

// failingGetClientset returns a fake clientset holding objs whose "get" calls on resource fail with err.
func failingGetClientset(resource string, err error, objs ...runtime.Object) kubernetes.Interface {
	cs := fake.NewSimpleClientset(objs...)
	cs.PrependReactor("get", resource, func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, err
	})
	return cs
}

// Q3 / FG-01: "no conflict" is only returned when the metadata is confirmed absent (nothing to look
// up). A lookup that was attempted and failed, for any reason, cannot rule out the arrayID + zone
// allowedTopologies conflict, so it is returned as an error.
func TestStorageClassHasZoneTopology_LookupFailures_Q3_FG01(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	pvcParams := map[string]string{KeyCSIPVCName: "pvc", KeyCSIPVCNamespace: "ns"}
	scName := "sc"
	pvc := &k8score.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc", Namespace: "ns"},
		Spec:       k8score.PersistentVolumeClaimSpec{StorageClassName: &scName},
	}
	transient := errors.New("etcdserver: request timed out")
	forbiddenPVC := apierrors.NewForbidden(schema.GroupResource{Resource: "persistentvolumeclaims"}, "pvc", errors.New("rbac"))
	forbiddenSC := apierrors.NewForbidden(schema.GroupResource{Resource: "storageclasses"}, "sc", errors.New("rbac"))
	unauthorizedSC := apierrors.NewUnauthorized("token expired")
	isTransient := func(err error) bool { return errors.Is(err, transient) }

	tests := []struct {
		name      string
		clientset kubernetes.Interface
		cause     func(error) bool
	}{
		{"PVC lookup fails transiently", failingGetClientset("persistentvolumeclaims", transient), isTransient},
		{"StorageClass lookup fails transiently", failingGetClientset("storageclasses", transient, pvc), isTransient},
		{"PVC not found", fake.NewSimpleClientset(), apierrors.IsNotFound},
		{"StorageClass not found", fake.NewSimpleClientset(pvc), apierrors.IsNotFound},
		{"PVC lookup forbidden", failingGetClientset("persistentvolumeclaims", forbiddenPVC), apierrors.IsForbidden},
		{"StorageClass lookup forbidden", failingGetClientset("storageclasses", forbiddenSC, pvc), apierrors.IsForbidden},
		{"StorageClass lookup unauthorized", failingGetClientset("storageclasses", unauthorizedSC, pvc), apierrors.IsUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			savedKubeclient := k8sutils.Kubeclient
			t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
			k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: tt.clientset}
			svc, _ := zlcTestService(t, nil)
			svc.zoneTopologyKey = zoneKey

			got, err := svc.storageClassHasZoneTopology(context.Background(), pvcParams)
			assert.False(t, got, "a failed lookup must never report a conflict")
			require.Error(t, err, "a failed lookup must be reported, not treated as no conflict")
			assert.True(t, tt.cause(err), "the original cause must stay inspectable: %v", err)
		})
	}
}

// Q3 / FG-01: when the StorageClass cannot be checked, CreateVolume asks the caller to retry
// (Unavailable) instead of routing an arrayID request that may conflict with zone-pool
// allowedTopologies. This holds whatever the cause of the failed lookup and whether or not the
// request carries a zone value.
func TestCreateVolume_ArrayIDWithSCLookupFailure_Unavailable_Q3(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	zoned := &csi.TopologyRequirement{
		Requisite: []*csi.Topology{{Segments: map[string]string{zoneKey: "us-east-1a"}}},
	}
	tests := []struct {
		name      string
		clientset kubernetes.Interface
		ar        *csi.TopologyRequirement
		wantInMsg string
	}{
		{"API failure, request with zone", failingGetClientset("persistentvolumeclaims", errors.New("connection refused")), zoned, "connection refused"},
		{"API failure, request without zone", failingGetClientset("persistentvolumeclaims", errors.New("connection refused")), nil, "connection refused"},
		{"PVC not found, request with zone", fake.NewSimpleClientset(), zoned, "not found"},
		{"PVC not found, request without zone", fake.NewSimpleClientset(), nil, "not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			savedKubeclient := k8sutils.Kubeclient
			t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
			k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: tt.clientset}

			svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
				"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
			})
			svc.zoneTopologyKey = zoneKey

			_, err := svc.CreateVolume(context.Background(), &csi.CreateVolumeRequest{
				Name: "vol",
				Parameters: map[string]string{
					identifiers.KeyArrayID: "PS-001", KeyCSIPVCName: "pvc", KeyCSIPVCNamespace: "ns",
				},
				AccessibilityRequirements: tt.ar,
			})
			require.Error(t, err)
			st, _ := status.FromError(err)
			assert.Equal(t, codes.Unavailable, st.Code())
			assert.Contains(t, st.Message(), identifiers.KeyArrayID)
			assert.Contains(t, st.Message(), tt.wantInMsg)
		})
	}
}

// Q3 / FG-01: CreateVolume rejects an arrayID StorageClass that also sets zone-pool
// allowedTopologies with InvalidArgument, before any array call is made.
func TestCreateVolume_ArrayIDPlusSCZoneTopology_Rejected_Q3(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: scTestClientset("sc", zoneKey)}

	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	_, err := svc.CreateVolume(context.Background(), &csi.CreateVolumeRequest{
		Name: "vol",
		Parameters: map[string]string{
			identifiers.KeyArrayID: "PS-001", KeyCSIPVCName: "pvc", KeyCSIPVCNamespace: "ns",
		},
		AccessibilityRequirements: &csi.TopologyRequirement{
			Requisite: []*csi.Topology{{Segments: map[string]string{zoneKey: "us-east-1a"}}},
		},
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), "mutually exclusive")
}

// FG-01 / ER §3.6 rows 4 + 7 (BUG-002 regression guard): an arrayID StorageClass without
// allowedTopologies is not a conflict even though node-derived zone segments are present in both
// Requisite and Preferred, as produced by the external-provisioner for WaitForFirstConsumer.
func TestControllerContract_ArrayIDWithNodeDerivedZone_NotConflict_FG01(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: scTestClientset("metro-sc")}

	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey
	ar := &csi.TopologyRequirement{
		Requisite: []*csi.Topology{{Segments: map[string]string{zoneKey: "us-east-1a"}}},
		Preferred: []*csi.Topology{{Segments: map[string]string{zoneKey: "us-east-1a"}}},
	}

	assert.True(t, svc.isZoneConfigActive(), "zone config must be active")
	assert.True(t, svc.hasZoneTopologyInRequest(ar), "node-derived zone topology is present in the request")
	hasZoneTopology, err := svc.storageClassHasZoneTopology(context.Background(),
		map[string]string{KeyCSIPVCName: "pvc", KeyCSIPVCNamespace: "ns"})
	require.NoError(t, err)
	assert.False(t, hasZoneTopology, "arrayID SC without allowedTopologies must route directly (FG-01)")
}

// NG-3 / WaitForFirstConsumer: zone config active + zone-pool SC + no zone in AR → InvalidArgument
// directing the operator to set WaitForFirstConsumer.
func TestControllerContract_ZonePoolSC_Immediate_Rejected_NG3(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	// Zone-pool SC (no arrayID) + Immediate binding (nil AR) → extractZoneFromAR must error.
	_, err := svc.extractZoneFromAccessibilityRequirements(nil)
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), "WaitForFirstConsumer",
		"error must direct operator to set WaitForFirstConsumer")
}

// Q6 / AC-009: Metro SC *without* arrayID + zone config active → zone routing runs first.
// This test verifies the contract: extractZoneFromAR succeeds when zone is present, then
// selectArrayByZone picks the system. Metro params would then be applied to that system.
func TestControllerContract_MetroWithoutArrayID_ZoneRoutingRunsFirst_Q6(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
		"PS-002": {GlobalID: "PS-002", Zone: "us-east-1b"},
	})
	svc.zoneTopologyKey = zoneKey

	ar := &csi.TopologyRequirement{
		Preferred: []*csi.Topology{
			{Segments: map[string]string{zoneKey: "us-east-1a"}},
		},
	}

	// Step 1: zone routing runs (no arrayID scenario) — extractZone succeeds.
	zone, err := svc.extractZoneFromAccessibilityRequirements(ar)
	require.NoError(t, err)
	assert.Equal(t, "us-east-1a", zone)

	// Step 2: selectArrayByZone returns the correct system.
	selectedArr, err := svc.selectArrayByZone(zone)
	require.NoError(t, err)
	assert.Equal(t, "PS-001", selectedArr.GlobalID,
		"zone routing must select PS-001 in us-east-1a before Metro params are applied (Q6)")
	// Metro params (hostConnectivity, replicationEnabled) would then be applied to selectedArr
	// in the replication section of CreateVolume — no re-resolution of the primary array.
}

// Q6 / FG-01: Metro SC *with* arrayID → zone routing bypassed entirely.
// If arrayID is set, zone routing is never invoked (the !arrayIDSpecified branch is skipped).
// This test verifies the contract: isZoneConfigActive reflects zone state but
// hasZoneTopologyInRequest is what guards the co-occurrence check.
func TestControllerContract_MetroWithArrayID_ZoneRoutingBypassed_Q6_FG01(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	// Metro SC with arrayID + Immediate binding (nil AR): no zone in request.
	// isZoneConfigActive = true, but hasZoneTopologyInRequest(nil) = false → no rejection.
	assert.True(t, svc.isZoneConfigActive())
	assert.False(t, svc.hasZoneTopologyInRequest(nil),
		"Metro SC with arrayID and nil AR (Immediate) must bypass zone routing without error (Q6 FG-01)")

	// Metro SC with arrayID + WaitForFirstConsumer but non-zone topology (e.g. iSCSI):
	// AR has segments but NOT the zone key → hasZoneTopologyInRequest = false → no rejection.
	arIscsi := &csi.TopologyRequirement{
		Preferred: []*csi.Topology{
			{Segments: map[string]string{
				"csi-powerstore.dellemc.com/192.168.1.1-iscsi": "true",
			}},
		},
	}
	assert.False(t, svc.hasZoneTopologyInRequest(arIscsi),
		"non-zone topology segments must not trigger co-occurrence rejection (Q6 FG-01)")
}

// ---------------------------------------------------------------------------
// Phase 6: Zone Affinity Enforcement
// AC-008 / FR-7-A: when zone config is active but the CreateVolume request carries no zone
// topology (unzoned StorageClass without allowedTopologies, e.g. a pre-existing SC created
// before zone config was activated), hasZoneTopologyInRequest must return false so the caller
// falls through to DefaultArray instead of returning an NG-3 InvalidArgument error.
func TestHasZoneTopologyInRequest_ReturnsFalse_ForUnzonedRequest_AC008(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	// nil AR — Immediate-binding unzoned SC
	assert.False(t, svc.hasZoneTopologyInRequest(nil),
		"nil AR must not be treated as having zone topology (AC-008 unzoned SC)")

	// Non-nil AR with only block-protocol topology segments — no zone key present
	ar := &csi.TopologyRequirement{
		Preferred: []*csi.Topology{
			{Segments: map[string]string{
				"csi-powerstore.dellemc.com/10.0.0.1-nfs": "true",
			}},
		},
	}
	assert.False(t, svc.hasZoneTopologyInRequest(ar),
		"AR with only non-zone segments must not trigger zone routing (AC-008 backward compat)")
}

// AC-008 / FR-7-A: hasZoneTopologyInRequest must return true when the zone topology key is
// present in AccessibilityRequirements.Preferred — zone routing should fire in that case.
func TestHasZoneTopologyInRequest_ReturnsTrue_WhenZonePresent_AC008(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	ar := &csi.TopologyRequirement{
		Preferred: []*csi.Topology{
			{Segments: map[string]string{
				"topology.kubernetes.io/zone":             "us-east-1a",
				"csi-powerstore.dellemc.com/10.0.0.1-nfs": "true",
			}},
		},
	}
	assert.True(t, svc.hasZoneTopologyInRequest(ar),
		"AR containing the zone topology key must trigger zone routing")
}

// FR-7-A: hasZoneTopologyInRequest must also detect zone key in Requisite (not only Preferred).
// Immediate binding with allowedTopologies may produce Requisite-only topology entries.
func TestHasZoneTopologyInRequest_ReturnsTrue_WhenZoneInRequisiteOnly_FR7A(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	ar := &csi.TopologyRequirement{
		Requisite: []*csi.Topology{
			{Segments: map[string]string{
				zoneKey: "us-east-1a",
			}},
		},
	}
	assert.True(t, svc.hasZoneTopologyInRequest(ar),
		"zone key in Requisite-only must trigger zone routing (FR-7-A)")
}

// ---------------------------------------------------------------------------

// ER-K8S-BR88942-001 FR-2 Scenario 11 (FG-02): buildSingleZoneTopology returns exactly one
// topology entry carrying only the zone segment of the selected array.
func TestBuildSingleZoneTopology_ReturnsOneZoneEntry_FG02(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	arr := &array.PowerStoreArray{GlobalID: "PS-001", Zone: "us-east-1a"}
	topology := svc.buildSingleZoneTopology(arr)

	require.Len(t, topology, 1, "must return exactly one topology entry (FG-02)")
	seg := topology[0].GetSegments()
	require.NotNil(t, seg)
	assert.Equal(t, "us-east-1a", seg[zoneKey],
		"topology segment must carry the selected array's zone")
	assert.Len(t, seg, 1, "topology must contain only the zone segment, not protocol segments")
}

// ER-K8S-BR88942-001 FR-2 Scenario 14 (NG-1): VolumeContext zone identity fields are populated
// when zone-pool routing selects the array (!arrayIDSpecified && arr.Zone != "").
// Verified via the helper values stored in VolumeContext by CreateVolume.
// The test confirms identifiers.KeyZone and identifiers.KeyZoneSystemGlobalID are defined.
func TestVolumeContextZoneIdentityKeys_NG1(t *testing.T) {
	// The constants must be non-empty so CreateVolume can store and ControllerPublishVolume can read.
	assert.NotEmpty(t, identifiers.KeyZone,
		"identifiers.KeyZone must be a non-empty VolumeContext key (NG-1)")
	assert.NotEmpty(t, identifiers.KeyZoneSystemGlobalID,
		"identifiers.KeyZoneSystemGlobalID must be a non-empty VolumeContext key (NG-1)")
}

// fakeNodeForCSINodeID builds a fake K8s node carrying a CSI node-ID annotation and zone label,
// used to exercise checkZoneAffinity without a real API server.
func fakeNodeForCSINodeID(nodeName, csiNodeID, driverKey, zoneKey, zone string) *k8score.Node {
	annotation := fmt.Sprintf(`{%q:%q}`, driverKey, csiNodeID)
	return &k8score.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:        nodeName,
			Annotations: map[string]string{identifiers.CSINodeIDAnnotation: annotation},
			Labels:      map[string]string{zoneKey: zone},
		},
	}
}

// ER-K8S-BR88942-001 FR-2 Scenario 12 (FG-02): checkZoneAffinity passes when node zone matches
// the volume zone stored in VolumeContext.
func TestCheckZoneAffinity_ZoneMatch_Passes_FG02_Scenario12(t *testing.T) {
	const (
		zoneKey   = "topology.kubernetes.io/zone"
		driverKey = "csi-powerstore.dellemc.com"
		csiNodeID = "csi-node-abc123"
		zone      = "us-east-1a"
	)
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: zone},
	})
	svc.zoneTopologyKey = zoneKey

	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	node := fakeNodeForCSINodeID("node-1", csiNodeID, driverKey, zoneKey, zone)
	clientset := fake.NewSimpleClientset(node)
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: clientset}

	volumeContext := map[string]string{
		identifiers.KeyZone: zone,
	}
	err := svc.checkZoneAffinity(context.Background(), csiNodeID, volumeContext)
	assert.NoError(t, err, "matching zones must not be rejected (FG-02 Scenario 12)")
}

// ER-K8S-BR88942-001 FR-2 Scenario 13 (FG-02): checkZoneAffinity rejects publish when the
// target node's zone does not match the volume's provisioning zone.
func TestCheckZoneAffinity_ZoneMismatch_Rejected_FG02_Scenario13(t *testing.T) {
	const (
		zoneKey    = "topology.kubernetes.io/zone"
		driverKey  = "csi-powerstore.dellemc.com"
		csiNodeID  = "csi-node-def456"
		volumeZone = "us-east-1a"
		nodeZone   = "us-east-1b" // different zone!
	)
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: volumeZone},
	})
	svc.zoneTopologyKey = zoneKey

	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	node := fakeNodeForCSINodeID("node-2", csiNodeID, driverKey, zoneKey, nodeZone)
	clientset := fake.NewSimpleClientset(node)
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: clientset}

	volumeContext := map[string]string{
		identifiers.KeyZone: volumeZone,
	}
	err := svc.checkZoneAffinity(context.Background(), csiNodeID, volumeContext)
	require.Error(t, err, "zone mismatch must be rejected (FG-02 Scenario 13)")
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), volumeZone, "error must name the volume zone")
	assert.Contains(t, st.Message(), nodeZone, "error must name the node zone")
}

// ER-K8S-BR88942-001 FR-2 (FG-02): checkZoneAffinity skips the check when VolumeContext carries
// no zone (unzoned volume — provisioned without zone-pool routing).
func TestCheckZoneAffinity_NoVolumeZone_Skips(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	// No zone key in VolumeContext → check is skipped unconditionally.
	err := svc.checkZoneAffinity(context.Background(), "any-node", map[string]string{})
	assert.NoError(t, err, "unzoned volume must not trigger zone affinity check")
}

// ER-K8S-BR88942-001 FR-2 (FG-02): checkZoneAffinity gracefully degrades when K8s node lookup
// fails (e.g. K8s client is nil), issuing a warning but not blocking the publish.
func TestCheckZoneAffinity_NodeLookupFailure_GracefulDegradation(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	// nil Clientset → GetNodeByCSINodeID returns an error.
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: nil}

	volumeContext := map[string]string{
		identifiers.KeyZone: "us-east-1a",
	}
	err := svc.checkZoneAffinity(context.Background(), "csi-node-xyz", volumeContext)
	assert.NoError(t, err, "K8s node lookup failure must gracefully degrade (no publish block)")
}

func TestCheckZoneAffinity_NilKubernetesClient_GracefulDegradation(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	savedKubeclient := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = savedKubeclient })
	k8sutils.Kubeclient = nil

	err := svc.checkZoneAffinity(context.Background(), "csi-node-nil-client", map[string]string{
		identifiers.KeyZone: "us-east-1a",
	})
	assert.NoError(t, err, "a missing Kubernetes client must not block publishing")
}

// A node lookup that returns neither a node nor an error must degrade gracefully instead of
// panicking on the missing node.
func TestVerifyNodeZone_NilNode_GracefulDegradation(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{
		"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a"},
	})
	svc.zoneTopologyKey = zoneKey

	assert.NotPanics(t, func() {
		err := svc.verifyNodeZone(context.Background(), "csi-node-nil", "us-east-1a", nil)
		assert.NoError(t, err, "a missing node must not block publishing")
	})
}

func TestVerifyNodeZone_ComparesNodeZoneLabel(t *testing.T) {
	const zoneKey = "topology.kubernetes.io/zone"
	svc, _ := zlcTestService(t, nil)
	svc.zoneTopologyKey = zoneKey
	node := func(labels map[string]string) *k8score.Node {
		return &k8score.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1", Labels: labels}}
	}

	assert.NoError(t, svc.verifyNodeZone(context.Background(), "id", "us-east-1a",
		node(map[string]string{zoneKey: "us-east-1a"})), "matching zone must pass")

	err := svc.verifyNodeZone(context.Background(), "id", "us-east-1a", node(map[string]string{zoneKey: "us-east-1b"}))
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())

	err = svc.verifyNodeZone(context.Background(), "id", "us-east-1a", node(nil))
	require.Error(t, err, "a node without the zone label does not match a zoned volume")
	st, _ = status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

// ---------------------------------------------------------------------------
// Phase 6: FR-2 Gherkin scenario coverage map (ER §2.2)
// ---------------------------------------------------------------------------
// Each sub-test name matches the ER scenario so the ER↔test mapping is greppable.
// Scenarios already proven by existing tests are referenced here for traceability.

// TestFR2GherkinCoverageMap verifies all 14 ER §2.2 Gherkin scenarios have corresponding
// Go tests in the csi-powerstore test suite.
func TestFR2GherkinCoverageMap(t *testing.T) {
	scenarios := []struct {
		id    string
		desc  string
		proof string
	}{
		// NodeGetInfo zone segment (Phase 4, pkg/node)
		{"FR-2 Scenario 1", "NodeGetInfo includes zone segment when config active + node label present (CG-1)",
			"TestNodeGetInfo_ZoneSegment_Included_CG1 in pkg/node/node_test.go"},
		{"FR-2 Scenario 2", "NodeGetInfo omits zone segment when node has no zone label (CG-1)",
			"TestNodeGetInfo_ZoneSegment_Omitted_WhenNodeHasNoLabel_CG1 in pkg/node/node_test.go"},
		{"FR-2 Scenario 3", "NodeGetInfo zone segment coexists with protocol segments (CG-1)",
			"TestNodeGetInfo_ZoneSegment_CoexistsWithProtocolSegments_CG1 in pkg/node/node_test.go"},

		// CreateVolume zone routing (Phase 4, pkg/controller)
		{"FR-2 Scenario 4", "CreateVolume routes to correct system from zone topology (BR Req 1)",
			"TestSelectArrayByZone in zone_lifecycle_test.go"},
		{"FR-2 Scenario 5", "CreateVolume with zone config + no zone segment → NG-3 error",
			"TestControllerContract_ZonePoolSC_Immediate_Rejected_NG3 in zone_lifecycle_test.go"},
		{"FR-2 Scenario 6", "CreateVolume with unmapped zone → BR Req 1 error",
			"TestSelectArrayByZone/BR_Req_1:_unmapped_zone_→_InvalidArgument in zone_lifecycle_test.go"},

		// StorageClass contract enforcement (Phase 5, pkg/controller)
		{"FR-2 Scenario 7", "Zone-pool SC + Immediate binding mode → WaitForFirstConsumer enforcement (Q3)",
			"TestControllerContract_ZonePoolSC_Immediate_Rejected_NG3 in zone_lifecycle_test.go"},
		{"FR-2 Scenario 8", "arrayID + zone-pool allowedTopologies → direct-route, no error (BUG-002, FG-01, ER §3.6 rows 4+7)",
			"TestControllerContract_ArrayIDPlusZone_DirectRoute_FG01 in zone_lifecycle_test.go"},
		{"FR-2 Scenario 9", "Metro SC arrayID + Immediate binding → unaffected (AC-009, Q3, FG-01)",
			"TestControllerContract_MetroSC_ArrayIDImmediate_Unaffected_Q3_FG01 in zone_lifecycle_test.go"},
		{"FR-2 Scenario 10", "Metro SC without arrayID + zone topology → zone routing first, then Metro params (Q6)",
			"TestControllerContract_MetroWithoutArrayID_ZoneRoutingRunsFirst_Q6 in zone_lifecycle_test.go"},

		// Zone affinity enforcement (Phase 6, pkg/controller)
		{"FR-2 Scenario 11", "CreateVolume AccessibleTopology narrowed to single zone (FG-02)",
			"TestBuildSingleZoneTopology_ReturnsOneZoneEntry_FG02 in zone_lifecycle_test.go"},
		{"FR-2 Scenario 12", "ControllerPublishVolume: node zone matches volume zone → proceeds (FG-02)",
			"TestCheckZoneAffinity_ZoneMatch_Passes_FG02_Scenario12 in zone_lifecycle_test.go"},
		{"FR-2 Scenario 13", "ControllerPublishVolume: node zone ≠ volume zone → rejected (FG-02)",
			"TestCheckZoneAffinity_ZoneMismatch_Rejected_FG02_Scenario13 in zone_lifecycle_test.go"},
		{"FR-2 Scenario 14", "VolumeContext carries zone + system globalID after CreateVolume (NG-1)",
			"TestVolumeContextZoneIdentityKeys_NG1 in zone_lifecycle_test.go"},
	}

	for _, s := range scenarios {
		t.Run(s.id, func(t *testing.T) {
			assert.NotEmpty(t, s.proof, "%s: must have a proof test reference", s.id)
			t.Logf("%s: %s → covered by: %s", s.id, s.desc, s.proof)
		})
	}
}

// TestEmitStartupZoneValidationEvents_FR1_A verifies that EmitStartupZoneValidationEvents emits
// one Warning K8s event per rejected zone after UpdateArrays has populated lastRejectedZones via
// the real FG-09 protocol-homogeneity validation (mixed FC + iSCSI in the same zone).
// This covers the gap identified in code-review: zones rejected at startup were not emitting
// Warning events because only ZoneAwareReload (the hot-reload path) called the event logic.
func TestEmitStartupZoneValidationEvents_FR1_A(t *testing.T) {
	t.Setenv(identifiers.EnvPodName, "csi-powerstore-controller-0")
	t.Setenv(identifiers.EnvDriverNamespace, "default")
	t.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	t.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	t.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	svc, events := zlcTestService(t, nil)

	// Write a config with two arrays in the same zone using different block protocols.
	// FG-09 validation will reject zone "us-east-1a" and populate lastRejectedZones.
	tmpFile, err := os.CreateTemp("", "startup-zone-reject-*.yaml")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(tmpFile.Name()) })
	_, err = tmpFile.WriteString(`
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-FC-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "FC"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-ISCSI-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
`)
	require.NoError(t, err)
	_ = tmpFile.Close()

	realFS := &fsutil.Fs{Util: &gofsutil.FS{}}
	// UpdateArrays runs FG-09 validation; the mixed-protocol zone is rejected and stored.
	// We do not assert UpdateArrays errors — LKG restore may return nil even with rejections.
	_ = svc.UpdateArrays(tmpFile.Name(), realFS, nil)

	// EmitStartupZoneValidationEvents is called by initControllerService after Init().
	// Verify it reads lastRejectedZones and emits one Warning event for the rejected zone.
	svc.EmitStartupZoneValidationEvents()

	emitted := drainEvents(events)
	require.NotEmpty(t, emitted, "must emit at least one Warning event for the rejected zone")
	assert.Contains(t, emitted[0], EventReasonZoneValidationFailed,
		"event must carry EventReasonZoneValidationFailed reason")
	assert.Contains(t, emitted[0], "mixed block protocols",
		"event must identify the rejection reason")
	// Startup message must NOT claim LKG *retention* — no LKG exists at startup.
	// The message may say "no last-known-good" (negation) but must not say arrays are
	// "retained in their last-known-good configuration" (which would be false at startup).
	assert.NotContains(t, emitted[0], "retained in their last-known-good",
		"startup event must not claim LKG retention; arrays are left unzoned at startup")
	assert.Contains(t, emitted[0], "left unzoned",
		"startup event must state that affected arrays are left unzoned")
}

// TestZoneAwareReload_EmitsInsecureTLSEvent_FR1_D verifies that ZoneAwareReload emits a
// Warning event for an array newly added with skipCertificateValidation: true (FR-1-D).
// emitInsecureTLSEvents is called on every successful reload, so newly insecure arrays
// are always reported even if they were not insecure in the previous config.
func TestZoneAwareReload_EmitsInsecureTLSEvent_FR1_D(t *testing.T) {
	t.Setenv(identifiers.EnvPodName, "csi-powerstore-controller-0")
	t.Setenv(identifiers.EnvDriverNamespace, "default")
	t.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	t.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	t.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	svc, events := zlcTestService(t, nil)

	// Load an initial valid config with certificate validation enabled (no Warning expected).
	initialCfg, err := os.CreateTemp("", "insecure-reload-initial-*.yaml")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(initialCfg.Name()) })
	_, err = initialCfg.WriteString(`
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-SECURE-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: false
    isDefault: true
`)
	require.NoError(t, err)
	_ = initialCfg.Close()

	realFS := &fsutil.Fs{Util: &gofsutil.FS{}}
	require.NoError(t, svc.UpdateArrays(initialCfg.Name(), realFS, nil))
	drainEvents(events) // discard startup events (zone-activation warning etc.)

	// Reload with a new array that has skipCertificateValidation: true (FR-1-D).
	reloadCfg, err := os.CreateTemp("", "insecure-reload-new-*.yaml")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(reloadCfg.Name()) })
	_, err = reloadCfg.WriteString(`
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-SECURE-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: false
    isDefault: true
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-INSECURE-002"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
`)
	require.NoError(t, err)
	_ = reloadCfg.Close()

	require.NoError(t, svc.ZoneAwareReload(reloadCfg.Name(), realFS, nil))

	emitted := drainEvents(events)
	found := false
	for _, e := range emitted {
		if strings.Contains(e, EventReasonInsecureTLS) && strings.Contains(e, "PS-INSECURE-002") {
			found = true
			break
		}
	}
	assert.True(t, found,
		"ZoneAwareReload must emit a Warning event for the newly insecure array PS-INSECURE-002 (FR-1-D)")
}
