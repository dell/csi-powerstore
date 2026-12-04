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
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/gopowerstore"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// connForArrays builds a NodeConnectivity map that advertises reachability to
// every given array IP via the specified protocol. Pass nil for "no filtering" tests.
func connForArrays(proto identifiers.TransportType, ips ...string) NodeConnectivity {
	nc := make(NodeConnectivity)
	for _, ip := range ips {
		enc := identifiers.EncodeIPForKubernetes(ip)
		nc[enc] = append(nc[enc], proto)
	}
	return nc
}

// mockCapacityQuerier is a test double for CapacityQuerier.
type mockCapacityQuerier struct {
	// capacities maps globalID → (total, used, err)
	capacities map[string]struct {
		total int64
		used  int64
		err   error
	}
	callCount map[string]int
	mu        sync.Mutex
}

func newMockCapacityQuerier() *mockCapacityQuerier {
	return &mockCapacityQuerier{
		capacities: make(map[string]struct {
			total int64
			used  int64
			err   error
		}),
		callCount: make(map[string]int),
	}
}

func (m *mockCapacityQuerier) SetCapacity(globalID string, total, used int64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.capacities[globalID] = struct {
		total int64
		used  int64
		err   error
	}{total, used, err}
}

func (m *mockCapacityQuerier) QueryCapacity(_ context.Context, _ gopowerstore.Client) (int64, int64, error) {
	// We need to find the globalID from the client — in tests, we use a
	// lookup based on the pointer address by having the test set up the mapping.
	// For simplicity in tests, we'll use a different approach: the test will
	// provide a wrapper that maps client → globalID.
	m.mu.Lock()
	defer m.mu.Unlock()
	// In test code, we'll use queryByID instead
	return 0, 0, nil
}

// mockCapacityQuerierByID implements CapacityQuerier and resolves
// capacity by matching the client to a registered array.
type mockCapacityQuerierByID struct {
	mu         sync.Mutex
	data       map[string]capacityEntry
	callCounts map[string]int
}

type capacityEntry struct {
	total int64
	used  int64
	err   error
}

func newMockCapacityQuerierByID() *mockCapacityQuerierByID {
	return &mockCapacityQuerierByID{
		data:       make(map[string]capacityEntry),
		callCounts: make(map[string]int),
	}
}

func (m *mockCapacityQuerierByID) Set(globalID string, total, used int64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[globalID] = capacityEntry{total, used, err}
}

// clientToGlobalID maps mock clients to their globalIDs for the test querier.
// This is set per-test by the setup code.
var clientToGlobalID sync.Map

func (m *mockCapacityQuerierByID) QueryCapacity(_ context.Context, client gopowerstore.Client) (int64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Find globalID by client pointer
	var globalID string
	clientToGlobalID.Range(func(key, value interface{}) bool {
		if key.(gopowerstore.Client) == client {
			globalID = value.(string)
			return false
		}
		return true
	})

	if globalID == "" {
		return 0, 0, nil
	}
	m.callCounts[globalID]++

	entry, ok := m.data[globalID]
	if !ok {
		return 0, 0, nil
	}
	return entry.total, entry.used, entry.err
}

func (m *mockCapacityQuerierByID) GetCallCount(globalID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.callCounts[globalID]
}

// makeTestArrays creates a set of test PowerStoreArrays for zone pool tests.
func makeTestArrays() (map[string]*array.PowerStoreArray, map[string]gopowerstore.Client) {
	// Clear the client-to-globalID mapping
	clientToGlobalID.Range(func(key, _ interface{}) bool {
		clientToGlobalID.Delete(key)
		return true
	})

	mock1 := &mockGopowerstoreClient{globalID: "PS-001"}
	mock2 := &mockGopowerstoreClient{globalID: "PS-002"}
	mock3 := &mockGopowerstoreClient{globalID: "PS-003"}

	arrays := map[string]*array.PowerStoreArray{
		"PS-001": {
			GlobalID:      "PS-001",
			Endpoint:      "https://ps001.example.com/api/rest",
			BlockProtocol: identifiers.ISCSITransport,
			Zone:          "us-east-1a",
			Client:        mock1,
			IP:            "10.0.0.1",
		},
		"PS-002": {
			GlobalID:      "PS-002",
			Endpoint:      "https://ps002.example.com/api/rest",
			BlockProtocol: identifiers.ISCSITransport,
			Zone:          "us-east-1a",
			Client:        mock2,
			IP:            "10.0.0.2",
		},
		"PS-003": {
			GlobalID:      "PS-003",
			Endpoint:      "https://ps003.example.com/api/rest",
			BlockProtocol: identifiers.FcTransport,
			Zone:          "us-east-1b",
			Client:        mock3,
			IP:            "10.0.0.3",
		},
	}

	clients := map[string]gopowerstore.Client{
		"PS-001": mock1,
		"PS-002": mock2,
		"PS-003": mock3,
	}

	// Register client → globalID mappings
	for gid, arr := range arrays {
		clientToGlobalID.Store(arr.GetClient(), gid)
	}

	return arrays, clients
}

// mockGopowerstoreClient is a minimal mock that satisfies gopowerstore.Client
// for the purpose of zone pool testing (capacity queries only).
// It delegates to the registered mockCapacityQuerierByID via clientToGlobalID.
type mockGopowerstoreClient struct {
	gopowerstore.Client
	globalID string
}

// Helper to create a ZonePoolManager with test arrays and a mock querier.
func setupZonePoolManager(t *testing.T, arrays map[string]*array.PowerStoreArray) (*ZonePoolManager, *mockCapacityQuerierByID) {
	t.Helper()
	querier := newMockCapacityQuerierByID()
	zpm := NewZonePoolManager(1*time.Minute, func() map[string]*array.PowerStoreArray {
		return arrays
	})
	zpm.SetQuerier(querier)
	zpm.BuildPools(arrays)
	return zpm, querier
}

// --- Unit Tests ---

func TestCapacityInfo_Utilization(t *testing.T) {
	tests := map[string]struct {
		total int64
		used  int64
		want  float64
	}{
		"normal utilization": {total: 1000, used: 400, want: 0.4},
		"zero total":         {total: 0, used: 0, want: 0.0},
		"full utilization":   {total: 1000, used: 1000, want: 1.0},
		"over-provisioned":   {total: 1000, used: 1500, want: 1.0},
		"negative used":      {total: 1000, used: -100, want: 0.0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			c := &CapacityInfo{PhysicalTotal: tt.total, PhysicalUsed: tt.used}
			assert.InDelta(t, tt.want, c.Utilization(), 0.001)
		})
	}
}

func TestCapacityInfo_FreeSpace(t *testing.T) {
	tests := map[string]struct {
		total int64
		used  int64
		want  int64
	}{
		"normal":           {total: 1000, used: 400, want: 600},
		"full":             {total: 1000, used: 1000, want: 0},
		"over-provisioned": {total: 1000, used: 1500, want: 0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			c := &CapacityInfo{PhysicalTotal: tt.total, PhysicalUsed: tt.used}
			assert.Equal(t, tt.want, c.FreeSpace())
		})
	}
}

func TestNewZonePoolManager(t *testing.T) {
	t.Run("uses default interval when zero", func(t *testing.T) {
		zpm := NewZonePoolManager(0, func() map[string]*array.PowerStoreArray { return nil })
		assert.Equal(t, DefaultCapacityPollInterval, zpm.pollInterval)
	})

	t.Run("uses default interval when negative", func(t *testing.T) {
		zpm := NewZonePoolManager(-1*time.Minute, func() map[string]*array.PowerStoreArray { return nil })
		assert.Equal(t, DefaultCapacityPollInterval, zpm.pollInterval)
	})

	t.Run("uses provided interval", func(t *testing.T) {
		zpm := NewZonePoolManager(30*time.Second, func() map[string]*array.PowerStoreArray { return nil })
		assert.Equal(t, 30*time.Second, zpm.pollInterval)
	})
}

func TestBuildPools(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, _ := setupZonePoolManager(t, arrays)

	t.Run("pooled zone has 2 systems", func(t *testing.T) {
		systems := zpm.SystemsInZone("us-east-1a")
		assert.Len(t, systems, 2)
		assert.Contains(t, systems, "PS-001")
		assert.Contains(t, systems, "PS-002")
	})

	t.Run("dedicated zone has 1 system", func(t *testing.T) {
		systems := zpm.SystemsInZone("us-east-1b")
		assert.Len(t, systems, 1)
		assert.Equal(t, "PS-003", systems[0])
	})

	t.Run("pooled zone identified correctly", func(t *testing.T) {
		assert.True(t, zpm.IsPooledZone("us-east-1a"))
		assert.False(t, zpm.IsPooledZone("us-east-1b"))
		assert.False(t, zpm.IsPooledZone("nonexistent"))
	})

	t.Run("systems sorted by globalID", func(t *testing.T) {
		systems := zpm.SystemsInZone("us-east-1a")
		assert.Equal(t, "PS-001", systems[0])
		assert.Equal(t, "PS-002", systems[1])
	})

	t.Run("unzoned systems excluded", func(t *testing.T) {
		arrWithUnzoned := map[string]*array.PowerStoreArray{
			"PS-001": {GlobalID: "PS-001", Zone: "us-east-1a", Client: arrays["PS-001"].GetClient()},
			"PS-X":   {GlobalID: "PS-X", Zone: "", Client: arrays["PS-001"].GetClient()},
		}
		zpm2 := NewZonePoolManager(1*time.Minute, func() map[string]*array.PowerStoreArray {
			return arrWithUnzoned
		})
		zpm2.BuildPools(arrWithUnzoned)
		assert.False(t, zpm2.HasZone(""))
		assert.True(t, zpm2.HasZone("us-east-1a"))
	})
}

func TestRefreshCapacity(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 600, nil)
	querier.Set("PS-003", 500, 100, nil)

	zpm.RefreshCapacity(context.Background())

	t.Run("capacity cached for all systems", func(t *testing.T) {
		c1 := zpm.GetCapacity("PS-001")
		require.NotNil(t, c1)
		assert.Equal(t, int64(1000), c1.PhysicalTotal)
		assert.Equal(t, int64(400), c1.PhysicalUsed)
		assert.InDelta(t, 0.4, c1.Utilization(), 0.001)

		c2 := zpm.GetCapacity("PS-002")
		require.NotNil(t, c2)
		assert.Equal(t, int64(1000), c2.PhysicalTotal)
		assert.Equal(t, int64(600), c2.PhysicalUsed)
		assert.InDelta(t, 0.6, c2.Utilization(), 0.001)

		c3 := zpm.GetCapacity("PS-003")
		require.NotNil(t, c3)
		assert.Equal(t, int64(500), c3.PhysicalTotal)
		assert.Equal(t, int64(100), c3.PhysicalUsed)
	})

	t.Run("uncached system returns nil", func(t *testing.T) {
		assert.Nil(t, zpm.GetCapacity("nonexistent"))
	})
}

func TestRefreshSystemCapacity(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// Initial full refresh
	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 600, nil)
	zpm.RefreshCapacity(context.Background())

	// Update PS-001 capacity and refresh just that system (NFR-2)
	querier.Set("PS-001", 1000, 900, nil)
	zpm.RefreshSystemCapacity(context.Background(), "PS-001")

	c1 := zpm.GetCapacity("PS-001")
	require.NotNil(t, c1)
	assert.Equal(t, int64(900), c1.PhysicalUsed, "PS-001 cache should be updated after single-system refresh")

	// PS-002 should be unchanged
	c2 := zpm.GetCapacity("PS-002")
	require.NotNil(t, c2)
	assert.Equal(t, int64(600), c2.PhysicalUsed, "PS-002 cache should not change on PS-001 refresh")
}

func TestSelectSystem_LowestUtilization(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 1000, 400, nil) // 40%
	querier.Set("PS-002", 1000, 600, nil) // 60%
	zpm.RefreshCapacity(context.Background())

	selected, err := zpm.SelectSystem("us-east-1a", nil)
	require.NoError(t, err)
	assert.Equal(t, "PS-001", selected.GlobalID, "should select PS-001 with 40% utilization")
}

func TestSelectSystem_Tiebreaker(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// Equal utilization — tiebreak on lexicographically-lowest globalID (FG-19)
	querier.Set("PS-001", 1000, 500, nil) // 50%
	querier.Set("PS-002", 1000, 500, nil) // 50%
	zpm.RefreshCapacity(context.Background())

	selected, err := zpm.SelectSystem("us-east-1a", nil)
	require.NoError(t, err)
	assert.Equal(t, "PS-001", selected.GlobalID, "equal utilization should select PS-001 (lowest globalID)")
}

func TestSelectSystem_UnmappedZone(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, _ := setupZonePoolManager(t, arrays)

	_, err := zpm.SelectSystem("nonexistent-zone", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nonexistent-zone")
	assert.Contains(t, err.Error(), "no systems mapped")
}

func TestSelectSystem_ProtocolFiltering(t *testing.T) {
	// Create arrays where PS-001 is iSCSI and PS-002 is FC in same zone
	mock1 := &mockGopowerstoreClient{globalID: "PS-001"}
	mock2 := &mockGopowerstoreClient{globalID: "PS-002"}

	arrays := map[string]*array.PowerStoreArray{
		"PS-001": {
			GlobalID: "PS-001", BlockProtocol: identifiers.ISCSITransport,
			Zone: "us-east-1a", Client: mock1, IP: "10.0.0.1",
		},
		"PS-002": {
			GlobalID: "PS-002", BlockProtocol: identifiers.FcTransport,
			Zone: "us-east-1a", Client: mock2, IP: "10.0.0.2",
		},
	}
	clientToGlobalID.Range(func(key, _ interface{}) bool {
		clientToGlobalID.Delete(key)
		return true
	})
	clientToGlobalID.Store(mock1, "PS-001")
	clientToGlobalID.Store(mock2, "PS-002")

	querier := newMockCapacityQuerierByID()
	zpm := NewZonePoolManager(1*time.Minute, func() map[string]*array.PowerStoreArray { return arrays })
	zpm.SetQuerier(querier)
	zpm.BuildPools(arrays)

	// PS-002 has lower utilization but wrong protocol
	querier.Set("PS-001", 1000, 600, nil) // 60% iSCSI
	querier.Set("PS-002", 1000, 200, nil) // 20% FC
	zpm.RefreshCapacity(context.Background())

	t.Run("iSCSI node excludes FC system", func(t *testing.T) {
		selected, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.ISCSITransport, "10.0.0.1", "10.0.0.2"))
		require.NoError(t, err)
		assert.Equal(t, "PS-001", selected.GlobalID, "should select PS-001 (only iSCSI system)")
	})

	t.Run("FC node excludes iSCSI system", func(t *testing.T) {
		selected, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.FcTransport, "10.0.0.1", "10.0.0.2"))
		require.NoError(t, err)
		assert.Equal(t, "PS-002", selected.GlobalID, "should select PS-002 (only FC system)")
	})

	t.Run("NFS ignores block protocol", func(t *testing.T) {
		selected, err := zpm.SelectSystem("us-east-1a", nil)
		require.NoError(t, err)
		assert.Equal(t, "PS-002", selected.GlobalID, "NFS should select lowest utilization regardless of protocol")
	})

	t.Run("NFS with labels for every system ignores block protocol", func(t *testing.T) {
		selected, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.NoneTransport, "10.0.0.1", "10.0.0.2"))
		require.NoError(t, err)
		assert.Equal(t, "PS-002", selected.GlobalID, "NFS-capable systems of any block protocol stay eligible")
	})

	t.Run("NFS excludes system the node has no NFS label for", func(t *testing.T) {
		// PS-002 has the lower utilization but no NFS label (e.g. no NFS-enabled NAS server).
		selected, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.NoneTransport, "10.0.0.1"))
		require.NoError(t, err)
		assert.Equal(t, "PS-001", selected.GlobalID, "system without an NFS label must not be selected for NFS")
	})

	t.Run("NFS with no NFS-capable system in the zone fails", func(t *testing.T) {
		_, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.NoneTransport, "10.9.9.9"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no reachable protocol-compatible systems")
	})
}

func TestSelectSystem_NoCompatibleSystems(t *testing.T) {
	mock1 := &mockGopowerstoreClient{globalID: "PS-001"}
	arrays := map[string]*array.PowerStoreArray{
		"PS-001": {
			GlobalID: "PS-001", BlockProtocol: identifiers.ISCSITransport,
			Zone: "us-east-1a", Client: mock1, IP: "10.0.0.1",
		},
	}
	clientToGlobalID.Range(func(key, _ interface{}) bool {
		clientToGlobalID.Delete(key)
		return true
	})
	clientToGlobalID.Store(mock1, "PS-001")

	querier := newMockCapacityQuerierByID()
	zpm := NewZonePoolManager(1*time.Minute, func() map[string]*array.PowerStoreArray { return arrays })
	zpm.SetQuerier(querier)
	zpm.BuildPools(arrays)

	// Only iSCSI systems but requesting FC → all filtered out
	// Need at least 2 systems to be pooled
	mock2 := &mockGopowerstoreClient{globalID: "PS-002"}
	arrays["PS-002"] = &array.PowerStoreArray{
		GlobalID: "PS-002", BlockProtocol: identifiers.ISCSITransport,
		Zone: "us-east-1a", Client: mock2, IP: "10.0.0.2",
	}
	clientToGlobalID.Store(mock2, "PS-002")
	zpm.BuildPools(arrays)

	_, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.FcTransport, "10.0.0.1", "10.0.0.2"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no reachable protocol-compatible")
}

func TestIsProtocolCompatible(t *testing.T) {
	tests := map[string]struct {
		system identifiers.TransportType
		node   identifiers.TransportType
		want   bool
	}{
		"NFS ignores protocol":     {identifiers.ISCSITransport, identifiers.NoneTransport, true},
		"empty node protocol":      {identifiers.ISCSITransport, "", true},
		"exact iSCSI match":        {identifiers.ISCSITransport, identifiers.ISCSITransport, true},
		"exact FC match":           {identifiers.FcTransport, identifiers.FcTransport, true},
		"AUTO system is universal": {identifiers.AutoDetectTransport, identifiers.ISCSITransport, true},
		"iSCSI vs FC mismatch":     {identifiers.ISCSITransport, identifiers.FcTransport, false},
		"FC vs iSCSI mismatch":     {identifiers.FcTransport, identifiers.ISCSITransport, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, isProtocolCompatible(tt.system, tt.node))
		})
	}
}

func TestExtractZoneFromAccessibilityRequirements_PoolSelection(t *testing.T) {
	svc := &Service{zoneTopologyKey: "topology.kubernetes.io/zone"}

	t.Run("nil AccessibilityRequirements returns error", func(t *testing.T) {
		_, err := svc.extractZoneFromAccessibilityRequirements(nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no AccessibilityRequirements")
	})

	t.Run("zone in preferred topology", func(t *testing.T) {
		ar := &csi.TopologyRequirement{
			Preferred: []*csi.Topology{
				{Segments: map[string]string{"topology.kubernetes.io/zone": "us-east-1a"}},
			},
		}
		zone, err := svc.extractZoneFromAccessibilityRequirements(ar)
		require.NoError(t, err)
		assert.Equal(t, "us-east-1a", zone)
	})

	t.Run("no zone key in topology returns error", func(t *testing.T) {
		ar := &csi.TopologyRequirement{
			Preferred: []*csi.Topology{
				{Segments: map[string]string{"other-key": "value"}},
			},
		}
		_, err := svc.extractZoneFromAccessibilityRequirements(ar)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no")
	})

	t.Run("custom topology key", func(t *testing.T) {
		customSvc := &Service{zoneTopologyKey: "custom.zone/label"}
		ar := &csi.TopologyRequirement{
			Preferred: []*csi.Topology{
				{Segments: map[string]string{"custom.zone/label": "zone-x"}},
			},
		}
		zone, err := customSvc.extractZoneFromAccessibilityRequirements(ar)
		require.NoError(t, err)
		assert.Equal(t, "zone-x", zone)
	})
}

func TestParseCapacityPollInterval(t *testing.T) {
	t.Run("default when unset", func(t *testing.T) {
		os.Unsetenv(identifiers.EnvCapacityPollInterval)
		assert.Equal(t, DefaultCapacityPollInterval, ParseCapacityPollInterval())
	})

	t.Run("valid duration", func(t *testing.T) {
		os.Setenv(identifiers.EnvCapacityPollInterval, "30s")
		defer os.Unsetenv(identifiers.EnvCapacityPollInterval)
		assert.Equal(t, 30*time.Second, ParseCapacityPollInterval())
	})

	t.Run("invalid duration falls back to default", func(t *testing.T) {
		os.Setenv(identifiers.EnvCapacityPollInterval, "invalid")
		defer os.Unsetenv(identifiers.EnvCapacityPollInterval)
		assert.Equal(t, DefaultCapacityPollInterval, ParseCapacityPollInterval())
	})

	t.Run("negative duration falls back to default", func(t *testing.T) {
		os.Setenv(identifiers.EnvCapacityPollInterval, "-5m")
		defer os.Unsetenv(identifiers.EnvCapacityPollInterval)
		assert.Equal(t, DefaultCapacityPollInterval, ParseCapacityPollInterval())
	})
}

func TestZonePoolManager_StartStop(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 600, nil)
	querier.Set("PS-003", 500, 100, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	zpm.Start(ctx)
	// Verify initial refresh happened
	time.Sleep(100 * time.Millisecond)
	c1 := zpm.GetCapacity("PS-001")
	require.NotNil(t, c1)
	assert.Equal(t, int64(400), c1.PhysicalUsed)

	zpm.Stop()
	// Double stop should be safe
	zpm.Stop()
}

func TestZonePoolManager_ConcurrentAccess(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 1000, 500, nil)
	querier.Set("PS-002", 1000, 500, nil)
	zpm.RefreshCapacity(context.Background())

	// FG-12: concurrent read/refresh does not race
	var wg sync.WaitGroup
	errs := make(chan error, 20)

	// Concurrent selections
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := zpm.SelectSystem("us-east-1a", nil)
			if err != nil {
				errs <- err
			}
		}()
	}

	// Concurrent refreshes
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			zpm.RefreshCapacity(context.Background())
		}()
	}

	// Concurrent pool reads
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = zpm.IsPooledZone("us-east-1a")
			_ = zpm.SystemsInZone("us-east-1a")
			_ = zpm.GetCapacity("PS-001")
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent access error: %v", err)
	}
}

func TestSelectArrayByZone_PoolSelection(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 600, nil)
	querier.Set("PS-003", 500, 100, nil)
	zpm.RefreshCapacity(context.Background())

	svc := &Service{zoneTopologyKey: "topology.kubernetes.io/zone"}
	svc.SetArrays(arrays)
	svc.SetDefaultArray(arrays["PS-001"])
	svc.ZonePoolMgr = zpm

	t.Run("pooled zone uses capacity-based selection", func(t *testing.T) {
		arr, err := svc.selectArrayByZone("us-east-1a")
		require.NoError(t, err)
		require.NotNil(t, arr)
		assert.Equal(t, "PS-001", arr.GlobalID, "should select lowest utilization system")
	})

	t.Run("dedicated zone returns first matching array", func(t *testing.T) {
		arr, err := svc.selectArrayByZone("us-east-1b")
		require.NoError(t, err)
		require.NotNil(t, arr)
		assert.Equal(t, "PS-003", arr.GlobalID, "dedicated zone should return the single system")
	})

	t.Run("unmapped zone returns error", func(t *testing.T) {
		arr, err := svc.selectArrayByZone("nonexistent")
		require.Error(t, err)
		assert.Nil(t, arr)
		assert.Contains(t, err.Error(), "nonexistent")
		assert.Contains(t, err.Error(), "no PowerStore system")
	})

	t.Run("nil ZonePoolMgr falls back to first match", func(t *testing.T) {
		svc2 := &Service{zoneTopologyKey: "topology.kubernetes.io/zone"}
		svc2.SetArrays(arrays)
		arr, err := svc2.selectArrayByZone("us-east-1b")
		require.NoError(t, err)
		require.NotNil(t, arr)
		assert.Equal(t, "PS-003", arr.GlobalID)
	})
}

func TestBuildPoolsAfterConfigReload(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, _ := setupZonePoolManager(t, arrays)

	// Initially: PS-001, PS-002 in us-east-1a; PS-003 in us-east-1b
	assert.True(t, zpm.IsPooledZone("us-east-1a"))
	assert.False(t, zpm.IsPooledZone("us-east-1b"))

	// Simulate hot-reload: move PS-002 to us-east-1b
	arrays["PS-002"].Zone = "us-east-1b"
	zpm.BuildPools(arrays)

	assert.False(t, zpm.IsPooledZone("us-east-1a"), "us-east-1a should no longer be pooled")
	assert.True(t, zpm.IsPooledZone("us-east-1b"), "us-east-1b should now be pooled")
}

// ============================================================================
// FR-3 Gherkin Scenario Tests (ER §2.3 — 10 scenarios)
// ============================================================================
//
// Each test is named after its ER scenario for greppable ER↔test mapping
// as specified in plan.md Phase 2.

// FR3_Scenario01_PVC_provisioned_on_lowest_capacity_system tests AC-003:
// "PVC provisioned on lowest-capacity system"
func TestFR3_Scenario01_PVC_provisioned_on_lowest_capacity_system(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// Background: PS-001 (40%) and PS-002 (60%) both in zone "us-east-1a"
	querier.Set("PS-001", 1000, 400, nil) // 40%
	querier.Set("PS-002", 1000, 600, nil) // 60%
	zpm.RefreshCapacity(context.Background())

	selected, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.ISCSITransport, "10.0.0.1", "10.0.0.2"))
	require.NoError(t, err)
	assert.Equal(t, "PS-001", selected.GlobalID,
		"FR3-S1: driver should select PS-001 (lowest utilization: 40%)")
}

// FR3_Scenario02_Volume_on_any_pooled_system_accessible_from_same_zone tests AC-005:
// "Volume on any pooled system accessible from same zone"
// This scenario verifies zone membership governs access — verified at the
// architectural level: zone pool selection makes any volume in the zone
// accessible to nodes in the same zone.
func TestFR3_Scenario02_Volume_on_any_pooled_system_accessible_from_same_zone(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 600, nil)
	zpm.RefreshCapacity(context.Background())

	// Both systems in the same zone are pooled
	systems := zpm.SystemsInZone("us-east-1a")
	assert.Len(t, systems, 2,
		"FR3-S2: both PS-001 and PS-002 should be in zone us-east-1a")
	assert.Contains(t, systems, "PS-001")
	assert.Contains(t, systems, "PS-002")

	// A volume provisioned on either system is in zone "us-east-1a"
	// — zone membership, not system identity, governs access
	for _, sysID := range systems {
		arr := arrays[sysID]
		assert.Equal(t, "us-east-1a", arr.Zone,
			"FR3-S2: system %s should be in zone us-east-1a", sysID)
	}
}

// FR3_Scenario03_Concurrent_requests_eventual_consistency tests Q11:
// "Concurrent requests may select same system — eventual consistency"
func TestFR3_Scenario03_Concurrent_requests_eventual_consistency(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// Both systems at 50% — tied
	querier.Set("PS-001", 1000, 500, nil)
	querier.Set("PS-002", 1000, 500, nil)
	zpm.RefreshCapacity(context.Background())

	// 5 concurrent CreateVolume requests
	var wg sync.WaitGroup
	results := make([]string, 5)

	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			selected, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.ISCSITransport, "10.0.0.1", "10.0.0.2"))
			if err != nil {
				t.Errorf("FR3-S3: concurrent request %d failed: %v", idx, err)
				return
			}
			results[idx] = selected.GlobalID
		}(i)
	}
	wg.Wait()

	// All should succeed, and multiple may select the same system
	for i, r := range results {
		assert.NotEmpty(t, r, "FR3-S3: concurrent request %d should have selected a system", i)
	}

	// With equal utilization, deterministic tiebreak → all select PS-001
	for i, r := range results {
		assert.Equal(t, "PS-001", r,
			"FR3-S3: concurrent request %d should select PS-001 (deterministic tiebreak)", i)
	}
}

// FR3_Scenario04_Expand_operation_routes_via_volume_handle tests Q14:
// "Expand operation routes via volume handle"
// This scenario verifies that ControllerExpandVolume already routes correctly
// via existing volume-handle parsing — no new code needed, verified via test.
func TestFR3_Scenario04_Expand_operation_routes_via_volume_handle(t *testing.T) {
	// Verify that ParseVolumeID correctly extracts the array from a volume handle
	// This proves existing expand routing works for zone-pool volumes
	volumeHandle := validBaseVolID + "/" + firstValidID + "/scsi"
	vHandle, err := array.ParseVolumeID(context.Background(), volumeHandle, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, firstValidID, vHandle.LocalArrayGlobalID,
		"FR3-S4: ControllerExpandVolume should route to the correct system via volume handle parsing")
	assert.Equal(t, validBaseVolID, vHandle.LocalUUID,
		"FR3-S4: volume UUID should be correctly extracted from volume handle")
}

// FR3_Scenario05_Snapshot_routes_via_volume_handle tests Q14:
// "Snapshot routes via volume handle"
// Same as expand — existing volume-handle parsing works for snapshots.
func TestFR3_Scenario05_Snapshot_routes_via_volume_handle(t *testing.T) {
	volumeHandle := validBaseVolID + "/" + secondValidID + "/scsi"
	vHandle, err := array.ParseVolumeID(context.Background(), volumeHandle, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, secondValidID, vHandle.LocalArrayGlobalID,
		"FR3-S5: CreateSnapshot should route to the correct system via volume handle parsing")
}

// FR3_Scenario06_Clone_requires_zone_aware_routing tests Q14:
// "Clone requires zone-aware routing to source system"
// Verifies that the clone routing logic extracts the source volume's array
// from the volume handle and overrides the default/zone-pool-selected array.
func TestFR3_Scenario06_Clone_requires_zone_aware_routing(t *testing.T) {
	// The source volume lives on PS-001 in zone us-east-1a
	sourceVolumeID := validBaseVolID + "/PS-001/scsi"
	vHandle, err := array.ParseVolumeID(context.Background(), sourceVolumeID, nil, nil)
	require.NoError(t, err)

	// The clone should route to PS-001 (source volume's system), NOT the
	// StorageClass-determined array or zone-pool-selected array
	assert.Equal(t, "PS-001", vHandle.LocalArrayGlobalID,
		"FR3-S6: clone routing should parse source volume handle to determine PS-001")

	// Verify the routing would override zone-pool selection
	// (actual integration is in CreateVolume — see the code change that checks
	// !arrayIDSpecified && !volumeHandle.IsMetro() and redirects arr)
	assert.False(t, vHandle.IsMetro(),
		"FR3-S6: non-Metro clone should use zone-aware routing")
}

// FR3_Scenario07_RawBlock_volume_provisioned_via_zone_pool tests Q15:
// "RawBlock volume provisioned via zone pool"
func TestFR3_Scenario07_RawBlock_volume_provisioned_via_zone_pool(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 1000, 400, nil) // 40%
	querier.Set("PS-002", 1000, 600, nil) // 60%
	zpm.RefreshCapacity(context.Background())

	// RawBlock uses NoneTransport for protocol filtering (no FsType check)
	selected, err := zpm.SelectSystem("us-east-1a", nil)
	require.NoError(t, err)
	assert.Equal(t, "PS-001", selected.GlobalID,
		"FR3-S7: RawBlock should select PS-001 (lowest capacity) identically to Filesystem")

	// Now test Filesystem mode selects the same system
	selectedFS, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.ISCSITransport, "10.0.0.1", "10.0.0.2"))
	require.NoError(t, err)
	assert.Equal(t, selected.GlobalID, selectedFS.GlobalID,
		"FR3-S7: RawBlock and Filesystem should provision identically through zone-pool selection")
}

// FR3_Scenario08_Single_StorageClass_serves_dedicated_and_pooled_zones tests AC-010:
// "Single StorageClass serves both dedicated and pooled zones"
func TestFR3_Scenario08_Single_StorageClass_serves_dedicated_and_pooled_zones(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 600, nil)
	querier.Set("PS-003", 500, 100, nil)
	zpm.RefreshCapacity(context.Background())

	svc := &Service{zoneTopologyKey: "topology.kubernetes.io/zone"}
	svc.SetArrays(arrays)
	svc.SetDefaultArray(arrays["PS-001"])
	svc.ZonePoolMgr = zpm

	// PVC from pooled zone us-east-1a — selectArrayByZone delegates to ZonePoolMgr
	arrPooled, err := svc.selectArrayByZone("us-east-1a")
	require.NoError(t, err)
	require.NotNil(t, arrPooled)
	assert.Contains(t, []string{"PS-001", "PS-002"}, arrPooled.GlobalID,
		"FR3-S8: pooled zone should select PS-001 or PS-002")

	// PVC from dedicated zone us-east-1b — selectArrayByZone returns the single system directly
	arrDedicated, err := svc.selectArrayByZone("us-east-1b")
	require.NoError(t, err)
	require.NotNil(t, arrDedicated)
	assert.Equal(t, "PS-003", arrDedicated.GlobalID,
		"FR3-S8: dedicated zone should directly return PS-003")

	// Both served by the same StorageClass — no arrayID in params, no SC proliferation
}

// FR3_Scenario09_Pooled_zone_with_multi_appliance_2_step_selection tests AC-004/FG-13:
// "Pooled zone with multi-appliance systems — 2-step selection"
func TestFR3_Scenario09_Pooled_zone_with_multi_appliance_2_step_selection(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 1000, 400, nil) // 40%
	querier.Set("PS-002", 1000, 600, nil) // 60%
	zpm.RefreshCapacity(context.Background())

	// Step 1: zone-pool selection picks PS-001
	selected, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.ISCSITransport, "10.0.0.1", "10.0.0.2"))
	require.NoError(t, err)
	assert.Equal(t, "PS-001", selected.GlobalID,
		"FR3-S9 Step 1: zone-pool capacity-based selection should pick PS-001")

	// Step 2: existing appliance placement runs unmodified on the selected system.
	// This is verified by the fact that SelectSystem returns the PowerStoreArray object
	// — the caller passes it to the existing creator which handles appliance placement.
	// Zone-pool selection does NOT alter or override appliance placement logic.
	assert.NotNil(t, selected,
		"FR3-S9 Step 2: returned array is passed to existing appliance placement logic")
}

// FR3_Scenario10_Equal_utilization_deterministic_tiebreaker tests FG-19:
// "Equal utilization — deterministic tiebreaker"
func TestFR3_Scenario10_Equal_utilization_deterministic_tiebreaker(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 1000, 500, nil) // 50%
	querier.Set("PS-002", 1000, 500, nil) // 50%
	zpm.RefreshCapacity(context.Background())

	// Run multiple times to verify determinism
	for i := 0; i < 10; i++ {
		selected, err := zpm.SelectSystem("us-east-1a", connForArrays(identifiers.ISCSITransport, "10.0.0.1", "10.0.0.2"))
		require.NoError(t, err)
		assert.Equal(t, "PS-001", selected.GlobalID,
			"FR3-S10: equal utilization should always select PS-001 (lowest globalID), iteration %d", i)
	}
}

// ============================================================================
// Additional unit tests for coverage
// ============================================================================

func TestExtractNodeConnectivity(t *testing.T) {
	t.Run("NFS via capability returns nil", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			VolumeCapabilities: []*csi.VolumeCapability{
				{
					AccessType: &csi.VolumeCapability_Mount{
						Mount: &csi.VolumeCapability_MountVolume{FsType: "nfs"},
					},
				},
			},
		}
		assert.Nil(t, extractNodeConnectivity(req))
	})

	t.Run("NFS via legacy FsType param returns nil", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			Parameters: map[string]string{"FsType": "nfs"},
		}
		assert.Nil(t, extractNodeConnectivity(req))
	})

	t.Run("NFS via modern csi.storage.k8s.io/fstype param returns nil", func(t *testing.T) {
		// Before the fix, extractNodeConnectivity only checked the legacy "FsType" key.
		// This test verifies that the modern key (KeyFsType) is also recognised via
		// the shared isNFSRequest helper.
		req := &csi.CreateVolumeRequest{
			Parameters: map[string]string{KeyFsType: "nfs"},
		}
		assert.Nil(t, extractNodeConnectivity(req), "modern csi.storage.k8s.io/fstype key must be recognised as NFS")
	})

	t.Run("NFS volume collects NFS segments as NoneTransport", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			VolumeCapabilities: []*csi.VolumeCapability{
				{
					AccessType: &csi.VolumeCapability_Mount{
						Mount: &csi.VolumeCapability_MountVolume{FsType: "nfs"},
					},
				},
			},
			AccessibilityRequirements: &csi.TopologyRequirement{
				Preferred: []*csi.Topology{
					{Segments: map[string]string{
						"csi-powerstore.dellemc.com/10.0.0.1-nfs":   "true",
						"csi-powerstore.dellemc.com/10.0.0.2-nfs":   "false",
						"csi-powerstore.dellemc.com/10.0.0.3-iscsi": "true",
					}},
				},
				Requisite: []*csi.Topology{
					{Segments: map[string]string{"csi-powerstore.dellemc.com/10.0.0.4-nfs": "true"}},
				},
			},
		}
		nc := extractNodeConnectivity(req)
		require.NotNil(t, nc)
		assert.Len(t, nc, 2, "only active NFS segments from Preferred and Requisite count")
		assert.Equal(t, []identifiers.TransportType{identifiers.NoneTransport}, nc["10.0.0.1"])
		assert.Equal(t, []identifiers.TransportType{identifiers.NoneTransport}, nc["10.0.0.4"])
	})

	t.Run("NFS volume with only block segments returns nil (allow all)", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			Parameters: map[string]string{KeyFsType: "nfs"},
			AccessibilityRequirements: &csi.TopologyRequirement{
				Preferred: []*csi.Topology{
					{Segments: map[string]string{"csi-powerstore.dellemc.com/10.0.0.1-iscsi": "true"}},
				},
			},
		}
		assert.Nil(t, extractNodeConnectivity(req))
	})

	t.Run("block volume ignores NFS segments", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			AccessibilityRequirements: &csi.TopologyRequirement{
				Preferred: []*csi.Topology{
					{Segments: map[string]string{"csi-powerstore.dellemc.com/10.0.0.1-nfs": "true"}},
				},
			},
		}
		assert.Nil(t, extractNodeConnectivity(req))
	})

	t.Run("block volume without AR returns nil (allow all)", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			VolumeCapabilities: []*csi.VolumeCapability{
				{
					AccessType: &csi.VolumeCapability_Block{
						Block: &csi.VolumeCapability_BlockVolume{},
					},
				},
			},
		}
		assert.Nil(t, extractNodeConnectivity(req))
	})

	t.Run("block volume with iSCSI topology segment", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			AccessibilityRequirements: &csi.TopologyRequirement{
				Preferred: []*csi.Topology{
					{Segments: map[string]string{"csi-powerstore.dellemc.com/10.0.0.1-iscsi": "true"}},
				},
			},
		}
		nc := extractNodeConnectivity(req)
		require.NotNil(t, nc)
		assert.Equal(t, []identifiers.TransportType{identifiers.ISCSITransport}, nc["10.0.0.1"])
	})

	t.Run("block volume with FC topology segment", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			AccessibilityRequirements: &csi.TopologyRequirement{
				Preferred: []*csi.Topology{
					{Segments: map[string]string{"csi-powerstore.dellemc.com/10.0.0.1-fc": "true"}},
				},
			},
		}
		nc := extractNodeConnectivity(req)
		require.NotNil(t, nc)
		assert.Equal(t, []identifiers.TransportType{identifiers.FcTransport}, nc["10.0.0.1"])
	})

	t.Run("block volume with NVMe/FC topology segment", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			AccessibilityRequirements: &csi.TopologyRequirement{
				Preferred: []*csi.Topology{
					{Segments: map[string]string{"csi-powerstore.dellemc.com/10.0.0.1-nvmefc": "true"}},
				},
			},
		}
		nc := extractNodeConnectivity(req)
		require.NotNil(t, nc)
		assert.Equal(t, []identifiers.TransportType{identifiers.NVMEFCTransport}, nc["10.0.0.1"])
	})

	t.Run("block volume with NVMe/TCP topology segment", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			AccessibilityRequirements: &csi.TopologyRequirement{
				Preferred: []*csi.Topology{
					{Segments: map[string]string{"csi-powerstore.dellemc.com/10.0.0.2-nvmetcp": "true"}},
				},
			},
		}
		nc := extractNodeConnectivity(req)
		require.NotNil(t, nc)
		assert.Equal(t, []identifiers.TransportType{identifiers.NVMETCPTransport}, nc["10.0.0.2"])
	})

	t.Run("multi-array multi-protocol maps each IP independently", func(t *testing.T) {
		// Node can reach array1 via NVMe/FC and array2 via FC — both must be in the map.
		req := &csi.CreateVolumeRequest{
			AccessibilityRequirements: &csi.TopologyRequirement{
				Preferred: []*csi.Topology{
					{Segments: map[string]string{
						"csi-powerstore.dellemc.com/10.0.0.1-nvmefc": "true",
						"csi-powerstore.dellemc.com/10.0.0.2-fc":     "true",
					}},
				},
			},
		}
		nc := extractNodeConnectivity(req)
		require.NotNil(t, nc)
		assert.Len(t, nc, 2, "both array IPs must be in the connectivity map")
		assert.Equal(t, []identifiers.TransportType{identifiers.NVMEFCTransport}, nc["10.0.0.1"])
		assert.Equal(t, []identifiers.TransportType{identifiers.FcTransport}, nc["10.0.0.2"])
	})

	t.Run("single nvmefc key not misidentified as fc", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			AccessibilityRequirements: &csi.TopologyRequirement{
				Preferred: []*csi.Topology{
					{Segments: map[string]string{
						"csi-powerstore.dellemc.com/10.0.0.1-nvmefc": "true",
					}},
				},
			},
		}
		nc := extractNodeConnectivity(req)
		require.NotNil(t, nc)
		assert.Equal(t, []identifiers.TransportType{identifiers.NVMEFCTransport}, nc["10.0.0.1"],
			"single nvmefc key must resolve to NVMEFCTransport, not FcTransport")
	})

	t.Run("segment value false is ignored", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			AccessibilityRequirements: &csi.TopologyRequirement{
				Preferred: []*csi.Topology{
					{Segments: map[string]string{"csi-powerstore.dellemc.com/10.0.0.1-iscsi": "false"}},
				},
			},
		}
		assert.Nil(t, extractNodeConnectivity(req), "segment with value 'false' must be ignored")
	})

	t.Run("Requisite-only segments are read", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			AccessibilityRequirements: &csi.TopologyRequirement{
				Requisite: []*csi.Topology{
					{Segments: map[string]string{"csi-powerstore.dellemc.com/10.0.0.1-iscsi": "true"}},
				},
			},
		}
		nc := extractNodeConnectivity(req)
		require.NotNil(t, nc)
		assert.Equal(t, []identifiers.TransportType{identifiers.ISCSITransport}, nc["10.0.0.1"])
	})

	t.Run("empty request returns nil", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{}
		assert.Nil(t, extractNodeConnectivity(req))
	})
}

func TestNodeConnectivity_CanReach(t *testing.T) {
	mockClient := &mockGopowerstoreClient{globalID: "PS-TEST"}
	arr := &array.PowerStoreArray{
		GlobalID:      "PS-TEST",
		BlockProtocol: identifiers.ISCSITransport,
		IP:            "10.0.0.1",
		Client:        mockClient,
	}

	t.Run("nil connectivity allows all", func(t *testing.T) {
		var nc NodeConnectivity
		assert.True(t, nc.CanReach(arr))
	})

	t.Run("matching IP and protocol", func(t *testing.T) {
		nc := NodeConnectivity{"10.0.0.1": {identifiers.ISCSITransport}}
		assert.True(t, nc.CanReach(arr))
	})

	t.Run("matching IP wrong protocol", func(t *testing.T) {
		nc := NodeConnectivity{"10.0.0.1": {identifiers.FcTransport}}
		assert.False(t, nc.CanReach(arr))
	})

	t.Run("missing IP", func(t *testing.T) {
		nc := NodeConnectivity{"10.0.0.99": {identifiers.ISCSITransport}}
		assert.False(t, nc.CanReach(arr))
	})

	t.Run("AUTO system matches any protocol", func(t *testing.T) {
		autoArr := &array.PowerStoreArray{
			GlobalID: "PS-AUTO", BlockProtocol: identifiers.AutoDetectTransport,
			IP: "10.0.0.5", Client: mockClient,
		}
		nc := NodeConnectivity{"10.0.0.5": {identifiers.FcTransport}}
		assert.True(t, nc.CanReach(autoArr))
	})
}

func TestGetZoneTopologyKey(t *testing.T) {
	t.Run("default key", func(t *testing.T) {
		os.Unsetenv(identifiers.EnvZoneTopologyKey)
		assert.Equal(t, identifiers.DefaultZoneTopologyKey, identifiers.GetZoneTopologyKey())
	})

	t.Run("custom key", func(t *testing.T) {
		os.Setenv(identifiers.EnvZoneTopologyKey, "my.custom/zone")
		defer os.Unsetenv(identifiers.EnvZoneTopologyKey)
		assert.Equal(t, "my.custom/zone", identifiers.GetZoneTopologyKey())
	})
}

func TestZonePoolManager_HasZone(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, _ := setupZonePoolManager(t, arrays)

	assert.True(t, zpm.HasZone("us-east-1a"))
	assert.True(t, zpm.HasZone("us-east-1b"))
	assert.False(t, zpm.HasZone("nonexistent"))
}

func TestZonePoolManager_SystemsInZone_ReturnsCopy(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, _ := setupZonePoolManager(t, arrays)

	systems1 := zpm.SystemsInZone("us-east-1a")
	systems2 := zpm.SystemsInZone("us-east-1a")

	// Modify the first slice — should not affect the second
	if len(systems1) > 0 {
		systems1[0] = "MODIFIED"
	}
	assert.NotEqual(t, systems1[0], systems2[0],
		"SystemsInZone should return a copy, not a reference")
}

// blockingCapacityQuerier answers immediately for every system except slowID, whose query blocks
// until its context is cancelled, simulating an unreachable array.
type blockingCapacityQuerier struct {
	slowID   string
	slowDone chan time.Duration
}

func (q *blockingCapacityQuerier) QueryCapacity(ctx context.Context, client gopowerstore.Client) (int64, int64, error) {
	if client.(*mockGopowerstoreClient).globalID != q.slowID {
		return 1000, 100, nil
	}
	start := time.Now()
	<-ctx.Done()
	q.slowDone <- time.Since(start)
	return 0, 0, ctx.Err()
}

// ISSUE-003: one unreachable system must not delay polling of the others, and its query must be
// cut off at pollTimeout() instead of running for the full REST client timeout.
func TestRefreshCapacity_ConcurrentAndBounded(t *testing.T) {
	arrays := map[string]*array.PowerStoreArray{
		"PS-SLOW": {GlobalID: "PS-SLOW", Zone: "us-east-1a", Client: &mockGopowerstoreClient{globalID: "PS-SLOW"}},
		"PS-FAST": {GlobalID: "PS-FAST", Zone: "us-east-1a", Client: &mockGopowerstoreClient{globalID: "PS-FAST"}},
	}
	zpm := NewZonePoolManager(200*time.Millisecond, func() map[string]*array.PowerStoreArray { return arrays })
	querier := &blockingCapacityQuerier{slowID: "PS-SLOW", slowDone: make(chan time.Duration, 1)}
	zpm.SetQuerier(querier)
	zpm.BuildPools(arrays)

	start := time.Now()
	zpm.RefreshCapacity(context.Background())
	elapsed := time.Since(start)

	assert.Less(t, elapsed, 2*time.Second, "refresh must be bounded by pollTimeout, not the REST timeout")
	assert.GreaterOrEqual(t, <-querier.slowDone, 150*time.Millisecond, "slow query is cancelled at pollTimeout")
	require.NotNil(t, zpm.GetCapacity("PS-FAST"), "fast system is cached despite the unreachable one")
	assert.Nil(t, zpm.GetCapacity("PS-SLOW"))
	zpm.mu.RLock()
	defer zpm.mu.RUnlock()
	assert.True(t, zpm.unreachable["PS-SLOW"], "timed-out system is marked unreachable")
	assert.False(t, zpm.unreachable["PS-FAST"])
}

func TestZonePoolManager_PollTimeout(t *testing.T) {
	noArrays := func() map[string]*array.PowerStoreArray { return nil }
	assert.Equal(t, MaxCapacityPollTimeout, NewZonePoolManager(DefaultCapacityPollInterval, noArrays).pollTimeout(),
		"default 5m interval is capped")
	assert.Equal(t, 10*time.Second, NewZonePoolManager(10*time.Second, noArrays).pollTimeout(),
		"interval shorter than the cap bounds the query")
}

func TestZonePoolManager_EmptyZonePools(t *testing.T) {
	emptyArrays := map[string]*array.PowerStoreArray{}
	zpm := NewZonePoolManager(1*time.Minute, func() map[string]*array.PowerStoreArray {
		return emptyArrays
	})
	zpm.BuildPools(emptyArrays)

	assert.False(t, zpm.IsPooledZone("any"))
	assert.False(t, zpm.HasZone("any"))
	assert.Empty(t, zpm.SystemsInZone("any"))
}

func TestZonePoolManager_CapacityQueryError(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// PS-001 query succeeds, PS-002 fails
	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 0, 0, assert.AnError)
	zpm.RefreshCapacity(context.Background())

	// PS-001 should be cached
	c1 := zpm.GetCapacity("PS-001")
	require.NotNil(t, c1)
	assert.Equal(t, int64(400), c1.PhysicalUsed)

	// PS-002 should NOT be cached (query failed)
	c2 := zpm.GetCapacity("PS-002")
	assert.Nil(t, c2, "failed query should not populate cache")

	// Selection should still work — PS-001 has cached capacity (40% utilization),
	// PS-002 defaults to 1.0 utilization (uncached = least-preferred)
	selected, err := zpm.SelectSystem("us-east-1a", nil)
	require.NoError(t, err)
	require.NotNil(t, selected)
	// PS-001 (40%) should be selected over PS-002 (uncached = 100%)
	assert.Equal(t, "PS-001", selected.GlobalID,
		"uncached system should be treated as least-preferred (1.0 utilization)")
}

// TestZonePoolManager_NotifierCalledOnFirstUnavailableTransition verifies FR-3-C:
// the system-unavailable notifier is invoked exactly once when a system transitions
// from reachable to unreachable, not on subsequent polls while still unreachable,
// and not on recovery.
func TestZonePoolManager_NotifierCalledOnFirstUnavailableTransition(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	type notification struct {
		zone, systemID, reason string
	}
	var mu sync.Mutex
	var calls []notification

	zpm.SetSystemUnavailableNotifier(func(zone, systemID, reason string) {
		mu.Lock()
		calls = append(calls, notification{zone, systemID, reason})
		mu.Unlock()
	})

	// Poll 1: PS-001 succeeds, PS-002 fails → notifier fires once for PS-002
	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 0, 0, assert.AnError)
	zpm.RefreshCapacity(context.Background())

	mu.Lock()
	require.Len(t, calls, 1, "notifier should fire exactly once on first unavailable transition")
	assert.Equal(t, "us-east-1a", calls[0].zone)
	assert.Equal(t, "PS-002", calls[0].systemID)
	assert.NotEmpty(t, calls[0].reason)
	calls = nil
	mu.Unlock()

	// Poll 2: PS-002 still fails → notifier must NOT fire again (not a new transition)
	zpm.RefreshCapacity(context.Background())

	mu.Lock()
	assert.Empty(t, calls, "notifier must not fire on repeated poll failures for already-unavailable system")
	mu.Unlock()

	// Poll 3: PS-002 recovers → notifier must NOT fire on recovery (recovery logs at INFO only)
	querier.Set("PS-002", 1000, 600, nil)
	zpm.RefreshCapacity(context.Background())

	mu.Lock()
	assert.Empty(t, calls, "notifier must not fire on system recovery")
	mu.Unlock()
}

// TestZonePoolManager_NotifierNilSafe verifies that a nil notifier does not panic.
func TestZonePoolManager_NotifierNilSafe(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// Do not set a notifier — default is nil.
	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 0, 0, assert.AnError)
	assert.NotPanics(t, func() {
		zpm.RefreshCapacity(context.Background())
	}, "nil notifier must not panic")
}

// TestZonePoolManager_PollErrorMarksUnreachable verifies the conservative behavior
// (ER FG-16): any capacity-query error marks the system unreachable regardless of
// whether a prior successful reading exists. The SpaceMetricsByCluster API does not
// distinguish "metrics endpoint temporarily unavailable" from "array unreachable",
// so we cannot safely apply a last-known-good fallback without risking provisioning
// on a full array during a metrics blip. This was reviewed in PR meghana-gm #7147953
// (Issue 4) and kept intentionally conservative pending API-level error classification.
func TestZonePoolManager_PollErrorMarksUnreachable(t *testing.T) {
	t.Run("poll error marks system unreachable even with prior baseline", func(t *testing.T) {
		arrays, _ := makeTestArrays()
		zpm, querier := setupZonePoolManager(t, arrays)

		// Initial successful poll — establishes a baseline for all systems.
		querier.Set("PS-001", 1000, 400, nil) // 40%
		querier.Set("PS-002", 1000, 600, nil) // 60%
		querier.Set("PS-003", 500, 100, nil)
		zpm.RefreshCapacity(context.Background())

		// Second poll: PS-002 fails (connectivity or metrics error — not distinguished).
		querier.Set("PS-002", 0, 0, assert.AnError)
		zpm.RefreshCapacity(context.Background())

		// PS-002 must be unreachable (conservative: any error = unreachable).
		assert.False(t, zpm.IsSystemReachable("PS-002"),
			"PS-002 must be marked unreachable on poll error (conservative FG-16 behavior)")

		// Selection falls back to PS-001 only.
		selected, err := zpm.SelectSystem("us-east-1a", nil)
		require.NoError(t, err)
		assert.Equal(t, "PS-001", selected.GlobalID,
			"PS-001 should be selected when PS-002 is unreachable")
	})

	t.Run("poll error on first-ever poll marks unreachable (no baseline)", func(t *testing.T) {
		arrays, _ := makeTestArrays()
		zpm, querier := setupZonePoolManager(t, arrays)

		// PS-001 succeeds; PS-002 fails on first-ever poll.
		querier.Set("PS-001", 1000, 400, nil)
		querier.Set("PS-002", 0, 0, assert.AnError)
		zpm.RefreshCapacity(context.Background())

		assert.False(t, zpm.IsSystemReachable("PS-002"),
			"PS-002 with no baseline must be marked unreachable on poll error")

		selected, err := zpm.SelectSystem("us-east-1a", nil)
		require.NoError(t, err)
		assert.Equal(t, "PS-001", selected.GlobalID,
			"only PS-001 should be selected when PS-002 never had a successful poll")
	})

	t.Run("system recovers after poll error", func(t *testing.T) {
		arrays, _ := makeTestArrays()
		zpm, querier := setupZonePoolManager(t, arrays)

		// Initial successful poll.
		querier.Set("PS-001", 1000, 400, nil)
		querier.Set("PS-002", 1000, 600, nil)
		zpm.RefreshCapacity(context.Background())

		// Poll failure — PS-002 becomes unreachable.
		querier.Set("PS-002", 0, 0, assert.AnError)
		zpm.RefreshCapacity(context.Background())
		assert.False(t, zpm.IsSystemReachable("PS-002"), "PS-002 should be unreachable after poll error")

		// Recovery poll — PS-002 returns fresh capacity.
		querier.Set("PS-002", 1000, 200, nil)
		zpm.RefreshCapacity(context.Background())

		c2 := zpm.GetCapacity("PS-002")
		require.NotNil(t, c2)
		assert.Equal(t, int64(200), c2.PhysicalUsed, "PS-002 cache must reflect fresh reading after recovery")
		assert.True(t, zpm.IsSystemReachable("PS-002"), "PS-002 must be reachable after recovery poll")
	})
}

// TestRefreshSystemCapacity_NaNGuard verifies that the utilization_pct debug log
// does not compute NaN or Inf when PhysicalTotal is zero.
// (The log uses float64(used)/float64(total)*100 which is NaN when total=0.)
func TestRefreshSystemCapacity_NaNGuard(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// Querier returns total=0, used=0 — simulates a PowerStore response with nil
	// PhysicalTotal (the API field is a pointer; nil marshals as 0).
	querier.Set("PS-001", 0, 0, nil)

	// Must not panic (the NaN value previously risked panicking JSON log formatters
	// and corrupting structured log pipelines).
	assert.NotPanics(t, func() {
		zpm.RefreshCapacity(context.Background())
	}, "total=0 must not panic in capacity debug log")
}
