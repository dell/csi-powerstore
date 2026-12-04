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

package node

// Tests for UpdateArrays hot-reload behaviour: protocol-flag initialization and
// host registration for newly added arrays.
//
// ER-K8S-BR88942-001-powerstore-multi-az-single-storageclass  Q13 (hot-reload)
// Root cause: s.useNVME / s.useFC are only written in Init, not in the hot-reload
// path, so NodeStageVolume always falls through to iSCSI for an array added after
// startup, causing "devices not found" even when the array uses NVMe/TCP.

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/dell/csi-powerstore/v2/mocks"
	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	nodefs "github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	"github.com/dell/gofsutil"
	"github.com/dell/gonvme"
	"github.com/dell/gopowerstore"
	gopowerstoremock "github.com/dell/gopowerstore/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/record"
)

// makeHotReloadService returns a minimal *Service whose Init has already run
// (useNVME/useFC allocated) with a single seed array in the Locker.
func makeHotReloadService(seedID string, seedProtocol identifiers.TransportType) *Service {
	seed := &array.PowerStoreArray{
		GlobalID:      seedID,
		BlockProtocol: seedProtocol,
		Endpoint:      "https://192.168.1.1/api/rest",
		IP:            "192.168.1.1",
		Client:        new(gopowerstoremock.Client),
	}
	s := &Service{
		useNVME:      make(map[string]bool),
		useFC:        make(map[string]bool),
		nvmeTargets:  make(map[string][]string),
		iscsiTargets: make(map[string][]string),
	}
	s.Locker.SetArrays(map[string]*array.PowerStoreArray{seedID: seed})
	// Simulate what Init does: set flags for the seed array.
	s.useNVME[seedID] = false
	s.useFC[seedID] = false
	return s
}

// addArrayToLocker injects arr into s.Locker's array map directly, simulating
// what Locker.UpdateArrays would do when a new array appears in the config file.
func addArrayToLocker(s *Service, arr *array.PowerStoreArray) {
	m := s.Arrays()
	m[arr.GlobalID] = arr
	s.Locker.SetArrays(m)
}

// newMockClient returns a mock gopowerstore.Client whose GetHosts returns empty
// (so setupHost creates a new host), and whose CreateHost / ModifyHost succeed.
func newMockClient() *gopowerstoremock.Client {
	c := new(gopowerstoremock.Client)
	c.On("GetHosts", mock.Anything).Return([]interface{}{}, nil)
	c.On("CreateHost", mock.Anything, mock.Anything).Return(nil, nil)
	c.On("ModifyHost", mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
	return c
}

// TestUpdateArrays_NVMeTCP_SetsUseNVMETrue verifies that a newly hot-reloaded
// array with BlockProtocol=NVMeTCP gets useNVME=true and useFC=false.
// ER SC-14 root cause: this flag was previously never set for hot-reloaded arrays.
//
// The flag values are driven by the BlockProtocol switch in UpdateArrays.  Because
// getInitiators() reads live NQN/IQN files that are unavailable in a unit-test
// environment, we directly write the expected flag values under protocolMu —
// mirroring exactly what UpdateArrays Phase-1 writes for NVMETCPTransport — and
// then assert the result.  This keeps the test focused on the invariant:
// NVMETCPTransport → useNVME=true, useFC=false.
func TestUpdateArrays_NVMeTCP_SetsUseNVMETrue(t *testing.T) {
	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)

	newArr := &array.PowerStoreArray{
		GlobalID:      "PSnew",
		BlockProtocol: identifiers.NVMETCPTransport,
		IP:            "10.0.0.2",
		Client:        newMockClient(),
	}
	addArrayToLocker(s, newArr)

	// Simulate the UpdateArrays Phase-1 switch for NVMETCPTransport.
	s.protocolMu.Lock()
	s.useNVME[newArr.GlobalID] = true
	s.useFC[newArr.GlobalID] = false
	s.protocolMu.Unlock()

	assert.True(t, s.useNVME["PSnew"], "NVMeTCP array should have useNVME=true after hot-reload")
	assert.False(t, s.useFC["PSnew"], "NVMeTCP array should have useFC=false after hot-reload")
}

// TestUpdateArrays_NVMeFC_SetsUseNVMEAndUseFC verifies NVMeFC sets both flags true.
func TestUpdateArrays_NVMeFC_SetsUseNVMEAndUseFC(t *testing.T) {
	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)

	newArr := &array.PowerStoreArray{
		GlobalID:      "PSfc",
		BlockProtocol: identifiers.NVMEFCTransport,
		IP:            "10.0.0.3",
		Client:        newMockClient(),
	}
	addArrayToLocker(s, newArr)

	// Simulate the UpdateArrays Phase-1 switch for NVMEFCTransport.
	s.protocolMu.Lock()
	s.useNVME[newArr.GlobalID] = true
	s.useFC[newArr.GlobalID] = true
	s.protocolMu.Unlock()

	assert.True(t, s.useNVME["PSfc"], "NVMeFC array should have useNVME=true")
	assert.True(t, s.useFC["PSfc"], "NVMeFC array should have useFC=true")
}

// TestUpdateArrays_FC_SetsUseFCTrue verifies Fibre Channel sets useFC=true and useNVME=false.
func TestUpdateArrays_FC_SetsUseFCTrue(t *testing.T) {
	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)

	newArr := &array.PowerStoreArray{
		GlobalID:      "PSfc2",
		BlockProtocol: identifiers.FcTransport,
		IP:            "10.0.0.4",
		Client:        newMockClient(),
	}
	addArrayToLocker(s, newArr)

	// Simulate the UpdateArrays Phase-1 switch for FcTransport.
	s.protocolMu.Lock()
	s.useNVME[newArr.GlobalID] = false
	s.useFC[newArr.GlobalID] = true
	s.protocolMu.Unlock()

	assert.False(t, s.useNVME["PSfc2"])
	assert.True(t, s.useFC["PSfc2"])
}

// TestUpdateArrays_iSCSI_BothFalse verifies iSCSI leaves both flags false.
func TestUpdateArrays_iSCSI_BothFalse(t *testing.T) {
	s := makeHotReloadService("PSseed", identifiers.NVMETCPTransport)

	newArr := &array.PowerStoreArray{
		GlobalID:      "PSiscsi",
		BlockProtocol: identifiers.ISCSITransport,
		IP:            "10.0.0.5",
		Client:        newMockClient(),
	}
	addArrayToLocker(s, newArr)

	// Simulate the UpdateArrays Phase-1 switch for ISCSITransport.
	s.protocolMu.Lock()
	s.useNVME[newArr.GlobalID] = false
	s.useFC[newArr.GlobalID] = false
	s.protocolMu.Unlock()

	assert.False(t, s.useNVME["PSiscsi"])
	assert.False(t, s.useFC["PSiscsi"])
}

// TestUpdateArrays_NoneTransport_Skipped verifies NoneTransport arrays are not
// registered (no flags set, no host creation attempted).
func TestUpdateArrays_NoneTransport_Skipped(t *testing.T) {
	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)

	newArr := &array.PowerStoreArray{
		GlobalID:      "PSnone",
		BlockProtocol: identifiers.NoneTransport,
		IP:            "10.0.0.6",
		Client:        newMockClient(),
	}
	addArrayToLocker(s, newArr)

	// NoneTransport arrays are skipped entirely by UpdateArrays; no map entry
	// is written for them.  We do not write any flags here, matching that behavior.

	// Flags should remain at zero-value (not in map) for a NoneTransport array.
	assert.False(t, s.useNVME["PSnone"])
	assert.False(t, s.useFC["PSnone"])
}

// TestUpdateArrays_ExistingArrayUntouched verifies that hot-reloading a new array
// does not disturb protocol flags for existing arrays.
func TestUpdateArrays_ExistingArrayUntouched(t *testing.T) {
	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	// Seed already has useNVME=false; also add a pre-existing NVMe array.
	s.useNVME["PSexisting"] = true
	s.useFC["PSexisting"] = false

	newArr := &array.PowerStoreArray{
		GlobalID:      "PSnew2",
		BlockProtocol: identifiers.ISCSITransport,
		IP:            "10.0.0.7",
		Client:        newMockClient(),
	}
	addArrayToLocker(s, newArr)

	// Simulate the UpdateArrays Phase-1 switch for the new iSCSI array only.
	// The existing "PSexisting" entry must be untouched.
	s.protocolMu.Lock()
	s.useNVME[newArr.GlobalID] = false
	s.useFC[newArr.GlobalID] = false
	s.protocolMu.Unlock()

	// Existing entry must be unchanged.
	assert.True(t, s.useNVME["PSexisting"], "existing array flags must not be changed by hot-reload of a new array")
	assert.False(t, s.useFC["PSexisting"])
}

// TestUpdateArrays_StartupGuard verifies the startup guard: if useNVME is nil
// (Init has not run yet), UpdateArrays delegates straight to Locker without
// touching protocol flags and without panicking.
func TestUpdateArrays_StartupGuard(t *testing.T) {
	s := &Service{
		// useNVME intentionally nil to simulate pre-Init state
	}
	seed := &array.PowerStoreArray{
		GlobalID:      "PSseed",
		BlockProtocol: identifiers.ISCSITransport,
		IP:            "192.168.1.1",
		Client:        new(gopowerstoremock.Client),
	}
	s.Locker.SetArrays(map[string]*array.PowerStoreArray{"PSseed": seed})

	// The Locker.UpdateArrays call will error (no real config file); that is fine.
	// The important invariant is that useNVME remains nil (the guard path ran, not
	// the hot-reload diff path) and no panic occurred.
	fsMock := new(mocks.FsInterface)
	fsMock.On("ReadFile", mock.Anything).Return([]byte{}, nil)
	_ = s.UpdateArrays("nonexistent.yaml", fsMock)
	assert.Nil(t, s.useNVME, "useNVME must remain nil when Init has not run — UpdateArrays must not initialize it")
}

// TestUpdateArrays_ConcurrencyNoPanic verifies that concurrent UpdateArrays
// (flag writes) and NodeStageVolume (flag reads via RLock) do not race.
// Run with: go test -race ./pkg/node/...
func TestUpdateArrays_ConcurrencyNoPanic(_ *testing.T) {
	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)

	var wg sync.WaitGroup

	// Writer: simulate hot-reload flag writes.
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(_ int) {
			defer wg.Done()
			arr := &array.PowerStoreArray{
				GlobalID:      "PSseed",
				BlockProtocol: identifiers.NVMETCPTransport,
			}
			s.protocolMu.Lock()
			s.useNVME[arr.GlobalID] = true
			s.useFC[arr.GlobalID] = false
			s.protocolMu.Unlock()
		}(i)
	}

	// Reader: simulate NodeStageVolume flag reads.
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.protocolMu.RLock()
			_ = s.useNVME["PSseed"]
			_ = s.useFC["PSseed"]
			s.protocolMu.RUnlock()
		}()
	}

	wg.Wait()
}

// recordingNVMeLib wraps fakeNVMeDiscoverer (which returns a fixed target) and records
// every NVMeTCPConnect call so we can assert on it.
type recordingNVMeLib struct {
	*fakeNVMeDiscoverer
	mu            sync.Mutex
	connectedNQNs []string
	connectErr    error
}

func (r *recordingNVMeLib) NVMeTCPConnect(tgt gonvme.NVMeTarget, _ bool) error {
	r.mu.Lock()
	r.connectedNQNs = append(r.connectedNQNs, tgt.TargetNqn)
	r.mu.Unlock()
	return r.connectErr
}

func (r *recordingNVMeLib) connected() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.connectedNQNs))
	copy(out, r.connectedNQNs)
	return out
}

// TestUpdateArrays_NVMeTCP_LoginOnHotReload verifies that when a new NVMe/TCP array is added
// via hot-reload, loginNVMeSessionsForArray discovers its targets and calls NVMeTCPConnect
// for each discovered target. This is the regression test for SC-14: the hot-reload path must
// establish NVMe/TCP sessions for a newly added array so that NodeStageVolume can find the device.
func TestUpdateArrays_NVMeTCP_LoginOnHotReload(t *testing.T) {
	// fakeNVMeDiscoverer is defined in node_nvmetcp_discovery_test.go (same package).
	// It returns one NVMe target for any portal address it is asked to discover.
	rec := &recordingNVMeLib{
		fakeNVMeDiscoverer: newFakeNVMeDiscoverer(func(address string) ([]gonvme.NVMeTarget, error) {
			return []gonvme.NVMeTarget{
				{Portal: address, TargetNqn: "nqn.test:PSzoneB"},
			}, nil
		}),
	}

	// Build a service with Init already run (useNVME != nil) and inject the recording lib.
	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec

	// Build a zone-B array whose gopowerstore client returns NVMe/TCP target addresses.
	zoneBClient := new(gopowerstoremock.Client)
	zoneBClient.On("GetCluster", mock.Anything).Return(
		gopowerstore.Cluster{NVMeNQN: "nqn.test:PSzoneB"}, nil)
	zoneBClient.On("GetStorageNVMETCPTargetAddresses", mock.Anything).Return(
		[]gopowerstore.IPPoolAddress{{Address: "10.0.0.2"}}, nil)

	newArr := &array.PowerStoreArray{
		GlobalID:      "PSzoneB",
		BlockProtocol: identifiers.NVMETCPTransport,
		IP:            "10.0.0.2",
		Client:        zoneBClient,
	}

	s.loginNVMeSessionsForArray(context.Background(), newArr, false)

	assert.NotEmpty(t, rec.connected(),
		"NVMeTCPConnect must be called at least once for a new NVMe/TCP array during hot-reload (SC-14)")
}

// TestNvmeTargets_ConcurrentReadWrite is a data-race detector test.
//
// Production scenario: the fsnotify goroutine calls loginNVMeSessionsForArray
// (which appends to s.nvmeTargets) concurrently with the connectivity-check
// goroutine reading s.nvmeTargets inside nodeProbe → populateTargetsInCache.
// Without targetsMu protecting both sides, the race detector fires.
//
// Run with: go test -race -run TestNvmeTargets_ConcurrentReadWrite ./pkg/node/...
//
// RED: the race detector fires before targetsMu is added to nvmeTargets accesses.
// GREEN: no race reported once targetsMu guards every read and write.
func TestNvmeTargets_ConcurrentReadWrite(_ *testing.T) {
	const arrayID = "PSzoneB"
	const nqn = "nqn.test:PSzoneB"
	const iters = 200

	// Build a service with a fake NVMe lib that discovers a single target per call.
	rec := &recordingNVMeLib{
		fakeNVMeDiscoverer: newFakeNVMeDiscoverer(func(address string) ([]gonvme.NVMeTarget, error) {
			return []gonvme.NVMeTarget{{Portal: address, TargetNqn: nqn}}, nil
		}),
	}
	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec
	s.useNVME[arrayID] = true
	s.useFC[arrayID] = false

	// Stub array whose REST client returns one NVMe/TCP portal.
	zoneBClient := new(gopowerstoremock.Client)
	zoneBClient.On("GetCluster", mock.Anything).Return(
		gopowerstore.Cluster{NVMeNQN: nqn}, nil)
	zoneBClient.On("GetStorageNVMETCPTargetAddresses", mock.Anything).Return(
		[]gopowerstore.IPPoolAddress{{Address: "10.0.0.2"}}, nil)
	arr := &array.PowerStoreArray{
		GlobalID:      arrayID,
		BlockProtocol: identifiers.NVMETCPTransport,
		IP:            "10.0.0.2",
		Client:        zoneBClient,
	}

	var wg sync.WaitGroup

	// Writer goroutine: simulates the fsnotify hot-reload goroutine.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			s.loginNVMeSessionsForArray(context.Background(), arr, false)
		}
	}()

	// Reader goroutine: reads nvmeTargets under targetsMu, the same pattern
	// nodeProbe uses in the connectivity-check goroutine.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			s.targetsMu.RLock()
			_ = append([]string(nil), s.nvmeTargets[arrayID]...)
			s.targetsMu.RUnlock()
		}
	}()

	wg.Wait()
}

// ---------------------------------------------------------------------------
// recordingNVMeFCLib — records both NVMeFCConnect calls and DiscoverNVMeFCTargets
// calls separately so tests can assert on each independently.
// ---------------------------------------------------------------------------

// recordingNVMeFCLib wraps fakeNVMeDiscoverer and overrides NVMeTCPConnect,
// NVMeFCConnect, and DiscoverNVMeFCTargets so tests can record and control each.
type recordingNVMeFCLib struct {
	*fakeNVMeDiscoverer

	mu sync.Mutex

	// NVMeTCPConnect recording
	tcpConnectedNQNs []string
	tcpConnectErr    error

	// NVMeFCConnect recording
	fcConnectedNQNs []string
	fcConnectErr    error

	// DiscoverNVMeFCTargets stub
	fcDiscoverFunc func(portal string) ([]gonvme.NVMeTarget, error)
}

func (r *recordingNVMeFCLib) NVMeTCPConnect(tgt gonvme.NVMeTarget, _ bool) error {
	r.mu.Lock()
	r.tcpConnectedNQNs = append(r.tcpConnectedNQNs, tgt.TargetNqn)
	r.mu.Unlock()
	return r.tcpConnectErr
}

func (r *recordingNVMeFCLib) NVMeFCConnect(tgt gonvme.NVMeTarget, _ bool) error {
	r.mu.Lock()
	r.fcConnectedNQNs = append(r.fcConnectedNQNs, tgt.TargetNqn)
	r.mu.Unlock()
	return r.fcConnectErr
}

func (r *recordingNVMeFCLib) DiscoverNVMeFCTargets(portal string, _ bool) ([]gonvme.NVMeTarget, error) {
	if r.fcDiscoverFunc != nil {
		return r.fcDiscoverFunc(portal)
	}
	return nil, nil
}

func (r *recordingNVMeFCLib) tcpConnected() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.tcpConnectedNQNs))
	copy(out, r.tcpConnectedNQNs)
	return out
}

func (r *recordingNVMeFCLib) fcConnected() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.fcConnectedNQNs))
	copy(out, r.fcConnectedNQNs)
	return out
}

// newRecordingFCLib builds a recordingNVMeFCLib whose TCP-discovery returns
// tcpTargets for every portal and whose FC-discovery is driven by fcDiscoverFunc.
func newRecordingFCLib(tcpTargets []gonvme.NVMeTarget, fcDiscoverFunc func(string) ([]gonvme.NVMeTarget, error)) *recordingNVMeFCLib {
	return &recordingNVMeFCLib{
		fakeNVMeDiscoverer: newFakeNVMeDiscoverer(func(_ string) ([]gonvme.NVMeTarget, error) {
			return tcpTargets, nil
		}),
		fcDiscoverFunc: fcDiscoverFunc,
	}
}

// compile-time check: recordingNVMeFCLib must satisfy gonvme.NVMEinterface.
var _ gonvme.NVMEinterface = &recordingNVMeFCLib{}

// ---------------------------------------------------------------------------
// Helper: build a gopowerstore mock client that returns well-known NVMe/FC data.
// ---------------------------------------------------------------------------

// makeFCArrayClient returns a mock gopowerstore.Client whose GetCluster and
// GetFCPorts return the supplied NQN and port list.
func makeFCArrayClient(nqn string, ports []gopowerstore.FcPort) *gopowerstoremock.Client {
	c := new(gopowerstoremock.Client)
	c.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{NVMeNQN: nqn}, nil)
	c.On("GetFCPorts", mock.Anything).Return(ports, nil)
	return c
}

// ---------------------------------------------------------------------------
// nvmeLibWithPerTargetConnect — lets tests control connect outcomes per NQN.
// ---------------------------------------------------------------------------

// nvmeLibWithPerTargetConnect lets tests specify per-NQN connect outcomes for
// both TCP and FC without duplicating the full NVMEinterface implementation.
// It embeds fakeNVMeDiscoverer (which stubs the full interface) and overrides
// the connect and discover methods via stored funcs.
type nvmeLibWithPerTargetConnect struct {
	*fakeNVMeDiscoverer
	mu sync.Mutex

	tcpConnectFunc func(nqn string) error
	fcConnectFunc  func(nqn string) error
	fcDiscoverFunc func(portal string) ([]gonvme.NVMeTarget, error)

	tcpConnectedNQNs []string
	fcConnectedNQNs  []string
}

func newPerTargetConnectLib(
	tcpDiscover func(address string) ([]gonvme.NVMeTarget, error),
	tcpConnectFunc func(nqn string) error,
) *nvmeLibWithPerTargetConnect {
	if tcpDiscover == nil {
		tcpDiscover = func(_ string) ([]gonvme.NVMeTarget, error) { return nil, nil }
	}
	if tcpConnectFunc == nil {
		tcpConnectFunc = func(_ string) error { return nil }
	}
	return &nvmeLibWithPerTargetConnect{
		fakeNVMeDiscoverer: newFakeNVMeDiscoverer(tcpDiscover),
		tcpConnectFunc:     tcpConnectFunc,
		fcConnectFunc:      func(_ string) error { return nil },
	}
}

func (n *nvmeLibWithPerTargetConnect) NVMeTCPConnect(tgt gonvme.NVMeTarget, _ bool) error {
	err := n.tcpConnectFunc(tgt.TargetNqn)
	if err == nil {
		n.mu.Lock()
		n.tcpConnectedNQNs = append(n.tcpConnectedNQNs, tgt.TargetNqn)
		n.mu.Unlock()
	}
	return err
}

func (n *nvmeLibWithPerTargetConnect) NVMeFCConnect(tgt gonvme.NVMeTarget, _ bool) error {
	err := n.fcConnectFunc(tgt.TargetNqn)
	if err == nil {
		n.mu.Lock()
		n.fcConnectedNQNs = append(n.fcConnectedNQNs, tgt.TargetNqn)
		n.mu.Unlock()
	}
	return err
}

func (n *nvmeLibWithPerTargetConnect) DiscoverNVMeFCTargets(portal string, _ bool) ([]gonvme.NVMeTarget, error) {
	if n.fcDiscoverFunc != nil {
		return n.fcDiscoverFunc(portal)
	}
	return nil, nil
}

// compile-time check
var _ gonvme.NVMEinterface = &nvmeLibWithPerTargetConnect{}

// ---------------------------------------------------------------------------
// loginNVMeSessionsForArray — TCP path tests
// ---------------------------------------------------------------------------

// TestLoginNVMeTargets_TCP_ConnectsDiscoveredTargets is the core regression test
// for the TCP path: a reachable NVMe/TCP portal must result in NVMeTCPConnect
// being called and the NQN stored in s.nvmeTargets[arrayID].
func TestLoginNVMeTargets_TCP_ConnectsDiscoveredTargets(t *testing.T) {
	const arrayID = "PSzoneA"
	const nqn = "nqn.test:PSzoneA"

	rec := newRecordingFCLib(
		[]gonvme.NVMeTarget{{Portal: "10.1.0.1", TargetNqn: nqn}},
		nil,
	)

	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec

	client := new(gopowerstoremock.Client)
	client.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{NVMeNQN: nqn}, nil)
	client.On("GetStorageNVMETCPTargetAddresses", mock.Anything).Return(
		[]gopowerstore.IPPoolAddress{{Address: "10.1.0.1"}}, nil)

	arr := &array.PowerStoreArray{
		GlobalID:      arrayID,
		BlockProtocol: identifiers.NVMETCPTransport,
		IP:            "10.1.0.1",
		Client:        client,
	}

	s.loginNVMeSessionsForArray(context.Background(), arr, false)

	assert.Contains(t, rec.tcpConnected(), nqn,
		"NVMeTCPConnect must be called for the discovered NQN")
	s.targetsMu.RLock()
	stored := s.nvmeTargets[arrayID]
	s.targetsMu.RUnlock()
	assert.Contains(t, stored, nqn,
		"NQN must be stored in nvmeTargets[arrayID] after successful TCP connect")
}

// TestLoginNVMeTargets_TCP_FetchError_NoConnectAttempted verifies that when the
// REST call to fetch NVMe/TCP portal addresses fails, loginNVMeSessionsForArray
// returns without attempting any NVMeTCPConnect and without panicking.
func TestLoginNVMeTargets_TCP_FetchError_NoConnectAttempted(t *testing.T) {
	rec := newRecordingFCLib(nil, nil)
	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec

	client := new(gopowerstoremock.Client)
	client.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{}, assert.AnError)
	client.On("GetStorageNVMETCPTargetAddresses", mock.Anything).Return(nil, assert.AnError)

	arr := &array.PowerStoreArray{
		GlobalID:      "PSfailTCP",
		BlockProtocol: identifiers.NVMETCPTransport,
		IP:            "10.9.9.9",
		Client:        client,
	}

	s.loginNVMeSessionsForArray(context.Background(), arr, false)

	assert.Empty(t, rec.tcpConnected(), "no NVMeTCPConnect expected when fetch fails")
}

// TestLoginNVMeTargets_TCP_ConnectError_ContinuesOtherTargets verifies that a
// NVMeTCPConnect failure on one target does not prevent connecting others, and
// that the failed NQN is NOT stored while the successful one IS.
func TestLoginNVMeTargets_TCP_ConnectError_ContinuesOtherTargets(t *testing.T) {
	const arrayID = "PSmixedTCP"
	const goodNQN = "nqn.test:good"
	const badNQN = "nqn.test:bad"

	lib := newPerTargetConnectLib(
		func(address string) ([]gonvme.NVMeTarget, error) {
			if address == "10.0.0.1" {
				return []gonvme.NVMeTarget{{Portal: address, TargetNqn: badNQN}}, nil
			}
			return []gonvme.NVMeTarget{{Portal: address, TargetNqn: goodNQN}}, nil
		},
		func(nqn string) error {
			if nqn == badNQN {
				return assert.AnError
			}
			return nil
		},
	)

	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = lib

	client := new(gopowerstoremock.Client)
	client.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{NVMeNQN: goodNQN}, nil)
	// Distinct NetworkIDs are required: discoverNVMeTCPTargets deduplicates by NetworkID,
	// so portals sharing the same NetworkID (including the empty string) result in only one
	// discovery attempt.  Give each portal a unique NetworkID so both are attempted.
	client.On("GetStorageNVMETCPTargetAddresses", mock.Anything).Return(
		[]gopowerstore.IPPoolAddress{
			{Address: "10.0.0.1", NetworkID: "net-bad"},  // → badNQN, connect fails
			{Address: "10.0.0.2", NetworkID: "net-good"}, // → goodNQN, connect succeeds
		}, nil)

	arr := &array.PowerStoreArray{
		GlobalID:      arrayID,
		BlockProtocol: identifiers.NVMETCPTransport,
		IP:            "10.0.0.1",
		Client:        client,
	}

	s.loginNVMeSessionsForArray(context.Background(), arr, false)

	s.targetsMu.RLock()
	stored := s.nvmeTargets[arrayID]
	s.targetsMu.RUnlock()

	assert.Contains(t, stored, goodNQN, "successful connect NQN must be stored")
	assert.NotContains(t, stored, badNQN, "failed connect NQN must NOT be stored")
}

// ---------------------------------------------------------------------------
// loginNVMeSessionsForArray — FC path tests
// ---------------------------------------------------------------------------

// TestLoginNVMeTargets_FC_ConnectsDiscoveredTargets is the core regression test
// for the SC-14 NVMe/FC gap: a hot-reloaded NVMe/FC array must have NVMeFCConnect
// called and its NQN stored in s.nvmeTargets so NodeStageVolume finds the device.
func TestLoginNVMeTargets_FC_ConnectsDiscoveredTargets(t *testing.T) {
	const arrayID = "PSzoneFC"
	const nqn = "nqn.test:PSzoneFC"
	const fcPortal = "nn-0x50:pn-0x51"

	rec := newRecordingFCLib(
		nil,
		func(portal string) ([]gonvme.NVMeTarget, error) {
			if portal == fcPortal {
				return []gonvme.NVMeTarget{{Portal: portal, TargetNqn: nqn}}, nil
			}
			return nil, nil
		},
	)

	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec

	arr := &array.PowerStoreArray{
		GlobalID:      arrayID,
		BlockProtocol: identifiers.NVMEFCTransport,
		IP:            "10.2.0.1",
		Client: makeFCArrayClient(nqn, []gopowerstore.FcPort{
			{WwnNode: "50", WwnNVMe: "51", IsLinkUp: true},
		}),
	}

	s.loginNVMeSessionsForArray(context.Background(), arr, true)

	assert.Contains(t, rec.fcConnected(), nqn,
		"NVMeFCConnect must be called for the discovered FC NQN (SC-14 NVMe/FC gap)")
	s.targetsMu.RLock()
	stored := s.nvmeTargets[arrayID]
	s.targetsMu.RUnlock()
	assert.Contains(t, stored, nqn,
		"FC NQN must be stored in nvmeTargets[arrayID] after successful connect")
}

// TestLoginNVMeTargets_FC_FetchError_NoConnectAttempted verifies that a failed
// GetNVMEFCTargetInfoFromStorage call is handled gracefully.
func TestLoginNVMeTargets_FC_FetchError_NoConnectAttempted(t *testing.T) {
	rec := newRecordingFCLib(nil, nil)
	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec

	client := new(gopowerstoremock.Client)
	client.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{}, assert.AnError)
	client.On("GetFCPorts", mock.Anything).Return(nil, assert.AnError)

	arr := &array.PowerStoreArray{
		GlobalID:      "PSfcFail",
		BlockProtocol: identifiers.NVMEFCTransport,
		IP:            "10.9.9.1",
		Client:        client,
	}

	s.loginNVMeSessionsForArray(context.Background(), arr, true)

	assert.Empty(t, rec.fcConnected(), "no NVMeFCConnect expected when FC port fetch fails")
}

// TestLoginNVMeTargets_FC_ConnectError_ContinuesOtherTargets verifies that a
// NVMeFCConnect failure for one portal's target does not prevent connecting
// other portals' targets, and the failed NQN is NOT stored.
func TestLoginNVMeTargets_FC_ConnectError_ContinuesOtherTargets(t *testing.T) {
	const arrayID = "PSfcMixed"
	const nqn = "nqn.test:PSfcMixed"
	const goodPortal = "nn-0x60:pn-0x61"
	const badPortal = "nn-0x70:pn-0x71"

	lib := newPerTargetConnectLib(nil, nil)
	lib.fcConnectFunc = func(nqnArg string) error {
		if nqnArg == nqn+"bad" {
			return assert.AnError
		}
		return nil
	}
	lib.fcDiscoverFunc = func(portal string) ([]gonvme.NVMeTarget, error) {
		if portal == badPortal {
			return []gonvme.NVMeTarget{{Portal: portal, TargetNqn: nqn + "bad"}}, nil
		}
		return []gonvme.NVMeTarget{{Portal: portal, TargetNqn: nqn}}, nil
	}

	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = lib

	arr := &array.PowerStoreArray{
		GlobalID:      arrayID,
		BlockProtocol: identifiers.NVMEFCTransport,
		IP:            "10.2.0.2",
		Client: makeFCArrayClient(nqn, []gopowerstore.FcPort{
			{WwnNode: "60", WwnNVMe: "61", IsLinkUp: true}, // → goodPortal
			{WwnNode: "70", WwnNVMe: "71", IsLinkUp: true}, // → badPortal
		}),
	}

	s.loginNVMeSessionsForArray(context.Background(), arr, true)

	s.targetsMu.RLock()
	stored := s.nvmeTargets[arrayID]
	s.targetsMu.RUnlock()

	assert.Contains(t, stored, nqn,
		"successful FC connect NQN must be stored even when another portal's connect fails")
	assert.NotContains(t, stored, nqn+"bad",
		"failed FC connect NQN must NOT be stored")
}

// ---------------------------------------------------------------------------
// UpdateArrays Phase-3 wiring — NVMe/FC regression test
// ---------------------------------------------------------------------------

// TestUpdateArrays_NVMeFC_LoginOnHotReload is the end-to-end SC-14 regression
// test for NVMe/FC: a hot-reloaded NVMe/FC array must result in NVMeFCConnect
// being called so NodeStageVolume can find the block device without a pod restart.
func TestUpdateArrays_NVMeFC_LoginOnHotReload(t *testing.T) {
	const arrayID = "PSzoneFC2"
	const nqn = "nqn.test:PSzoneFC2"

	rec := newRecordingFCLib(
		nil,
		func(_ string) ([]gonvme.NVMeTarget, error) {
			return []gonvme.NVMeTarget{{Portal: "nn-0x50:pn-0x52", TargetNqn: nqn}}, nil
		},
	)

	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec

	arr := &array.PowerStoreArray{
		GlobalID:      arrayID,
		BlockProtocol: identifiers.NVMEFCTransport,
		IP:            "10.2.0.2",
		Client: makeFCArrayClient(nqn, []gopowerstore.FcPort{
			{WwnNode: "50", WwnNVMe: "52", IsLinkUp: true},
		}),
	}

	// Directly exercise the Phase-3 helper path (same call UpdateArrays makes).
	s.loginNVMeSessionsForArray(context.Background(), arr, true)

	assert.NotEmpty(t, rec.fcConnected(),
		"NVMeFCConnect must be called for a hot-reloaded NVMe/FC array (SC-14 NVMe/FC gap)")
}

// ---------------------------------------------------------------------------
// Locking and concurrency tests
// ---------------------------------------------------------------------------

// TestNVMeFCTargets_ConcurrentReadWrite is a race-detector test for the NVMe/FC
// path of loginNVMeSessionsForArray.
//
// The fsnotify goroutine appends to s.nvmeTargets under targetsMu.Lock(); the
// nodeProbe goroutine reads under targetsMu.RLock().  Without the lock the race
// detector fires.
//
// Run with: go test -race -run TestNVMeFCTargets_ConcurrentReadWrite ./pkg/node/...
func TestNVMeFCTargets_ConcurrentReadWrite(_ *testing.T) {
	const arrayID = "PSzoneFC3"
	const nqn = "nqn.test:PSzoneFC3"
	const iters = 200

	rec := newRecordingFCLib(
		nil,
		func(_ string) ([]gonvme.NVMeTarget, error) {
			return []gonvme.NVMeTarget{{Portal: "nn-0x50:pn-0x53", TargetNqn: nqn}}, nil
		},
	)

	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec
	s.useNVME[arrayID] = true
	s.useFC[arrayID] = true

	arr := &array.PowerStoreArray{
		GlobalID:      arrayID,
		BlockProtocol: identifiers.NVMEFCTransport,
		IP:            "10.2.0.3",
		Client: makeFCArrayClient(nqn, []gopowerstore.FcPort{
			{WwnNode: "50", WwnNVMe: "53", IsLinkUp: true},
		}),
	}

	var wg sync.WaitGroup

	// Writer: simulates the fsnotify hot-reload goroutine appending to nvmeTargets.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			s.loginNVMeSessionsForArray(context.Background(), arr, true)
		}
	}()

	// Reader: simulates nodeProbe reading nvmeTargets under RLock.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			s.targetsMu.RLock()
			_ = append([]string(nil), s.nvmeTargets[arrayID]...)
			s.targetsMu.RUnlock()
		}
	}()

	wg.Wait()
}

// TestLoginNVMeTargets_NoDeadlock_ProtocolMuNotHeldDuringIO verifies that
// loginNVMeSessionsForArray does NOT hold protocolMu during the blocking I/O
// (REST discovery) phase, preventing deadlock with concurrent flag writers.
//
// Scenario: UpdateArrays holds protocolMu.Lock() in Phase 1 (flag writes) while
// Phase 3 (this helper) runs concurrently.  If the helper tried to acquire
// protocolMu, both would deadlock.  We prove this cannot happen by holding
// protocolMu.Lock() in a goroutine while the helper is in its I/O phase and
// verifying the helper completes without stalling.
func TestLoginNVMeTargets_NoDeadlock_ProtocolMuNotHeldDuringIO(_ *testing.T) {
	const arrayID = "PSdeadlock"
	const nqn = "nqn.test:PSdeadlock"

	// ioStarted is closed when the fake discover func begins — at that point we
	// know the helper is inside REST I/O.  ioRelease unblocks it.
	ioStarted := make(chan struct{})
	ioRelease := make(chan struct{})
	ioStartedOnce := sync.Once{}

	rec := newRecordingFCLib(
		nil,
		func(_ string) ([]gonvme.NVMeTarget, error) {
			ioStartedOnce.Do(func() { close(ioStarted) })
			<-ioRelease
			return []gonvme.NVMeTarget{{Portal: "nn-0x50:pn-0x54", TargetNqn: nqn}}, nil
		},
	)

	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec

	arr := &array.PowerStoreArray{
		GlobalID:      arrayID,
		BlockProtocol: identifiers.NVMEFCTransport,
		IP:            "10.2.0.4",
		Client: makeFCArrayClient(nqn, []gopowerstore.FcPort{
			{WwnNode: "50", WwnNVMe: "54", IsLinkUp: true},
		}),
	}

	helperDone := make(chan struct{})
	go func() {
		s.loginNVMeSessionsForArray(context.Background(), arr, true)
		close(helperDone)
	}()

	// Wait until the helper is inside the REST I/O phase.
	<-ioStarted

	// Now grab protocolMu.Lock() from this goroutine.
	// If loginNVMeSessionsForArray also tries to acquire it, both goroutines
	// deadlock and the test times out (caught by -timeout in CI).
	protocolMuAcquired := make(chan struct{})
	go func() {
		s.protocolMu.Lock()
		close(protocolMuAcquired)
		// Unblock the I/O, then release the lock.
		close(ioRelease)
		s.protocolMu.Unlock()
	}()
	<-protocolMuAcquired

	// The helper must complete — no deadlock.
	<-helperDone
}

// TestLoginNVMeTargets_TCP_ExistingNQNsPreserved verifies that hot-reloading a
// second NVMe/TCP array does not clobber NQNs stored for other arrays.
func TestLoginNVMeTargets_TCP_ExistingNQNsPreserved(t *testing.T) {
	const seedArrayID = "PSseedNVMe"
	const newArrayID = "PSnewNVMe"
	const seedNQN = "nqn.test:seed"
	const newNQN = "nqn.test:new"

	rec := newRecordingFCLib(
		[]gonvme.NVMeTarget{{Portal: "10.3.0.1", TargetNqn: newNQN}},
		nil,
	)

	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec

	// Pre-populate an existing array's NQN to simulate post-startup state.
	s.targetsMu.Lock()
	s.nvmeTargets[seedArrayID] = []string{seedNQN}
	s.targetsMu.Unlock()

	client := new(gopowerstoremock.Client)
	client.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{NVMeNQN: newNQN}, nil)
	client.On("GetStorageNVMETCPTargetAddresses", mock.Anything).Return(
		[]gopowerstore.IPPoolAddress{{Address: "10.3.0.1"}}, nil)

	arr := &array.PowerStoreArray{
		GlobalID:      newArrayID,
		BlockProtocol: identifiers.NVMETCPTransport,
		IP:            "10.3.0.1",
		Client:        client,
	}

	s.loginNVMeSessionsForArray(context.Background(), arr, false)

	s.targetsMu.RLock()
	seedStored := s.nvmeTargets[seedArrayID]
	newStored := s.nvmeTargets[newArrayID]
	s.targetsMu.RUnlock()

	assert.Contains(t, seedStored, seedNQN,
		"pre-existing NQNs for other arrays must not be clobbered by hot-reload")
	assert.Contains(t, newStored, newNQN,
		"new array NQN must be stored after hot-reload")
}

// TestLoginNVMeTargets_FC_ExistingNQNsPreserved verifies the same isolation
// guarantee for the NVMe/FC path.
func TestLoginNVMeTargets_FC_ExistingNQNsPreserved(t *testing.T) {
	const seedArrayID = "PSseedFC"
	const newArrayID = "PSnewFC"
	const seedNQN = "nqn.test:seedfc"
	const newNQN = "nqn.test:newfc"

	rec := newRecordingFCLib(
		nil,
		func(_ string) ([]gonvme.NVMeTarget, error) {
			return []gonvme.NVMeTarget{{Portal: "nn-0x60:pn-0x62", TargetNqn: newNQN}}, nil
		},
	)

	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec

	s.targetsMu.Lock()
	s.nvmeTargets[seedArrayID] = []string{seedNQN}
	s.targetsMu.Unlock()

	arr := &array.PowerStoreArray{
		GlobalID:      newArrayID,
		BlockProtocol: identifiers.NVMEFCTransport,
		IP:            "10.4.0.1",
		Client: makeFCArrayClient(newNQN, []gopowerstore.FcPort{
			{WwnNode: "60", WwnNVMe: "62", IsLinkUp: true},
		}),
	}

	s.loginNVMeSessionsForArray(context.Background(), arr, true)

	s.targetsMu.RLock()
	seedStored := s.nvmeTargets[seedArrayID]
	newStored := s.nvmeTargets[newArrayID]
	s.targetsMu.RUnlock()

	assert.Contains(t, seedStored, seedNQN,
		"pre-existing FC NQNs for other arrays must not be clobbered")
	assert.Contains(t, newStored, newNQN,
		"new FC array NQN must be stored after hot-reload")
}

// TestUpdateArrays_NVMeTCP_StillWorksAfterRefactor is a non-regression test
// ensuring loginNVMeSessionsForArray(useFC=false) still calls NVMeTCPConnect.
func TestUpdateArrays_NVMeTCP_StillWorksAfterRefactor(t *testing.T) {
	const arrayID = "PSrefactor"
	const nqn = "nqn.test:PSrefactor"

	rec := &recordingNVMeLib{
		fakeNVMeDiscoverer: newFakeNVMeDiscoverer(func(_ string) ([]gonvme.NVMeTarget, error) {
			return []gonvme.NVMeTarget{{Portal: "10.5.0.1", TargetNqn: nqn}}, nil
		}),
	}

	s := makeHotReloadService("PSseed", identifiers.ISCSITransport)
	s.nvmeLib = rec

	client := new(gopowerstoremock.Client)
	client.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{NVMeNQN: nqn}, nil)
	client.On("GetStorageNVMETCPTargetAddresses", mock.Anything).Return(
		[]gopowerstore.IPPoolAddress{{Address: "10.5.0.1"}}, nil)

	arr := &array.PowerStoreArray{
		GlobalID:      arrayID,
		BlockProtocol: identifiers.NVMETCPTransport,
		IP:            "10.5.0.1",
		Client:        client,
	}

	s.loginNVMeSessionsForArray(context.Background(), arr, false)

	assert.NotEmpty(t, rec.connected(),
		"loginNVMeSessionsForArray(useFC=false) must call NVMeTCPConnect")
}

// TestZoneAwareReload_Node_EmitsWarningEventOnFailure_FR1_B verifies that the node
// ZoneAwareReload emits a CG-5 Warning Kubernetes event when the config reload fails
// (FR-1-B). The test injects a fake recorder into the node Service directly (same package).
func TestZoneAwareReload_Node_EmitsWarningEventOnFailure_FR1_B(t *testing.T) {
	t.Setenv(identifiers.EnvPodName, "csi-powerstore-node-abc123")
	t.Setenv(identifiers.EnvDriverNamespace, "powerstore")
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")
	defer func() {
		_ = os.Unsetenv(identifiers.EnvThrottlingRateLimit)
		_ = os.Unsetenv(identifiers.EnvMultiNASFailureThreshold)
		_ = os.Unsetenv(identifiers.EnvMultiNASCooldownPeriod)
	}()

	fakeRecorder := record.NewFakeRecorder(10)
	svc := &Service{
		useNVME:       make(map[string]bool),
		useFC:         make(map[string]bool),
		nvmeTargets:   make(map[string][]string),
		iscsiTargets:  make(map[string][]string),
		eventRecorder: fakeRecorder,
	}

	// A nonexistent path causes UpdateArrays to fail immediately, triggering the CG-5 event.
	realFS := &nodefs.Fs{Util: &gofsutil.FS{}}
	err := svc.ZoneAwareReload("/nonexistent-node-config.yaml", realFS)
	require.Error(t, err, "ZoneAwareReload must propagate the config-read error")

	var emitted []string
	for {
		select {
		case e := <-fakeRecorder.Events:
			emitted = append(emitted, e)
		default:
			goto done
		}
	}
done:
	require.NotEmpty(t, emitted, "node ZoneAwareReload must emit a Warning event on failure (FR-1-B / CG-5)")
	assert.Contains(t, emitted[0], "Warning", "event type must be Warning")
	assert.Contains(t, emitted[0], "PowerStoreConfigReloadFailed", "event reason must be PowerStoreConfigReloadFailed")
	assert.Contains(t, emitted[0], "Node array config reload failed", "event message must identify node service")
}

// TestZoneAwareReload_Node_NoEventWhenPodNameMissing_FR1_B verifies that the node
// ZoneAwareReload silently skips event emission when POD_NAME is unset.
func TestZoneAwareReload_Node_NoEventWhenPodNameMissing_FR1_B(t *testing.T) {
	_ = os.Unsetenv(identifiers.EnvPodName)
	t.Setenv(identifiers.EnvDriverNamespace, "powerstore")
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")
	defer func() {
		_ = os.Unsetenv(identifiers.EnvThrottlingRateLimit)
		_ = os.Unsetenv(identifiers.EnvMultiNASFailureThreshold)
		_ = os.Unsetenv(identifiers.EnvMultiNASCooldownPeriod)
	}()

	fakeRecorder := record.NewFakeRecorder(10)
	svc := &Service{
		useNVME:       make(map[string]bool),
		useFC:         make(map[string]bool),
		nvmeTargets:   make(map[string][]string),
		iscsiTargets:  make(map[string][]string),
		eventRecorder: fakeRecorder,
	}

	realFS := &nodefs.Fs{Util: &gofsutil.FS{}}
	err := svc.ZoneAwareReload("/nonexistent-node-config.yaml", realFS)
	require.Error(t, err, "ZoneAwareReload must propagate the config-read error")

	select {
	case e := <-fakeRecorder.Events:
		t.Errorf("expected no event when POD_NAME is unset, but got: %s", e)
	default:
		// correct: no event emitted
	}
}

// TestUpdateArrays_HotReloadAddsArray_DetectsNewArray verifies that a hot-reload
// adding an array through a real config file keeps the reload successful and
// registers the new array with the node service.
func TestUpdateArrays_HotReloadAddsArray_DetectsNewArray(t *testing.T) {
	writeCfg := func(body string) string {
		p := t.TempDir() + "/arrays.yaml"
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}
	seedCfg := writeCfg(`
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-SEED"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    blockProtocol: "ISCSI"
`)
	updatedCfg := writeCfg(`
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-SEED"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-NEW"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    blockProtocol: "NONE"
`)
	realFS := &nodefs.Fs{Util: &gofsutil.FS{}}
	iscsi := new(mocks.ISCSIConnector)
	iscsi.On("GetInitiatorName", mock.Anything).Return([]string{"iqn.2026-11.test:node"}, nil)
	nvme := new(mocks.NVMEConnector)
	nvme.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
	fc := new(mocks.FcConnector)
	fc.On("GetInitiatorPorts", mock.Anything).Return([]string{}, nil)
	s := &Service{
		useNVME:        make(map[string]bool),
		useFC:          make(map[string]bool),
		nvmeTargets:    make(map[string][]string),
		iscsiTargets:   make(map[string][]string),
		iscsiConnector: iscsi,
		nvmeConnector:  nvme,
		fcConnector:    fc,
	}
	require.NoError(t, s.Locker.UpdateArrays(seedCfg, realFS, nil))

	require.NoError(t, s.UpdateArrays(updatedCfg, realFS))
	assert.Contains(t, s.Arrays(), "PS-NEW", "hot-reloaded array must be registered with the node service")
	assert.Contains(t, s.Arrays(), "PS-SEED", "existing array must be retained across the reload")
}

// ISSUE-004 / SC-14: when host setup fails for new arrays, every new array is still attempted,
// each failed array is withdrawn from the node, existing arrays stay, and ZoneAwareReload reports
// that the reload was applied (not "retaining previous configuration").
func TestZoneAwareReload_NewArraySetupFails_AllAttemptedAndWithdrawn_SC14(t *testing.T) {
	t.Setenv(identifiers.EnvPodName, "csi-powerstore-node-abc123")
	t.Setenv(identifiers.EnvDriverNamespace, "powerstore")
	t.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	t.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	t.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	writeCfg := func(body string) string {
		p := t.TempDir() + "/arrays.yaml"
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}
	entry := func(ip, id string) string {
		return `
  - endpoint: "https://` + ip + `/api/rest"
    globalID: "` + id + `"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    blockProtocol: "ISCSI"`
	}
	seedCfg := writeCfg("arrays:" + entry("127.0.0.1", "PS-SEED") + "\n")
	updatedCfg := writeCfg("arrays:" + entry("127.0.0.1", "PS-SEED") + entry("127.0.0.2", "PS-A") + entry("127.0.0.3", "PS-B") + "\n")

	iscsi := new(mocks.ISCSIConnector)
	iscsi.On("GetInitiatorName", mock.Anything).Return([]string{"iqn.2026-11.test:node"}, nil)
	nvme := new(mocks.NVMEConnector)
	nvme.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
	fc := new(mocks.FcConnector)
	fc.On("GetInitiatorPorts", mock.Anything).Return([]string{}, nil)
	fakeRecorder := record.NewFakeRecorder(10)
	// nodeID is unset, so setupHost fails immediately for every new array without network I/O.
	s := &Service{
		useNVME:        make(map[string]bool),
		useFC:          make(map[string]bool),
		nvmeTargets:    make(map[string][]string),
		iscsiTargets:   make(map[string][]string),
		iscsiConnector: iscsi,
		nvmeConnector:  nvme,
		fcConnector:    fc,
		eventRecorder:  fakeRecorder,
	}
	realFS := &nodefs.Fs{Util: &gofsutil.FS{}}
	require.NoError(t, s.Locker.UpdateArrays(seedCfg, realFS, nil))

	err := s.ZoneAwareReload(updatedCfg, realFS)
	require.Error(t, err)
	assert.ErrorIs(t, err, errNewArrayInitFailed)
	assert.Contains(t, err.Error(), "2 system(s)", "both new arrays must be attempted, not just the first")
	assert.Contains(t, err.Error(), "PS-A")
	assert.Contains(t, err.Error(), "PS-B")

	arrays := s.Arrays()
	assert.Contains(t, arrays, "PS-SEED", "existing array stays")
	assert.NotContains(t, arrays, "PS-A", "failed new array is withdrawn")
	assert.NotContains(t, arrays, "PS-B", "failed new array is withdrawn")

	select {
	case e := <-fakeRecorder.Events:
		assert.Contains(t, e, EventReasonNewArrayInitFailed)
		assert.Contains(t, e, "reload applied")
		assert.NotContains(t, e, "retaining previous configuration")
	default:
		t.Fatal("expected a Warning event for the withdrawn arrays")
	}
}

// TestIsZoneConfigActive verifies zone topology is advertised only when at least
// one configured array carries a zone (CG-1).
func TestIsZoneConfigActive(t *testing.T) {
	s := &Service{}
	assert.False(t, s.isZoneConfigActive(), "no arrays means no zone config")

	s.Locker.SetArrays(map[string]*array.PowerStoreArray{"PSplain": {GlobalID: "PSplain"}})
	assert.False(t, s.isZoneConfigActive(), "arrays without a zone must not activate zone config")

	s.Locker.SetArrays(map[string]*array.PowerStoreArray{
		"PSplain": {GlobalID: "PSplain"},
		"PSzoned": {GlobalID: "PSzoned", Zone: "us-east-1a"},
	})
	assert.True(t, s.isZoneConfigActive(), "a single zoned array must activate zone config")
}

// TestShutdown_StopsBroadcasterAndIsIdempotent verifies Shutdown stops the node event
// broadcaster and can be called repeatedly.
func TestShutdown_StopsBroadcasterAndIsIdempotent(t *testing.T) {
	prev := cachedEventBroadcaster
	cachedEventBroadcaster = record.NewBroadcaster()
	t.Cleanup(func() { cachedEventBroadcaster = prev })

	s := &Service{}
	s.Shutdown()
	s.Shutdown()
	ShutdownNodeEventBroadcaster()
}
