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

package groupcontroller

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	fsutil "github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	"github.com/dell/gofsutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func copyTestdataConfig(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "array", "testdata", name))
	require.NoError(t, err)
	dst := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(dst, data, 0o600)) //nolint:gosec // G703: test writes only to a t.TempDir() path
	return dst
}

func serviceWithSnapshotManager(arrays map[string]*array.PowerStoreArray) *Service {
	s := &Service{groupSnapshotManager: NewVolumeGroupSnapshotManager()}
	s.groupSnapshotManager.SetArrays(arrays)
	return s
}

// ISSUE-010: ApplyArrays gives the group snapshot manager the new arrays, not the ones it was
// handed at Init.
func TestApplyArrays_RefreshesSnapshotManager_Issue010(t *testing.T) {
	oldArr := &array.PowerStoreArray{GlobalID: "PS-OLD"}
	s := serviceWithSnapshotManager(map[string]*array.PowerStoreArray{"PS-OLD": oldArr})
	s.SetArrays(map[string]*array.PowerStoreArray{"PS-OLD": oldArr})

	newArr := &array.PowerStoreArray{GlobalID: "PS-NEW"}
	s.ApplyArrays(map[string]*array.PowerStoreArray{"PS-NEW": newArr}, newArr)

	assert.Same(t, newArr, s.DefaultArray())
	assert.Contains(t, s.Arrays(), "PS-NEW")
	got, ok := s.groupSnapshotManager.arrayByID("PS-NEW")
	require.True(t, ok, "the snapshot manager must see an array added by the reload")
	assert.Same(t, newArr, got)
	_, ok = s.groupSnapshotManager.arrayByID("PS-OLD")
	assert.False(t, ok, "the snapshot manager must not keep an array the reload removed")
}

// ISSUE-010: a successful reload through ZoneAwareReload also refreshes the snapshot manager.
func TestZoneAwareReload_RefreshesSnapshotManager_Issue010(t *testing.T) {
	realFS := &fsutil.Fs{Util: &gofsutil.FS{}}
	cfg := copyTestdataConfig(t, "one-arr.yaml")
	s := serviceWithSnapshotManager(nil)
	require.NoError(t, s.UpdateArrays(cfg, realFS))
	s.refreshSnapshotManagerArrays()
	_, ok := s.groupSnapshotManager.arrayByID("gid2")
	require.False(t, ok)

	data, err := os.ReadFile(filepath.Join("..", "array", "testdata", "two-arr.yaml"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfg, data, 0o600)) //nolint:gosec // G703: test writes only to a t.TempDir() path

	require.NoError(t, s.ZoneAwareReload(cfg, realFS))

	got, ok := s.groupSnapshotManager.arrayByID("gid2")
	require.True(t, ok, "an array added by the reload must be usable by group snapshot operations")
	assert.Same(t, s.Arrays()["gid2"], got)
}

// ISSUE-010: a failed reload leaves the snapshot manager on the arrays it already had.
func TestZoneAwareReload_FailureKeepsSnapshotManagerArrays_Issue010(t *testing.T) {
	realFS := &fsutil.Fs{Util: &gofsutil.FS{}}
	cfg := copyTestdataConfig(t, "one-arr.yaml")
	s := serviceWithSnapshotManager(nil)
	require.NoError(t, s.UpdateArrays(cfg, realFS))
	s.refreshSnapshotManagerArrays()
	before, ok := s.groupSnapshotManager.arrayByID("gid1")
	require.True(t, ok)

	require.NoError(t, os.WriteFile(cfg, []byte("arrays: [[[invalid"), 0o600)) //nolint:gosec // G703: test writes only to a t.TempDir() path
	require.Error(t, s.ZoneAwareReload(cfg, realFS))

	after, ok := s.groupSnapshotManager.arrayByID("gid1")
	require.True(t, ok)
	assert.Same(t, before, after)
}

// Without an initialised snapshot manager, refreshing is a no-op rather than a panic.
func TestRefreshSnapshotManagerArrays_NilManager_Issue010(t *testing.T) {
	s := &Service{}
	assert.NotPanics(t, func() {
		s.ApplyArrays(map[string]*array.PowerStoreArray{"PS-1": {GlobalID: "PS-1"}}, nil)
	})
	assert.Contains(t, s.Arrays(), "PS-1")
}

// ISSUE-010: replacing the arrays while requests look them up is race free (run with -race).
func TestSnapshotManager_ConcurrentSetAndLookup_Issue010(_ *testing.T) {
	m := NewVolumeGroupSnapshotManager()
	m.SetArrays(map[string]*array.PowerStoreArray{"PS-1": {GlobalID: "PS-1"}})

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			m.SetArrays(map[string]*array.PowerStoreArray{"PS-1": {GlobalID: "PS-1"}})
		}()
		go func() {
			defer wg.Done()
			_, _ = m.arrayByID("PS-1")
		}()
	}
	wg.Wait()
}
