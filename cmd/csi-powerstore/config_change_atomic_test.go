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

package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/dell/csi-powerstore/v2/pkg/collectors"
	"github.com/dell/csi-powerstore/v2/pkg/controller"
	"github.com/dell/csi-powerstore/v2/pkg/groupcontroller"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	"github.com/dell/csi-powerstore/v2/pkg/metricsruntime"
	"github.com/fsnotify/fsnotify"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// reloadFixture holds a controller and a group controller service that both loaded the same
// one-array configuration from a real file.
type reloadFixture struct {
	configPath string
	realFS     *fs.Fs
	controller *controller.Service
	group      *groupcontroller.Service
}

func newReloadFixture(t *testing.T) *reloadFixture {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	copyTestConfig(t, "../../pkg/array/testdata/one-arr.yaml", cfg)

	f := &reloadFixture{
		configPath: cfg,
		realFS:     &fs.Fs{Util: nil},
		controller: &controller.Service{},
		group:      &groupcontroller.Service{},
	}
	require.NoError(t, f.controller.UpdateArrays(cfg, f.realFS))
	require.NoError(t, f.group.UpdateArrays(cfg, f.realFS))
	require.Len(t, f.controller.Arrays(), 1)
	require.Len(t, f.group.Arrays(), 1)
	return f
}

func copyTestConfig(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(to, data, 0o600)) //nolint:gosec // G703: test writes only to a t.TempDir() path
}

func (f *reloadFixture) reload(t *testing.T) {
	t.Helper()
	var mu sync.Mutex
	var metricsState *metricsruntime.RuntimeState
	handleConfigChange(fsnotify.Event{Name: f.configPath, Op: fsnotify.Write}, "controller", f.realFS, f.configPath,
		prometheus.NewRegistry(), false, nil, &mu, &metricsState, &collectors.SharedMetadataChecker{},
		f.controller, f.group, nil, nil)
}

// ISSUE-013: after a successful reload the group controller holds exactly the arrays the controller
// loaded (same objects, same default), instead of parsing the file again on its own.
func TestHandleConfigChange_ControllerMode_GroupControllerFollowsController_Issue013(t *testing.T) {
	f := newReloadFixture(t)
	copyTestConfig(t, "../../pkg/array/testdata/two-arr.yaml", f.configPath)

	f.reload(t)

	require.Len(t, f.controller.Arrays(), 2, "the controller applied the new configuration")
	assert.Equal(t, f.controller.Arrays(), f.group.Arrays(), "the group controller must hold the same arrays")
	for id, arr := range f.controller.Arrays() {
		assert.Same(t, arr, f.group.Arrays()[id], "array %s must be the same object in both services", id)
	}
	assert.Same(t, f.controller.DefaultArray(), f.group.DefaultArray(), "and the same default array")
}

// ISSUE-013: when the controller reload fails, the group controller is left on the same previous
// configuration as the controller, so the two services never disagree.
func TestHandleConfigChange_ControllerMode_FailedReloadKeepsBothServicesOnPreviousConfig_Issue013(t *testing.T) {
	f := newReloadFixture(t)
	prevControllerArrays := f.controller.Arrays()
	prevGroupArrays := f.group.Arrays()
	prevGroupDefault := f.group.DefaultArray()

	require.NoError(t, os.WriteFile(f.configPath, []byte("arrays: [[[invalid"), 0o600))
	f.reload(t)

	assert.Equal(t, prevControllerArrays, f.controller.Arrays(), "controller retains its previous arrays")
	assert.Equal(t, prevGroupArrays, f.group.Arrays(), "group controller retains its previous arrays")
	assert.Same(t, prevGroupDefault, f.group.DefaultArray())
}

// A controller-mode reload with no group controller service still reloads the controller.
func TestHandleConfigChange_ControllerMode_NilGroupController_Issue013(t *testing.T) {
	f := newReloadFixture(t)
	copyTestConfig(t, "../../pkg/array/testdata/two-arr.yaml", f.configPath)
	f.group = nil

	f.reload(t)

	assert.Len(t, f.controller.Arrays(), 2)
}
