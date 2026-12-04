/*
 *
 * Copyright © 2021-2026 Dell Inc. or its subsidiaries. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *      http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package node

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/dell/csi-powerstore/v2/mocks"
	"github.com/dell/gofsutil"
)

func TestNormalizeDevicePath(t *testing.T) {
	tests := []struct {
		name   string
		device string
		want   string
	}{
		{
			name:   "kernel deleted suffix",
			device: "/dev/nvme1n1 (deleted)",
			want:   "/dev/nvme1n1",
		},
		{
			name:   "bind mount deleted suffixes",
			device: "/dev/nvme1n1/deleted (deleted)",
			want:   "/dev/nvme1n1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, normalizeDevicePath(tt.device))
		})
	}
}

func TestGetStagedDevNormalizesDeletedDeviceSource(t *testing.T) {
	const stagingPath = "/var/lib/kubelet/plugins/kubernetes.io/csi/stage/vol1"

	fsMock := new(mocks.FsInterface)
	fsMock.On("ReadFile", procMountsPath).Return([]byte("data"), nil)
	fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{
		{
			Device: "devtmpfs",
			Source: "/dev/nvme1n1/deleted (deleted)",
			Path:   stagingPath,
		},
	}, nil)

	got, err := getStagedDev(context.Background(), stagingPath, fsMock)

	require.NoError(t, err)
	assert.Equal(t, "/dev/nvme1n1", got)
	fsMock.AssertExpectations(t)
}
