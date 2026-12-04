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
	"testing"

	"github.com/dell/csi-powerstore/v2/mocks"
	"github.com/dell/csi-powerstore/v2/pkg/controller"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/gofsutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/tools/record"
)

func TestXFSFormatOption(t *testing.T) {
	assert.Equal(t, []string{
		gofsutil.XFSFormatVersionPrefix + gofsutil.XFSFormatVersionV4,
	}, xfsFormatOption(gofsutil.XFSFormatVersionV4))
	assert.Empty(t, xfsFormatOption(""))
}

func TestMapPowerStoreXFSFormatError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code codes.Code
	}{
		{name: "unsupported", err: gofsutil.ErrXFSv4Unsupported, code: codes.FailedPrecondition},
		{name: "unknown", err: gofsutil.ErrXFSCapabilityUnknown, code: codes.FailedPrecondition},
		{name: "raw option", err: gofsutil.ErrXFSv4FormatOptionRejected, code: codes.InvalidArgument},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := mapPowerStoreXFSFormatError(tt.err, "volume-1", "xfs")
			assert.Equal(t, tt.code, status.Code(err))
			assert.Contains(t, err.Error(), "XFS V4")
			assert.Contains(t, err.Error(), identifiers.KeyXFSFormatVersion)
		})
	}
}

func TestMapPowerStoreFormatErrorUsesGenericMessageForNonXFS(t *testing.T) {
	err := mapPowerStoreXFSFormatError(errors.New("mkfs failed"), "volume-1", "ext4")

	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "format failed for volume volume-1")
	assert.NotContains(t, err.Error(), "XFS format failed")
}

func TestValidatePowerStoreExistingXFS_AllowsV4OnCapableNode(t *testing.T) {
	util := new(mocks.UtilInterface)
	util.On("GetXFSFormatVersion", mock.Anything, "/dev/test").Return(gofsutil.XFSFormatVersionV4, nil)
	util.On("DetectNodeXFSCapability", mock.Anything).Return(&gofsutil.XFSCapability{
		SupportsV4: true,
		SupportsV5: true,
	}, nil)

	err := validatePowerStoreExistingXFS(
		context.Background(), util, record.NewFakeRecorder(1), nil,
		"/dev/test", "xfs", "volume-1",
	)

	assert.NoError(t, err)
	util.AssertExpectations(t)
}

func TestValidatePowerStoreExistingXFSRejectsV4OnV5OnlyNode(t *testing.T) {
	util := new(mocks.UtilInterface)
	util.On("GetXFSFormatVersion", mock.Anything, "/dev/test").Return(gofsutil.XFSFormatVersionV4, nil)
	util.On("DetectNodeXFSCapability", mock.Anything).Return(&gofsutil.XFSCapability{
		SupportsV4: false,
		SupportsV5: true,
	}, nil)
	recorder := record.NewFakeRecorder(1)

	err := validatePowerStoreExistingXFS(
		context.Background(), util, recorder,
		map[string]string{
			controller.KeyCSIPVCName:      "pvc-1",
			controller.KeyCSIPVCNamespace: "default",
		},
		"/dev/test", "xfs", "volume-1",
	)

	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "V4-capable node")
	select {
	case event := <-recorder.Events:
		assert.Contains(t, event, "XFSv4Unsupported")
	default:
		t.Fatal("expected XFSv4Unsupported event")
	}
	util.AssertExpectations(t)
}

func TestValidatePowerStoreExistingXFSRejectsUnknownCapability(t *testing.T) {
	util := new(mocks.UtilInterface)
	util.On("GetXFSFormatVersion", mock.Anything, "/dev/test").Return(gofsutil.XFSFormatVersionV4, nil)
	util.On("DetectNodeXFSCapability", mock.Anything).Return(nil, gofsutil.ErrXFSCapabilityUnknown)

	err := validatePowerStoreExistingXFS(
		context.Background(), util, nil, nil,
		"/dev/test", "xfs", "volume-1",
	)

	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "could not be determined")
	util.AssertExpectations(t)
}
