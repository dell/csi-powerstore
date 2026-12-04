/*
 *
 * Copyright © 2026 Dell Inc. or its subsidiaries. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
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
	"os"
	"testing"

	"github.com/dell/csi-powerstore/v2/mocks"
	"github.com/dell/gofsutil"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"k8s.io/client-go/tools/record"
)

func mountCapability(fsType string) *csi.VolumeCapability {
	return &csi.VolumeCapability{
		AccessMode: &csi.VolumeCapability_AccessMode{
			Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER,
		},
		AccessType: &csi.VolumeCapability_Mount{
			Mount: &csi.VolumeCapability_MountVolume{FsType: fsType},
		},
	}
}

func noDiscardContextMatcher() interface{} {
	return mock.MatchedBy(func(ctx context.Context) bool {
		return ctx.Value(gofsutil.ContextKey(gofsutil.NoDiscard)) == gofsutil.NoDiscard
	})
}

func TestSCSIPublisherPublishMountNilFSCheckRunner(t *testing.T) {
	fs := new(mocks.FsInterface)
	util := new(mocks.UtilInterface)
	fs.On("GetUtil").Return(util)
	fs.On("MkdirAll", "target", os.FileMode(0o750)).Return(nil)
	util.On("GetDiskFormat", mock.Anything, "stage").Return("", nil)
	util.On("FormatWithResult", noDiscardContextMatcher(), "stage", "target", "xfs",
		gofsutil.XFSFormatVersionPrefix+"v4").Return(&gofsutil.XFSFormatResult{}, nil)
	util.On("Mount", mock.Anything, "stage", "target", "xfs", "nouuid").Return(nil)

	publisher := &SCSIPublisher{}
	_, err := publisher.publishMount(
		context.Background(), nil, fs, mountCapability("xfs"), false,
		"target", "stage", gofsutil.XFSFormatVersionV4,
	)

	assert.NoError(t, err)
	fs.AssertExpectations(t)
	util.AssertExpectations(t)
}

func TestSCSIPublisherPublishMountEmitsV4Warning(t *testing.T) {
	fs := new(mocks.FsInterface)
	util := new(mocks.UtilInterface)
	recorder := record.NewFakeRecorder(1)
	fsck := &FsCheckRunner{
		enabled:       false,
		eventRecorder: recorder,
		pvcName:       "pvc-1",
		pvcNamespace:  "default",
		fullVolumeID:  "volume-1",
	}

	fs.On("GetUtil").Return(util)
	fs.On("MkdirAll", "target", os.FileMode(0o750)).Return(nil)
	util.On("GetDiskFormat", mock.Anything, "stage").Return("", nil)
	util.On("FormatWithResult", noDiscardContextMatcher(), "stage", "target", "xfs",
		gofsutil.XFSFormatVersionPrefix+"v4").Return(&gofsutil.XFSFormatResult{
		Warning: errors.New("deprecated"),
	}, nil)
	util.On("Mount", mock.Anything, "stage", "target", "xfs", "nouuid").Return(nil)

	publisher := &SCSIPublisher{fsckRunner: fsck}
	_, err := publisher.publishMount(
		context.Background(), nil, fs, mountCapability("xfs"), false,
		"target", "stage", gofsutil.XFSFormatVersionV4,
	)

	assert.NoError(t, err)
	select {
	case event := <-recorder.Events:
		assert.Contains(t, event, "XFSv4Deprecated")
	default:
		t.Fatal("expected XFSv4Deprecated event")
	}
}

func TestSCSIPublisherPublishMountDoesNotPassXFSOptionsToExt4(t *testing.T) {
	fs := new(mocks.FsInterface)
	util := new(mocks.UtilInterface)
	fs.On("GetUtil").Return(util)
	fs.On("MkdirAll", "target", os.FileMode(0o750)).Return(nil)
	util.On("GetDiskFormat", mock.Anything, "stage").Return("", nil)
	util.On("FormatWithResult", noDiscardContextMatcher(), "stage", "target", "ext4").
		Return(&gofsutil.XFSFormatResult{}, nil)
	util.On("Mount", mock.Anything, "stage", "target", "ext4").Return(nil)

	publisher := &SCSIPublisher{}
	_, err := publisher.publishMount(
		context.Background(), nil, fs, mountCapability("ext4"), false,
		"target", "stage", gofsutil.XFSFormatVersionV4,
	)

	assert.NoError(t, err)
	fs.AssertExpectations(t)
	util.AssertExpectations(t)
}
