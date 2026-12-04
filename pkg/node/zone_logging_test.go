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

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	log "github.com/dell/csmlog"
	"github.com/dell/gofsutil"
	"github.com/container-storage-interface/spec/lib/go/csi"
	ginkgo "github.com/onsi/ginkgo"
	gomega "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

type logSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logSink) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logSink) linesContaining(subs ...string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(l.buf.String(), "\n") {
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

var _ = ginkgo.Describe("Zone identity in access-operation logs (FG-21)", func() {
	var sink *logSink

	zoneContext := map[string]string{
		identifiers.KeyZone:               "us-east-1a",
		identifiers.KeyZoneSystemGlobalID: firstValidIP,
	}

	ginkgo.BeforeEach(func() {
		setVariables(options...)
		sink = &logSink{}
		log.SetOutput(sink)
	})
	ginkgo.AfterEach(func() {
		log.SetOutput(os.Stderr)
	})

	ginkgo.Describe("NodeStageVolume", func() {
		ginkgo.It("logs zone and system at INFO for a zone-provisioned volume", func() {
			// The array lookup fails after the staging log line, which is all this test needs.
			_, _ = nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
				VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
				StagingTargetPath: nodeStagePrivateDir,
				VolumeId:          invalidBlockVolumeID,
				VolumeContext:     zoneContext,
			})

			lines := sink.linesContaining(`"operation":"NodeStageVolume"`, `"zone":"us-east-1a"`, `"system":"`+firstValidIP+`"`)
			gomega.Expect(lines).NotTo(gomega.BeEmpty())
			gomega.Expect(lines[0]).To(gomega.MatchRegexp(`"level":"info"`))
		})

		ginkgo.It("logs no zone fields for a volume without zone identity", func() {
			_, _ = nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
				VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
				StagingTargetPath: nodeStagePrivateDir,
				VolumeId:          invalidBlockVolumeID,
				VolumeContext:     map[string]string{},
			})

			gomega.Expect(sink.linesContaining(`"operation":"NodeStageVolume"`, `"zone":`)).To(gomega.BeEmpty())
		})
	})

	ginkgo.Describe("NodePublishVolume", func() {
		stagingPath := filepath.Join(validStagingPath, validBaseVolumeID)

		publish := func(volumeContext map[string]string) {
			fsMock.On("GetUtil").Return(utilMock)
			fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
			fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
			fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
			utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("", nil)
			utilMock.On("FormatWithResult", mock.Anything, stagingPath, validTargetPath, "").
				Return(&gofsutil.XFSFormatResult{}, nil)
			utilMock.On("Mount", mock.Anything, stagingPath, validTargetPath, "").Return(nil)

			res, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
				VolumeId:          validBlockVolumeHandle,
				PublishContext:    getValidPublishContext(),
				VolumeContext:     volumeContext,
				StagingTargetPath: validStagingPath,
				TargetPath:        validTargetPath,
				VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", ""),
			})
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.NodePublishVolumeResponse{}))
		}

		ginkgo.It("logs zone and system at INFO for a zone-provisioned volume", func() {
			publish(zoneContext)

			lines := sink.linesContaining(`"operation":"NodePublishVolume"`, `"zone":"us-east-1a"`, `"system":"`+firstValidIP+`"`)
			gomega.Expect(lines).NotTo(gomega.BeEmpty())
			gomega.Expect(lines[0]).To(gomega.MatchRegexp(`"level":"info"`))
		})

		ginkgo.It("logs no zone fields for a volume without zone identity", func() {
			publish(map[string]string{})

			gomega.Expect(sink.linesContaining(`"operation":"NodePublishVolume"`, `"zone":`)).To(gomega.BeEmpty())
		})
	})
})
