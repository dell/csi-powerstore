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
	"errors"
	"os"
	"time"

	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	log "github.com/dell/csmlog"
	"github.com/dell/gopowerstore"
	"github.com/dell/gopowerstore/api"
	"github.com/container-storage-interface/spec/lib/go/csi"
	ginkgo "github.com/onsi/ginkgo"
	gomega "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/tools/record"
)

// zonedCreateEnv wires the shared ctrlSvc test fixture for zone-pool provisioning: both fixture
// arrays join zone us-east-1a, a ZonePoolManager is attached with a pre-seeded capacity cache,
// and a fake event recorder captures Kubernetes events.
type zonedCreateEnv struct {
	zpm    *ZonePoolManager
	events chan string
}

func setupZonedCreateEnv() *zonedCreateEnv {
	setVariables()
	arrays := ctrlSvc.Arrays()
	arrays[firstValidID].Zone = zA
	arrays[secondValidID].Zone = zA
	arrays[secondValidID].BlockProtocol = identifiers.ISCSITransport

	zpm := NewZonePoolManager(time.Minute, ctrlSvc.Arrays)
	zpm.BuildPools(arrays)
	// PS-1 (firstValidID) 40% used, PS-2 (secondValidID) 60% used; both have ample free space.
	zpm.capacityCache[firstValidID] = &CapacityInfo{PhysicalTotal: 100 * 1024 * GiB, PhysicalUsed: 40 * 1024 * GiB}
	zpm.capacityCache[secondValidID] = &CapacityInfo{PhysicalTotal: 100 * 1024 * GiB, PhysicalUsed: 60 * 1024 * GiB}
	ctrlSvc.ZonePoolMgr = zpm

	recorder := record.NewFakeRecorder(50)
	ctrlSvc.EventRecorder = recorder
	return &zonedCreateEnv{zpm: zpm, events: recorder.Events}
}

func mockBlockCreateSucceeds() {
	clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
	clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(gopowerstore.Volume{}, errors.New("no vol found"))
	clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
	clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
	clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
	clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
	clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
}

// zonePoolCreateRequest builds a CreateVolume request as the external-provisioner would for a
// zone-pool StorageClass: no arrayID, zone in the preferred topology, PVC metadata present.
func zonePoolCreateRequest(pvcName string) *csi.CreateVolumeRequest {
	req := getTypicalCreateVolumeRequest(pvcName, validVolSize)
	req.Parameters[KeyCSIPVCName] = pvcName
	req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
	req.AccessibilityRequirements = &csi.TopologyRequirement{
		Preferred: []*csi.Topology{{Segments: map[string]string{identifiers.GetZoneTopologyKey(): zA}}},
	}
	return req
}

var _ = ginkgo.Describe("Multi-AZ observability on CreateVolume", func() {
	var env *zonedCreateEnv

	ginkgo.BeforeEach(func() {
		env = setupZonedCreateEnv()
	})

	ginkgo.Describe("PV attributes (AC-006, FR-4)", func() {
		ginkgo.It("Zone and system visible in PV attributes", func() {
			mockBlockCreateSucceeds()

			res, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-attrs"))

			gomega.Expect(err).To(gomega.BeNil())
			// VolumeContext is what the external-provisioner copies into PV.spec.csi.volumeAttributes,
			// i.e. what `kubectl get pv -o yaml` shows.
			gomega.Expect(res.Volume.VolumeContext).To(gomega.HaveKeyWithValue(identifiers.KeyZone, zA))
			gomega.Expect(res.Volume.VolumeContext).To(gomega.HaveKeyWithValue(identifiers.KeyZoneSystemGlobalID, firstValidID))
			gomega.Expect(res.Volume.AccessibleTopology).To(gomega.HaveLen(1))
			gomega.Expect(res.Volume.AccessibleTopology[0].Segments).To(
				gomega.HaveKeyWithValue(identifiers.GetZoneTopologyKey(), zA))
		})

		ginkgo.It("identifies the system that actually served the request after failover", func() {
			mockBlockCreateSucceeds()
			env.zpm.unreachable[firstValidID] = true

			res, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-attrs-failover"))

			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res.Volume.VolumeContext).To(gomega.HaveKeyWithValue(identifiers.KeyZoneSystemGlobalID, secondValidID))
			gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(secondValidID))
		})
	})

	ginkgo.Describe("Prometheus metrics (FR-4, Q10, Q17)", func() {
		ginkgo.It("counts provisioning per zone and serving system", func() {
			mockBlockCreateSucceeds()
			reg := prometheus.NewRegistry()
			m, err := NewZoneMetrics(reg)
			gomega.Expect(err).To(gomega.BeNil())
			env.zpm.SetMetrics(m)

			_, err = ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-m1"))
			gomega.Expect(err).To(gomega.BeNil())
			env.zpm.unreachable[firstValidID] = true
			_, err = ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-m2"))
			gomega.Expect(err).To(gomega.BeNil())

			families, err := reg.Gather()
			gomega.Expect(err).To(gomega.BeNil())
			counts := map[string]float64{}
			for _, f := range families {
				if f.GetName() != MetricProvisioningTotal {
					continue
				}
				for _, mt := range f.GetMetric() {
					for _, l := range mt.GetLabel() {
						if l.GetName() == "system" {
							counts[l.GetValue()] = mt.GetCounter().GetValue()
						}
					}
				}
			}
			gomega.Expect(counts).To(gomega.Equal(map[string]float64{firstValidID: 1, secondValidID: 1}))
		})
	})

	ginkgo.Describe("Kubernetes events (FR-4, FR-5)", func() {
		ginkgo.It("emits a Normal event naming the selected system and zone on success", func() {
			mockBlockCreateSucceeds()

			_, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-ev1"))

			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(eventsWithPrefix(env.events, "Normal ")).To(gomega.ConsistOf(
				gomega.ContainSubstring("Selected system " + firstValidID + " in zone " + zA)))
		})

		ginkgo.It("adds a Warning event when provisioning succeeds only because a system is unavailable", func() {
			mockBlockCreateSucceeds()
			env.zpm.unreachable[firstValidID] = true

			_, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-ev2"))

			gomega.Expect(err).To(gomega.BeNil())
			events := drainEvents(env.events)
			gomega.Expect(events).To(gomega.ContainElement(gomega.ContainSubstring("Selected system " + secondValidID)))
			gomega.Expect(events).To(gomega.ContainElement(gomega.And(
				gomega.HavePrefix("Warning "),
				gomega.ContainSubstring(firstValidID),
				gomega.ContainSubstring(FailureReasonUnreachable))))
		})

		ginkgo.It("fails with the distinct all-unavailable error and a Warning event when every system is down", func() {
			mockBlockCreateSucceeds()
			env.zpm.unreachable[firstValidID] = true
			env.zpm.capacityCache[secondValidID] = &CapacityInfo{PhysicalTotal: 1000, PhysicalUsed: 1000}

			res, err := ctrlSvc.CreateVolume(context.Background(), zonePoolCreateRequest("pvc-ev3"))

			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(status.Code(err)).To(gomega.Equal(codes.ResourceExhausted))
			gomega.Expect(err.Error()).To(gomega.Equal("All systems in zone " + zA + " unavailable (2 attempted): " +
				firstValidID + ": system unreachable; " + secondValidID + ": capacity exhausted"))
			warnings := eventsWithPrefix(env.events, "Warning ")
			gomega.Expect(warnings).To(gomega.HaveLen(1))
			gomega.Expect(warnings[0]).To(gomega.ContainSubstring(err.Error()))
		})
	})

	ginkgo.Describe("Operational logging (NFR-4, FG-21)", func() {
		var sink *syncBuffer

		ginkgo.BeforeEach(func() {
			sink = &syncBuffer{}
			log.SetOutput(sink)
		})
		ginkgo.AfterEach(func() {
			log.SetOutput(os.Stderr)
		})

		ginkgo.It("DeleteVolume logs zone and system at INFO in the same format as CreateVolume's audit entry", func() {
			clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
			clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
			clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil)
			clientMock.On("DeleteVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeDelete"), validBaseVolID).
				Return(gopowerstore.EmptyResponse(""), nil)

			_, err := ctrlSvc.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID})
			gomega.Expect(err).To(gomega.BeNil())

			lines := logLinesContaining(sink, "zone selection decision", `"operation":"DeleteVolume"`)
			gomega.Expect(lines).To(gomega.HaveLen(1))
			gomega.Expect(lines[0]).To(gomega.MatchRegexp(`"level":"info"`))
			gomega.Expect(lines[0]).To(gomega.ContainSubstring(`"zone":"` + zA + `"`))
			gomega.Expect(lines[0]).To(gomega.ContainSubstring(`"system_selected":"` + firstValidID + `"`))
			gomega.Expect(lines[0]).To(gomega.ContainSubstring(`"systems_evaluated":["` + firstValidID + `"]`))
			gomega.Expect(lines[0]).To(gomega.ContainSubstring(`"selection_reason":`))
			gomega.Expect(lines[0]).To(gomega.ContainSubstring(`"outcome":"Selected"`))
		})

		ginkgo.It("DeleteVolume on an unzoned system adds no zone audit entry", func() {
			ctrlSvc.Arrays()[firstValidID].Zone = ""
			clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
			clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
			clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil)
			clientMock.On("DeleteVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeDelete"), validBaseVolID).
				Return(gopowerstore.EmptyResponse(""), nil)

			_, err := ctrlSvc.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID})
			gomega.Expect(err).To(gomega.BeNil())

			gomega.Expect(logLinesContaining(sink, "zone selection decision")).To(gomega.BeEmpty())
		})

		ginkgo.It("ControllerPublishVolume logs zone and system identity at INFO", func() {
			clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{}, errors.New("stop after logging"))
			req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)
			req.VolumeContext = map[string]string{
				identifiers.KeyZone:               zA,
				identifiers.KeyZoneSystemGlobalID: firstValidID,
			}

			_, _ = ctrlSvc.ControllerPublishVolume(context.Background(), req)

			lines := logLinesContaining(sink, `"operation":"ControllerPublishVolume"`, `"zone":"`+zA+`"`, `"system":"`+firstValidID+`"`)
			gomega.Expect(lines).NotTo(gomega.BeEmpty())
			gomega.Expect(lines[0]).To(gomega.MatchRegexp(`"level":"info"`))
		})

		ginkgo.It("ControllerPublishVolume on a volume without zone identity logs no zone fields", func() {
			clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{}, errors.New("stop after logging"))
			req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)
			req.VolumeContext = map[string]string{}

			_, _ = ctrlSvc.ControllerPublishVolume(context.Background(), req)

			gomega.Expect(logLinesContaining(sink, `"operation":"ControllerPublishVolume"`, `"zone":`)).To(gomega.BeEmpty())
		})
	})
})
