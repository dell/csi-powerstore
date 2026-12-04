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
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	csiext "github.com/dell/dell-csi-extensions/replication"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dell/csi-powerstore/v2/mocks"
	csictx "github.com/dell/gocsi/context"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	"github.com/dell/gopowerstore"
	"github.com/dell/gopowerstore/api"
	gopowerstoremock "github.com/dell/gopowerstore/mocks"
	"github.com/container-storage-interface/spec/lib/go/csi"
	ginkgo "github.com/onsi/ginkgo"
	"github.com/onsi/ginkgo/reporters"
	gomega "github.com/onsi/gomega"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	k8score "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/record"
)

const (
	validBaseVolID            = "39bb1b5f-5624-490d-9ece-18f7b28a904e"
	validLegacyVolID          = validBaseVolID
	validNasID                = "24aefac2-a796-47dc-886a-c73ff8c1a671"
	KiB                       = 1024
	MiB                       = 1024 * KiB
	GiB                       = 1024 * MiB
	validVolSize              = 16 * GiB
	firstValidID              = "globalvolid1"
	secondValidID             = "globalvolid2"
	validNasName              = "my-nas-name"
	validSnapName             = "my-snap"
	validHostName             = "csi-node-1a47a1b91c444a8a90193d8066669603"
	validHostID               = "24aefac2-a796-47dc-886a-c73ff8c1a671"
	validClusterName          = "localSystemName"
	validRemoteVolID          = "9f840c56-96e6-4de9-b5a3-27e7c20eaa77"
	validRemoteSystemName     = "remoteName"
	validRemoteSystemID       = "df7f804c-6373-4659-b197-36654d17979c"
	validSessionID            = "9abd0198-2733-4e46-b5fa-456e9c367184"
	validRPO                  = "Five_Minutes"
	zeroRPO                   = "Zero"
	replicationModeSync       = "SYNC"
	replicationModeAsync      = "ASYNC"
	validGroupID              = "610adaef-4f0a-4dff-9812-29ffa5daf185"
	validRemoteGroupID        = "62ed932b-329b-4ba6-b0e0-3f51c34c4701"
	validNamespaceName        = "default"
	validPolicyID             = "e74f6cfd-ae2a-4cde-ad6b-529b40edee5e"
	validRuleID               = "c721f30b-0b37-4aaf-a3a2-ef99caba2100"
	validVolumeGroupName      = "VGName"
	validRemoteSystemGlobalID = "PS111111111111"
	validNfsAcls              = "A::OWNER@:RWX"
	validNfsServerID          = "24aefac2-a796-47dc-886a-c73ff8c1a671"
	validApplianceID          = "my-appliance"
	validRemoteApplianceID    = "my-appliance2"
	validServiceTag           = "service-tag"
	replicationSessionID      = "123456"
)

func TestCreateVolumeRejectsInvalidXFSFormatVersionBeforeArrayAccess(t *testing.T) {
	for _, version := range []string{"v3", "V4", "V5"} {
		t.Run(version, func(t *testing.T) {
			service := &Service{}
			req := &csi.CreateVolumeRequest{
				Name: "invalid-xfs-version",
				Parameters: map[string]string{
					identifiers.KeyXFSFormatVersion: version,
				},
			}

			_, err := service.CreateVolume(context.Background(), req)

			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Contains(t, err.Error(), identifiers.KeyXFSFormatVersion)
		})
	}
}

var (
	// format: <uuid>/<gobalID>/scsi
	validBlockVolumeID = filepath.Join(validBaseVolID, firstValidID, "scsi")

	// format: <uuid1>/<gobalID1>/scsi:<uuid2>/<globalID2>
	validMetroBlockVolumeID = filepath.Join(validBaseVolID, firstValidID, "scsi:"+validRemoteVolID, secondValidID)

	// format: <uuid1>/<gobalID1>/scsi:<uuid2>/<globalID2>
	invalidMetroBlockVolumeID = filepath.Join(validBaseVolID, firstValidID, "scsi:"+validRemoteVolID, "globalvolid3")

	// format: <uuid>/<gobalID>/nfs
	validNfsVolumeID = filepath.Join(validBaseVolID, secondValidID, "nfs")

	// format: <uuid>/<invalid-gobalID>/scsi.
	//
	// should expect not to find this global ID in the list of arrays
	invalidBlockVolumeID = filepath.Join(validBaseVolID, "globalvolid3", "scsi")

	// format: csi-node-<uuid>-127.0.0.1
	validNodeID = strings.Join([]string{validHostName, "127.0.0.1"}, "-")

	// format: csi-<powerstore-name>-<rpo>
	validGroupName = strings.Join([]string{"csi", validRemoteSystemName, validRPO}, "-")

	// format: pp-csi-<powerstore-name>-<rpo>
	validPolicyName = "pp-" + validGroupName

	// format: rr-csi-<powerstore-name>-<rpo>
	validRuleName = "rr-" + validGroupName

	// format: csi-<powerstore-name>-Zero
	validGroupNameSync = strings.Join([]string{"csi", validRemoteSystemName, zeroRPO}, "-")

	// format: pp-csi-<powerstore-name>-Zero
	validPolicyNameSync = "pp-" + validGroupNameSync

	// format: csi-<namespace>-<powerstore-name>-<rpo>
	validNamespacedGroupName = strings.Join([]string{"csi", validNamespaceName, validRemoteSystemName, validRPO}, "-")

	// format: csi-<namespace>-<powerstore-name>-Zero
	validNamespacedGroupNameSync = strings.Join([]string{"csi", validNamespaceName, validRemoteSystemName, zeroRPO}, "-")
)

var (
	clientMock *gopowerstoremock.Client
	fsMock     *mocks.FsInterface
	ctrlSvc    *Service
)

func TestHostEntriesForIP(t *testing.T) {
	tests := map[string]struct {
		entries []string
		ip      string
		want    []string
	}{
		"matches IPv6 CIDR entry": {
			entries: []string{"2607:f2b1:f1d0:770::35/128", "2607:f2b1:f1d0:770::36/128"},
			ip:      "2607:f2b1:f1d0:770::35",
			want:    []string{"2607:f2b1:f1d0:770::35/128"},
		},
		"matches IPv4 legacy mask entry": {
			entries: []string{"10.0.0.35/255.255.255.255", "10.0.0.36/255.255.255.255"},
			ip:      "10.0.0.35",
			want:    []string{"10.0.0.35/255.255.255.255"},
		},
		"does not match another host": {
			entries: []string{"2607:f2b1:f1d0:770::36/128"},
			ip:      "2607:f2b1:f1d0:770::35",
			want:    nil,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, identifiers.HostEntriesForIP(tt.entries, tt.ip))
		})
	}
}

func TestNFSExportRemovalPayloadMatchesEquivalentHostEntries(t *testing.T) {
	export := gopowerstore.NFSExport{
		ROHosts:     []string{"10.0.0.10/255.255.255.255"},
		RORootHosts: []string{"[2001:db8::10]/64"},
		RWHosts:     []string{"2001:db8::11/128"},
		RWRootHosts: []string{"10.0.0.12/255.255.255.255"},
	}

	payload, matched := nfsExportRemovalPayload(export, "2001:db8::10/128")

	assert.Equal(t, 1, matched)
	assert.Empty(t, payload.RemoveROHosts)
	assert.Equal(t, []string{"[2001:db8::10]/64"}, payload.RemoveRORootHosts)
	assert.Empty(t, payload.RemoveRWHosts)
	assert.Empty(t, payload.RemoveRWRootHosts)
}

func TestDeleteNFSExport(t *testing.T) {
	client := &gopowerstoremock.Client{}
	client.On("DeleteNFSExport", mock.Anything, "export-id").Return(gopowerstore.EmptyResponse(""), nil).Once()

	assert.NoError(t, deleteNFSExport(context.Background(), client, gopowerstore.NFSExport{ID: "export-id"}))
	client.AssertExpectations(t)
}

// ER-K8S-BR88942-001 FR-1: zone-topology-key driver parameter is parsed and plumbed into the
// controller service during Init().
func TestService_Init_ZoneTopologyKey(t *testing.T) {
	defaultK8sConfigFunc := k8sutils.InClusterConfigFunc
	defaultK8sClientsetFunc := k8sutils.NewForConfigFunc
	k8sutils.InClusterConfigFunc = func() (*rest.Config, error) {
		return &rest.Config{}, nil
	}
	k8sutils.NewForConfigFunc = func(_ *rest.Config) (kubernetes.Interface, error) {
		return fake.NewClientset(), nil
	}
	defer func() {
		k8sutils.InClusterConfigFunc = defaultK8sConfigFunc
		k8sutils.NewForConfigFunc = defaultK8sClientsetFunc
	}()

	t.Run("default value when unset", func(t *testing.T) {
		_ = os.Unsetenv(identifiers.EnvZoneTopologyKey)
		svc := &Service{Fs: new(mocks.FsInterface)}
		require.NoError(t, svc.Init())
		assert.Equal(t, "topology.kubernetes.io/zone", svc.zoneTopologyKey)
	})

	t.Run("custom key accepted and plumbed through", func(t *testing.T) {
		_ = os.Setenv(identifiers.EnvZoneTopologyKey, "topology.example.com/zone")
		defer func() { _ = os.Unsetenv(identifiers.EnvZoneTopologyKey) }()
		svc := &Service{Fs: new(mocks.FsInterface)}
		require.NoError(t, svc.Init())
		assert.Equal(t, "topology.example.com/zone", svc.zoneTopologyKey)
	})
}

// ER-K8S-BR88942-001 FR-1 (NFR-3, CG-CERT): a WARNING-level Kubernetes event is emitted at
// startup for every configured PowerStore system with skipCertificateValidation enabled.
func TestService_Init_EmitsInsecureTLSWarningEvents(t *testing.T) {
	defaultK8sConfigFunc := k8sutils.InClusterConfigFunc
	defaultK8sClientsetFunc := k8sutils.NewForConfigFunc
	k8sutils.InClusterConfigFunc = func() (*rest.Config, error) {
		return &rest.Config{}, nil
	}
	k8sutils.NewForConfigFunc = func(_ *rest.Config) (kubernetes.Interface, error) {
		return fake.NewClientset(), nil
	}
	defer func() {
		k8sutils.InClusterConfigFunc = defaultK8sConfigFunc
		k8sutils.NewForConfigFunc = defaultK8sClientsetFunc
	}()

	recorder := record.NewFakeRecorder(10)
	defaultNewEventRecorderFunc := newEventRecorderFunc
	newEventRecorderFunc = func(_ string) (record.EventRecorder, record.EventBroadcaster, error) {
		return recorder, nil, nil
	}
	defer func() { newEventRecorderFunc = defaultNewEventRecorderFunc }()

	_ = os.Setenv(identifiers.EnvPodName, "csi-powerstore-controller-0")
	defer func() { _ = os.Unsetenv(identifiers.EnvPodName) }()

	svc := &Service{Fs: new(mocks.FsInterface)}
	svc.SetArrays(map[string]*array.PowerStoreArray{
		"gid-insecure": {GlobalID: "gid-insecure", Insecure: true},
		"gid-secure":   {GlobalID: "gid-secure", Insecure: false},
	})
	require.NoError(t, svc.Init())

	select {
	case event := <-recorder.Events:
		assert.Contains(t, event, "Warning")
		assert.Contains(t, event, "gid-insecure")
	case <-time.After(time.Second):
		t.Fatal("expected a Warning event identifying the insecure system")
	}

	select {
	case event := <-recorder.Events:
		t.Fatalf("expected no event for the verified system, got: %s", event)
	default:
	}
}

// ER-K8S-BR88942-001 (ER §8 Risk 3, BR Risk 3): a one-time Warning event is emitted when zone
// configuration first activates, reminding administrators multi-AZ is provisioning-locality and
// not a substitute for Metro replication. The event does not repeat while zone config stays active.
func TestService_EmitZoneActivationEventIfNeeded(t *testing.T) {
	_ = os.Setenv(identifiers.EnvPodName, "csi-powerstore-controller-0")
	defer func() { _ = os.Unsetenv(identifiers.EnvPodName) }()

	t.Run("first activation emits a Warning event", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		svc := &Service{EventRecorder: recorder}
		svc.SetArrays(map[string]*array.PowerStoreArray{
			"gid-zoned": {GlobalID: "gid-zoned", Zone: "us-east-1a"},
		})

		svc.emitZoneActivationEventIfNeeded()

		select {
		case event := <-recorder.Events:
			assert.Contains(t, event, "Warning")
			assert.Contains(t, event, "provisioning")
		case <-time.After(time.Second):
			t.Fatal("expected a Warning event on zone activation")
		}
	})

	t.Run("no event when no zones configured", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		svc := &Service{EventRecorder: recorder}
		svc.SetArrays(map[string]*array.PowerStoreArray{
			"gid-unzoned": {GlobalID: "gid-unzoned"},
		})

		svc.emitZoneActivationEventIfNeeded()

		select {
		case event := <-recorder.Events:
			t.Fatalf("expected no event when no zones are configured, got: %s", event)
		default:
		}
	})

	t.Run("no repeat event on subsequent calls while still active", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		svc := &Service{EventRecorder: recorder}
		svc.SetArrays(map[string]*array.PowerStoreArray{
			"gid-zoned": {GlobalID: "gid-zoned", Zone: "us-east-1a"},
		})

		svc.emitZoneActivationEventIfNeeded()
		select {
		case <-recorder.Events:
		case <-time.After(time.Second):
			t.Fatal("expected the first activation event")
		}

		svc.emitZoneActivationEventIfNeeded()
		select {
		case event := <-recorder.Events:
			t.Fatalf("expected no repeat event on second call while already active, got: %s", event)
		default:
		}
	})
}

func TestCSIControllerService(t *testing.T) {
	defaultK8sConfigFunc := k8sutils.InClusterConfigFunc
	defaultK8sClientsetFunc := k8sutils.NewForConfigFunc

	k8sutils.InClusterConfigFunc = func() (*rest.Config, error) {
		return &rest.Config{}, nil
	}
	k8sutils.NewForConfigFunc = func(_ *rest.Config) (kubernetes.Interface, error) {
		return fake.NewClientset(), nil
	}

	defer func() {
		k8sutils.InClusterConfigFunc = defaultK8sConfigFunc
		k8sutils.NewForConfigFunc = defaultK8sClientsetFunc
	}()

	gomega.RegisterFailHandler(ginkgo.Fail)
	junitReporter := reporters.NewJUnitReporter("ctrl-svc.xml")
	ginkgo.RunSpecsWithDefaultAndCustomReporters(t, "CSIControllerService testing suite", []ginkgo.Reporter{junitReporter})
}

func setVariables() {
	clientMock = new(gopowerstoremock.Client)
	fsMock = new(mocks.FsInterface)

	arrays := make(map[string]*array.PowerStoreArray)
	first := &array.PowerStoreArray{
		Endpoint:           "https://192.168.0.1/api/rest",
		Username:           "admin",
		GlobalID:           firstValidID,
		Password:           "pass",
		BlockProtocol:      identifiers.ISCSITransport,
		Insecure:           true,
		IsDefault:          true,
		Client:             clientMock,
		IP:                 "192.168.0.1",
		NASCooldownTracker: array.NewNASCooldown(time.Minute, 5),
	}
	second := &array.PowerStoreArray{
		Endpoint:           "https://192.168.0.2/api/rest",
		Username:           "admin",
		GlobalID:           secondValidID,
		Password:           "pass",
		NasName:            validNasName,
		BlockProtocol:      identifiers.NoneTransport,
		Insecure:           true,
		Client:             clientMock,
		IP:                 "192.168.0.2",
		NASCooldownTracker: array.NewNASCooldown(time.Minute, 5),
	}

	arrays[firstValidID] = first
	arrays[secondValidID] = second

	_ = csictx.Setenv(context.Background(), identifiers.EnvReplicationPrefix, "replication.storage.dell.com")
	_ = csictx.Setenv(context.Background(), identifiers.EnvNfsAcls, "A::OWNER@:RWX")

	ctrlSvc = &Service{
		Fs:             fsMock,
		IsCSMDREnabled: true,
	}
	ctrlSvc.SetArrays(arrays)
	ctrlSvc.SetDefaultArray(first)
	k8sutils.Kubeclient = &k8sutils.K8sClient{
		Clientset: fake.NewSimpleClientset(),
	}
	_ = ctrlSvc.Init()
}

func addMetaData(createParams interface{}) {
	if t, ok := createParams.(interface {
		MetaData() http.Header
	}); ok {
		t.MetaData().Set(HeaderPersistentVolumeName, "")
		t.MetaData().Set(HeaderPersistentVolumeClaimName, "")
		t.MetaData().Set(HeaderPersistentVolumeClaimNamespace, "")
	} else {
		fmt.Printf("warning: %T: no MetaData method exists, consider updating gopowerstore library.", createParams)
	}
}

var _ = ginkgo.Describe("CSIControllerService", func() {
	ginkgo.BeforeEach(func() {
		setVariables()
	})

	ginkgo.Describe("calling CreateVolume()", func() {
		ginkgo.When("creating block volume", func() {
			ginkgo.It("should successfully create block volume", func() {
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("no vol found"),
				)
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
				clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

				req := getTypicalCreateVolumeRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[KeyCSIPVCName] = req.Name
				req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID:           firstValidID,
							identifiers.KeyArrayVolumeName:   "my-vol",
							identifiers.KeyProtocol:          "scsi",
							identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
							KeyCSIPVCName:                    req.Name,
							KeyCSIPVCNamespace:               validNamespaceName,
							identifiers.KeyServiceTag:        validServiceTag,
						},
					},
				}))
			})
		})

		ginkgo.It("should successfully create block volume and vol attributes should be set", func() {
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			req := getTypicalCreateVolumeRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = firstValidID
			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			req.Parameters[identifiers.KeyVolumeDescription] = "Vol-description"
			req.Parameters[identifiers.KeyAppType] = "Other"
			req.Parameters[identifiers.KeyAppTypeOther] = "Android"
			req.Parameters[identifiers.KeyApplianceID] = "12345"
			req.Parameters[identifiers.KeyProtectionPolicyID] = "xyz"
			req.Parameters[identifiers.KeyPerformancePolicyID] = "abc"
			res, err := ctrlSvc.CreateVolume(context.Background(), req)

			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayID:             firstValidID,
						identifiers.KeyArrayVolumeName:     "my-vol",
						identifiers.KeyProtocol:            "scsi",
						identifiers.KeyVolumeDescription:   "Vol-description",
						identifiers.KeyAppType:             "Other",
						identifiers.KeyAppTypeOther:        "Android",
						identifiers.KeyApplianceID:         "12345",
						identifiers.KeyProtectionPolicyID:  "xyz",
						identifiers.KeyPerformancePolicyID: "abc",
						KeyCSIPVCName:                      req.Name,
						KeyCSIPVCNamespace:                 validNamespaceName,
						identifiers.KeyServiceTag:          validServiceTag,
					},
				},
			}))
		})
	})
	ginkgo.When("creating a block volume with replication properties", func() {
		var req *csi.CreateVolumeRequest
		ginkgo.BeforeEach(func() {
			req = getTypicalCreateVolumeRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = firstValidID
			req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = validRPO
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName
			req.Parameters[ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces)] = "true"
			req.Parameters[ctrlSvc.WithRP(KeyReplicationVGPrefix)] = "csi"
			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
		})

		ginkgo.It("should create volume and volumeGroup if policy exists - ASYNC", func() {
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			// all entities not exists
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupName).
				Return(gopowerstore.VolumeGroup{}, gopowerstore.NewNotFoundError())

			EnsureProtectionPolicyExistsMock()

			createGroupRequest := &gopowerstore.VolumeGroupCreate{Name: validGroupName, ProtectionPolicyID: validPolicyID}
			clientMock.On("CreateVolumeGroup", mock.Anything, createGroupRequest).Return(gopowerstore.CreateResponse{ID: validGroupID}, nil)
			clientMock.On("GetVolumeGroup", mock.Anything, validGroupID).Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID}, nil)

			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:                 "my-vol",
						identifiers.KeyProtocol:                        "scsi",
						identifiers.KeyArrayID:                         firstValidID,
						identifiers.KeyVolumeDescription:               req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:                      validServiceTag,
						KeyCSIPVCName:                                  req.Name,
						KeyCSIPVCNamespace:                             validNamespaceName,
						ctrlSvc.WithRP(KeyReplicationEnabled):          "true",
						ctrlSvc.WithRP(KeyReplicationRPO):              validRPO,
						ctrlSvc.WithRP(KeyReplicationRemoteSystem):     validRemoteSystemName,
						ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces): "true",
						ctrlSvc.WithRP(KeyReplicationVGPrefix):         "csi",
					},
				},
			}))
		})

		ginkgo.It("should create volume and volumeGroup if policy exists - SYNC", func() {
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			// Setting Replciation mode and corresponding attributes for SYNC
			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = replicationModeSync
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = zeroRPO

			// all entities not exists
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupNameSync).
				Return(gopowerstore.VolumeGroup{}, gopowerstore.NewNotFoundError())

			EnsureProtectionPolicyExistsMockSync()

			createGroupRequest := &gopowerstore.VolumeGroupCreate{Name: validGroupNameSync, ProtectionPolicyID: validPolicyID}
			clientMock.On("CreateVolumeGroup", mock.Anything, createGroupRequest).Return(gopowerstore.CreateResponse{ID: validGroupID}, nil)
			clientMock.On("GetVolumeGroup", mock.Anything, validGroupID).Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID}, nil)

			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:                 "my-vol",
						identifiers.KeyProtocol:                        "scsi",
						identifiers.KeyArrayID:                         firstValidID,
						identifiers.KeyVolumeDescription:               req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:                      validServiceTag,
						KeyCSIPVCName:                                  req.Name,
						KeyCSIPVCNamespace:                             validNamespaceName,
						ctrlSvc.WithRP(KeyReplicationMode):             replicationModeSync,
						ctrlSvc.WithRP(KeyReplicationEnabled):          "true",
						ctrlSvc.WithRP(KeyReplicationRPO):              zeroRPO,
						ctrlSvc.WithRP(KeyReplicationRemoteSystem):     validRemoteSystemName,
						ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces): "true",
						ctrlSvc.WithRP(KeyReplicationVGPrefix):         "csi",
					},
				},
			}))
		})

		ginkgo.It("should create vg with namespace if namespaces not ignored - ASYNC", func() {
			req.Parameters[ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces)] = "false"
			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName

			defer func() {
				req.Parameters[ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces)] = "true"
				req.Parameters[KeyCSIPVCNamespace] = ""
			}()

			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)

			clientMock.On("GetVolumeGroupByName", mock.Anything, validNamespacedGroupName).
				Return(gopowerstore.VolumeGroup{}, gopowerstore.NewNotFoundError())

			clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(gopowerstore.RemoteSystem{
				Name: validRemoteSystemName,
				ID:   validRemoteSystemID,
			}, nil)

			clientMock.On("GetProtectionPolicyByName", mock.Anything, "pp-"+validNamespacedGroupName).
				Return(gopowerstore.ProtectionPolicy{ID: validPolicyID}, nil)

			createGroupRequest := &gopowerstore.VolumeGroupCreate{Name: validNamespacedGroupName, ProtectionPolicyID: validPolicyID}
			clientMock.On("CreateVolumeGroup", mock.Anything, createGroupRequest).Return(gopowerstore.CreateResponse{ID: validGroupID}, nil)
			clientMock.On("GetVolumeGroup", mock.Anything, validGroupID).Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID}, nil)
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:                 "my-vol",
						identifiers.KeyProtocol:                        "scsi",
						identifiers.KeyArrayID:                         firstValidID,
						identifiers.KeyVolumeDescription:               req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:                      validServiceTag,
						KeyCSIPVCName:                                  req.Name,
						KeyCSIPVCNamespace:                             validNamespaceName,
						ctrlSvc.WithRP(KeyReplicationEnabled):          "true",
						ctrlSvc.WithRP(KeyReplicationRPO):              validRPO,
						ctrlSvc.WithRP(KeyReplicationRemoteSystem):     validRemoteSystemName,
						ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces): "false",
						ctrlSvc.WithRP(KeyReplicationVGPrefix):         "csi",
					},
				},
			}))
		})

		ginkgo.It("should create vg with namespace if namespaces not ignored - SYNC", func() {
			req.Parameters[ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces)] = "false"
			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			// Setting Replciation mode and corresponding attributes for SYNC
			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = replicationModeSync
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = zeroRPO

			defer func() {
				req.Parameters[ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces)] = "true"
				req.Parameters[KeyCSIPVCNamespace] = ""
			}()

			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)

			clientMock.On("GetVolumeGroupByName", mock.Anything, validNamespacedGroupNameSync).
				Return(gopowerstore.VolumeGroup{}, gopowerstore.NewNotFoundError())

			clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(gopowerstore.RemoteSystem{
				Name: validRemoteSystemName,
				ID:   validRemoteSystemID,
			}, nil)

			clientMock.On("GetProtectionPolicyByName", mock.Anything, "pp-"+validNamespacedGroupNameSync).
				Return(gopowerstore.ProtectionPolicy{ID: validPolicyID}, nil)

			createGroupRequest := &gopowerstore.VolumeGroupCreate{Name: validNamespacedGroupNameSync, ProtectionPolicyID: validPolicyID}
			clientMock.On("CreateVolumeGroup", mock.Anything, createGroupRequest).Return(gopowerstore.CreateResponse{ID: validGroupID}, nil)
			clientMock.On("GetVolumeGroup", mock.Anything, validGroupID).Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID}, nil)
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:                 "my-vol",
						identifiers.KeyProtocol:                        "scsi",
						identifiers.KeyArrayID:                         firstValidID,
						identifiers.KeyVolumeDescription:               req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:                      validServiceTag,
						KeyCSIPVCName:                                  req.Name,
						KeyCSIPVCNamespace:                             validNamespaceName,
						ctrlSvc.WithRP(KeyReplicationMode):             replicationModeSync,
						ctrlSvc.WithRP(KeyReplicationEnabled):          "true",
						ctrlSvc.WithRP(KeyReplicationRPO):              zeroRPO,
						ctrlSvc.WithRP(KeyReplicationRemoteSystem):     validRemoteSystemName,
						ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces): "false",
						ctrlSvc.WithRP(KeyReplicationVGPrefix):         "csi",
					},
				},
			}))
		})

		ginkgo.It("should create new volume with existing volumeGroup with policy - ASYNC", func() {
			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupName).
				Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID}, nil)

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:                 "my-vol",
						identifiers.KeyProtocol:                        "scsi",
						identifiers.KeyArrayID:                         firstValidID,
						identifiers.KeyVolumeDescription:               req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:                      validServiceTag,
						KeyCSIPVCName:                                  req.Name,
						KeyCSIPVCNamespace:                             validNamespaceName,
						ctrlSvc.WithRP(KeyReplicationEnabled):          "true",
						ctrlSvc.WithRP(KeyReplicationRPO):              validRPO,
						ctrlSvc.WithRP(KeyReplicationRemoteSystem):     validRemoteSystemName,
						ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces): "true",
						ctrlSvc.WithRP(KeyReplicationVGPrefix):         "csi",
					},
				},
			}))
		})

		ginkgo.It("should create new volume with existing volumeGroup with policy - SYNC", func() {
			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupNameSync).
				Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID, IsWriteOrderConsistent: true}, nil)
			// Setting Replciation mode and corresponding attributes for SYNC
			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = replicationModeSync
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = zeroRPO

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:                 "my-vol",
						identifiers.KeyProtocol:                        "scsi",
						identifiers.KeyArrayID:                         firstValidID,
						identifiers.KeyVolumeDescription:               req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:                      validServiceTag,
						KeyCSIPVCName:                                  req.Name,
						KeyCSIPVCNamespace:                             validNamespaceName,
						ctrlSvc.WithRP(KeyReplicationEnabled):          "true",
						ctrlSvc.WithRP(KeyReplicationMode):             replicationModeSync,
						ctrlSvc.WithRP(KeyReplicationRPO):              zeroRPO,
						ctrlSvc.WithRP(KeyReplicationRemoteSystem):     validRemoteSystemName,
						ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces): "true",
						ctrlSvc.WithRP(KeyReplicationVGPrefix):         "csi",
					},
				},
			}))
		})

		ginkgo.It("should fail create new volume with existing volumeGroup with policy and when IsWriteOrderConsistent is false - SYNC", func() {
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupNameSync).
				Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID, IsWriteOrderConsistent: false}, nil)
			// Setting Replciation mode and corresponding attributes for SYNC
			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = replicationModeSync
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = zeroRPO

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't apply protection policy with sync rule if volume group is not write-order consistent"))
		})

		ginkgo.It("should create volume and update volumeGroup without policy, but policy exists - ASYNC", func() {
			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupName).
				Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID}, nil)

			EnsureProtectionPolicyExistsMock()

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:                 "my-vol",
						identifiers.KeyProtocol:                        "scsi",
						identifiers.KeyArrayID:                         firstValidID,
						identifiers.KeyVolumeDescription:               req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:                      validServiceTag,
						KeyCSIPVCName:                                  req.Name,
						KeyCSIPVCNamespace:                             validNamespaceName,
						ctrlSvc.WithRP(KeyReplicationEnabled):          "true",
						ctrlSvc.WithRP(KeyReplicationRPO):              validRPO,
						ctrlSvc.WithRP(KeyReplicationRemoteSystem):     validRemoteSystemName,
						ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces): "true",
						ctrlSvc.WithRP(KeyReplicationVGPrefix):         "csi",
					},
				},
			}))
		})

		ginkgo.It("should create volume and update volumeGroup without policy, but policy exists - SYNC", func() {
			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupNameSync).
				Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID, IsWriteOrderConsistent: true}, nil)

			EnsureProtectionPolicyExistsMockSync()

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			// Setting Replciation mode and corresponding attributes for SYNC
			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = replicationModeSync
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = zeroRPO
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:                 "my-vol",
						identifiers.KeyProtocol:                        "scsi",
						identifiers.KeyArrayID:                         firstValidID,
						identifiers.KeyVolumeDescription:               req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:                      validServiceTag,
						KeyCSIPVCName:                                  req.Name,
						KeyCSIPVCNamespace:                             validNamespaceName,
						ctrlSvc.WithRP(KeyReplicationEnabled):          "true",
						ctrlSvc.WithRP(KeyReplicationMode):             replicationModeSync,
						ctrlSvc.WithRP(KeyReplicationRPO):              zeroRPO,
						ctrlSvc.WithRP(KeyReplicationRemoteSystem):     validRemoteSystemName,
						ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces): "true",
						ctrlSvc.WithRP(KeyReplicationVGPrefix):         "csi",
					},
				},
			}))
		})

		ginkgo.It("should fail create volume and update volumeGroup without policy, but policy exists when IsWriteOrderConsistent is false - SYNC", func() {
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupNameSync).
				Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID, IsWriteOrderConsistent: false}, nil)

			EnsureProtectionPolicyExistsMockSync()

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			// Setting Replciation mode and corresponding attributes for SYNC
			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = replicationModeSync
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = zeroRPO
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't apply protection policy with sync rule if volume group is not write-order consistent"))
		})

		ginkgo.It("should fail create volume and update volumeGroup if we can't ensure that policy exists - ASYNC", func() {
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupName).
				Return(gopowerstore.VolumeGroup{}, gopowerstore.NewNotFoundError())

			clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).
				Return(gopowerstore.RemoteSystem{}, gopowerstore.NewHostIsNotExistError())

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't ensure protection policy exists"))
		})

		ginkgo.It("should fail create volume and update volumeGroup if we can't ensure that policy exists - SYNC", func() {
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupNameSync).
				Return(gopowerstore.VolumeGroup{}, gopowerstore.NewNotFoundError())

			clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).
				Return(gopowerstore.RemoteSystem{}, gopowerstore.NewHostIsNotExistError())

			// Setting Replciation mode and corresponding attributes for SYNC
			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = replicationModeSync
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = zeroRPO

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't ensure protection policy exists"))
		})

		ginkgo.It("should fail when rpo incorrect", func() {
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = "invalidRpo"

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("invalid RPO value"))
		})

		ginkgo.It("should fail when rpo not declared in parameters -ASYNC", func() {
			delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationRPO))

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("replication mode is ASYNC but no RPO specified in storage class"))
		})

		ginkgo.It("should default RPO to Zero when mode is SYNC and RPO is not specified", func() {
			delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationRPO))
			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupNameSync).
				Return(gopowerstore.VolumeGroup{ID: validGroupID, ProtectionPolicyID: validPolicyID, IsWriteOrderConsistent: true}, nil)

			EnsureProtectionPolicyExistsMockSync()

			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
			clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "SYNC"
			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:                 "my-vol",
						identifiers.KeyProtocol:                        "scsi",
						identifiers.KeyArrayID:                         firstValidID,
						identifiers.KeyVolumeDescription:               req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:                      validServiceTag,
						KeyCSIPVCName:                                  req.Name,
						KeyCSIPVCNamespace:                             validNamespaceName,
						ctrlSvc.WithRP(KeyReplicationEnabled):          "true",
						ctrlSvc.WithRP(KeyReplicationMode):             replicationModeSync,
						ctrlSvc.WithRP(KeyReplicationRemoteSystem):     validRemoteSystemName,
						ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces): "true",
						ctrlSvc.WithRP(KeyReplicationVGPrefix):         "csi",
					},
				},
			}))
		})

		ginkgo.It("should fail when remote system not declared in parameters", func() {
			delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationRemoteSystem))

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("replication enabled but no remote system specified in storage class"))
		})

		ginkgo.It("should fail when mode is incorrect", func() {
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "SYNCMETRO"

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("invalid replication mode"))
		})

		ginkgo.It("should fail when mode is ASYNC and RPO is Zero", func() {
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = replicationModeAsync
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = zeroRPO
			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("replication mode ASYNC requires RPO value to be non Zero"))
		})

		ginkgo.It("should fail when mode is SYNC and RPO is not Zero", func() {
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "SYNC"
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = validRPO
			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("replication mode SYNC requires RPO value to be Zero"))
		})

		ginkgo.It("should fail when volume group prefix not declared in parameters", func() {
			delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationVGPrefix))

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("replication enabled but no volume group prefix specified in storage class"))
		})

		ginkgo.It("should fail when invalid remote system is specified in parameters for metro volume", func() {
			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = "invalid"

			clientMock.On("GetRemoteSystemByName", mock.Anything, "invalid").Return(gopowerstore.RemoteSystem{}, gopowerstore.NewNotFoundError())

			res, err := ctrlSvc.CreateVolume(context.Background(), req)

			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).NotTo(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't query remote system by name"))
		})

		ginkgo.Context("replication type is metro", func() {
			var configureMetroRequest *gopowerstore.MetroConfig

			ginkgo.BeforeEach(func() {
				// Default mock function functionality for metro replication.
				// This base functionality can be overridden in the individual test implementation.
				configureMetroRequest = &gopowerstore.MetroConfig{RemoteSystemID: validRemoteSystemID}
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"

				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(gopowerstore.RemoteSystem{
					Name:         validRemoteSystemName,
					ID:           validRemoteSystemID,
					SerialNumber: secondValidID,
				}, nil)
				clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			})

			ginkgo.It("should configure metro replication on volume", func() {
				delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationRPO))
				delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces))
				delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationVGPrefix))

				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("no vol found"),
				)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, configureMetroRequest).
					Return(gopowerstore.MetroSessionResponse{ID: validSessionID}, nil)
				clientMock.On("GetVolume", context.Background(), mock.Anything).
					Return(gopowerstore.Volume{ApplianceID: validApplianceID, MetroReplicationSessionID: validSessionID}, nil)
				clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(gopowerstore.ReplicationSession{
					LocalResourceID:  validBaseVolID,
					RemoteResourceID: validRemoteVolID,
					ResourceType:     "volume",
				}, nil)

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID),
						VolumeContext: map[string]string{
							identifiers.KeyArrayVolumeName:             "my-vol",
							identifiers.KeyProtocol:                    "scsi",
							identifiers.KeyArrayID:                     firstValidID,
							identifiers.KeyVolumeDescription:           req.Name + "-" + validNamespaceName,
							identifiers.KeyServiceTag:                  validServiceTag,
							KeyCSIPVCName:                              req.Name,
							KeyCSIPVCNamespace:                         validNamespaceName,
							ctrlSvc.WithRP(KeyReplicationEnabled):      "true",
							ctrlSvc.WithRP(KeyReplicationMode):         "METRO",
							ctrlSvc.WithRP(KeyReplicationRemoteSystem): validRemoteSystemName,
						},
					},
				}))
			})

			ginkgo.It("should continue metro replication on volume to support idempotency when metro was previously configured", func() {
				delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationRPO))
				delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces))
				delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationVGPrefix))

				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("no vol found"),
				)

				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, configureMetroRequest).
					Return(gopowerstore.MetroSessionResponse{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusBadRequest,
						},
					})
				clientMock.On("GetVolume", context.Background(), mock.Anything).
					Return(gopowerstore.Volume{ApplianceID: validApplianceID, MetroReplicationSessionID: validSessionID}, nil)
				clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(gopowerstore.ReplicationSession{
					LocalResourceID:  validBaseVolID,
					RemoteResourceID: validRemoteVolID,
					ResourceType:     "volume",
				}, nil)

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID),
						VolumeContext: map[string]string{
							identifiers.KeyArrayVolumeName:             "my-vol",
							identifiers.KeyProtocol:                    "scsi",
							identifiers.KeyArrayID:                     firstValidID,
							identifiers.KeyVolumeDescription:           req.Name + "-" + validNamespaceName,
							identifiers.KeyServiceTag:                  validServiceTag,
							KeyCSIPVCName:                              req.Name,
							KeyCSIPVCNamespace:                         validNamespaceName,
							ctrlSvc.WithRP(KeyReplicationEnabled):      "true",
							ctrlSvc.WithRP(KeyReplicationMode):         "METRO",
							ctrlSvc.WithRP(KeyReplicationRemoteSystem): validRemoteSystemName,
						},
					},
				}))
			})

			ginkgo.It("should configure not metro replication on volume due to CSM DR not avilable", func() {
				// setting the value of IsCSMDREnabled parameter of ControllerService to false
				ctrlSvc.IsCSMDREnabled = false
				_ = ctrlSvc.Init()
				delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationRPO))
				delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationIgnoreNamespaces))
				delete(req.Parameters, ctrlSvc.WithRP(KeyReplicationVGPrefix))

				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("no vol found"),
				)
				ctrlSvc.IsCSMDREnabled = false
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("Metro replication mode requires CSM-DR to be enabled"))
				// Resetting the value of IsCSMDREnabled parameter of ControllerService to true after our tests are completed
				ctrlSvc.IsCSMDREnabled = true
				_ = ctrlSvc.Init()
			})

			ginkgo.It("should fail to configure metro replication on volume if the volume cannot be found", func() {
				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("no vol found"),
				)
				// Return volume not found error when trying to configure a metro session for that volume
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, configureMetroRequest).
					Return(gopowerstore.MetroSessionResponse{}, gopowerstore.NewNotFoundError())
				clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ID: validBaseVolID, MetroReplicationSessionID: validSessionID}, nil)

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't configure metro on volume"))
			})

			ginkgo.It("should fail when invalid remote system is specified in parameters for metro volume", func() {
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = "invalid"

				// return 404 Not Found error when querying for the remote system
				clientMock.On("GetRemoteSystemByName", mock.Anything, "invalid").Return(gopowerstore.RemoteSystem{}, gopowerstore.NewNotFoundError())

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't query remote system by name"))
			})

			ginkgo.It("should fail if it can't find the replication session", func() {
				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("no vol found"),
				)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, configureMetroRequest).
					Return(gopowerstore.MetroSessionResponse{ID: validSessionID}, nil)
				clientMock.On("GetVolume", context.Background(), mock.Anything).
					Return(gopowerstore.Volume{ApplianceID: validApplianceID, MetroReplicationSessionID: validSessionID}, nil)
				clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

				// Return 404 Not Found error when querying for the replication session
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(gopowerstore.ReplicationSession{}, gopowerstore.NewNotFoundError())

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("could not get metro replication session"))
			})

			ginkgo.It("should fail if the replication session resource type is incorrect", func() {
				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("no vol found"),
				)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, configureMetroRequest).
					Return(gopowerstore.MetroSessionResponse{ID: validSessionID}, nil)
				clientMock.On("GetVolume", context.Background(), mock.Anything).
					Return(gopowerstore.Volume{ApplianceID: validApplianceID, MetroReplicationSessionID: validSessionID}, nil)
				clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

				// Return a bad resource type for the replication session; "file_system"
				resourceType := "file_system"
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).
					Return(gopowerstore.ReplicationSession{ResourceType: resourceType, ID: validSessionID}, nil)

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(fmt.Sprintf("replication session %s has a resource type %s, wanted type 'volume'",
					validSessionID, resourceType)))
			})
		})

		ginkgo.It("should fail with FailedPrecondition when CreateVolume gets sync-not-paused error and VG context is set", func() {
			syncNotPausedErr := gopowerstore.APIError{ErrorMsg: &api.ErrorMsg{}}
			syncNotPausedErr.StatusCode = http.StatusBadRequest
			syncNotPausedErr.Message = "The operation is restricted as sync replication session for resource " + validVolumeGroupName + " is not paused."

			clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)
			clientMock.On("GetVolumeGroupByName", mock.Anything, validGroupNameSync).
				Return(gopowerstore.VolumeGroup{ID: validGroupID, Name: validVolumeGroupName, ProtectionPolicyID: validPolicyID, IsWriteOrderConsistent: true}, nil)
			req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = replicationModeSync
			req.Parameters[ctrlSvc.WithRP(KeyReplicationRPO)] = zeroRPO
			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{}, syncNotPausedErr)

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).ToNot(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("sync replication session is not paused"))
			gomega.Expect(err.Error()).To(gomega.ContainSubstring(validVolumeGroupName))
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("repctl --rg <rg-name> exec -a suspend"))
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("kubectl get rg"))
			st, _ := status.FromError(err)
			gomega.Expect(st.Code()).To(gomega.Equal(codes.FailedPrecondition))
		})

		ginkgo.It("should fail with FailedPrecondition when CreateVolume gets sync-not-paused error and VG context is unavailable", func() {
			syncNotPausedErr := gopowerstore.APIError{ErrorMsg: &api.ErrorMsg{}}
			syncNotPausedErr.StatusCode = http.StatusBadRequest
			syncNotPausedErr.Message = "The operation is restricted as sync replication session for resource vg is not paused."

			// Plain SCSI volume (no VG context): CreateVolume returns the sync error directly.
			noVGReq := getTypicalCreateVolumeRequest("my-vol-no-vg", validVolSize)
			noVGReq.Parameters[identifiers.KeyArrayID] = firstValidID
			clientMock.On("GetVolumeByName", mock.Anything, "my-vol-no-vg").Return(
				gopowerstore.Volume{}, errors.New("no vol found"),
			)
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{}, syncNotPausedErr)

			res, err := ctrlSvc.CreateVolume(context.Background(), noVGReq)
			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).ToNot(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("sync replication session is not paused"))
			st, _ := status.FromError(err)
			gomega.Expect(st.Code()).To(gomega.Equal(codes.FailedPrecondition))
		})
	})

	ginkgo.When("creating nfs volume", func() {
		ginkgo.It("should successfully create nfs volume", func() {
			clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
			clientMock.On("CreateFS", mock.Anything, mock.MatchedBy(func(fsCreate *gopowerstore.FsCreate) bool {
				return fsCreate != nil && fsCreate.PerformancePolicyID == ""
			})).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
			clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
			clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
			clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:   "my-vol",
						identifiers.KeyProtocol:          "nfs",
						identifiers.KeyArrayID:           secondValidID,
						identifiers.KeyNfsACL:            "A::OWNER@:RWX",
						identifiers.KeyNasName:           validNasName,
						identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:        validServiceTag,
						KeyCSIPVCName:                    req.Name,
						KeyCSIPVCNamespace:               validNamespaceName,
					},
					AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
				},
			}))
		})

		ginkgo.It("should include nasInterfaceIP in VolumeContext when NAS has preferred IPv4 interface (AC-007)", func() {
			ctrlSvc.nfsAutoSelect = true
			defer func() { ctrlSvc.nfsAutoSelect = false }()

			validFileInterfaceID := "fi-001"
			validFileInterfaceIP := "10.20.30.40"
			clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{
				ID:                              validNasID,
				CurrentPreferredIPv4InterfaceID: validFileInterfaceID,
			}, nil)
			clientMock.On("GetFileInterface", mock.Anything, validFileInterfaceID).Return(gopowerstore.FileInterface{
				ID:        validFileInterfaceID,
				IPAddress: validFileInterfaceIP,
			}, nil)
			clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
			clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
			clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
			clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID
			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res.Volume.VolumeContext).To(gomega.HaveKeyWithValue(identifiers.KeyNasInterfaceIP, validFileInterfaceIP))
			gomega.Expect(res.Volume.VolumeContext).To(gomega.HaveKeyWithValue(identifiers.KeyNasName, validNasName))
		})

		ginkgo.It("should successfully create nfs volume & all vol attribute should get set", func() {
			clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
			clientMock.On("CreateFS", mock.Anything, mock.MatchedBy(func(fsCreate *gopowerstore.FsCreate) bool {
				return fsCreate != nil && fsCreate.PerformancePolicyID == "KeyPerformancePolicyID"
			})).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
			clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
			clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
			clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			req.Parameters[identifiers.KeyVolumeDescription] = "Vol-description"
			req.Parameters[identifiers.KeyConfigType] = "ConfigType_A"
			req.Parameters[identifiers.KeyAccessPolicy] = "AccessPolicy_A"
			req.Parameters[identifiers.KeyLockingPolicy] = "KeyLockingPolicy_A"
			req.Parameters[identifiers.KeyFolderRenamePolicy] = "KeyFolderRenamePolicy"
			req.Parameters[identifiers.KeyIsAsyncMtimeEnabled] = "true"
			req.Parameters[identifiers.KeyProtectionPolicyID] = "KeyProtectionPolicyID"
			req.Parameters[identifiers.KeyPerformancePolicyID] = "KeyPerformancePolicyID"
			req.Parameters[identifiers.KeyFileEventsPublishingMode] = "KeyFileEventsPublishingMode"
			req.Parameters[identifiers.KeyHostIoSize] = "VMware_16K"
			req.Parameters[identifiers.KeyFlrCreateMode] = "KeyFlrCreateMode"
			req.Parameters[identifiers.KeyFlrDefaultRetention] = "KeyFlrDefaultRetention"
			req.Parameters[identifiers.KeyFlrMinRetention] = "KeyFlrMinRetention"
			req.Parameters[identifiers.KeyFlrMaxRetention] = "KeyFlrMaxRetention"

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:          "my-vol",
						identifiers.KeyProtocol:                 "nfs",
						identifiers.KeyArrayID:                  secondValidID,
						identifiers.KeyNfsACL:                   "A::OWNER@:RWX",
						identifiers.KeyNasName:                  validNasName,
						identifiers.KeyVolumeDescription:        "Vol-description",
						identifiers.KeyConfigType:               "ConfigType_A",
						identifiers.KeyAccessPolicy:             "AccessPolicy_A",
						identifiers.KeyLockingPolicy:            "KeyLockingPolicy_A",
						identifiers.KeyFolderRenamePolicy:       "KeyFolderRenamePolicy",
						identifiers.KeyIsAsyncMtimeEnabled:      "true",
						identifiers.KeyProtectionPolicyID:       "KeyProtectionPolicyID",
						identifiers.KeyPerformancePolicyID:      "KeyPerformancePolicyID",
						identifiers.KeyFileEventsPublishingMode: "KeyFileEventsPublishingMode",
						identifiers.KeyHostIoSize:               "VMware_16K",
						identifiers.KeyFlrCreateMode:            "KeyFlrCreateMode",
						identifiers.KeyFlrDefaultRetention:      "KeyFlrDefaultRetention",
						identifiers.KeyFlrMinRetention:          "KeyFlrMinRetention",
						identifiers.KeyFlrMaxRetention:          "KeyFlrMaxRetention",
						identifiers.KeyServiceTag:               validServiceTag,
						KeyCSIPVCName:                           req.Name,
						KeyCSIPVCNamespace:                      validNamespaceName,
					},
					AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
				},
			}))
		})

		ginkgo.When("creating nfs volume with NFS acls in array config and storage class", func() {
			ginkgo.It("should successfully create nfs volume with storage class NFS acls in volume response", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetNfsServer", mock.Anything, mock.Anything).Return(gopowerstore.NFSServerInstance{ID: validNfsServerID, IsNFSv4Enabled: true}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				ctrlSvc.Arrays()[secondValidID].NfsAcls = "A::GROUP@:RWX"

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyNfsACL] = "0777"
				req.Parameters[identifiers.KeyArrayID] = secondValidID
				req.Parameters[KeyCSIPVCName] = req.Name
				req.Parameters[KeyCSIPVCNamespace] = validNamespaceName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayVolumeName:   "my-vol",
							identifiers.KeyProtocol:          "nfs",
							identifiers.KeyArrayID:           secondValidID,
							identifiers.KeyNfsACL:            "0777",
							identifiers.KeyNasName:           validNasName,
							identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
							identifiers.KeyServiceTag:        validServiceTag,
							KeyCSIPVCName:                    req.Name,
							KeyCSIPVCNamespace:               validNamespaceName,
						},
						AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
					},
				}))
			})
		})

		ginkgo.When("creating nfs volume with NFS acls in array config and not in storage class", func() {
			ginkgo.It("should successfully create nfs volume with array config NFS acls in volume response", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetNfsServer", mock.Anything, mock.Anything).Return(gopowerstore.NFSServerInstance{ID: validNfsServerID, IsNFSv4Enabled: true}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				ctrlSvc.Arrays()[secondValidID].NfsAcls = "A::GROUP@:RWX"

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID
				req.Parameters[KeyCSIPVCName] = req.Name
				req.Parameters[KeyCSIPVCNamespace] = validNamespaceName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayVolumeName:   "my-vol",
							identifiers.KeyProtocol:          "nfs",
							identifiers.KeyArrayID:           secondValidID,
							identifiers.KeyNfsACL:            "A::GROUP@:RWX",
							identifiers.KeyNasName:           validNasName,
							identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
							identifiers.KeyServiceTag:        validServiceTag,
							KeyCSIPVCName:                    req.Name,
							KeyCSIPVCNamespace:               validNamespaceName,
						},
						AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
					},
				}))
			})
		})

		ginkgo.When("creating nfs volume with NFS acls not in array config and not in storage class", func() {
			ginkgo.It("should successfully create nfs volume with default NFS acls in volume response", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetNfsServer", mock.Anything, mock.Anything).Return(gopowerstore.NFSServerInstance{ID: validNfsServerID, IsNFSv4Enabled: true}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID
				req.Parameters[KeyCSIPVCName] = req.Name
				req.Parameters[KeyCSIPVCNamespace] = validNamespaceName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayVolumeName:   "my-vol",
							identifiers.KeyProtocol:          "nfs",
							identifiers.KeyArrayID:           secondValidID,
							identifiers.KeyNfsACL:            "A::OWNER@:RWX",
							identifiers.KeyNasName:           validNasName,
							identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
							identifiers.KeyServiceTag:        validServiceTag,
							KeyCSIPVCName:                    req.Name,
							KeyCSIPVCNamespace:               validNamespaceName,
						},
						AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
					},
				}))
			})
		})

		ginkgo.When("creating nfs volume with NFS acls in not in secrets & default", func() {
			ginkgo.It("should successfully create nfs volume with empty NFS acls in volume response", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetNfsServer", mock.Anything, mock.Anything).Return(gopowerstore.NFSServerInstance{ID: validNfsServerID, IsNFSv4Enabled: true}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID
				req.Parameters[KeyCSIPVCName] = req.Name
				req.Parameters[KeyCSIPVCNamespace] = validNamespaceName

				ctrlSvc.Arrays()[secondValidID].NfsAcls = ""
				_ = csictx.Setenv(context.Background(), identifiers.EnvNfsAcls, "")

				_ = ctrlSvc.Init()

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayVolumeName:   "my-vol",
							identifiers.KeyProtocol:          "nfs",
							identifiers.KeyArrayID:           secondValidID,
							identifiers.KeyNfsACL:            "",
							identifiers.KeyNasName:           validNasName,
							identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
							identifiers.KeyServiceTag:        validServiceTag,
							KeyCSIPVCName:                    req.Name,
							KeyCSIPVCNamespace:               validNamespaceName,
						},
						AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
					},
				}))
			})
		})

		ginkgo.When("creating nfs volume without nfs topology in AccessibilityRequirements", func() {
			ginkgo.It("should fail", func() {
				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				req.Parameters[KeyCSIPVCName] = req.Name
				req.Parameters[KeyCSIPVCNamespace] = validNamespaceName

				iscsiTopology := &csi.Topology{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-iscsi": "true"}}
				preferred := []*csi.Topology{iscsiTopology}
				accessibilityRequirements := &csi.TopologyRequirement{Preferred: preferred}
				req.AccessibilityRequirements = accessibilityRequirements

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("invalid topology requested for NFS Volume. Please validate your storage class has nfs topology."))
			})
		})

		ginkgo.When("creating nfs volume with more than one topology in AccessibilityRequirements", func() {
			ginkgo.It("should return only nfs topology", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				req.Parameters[KeyCSIPVCName] = req.Name
				req.Parameters[KeyCSIPVCNamespace] = validNamespaceName

				iscsiTopology := &csi.Topology{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-iscis": "true"}}
				req.AccessibilityRequirements.Preferred = append(req.AccessibilityRequirements.Preferred, iscsiTopology)

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayVolumeName:   "my-vol",
							identifiers.KeyProtocol:          "nfs",
							identifiers.KeyArrayID:           secondValidID,
							identifiers.KeyNfsACL:            "A::OWNER@:RWX",
							identifiers.KeyNasName:           validNasName,
							identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
							identifiers.KeyServiceTag:        validServiceTag,
							KeyCSIPVCName:                    req.Name,
							KeyCSIPVCNamespace:               validNamespaceName,
						},
						AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
					},
				}))
			})
		})

		// AC-002 / AC-003: Topology preservation with mixed segments (ER-4996 D2 fix)
		ginkgo.When("creating nfs volume with mixed block-protocol and custom topology segments (AC-002/003)", func() {
			ginkgo.It("should preserve custom segments and remove block-protocol segments", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				arrIP := ctrlSvc.Arrays()[secondValidID].GetIP()
				// Build a single topology entry with NFS, block-protocol, and a custom zone label
				mixedTopology := &csi.Topology{Segments: map[string]string{
					identifiers.Name + "/" + arrIP + "-nfs":     "true",
					identifiers.Name + "/" + arrIP + "-fc":      "true",
					identifiers.Name + "/" + arrIP + "-iscsi":   "true",
					identifiers.Name + "/" + arrIP + "-nvmefc":  "true",
					identifiers.Name + "/" + arrIP + "-nvmetcp": "true",
					"topology.kubernetes.io/zone":               "zone-a",
				}}
				req.AccessibilityRequirements = &csi.TopologyRequirement{Preferred: []*csi.Topology{mixedTopology}}

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.AccessibleTopology).To(gomega.HaveLen(1))
				segs := res.Volume.AccessibleTopology[0].Segments
				// NFS and zone label must be preserved
				gomega.Expect(segs).To(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-nfs"))
				gomega.Expect(segs).To(gomega.HaveKey("topology.kubernetes.io/zone"))
				// Block-protocol segments must be absent
				gomega.Expect(segs).NotTo(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-fc"))
				gomega.Expect(segs).NotTo(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-iscsi"))
				gomega.Expect(segs).NotTo(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-nvmefc"))
				gomega.Expect(segs).NotTo(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-nvmetcp"))
			})
		})

		// AC-004: Legacy behavior when no AccessibilityRequirements present (ER-4996 D2 fix)
		ginkgo.When("creating nfs volume with no AccessibilityRequirements (AC-004)", func() {
			ginkgo.It("should fall back to legacy GetNfsTopology single-nfs-segment behavior", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID
				// Explicitly remove AccessibilityRequirements to trigger legacy path
				req.AccessibilityRequirements = nil

				arrIP := ctrlSvc.Arrays()[secondValidID].GetIP()
				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.AccessibleTopology).To(gomega.Equal(
					[]*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + arrIP + "-nfs": "true"}}},
				))
			})
		})

		// Requisite topology handling tests
		ginkgo.When("creating nfs volume with Requisite-only topology containing NFS and custom labels", func() {
			ginkgo.It("should preserve Requisite labels when Preferred is empty", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				arrIP := ctrlSvc.Arrays()[secondValidID].GetIP()
				requisiteTopology := &csi.Topology{Segments: map[string]string{
					identifiers.Name + "/" + arrIP + "-nfs": "true",
					"topology.kubernetes.io/zone":           "zone-b",
				}}
				req.AccessibilityRequirements = &csi.TopologyRequirement{
					Preferred: []*csi.Topology{},
					Requisite: []*csi.Topology{requisiteTopology},
				}

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.AccessibleTopology).To(gomega.HaveLen(1))
				segs := res.Volume.AccessibleTopology[0].Segments
				gomega.Expect(segs).To(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-nfs"))
				gomega.Expect(segs).To(gomega.HaveKey("topology.kubernetes.io/zone"))
				gomega.Expect(segs["topology.kubernetes.io/zone"]).To(gomega.Equal("zone-b"))
			})
		})

		ginkgo.When("creating nfs volume with empty Preferred and Requisite NFS topology", func() {
			ginkgo.It("should use Requisite topology instead of falling back to GetNfsTopology", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				arrIP := ctrlSvc.Arrays()[secondValidID].GetIP()
				req.AccessibilityRequirements = &csi.TopologyRequirement{
					Preferred: []*csi.Topology{},
					Requisite: []*csi.Topology{{Segments: map[string]string{
						identifiers.Name + "/" + arrIP + "-nfs": "true",
					}}},
				}

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.AccessibleTopology).To(gomega.HaveLen(1))
				// Should have NFS from Requisite, not generic fallback
				gomega.Expect(res.Volume.AccessibleTopology[0].Segments).To(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-nfs"))
			})
		})

		ginkgo.When("creating nfs volume where Preferred filters to empty but Requisite has NFS", func() {
			ginkgo.It("should fall back to Requisite when Preferred filtering yields empty result", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				arrIP := ctrlSvc.Arrays()[secondValidID].GetIP()
				// Preferred has only block protocols (will filter to empty)
				preferredTopology := &csi.Topology{Segments: map[string]string{
					identifiers.Name + "/" + arrIP + "-fc":    "true",
					identifiers.Name + "/" + arrIP + "-iscsi": "true",
				}}
				// Requisite has NFS
				requisiteTopology := &csi.Topology{Segments: map[string]string{
					identifiers.Name + "/" + arrIP + "-nfs": "true",
					"topology.kubernetes.io/zone":           "zone-c",
				}}
				req.AccessibilityRequirements = &csi.TopologyRequirement{
					Preferred: []*csi.Topology{preferredTopology},
					Requisite: []*csi.Topology{requisiteTopology},
				}

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.AccessibleTopology).To(gomega.HaveLen(1))
				segs := res.Volume.AccessibleTopology[0].Segments
				// Should have NFS and zone from Requisite
				gomega.Expect(segs).To(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-nfs"))
				gomega.Expect(segs).To(gomega.HaveKey("topology.kubernetes.io/zone"))
				gomega.Expect(segs["topology.kubernetes.io/zone"]).To(gomega.Equal("zone-c"))
			})
		})

		ginkgo.When("creating nfs volume with both Preferred and Requisite containing NFS", func() {
			ginkgo.It("should use Preferred when both have NFS (Preferred takes priority)", func() {
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				arrIP := ctrlSvc.Arrays()[secondValidID].GetIP()
				preferredTopology := &csi.Topology{Segments: map[string]string{
					identifiers.Name + "/" + arrIP + "-nfs": "true",
					"topology.kubernetes.io/zone":           "zone-a",
				}}
				requisiteTopology := &csi.Topology{Segments: map[string]string{
					identifiers.Name + "/" + arrIP + "-nfs": "true",
					"topology.kubernetes.io/zone":           "zone-b",
				}}
				req.AccessibilityRequirements = &csi.TopologyRequirement{
					Preferred: []*csi.Topology{preferredTopology},
					Requisite: []*csi.Topology{requisiteTopology},
				}

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.AccessibleTopology).To(gomega.HaveLen(1))
				segs := res.Volume.AccessibleTopology[0].Segments
				// Should use zone-a from Preferred, not zone-b from Requisite
				gomega.Expect(segs["topology.kubernetes.io/zone"]).To(gomega.Equal("zone-a"))
			})
		})

		ginkgo.When("volume name already in use", func() {
			ginkgo.It("should return existing volume [Block]", func() {
				volName := "my-vol"
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateVolume", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusUnprocessableEntity,
						},
					})

				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Name: volName,
					Size: validVolSize,
				}, nil)
				clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
				clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[KeyCSIPVCName] = req.Name
				req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayVolumeName:   "my-vol",
							identifiers.KeyProtocol:          "scsi",
							identifiers.KeyArrayID:           firstValidID,
							identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
							identifiers.KeyServiceTag:        validServiceTag,
							KeyCSIPVCName:                    req.Name,
							KeyCSIPVCNamespace:               validNamespaceName,
						},
					},
				}))
			})

			ginkgo.It("should return existing volume [NFS]", func() {
				volName := "my-vol"
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)

				clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusUnprocessableEntity,
					},
				})

				clientMock.On("GetFSByName", mock.Anything, volName).Return(gopowerstore.FileSystem{
					ID:        validBaseVolID,
					Name:      volName,
					SizeTotal: validVolSize,
				}, nil)
				clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
				clientMock.On("GetNAS", mock.Anything, mock.Anything).
					Return(gopowerstore.NAS{
						Name:          validNasName,
						CurrentNodeID: validNodeID,
					}, nil)
				clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetFSByName", mock.Anything, volName).Return(gopowerstore.FileSystem{
					ID:        validBaseVolID,
					Name:      volName,
					SizeTotal: validVolSize,
				}, nil)

				req := getTypicalCreateVolumeNFSRequest(volName, validVolSize)
				req.Parameters[identifiers.KeyArrayID] = secondValidID
				req.Parameters[KeyCSIPVCName] = req.Name
				req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayVolumeName:   "my-vol",
							identifiers.KeyProtocol:          "nfs",
							identifiers.KeyArrayID:           secondValidID,
							identifiers.KeyNfsACL:            "A::OWNER@:RWX",
							identifiers.KeyNasName:           validNasName,
							identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
							identifiers.KeyServiceTag:        validServiceTag,
							KeyCSIPVCName:                    req.Name,
							KeyCSIPVCNamespace:               validNamespaceName,
						},
						AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
					},
				}))
			})

			ginkgo.When("existing volume size is smaller", func() {
				ginkgo.It("should fail [Block]", func() {
					volName := "my-vol"
					clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
					clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
					clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
					clientMock.On("CreateVolume", mock.Anything, mock.Anything).
						Return(gopowerstore.CreateResponse{}, gopowerstore.APIError{
							ErrorMsg: &api.ErrorMsg{
								StatusCode: http.StatusUnprocessableEntity,
							},
						})

					clientMock.On("GetVolumeByName", mock.Anything, volName).Return(gopowerstore.Volume{
						ID:   validBaseVolID,
						Name: volName,
						Size: validVolSize / 2,
					}, nil)

					req := getTypicalCreateVolumeRequest(volName, validVolSize)
					req.Parameters[identifiers.KeyArrayID] = firstValidID
					res, err := ctrlSvc.CreateVolume(context.Background(), req)

					gomega.Expect(res).To(gomega.BeNil())
					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(err.Error()).To(
						gomega.ContainSubstring("volume '" + volName + "' already exists but is incompatible volume size"),
					)
				})

				ginkgo.It("should fail [NFS]", func() {
					volName := "my-vol"
					clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
					clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
					clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusUnprocessableEntity,
						},
					})

					clientMock.On("GetFSByName", mock.Anything, volName).Return(gopowerstore.FileSystem{
						ID:        validBaseVolID,
						Name:      volName,
						SizeTotal: validVolSize / 2,
					}, nil)

					req := getTypicalCreateVolumeNFSRequest(volName, validVolSize)
					req.Parameters[identifiers.KeyArrayID] = secondValidID
					res, err := ctrlSvc.CreateVolume(context.Background(), req)

					gomega.Expect(res).To(gomega.BeNil())
					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(err.Error()).To(
						gomega.ContainSubstring("filesystem '" + volName + "' already exists but is incompatible volume size"),
					)
				})
			})
		})

		ginkgo.When("creating volume from snapshot", func() {
			ginkgo.It("should create volume using snapshot as a source [Block]", func() {
				snapID := validBlockVolumeID

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)

				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				req := getTypicalCreateVolumeRequest("my-vol", validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID: firstValidID,
						},
						ContentSource: contentSource,
					},
				}))
			})

			ginkgo.It("should create volume from Metro snapshot with Metro storage class [Block]", func() {
				snapID := validBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{ID: validSessionID}, nil,
				)
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(
					gopowerstore.ReplicationSession{
						ID:               validSessionID,
						ResourceType:     "volume",
						RemoteResourceID: validRemoteVolID,
						State:            gopowerstore.RsStateOk,
					}, nil,
				)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(validRemoteVolID))
			})

			ginkgo.It("should block metro snapshot restore when metro session is fractured [Block]", func() {
				snapID := validBlockVolumeID

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)

				// Override the fracture check function to simulate fractured metro session
				origFunc := checkMetroFractureForSnapshotRestoreFunc
				defer func() { checkMetroFractureForSnapshotRestoreFunc = origFunc }()
				checkMetroFractureForSnapshotRestoreFunc = func(_ context.Context, _ gopowerstore.Client, _ string) error {
					return status.Error(codes.FailedPrecondition, "Restore blocked: metro session is fractured")
				}

				req := getTypicalCreateVolumeRequest("my-vol", validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("metro session is fractured"))
				st, ok := status.FromError(err)
				gomega.Expect(ok).To(gomega.BeTrue())
				gomega.Expect(st.Code()).To(gomega.Equal(codes.FailedPrecondition))

				// Verify CreateVolumeFromSnapshot was NOT called
				clientMock.AssertNotCalled(ginkgo.GinkgoT(), "CreateVolumeFromSnapshot", mock.Anything, mock.Anything, mock.Anything)
			})

			ginkgo.It("should proceed with metro snapshot restore when metro session is not fractured [Block]", func() {
				snapID := validBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{ID: validSessionID}, nil,
				)
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(
					gopowerstore.ReplicationSession{
						ID:               validSessionID,
						ResourceType:     "volume",
						RemoteResourceID: validRemoteVolID,
						State:            gopowerstore.RsStateOk,
					}, nil,
				)

				// Override the fracture check function to simulate healthy metro session
				origFunc := checkMetroFractureForSnapshotRestoreFunc
				defer func() { checkMetroFractureForSnapshotRestoreFunc = origFunc }()
				checkMetroFractureForSnapshotRestoreFunc = func(_ context.Context, _ gopowerstore.Client, _ string) error {
					return nil // Not fractured
				}

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(validRemoteVolID))
				// Verify CreateVolumeFromSnapshot WAS called
				clientMock.AssertCalled(ginkgo.GinkgoT(), "CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID)
			})

			ginkgo.It("should rollback metro snapshot restore when replication session state is not OK [Block]", func() {
				snapID := validBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{ID: validSessionID}, nil,
				)
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(
					gopowerstore.ReplicationSession{
						ID:               validSessionID,
						ResourceType:     "volume",
						RemoteResourceID: validRemoteVolID,
						State:            gopowerstore.RsStateFractured, // Not OK
					}, nil,
				)
				clientMock.On("DeleteVolume", mock.Anything, mock.Anything, validBaseVolID).Return(
					gopowerstore.EmptyResponse(""), nil,
				)

				// Override the fracture check to allow proceeding
				origFunc := checkMetroFractureForSnapshotRestoreFunc
				defer func() { checkMetroFractureForSnapshotRestoreFunc = origFunc }()
				checkMetroFractureForSnapshotRestoreFunc = func(_ context.Context, _ gopowerstore.Client, _ string) error {
					return nil
				}

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("expected OK"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("Fractured"))
				st, ok := status.FromError(err)
				gomega.Expect(ok).To(gomega.BeTrue())
				gomega.Expect(st.Code()).To(gomega.Equal(codes.Internal))

				// Verify rollback was called
				clientMock.AssertCalled(ginkgo.GinkgoT(), "DeleteVolume", mock.Anything, mock.Anything, validBaseVolID)
			})

			ginkgo.It("should reject metro snapshot restore when CSM-DR is disabled [Block]", func() {
				snapID := validBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)

				// Override the fracture check to allow proceeding past fracture check
				origFunc := checkMetroFractureForSnapshotRestoreFunc
				defer func() { checkMetroFractureForSnapshotRestoreFunc = origFunc }()
				checkMetroFractureForSnapshotRestoreFunc = func(_ context.Context, _ gopowerstore.Client, _ string) error {
					return nil
				}

				// Disable CSM-DR
				ctrlSvc.IsCSMDREnabled = false

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				st, ok := status.FromError(err)
				gomega.Expect(ok).To(gomega.BeTrue())
				gomega.Expect(st.Code()).To(gomega.Equal(codes.InvalidArgument))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("CSM-DR"))

				// Verify CreateVolumeFromSnapshot was NOT called — early guard prevents orphan volumes
				clientMock.AssertNotCalled(ginkgo.GinkgoT(), "CreateVolumeFromSnapshot", mock.Anything, mock.Anything, mock.Anything)
			})

			ginkgo.It("should restore from pre-upgrade snapshot using SC params for metro detection [Block]", func() {
				snapID := validBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				// Snapshot has no ProtectionData (pre-upgrade snapshot)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
					// No ProtectionData.SourceID — simulates pre-upgrade snapshot
				}, nil)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{ID: validSessionID}, nil,
				)
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(
					gopowerstore.ReplicationSession{
						ID:               validSessionID,
						ResourceType:     "volume",
						RemoteResourceID: validRemoteVolID,
						State:            gopowerstore.RsStateOk,
					}, nil,
				)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(validRemoteVolID))
				// Verify ConfigureMetroVolume was called — metro detection used SC params, not snapshot metadata
				clientMock.AssertCalled(ginkgo.GinkgoT(), "ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything)
			})

			ginkgo.It("should rollback (delete volume) when ConfigureMetroVolume fails after snapshot restore [Block]", func() {
				snapID := validBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				// ConfigureMetroVolume fails with a non-idempotent error
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{}, errors.New("metro configuration failed: remote system unavailable"),
				)
				// DeleteVolume succeeds (rollback)
				clientMock.On("DeleteVolume", mock.Anything, mock.Anything, validBaseVolID).Return(
					gopowerstore.EmptyResponse(""), nil,
				)

				// Skip fracture check for this test
				origFunc := checkMetroFractureForSnapshotRestoreFunc
				defer func() { checkMetroFractureForSnapshotRestoreFunc = origFunc }()
				checkMetroFractureForSnapshotRestoreFunc = func(_ context.Context, _ gopowerstore.Client, _ string) error {
					return nil
				}

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("metro configuration failed"))
				st, ok := status.FromError(err)
				gomega.Expect(ok).To(gomega.BeTrue())
				gomega.Expect(st.Code()).To(gomega.Equal(codes.Internal))
				// Verify DeleteVolume was called for rollback
				clientMock.AssertCalled(ginkgo.GinkgoT(), "DeleteVolume", mock.Anything, mock.Anything, validBaseVolID)
			})

			ginkgo.It("should NOT rollback on ReplicationSessionAlreadyCreated [Block]", func() {
				snapID := validBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				// ConfigureMetroVolume returns ReplicationSessionAlreadyCreated (idempotent)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusBadRequest,
						},
					},
				)
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(
					gopowerstore.ReplicationSession{
						ID:               validSessionID,
						ResourceType:     "volume",
						RemoteResourceID: validRemoteVolID,
						State:            gopowerstore.RsStateOk,
					}, nil,
				)

				// Skip fracture check for this test
				origFunc := checkMetroFractureForSnapshotRestoreFunc
				defer func() { checkMetroFractureForSnapshotRestoreFunc = origFunc }()
				checkMetroFractureForSnapshotRestoreFunc = func(_ context.Context, _ gopowerstore.Client, _ string) error {
					return nil
				}

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				// Verify DeleteVolume was NOT called (no rollback for idempotent error)
				clientMock.AssertNotCalled(ginkgo.GinkgoT(), "DeleteVolume", mock.Anything, mock.Anything, mock.Anything)
			})

			ginkgo.It("should report both errors when rollback delete also fails [Block]", func() {
				snapID := validBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				// ConfigureMetroVolume fails
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{}, errors.New("metro config error"),
				)
				// DeleteVolume also fails (rollback fails)
				clientMock.On("DeleteVolume", mock.Anything, mock.Anything, validBaseVolID).Return(
					gopowerstore.EmptyResponse(""), errors.New("delete failed: volume locked"),
				)

				// Skip fracture check for this test
				origFunc := checkMetroFractureForSnapshotRestoreFunc
				defer func() { checkMetroFractureForSnapshotRestoreFunc = origFunc }()
				checkMetroFractureForSnapshotRestoreFunc = func(_ context.Context, _ gopowerstore.Client, _ string) error {
					return nil
				}

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				// Error should mention both failures
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("metro config error"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("delete failed"))
			})

			ginkgo.It("should reject metro snapshot restore when snapshot array not in metro pair [Block]", func() {
				// Snapshot is on a different array (thirdValidID) than the metro pair (firstValidID, validRemoteSystemGlobalID)
				thirdArrayID := "globalvolid3"
				snapID := filepath.Join(validBaseVolID, thirdArrayID, "scsi")
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)

				// Skip fracture check for this test
				origFractureFunc := checkMetroFractureForSnapshotRestoreFunc
				defer func() { checkMetroFractureForSnapshotRestoreFunc = origFractureFunc }()
				checkMetroFractureForSnapshotRestoreFunc = func(_ context.Context, _ gopowerstore.Client, _ string) error {
					return nil
				}

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("not part of the metro pair"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(thirdArrayID))
				st, ok := status.FromError(err)
				gomega.Expect(ok).To(gomega.BeTrue())
				gomega.Expect(st.Code()).To(gomega.Equal(codes.InvalidArgument))

				// Verify CreateVolumeFromSnapshot was NOT called
				clientMock.AssertNotCalled(ginkgo.GinkgoT(), "CreateVolumeFromSnapshot", mock.Anything, mock.Anything, mock.Anything)
			})

			ginkgo.It("should allow metro snapshot restore when snapshot array matches local array [Block]", func() {
				// Snapshot is on the local array (firstValidID) which is part of the metro pair
				snapID := validBlockVolumeID // Uses firstValidID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{ID: validSessionID}, nil,
				)
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(
					gopowerstore.ReplicationSession{
						ID:               validSessionID,
						ResourceType:     "volume",
						RemoteResourceID: validRemoteVolID,
						State:            gopowerstore.RsStateOk,
					}, nil,
				)

				// Skip fracture check for this test
				origFractureFunc := checkMetroFractureForSnapshotRestoreFunc
				defer func() { checkMetroFractureForSnapshotRestoreFunc = origFractureFunc }()
				checkMetroFractureForSnapshotRestoreFunc = func(_ context.Context, _ gopowerstore.Client, _ string) error {
					return nil
				}

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				// Verify CreateVolumeFromSnapshot WAS called
				clientMock.AssertCalled(ginkgo.GinkgoT(), "CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID)
			})

			ginkgo.It("should allow metro snapshot restore when snapshot array matches remote array [Block]", func() {
				// Snapshot is on the remote array (validRemoteSystemGlobalID) which is part of the metro pair
				snapID := filepath.Join(validBaseVolID, validRemoteSystemGlobalID, "scsi")
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{ID: validSessionID}, nil,
				)
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(
					gopowerstore.ReplicationSession{
						ID:               validSessionID,
						ResourceType:     "volume",
						RemoteResourceID: validRemoteVolID,
						State:            gopowerstore.RsStateOk,
					}, nil,
				)

				// Skip fracture check for this test
				origFractureFunc := checkMetroFractureForSnapshotRestoreFunc
				defer func() { checkMetroFractureForSnapshotRestoreFunc = origFractureFunc }()
				checkMetroFractureForSnapshotRestoreFunc = func(_ context.Context, _ gopowerstore.Client, _ string) error {
					return nil
				}

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				// Verify CreateVolumeFromSnapshot WAS called
				clientMock.AssertCalled(ginkgo.GinkgoT(), "CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID)
			})

			ginkgo.It("should create volume using snapshot as a source [NFS]", func() {
				snapID := validNfsVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{
						SnapshotId: snapID,
					},
				}}

				clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{
					ID:        validBaseVolID,
					SizeTotal: validVolSize + ReservedSize,
				}, nil)

				fsClone := &gopowerstore.FsClone{
					Name:        &volName,
					Description: nil,
				}
				addMetaData(fsClone)
				clientMock.On("CreateFsFromSnapshot", mock.Anything, fsClone, validBaseVolID).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				req := getTypicalCreateVolumeNFSRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID: secondValidID,
						},
						ContentSource:      contentSource,
						AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
					},
				}))
			})
		})

		ginkgo.When("cloning volume", func() {
			ginkgo.It("should create volume using volume as a source [Block]", func() {
				srcID := validBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)

				volClone := &gopowerstore.VolumeClone{
					Name:        &volName,
					Description: nil,
				}
				addMetaData(volClone)
				clientMock.On("CloneVolume", mock.Anything, volClone, validBaseVolID).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID: firstValidID,
						},
						ContentSource: contentSource,
					},
				}))
			})

			ginkgo.It("should create volume from Metro volume clone with Metro storage class [Block]", func() {
				srcID := validMetroBlockVolumeID // Use Metro volume ID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				// Mock GetVolume for source volume lookup in selectMetroArrayForClone
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:                        validBaseVolID,
					Size:                      validVolSize,
					MetroReplicationSessionID: validSessionID,
				}, nil)

				// Mock GetReplicationSessionByID for local array
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(
					gopowerstore.ReplicationSession{
						ID:                 validSessionID,
						Role:               "Metro_Preferred",
						DataTransferState:  "", // Empty DataTransferState, should rely on LocalResourceState
						LocalResourceID:    validBaseVolID,
						LocalResourceState: string(gopowerstore.ReplicationResourceStatePromoted),
					}, nil,
				).Once()
				// Mock GetReplicationSessionByID for remote array (secondValidID)
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(
					gopowerstore.ReplicationSession{
						ID:                 validSessionID,
						Role:               "Metro_Non_Preferred",
						DataTransferState:  "", // Empty DataTransferState, should rely on LocalResourceState
						LocalResourceID:    validRemoteVolID,
						LocalResourceState: string(gopowerstore.ReplicationResourceStatePromoted),
						RemoteSystemID:     validRemoteSystemID,
					}, nil,
				)

				// Mock CloneVolume on the selected array (firstValidID - preferred)
				volClone := &gopowerstore.VolumeClone{
					Name:        &volName,
					Description: nil,
				}
				addMetaData(volClone)
				clientMock.On("CloneVolume", mock.Anything, volClone, validBaseVolID).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				// Mock GetVolumeByName for CheckIfAlreadyExists in the fall-through Metro path
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)

				// Mock GetRemoteSystemByName for Metro configuration
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, Name: validRemoteSystemName, SerialNumber: validRemoteSystemGlobalID}, nil,
				)

				// Mock GetRemoteSystem by ID for Metro clone configuration
				clientMock.On("GetRemoteSystem", mock.Anything, validRemoteSystemID).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, Name: validRemoteSystemName, SerialNumber: validRemoteSystemGlobalID}, nil,
				)

				// Mock ConfigureMetroVolume
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{ID: validSessionID}, nil,
				)

				// Mock GetReplicationSessionByLocalResourceID
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(
					gopowerstore.ReplicationSession{
						ID:               validSessionID,
						ResourceType:     "volume",
						RemoteResourceID: validRemoteVolID,
						State:            gopowerstore.RsStateOk,
					}, nil,
				)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(validRemoteVolID))
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(validRemoteSystemGlobalID))
				// Verify remoteSystem parameter is preserved from storage class
				gomega.Expect(res.Volume.VolumeContext[ctrlSvc.WithRP(KeyReplicationRemoteSystem)]).To(gomega.Equal(validRemoteSystemName))
			})

			ginkgo.It("should create volume from Metro volume clone with remote arrayID in non-Metro storage class [Block]", func() {
				srcID := validMetroBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				// Non-Metro SC: scArr1=secondValidID matches RemoteArrayGlobalID -> one-match path (no GetRemoteSystemByName)
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).Return(gopowerstore.Volume{
					ID:                        validRemoteVolID,
					Size:                      validVolSize,
					MetroReplicationSessionID: validSessionID,
				}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(
					gopowerstore.ReplicationSession{
						ID:                 validSessionID,
						LocalResourceID:    validRemoteVolID,
						LocalResourceState: string(gopowerstore.ReplicationResourceStatePromoted),
					}, nil,
				)

				volClone := &gopowerstore.VolumeClone{
					Name:        &volName,
					Description: nil,
				}
				addMetaData(volClone)
				clientMock.On("CloneVolume", mock.Anything, volClone, validRemoteVolID).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				// GetServiceTag calls GetVolume on the newly cloned volume (validBaseVolID)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:   validBaseVolID,
					Size: validVolSize,
				}, nil)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				// Non-Metro result: arr=remoteArray(secondValidID), no Metro suffix
				gomega.Expect(res.Volume.VolumeId).To(gomega.Equal(filepath.Join(validBaseVolID, secondValidID, "scsi")))
			})

			ginkgo.It("should create volume from Metro volume clone with local arrayID in non-Metro storage class [Block]", func() {
				srcID := validMetroBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				// Non-Metro SC: scArr1=firstValidID matches LocalArrayGlobalID -> one-match local (no GetRemoteSystemByName)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:                        validBaseVolID,
					Size:                      validVolSize,
					MetroReplicationSessionID: validSessionID,
				}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(
					gopowerstore.ReplicationSession{
						ID:                 validSessionID,
						LocalResourceID:    validBaseVolID,
						LocalResourceState: string(gopowerstore.ReplicationResourceStatePromoted),
					}, nil,
				)

				volClone := &gopowerstore.VolumeClone{
					Name:        &volName,
					Description: nil,
				}
				addMetaData(volClone)
				clientMock.On("CloneVolume", mock.Anything, volClone, validBaseVolID).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				// Non-Metro result: arr=localArray(firstValidID), no Metro suffix
				gomega.Expect(res.Volume.VolumeId).To(gomega.Equal(filepath.Join(validBaseVolID, firstValidID, "scsi")))
			})

			ginkgo.It("should fail to clone Metro volume when source volume has no Metro session ID in non-Metro storage class [Block]", func() {
				srcID := validMetroBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				// Non-Metro SC: scArr1=firstValidID matches LocalArrayGlobalID; GetVolume returns empty MetroReplicationSessionID
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:                        validBaseVolID,
					Size:                      validVolSize,
					MetroReplicationSessionID: "",
				}, nil)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.Internal))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("source volume is not a metro volume"))
			})

			ginkgo.It("should fail to clone Metro volume when arrayID in StorageClass does not match either Metro array [Block]", func() {
				// Register a third array that is unrelated to the Metro source volume
				thirdArray := &array.PowerStoreArray{
					Endpoint:           "https://192.168.0.3/api/rest",
					GlobalID:           "globalvolid3",
					Client:             clientMock,
					NASCooldownTracker: array.NewNASCooldown(time.Minute, 5),
				}
				ctrlSvc.Arrays()["globalvolid3"] = thirdArray

				srcID := validMetroBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				// Non-Metro SC: scArr1="globalvolid3" doesn't match firstValidID or secondValidID -> no match
				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = "globalvolid3"

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.InvalidArgument))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("No matching arrays in the storage class"))
			})

			ginkgo.It("should create volume from Metro clone when both SC arrays match source Metro volume arrays [Block]", func() {
				srcID := validMetroBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				// GetRemoteSystemByName returns secondValidID as SerialNumber so that
				// scArr1=firstValidID matches local AND scArr2=secondValidID matches remote -> both match
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, Name: validRemoteSystemName, SerialNumber: secondValidID}, nil,
				)

				// GetVolume for source volume: both-match path calls GetVolume on localArray
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:                        validBaseVolID,
					Size:                      validVolSize,
					MetroReplicationSessionID: validSessionID,
				}, nil)

				// SelectMetroArrayForClone queries both arrays
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(
					gopowerstore.ReplicationSession{
						ID:                 validSessionID,
						Role:               "Metro_Preferred",
						LocalResourceID:    validBaseVolID,
						LocalResourceState: string(gopowerstore.ReplicationResourceStatePromoted),
						RemoteSystemID:     validRemoteSystemID,
					}, nil,
				).Once()
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(
					gopowerstore.ReplicationSession{
						ID:                 validSessionID,
						Role:               "Metro_Non_Preferred",
						LocalResourceID:    validRemoteVolID,
						LocalResourceState: string(gopowerstore.ReplicationResourceStatePromoted),
						RemoteSystemID:     validRemoteSystemID,
					}, nil,
				)

				volClone := &gopowerstore.VolumeClone{
					Name:        &volName,
					Description: nil,
				}
				addMetaData(volClone)
				clientMock.On("CloneVolume", mock.Anything, volClone, validBaseVolID).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				// Metro enablement mocks (cloneRemoteSystemID=validRemoteSystemID from preferred session)
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("GetRemoteSystem", mock.Anything, validRemoteSystemID).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, Name: validRemoteSystemName, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				clientMock.On("ConfigureMetroVolume", mock.Anything, validBaseVolID, mock.Anything).Return(
					gopowerstore.MetroSessionResponse{ID: validSessionID}, nil,
				)
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).Return(
					gopowerstore.ReplicationSession{
						ID:               validSessionID,
						ResourceType:     "volume",
						RemoteResourceID: validRemoteVolID,
						State:            gopowerstore.RsStateOk,
					}, nil,
				)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				// Metro volume ID: cloned on localArray (firstValidID) with Metro suffix from remoteSystem
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(validRemoteVolID))
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(validRemoteSystemGlobalID))
			})

			ginkgo.It("should fail to clone Metro volume when GetRemoteSystemByName returns error [Block]", func() {
				srcID := validMetroBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{}, fmt.Errorf("remote system not found"),
				)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.Internal))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't query remote system by name"))
			})

			ginkgo.It("should fail to clone Metro volume when source volume has no Metro session ID in Metro storage class one-match path [Block]", func() {
				srcID := validMetroBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				// Metro SC: scArr1=firstValidID matches LocalArrayGlobalID; scArr2=validRemoteSystemGlobalID
				// does not match RemoteArrayGlobalID (secondValidID) -> one-match path
				// GetVolume returns empty MetroReplicationSessionID
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(
					gopowerstore.RemoteSystem{ID: validRemoteSystemID, Name: validRemoteSystemName, SerialNumber: validRemoteSystemGlobalID}, nil,
				)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:                        validBaseVolID,
					Size:                      validVolSize,
					MetroReplicationSessionID: "",
				}, nil)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID
				req.Parameters[ctrlSvc.WithRP(KeyReplicationEnabled)] = "true"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationMode)] = "METRO"
				req.Parameters[ctrlSvc.WithRP(KeyReplicationRemoteSystem)] = validRemoteSystemName

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.Internal))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("source volume is not a metro volume"))
			})

			ginkgo.It("should fail to clone Metro volume when matched array is not in correct state [Block]", func() {
				srcID := validMetroBlockVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				// Non-Metro SC: scArr1=firstValidID matches local -> one-match path; Demoted -> cannot clone
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					ID:                        validBaseVolID,
					Size:                      validVolSize,
					MetroReplicationSessionID: validSessionID,
				}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(
					gopowerstore.ReplicationSession{
						ID:                 validSessionID,
						LocalResourceState: string(gopowerstore.ReplicationResourceStateDemoted),
					}, nil,
				)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = firstValidID

				_, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.Internal))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("array selected for cloning is not in correct state"))
			})

			ginkgo.It("should create volume using volume as a source [NFS]", func() {
				srcID := validNfsVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{
					ID:        validBaseVolID,
					SizeTotal: validVolSize + ReservedSize,
				}, nil)

				fsClone := &gopowerstore.FsClone{
					Name:        &volName,
					Description: nil,
				}
				addMetaData(fsClone)
				clientMock.On("CloneFS", mock.Anything, fsClone, validBaseVolID).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				req := getTypicalCreateVolumeNFSRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID: secondValidID,
						},
						ContentSource:      contentSource,
						AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
					},
				}))
			})

			// AC-005: CloneVolume topology preservation (ER-4996 D2 fix)
			ginkgo.It("should preserve custom topology segments and remove block-protocol segments when cloning NFS volume (AC-005)", func() {
				srcID := validNfsVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{
					ID:        validBaseVolID,
					SizeTotal: validVolSize + ReservedSize,
				}, nil)

				fsClone := &gopowerstore.FsClone{
					Name:        &volName,
					Description: nil,
				}
				addMetaData(fsClone)
				clientMock.On("CloneFS", mock.Anything, fsClone, validBaseVolID).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				req := getTypicalCreateVolumeNFSRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				arrIP := ctrlSvc.Arrays()[secondValidID].GetIP()
				// Override AccessibilityRequirements with mixed topology containing block-protocol + custom segments
				mixedTopology := &csi.Topology{Segments: map[string]string{
					identifiers.Name + "/" + arrIP + "-nfs":   "true",
					identifiers.Name + "/" + arrIP + "-fc":    "true",
					identifiers.Name + "/" + arrIP + "-iscsi": "true",
					"topology.kubernetes.io/zone":             "zone-a",
				}}
				req.AccessibilityRequirements = &csi.TopologyRequirement{Preferred: []*csi.Topology{mixedTopology}}

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.AccessibleTopology).To(gomega.HaveLen(1))
				segs := res.Volume.AccessibleTopology[0].Segments
				// NFS and zone label preserved
				gomega.Expect(segs).To(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-nfs"))
				gomega.Expect(segs).To(gomega.HaveKey("topology.kubernetes.io/zone"))
				// Block-protocol segments removed
				gomega.Expect(segs).NotTo(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-fc"))
				gomega.Expect(segs).NotTo(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-iscsi"))
			})

			// Clone with Requisite topology
			ginkgo.It("should preserve Requisite topology when cloning NFS volume with Requisite-only", func() {
				srcID := validNfsVolumeID
				volName := "my-vol"

				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{
						VolumeId: srcID,
					},
				}}

				clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{
					ID:        validBaseVolID,
					SizeTotal: validVolSize + ReservedSize,
				}, nil)

				fsClone := &gopowerstore.FsClone{
					Name:        &volName,
					Description: nil,
				}
				addMetaData(fsClone)
				clientMock.On("CloneFS", mock.Anything, fsClone, validBaseVolID).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				req := getTypicalCreateVolumeNFSRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.Parameters[identifiers.KeyArrayID] = secondValidID

				arrIP := ctrlSvc.Arrays()[secondValidID].GetIP()
				// Clone with Requisite-only topology
				requisiteTopology := &csi.Topology{Segments: map[string]string{
					identifiers.Name + "/" + arrIP + "-nfs": "true",
					"topology.kubernetes.io/zone":           "zone-b",
				}}
				req.AccessibilityRequirements = &csi.TopologyRequirement{
					Preferred: []*csi.Topology{},
					Requisite: []*csi.Topology{requisiteTopology},
				}

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.AccessibleTopology).To(gomega.HaveLen(1))
				segs := res.Volume.AccessibleTopology[0].Segments
				// NFS and zone label from Requisite preserved
				gomega.Expect(segs).To(gomega.HaveKey(identifiers.Name + "/" + arrIP + "-nfs"))
				gomega.Expect(segs).To(gomega.HaveKey("topology.kubernetes.io/zone"))
				gomega.Expect(segs["topology.kubernetes.io/zone"]).To(gomega.Equal("zone-b"))
			})
		})

		// ER-K8S-BR88942-001 cross-zone clone/snapshot guard (Issue 2 fix)
		// When zone-pool selection is active, clones and snapshot-restores whose source is in
		// a different zone than the scheduler-selected zone must be rejected early with a clear
		// error (ER Non-Goal 1: zone boundary is intentionally hard; ER FG-02).
		ginkgo.When("zone-aware clone/snapshot routing (ER BR88942)", func() {
			// Helper: configure ctrlSvc with two zoned arrays so that zone-pool routing
			// fires when no arrayID is set. We use the first-match fallback path
			// (ZonePoolMgr = nil) to avoid capacity-query complexity — the cross-zone
			// guard fires before any PowerStore API call regardless of pool presence.
			// firstValidID → zone "us-east-1a", secondValidID → zone "us-east-1b".
			// Returned cleanup func restores the original state.
			setupZonedService := func() func() {
				arr1 := ctrlSvc.Arrays()[firstValidID]
				arr2 := ctrlSvc.Arrays()[secondValidID]
				orig1, orig2 := arr1.Zone, arr2.Zone
				origKey := ctrlSvc.zoneTopologyKey
				origZPM := ctrlSvc.ZonePoolMgr
				arr1.Zone = "us-east-1a"
				arr2.Zone = "us-east-1b"
				ctrlSvc.zoneTopologyKey = "topology.kubernetes.io/zone"
				ctrlSvc.ZonePoolMgr = nil // use first-match fallback
				return func() {
					arr1.Zone = orig1
					arr2.Zone = orig2
					ctrlSvc.zoneTopologyKey = origKey
					ctrlSvc.ZonePoolMgr = origZPM
				}
			}

			// zoneTopologyReq returns AccessibilityRequirements advertising the given zone.
			zoneTopologyReq := func(zone string) *csi.TopologyRequirement {
				return &csi.TopologyRequirement{
					Preferred: []*csi.Topology{
						{Segments: map[string]string{"topology.kubernetes.io/zone": zone}},
					},
				}
			}

			ginkgo.It("should reject cross-zone clone when source is in different zone [Block]", func() {
				cleanup := setupZonedService()
				defer cleanup()

				// Source volume lives on firstValidID (zone "us-east-1a")
				// But the scheduler selected zone "us-east-1b" (secondValidID)
				srcID := validBaseVolID + "/" + firstValidID + "/scsi"
				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{VolumeId: srcID},
				}}

				// CheckName calls GetVolumeByName before reaching the guard
				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("not found"),
				).Maybe()

				req := getTypicalCreateVolumeRequest("cross-zone-clone", validVolSize)
				req.VolumeContentSource = contentSource
				// No arrayID — zone routing fires
				req.AccessibilityRequirements = zoneTopologyReq("us-east-1b")

				_, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.InvalidArgument))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("cross-zone clones are not supported"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("us-east-1a"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("us-east-1b"))
			})

			ginkgo.It("should reject cross-zone snapshot restore when source is in different zone [Block]", func() {
				cleanup := setupZonedService()
				defer cleanup()

				// Snapshot lives on firstValidID (zone "us-east-1a")
				// Scheduler selected zone "us-east-1b"
				snapID := validBaseVolID + "/" + firstValidID + "/scsi"
				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{SnapshotId: snapID},
				}}

				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("not found"),
				).Maybe()

				req := getTypicalCreateVolumeRequest("cross-zone-snap-restore", validVolSize)
				req.VolumeContentSource = contentSource
				req.AccessibilityRequirements = zoneTopologyReq("us-east-1b")

				_, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.InvalidArgument))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("cross-zone snapshot restores are not supported"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("us-east-1a"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("us-east-1b"))
			})

			ginkgo.It("should allow same-zone clone when source and selected zone match [Block]", func() {
				cleanup := setupZonedService()
				defer cleanup()

				// Source and selection both in "us-east-1a" (firstValidID)
				srcID := validBaseVolID + "/" + firstValidID + "/scsi"
				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{VolumeId: srcID},
				}}

				volName := "same-zone-clone"
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{}, errors.New("not found"),
				)
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				volClone := &gopowerstore.VolumeClone{Name: &volName}
				addMetaData(volClone)
				clientMock.On("CloneVolume", mock.Anything, volClone, validBaseVolID).Return(
					gopowerstore.CreateResponse{ID: validBaseVolID}, nil,
				)
				clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(
					gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil,
				)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				req.AccessibilityRequirements = zoneTopologyReq("us-east-1a")

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(firstValidID))
			})
		})

		// Q14 / reviewer Rishabh-R (review #7148892): clone routing fires even when zone config
		// is NOT active. The gate is !arrayIDSpecified && !IsMetro(), not zoneSel != nil.
		// Before this change, an unzoned multi-array deployment always cloned from DefaultArray()
		// regardless of which array the source volume lives on. Now it routes to the source array,
		// which is the only valid behaviour on PowerStore (clones are array-local).
		// This test documents and verifies that behaviour change for the non-zoned case.
		ginkgo.When("cloning from a volume on a non-default array with zone config inactive", func() {
			ginkgo.It("should route clone to source volume's array, not DefaultArray", func() {
				// Source lives on secondValidID; default array is firstValidID.
				// No zone is set on either array → isZoneConfigActive() returns false → zoneSel is nil.
				srcID := validBaseVolID + "/" + secondValidID + "/scsi"
				contentSource := &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{VolumeId: srcID},
				}}

				volName := "unzoned-clone"
				clientMock.On("GetVolumeByName", mock.Anything, volName).Return(
					gopowerstore.Volume{}, errors.New("not found"),
				)
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				volClone := &gopowerstore.VolumeClone{Name: &volName}
				addMetaData(volClone)
				clientMock.On("CloneVolume", mock.Anything, volClone, validBaseVolID).Return(
					gopowerstore.CreateResponse{ID: validBaseVolID}, nil,
				)
				clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(
					gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil,
				)

				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = contentSource
				// No arrayID, no zone topology: unzoned multi-array case.

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				// Volume ID must carry secondValidID (source array), not firstValidID (default array).
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(secondValidID),
					"clone must be routed to the source volume's array (%s), not DefaultArray (%s)",
					secondValidID, firstValidID)
			})
		})

		// Legacy (no arrayID) clone/snapshot routing: the source array is used when it is
		// configured, and the request fails with a clear error when it is not.
		ginkgo.When("routing clone and snapshot restore to the source array without an arrayID", func() {
			zoneTopologyReq := func(zone string) *csi.TopologyRequirement {
				return &csi.TopologyRequirement{
					Preferred: []*csi.Topology{
						{Segments: map[string]string{"topology.kubernetes.io/zone": zone}},
					},
				}
			}

			setupZonedService := func() func() {
				arr1 := ctrlSvc.Arrays()[firstValidID]
				arr2 := ctrlSvc.Arrays()[secondValidID]
				orig1, orig2 := arr1.Zone, arr2.Zone
				origKey := ctrlSvc.zoneTopologyKey
				origZPM := ctrlSvc.ZonePoolMgr
				arr1.Zone = "us-east-1a"
				arr2.Zone = "us-east-1b"
				ctrlSvc.zoneTopologyKey = "topology.kubernetes.io/zone"
				ctrlSvc.ZonePoolMgr = nil
				return func() {
					arr1.Zone = orig1
					arr2.Zone = orig2
					ctrlSvc.zoneTopologyKey = origKey
					ctrlSvc.ZonePoolMgr = origZPM
				}
			}

			snapshotRestoreReq := func(volName, snapID string) *csi.CreateVolumeRequest {
				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
					Snapshot: &csi.VolumeContentSource_SnapshotSource{SnapshotId: snapID},
				}}
				return req
			}

			cloneReq := func(volName, srcID string) *csi.CreateVolumeRequest {
				req := getTypicalCreateVolumeRequest(volName, validVolSize)
				req.VolumeContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{VolumeId: srcID},
				}}
				return req
			}

			mockSnapshotRestore := func() {
				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("not found"),
				).Maybe()
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil,
				)
				clientMock.On("CreateVolumeFromSnapshot", mock.Anything, mock.Anything, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			}

			ginkgo.It("should route snapshot restore to the snapshot's array with zone config inactive [Block]", func() {
				mockSnapshotRestore()

				req := snapshotRestoreReq("unzoned-snap-restore", validBaseVolID+"/"+secondValidID+"/scsi")
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(secondValidID),
					"snapshot restore must be routed to the snapshot's array, not DefaultArray")
				gomega.Expect(res.Volume.VolumeId).NotTo(gomega.ContainSubstring(firstValidID))
			})

			ginkgo.It("should allow same-zone snapshot restore when snapshot and selected zone match [Block]", func() {
				cleanup := setupZonedService()
				defer cleanup()
				mockSnapshotRestore()

				req := snapshotRestoreReq("same-zone-snap-restore", validBaseVolID+"/"+firstValidID+"/scsi")
				req.AccessibilityRequirements = zoneTopologyReq("us-east-1a")
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(firstValidID))
			})

			ginkgo.It("should route to the source array when zone config is active but the request has no zone topology [Block]", func() {
				cleanup := setupZonedService()
				defer cleanup()
				mockSnapshotRestore()

				// Source lives on secondValidID (zone b); the request carries no zone topology, so
				// it falls back to the default array (AC-008) and is then rerouted to the source.
				req := snapshotRestoreReq("no-zone-topology-snap-restore", validBaseVolID+"/"+secondValidID+"/scsi")
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.VolumeId).To(gomega.ContainSubstring(secondValidID))
			})

			ginkgo.It("should route NFS clone to the source volume's array without an arrayID [NFS]", func() {
				volName := "unzoned-nfs-clone"
				clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{
					ID:        validBaseVolID,
					SizeTotal: validVolSize + ReservedSize,
				}, nil)
				fsClone := &gopowerstore.FsClone{Name: &volName, Description: nil}
				addMetaData(fsClone)
				clientMock.On("CloneFS", mock.Anything, fsClone, validBaseVolID).
					Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)

				req := getTypicalCreateVolumeNFSRequest(volName, validVolSize)
				// The node publishes NFS labels for both arrays; the default array is checked first.
				req.AccessibilityRequirements.Preferred[0].Segments[identifiers.Name+"/"+ctrlSvc.Arrays()[firstValidID].GetIP()+"-nfs"] = "true"
				req.VolumeContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
					Volume: &csi.VolumeContentSource_VolumeSource{VolumeId: validNfsVolumeID},
				}}

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Volume.VolumeId).To(gomega.Equal(filepath.Join(validBaseVolID, secondValidID, "nfs")))
			})

			ginkgo.It("should return NotFound when the clone source's array is not configured [Block]", func() {
				req := cloneReq("unknown-array-clone", validBaseVolID+"/PSunknown/scsi")
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.NotFound))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("PSunknown"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("not configured"))
			})

			ginkgo.It("should return NotFound when the snapshot's array is not configured [Block]", func() {
				req := snapshotRestoreReq("unknown-array-snap", validBaseVolID+"/PSunknown/scsi")
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.NotFound))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("PSunknown"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("not configured"))
			})

			ginkgo.It("should return the parse error for a malformed clone source volume ID [Block]", func() {
				req := cloneReq("malformed-clone-source", validBaseVolID+"/"+firstValidID)
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.InvalidArgument))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("malformed volume id"))
			})

			ginkgo.It("should return the parse error for a malformed snapshot ID [Block]", func() {
				req := snapshotRestoreReq("malformed-snapshot-source", validBaseVolID+"/"+firstValidID)
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.InvalidArgument))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("malformed volume id"))
			})
		})

		// Zone-pool NFS provisioning: pooled selection does not read NAS configuration, so a
		// selected system without a NAS server must be rejected with a clear error.
		ginkgo.When("zone-pool selection picks a system without a NAS server for an NFS volume", func() {
			ginkgo.It("should fail with FailedPrecondition before touching the array [NFS]", func() {
				arr1 := ctrlSvc.Arrays()[firstValidID] // iSCSI array with no NasName
				orig1 := arr1.Zone
				origKey := ctrlSvc.zoneTopologyKey
				origZPM := ctrlSvc.ZonePoolMgr
				arr1.Zone = "us-east-1a"
				ctrlSvc.zoneTopologyKey = "topology.kubernetes.io/zone"
				ctrlSvc.ZonePoolMgr = nil
				defer func() {
					arr1.Zone = orig1
					ctrlSvc.zoneTopologyKey = origKey
					ctrlSvc.ZonePoolMgr = origZPM
				}()

				req := getTypicalCreateVolumeNFSRequest("zone-pool-nfs-no-nas", validVolSize)
				req.AccessibilityRequirements = &csi.TopologyRequirement{
					Preferred: []*csi.Topology{
						{Segments: map[string]string{"topology.kubernetes.io/zone": "us-east-1a"}},
					},
				}

				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.FailedPrecondition))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("no NAS server configured"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(firstValidID))
				clientMock.AssertNotCalled(ginkgo.GinkgoT(), "GetNASByName", mock.Anything, mock.Anything)
			})
		})

		ginkgo.When("there is no array IP in storage class", func() {
			ginkgo.It("should use default array", func() {
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetVolumeByName", mock.Anything, mock.Anything).Return(
					gopowerstore.Volume{}, errors.New("no vol found"),
				)
				clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateVolume", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
				clientMock.On("GetVolume", context.Background(), mock.Anything).Return(gopowerstore.Volume{ApplianceID: validApplianceID}, nil)
				clientMock.On("GetAppliance", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

				req := getTypicalCreateVolumeRequest("my-vol", validVolSize)
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolID, firstValidID, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayVolumeName:   "my-vol",
							identifiers.KeyProtocol:          "scsi",
							identifiers.KeyArrayID:           firstValidID,
							identifiers.KeyVolumeDescription: "-",
							identifiers.KeyServiceTag:        validServiceTag,
						},
					},
				}))
			})
		})

		ginkgo.When("there array IP passed to storage class is not config", func() {
			ginkgo.It("should fail", func() {
				req := getTypicalCreateVolumeRequest("my-vol", validVolSize)
				req.Parameters[identifiers.KeyArrayID] = "127.0.0.1"
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't find array with provided id"))
			})
		})

		ginkgo.When("requesting block access from nfs volume", func() {
			ginkgo.It("should fail [new key]", func() {
				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.VolumeCapabilities[0].AccessType = &csi.VolumeCapability_Block{
					Block: &csi.VolumeCapability_BlockVolume{},
				}
				req.Parameters[identifiers.KeyArrayID] = secondValidID
				req.Parameters[KeyFsType] = "nfs"

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("raw block requested from NFS Volume"))
			})

			ginkgo.It("should fail [old key]", func() {
				req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
				req.VolumeCapabilities[0].AccessType = &csi.VolumeCapability_Block{
					Block: &csi.VolumeCapability_BlockVolume{},
				}
				req.Parameters[identifiers.KeyArrayID] = secondValidID
				req.Parameters[KeyFsTypeOld] = "nfs"

				res, err := ctrlSvc.CreateVolume(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("raw block requested from NFS Volume"))
			})
		})

		ginkgo.When("volume name is empty", func() {
			ginkgo.It("should fail", func() {
				req := getTypicalCreateVolumeRequest("", validVolSize)
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("name cannot be empty"))
			})
		})

		ginkgo.When("volume size is incorrect", func() {
			ginkgo.It("should fail", func() {
				req := getTypicalCreateVolumeRequest("my-vol", validVolSize)
				req.CapacityRange.LimitBytes = -1000
				req.CapacityRange.RequiredBytes = -1000
				res, err := ctrlSvc.CreateVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(
					fmt.Sprintf("bad capacity: volume size bytes %d and limit size bytes: %d must not be negative", req.CapacityRange.RequiredBytes, req.CapacityRange.RequiredBytes),
				))
			})
		})
	})

	ginkgo.When("multi-nas is enabled for NFS", func() {
		validNAS1 := gopowerstore.NAS{
			Name:              "nasA",
			OperationalStatus: gopowerstore.Started,
			FileSystems:       make([]gopowerstore.FileSystem, 1), // 1 FS (should be chosen)
		}

		validNAS2 := gopowerstore.NAS{
			Name:              "nasB",
			OperationalStatus: gopowerstore.Started,
			FileSystems:       make([]gopowerstore.FileSystem, 2), // 2 FS, but lexicographically larger
		}

		validNAS3 := gopowerstore.NAS{
			Name:              "nasC",
			OperationalStatus: gopowerstore.Started,
			FileSystems:       make([]gopowerstore.FileSystem, 3),
		}

		invalidNAS4 := gopowerstore.NAS{
			Name:              "nasX",
			OperationalStatus: gopowerstore.Stopped, // Inactive NAS
			FileSystems:       make([]gopowerstore.FileSystem, 1),
		}

		ginkgo.It("should successfully create nfs volume with least used NAS if multiple NAS exist in storage class", func() {
			clientMock.On("GetNASServers", mock.Anything).Return([]gopowerstore.NAS{validNAS1, validNAS2, validNAS3, invalidNAS4}, nil)
			clientMock.On("GetNASByName", mock.Anything, "nasA").Return(gopowerstore.NAS{ID: validNasID}, nil)
			clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
			clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
			clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
			clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			req.Parameters[identifiers.KeyNasName] = "nasA, nasB, nasC, nasX"

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:   "my-vol",
						identifiers.KeyProtocol:          "nfs",
						identifiers.KeyArrayID:           secondValidID,
						identifiers.KeyNfsACL:            "A::OWNER@:RWX",
						identifiers.KeyNasName:           "nasA",
						identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:        validServiceTag,
						KeyCSIPVCName:                    req.Name,
						KeyCSIPVCNamespace:               validNamespaceName,
					},
					AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
				},
			}))
		})

		ginkgo.It("should successfully create nfs volume if only one NAS exist in storage class", func() {
			clientMock.On("GetNASByName", mock.Anything, "nasA").Return(gopowerstore.NAS{ID: validNasID}, nil)
			clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil)
			clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
			clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
			clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
			clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			req.Parameters[identifiers.KeyNasName] = "nasA"

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolID, secondValidID, "nfs"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayVolumeName:   "my-vol",
						identifiers.KeyProtocol:          "nfs",
						identifiers.KeyArrayID:           secondValidID,
						identifiers.KeyNfsACL:            "A::OWNER@:RWX",
						identifiers.KeyNasName:           "nasA",
						identifiers.KeyVolumeDescription: req.Name + "-" + validNamespaceName,
						identifiers.KeyServiceTag:        validServiceTag,
						KeyCSIPVCName:                    req.Name,
						KeyCSIPVCNamespace:               validNamespaceName,
					},
					AccessibleTopology: []*csi.Topology{{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}},
				},
			}))
		})

		ginkgo.It("should fail when there is no least used NAS [Invalid NAS]", func() {
			clientMock.On("GetNASServers", mock.Anything).Return([]gopowerstore.NAS{invalidNAS4}, nil)

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			req.Parameters[identifiers.KeyNasName] = "nasA, nasB, nasC, nasX"

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("no suitable NAS server found, please ensure the NAS is running"))
			gomega.Expect(res).To(gomega.BeNil())
		})

		ginkgo.It("should fail if CreateFS fails with NAS limit error & failure count should be incremented", func() {
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
			clientMock.On("GetNASServers", mock.Anything).Return([]gopowerstore.NAS{validNAS1, validNAS2, validNAS3, invalidNAS4}, nil)
			clientMock.On("GetNASByName", mock.Anything, "nasA").Return(gopowerstore.NAS{ID: validNasID}, nil)
			clientMock.On("CreateFS", mock.Anything, mock.Anything).
				Return(gopowerstore.CreateResponse{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusUnprocessableEntity,
						Message:    "New file system can not be created. The limit of 125 file systems for the NAS server 24aefac2-a796-47dc-886a-c73ff8c1a671 has been reached.",
					},
				})
			clientMock.On("GetFSByName", mock.Anything, "my-vol").Return(gopowerstore.FileSystem{}, errors.New("not nil"))
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			req.Parameters[identifiers.KeyNasName] = "nasA, nasB, nasC, nasX"

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("The limit of 125 file systems for the NAS server"))
			gomega.Expect(res).To(gomega.BeNil())
			tracker := ctrlSvc.Arrays()[secondValidID].NASCooldownTracker.(*array.NASCooldown)
			gomega.Expect(tracker.GetStatusMap()["nasA"].Failures).To(gomega.Equal(1))
		})

		ginkgo.It("should fail if CreateFS fails with some other API error & failure count should be incremented", func() {
			clientMock.On("GetNASServers", mock.Anything).Return([]gopowerstore.NAS{validNAS1, validNAS2, validNAS3, invalidNAS4}, nil)
			clientMock.On("GetNASByName", mock.Anything, "nasA").Return(gopowerstore.NAS{ID: validNasID}, nil)
			clientMock.On("CreateFS", mock.Anything, mock.Anything).
				Return(gopowerstore.CreateResponse{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusForbidden,
						Message:    "some error message",
					},
				})
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
			clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			req.Parameters[identifiers.KeyNasName] = "nasA, nasB, nasC, nasX"

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("some error message"))
			gomega.Expect(res).To(gomega.BeNil())
			tracker := ctrlSvc.Arrays()[secondValidID].NASCooldownTracker.(*array.NASCooldown)
			gomega.Expect(tracker.GetStatusMap()["nasA"].Failures).To(gomega.Equal(1))
		})

		ginkgo.It("should fail if CreateFS fails with Non-API error & failure count should be incremented", func() {
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
			clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(
				gopowerstore.FileSystem{}, errors.New("no vol found"),
			)
			clientMock.On("GetNASServers", mock.Anything).Return([]gopowerstore.NAS{validNAS1, validNAS2, validNAS3, invalidNAS4}, nil)
			clientMock.On("GetNASByName", mock.Anything, "nasA").Return(gopowerstore.NAS{ID: validNasID}, nil)
			clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{}, errors.New("some error message"))

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID

			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			req.Parameters[identifiers.KeyNasName] = "nasA, nasB, nasC, nasX"

			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("some error message"))
			gomega.Expect(res).To(gomega.BeNil())
			tracker := ctrlSvc.Arrays()[secondValidID].NASCooldownTracker.(*array.NASCooldown)
			gomega.Expect(tracker.GetStatusMap()["nasA"].Failures).To(gomega.Equal(1))
		})

		ginkgo.It("should fail when listing jobs returns error [NFS]", func() {
			volName := "my-vol"
			clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, errors.New("cannot list jobs"))
			req := getTypicalCreateVolumeNFSRequest(volName, validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID
			res, err := ctrlSvc.CreateVolume(context.Background(), req)

			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).ToNot(gomega.BeNil())
			gomega.Expect(err.Error()).To(
				gomega.ContainSubstring("Error getting jobs that are in progress"),
			)
		})

		ginkgo.It("should fail when an in progress job is found- to prevent duplicate volumes", func() {
			volName := "my-vol"
			clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID}, nil)
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{
				{
					ID:           "1",
					Action:       "create",
					Type:         "file_system",
					ResourceName: volName,
					State:        "InProgress",
				},
			}, nil)
			req := getTypicalCreateVolumeNFSRequest(volName, validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID
			res, err := ctrlSvc.CreateVolume(context.Background(), req)

			gomega.Expect(res).To(gomega.BeNil())
			gomega.Expect(err).ToNot(gomega.BeNil())
			gomega.Expect(err.Error()).To(
				gomega.ContainSubstring("Job already in progress"),
			)
		})

		ginkgo.It("should enter a cooldown if the failure threshold (5) is reached & fallback to next best nas server", func() {
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
			clientMock.On("GetNASServers", mock.Anything).Return([]gopowerstore.NAS{validNAS1, validNAS2, validNAS3, invalidNAS4}, nil)
			// 1st to 5th call: return nasA
			clientMock.On("GetNASByName", mock.Anything, "nasA").Return(gopowerstore.NAS{ID: validNasID}, nil).Times(5)
			// 6th call: return nasB
			clientMock.On("GetNASByName", mock.Anything, "nasB").Return(gopowerstore.NAS{ID: "nasB-id"}, nil).Once()
			// Return the same error 6 times
			clientMock.On("CreateFS", mock.Anything, mock.Anything).
				Return(gopowerstore.CreateResponse{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusUnprocessableEntity,
						Message:    "New file system can not be created. The limit of 125 file systems for the NAS server has been reached.",
					},
				}).Times(5)

			clientMock.On("GetFSByName", mock.Anything, "my-vol").Return(gopowerstore.FileSystem{}, errors.New("not nil"))
			clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil).Once()
			clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
			clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
			clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID
			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			req.Parameters[identifiers.KeyNasName] = "nasA, nasB, nasC, nasX"

			var err error
			var res *csi.CreateVolumeResponse

			// Trigger 6 failures
			for i := 0; i < 6; i++ {
				res, err = ctrlSvc.CreateVolume(context.Background(), req)
			}

			gomega.Expect(err).To(gomega.BeNil())
			tracker := ctrlSvc.Arrays()[secondValidID].NASCooldownTracker.(*array.NASCooldown)
			gomega.Expect(tracker.IsInCooldown("nasA")).To(gomega.BeTrue())
			gomega.Expect(res.GetVolume().GetVolumeContext()[identifiers.KeyNasName]).To(gomega.Equal("nasB"))
		})

		ginkgo.It("should be eligible for NAS selection in FS creation, after cooldown period has ended", func() {
			clientMock.On("GetNASServers", mock.Anything).
				Return([]gopowerstore.NAS{validNAS1, validNAS2, validNAS3, invalidNAS4}, nil)

			clientMock.On("GetNASByName", mock.Anything, "nasA").
				Return(gopowerstore.NAS{ID: validNasID}, nil).Once()

			clientMock.On("CreateFS", mock.Anything, mock.Anything).
				Return(gopowerstore.CreateResponse{}, errors.New("some error message")).Once()
			clientMock.On("GetInProgressJobsByFsName", context.Background(), mock.Anything).Return([]gopowerstore.Job{}, nil)
			clientMock.On("GetFSByName", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, errors.New("not found"))

			req := getTypicalCreateVolumeNFSRequest("my-vol", validVolSize)
			req.Parameters[identifiers.KeyArrayID] = secondValidID
			req.Parameters[KeyCSIPVCName] = req.Name
			req.Parameters[KeyCSIPVCNamespace] = validNamespaceName
			req.Parameters[identifiers.KeyNasName] = "nasA, nasB, nasC, nasX"

			// First attempt - fails and triggers cooldown
			res, err := ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("some error message"))
			gomega.Expect(res).To(gomega.BeNil())

			tracker := ctrlSvc.Arrays()[secondValidID].NASCooldownTracker.(*array.NASCooldown)
			gomega.Expect(tracker.GetStatusMap()["nasA"].Failures).To(gomega.Equal(1))

			// Simulate cooldown expiry
			tracker.GetStatusMap()["nasA"] = &array.NASStatus{} // reset manually or simulate time

			// Second attempt - NAS A should be eligible again
			clientMock.On("GetNASByName", mock.Anything, "nasA").Return(gopowerstore.NAS{ID: validNasID}, nil).Once()
			clientMock.On("CreateFS", mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{ID: validBaseVolID}, nil).Once()
			clientMock.On("GetFS", context.Background(), mock.Anything).Return(gopowerstore.FileSystem{NasServerID: validNasID}, nil)
			clientMock.On("GetNAS", context.Background(), mock.Anything).Return(gopowerstore.NAS{CurrentNodeID: validNodeID}, nil)
			clientMock.On("GetApplianceByName", context.Background(), mock.Anything).Return(gopowerstore.ApplianceInstance{ServiceTag: validServiceTag}, nil)

			res, err = ctrlSvc.CreateVolume(context.Background(), req)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res.GetVolume().GetVolumeContext()[identifiers.KeyNasName]).To(gomega.Equal("nasA"))
		})
	})

	ginkgo.Describe("calling DeleteVolume()", func() {
		ginkgo.When("deleting block volume", func() {
			ginkgo.It("should successfully delete block volume", func() {
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil)
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			})
		})
		ginkgo.When("deleting block volume with old volume handle naming", func() {
			ginkgo.It("should successfully delete block volume", func() {
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil)
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)
				array.IPToArray = make(map[string]string)
				array.IPToArray["192.168.0.1"] = "globalvolid1"
				req := &csi.DeleteVolumeRequest{VolumeId: "39bb1b5f-5624-490d-9ece-18f7b28a904e/192.168.0.1/scsi"}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			})
		})

		ginkgo.When("delete block volume with replication props", func() {
			ginkgo.It("should successful delete block volume and remove it from group and unassigned policy", func() {
				emptyPolicy := ""
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{{ID: validGroupID, ProtectionPolicyID: validPolicyID}}}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("RemoveMembersFromVolumeGroup",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeGroupMembers"),
					validGroupID).
					Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("ModifyVolume",
					mock.Anything,
					&gopowerstore.VolumeModify{ProtectionPolicyID: &emptyPolicy},
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil)

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}

				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			})

			ginkgo.It("should fail to delete block volume", func() {
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{{ID: validGroupID, ProtectionPolicyID: validPolicyID}}}, nil)
				clientMock.On("RemoveMembersFromVolumeGroup", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeGroupMembers"), validGroupID).
					Return(gopowerstore.EmptyResponse(""), gopowerstore.NewNotFoundError())
				clientMock.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{Name: validClusterName}, nil)

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to remove volume"))
			})

			ginkgo.It("should fail with actionable message when sync replication session is not paused", func() {
				syncNotPausedErr := gopowerstore.APIError{ErrorMsg: &api.ErrorMsg{}}
				syncNotPausedErr.StatusCode = http.StatusBadRequest
				syncNotPausedErr.Message = "The operation is restricted as sync replication session for resource " + validVolumeGroupName + " is not paused."

				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{{ID: validGroupID, Name: validVolumeGroupName, ProtectionPolicyID: validPolicyID}}}, nil)
				clientMock.On("RemoveMembersFromVolumeGroup", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeGroupMembers"), validGroupID).
					Return(gopowerstore.EmptyResponse(""), syncNotPausedErr)

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("sync replication session is not paused"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(validVolumeGroupName))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("repctl --rg <rg-name> exec -a suspend"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("kubectl get rg"))
				st, ok := status.FromError(err)
				gomega.Expect(ok).To(gomega.BeTrue())
				gomega.Expect(st.Code()).To(gomega.Equal(codes.FailedPrecondition))
			})
		})

		ginkgo.When("delete block volume in a replication target volume group", func() {
			var targetVG gopowerstore.VolumeGroup

			ginkgo.BeforeEach(func() {
				replDestErr := gopowerstore.APIError{ErrorMsg: &api.ErrorMsg{}}
				replDestErr.StatusCode = http.StatusUnprocessableEntity
				targetVG = gopowerstore.VolumeGroup{
					ID:                 validGroupID,
					Name:               "tw-uid-" + validClusterName + "-Five_Minutes",
					ProtectionPolicyID: validPolicyID,
				}
				replDestErr.Message = "Volumes cannot be removed from volume group " + targetVG.Name + " because it is a replication destination."
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{targetVG}}, nil)
				clientMock.On("RemoveMembersFromVolumeGroup", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeGroupMembers"), validGroupID).
					Return(gopowerstore.EmptyResponse(""), replDestErr)
				clientMock.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{Name: validClusterName}, nil)
				refetchedVG := targetVG
				refetchedVG.IsReplicationDestination = true
				clientMock.On("GetVolumeGroup", mock.Anything, validGroupID).Return(refetchedVG, nil)
			})

			ginkgo.It("should clean up the target volume group and delete the volume once the session is gone", func() {
				emptyPolicy := ""
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validGroupID).
					Return(gopowerstore.ReplicationSession{}, gopowerstore.NewNotFoundError())
				clientMock.On("UpdateVolumeGroupProtectionPolicy", mock.Anything, validGroupID, &gopowerstore.VolumeGroupChangePolicy{ProtectionPolicyID: ""}).
					Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("DeleteProtectionPolicy", mock.Anything, validPolicyID).Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("DeleteVolumeGroup", mock.Anything, validGroupID).Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("ModifyVolume", mock.Anything, &gopowerstore.VolumeModify{ProtectionPolicyID: &emptyPolicy}, validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("DeleteVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeDelete"), validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)

				res, err := ctrlSvc.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID})

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
				clientMock.AssertCalled(ginkgo.GinkgoT(), "DeleteVolumeGroup", mock.Anything, validGroupID)
			})

			ginkgo.It("should fail and keep the volume group while the replication session is still active", func() {
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validGroupID).
					Return(gopowerstore.ReplicationSession{ID: validSessionID, State: gopowerstore.RsStateOk, Role: string(gopowerstore.ReplicationRoleDestination)}, nil)

				res, err := ctrlSvc.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID})

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to remove volume"))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("still active"))
				clientMock.AssertNotCalled(ginkgo.GinkgoT(), "DeleteVolumeGroup", mock.Anything, mock.Anything)
				clientMock.AssertNotCalled(ginkgo.GinkgoT(), "DeleteVolume", mock.Anything, mock.Anything, mock.Anything)
			})

			ginkgo.It("should not clean up the volume group when the error is not about a replication destination", func() {
				clientMock.ExpectedCalls = nil
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{targetVG}}, nil)
				clientMock.On("RemoveMembersFromVolumeGroup", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeGroupMembers"), validGroupID).
					Return(gopowerstore.EmptyResponse(""), errors.New("some other failure"))

				res, err := ctrlSvc.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID})

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("some other failure"))
				clientMock.AssertNotCalled(ginkgo.GinkgoT(), "GetVolumeGroup", mock.Anything, mock.Anything)
				clientMock.AssertNotCalled(ginkgo.GinkgoT(), "DeleteVolumeGroup", mock.Anything, mock.Anything)
			})

			for _, tc := range []struct {
				name       string
				statusCode int
				message    string
			}{
				{"422 with an unrelated message", http.StatusUnprocessableEntity, "some unrelated API failure"},
				{"400 with the replication destination message", http.StatusBadRequest,
					"Volumes cannot be removed from volume group vg because it is a replication destination."},
			} {
				ginkgo.It("should not clean up the volume group when an APIError does not match a replication destination: "+tc.name, func() {
					apiErr := gopowerstore.APIError{ErrorMsg: &api.ErrorMsg{}}
					apiErr.StatusCode = tc.statusCode
					apiErr.Message = tc.message
					clientMock.ExpectedCalls = nil
					clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
						Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{targetVG}}, nil)
					clientMock.On("RemoveMembersFromVolumeGroup", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeGroupMembers"), validGroupID).
						Return(gopowerstore.EmptyResponse(""), apiErr)

					res, err := ctrlSvc.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID})

					gomega.Expect(res).To(gomega.BeNil())
					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to remove volume"))
					st, ok := status.FromError(err)
					gomega.Expect(ok).To(gomega.BeTrue())
					gomega.Expect(st.Code()).To(gomega.Equal(codes.Internal))
					clientMock.AssertNotCalled(ginkgo.GinkgoT(), "GetVolumeGroup", mock.Anything, mock.Anything)
					clientMock.AssertNotCalled(ginkgo.GinkgoT(), "DeleteVolumeGroup", mock.Anything, mock.Anything)
				})
			}

			ginkgo.It("should fail when the target volume group cannot be deleted", func() {
				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validGroupID).
					Return(gopowerstore.ReplicationSession{}, gopowerstore.NewNotFoundError())
				clientMock.On("UpdateVolumeGroupProtectionPolicy", mock.Anything, validGroupID, mock.Anything).Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("DeleteProtectionPolicy", mock.Anything, validPolicyID).Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("DeleteVolumeGroup", mock.Anything, validGroupID).Return(gopowerstore.EmptyResponse(""), errors.New("delete failed"))

				res, err := ctrlSvc.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID})

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to delete replication target volume group"))
				clientMock.AssertNotCalled(ginkgo.GinkgoT(), "DeleteVolume", mock.Anything, mock.Anything, mock.Anything)
			})
		})

		ginkgo.When("delete block metro volume with replication props", func() {
			ginkgo.It("should successfully delete block metro volume", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, MetroReplicationSessionID: validSessionID}, nil)
				endMetroRequest := &gopowerstore.EndMetroVolumeOptions{DeleteRemoteVolume: true}
				clientMock.On("EndMetroVolume", mock.Anything, validBaseVolID, endMetroRequest).Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("DeleteVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeDelete"), validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			})

			ginkgo.It("should fail to delete block metro volume", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, MetroReplicationSessionID: validSessionID}, nil)
				clientMock.On("EndMetroVolume", mock.Anything, validBaseVolID, mock.AnythingOfType("*gopowerstore.EndMetroVolumeOptions")).
					Return(gopowerstore.EmptyResponse(""), gopowerstore.NewNotFoundError())

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failure ending metro session on volume"))
			})
		})

		ginkgo.When("deleting nfs volume", func() {
			ginkgo.It("should successfully delete nfs volume", func() {
				clientMock.On("GetFsSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.FileSystem{}, nil)
				clientMock.On("DeleteFS",
					mock.Anything,
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{}, nil)

				req := &csi.DeleteVolumeRequest{VolumeId: validNfsVolumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			})
		})

		ginkgo.When("volume id is not specified", func() {
			ginkgo.It("should fail", func() {
				req := &csi.DeleteVolumeRequest{}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume ID is required"))
			})
		})

		ginkgo.When("array id is not found", func() {
			ginkgo.It("should fail", func() {
				req := &csi.DeleteVolumeRequest{VolumeId: invalidBlockVolumeID}
				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't find array with provided id"))
			})
		})

		ginkgo.When("there is no array ip in volume id", func() {
			ginkgo.It("should check storage using default array [no volume found]", func() {
				clientMock.On("GetVolume", context.Background(), validBaseVolID).
					Return(gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				clientMock.On("GetFS", context.Background(), validBaseVolID).
					Return(gopowerstore.FileSystem{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				req := &csi.DeleteVolumeRequest{VolumeId: validBaseVolID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			})

			ginkgo.It("should check storage using default array [unexpected api error]", func() {
				e := errors.New("api-error")
				clientMock.On("GetVolume", context.Background(), validBaseVolID).
					Return(gopowerstore.Volume{}, e)
				clientMock.On("GetFS", context.Background(), validBaseVolID).
					Return(gopowerstore.FileSystem{}, e)

				req := &csi.DeleteVolumeRequest{VolumeId: validBaseVolID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failure checking volume status"))
			})
		})

		ginkgo.When("get block API call fails", func() {
			ginkgo.It("should fail [GetSnapshotsByVolumeID]", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusGatewayTimeout},
				})
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{
						ID:   validBaseVolID,
						Name: "name",
						Size: validVolSize,
					}, nil,
				)

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failure getting snapshot"))
			})

			ginkgo.It("should fail [GetVolume]", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusGatewayTimeout},
				})

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failure getting volume"))
			})
		})

		ginkgo.When("when trying delete volume with existing snapshots", func() {
			ginkgo.It("should fail [NFS]", func() {
				clientMock.On("GetFsSnapshotsByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.FileSystem{
						{
							ID:   "0",
							Name: "name",
						},
					}, nil)

				req := &csi.DeleteVolumeRequest{VolumeId: validNfsVolumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("snapshots based on this volume still exist"))
			})
		})
		ginkgo.When("when trying delete volume with existing snapshots", func() {
			ginkgo.It("should fail [scsi]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{
						ID:   validBaseVolID,
						Name: "name",
						Size: validVolSize,
					}, nil,
				)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{{ID: "snap-id-1"}, {ID: "snap-id-2"}}, nil)
				req := &csi.DeleteVolumeRequest{VolumeId: validBaseVolID}
				res, err := ctrlSvc.DeleteVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("snapshots based on this volume still exist"))
			})
		})
		ginkgo.When("volume does not exist", func() {
			ginkgo.It("should succeed [Block]", func() {
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID}, nil)
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			})

			ginkgo.It("should succeed [NFS]", func() {
				clientMock.On("GetFsSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.FileSystem{}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{}, nil)
				clientMock.On("DeleteFS",
					mock.Anything,
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				req := &csi.DeleteVolumeRequest{VolumeId: validNfsVolumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			})
		})

		ginkgo.When("block volume still attached to host", func() {
			ginkgo.It("should fail", func() {
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID}, nil)
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusUnprocessableEntity,
						},
					})

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume with ID '" + validBaseVolID + "' is still attached to host"))
			})
		})

		ginkgo.When("can not connect to API", func() {
			ginkgo.It("should fail [Block]", func() {
				e := errors.New("can't connect")
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, e)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.Volume{}, e)

				req := &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(e.Error()))
			})

			ginkgo.It("should fail [NFS]", func() {
				e := errors.New("can't connect")
				clientMock.On("GetFsSnapshotsByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.FileSystem{}, e)

				req := &csi.DeleteVolumeRequest{VolumeId: validNfsVolumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failure getting snapshot"))
			})
		})

		ginkgo.When("volume id contains unsupported protocol", func() {
			ginkgo.It("should fail", func() {
				req := &csi.DeleteVolumeRequest{VolumeId: validBaseVolID + "/" + firstValidID + "/smb"}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't figure out protocol"))
			})
		})

		ginkgo.When("MetroFractured: deleting metro volume when remote array is down", func() {
			ginkgo.It("should succeed fail", func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validApplianceID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Fractured",
						LocalResourceState: "Promoted",
					}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, mock.Anything).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, mock.Anything).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("EndMetroVolume", mock.Anything, mock.Anything, mock.Anything).Return(gopowerstore.EmptyResponse(""), nil)

				// remote info
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", ApplianceID: validRemoteApplianceID}, errors.New("timeout"))
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validRemoteVolID).
					Return(gopowerstore.EmptyResponse(""), errors.New("timeout"))

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.DeleteVolumeRequest{VolumeId: volumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(res).To(gomega.BeNil())
			})
		})

		ginkgo.When("MetroFractured: when local array is down", func() {
			ginkgo.It("DeleteVolume should fail ", func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validApplianceID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Fractured",
						LocalResourceState: "Promoted",
					}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, mock.Anything).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, mock.Anything).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), errors.New("timeout"))
				clientMock.On("EndMetroVolume", mock.Anything, mock.Anything, mock.Anything).Return(gopowerstore.EmptyResponse(""), nil)

				// remote info
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", ApplianceID: validRemoteApplianceID}, errors.New("timeout"))

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.DeleteVolumeRequest{VolumeId: volumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(res).To(gomega.BeNil())
			})
		})

		ginkgo.When("MetroFractured: no array is down", func() {
			ginkgo.It("should succeed", func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", ApplianceID: validApplianceID, MetroReplicationSessionID: replicationSessionID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Fractured",
						LocalResourceState: "Promoted",
					}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("EndMetroVolume", mock.Anything, mock.Anything, mock.Anything).Return(gopowerstore.EmptyResponse(""), nil)

				// remote info
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", ApplianceID: validRemoteApplianceID, MetroReplicationSessionID: replicationSessionID}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validRemoteVolID).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validRemoteVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validRemoteVolID).
					Return(gopowerstore.EmptyResponse(""), nil)

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.DeleteVolumeRequest{VolumeId: volumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			})

			ginkgo.It("succeed: metro only contains promote/demote snapshots", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", ApplianceID: validApplianceID, MetroReplicationSessionID: replicationSessionID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Ok",
						LocalResourceState: "Promoted",
					}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{{ID: "snap-id-1", Name: "Metro_Promote_Backup_Snapshot." + "vol1"}}, nil)
				clientMock.On("EndMetroVolume", mock.Anything, mock.Anything, mock.Anything).Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)
				req := &csi.DeleteVolumeRequest{VolumeId: validBaseVolID}
				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			})

			ginkgo.It("failure: metro volume contains snapshot not promote/demote", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", ApplianceID: validApplianceID, MetroReplicationSessionID: replicationSessionID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Ok",
						LocalResourceState: "Promoted",
					}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{{ID: "snap-id-1", Name: "myLocalSnapshot"}}, nil)
				clientMock.On("EndMetroVolume", mock.Anything, mock.Anything, mock.Anything).Return(gopowerstore.EmptyResponse(""), nil)
				req := &csi.DeleteVolumeRequest{VolumeId: validBaseVolID}
				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("snapshots based on this volume still exist"))
			})
		})

		ginkgo.When("MetroFractured: both array down", func() {
			ginkgo.It("should fail", func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", ApplianceID: validApplianceID, MetroReplicationSessionID: replicationSessionID}, errors.New("timeout"))
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Fractured",
						LocalResourceState: "Promoted",
					}, nil)
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, errors.New("timeout"))
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, errors.New("timeout"))
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), errors.New("timeout"))
				clientMock.On("EndMetroVolume", mock.Anything, mock.Anything, mock.Anything).Return(gopowerstore.EmptyResponse(""), errors.New("timeout"))

				// remote info
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", ApplianceID: validRemoteApplianceID, MetroReplicationSessionID: replicationSessionID}, errors.New("timeout"))
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validRemoteVolID).Return([]gopowerstore.Volume{}, errors.New("timeout"))
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validRemoteVolID).Return(gopowerstore.VolumeGroups{}, errors.New("timeout"))
				clientMock.On("DeleteVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"),
					validRemoteVolID).
					Return(gopowerstore.EmptyResponse(""), errors.New("timeout"))

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.DeleteVolumeRequest{VolumeId: volumeID}

				res, err := ctrlSvc.DeleteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(res).To(gomega.BeNil())
			})
		})
	})

	ginkgo.Describe("calling CreateSnapshot()", func() {
		ginkgo.When("parameters are correct", func() {
			ginkgo.It("should successfully create new snapshot [Block]", func() {
				snapName := validSnapName
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{
						Name: "name",
						Size: validVolSize,
					}, nil,
				)

				clientMock.On("GetVolumeByName", mock.Anything, validSnapName).Return(
					gopowerstore.Volume{}, errors.New("not nil"),
				)

				clientMock.On("CreateSnapshot", mock.Anything, &gopowerstore.SnapshotCreate{
					Name:        &snapName,
					Description: nil,
				}, validBaseVolID).Return(gopowerstore.CreateResponse{ID: "new-snap-id"}, nil)

				req := &csi.CreateSnapshotRequest{
					SourceVolumeId: validBlockVolumeID,
					Name:           validSnapName,
				}

				res, err := ctrlSvc.CreateSnapshot(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Snapshot.SnapshotId).To(gomega.Equal("new-snap-id/globalvolid1/scsi"))
				gomega.Expect(res.Snapshot.SizeBytes).To(gomega.Equal(int64(validVolSize)))
				gomega.Expect(res.Snapshot.SourceVolumeId).To(gomega.Equal(validBaseVolID))
			})

			ginkgo.It("should successfully create new snapshot [NFS]", func() {
				snapName := validSnapName
				clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(
					gopowerstore.FileSystem{
						Name:      "name",
						SizeTotal: validVolSize,
					}, nil,
				)

				clientMock.On("GetFSByName", mock.Anything, validSnapName).Return(
					gopowerstore.FileSystem{}, errors.New("not nil"),
				)

				clientMock.On("CreateFsSnapshot", mock.Anything, &gopowerstore.SnapshotFSCreate{
					Name:        snapName,
					Description: "",
				}, validBaseVolID).Return(gopowerstore.CreateResponse{ID: "new-snap-id"}, nil)

				req := &csi.CreateSnapshotRequest{
					SourceVolumeId: validNfsVolumeID,
					Name:           validSnapName,
				}

				res, err := ctrlSvc.CreateSnapshot(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Snapshot.SnapshotId).To(gomega.Equal("new-snap-id/globalvolid2/nfs"))
				gomega.Expect(res.Snapshot.SizeBytes).To(gomega.Equal(int64(validVolSize - ReservedSize)))
				gomega.Expect(res.Snapshot.SourceVolumeId).To(gomega.Equal(validBaseVolID))
			})
		})

		ginkgo.When("snapshot name is empty", func() {
			ginkgo.It("should fail", func() {
				req := &csi.CreateSnapshotRequest{
					SourceVolumeId: validBlockVolumeID,
					Name:           "",
				}

				res, err := ctrlSvc.CreateSnapshot(context.Background(), req)
				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("name cannot be empty"))
			})
		})

		ginkgo.When("snapshot volume sourceVolID is empty", func() {
			ginkgo.It("should fail [sourceVolumeId is empty]", func() {
				req := &csi.CreateSnapshotRequest{
					SourceVolumeId: "",
					Name:           validSnapName,
				}

				res, err := ctrlSvc.CreateSnapshot(context.Background(), req)
				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume ID to be snapped is required"))
			})
		})

		ginkgo.When("the array ID could not found", func() {
			ginkgo.It("should return error", func() {
				req := &csi.CreateSnapshotRequest{
					SourceVolumeId: invalidBlockVolumeID,
					Name:           validSnapName,
				}

				res, err := ctrlSvc.CreateSnapshot(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find array with given ID"))
			})
		})

		ginkgo.When("snapshot name already taken", func() {
			ginkgo.It("should fail [sourceVolumeId != snap.sourceVolumeId]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{
						Name: "name",
						Size: validVolSize,
					}, nil,
				)

				clientMock.On("GetVolumeByName", mock.Anything, validSnapName).Return(
					gopowerstore.Volume{
						Name: validSnapName,
						ID:   "old-snap-id",
						Size: validVolSize,
						ProtectionData: gopowerstore.ProtectionData{
							SourceID: "some-random-id",
						},
					}, nil,
				)

				req := &csi.CreateSnapshotRequest{
					SourceVolumeId: validBlockVolumeID,
					Name:           validSnapName,
				}

				res, err := ctrlSvc.CreateSnapshot(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(fmt.Sprintf("snapshot with name '%s' exists, but SourceVolumeId %s doesn't match", "my-snap", validBaseVolID)))
			})

			ginkgo.It("should succeed [same sourceVolumeId]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{
						Name: "name",
						Size: validVolSize,
					}, nil,
				)

				clientMock.On("GetVolumeByName", mock.Anything, validSnapName).Return(
					gopowerstore.Volume{
						Name: validSnapName,
						ID:   "old-snap-id",
						Size: validVolSize,
						ProtectionData: gopowerstore.ProtectionData{
							SourceID: validBaseVolID,
						},
					}, nil,
				)

				req := &csi.CreateSnapshotRequest{
					SourceVolumeId: validBlockVolumeID,
					Name:           validSnapName,
				}

				res, err := ctrlSvc.CreateSnapshot(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Snapshot.SnapshotId).To(gomega.Equal("old-snap-id/globalvolid1/scsi"))
				gomega.Expect(res.Snapshot.SizeBytes).To(gomega.Equal(int64(validVolSize)))
				gomega.Expect(res.Snapshot.SourceVolumeId).To(gomega.Equal(validBaseVolID))
			})
		})

		ginkgo.When("there is an API error when retrieving the source", func() {
			ginkgo.It("should fail [Block]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusGatewayTimeout},
					},
				)

				req := &csi.CreateSnapshotRequest{
					SourceVolumeId: validBlockVolumeID,
					Name:           validSnapName,
				}
				_, err := ctrlSvc.CreateSnapshot(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't find source volume"))
			})

			ginkgo.It("should fail [NFS]", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(
					gopowerstore.FileSystem{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusGatewayTimeout},
					},
				)

				req := &csi.CreateSnapshotRequest{
					SourceVolumeId: validNfsVolumeID,
					Name:           validSnapName,
				}
				_, err := ctrlSvc.CreateSnapshot(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't find source volume"))
			})
		})

		ginkgo.When("there is an API error when creating snapshot", func() {
			ginkgo.It("should return that error", func() {
				snapName := validSnapName
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{
						Name: "name",
						Size: validVolSize,
					}, nil,
				)

				clientMock.On("GetVolumeByName", mock.Anything, validSnapName).Return(
					gopowerstore.Volume{}, errors.New("not nil"),
				)

				clientMock.On("CreateSnapshot", mock.Anything, &gopowerstore.SnapshotCreate{
					Name:        &snapName,
					Description: nil,
				}, validBaseVolID).Return(gopowerstore.CreateResponse{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusGatewayTimeout,
						Message:    "something went wrong",
					},
				})

				req := &csi.CreateSnapshotRequest{
					SourceVolumeId: validBlockVolumeID,
					Name:           validSnapName,
				}

				res, err := ctrlSvc.CreateSnapshot(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("something went wrong"))
			})
		})
	})

	ginkgo.Describe("calling DeleteSnapshot()", func() {
		ginkgo.When("parameters are correct", func() {
			ginkgo.It("should successfully delete snapshot [Block]", func() {
				clientMock.On("GetSnapshot", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{{ID: validGroupID, Name: validVolumeGroupName}}}, nil)
				clientMock.On("DeleteVolumeGroup", mock.Anything, validGroupID).Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("DeleteSnapshot", mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"), validBaseVolID).Return(gopowerstore.EmptyResponse(""), nil)

				req := &csi.DeleteSnapshotRequest{
					SnapshotId: validBlockVolumeID,
				}

				res, err := ctrlSvc.DeleteSnapshot(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteSnapshotResponse{}))
			})

			ginkgo.It("should successfully delete snapshot [NFS]", func() {
				clientMock.On("GetFsSnapshot", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{}, nil)

				clientMock.On("DeleteFsSnapshot", mock.Anything, validBaseVolID).Return(gopowerstore.EmptyResponse(""), nil)

				req := &csi.DeleteSnapshotRequest{
					SnapshotId: validNfsVolumeID,
				}

				res, err := ctrlSvc.DeleteSnapshot(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteSnapshotResponse{}))
			})
		})

		ginkgo.When("there is no snapshot", func() {
			ginkgo.It("should return no error [Block]", func() {
				clientMock.On("GetSnapshot", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{}, nil)
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, "").
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{}}, nil)
				clientMock.On("DeleteVolumeGroup", mock.Anything, "").Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("DeleteSnapshot", mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeDelete"), validBaseVolID).Return(gopowerstore.EmptyResponse(""), gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusNotFound,
					},
				})

				req := &csi.DeleteSnapshotRequest{
					SnapshotId: validBlockVolumeID,
				}

				res, err := ctrlSvc.DeleteSnapshot(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteSnapshotResponse{}))
			})

			ginkgo.It("should return no error [NFS]", func() {
				clientMock.On("GetFsSnapshot", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{}, nil)

				clientMock.On("DeleteFsSnapshot", mock.Anything, validBaseVolID).Return(gopowerstore.EmptyResponse(""), gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusNotFound,
					},
				})

				req := &csi.DeleteSnapshotRequest{
					SnapshotId: validNfsVolumeID,
				}

				res, err := ctrlSvc.DeleteSnapshot(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.DeleteSnapshotResponse{}))
			})
		})

		ginkgo.When("there is no such source volume", func() {
			ginkgo.It("should return no error", func() {
				clientMock.On("GetSnapshot", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusNotFound,
					},
				})
				req := &csi.DeleteSnapshotRequest{
					SnapshotId: validBlockVolumeID,
				}

				_, err := ctrlSvc.DeleteSnapshot(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("the request is not valid", func() {
			ginkgo.It("should return error", func() {
				req := &csi.DeleteSnapshotRequest{
					SnapshotId: "",
				}

				_, err := ctrlSvc.DeleteSnapshot(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("snapshot ID to be deleted is required"))
			})
		})

		ginkgo.When("the array ID could not found", func() {
			ginkgo.It("should return error", func() {
				req := &csi.DeleteSnapshotRequest{
					SnapshotId: invalidBlockVolumeID,
				}

				_, err := ctrlSvc.DeleteSnapshot(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find array with given ID"))
			})
		})
	})

	ginkgo.Describe("calling ControllerExpandVolume()", func() {
		ginkgo.When("expanding scsi volume", func() {
			ginkgo.It("should successfully expand scsi volume", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					Size: validVolSize,
				}, nil)
				clientMock.On("ModifyVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeModify"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)

				req := getTypicalControllerExpandRequest(validBlockVolumeID, validVolSize*2)

				res, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerExpandVolumeResponse{
					CapacityBytes:         validVolSize * 2,
					NodeExpansionRequired: true,
				}))
			})

			ginkgo.It("should successfully expand metro volume with PowerStore >= 5.0 (site selection still required)", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					MetroReplicationSessionID: validSessionID,
					Size:                      validVolSize,
				}, nil)
				clientMock.On("GetSoftwareMajorMinorVersion", mock.Anything).Return(float32(5.0), nil)
				// Site selection is always performed, even on 5.0+
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(gopowerstore.ReplicationSession{
					ID:                replicationSessionID,
					Role:              string(gopowerstore.ReplicationRoleMetroPreferred),
					State:             gopowerstore.RsStateOk,
					LocalResourceID:   validBaseVolID,
					DataTransferState: gopowerstore.RSDataTransferStateActiveActive,
				}, nil)
				clientMock.On("ModifyVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeModify"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)

				req := getTypicalControllerExpandRequest(validMetroBlockVolumeID, validVolSize*2)
				res, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerExpandVolumeResponse{
					CapacityBytes:         validVolSize * 2,
					NodeExpansionRequired: true,
				}))
			})

			ginkgo.It("should successfully expand metro volume with site selection (PowerStore < 5.0)", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					MetroReplicationSessionID: validSessionID,
					Size:                      validVolSize,
				}, nil)
				clientMock.On("GetSoftwareMajorMinorVersion", mock.Anything).Return(float32(4.0), nil)
				// Local array is Metro_Preferred + Active_Active
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(gopowerstore.ReplicationSession{
					ID:                replicationSessionID,
					Role:              string(gopowerstore.ReplicationRoleMetroPreferred),
					State:             gopowerstore.RsStateOk,
					LocalResourceID:   validBaseVolID,
					DataTransferState: gopowerstore.RSDataTransferStateActiveActive,
				}, nil)
				clientMock.On("ModifyVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeModify"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)

				req := getTypicalControllerExpandRequest(validMetroBlockVolumeID, validVolSize*2)
				res, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerExpandVolumeResponse{
					CapacityBytes:         validVolSize * 2,
					NodeExpansionRequired: true,
				}))
			})

			ginkgo.It("should return actual size when current size is already larger than requested size", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					Size: validVolSize * 3,
				}, nil)

				req := getTypicalControllerExpandRequest(validBlockVolumeID, validVolSize*2)
				res, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerExpandVolumeResponse{
					CapacityBytes:         validVolSize * 3,
					NodeExpansionRequired: true,
				}))
			})

			ginkgo.It("should return actual size when current size equals requested size", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					Size: validVolSize,
				}, nil)

				req := getTypicalControllerExpandRequest(validBlockVolumeID, validVolSize)
				res, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerExpandVolumeResponse{
					CapacityBytes:         validVolSize,
					NodeExpansionRequired: true,
				}))
			})

			ginkgo.It("should never return zero capacity in idempotent case", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					Size: validVolSize,
				}, nil)

				req := getTypicalControllerExpandRequest(validBlockVolumeID, validVolSize/2)
				res, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.CapacityBytes).To(gomega.BeNumerically(">", 0))
				gomega.Expect(res.CapacityBytes).To(gomega.Equal(int64(validVolSize)))
			})

			ginkgo.It("should fail to find array ID", func() {
				req := getTypicalControllerExpandRequest(invalidBlockVolumeID, validVolSize*2)
				_, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to find array with ID"))
			})

			ginkgo.It("should fail to get volume info", func() {
				e := errors.New("some-api-error")
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{}, e)

				req := getTypicalControllerExpandRequest(validBlockVolumeID, validVolSize*2)
				_, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("detected SCSI protocol but wasn't able to fetch the volume info"))
			})

			ginkgo.It("should fail to modify volume", func() {
				e := errors.New("some-api-error")
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					Size: validVolSize,
				}, nil)
				clientMock.On("ModifyVolume",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.VolumeModify"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), e)

				req := getTypicalControllerExpandRequest(validBlockVolumeID, validVolSize*2)
				_, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to modify volume size"))
			})

			ginkgo.It("should fail to identify metro volume", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					Size: validVolSize,
				}, nil)

				req := getTypicalControllerExpandRequest(validMetroBlockVolumeID, validVolSize*2)
				_, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("metro replication session ID is empty for metro volume"))
			})

			ginkgo.It("should fail metro expand when site selection fails (both arrays unreachable)", func() {
				e := errors.New("some-api-error")
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					MetroReplicationSessionID: validSessionID,
					Size:                      validVolSize,
				}, nil)
				clientMock.On("GetSoftwareMajorMinorVersion", mock.Anything).Return(float32(4.0), nil)
				// Both arrays return error for GetReplicationSessionByID
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(gopowerstore.ReplicationSession{}, e)

				req := getTypicalControllerExpandRequest(validMetroBlockVolumeID, validVolSize*2)
				_, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("are unavailable"))
			})

			ginkgo.It("should fail metro expand when neither preferred site is online", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{
					MetroReplicationSessionID: validSessionID,
					Size:                      validVolSize,
				}, nil)
				clientMock.On("GetSoftwareMajorMinorVersion", mock.Anything).Return(float32(4.0), nil)
				// Both arrays reachable but neither is Metro_Preferred + online
				clientMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(gopowerstore.ReplicationSession{
					ID:                 validSessionID,
					Role:               string(gopowerstore.ReplicationRoleMetroPreferred),
					State:              gopowerstore.RsStateFractured,
					LocalResourceState: string(gopowerstore.ReplicationResourceStateDemoted),
				}, nil)

				req := getTypicalControllerExpandRequest(validMetroBlockVolumeID, validVolSize*2)
				_, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to find Metro_Preferred site online"))
			})
		})

		ginkgo.When("expanding nfs volume", func() {
			ginkgo.It("should successfully expand nfs volume", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{
					SizeTotal: validVolSize,
				}, nil)
				clientMock.On("ModifyFS",
					mock.Anything,
					mock.AnythingOfType("*gopowerstore.FSModify"),
					validBaseVolID).
					Return(gopowerstore.EmptyResponse(""), nil)

				req := getTypicalControllerExpandRequest(validNfsVolumeID, validVolSize*2)

				res, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerExpandVolumeResponse{
					CapacityBytes:         validVolSize * 2,
					NodeExpansionRequired: false,
				}))
			})

			ginkgo.When("not able to modify filesystem", func() {
				ginkgo.It("should fail", func() {
					e := errors.New("some-api-error")
					clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{
						SizeTotal: validVolSize,
					}, nil)
					clientMock.On("ModifyFS",
						mock.Anything,
						mock.AnythingOfType("*gopowerstore.FSModify"),
						validBaseVolID).
						Return(gopowerstore.EmptyResponse(""), e)

					req := getTypicalControllerExpandRequest(validNfsVolumeID, validVolSize*2)

					_, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)

					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(err.Error()).To(gomega.ContainSubstring(e.Error()))
				})
			})
		})

		ginkgo.When("volume id is incorrect", func() {
			ginkgo.It("should fail", func() {
				e := errors.New("api-error")
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{}, e)
				clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{}, e)

				req := getTypicalControllerExpandRequest(validBaseVolID, validVolSize*2)

				_, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to parse the volume id"))
			})
		})

		ginkgo.When("requested size exceeds limit", func() {
			ginkgo.It("should fail", func() {
				req := getTypicalControllerExpandRequest(validBlockVolumeID, MaxVolumeSizeBytes+1)

				_, err := ctrlSvc.ControllerExpandVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume exceeds allowed limit"))
			})
		})
	})

	ginkgo.Describe("calling ControllerPublishVolume()", func() {
		fsName := "testFS"
		nfsID := "1ae5edac1-a796-886a-47dc-c72a3j8clw031"
		nasID := "some-nas-id"
		interfaceID := "215as1223-d124-ss1h-njh4-c72a3j8clw031"

		ginkgo.When("parameters are correct", func() {
			ginkgo.It("should succeed [Block]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9"}, nil)

				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)

				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()

				clientMock.On("AttachVolumeToHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), nil)

				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID, LogicalUnitNumber: 1}}, nil).Once()

				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
					}, nil)
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
					}, nil)
				clientMock.On("GetFCPorts", mock.Anything).
					Return([]gopowerstore.FcPort{
						{
							IsLinkUp: true,
							Wwn:      "58:cc:f0:93:48:a0:03:a3",
							WwnNVMe:  "58ccf091492b0c22",
							WwnNode:  "58ccf090c9200c22",
						},
					}, nil)

				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName, NVMeNQN: "nqn"}, nil)

				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"DEVICE_WWN":  "68ccf098003ceb5e4577a20be6d11bf9",
						"LUN_ADDRESS": "1",
					},
				}))
			})

			ginkgo.It("should succeed [NFS]", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{
						ID:          validBaseVolID,
						Name:        fsName,
						NasServerID: nasID,
					}, nil)

				apiError := gopowerstore.NewAPIError()
				apiError.StatusCode = http.StatusNotFound

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, mock.Anything).
					Return(gopowerstore.NFSExport{}, *apiError).Once()

				nfsExportCreate := &gopowerstore.NFSExportCreate{
					Name:         fsName,
					FileSystemID: validBaseVolID,
					Path:         "/" + fsName,
				}
				clientMock.On("CreateNFSExport", mock.Anything, nfsExportCreate).
					Return(gopowerstore.CreateResponse{ID: nfsID}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, mock.Anything).
					Return(gopowerstore.NFSExport{ID: nfsID}, nil).Once()

				clientMock.On("ModifyNFSExport", mock.Anything, &gopowerstore.NFSExportModify{
					AddRWRootHosts: []string{"127.0.0.1"},
				}, nfsID).Return(gopowerstore.CreateResponse{}, nil)

				clientMock.On("GetNAS", mock.Anything, nasID).
					Return(gopowerstore.NAS{
						Name:                            validNasName,
						CurrentPreferredIPv4InterfaceID: interfaceID,
					}, nil)

				clientMock.On("GetFileInterface", mock.Anything, interfaceID).
					Return(gopowerstore.FileInterface{IPAddress: secondValidID}, nil)

				req := getTypicalControllerPublishVolumeRequest("multiple-writer", validNodeID, validNfsVolumeID)
				req.VolumeCapability = getVolumeCapabilityNFS()
				req.VolumeContext = map[string]string{KeyFsType: "nfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"nasName":       validNasName,
						"NfsExportPath": secondValidID + ":/",
						"ExportID":      nfsID,
						"allowRoot":     "",
						"HostIP":        "127.0.0.1",
						"nfsAcls":       "",
					},
				}))
			})
			ginkgo.It("should succeed [NFS] with externalAccess", func() {
				// setting externalAccess environment variable
				err := csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "10.0.0.0/24")
				gomega.Expect(err).To(gomega.BeNil())
				_ = ctrlSvc.Init()

				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{
						ID:          validBaseVolID,
						Name:        fsName,
						NasServerID: nasID,
					}, nil)

				apiError := gopowerstore.NewAPIError()
				apiError.StatusCode = http.StatusNotFound

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, mock.Anything).
					Return(gopowerstore.NFSExport{}, *apiError).Once()

				nfsExportCreate := &gopowerstore.NFSExportCreate{
					Name:         fsName,
					FileSystemID: validBaseVolID,
					Path:         "/" + fsName,
				}
				clientMock.On("CreateNFSExport", mock.Anything, nfsExportCreate).
					Return(gopowerstore.CreateResponse{ID: nfsID}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, mock.Anything).
					Return(gopowerstore.NFSExport{ID: nfsID}, nil).Once()

				clientMock.On("ModifyNFSExport", mock.Anything, &gopowerstore.NFSExportModify{
					AddRWRootHosts: []string{
						"127.0.0.1",
						"10.0.0.0/255.255.255.0",
					},
				}, nfsID).Return(gopowerstore.CreateResponse{}, nil)

				clientMock.On("GetNAS", mock.Anything, nasID).
					Return(gopowerstore.NAS{
						Name:                            validNasName,
						CurrentPreferredIPv4InterfaceID: interfaceID,
					}, nil)

				clientMock.On("GetFileInterface", mock.Anything, interfaceID).
					Return(gopowerstore.FileInterface{IPAddress: secondValidID}, nil)

				req := getTypicalControllerPublishVolumeRequest("multiple-writer", validNodeID, validNfsVolumeID)
				req.VolumeCapability = getVolumeCapabilityNFS()
				req.VolumeContext = map[string]string{KeyFsType: "nfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						identifiers.KeyNasName:       validNasName,
						identifiers.KeyNfsExportPath: secondValidID + ":/",
						identifiers.KeyExportID:      nfsID,
						identifiers.KeyAllowRoot:     "",
						identifiers.KeyHostIP:        "127.0.0.1",
						identifiers.KeyNfsACL:        "",
						identifiers.KeyNatIP:         "10.0.0.0/255.255.255.0",
					},
				}))
				// Removing externalAccess environment variable after our tests are completed
				err = csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "")
				gomega.Expect(err).To(gomega.BeNil())
				_ = ctrlSvc.Init()
			})

			ginkgo.It("should succeed [NFS] with externalAccess and exclusiveAccess enabled", func() {
				// setting externalAccess and exclusiveAccess environment variable
				err := csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "10.0.0.0/24")
				gomega.Expect(err).To(gomega.BeNil())
				err = csictx.Setenv(context.Background(), identifiers.EnvExclusiveAccess, "true")
				gomega.Expect(err).To(gomega.BeNil())
				_ = ctrlSvc.Init()

				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{
						ID:          validBaseVolID,
						Name:        fsName,
						NasServerID: nasID,
					}, nil)

				apiError := gopowerstore.NewAPIError()
				apiError.StatusCode = http.StatusNotFound

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, mock.Anything).
					Return(gopowerstore.NFSExport{}, *apiError).Once()

				nfsExportCreate := &gopowerstore.NFSExportCreate{
					Name:         fsName,
					FileSystemID: validBaseVolID,
					Path:         "/" + fsName,
				}
				clientMock.On("CreateNFSExport", mock.Anything, nfsExportCreate).
					Return(gopowerstore.CreateResponse{ID: nfsID}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, mock.Anything).
					Return(gopowerstore.NFSExport{ID: nfsID}, nil).Once()

				clientMock.On("ModifyNFSExport", mock.Anything, &gopowerstore.NFSExportModify{
					AddRWRootHosts: []string{
						"10.0.0.0/255.255.255.0",
					},
				}, nfsID).Return(gopowerstore.CreateResponse{}, nil)

				clientMock.On("GetNAS", mock.Anything, nasID).
					Return(gopowerstore.NAS{
						Name:                            validNasName,
						CurrentPreferredIPv4InterfaceID: interfaceID,
					}, nil)

				clientMock.On("GetFileInterface", mock.Anything, interfaceID).
					Return(gopowerstore.FileInterface{IPAddress: secondValidID}, nil)

				req := getTypicalControllerPublishVolumeRequest("multiple-writer", validNodeID, validNfsVolumeID)
				req.VolumeCapability = getVolumeCapabilityNFS()
				req.VolumeContext = map[string]string{KeyFsType: "nfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						identifiers.KeyNasName:       validNasName,
						identifiers.KeyNfsExportPath: secondValidID + ":/",
						identifiers.KeyExportID:      nfsID,
						identifiers.KeyAllowRoot:     "",
						identifiers.KeyNfsACL:        "",
						identifiers.KeyNatIP:         "10.0.0.0/255.255.255.0",
					},
				}))
				// Removing externalAccess and exclusiveAccess environment variable after our tests are completed
				err = csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "")
				gomega.Expect(err).To(gomega.BeNil())
				err = csictx.Setenv(context.Background(), identifiers.EnvExclusiveAccess, "")
				gomega.Expect(err).To(gomega.BeNil())
				_ = ctrlSvc.Init()
			})
		})

		ginkgo.When("host name does not contain ip", func() {
			ginkgo.It("should truncate ip from kubeID and succeed [Block]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9"}, nil)

				ginkgo.By("truncating ip", func() {
					clientMock.On("GetHostByName", mock.Anything, validNodeID).
						Return(gopowerstore.Host{}, gopowerstore.APIError{
							ErrorMsg: &api.ErrorMsg{
								StatusCode: http.StatusNotFound,
							},
						}).Once()

					clientMock.On("GetHostByName", mock.Anything, validHostName).
						Return(gopowerstore.Host{ID: validHostID}, nil).Once()
				})

				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()

				clientMock.On("AttachVolumeToHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), nil)

				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID, LogicalUnitNumber: 1}}, nil).Once()

				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
					}, nil)
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
					}, nil)
				clientMock.On("GetFCPorts", mock.Anything).
					Return([]gopowerstore.FcPort{
						{
							Wwn: "58:cc:f0:93:48:a0:03:a3",
						},
					}, nil)

				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName}, nil)

				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"DEVICE_WWN":  "68ccf098003ceb5e4577a20be6d11bf9",
						"LUN_ADDRESS": "1",
					},
				}))
			})
		})

		ginkgo.When("using nfs nat feature", func() {
			ginkgo.It("should succeed", func() {
				externalAccess := "10.0.0.1"
				_ = csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, externalAccess)
				_ = ctrlSvc.Init()

				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{
						ID:          validBaseVolID,
						Name:        fsName,
						NasServerID: nasID,
					}, nil)

				apiError := gopowerstore.NewAPIError()
				apiError.StatusCode = http.StatusNotFound

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, mock.Anything).
					Return(gopowerstore.NFSExport{}, *apiError).Once()

				nfsExportCreate := &gopowerstore.NFSExportCreate{
					Name:         fsName,
					FileSystemID: validBaseVolID,
					Path:         "/" + fsName,
				}
				clientMock.On("CreateNFSExport", mock.Anything, nfsExportCreate).
					Return(gopowerstore.CreateResponse{ID: nfsID}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, mock.Anything).
					Return(gopowerstore.NFSExport{ID: nfsID}, nil).Once()

				clientMock.On("ModifyNFSExport", mock.Anything, &gopowerstore.NFSExportModify{
					AddRWRootHosts: []string{"127.0.0.1", externalAccess},
				}, nfsID).Return(gopowerstore.CreateResponse{}, nil)

				clientMock.On("GetNAS", mock.Anything, nasID).
					Return(gopowerstore.NAS{
						Name:                            validNasName,
						CurrentPreferredIPv4InterfaceID: interfaceID,
					}, nil)

				clientMock.On("GetFileInterface", mock.Anything, interfaceID).
					Return(gopowerstore.FileInterface{IPAddress: secondValidID}, nil)

				req := getTypicalControllerPublishVolumeRequest("multi-writer", validNodeID, validNfsVolumeID)
				req.VolumeCapability = getVolumeCapabilityNFS()
				req.VolumeContext = map[string]string{KeyFsType: "nfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"nasName":       validNasName,
						"NfsExportPath": secondValidID + ":/",
						"ExportID":      nfsID,
						"allowRoot":     "",
						"HostIP":        "127.0.0.1",
						"NatIP":         "10.0.0.1",
						"nfsAcls":       "",
					},
				}))
			})
		})

		ginkgo.When("volume is already attached to some host", func() {
			ginkgo.When("mapping has same hostID", func() {
				ginkgo.It("should succeed", func() {
					clientMock.On("GetVolume", mock.Anything, validBaseVolID).
						Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9"}, nil)

					clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)

					clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
						Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID, LogicalUnitNumber: 1}}, nil).Once()

					clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
						Return([]gopowerstore.IPPoolAddress{
							{
								Address: "192.168.1.1",
								IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							},
						}, nil)
					clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
						Return([]gopowerstore.IPPoolAddress{
							{
								Address: "192.168.1.1",
								IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							},
						}, nil)
					clientMock.On("GetFCPorts", mock.Anything).
						Return([]gopowerstore.FcPort{
							{
								Wwn: "58:cc:f0:93:48:a0:03:a3",
							},
						}, nil)

					clientMock.On("GetCluster", mock.Anything).
						Return(gopowerstore.Cluster{Name: validClusterName}, nil)

					req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)
					req.VolumeContext = map[string]string{KeyFsType: "xfs"}

					res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
						PublishContext: map[string]string{
							"DEVICE_WWN":  "68ccf098003ceb5e4577a20be6d11bf9",
							"LUN_ADDRESS": "1",
						},
					}))
				})
			})

			ginkgo.When("mapping hostID is different", func() {
				prevNodeID := "prev-id"
				ginkgo.It("should fail [single-writer]", func() {
					clientMock.On("GetVolume", mock.Anything, validBaseVolID).
						Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9"}, nil)

					clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)

					clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
						Return([]gopowerstore.HostVolumeMapping{{HostID: prevNodeID, LogicalUnitNumber: 1}}, nil).Once()

					clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
						Return([]gopowerstore.IPPoolAddress{
							{
								Address: "192.168.1.1",
								IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							},
						}, nil)
					clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
						Return([]gopowerstore.IPPoolAddress{
							{
								Address: "192.168.1.1",
								IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							},
						}, nil)
					clientMock.On("GetFCPorts", mock.Anything).
						Return([]gopowerstore.FcPort{
							{
								Wwn: "58:cc:f0:93:48:a0:03:a3",
							},
						}, nil)

					clientMock.On("GetCluster", mock.Anything).
						Return(gopowerstore.Cluster{Name: validClusterName}, nil)

					req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)
					req.VolumeContext = map[string]string{KeyFsType: "xfs"}

					res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

					gomega.Expect(res).To(gomega.BeNil())
					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(err.Error()).To(gomega.ContainSubstring(
						fmt.Sprintf("volume already present in a different lun mapping on node '%s", prevNodeID),
					))
				})

				ginkgo.It("should succeed [multi-writer]", func() {
					clientMock.On("GetVolume", mock.Anything, validBaseVolID).
						Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9"}, nil)

					clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)

					clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
						Return([]gopowerstore.HostVolumeMapping{{HostID: prevNodeID, LogicalUnitNumber: 1}}, nil).Once()

					clientMock.On("AttachVolumeToHost", mock.Anything, validHostID, mock.Anything).
						Return(gopowerstore.EmptyResponse(""), nil)

					clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
						Return([]gopowerstore.HostVolumeMapping{
							{HostID: prevNodeID, LogicalUnitNumber: 1},
							{HostID: validHostID, LogicalUnitNumber: 2},
						}, nil).Once()

					clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
						Return([]gopowerstore.IPPoolAddress{
							{
								Address: "192.168.1.1",
								IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							},
						}, nil)
					clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
						Return([]gopowerstore.IPPoolAddress{
							{
								Address: "192.168.1.1",
								IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							},
						}, nil)
					clientMock.On("GetFCPorts", mock.Anything).
						Return([]gopowerstore.FcPort{
							{
								Wwn: "58:cc:f0:93:48:a0:03:a3",
							},
						}, nil)

					clientMock.On("GetCluster", mock.Anything).
						Return(gopowerstore.Cluster{Name: validClusterName}, nil)

					req := getTypicalControllerPublishVolumeRequest("multiple-writer", validNodeID, validBlockVolumeID)
					req.VolumeContext = map[string]string{KeyFsType: "xfs"}

					res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
						PublishContext: map[string]string{
							"DEVICE_WWN":  "68ccf098003ceb5e4577a20be6d11bf9",
							"LUN_ADDRESS": "2",
						},
					}))
				})
			})
		})

		ginkgo.When("publishing metro volume", func() {
			ginkgo.It("should succeed [Block]", func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", ApplianceID: validApplianceID}, nil)
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientMock.On("AttachVolumeToHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), nil).Times(2)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID, LogicalUnitNumber: 1}}, nil).Once()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.1",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							ApplianceID: validApplianceID,
						},
					}, nil).Once()
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.1",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							ApplianceID: validApplianceID,
						},
					}, nil).Times(2)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName, NVMeNQN: "nqn"}, nil).Times(2)
				clientMock.On("GetFCPorts", mock.Anything).
					Return([]gopowerstore.FcPort{
						{
							IsLinkUp:    true,
							Wwn:         "58:cc:f0:93:48:a0:03:a3",
							WwnNVMe:     "58ccf091492b0c22",
							WwnNode:     "58ccf090c9200c22",
							ApplianceID: validApplianceID,
						},
					}, nil).Times(2)

				// remote info
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", ApplianceID: validRemoteApplianceID}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validRemoteVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validRemoteVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID, LogicalUnitNumber: 1}}, nil).Once()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.2",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn.2015-10.com.dell:dellemc-powerstore-apm00223"},
							ApplianceID: validRemoteApplianceID,
						},
					}, nil).Once()
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.2",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn.2015-10.com.dell:dellemc-powerstore-apm00223"},
							ApplianceID: validRemoteApplianceID,
						},
					}, nil).Times(2)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName, NVMeNQN: "nqn.1988-11.com.dell:powerstore:00:303030303030ABCDEFGH"}, nil).Times(2)
				clientMock.On("GetFCPorts", mock.Anything).
					Return([]gopowerstore.FcPort{
						{
							IsLinkUp:    true,
							Wwn:         "58:cc:f0:93:48:a0:03:33",
							WwnNVMe:     "58ccf091492b0c33",
							WwnNode:     "58ccf090c9200c33",
							ApplianceID: validRemoteApplianceID,
						},
					}, nil).Times(2)

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"DEVICE_WWN":         "68ccf098003ceb5e4577a20be6d11bf9",
						"LUN_ADDRESS":        "1",
						"REMOTE_DEVICE_WWN":  "68ccf098003ceb5e4577a20be6d11bf9",
						"REMOTE_LUN_ADDRESS": "1",
					},
				}))
			})

			ginkgo.It("should fail", func() {
				ip := "127.0.0.1" // we don't have array with this IP
				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, ip)
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}
				req.VolumeCapability = nil

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find remote array with ID"))
			})
		})

		ginkgo.When("When attach fails for a non-metro volume ", func() {
			ginkgo.It("should fail", func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", ApplianceID: validApplianceID}, nil)
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientMock.On("AttachVolumeToHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), errors.New("some error")).Times(2)

				volumeID := fmt.Sprintf("%s/%s/%s", validBaseVolID, firstValidID, "scsi")
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(res).To(gomega.BeNil())
			})
		})

		ginkgo.When("MetroFractured: publishing metro volume when one array is down", func() {
			ginkgo.It("should succeed [Block] when remote array is down and local was promoted", func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validApplianceID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Fractured",
						LocalResourceState: "Promoted",
					}, nil)
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientMock.On("AttachVolumeToHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), nil).Times(2)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID, LogicalUnitNumber: 1}}, nil).Once()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.1",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							ApplianceID: validApplianceID,
						},
					}, nil).Once()
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.1",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							ApplianceID: validApplianceID,
						},
					}, nil).Times(2)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName, NVMeNQN: "nqn"}, nil).Times(2)
				clientMock.On("GetFCPorts", mock.Anything).
					Return([]gopowerstore.FcPort{
						{
							IsLinkUp:    true,
							Wwn:         "58:cc:f0:93:48:a0:03:a3",
							WwnNVMe:     "58ccf091492b0c22",
							WwnNode:     "58ccf090c9200c22",
							ApplianceID: validApplianceID,
						},
					}, nil).Times(2)

				// remote info
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", ApplianceID: validRemoteApplianceID}, errors.New("timeout"))

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"DEVICE_WWN":  "68ccf098003ceb5e4577a20be6d11bf9",
						"LUN_ADDRESS": "1",
					},
				}))
			})
		})

		ginkgo.When("MetroFractured: when local volume was promoted, but local publish failed", func() {
			ginkgo.It("publishVolume should fail ", func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validApplianceID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Fractured",
						LocalResourceState: "Promoted",
					}, nil)
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientMock.On("AttachVolumeToHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), errors.New("some error")).Times(2)

				// remote info
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{}, errors.New("timeout"))

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(res).To(gomega.BeNil())
			})
		})

		ginkgo.When("MetroFractured:  remote volume was promoted and local array was down", func() {
			ginkgo.It("should succeed", func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validApplianceID}, errors.New("timeout"))

				// remote info
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validRemoteApplianceID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Fractured",
						LocalResourceState: "Promoted",
					}, nil)
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validRemoteVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientMock.On("AttachVolumeToHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validRemoteVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID, LogicalUnitNumber: 1}}, nil).Once()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.2",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn.2015-10.com.dell:dellemc-powerstore-apm00223"},
							ApplianceID: validRemoteApplianceID,
						},
					}, nil).Once()
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.2",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn.2015-10.com.dell:dellemc-powerstore-apm00223"},
							ApplianceID: validRemoteApplianceID,
						},
					}, nil).Times(2)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName, NVMeNQN: "nqn.1988-11.com.dell:powerstore:00:303030303030ABCDEFGH"}, nil).Times(2)
				clientMock.On("GetFCPorts", mock.Anything).
					Return([]gopowerstore.FcPort{
						{
							IsLinkUp:    true,
							Wwn:         "58:cc:f0:93:48:a0:03:33",
							WwnNVMe:     "58ccf091492b0c33",
							WwnNode:     "58ccf090c9200c33",
							ApplianceID: validRemoteApplianceID,
						},
					}, nil).Times(2)

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"REMOTE_DEVICE_WWN":  "68ccf098003ceb5e4577a20be6d11bf9",
						"REMOTE_LUN_ADDRESS": "1",
					},
				}))
			})
		})

		ginkgo.When("MetroFractured: when remote volume was promoted, but remote publish failed", func() {
			ginkgo.It("publishVolume should fail ", func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validApplianceID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Fractured",
						LocalResourceState: "Demoted",
					}, nil)
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil)
				clientMock.On("AttachVolumeToHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), errors.New("some error")).Times(2)

				// remote info
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validRemoteApplianceID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Fractured",
						LocalResourceState: "Promoted",
					}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validRemoteVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil)

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				res, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(res).To(gomega.BeNil())
			})
		})

		ginkgo.When("publishing metro volume with locator", func() {
			ginkgo.BeforeEach(func() {
				// local info
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", ApplianceID: validApplianceID}, nil)
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientMock.On("AttachVolumeToHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), nil).Times(2)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID, LogicalUnitNumber: 1}}, nil).Once()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.1",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							ApplianceID: validApplianceID,
						},
					}, nil).Once()
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.1",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn"},
							ApplianceID: validApplianceID,
						},
					}, nil).Times(2)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName, NVMeNQN: "nqn"}, nil).Times(2)
				clientMock.On("GetFCPorts", mock.Anything).
					Return([]gopowerstore.FcPort{
						{
							IsLinkUp:    true,
							Wwn:         "58:cc:f0:93:48:a0:03:a3",
							WwnNVMe:     "58ccf091492b0c22",
							WwnNode:     "58ccf090c9200c22",
							ApplianceID: validApplianceID,
						},
					}, nil).Times(2)

				// remote info
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", ApplianceID: validRemoteApplianceID}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validRemoteVolID).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validRemoteVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID, LogicalUnitNumber: 1}}, nil).Once()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.2",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn.2015-10.com.dell:dellemc-powerstore-apm00223"},
							ApplianceID: validRemoteApplianceID,
						},
					}, nil).Once()
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address:     "192.168.1.2",
							IPPort:      gopowerstore.IPPortInstance{TargetIqn: "iqn.2015-10.com.dell:dellemc-powerstore-apm00223"},
							ApplianceID: validRemoteApplianceID,
						},
					}, nil).Times(2)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName, NVMeNQN: "nqn.1988-11.com.dell:powerstore:00:303030303030ABCDEFGH"}, nil).Times(2)
				clientMock.On("GetFCPorts", mock.Anything).
					Return([]gopowerstore.FcPort{
						{
							IsLinkUp:    true,
							Wwn:         "58:cc:f0:93:48:a0:03:33",
							WwnNVMe:     "58ccf091492b0c33",
							WwnNode:     "58ccf090c9200c33",
							ApplianceID: validRemoteApplianceID,
						},
					}, nil).Times(2)

				metroArr := &array.PowerStoreArray{
					HostConnectivity: &array.HostConnectivity{
						Local: k8score.NodeSelector{
							NodeSelectorTerms: []k8score.NodeSelectorTerm{
								{
									MatchExpressions: []k8score.NodeSelectorRequirement{
										{
											Key:      "topology.kubernetes.io/zone",
											Operator: k8score.NodeSelectorOpIn,
											Values:   []string{"nonu1"},
										},
									},
								},
							},
						},

						Metro: array.MetroConnectivityOptions{
							ColocatedLocal: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone1"},
											},
										},
									},
								},
							},
							ColocatedRemote: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone2"},
											},
										},
									},
								},
							},
							ColocatedBoth: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone3"},
											},
										},
									},
								},
							},
						},
					},
					GlobalID:           "APM0012345",
					Endpoint:           "https://192.168.0.3/api/rest",
					Username:           "admin",
					Password:           "pass",
					BlockProtocol:      identifiers.ISCSITransport,
					Insecure:           true,
					Client:             clientMock,
					IP:                 "192.168.0.3",
					NASCooldownTracker: array.NewNASCooldown(time.Minute, 5),
				}
				metroRemoteArr := &array.PowerStoreArray{
					HostConnectivity: &array.HostConnectivity{
						Local: k8score.NodeSelector{
							NodeSelectorTerms: []k8score.NodeSelectorTerm{
								{
									MatchExpressions: []k8score.NodeSelectorRequirement{
										{
											Key:      "topology.kubernetes.io/zone",
											Operator: k8score.NodeSelectorOpIn,
											Values:   []string{"nonu2"},
										},
									},
								},
							},
						},

						Metro: array.MetroConnectivityOptions{
							ColocatedLocal: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone2"},
											},
										},
									},
								},
							},
							ColocatedRemote: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone1"},
											},
										},
									},
								},
							},
							ColocatedBoth: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone3"},
											},
										},
									},
								},
							},
						},
					},
					GlobalID:           "APM0045678",
					Endpoint:           "https://192.168.1.3/api/rest",
					Username:           "admin",
					Password:           "pass",
					BlockProtocol:      identifiers.ISCSITransport,
					Insecure:           true,
					Client:             clientMock,
					IP:                 "192.168.1.3",
					NASCooldownTracker: array.NewNASCooldown(time.Minute, 5),
				}
				arrays := ctrlSvc.Arrays()
				arrays["APM0012345"] = metroArr
				arrays["APM0045678"] = metroRemoteArr
				ctrlSvc.SetArrays(arrays)
			})

			ginkgo.It("should pass with node selector passing [Block]", func() {
				// Create a node that matches the node selector
				node := &k8score.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: validNodeID,
						Labels: map[string]string{
							"topology.kubernetes.io/zone": "zone1", // matches the node selector
						},
						Annotations: map[string]string{
							"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"` + validNodeID + `"}`,
						},
					},
				}
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{node}...),
				}

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID, "APM0045678")

				// Publish the volume
				publishReq := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				publishReq.VolumeContext = map[string]string{
					KeyFsType:                                  "xfs",
					ctrlSvc.WithRP(KeyReplicationMode):         "METRO",
					ctrlSvc.WithRP(KeyReplicationEnabled):      "true",
					ctrlSvc.WithRP(KeyReplicationRPO):          zeroRPO,
					ctrlSvc.WithRP(KeyReplicationRemoteSystem): validRemoteSystemName,
				}

				publishResp, err := ctrlSvc.ControllerPublishVolume(context.Background(), publishReq)
				gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
				gomega.Expect(publishResp).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"DEVICE_WWN":         "68ccf098003ceb5e4577a20be6d11bf9",
						"LUN_ADDRESS":        "1",
						"REMOTE_DEVICE_WWN":  "68ccf098003ceb5e4577a20be6d11bf9",
						"REMOTE_LUN_ADDRESS": "1",
					},
				}))
			})

			ginkgo.It("should pass with local node selector passing [Block]", func() {
				// Create a node that matches the node selector
				node := &k8score.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: validNodeID,
						Labels: map[string]string{
							"topology.kubernetes.io/zone": "nonu1", // matches the node selector
						},
						Annotations: map[string]string{
							"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"` + validNodeID + `"}`,
						},
					},
				}
				_, _ = k8sutils.Kubeclient.Clientset.CoreV1().Nodes().Create(context.Background(), node, metav1.CreateOptions{})

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID, "APM0045678")

				// Publish the volume
				publishReq := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				publishReq.VolumeContext = map[string]string{
					KeyFsType:                                  "xfs",
					ctrlSvc.WithRP(KeyReplicationMode):         "METRO",
					ctrlSvc.WithRP(KeyReplicationEnabled):      "true",
					ctrlSvc.WithRP(KeyReplicationRPO):          zeroRPO,
					ctrlSvc.WithRP(KeyReplicationRemoteSystem): validRemoteSystemName,
				}

				publishResp, err := ctrlSvc.ControllerPublishVolume(context.Background(), publishReq)
				gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
				gomega.Expect(publishResp).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"DEVICE_WWN":  "68ccf098003ceb5e4577a20be6d11bf9",
						"LUN_ADDRESS": "1",
					},
				}))
			})
			ginkgo.It("should pass with local node selector of remote array passing [Block]", func() {
				// Create a node that matches the node selector
				node := &k8score.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: validNodeID,
						Labels: map[string]string{
							"topology.kubernetes.io/zone": "nonu2", // matches the node selector
						},
						Annotations: map[string]string{
							"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"` + validNodeID + `"}`,
						},
					},
				}

				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{node}...),
				}

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID, "APM0045678")

				// Publish the volume
				publishReq := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				publishReq.VolumeContext = map[string]string{
					KeyFsType:                                  "xfs",
					ctrlSvc.WithRP(KeyReplicationMode):         "METRO",
					ctrlSvc.WithRP(KeyReplicationEnabled):      "true",
					ctrlSvc.WithRP(KeyReplicationRPO):          zeroRPO,
					ctrlSvc.WithRP(KeyReplicationRemoteSystem): validRemoteSystemName,
				}

				publishResp, err := ctrlSvc.ControllerPublishVolume(context.Background(), publishReq)
				gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
				gomega.Expect(publishResp).To(gomega.Equal(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"REMOTE_DEVICE_WWN":  "68ccf098003ceb5e4577a20be6d11bf9",
						"REMOTE_LUN_ADDRESS": "1",
					},
				}))
			})

			ginkgo.It("should fail due to node selector mismatch [Block]", func() {
				// Create a node that does not match the node selector
				node := &k8score.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: validNodeID,
						Labels: map[string]string{
							"topology.kubernetes.io/zone": "zone5", // does not match the node selector
						},
						Annotations: map[string]string{
							"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"` + validNodeID + `"}`,
						},
					},
				}
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{node}...),
				}

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID, "APM0045678")

				// Publish the volume
				publishReq := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				publishReq.VolumeContext = map[string]string{
					KeyFsType:                                  "xfs",
					ctrlSvc.WithRP(KeyReplicationMode):         "METRO",
					ctrlSvc.WithRP(KeyReplicationEnabled):      "true",
					ctrlSvc.WithRP(KeyReplicationRPO):          zeroRPO,
					ctrlSvc.WithRP(KeyReplicationRemoteSystem): validRemoteSystemName,
				}

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), publishReq)
				gomega.Expect(err).To(gomega.HaveOccurred())
			})
			ginkgo.It("should fail due to no node presence [Block]", func() {
				k8sutils.Kubeclient = &k8sutils.K8sClient{}
				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID, "APM0045678")

				// Publish the volume
				publishReq := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				publishReq.VolumeContext = map[string]string{
					KeyFsType:                                  "xfs",
					ctrlSvc.WithRP(KeyReplicationMode):         "METRO",
					ctrlSvc.WithRP(KeyReplicationEnabled):      "true",
					ctrlSvc.WithRP(KeyReplicationRPO):          zeroRPO,
					ctrlSvc.WithRP(KeyReplicationRemoteSystem): validRemoteSystemName,
				}

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), publishReq)
				gomega.Expect(err).To(gomega.HaveOccurred())
			})
			ginkgo.It("should fail due to no remote system [Block]", func() {
				// Create a node that matches the node selector
				node := &k8score.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: validNodeID,
						Labels: map[string]string{
							"topology.kubernetes.io/zone": "zone1", // matches the node selector
						},
						Annotations: map[string]string{
							"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"` + validNodeID + `"}`,
						},
					},
				}
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{node}...),
				}
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID+"1").
					Return(gopowerstore.Volume{}, fmt.Errorf("failed to get volume"))
				// Invalid remote system
				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID+"1", "APM0456789")

				// Publish the volume
				publishReq := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, volumeID)
				publishReq.VolumeContext = map[string]string{
					KeyFsType:                                  "xfs",
					ctrlSvc.WithRP(KeyReplicationMode):         "METRO",
					ctrlSvc.WithRP(KeyReplicationEnabled):      "true",
					ctrlSvc.WithRP(KeyReplicationRPO):          zeroRPO,
					ctrlSvc.WithRP(KeyReplicationRemoteSystem): validRemoteSystemName,
				}

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), publishReq)
				gomega.Expect(err).To(gomega.HaveOccurred())
			})
		})

		ginkgo.When("volume id is empty", func() {
			ginkgo.It("should fail", func() {
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)

				req.VolumeId = ""

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume ID is required"))
			})
		})

		ginkgo.When("volume capability is missing", func() {
			ginkgo.It("should fail", func() {
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)

				req.VolumeCapability = nil

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume capability is required"))
			})
		})

		ginkgo.When("access mode is missing", func() {
			ginkgo.It("should fail", func() {
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)

				req.VolumeCapability.AccessMode = nil

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("access mode is required"))
			})
		})

		ginkgo.When("access mode is unknown", func() {
			ginkgo.It("should fail", func() {
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)

				req.VolumeCapability.AccessMode.Mode = csi.VolumeCapability_AccessMode_UNKNOWN

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(ErrUnknownAccessMode))
			})
		})

		ginkgo.When("kube node id is empty", func() {
			ginkgo.It("should fail", func() {
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)

				req.NodeId = ""

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("node ID is required"))
			})
		})

		ginkgo.When("volume does not exist", func() {
			ginkgo.It("should fail [Block]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(fmt.Sprintf("volume with ID '%s' not found", validBaseVolID)))
			})

			ginkgo.It("should fail [NFS]", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validNfsVolumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(fmt.Sprintf("volume with ID '%s' not found", validBaseVolID)))
			})

			ginkgo.When("using v1.2 volume id", func() {
				ginkgo.It("should fail", func() {
					e := errors.New("api-error")
					clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{}, e)
					clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{}, e)

					req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBaseVolID)
					req.VolumeContext = map[string]string{KeyFsType: "xfs"}
					req.VolumeCapability = nil

					_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(err.Error()).To(gomega.ContainSubstring("failure checking volume status"))
				})
			})
		})

		ginkgo.When("node id is not valid", func() {
			ginkgo.It("should fail [Block]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9"}, nil)

				clientMock.On("GetHostByName", mock.Anything, validNodeID).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					}).Once()

				clientMock.On("GetHostByName", mock.Anything, validHostName).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					}).Once()

				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID, validBlockVolumeID)
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("host with k8s node ID '" + validNodeID + "' not found"))
			})
		})

		ginkgo.When("ip is incorrect", func() {
			ginkgo.It("should fail", func() {
				ip := "127.0.0.1" // we don't have array with this ip
				req := getTypicalControllerPublishVolumeRequest("single-writer", validNodeID,
					validBaseVolID+"/"+ip+"/scsi")
				req.VolumeContext = map[string]string{KeyFsType: "xfs"}
				req.VolumeCapability = nil

				_, err := ctrlSvc.ControllerPublishVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find array with ID"))
			})
		})
	})

	ginkgo.Describe("calling ControllerUnpublishVolume()", func() {
		ginkgo.When("parameters are correct", func() {
			ginkgo.It("should succeed [Block]", func() {
				clientMock.On("GetHostByName", mock.Anything, validNodeID).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					}).Once()

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9"}, nil)

				clientMock.On("GetHostByName", mock.Anything, validHostName).
					Return(gopowerstore.Host{ID: validHostID}, nil).Once()

				clientMock.On("DetachVolumeFromHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), nil)

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validBlockVolumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})

			ginkgo.It("should succeed [NFS]", func() {
				exportID := "some-export-id"

				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{
						ID: validBaseVolID,
					}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{ID: exportID}, nil)

				clientMock.On("ModifyNFSExport", mock.Anything,
					mock.Anything, exportID).Return(gopowerstore.CreateResponse{}, nil)

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validNfsVolumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})

			ginkgo.It("should succeed [NFS] with external access", func() {
				// setting externalAccess environment variable
				err := csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "10.0.0.0/24")
				gomega.Expect(err).To(gomega.BeNil())
				_ = ctrlSvc.Init()

				exportID := "some-export-id"

				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{
						ID: validBaseVolID,
					}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{
						ID:          exportID,
						RWRootHosts: []string{"127.0.0.1", "10.0.0.0/255.255.255.0"},
						RWHosts:     []string{"127.0.0.1", "10.0.0.0/255.255.255.0"},
					}, nil)

				clientMock.On("ModifyNFSExport", mock.Anything,
					mock.Anything, exportID).Return(gopowerstore.CreateResponse{}, nil)

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validNfsVolumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))

				// setting externalAccess environment variable
				err = csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "")
				gomega.Expect(err).To(gomega.BeNil())
				_ = ctrlSvc.Init()
			})
		})

		ginkgo.It("should succeed [NFS] by removing external access from the HostAccessList", func() {
			// setting externalAccess environment variable
			err := csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "10.0.0.0/16")
			gomega.Expect(err).To(gomega.BeNil())
			_ = ctrlSvc.Init()
			clientMock.On("GetFsSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.FileSystem{}, nil)

			exportID := "some-export-id"

			clientMock.On("GetFS", mock.Anything, validBaseVolID).
				Return(gopowerstore.FileSystem{
					ID: validBaseVolID,
				}, nil)

			clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
				Return(gopowerstore.NFSExport{
					ID:          exportID,
					RWRootHosts: []string{"10.0.0.0/255.255.0.0"},
				}, nil).Once()
			clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
				Return(gopowerstore.NFSExport{ID: exportID}, nil).Once()

			clientMock.On("ModifyNFSExport", mock.Anything,
				mock.Anything, exportID).Return(gopowerstore.CreateResponse{}, nil)

			clientMock.On("DeleteNFSExport", mock.Anything, exportID).
				Return(gopowerstore.EmptyResponse(""), nil)

			clientMock.On("DeleteFS",
				mock.Anything,
				validBaseVolID).
				Return(gopowerstore.EmptyResponse(""), nil)
			req := &csi.DeleteVolumeRequest{VolumeId: validNfsVolumeID}

			res, err := ctrlSvc.DeleteVolume(context.Background(), req)

			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))

			// setting externalAccess environment variable
			err = csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "")

			gomega.Expect(err).To(gomega.BeNil())
			_ = ctrlSvc.Init()
		})

		ginkgo.It("should recheck NFS export before deleting it", func() {
			err := csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "10.0.0.0/16")
			gomega.Expect(err).To(gomega.BeNil())
			_ = ctrlSvc.Init()
			clientMock.On("GetFsSnapshotsByVolumeID", mock.Anything, validBaseVolID).
				Return([]gopowerstore.FileSystem{}, nil)

			exportID := "recheck-export-id"
			clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
				Return(gopowerstore.NFSExport{
					ID:          exportID,
					RWRootHosts: []string{"10.0.0.0/255.255.0.0"},
				}, nil).Once()
			clientMock.On("ModifyNFSExport", mock.Anything, mock.Anything, exportID).
				Return(gopowerstore.CreateResponse{}, nil)
			clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
				Return(gopowerstore.NFSExport{ID: exportID}, nil).Once()
			clientMock.On("DeleteNFSExport", mock.Anything, exportID).
				Return(gopowerstore.EmptyResponse(""), nil)
			clientMock.On("DeleteFS", mock.Anything, validBaseVolID).
				Return(gopowerstore.EmptyResponse(""), nil)

			res, err := ctrlSvc.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: validNfsVolumeID})

			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(res).To(gomega.Equal(&csi.DeleteVolumeResponse{}))
			clientMock.AssertNumberOfCalls(ginkgo.GinkgoT(), "GetNFSExportByFileSystemID", 2)
			err = csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "")
			gomega.Expect(err).To(gomega.BeNil())
			_ = ctrlSvc.Init()
		})

		ginkgo.It("should return error since HostAccessList contain external as well as Host IP too", func() {
			// setting externalAccess environment variable
			err := csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "10.0.0.0/16")
			gomega.Expect(err).To(gomega.BeNil())
			_ = ctrlSvc.Init()
			clientMock.On("GetFsSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.FileSystem{}, nil)

			exportID := "some-export-id"

			clientMock.On("GetFS", mock.Anything, validBaseVolID).
				Return(gopowerstore.FileSystem{
					ID: validBaseVolID,
				}, nil)

			clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
				Return(gopowerstore.NFSExport{
					ID:          exportID,
					RWRootHosts: []string{"10.0.0.0/255.255.0.0", "10.225.0.0/255.255.255.255"},
				}, nil)

			req := &csi.DeleteVolumeRequest{VolumeId: validNfsVolumeID}

			_, err = ctrlSvc.DeleteVolume(context.Background(), req)

			gomega.Expect(err).ToNot(gomega.BeNil())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("cannot be deleted as it has associated NFS or SMB shares"))
			// setting externalAccess environment variable
			err = csictx.Setenv(context.Background(), identifiers.EnvExternalAccess, "")

			gomega.Expect(err).To(gomega.BeNil())
			_ = ctrlSvc.Init()
		})

		ginkgo.When("unpublishing metro volume", func() {
			ginkgo.It("should succeed [Block]", func() {
				clientMock.On("GetHostByName", mock.Anything, mock.Anything).
					Return(gopowerstore.Host{ID: validHostID}, nil).Times(2)
				clientMock.On("DetachVolumeFromHost", mock.Anything, mock.Anything, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), nil).Times(2)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validApplianceID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Active-Active",
						LocalResourceState: "System-Defined",
					}, nil)
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validApplianceID}, nil)
				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})

			ginkgo.It("should fail", func() {
				ip := "127.0.0.1" // we don't have array with this IP
				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, ip)
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("cannot find remote array"))
			})

			ginkgo.It("should succeed when volume not found on local or remote array", func() {
				clientMock.On("GetHostByName", mock.Anything, mock.Anything).Return(gopowerstore.Host{ID: validHostID}, nil)
				originalCheckMetroStateFunc := checkMetroStateFunc
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return nil, false, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					}
				}
				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true // mocking uniform metro
				}
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				defer func() {
					isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc
					checkMetroStateFunc = originalCheckMetroStateFunc
				}()

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})

			ginkgo.It("should fail due to checkMetroStateFunc returning error", func() {
				clientMock.On("GetHostByName", mock.Anything, mock.Anything).Return(gopowerstore.Host{ID: validHostID}, nil)
				originalCheckMetroStateFunc := checkMetroStateFunc
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return nil, false, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusBadGateway,
						},
					}
				}
				defer func() {
					checkMetroStateFunc = originalCheckMetroStateFunc
				}()

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
			})

			ginkgo.It("should succeed  when metro is fractured, remote array unpublish fails and local array was promoted", func() {
				clientMock.On("GetHostByName", mock.Anything, mock.Anything).Return(gopowerstore.Host{ID: validHostID}, nil)
				originalCheckMetroStateFunc := checkMetroStateFunc
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return &array.MetroFracturedResponse{IsFractured: true, State: "Promoted", VolumeName: "vol1"}, false, nil
				}
				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true // mocking uniform metro
				}
				originalUnpublishVolumeFunc := unpublishVolumeFunc
				unpublishVolumeFunc = func(_ context.Context, _ string, arr *array.PowerStoreArray, _ *array.VolumeHandle, _ *array.PowerStoreArray) (*csi.ControllerUnpublishVolumeResponse, error) {
					if arr != nil {
						return &csi.ControllerUnpublishVolumeResponse{}, nil
					}
					return nil, errors.New("some-error")
				}
				originalCreateOrUpdateJournalEntryFunc := createOrUpdateJournalEntryFunc
				createOrUpdateJournalEntryFunc = func(_ context.Context, _ string, _ array.VolumeHandle, _ string, _ string, _ string, _ []byte) error {
					return nil
				}
				defer func() {
					isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc
					unpublishVolumeFunc = originalUnpublishVolumeFunc
					checkMetroStateFunc = originalCheckMetroStateFunc
					createOrUpdateJournalEntryFunc = originalCreateOrUpdateJournalEntryFunc
				}()

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})

			ginkgo.It("should fail  when metro is fractured, remote array unpublish fails and local array was demoted", func() {
				clientMock.On("GetHostByName", mock.Anything, mock.Anything).Return(gopowerstore.Host{ID: validHostID}, nil)
				originalCheckMetroStateFunc := checkMetroStateFunc
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return &array.MetroFracturedResponse{IsFractured: true, State: "Demoted", VolumeName: "vol1"}, true, nil
				}
				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true // mocking uniform metro
				}
				originalUnpublishVolumeFunc := unpublishVolumeFunc
				unpublishVolumeFunc = func(_ context.Context, _ string, arr *array.PowerStoreArray, _ *array.VolumeHandle, _ *array.PowerStoreArray) (*csi.ControllerUnpublishVolumeResponse, error) {
					if arr != nil {
						return &csi.ControllerUnpublishVolumeResponse{}, nil
					}
					return nil, errors.New("some-error")
				}
				defer func() {
					isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc
					unpublishVolumeFunc = originalUnpublishVolumeFunc
					checkMetroStateFunc = originalCheckMetroStateFunc
				}()

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(res).To(gomega.BeNil())
			})

			ginkgo.It("should succeed  when metro is fractured, local array unpublish fails and remote array was promoted", func() {
				clientMock.On("GetHostByName", mock.Anything, mock.Anything).Return(gopowerstore.Host{ID: validHostID}, nil)
				originalCheckMetroStateFunc := checkMetroStateFunc
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return &array.MetroFracturedResponse{IsFractured: true, State: "Demoted", VolumeName: "vol1"}, true, nil
				}
				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true // mocking uniform metro
				}
				originalUnpublishVolumeFunc := unpublishVolumeFunc
				unpublishVolumeFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray, _ *array.VolumeHandle, remoteArray *array.PowerStoreArray) (*csi.ControllerUnpublishVolumeResponse, error) {
					if remoteArray != nil {
						return &csi.ControllerUnpublishVolumeResponse{}, nil
					}
					return nil, errors.New("some-error")
				}
				originalCreateOrUpdateJournalEntryFunc := createOrUpdateJournalEntryFunc
				createOrUpdateJournalEntryFunc = func(_ context.Context, _ string, _ array.VolumeHandle, _ string, _ string, _ string, _ []byte) error {
					return nil
				}
				defer func() {
					isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc
					unpublishVolumeFunc = originalUnpublishVolumeFunc
					checkMetroStateFunc = originalCheckMetroStateFunc
					createOrUpdateJournalEntryFunc = originalCreateOrUpdateJournalEntryFunc
				}()

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})

			ginkgo.It("should fail  when metro is fractured, local array unpublish fails and local array was promoted", func() {
				clientMock.On("GetHostByName", mock.Anything, mock.Anything).Return(gopowerstore.Host{ID: validHostID}, nil)
				originalCheckMetroStateFunc := checkMetroStateFunc
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return &array.MetroFracturedResponse{IsFractured: true, State: "Promoted", VolumeName: "vol1"}, false, nil
				}
				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true // mocking uniform metro
				}
				originalUnpublishVolumeFunc := unpublishVolumeFunc
				unpublishVolumeFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray, _ *array.VolumeHandle, remoteArray *array.PowerStoreArray) (*csi.ControllerUnpublishVolumeResponse, error) {
					if remoteArray != nil {
						return &csi.ControllerUnpublishVolumeResponse{}, nil
					}
					return nil, errors.New("some-error")
				}
				originalCreateOrUpdateJournalEntryFunc := createOrUpdateJournalEntryFunc
				createOrUpdateJournalEntryFunc = func(_ context.Context, _ string, _ array.VolumeHandle, _ string, _ string, _ string, _ []byte) error {
					return nil
				}
				defer func() {
					isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc
					unpublishVolumeFunc = originalUnpublishVolumeFunc
					checkMetroStateFunc = originalCheckMetroStateFunc
					createOrUpdateJournalEntryFunc = originalCreateOrUpdateJournalEntryFunc
				}()

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, firstValidID, "scsi", validRemoteVolID, secondValidID)
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(res).To(gomega.BeNil())
			})
		})

		ginkgo.When("unpublishing metro volume with selector", func() {
			ginkgo.BeforeEach(func() {
				// local info
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				clientMock.On("DetachVolumeFromHost", mock.Anything, mock.Anything, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), nil).Times(2)
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validApplianceID}, nil)
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID).
					Return(gopowerstore.Volume{ID: validRemoteVolID, Wwn: "naa.68ccf098003ceb5e4577a20be6d11bf9", Name: "vol1", MetroReplicationSessionID: replicationSessionID, ApplianceID: validApplianceID}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, replicationSessionID).
					Return(gopowerstore.ReplicationSession{
						ID:                 replicationSessionID,
						State:              "Active-Active",
						LocalResourceState: "System-Defined",
					}, nil)

				metroArr := &array.PowerStoreArray{
					HostConnectivity: &array.HostConnectivity{
						Local: k8score.NodeSelector{
							NodeSelectorTerms: []k8score.NodeSelectorTerm{
								{
									MatchExpressions: []k8score.NodeSelectorRequirement{
										{
											Key:      "topology.kubernetes.io/zone",
											Operator: k8score.NodeSelectorOpIn,
											Values:   []string{"nonu1"},
										},
									},
								},
							},
						},

						Metro: array.MetroConnectivityOptions{
							ColocatedLocal: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone1"},
											},
										},
									},
								},
							},
							ColocatedRemote: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone2"},
											},
										},
									},
								},
							},
							ColocatedBoth: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone3"},
											},
										},
									},
								},
							},
						},
					},
					GlobalID:           "APM0012345",
					Endpoint:           "https://192.168.0.3/api/rest",
					Username:           "admin",
					Password:           "pass",
					BlockProtocol:      identifiers.ISCSITransport,
					Insecure:           true,
					Client:             clientMock,
					IP:                 "192.168.0.3",
					NASCooldownTracker: array.NewNASCooldown(time.Minute, 5),
				}
				metroRemoteArr := &array.PowerStoreArray{
					HostConnectivity: &array.HostConnectivity{
						Local: k8score.NodeSelector{
							NodeSelectorTerms: []k8score.NodeSelectorTerm{
								{
									MatchExpressions: []k8score.NodeSelectorRequirement{
										{
											Key:      "topology.kubernetes.io/zone",
											Operator: k8score.NodeSelectorOpIn,
											Values:   []string{"nonu2"},
										},
									},
								},
							},
						},

						Metro: array.MetroConnectivityOptions{
							ColocatedLocal: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone2"},
											},
										},
									},
								},
							},
							ColocatedRemote: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone1"},
											},
										},
									},
								},
							},
							ColocatedBoth: k8score.NodeSelector{
								NodeSelectorTerms: []k8score.NodeSelectorTerm{
									{
										MatchExpressions: []k8score.NodeSelectorRequirement{
											{
												Key:      "topology.kubernetes.io/zone",
												Operator: k8score.NodeSelectorOpIn,
												Values:   []string{"zone3"},
											},
										},
									},
								},
							},
						},
					},
					GlobalID:           "APM0045678",
					Endpoint:           "https://192.168.1.3/api/rest",
					Username:           "admin",
					Password:           "pass",
					BlockProtocol:      identifiers.ISCSITransport,
					Insecure:           true,
					Client:             clientMock,
					IP:                 "192.168.1.3",
					NASCooldownTracker: array.NewNASCooldown(time.Minute, 5),
				}
				arrays := ctrlSvc.Arrays()
				arrays["APM0012345"] = metroArr
				arrays["APM0045678"] = metroRemoteArr
				ctrlSvc.SetArrays(arrays)
			})

			ginkgo.It("should pass with node selector passing [Block]", func() {
				// Create a node that matches the node selector
				node := &k8score.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: validNodeID,
						Labels: map[string]string{
							"topology.kubernetes.io/zone": "zone1", // matches the node selector
						},
						Annotations: map[string]string{
							"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"` + validNodeID + `"}`,
						},
					},
				}
				k8sutils.GetNodeByCSINodeID = func(_ context.Context, _ string, _ string, _ string) (*k8score.Node, error) {
					return node, nil
				}

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID, "APM0045678")

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})

			ginkgo.It("should pass with local node selector passing [Block]", func() {
				// Create a node that matches the node selector
				node := &k8score.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: validNodeID,
						Labels: map[string]string{
							"topology.kubernetes.io/zone": "nonu1", // matches the node selector
						},
						Annotations: map[string]string{
							"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"` + validNodeID + `"}`,
						},
					},
				}
				k8sutils.GetNodeByCSINodeID = func(_ context.Context, _ string, _ string, _ string) (*k8score.Node, error) {
					return node, nil
				}

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID, "APM0045678")

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})
			ginkgo.It("should pass with local node selector of remote array passing [Block]", func() {
				// Create a node that matches the node selector
				node := &k8score.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: validNodeID,
						Labels: map[string]string{
							"topology.kubernetes.io/zone": "nonu2", // matches the node selector
						},
						Annotations: map[string]string{
							"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"` + validNodeID + `"}`,
						},
					},
				}
				k8sutils.GetNodeByCSINodeID = func(_ context.Context, _ string, _ string, _ string) (*k8score.Node, error) {
					return node, nil
				}

				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID, "APM0045678")

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})

			ginkgo.It("should fail due to node selector mismatch [Block]", func() {
				// Create a node that does not match the node selector
				node := &k8score.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: validNodeID,
						Labels: map[string]string{
							"topology.kubernetes.io/zone": "zone5", // does not match the node selector
						},
						Annotations: map[string]string{
							"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"` + validNodeID + `"}`,
						},
					},
				}
				k8sutils.GetNodeByCSINodeID = func(_ context.Context, _ string, _ string, _ string) (*k8score.Node, error) {
					return node, nil
				}
				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID, "APM0045678")

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.HaveOccurred())
			})

			ginkgo.It("should fail due to no node presence [Block]", func() {
				k8sutils.GetNodeByCSINodeID = func(_ context.Context, _ string, _ string, _ string) (*k8score.Node, error) {
					return nil, fmt.Errorf("failed to list nodes")
				}
				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID, "APM0045678")

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.HaveOccurred())
			})
			ginkgo.It("should fail due to no remote system [Block]", func() {
				// Create a node that matches the node selector
				node := &k8score.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: validNodeID,
						Labels: map[string]string{
							"topology.kubernetes.io/zone": "zone1", // matches the node selector
						},
						Annotations: map[string]string{
							"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"` + validNodeID + `"}`,
						},
					},
				}
				k8sutils.GetNodeByCSINodeID = func(_ context.Context, _ string, _ string, _ string) (*k8score.Node, error) {
					return node, nil
				}
				clientMock.On("GetVolume", mock.Anything, validRemoteVolID+"1").
					Return(gopowerstore.Volume{}, fmt.Errorf("failed to get volume"))
				// Invalid remote system
				volumeID := fmt.Sprintf("%s/%s/%s:%s/%s", validBaseVolID, "APM0012345", "scsi", validRemoteVolID+"1", "APM0456789")

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: volumeID, NodeId: validNodeID}

				_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("cannot find remote array"))
			})
		})

		ginkgo.When("volume do not exist", func() {
			ginkgo.It("should succeed", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validNfsVolumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})
		})

		ginkgo.When("volume id is empty", func() {
			ginkgo.It("should fail", func() {
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: "", NodeId: validNodeID}

				_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume ID is required"))
			})
		})

		ginkgo.When("volume id has wrong array id", func() {
			ginkgo.It("should fail", func() {
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: invalidBlockVolumeID, NodeId: validNodeID}

				_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("cannot find array"))
			})
		})

		ginkgo.When("node id is empty", func() {
			ginkgo.It("should fail", func() {
				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validBlockVolumeID, NodeId: ""}

				_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("node ID is required"))
			})
		})

		ginkgo.When("using v1.2 volumes", func() {
			ginkgo.It("should succeed [Block]", func() {
				ginkgo.By("using default array", func() {
					clientMock.On("GetVolume", mock.Anything, validBaseVolID).
						Return(gopowerstore.Volume{}, nil)
				})

				clientMock.On("GetHostByName", mock.Anything, validNodeID).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					}).Once()

				clientMock.On("GetHostByName", mock.Anything, validHostName).
					Return(gopowerstore.Host{ID: validHostID}, nil).Once()

				clientMock.On("DetachVolumeFromHost", mock.Anything, validHostID, mock.Anything).
					Return(gopowerstore.EmptyResponse(""), nil)

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validBaseVolID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})

			ginkgo.It("should succeed [NFS]", func() {
				ginkgo.By("using default array", func() {
					clientMock.On("GetVolume", mock.Anything, validBaseVolID).
						Return(gopowerstore.Volume{}, gopowerstore.APIError{
							ErrorMsg: &api.ErrorMsg{
								StatusCode: http.StatusNotFound,
							},
						})

					clientMock.On("GetFS", mock.Anything, validBaseVolID).
						Return(gopowerstore.FileSystem{ID: validBaseVolID}, nil)
				})

				exportID := "some-export-id"

				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{
						ID: validBaseVolID,
					}, nil).Once()

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{ID: exportID}, nil)

				clientMock.On("ModifyNFSExport", mock.Anything,
					mock.Anything, exportID).Return(gopowerstore.CreateResponse{}, nil)

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validNfsVolumeID, NodeId: validNodeID}

				res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
			})

			ginkgo.When("volume does not exist", func() {
				ginkgo.It("should succeed", func() {
					ginkgo.By("not finding volume or filesystem", func() {
						clientMock.On("GetVolume", mock.Anything, validBaseVolID).
							Return(gopowerstore.Volume{}, gopowerstore.APIError{
								ErrorMsg: &api.ErrorMsg{
									StatusCode: http.StatusNotFound,
								},
							})

						clientMock.On("GetFS", mock.Anything, validBaseVolID).
							Return(gopowerstore.FileSystem{}, gopowerstore.APIError{
								ErrorMsg: &api.ErrorMsg{
									StatusCode: http.StatusNotFound,
								},
							}).Once()
					})

					req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validNfsVolumeID, NodeId: validNodeID}

					res, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.ControllerUnpublishVolumeResponse{}))
				})
			})
		})

		ginkgo.When("kube node id is not correct", func() {
			ginkgo.When("no IP found", func() {
				ginkgo.It("should fail [Block]", func() {
					nodeID := "not-valid-id"
					clientMock.On("GetHostByName", mock.Anything, nodeID).
						Return(gopowerstore.Host{}, gopowerstore.APIError{
							ErrorMsg: &api.ErrorMsg{
								StatusCode: http.StatusNotFound,
							},
						}).Once()

					clientMock.On("GetVolume", mock.Anything, validBaseVolID).
						Return(gopowerstore.Volume{}, nil)

					req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validBlockVolumeID, NodeId: nodeID}

					_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't find IP in nodeID"))
				})

				ginkgo.It("should fail [NFS]", func() {
					nodeID := "not-valid-id"
					clientMock.On("GetFS", mock.Anything, validBaseVolID).
						Return(gopowerstore.FileSystem{ID: validBaseVolID}, nil)

					req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validNfsVolumeID, NodeId: nodeID}

					_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't find IP in nodeID"))
				})
			})

			ginkgo.When("host does not exist", func() {
				ginkgo.It("should fail", func() {
					clientMock.On("GetVolume", mock.Anything, validBaseVolID).
						Return(gopowerstore.Volume{}, nil)
					clientMock.On("GetHostByName", mock.Anything, validNodeID).
						Return(gopowerstore.Host{}, gopowerstore.APIError{
							ErrorMsg: &api.ErrorMsg{
								StatusCode: http.StatusNotFound,
							},
						}).Once()

					clientMock.On("GetHostByName", mock.Anything, validHostName).
						Return(gopowerstore.Host{}, gopowerstore.APIError{
							ErrorMsg: &api.ErrorMsg{
								StatusCode: http.StatusNotFound,
							},
						}).Once()

					req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validBlockVolumeID, NodeId: validNodeID}

					_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(err.Error()).To(gomega.ContainSubstring("host with k8s node ID '" + validNodeID + "' not found"))
				})
			})

			ginkgo.When("fail to check host", func() {
				ginkgo.It("should fail", func() {
					e := errors.New("some-api-error")
					clientMock.On("GetVolume", mock.Anything, validBaseVolID).
						Return(gopowerstore.Volume{}, nil)

					clientMock.On("GetHostByName", mock.Anything, validNodeID).
						Return(gopowerstore.Host{}, e).Once()

					req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validBlockVolumeID, NodeId: validNodeID}

					_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(err.Error()).To(gomega.ContainSubstring("failure checking host '" + validNodeID + "' status for volume unpublishing"))
				})
			})
		})

		ginkgo.When("can not check nfs export status", func() {
			ginkgo.It("should fail", func() {
				e := errors.New("some-api-error")
				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{
						ID: validBaseVolID,
					}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{}, e)

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validNfsVolumeID, NodeId: validNodeID}
				_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failure checking nfs export status for volume unpublishing"))
			})
		})

		ginkgo.When("failed to remove hosts", func() {
			ginkgo.It("should fail", func() {
				exportID := "some-export-id"
				e := errors.New("some-api-error")

				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{
						ID: validBaseVolID,
					}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{ID: exportID, RWRootHosts: []string{"127.0.0.1"}}, nil)

				clientMock.On("ModifyNFSExport", mock.Anything,
					mock.Anything, exportID).Return(gopowerstore.CreateResponse{}, e)

				req := &csi.ControllerUnpublishVolumeRequest{VolumeId: validNfsVolumeID, NodeId: validNodeID}
				_, err := ctrlSvc.ControllerUnpublishVolume(context.Background(), req)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failure when removing host from nfs export"))
			})
		})
	})

	ginkgo.Describe("calling ListVolumes()", func() {
		clientA := &gopowerstoremock.Client{}
		clientB := &gopowerstoremock.Client{}

		injectArrays := func(clients ...*gopowerstoremock.Client) {
			arrMap := make(map[string]*array.PowerStoreArray)
			if len(clients) > 0 {
				for i, client := range clients {
					arrayID := fmt.Sprintf("globalvolid%d", i+1)
					arrMap[arrayID] = &array.PowerStoreArray{Client: client, GlobalID: arrayID}
				}
			} else {
				arrMap = map[string]*array.PowerStoreArray{
					"globalvolid1": {Client: clientA, GlobalID: "globalvolid1"},
					"globalvolid2": {Client: clientB, GlobalID: "globalvolid2"},
				}
			}
			ctrlSvc.SetArrays(arrMap)
		}

		mockCalls := func() {
			// --- Array globalvolid1 (clientA) ---
			clientA.On("GetHostVolumeMappings", mock.Anything).
				Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
			clientA.On("GetHosts", mock.Anything).
				Return([]gopowerstore.Host{}, nil).Once()

			clientA.On("GetVolumes", mock.Anything).
				Return([]gopowerstore.Volume{
					{ID: "arr1-id1", Name: "arr1-vol1"},
					{ID: "arr1-id2", Name: "arr1-vol2"},
				}, nil).Once()

			clientA.On("ListFS", mock.Anything).
				Return([]gopowerstore.FileSystem{
					{ID: "arr3-id1", Name: "arr3-fs1"},
					{ID: "arr3-id2", Name: "arr3-fs2"},
				}, nil).Once()

			// --- Array globalvolid2 (clientB) ---
			clientB.On("GetHostVolumeMappings", mock.Anything).
				Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
			clientB.On("GetHosts", mock.Anything).
				Return([]gopowerstore.Host{}, nil).Once()

			clientB.On("GetVolumes", mock.Anything).
				Return([]gopowerstore.Volume{
					{ID: "arr2-id1", Name: "arr2-vol1"},
				}, nil).Once()

			clientB.On("ListFS", mock.Anything).
				Return([]gopowerstore.FileSystem{
					{ID: "arr4-id1", Name: "arr4-fs1"},
				}, nil).Once()
		}

		// helper to assert the response contains exactly the expected set of volume IDs (order-independent)
		expectContainsVolumeIDs := func(res *csi.ListVolumesResponse, expected []string) {
			gomega.Expect(res).ToNot(gomega.BeNil())
			got := make(map[string]struct{}, len(res.Entries))
			for _, e := range res.Entries {
				if e != nil && e.Volume != nil {
					got[e.Volume.VolumeId] = struct{}{}
				}
			}
			for _, id := range expected {
				_, ok := got[id]
				gomega.Expect(ok).To(gomega.BeTrue(), "missing expected volumeID: %s; got=%v", id, got)
			}
			// exact-match check
			gomega.Expect(len(got)).To(gomega.Equal(len(expected)))
		}

		ginkgo.When("there is no parameters", func() {
			ginkgo.It("should return all volumes from both arrays (order-independent)", func() {
				injectArrays()
				mockCalls()

				req := &csi.ListVolumesRequest{}
				res, err := ctrlSvc.ListVolumes(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())

				expected := []string{
					"arr1-id1/globalvolid1/scsi",
					"arr1-id2/globalvolid1/scsi",
					"arr2-id1/globalvolid2/scsi",
					"arr3-id1/globalvolid1/nfs",
					"arr3-id2/globalvolid1/nfs",
					"arr4-id1/globalvolid2/nfs",
				}
				expectContainsVolumeIDs(res, expected)
			})
		})

		ginkgo.When("passing max entries", func() {
			ginkgo.It("should return 'n' entries and a next token (when applicable)", func() {
				injectArrays()
				mockCalls()

				req := &csi.ListVolumesRequest{MaxEntries: 1}
				res, err := ctrlSvc.ListVolumes(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(1))
				gomega.Expect(res.NextToken).To(gomega.Satisfy(func(token string) bool { return token != "" }))
			})
		})

		ginkgo.When("using starting token", func() {
			ginkgo.It("should return volumes starting from token (len check)", func() {
				injectArrays()
				mockCalls()

				req := &csi.ListVolumesRequest{MaxEntries: 1, StartingToken: "1"}
				res, err := ctrlSvc.ListVolumes(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(1))

				expectedAll := []string{
					"arr1-id1/globalvolid1/scsi",
					"arr1-id2/globalvolid1/scsi",
					"arr2-id1/globalvolid2/scsi",
					"arr3-id1/globalvolid1/nfs",
					"arr3-id2/globalvolid1/nfs",
					"arr4-id1/globalvolid2/nfs",
				}
				gotID := res.Entries[0].Volume.VolumeId
				found := false
				for _, e := range expectedAll {
					if e == gotID {
						found = true
						break
					}
				}
				gomega.Expect(found).To(gomega.BeTrue(), "returned unexpected volume id: %s", gotID)
			})
		})

		ginkgo.When("using wrong token", func() {
			ginkgo.It("should fail [not parsable]", func() {
				injectArrays()
				token := "as!512$25%!_" // #nosec G101
				req := &csi.ListVolumesRequest{MaxEntries: 1, StartingToken: token}
				res, err := ctrlSvc.ListVolumes(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				// check parse error text exists
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to parse StartingToken"))
			})

			ginkgo.It("should fail [too high]", func() {
				injectArrays()
				mockCalls()

				req := &csi.ListVolumesRequest{MaxEntries: 1, StartingToken: "200"}
				res, err := ctrlSvc.ListVolumes(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("startingToken="))
			})
		})

		ginkgo.When("volumes have host-volume mappings", func() {
			ginkgo.It("should populate PublishedNodeIds from pre-fetched hosts", func() {
				clientA := &gopowerstoremock.Client{}
				clientB := &gopowerstoremock.Client{}
				injectArrays(clientA, clientB)

				clientA.On("GetHostVolumeMappings", mock.Anything).
					Return([]gopowerstore.HostVolumeMapping{
						{VolumeID: "vol-a1", HostID: "host-a1"},
					}, nil).Once()
				clientA.On("GetHosts", mock.Anything).
					Return([]gopowerstore.Host{
						{ID: "host-a1", Name: "worker-node-1"},
					}, nil).Once()
				clientA.On("GetVolumes", mock.Anything).
					Return([]gopowerstore.Volume{
						{ID: "vol-a1", Name: "test-vol-1", Size: 1073741824},
					}, nil).Once()
				clientA.On("ListFS", mock.Anything).
					Return([]gopowerstore.FileSystem{}, nil).Once()

				clientB.On("GetHostVolumeMappings", mock.Anything).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientB.On("GetHosts", mock.Anything).
					Return([]gopowerstore.Host{}, nil).Once()
				clientB.On("GetVolumes", mock.Anything).
					Return([]gopowerstore.Volume{}, nil).Once()
				clientB.On("ListFS", mock.Anything).
					Return([]gopowerstore.FileSystem{}, nil).Once()

				req := &csi.ListVolumesRequest{}
				res, err := ctrlSvc.ListVolumes(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(1))

				entry := res.Entries[0]
				gomega.Expect(entry.Volume.VolumeId).To(gomega.Equal("vol-a1/globalvolid1/scsi"))
				gomega.Expect(entry.Status).ToNot(gomega.BeNil())
				gomega.Expect(entry.Status.PublishedNodeIds).To(gomega.ConsistOf("worker-node-1"))
			})

			ginkgo.It("should populate multiple PublishedNodeIds for a volume mapped to multiple hosts", func() {
				clientA := &gopowerstoremock.Client{}
				clientB := &gopowerstoremock.Client{}
				injectArrays(clientA, clientB)

				clientA.On("GetHostVolumeMappings", mock.Anything).
					Return([]gopowerstore.HostVolumeMapping{
						{VolumeID: "vol-a1", HostID: "host-a1"},
						{VolumeID: "vol-a1", HostID: "host-a2"},
					}, nil).Once()
				clientA.On("GetHosts", mock.Anything).
					Return([]gopowerstore.Host{
						{ID: "host-a1", Name: "worker-node-1"},
						{ID: "host-a2", Name: "worker-node-2"},
					}, nil).Once()
				clientA.On("GetVolumes", mock.Anything).
					Return([]gopowerstore.Volume{
						{ID: "vol-a1", Name: "test-vol-1", Size: 1073741824},
					}, nil).Once()
				clientA.On("ListFS", mock.Anything).
					Return([]gopowerstore.FileSystem{}, nil).Once()

				clientB.On("GetHostVolumeMappings", mock.Anything).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientB.On("GetHosts", mock.Anything).
					Return([]gopowerstore.Host{}, nil).Once()
				clientB.On("GetVolumes", mock.Anything).
					Return([]gopowerstore.Volume{}, nil).Once()
				clientB.On("ListFS", mock.Anything).
					Return([]gopowerstore.FileSystem{}, nil).Once()

				req := &csi.ListVolumesRequest{}
				res, err := ctrlSvc.ListVolumes(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(1))

				entry := res.Entries[0]
				gomega.Expect(entry.Status).ToNot(gomega.BeNil())
				gomega.Expect(entry.Status.PublishedNodeIds).To(gomega.ConsistOf("worker-node-1", "worker-node-2"))
			})
		})

		ginkgo.When("GetHosts fails for an array", func() {
			ginkgo.It("should skip block volumes for that array but still return NFS volumes", func() {
				clientA := &gopowerstoremock.Client{}
				clientB := &gopowerstoremock.Client{}
				injectArrays(clientA, clientB)

				// clientA: GetHostVolumeMappings succeeds but GetHosts fails
				clientA.On("GetHostVolumeMappings", mock.Anything).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientA.On("GetHosts", mock.Anything).
					Return([]gopowerstore.Host{}, fmt.Errorf("connection refused")).Once()
				clientA.On("GetVolumes", mock.Anything).
					Return([]gopowerstore.Volume{
						{ID: "vol-a1", Name: "test-vol-1"},
					}, nil).Once()
				clientA.On("ListFS", mock.Anything).
					Return([]gopowerstore.FileSystem{
						{ID: "fs-a1", Name: "test-fs-1"},
					}, nil).Once()

				// clientB: everything succeeds
				clientB.On("GetHostVolumeMappings", mock.Anything).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientB.On("GetHosts", mock.Anything).
					Return([]gopowerstore.Host{}, nil).Once()
				clientB.On("GetVolumes", mock.Anything).
					Return([]gopowerstore.Volume{
						{ID: "vol-b1", Name: "test-vol-b1"},
					}, nil).Once()
				clientB.On("ListFS", mock.Anything).
					Return([]gopowerstore.FileSystem{}, nil).Once()

				req := &csi.ListVolumesRequest{}
				res, err := ctrlSvc.ListVolumes(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).ToNot(gomega.BeNil())

				// clientA block volumes skipped (hostnamesByArray missing), NFS still returned
				expected := []string{
					"vol-b1/globalvolid2/scsi",
					"fs-a1/globalvolid1/nfs",
				}
				expectContainsVolumeIDs(res, expected)
			})
		})

		ginkgo.When("mapping references a host not in the hosts list", func() {
			ginkgo.It("should return the volume without PublishedNodeIds", func() {
				clientA := &gopowerstoremock.Client{}
				clientB := &gopowerstoremock.Client{}
				injectArrays(clientA, clientB)

				clientA.On("GetHostVolumeMappings", mock.Anything).
					Return([]gopowerstore.HostVolumeMapping{
						{VolumeID: "vol-a1", HostID: "host-unknown"},
					}, nil).Once()
				clientA.On("GetHosts", mock.Anything).
					Return([]gopowerstore.Host{
						{ID: "host-a1", Name: "worker-node-1"},
					}, nil).Once()
				clientA.On("GetVolumes", mock.Anything).
					Return([]gopowerstore.Volume{
						{ID: "vol-a1", Name: "test-vol-1", Size: 1073741824},
					}, nil).Once()
				clientA.On("ListFS", mock.Anything).
					Return([]gopowerstore.FileSystem{}, nil).Once()

				clientB.On("GetHostVolumeMappings", mock.Anything).
					Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
				clientB.On("GetHosts", mock.Anything).
					Return([]gopowerstore.Host{}, nil).Once()
				clientB.On("GetVolumes", mock.Anything).
					Return([]gopowerstore.Volume{}, nil).Once()
				clientB.On("ListFS", mock.Anything).
					Return([]gopowerstore.FileSystem{}, nil).Once()

				req := &csi.ListVolumesRequest{}
				res, err := ctrlSvc.ListVolumes(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(1))

				entry := res.Entries[0]
				gomega.Expect(entry.Volume.VolumeId).To(gomega.Equal("vol-a1/globalvolid1/scsi"))
				gomega.Expect(entry.Status).To(gomega.BeNil())
			})
		})

		ginkgo.When("get volumes return error", func() {
			ginkgo.It("should fail when backing client returns an error", func() {
				clientA := &gopowerstoremock.Client{}
				clientB := &gopowerstoremock.Client{}
				injectArrays(clientA, clientB)

				// simulate failures for both arrays' calls
				clientA.On("GetVolumes", mock.Anything).
					Return([]gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
				clientA.On("ListFS", mock.Anything).
					Return([]gopowerstore.FileSystem{}, gopowerstore.NewNotFoundError()).Once()
				clientA.On("GetHostVolumeMappings", mock.Anything).
					Return([]gopowerstore.HostVolumeMapping{}, gopowerstore.NewNotFoundError()).Once()
				clientA.On("GetHosts", mock.Anything).
					Return([]gopowerstore.Host{}, gopowerstore.NewNotFoundError()).Once()

				clientB.On("GetVolumes", mock.Anything).
					Return([]gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
				clientB.On("ListFS", mock.Anything).
					Return([]gopowerstore.FileSystem{}, gopowerstore.NewNotFoundError()).Once()
				clientB.On("GetHostVolumeMappings", mock.Anything).
					Return([]gopowerstore.HostVolumeMapping{}, gopowerstore.NewNotFoundError()).Once()
				clientB.On("GetHosts", mock.Anything).
					Return([]gopowerstore.Host{}, gopowerstore.NewNotFoundError()).Once()

				req := &csi.ListVolumesRequest{}
				res, err := ctrlSvc.ListVolumes(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
			})
		})
	})

	ginkgo.Describe("calling ListSnapshots()", func() {
		mockCalls := func() {
			clientMock.On("GetSnapshots", mock.Anything).
				Return([]gopowerstore.Volume{
					{
						ID:   "arr1-id1",
						Name: "arr1-snap1",
					},
					{
						ID:   "arr1-id2",
						Name: "arr1-snap2",
					},
				}, nil).Once()
			clientMock.On("GetFsSnapshots", mock.Anything).
				Return([]gopowerstore.FileSystem{
					{
						ID:   "arr1-id1-fs",
						Name: "arr1-snap1-fs",
					},
				}, nil).Once()
			clientMock.On("GetSnapshots", mock.Anything).
				Return([]gopowerstore.Volume{
					{
						ID:   "arr2-id1",
						Name: "arr2-snap1",
					},
				}, nil).Once()
			clientMock.On("GetFsSnapshots", mock.Anything).
				Return([]gopowerstore.FileSystem{
					{
						ID:   "arr2-id1-fs",
						Name: "arr2-snap1-fs",
					},
				}, nil).Once()
		}

		mockCantParseVolumeID := func(id string) {
			clientMock.On("GetVolume", mock.Anything, id).
				Return(gopowerstore.Volume{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusNotFound,
					},
				}).Once()

			clientMock.On("GetFS", mock.Anything, id).
				Return(gopowerstore.FileSystem{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusNotFound,
					},
				}).Once()
		}

		ginkgo.When("there is no parameters", func() {
			ginkgo.It("should return all volumes from both arrays", func() {
				mockCalls()

				req := &csi.ListSnapshotsRequest{}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(res.Entries).ToNot(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(5))
				gomega.Expect(res.Entries[0].Snapshot.SnapshotId).To(gomega.Equal("arr1-id1"))
				gomega.Expect(res.Entries[1].Snapshot.SnapshotId).To(gomega.Equal("arr1-id2"))
				gomega.Expect(res.Entries[2].Snapshot.SnapshotId).To(gomega.Equal("arr1-id1-fs"))
				gomega.Expect(res.Entries[3].Snapshot.SnapshotId).To(gomega.Equal("arr2-id1"))
				gomega.Expect(res.Entries[4].Snapshot.SnapshotId).To(gomega.Equal("arr2-id1-fs"))
			})
		})

		ginkgo.When("passing max entries", func() {
			ginkgo.It("should return 'n' entries and next token", func() {
				mockCalls()

				req := &csi.ListSnapshotsRequest{
					MaxEntries: 1,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(res.Entries).ToNot(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(1))
				gomega.Expect(res.Entries[0].Snapshot.SnapshotId).To(gomega.Equal("arr1-id1"))
				gomega.Expect(res.NextToken).To(gomega.Equal("1"))
			})
		})

		ginkgo.When("using next token", func() {
			ginkgo.It("should return volumes starting from token", func() {
				mockCalls()

				req := &csi.ListSnapshotsRequest{
					MaxEntries:    1,
					StartingToken: "1",
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(res.Entries).ToNot(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(1))
				gomega.Expect(res.Entries[0].Snapshot.SnapshotId).To(gomega.Equal("arr1-id2"))
				gomega.Expect(res.NextToken).To(gomega.Equal("2"))
			})
		})

		ginkgo.When("using wrong token", func() {
			ginkgo.It("should fail [not parsable]", func() {
				token := "as!512$25%!_" // #nosec G101
				req := &csi.ListSnapshotsRequest{
					MaxEntries:    1,
					StartingToken: token,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to parse StartingToken: %v into uint32", token))
			})

			ginkgo.It("shoud fail [too high]", func() {
				tokenInt := 200
				token := "200"

				mockCalls()

				req := &csi.ListSnapshotsRequest{
					MaxEntries:    1,
					StartingToken: token,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("startingToken=%d > len(generalSnapshots)=%d", tokenInt, 5))
			})
		})

		ginkgo.When("passing snapshot id", func() {
			ginkgo.It("should return existing snapshot", func() {
				clientMock.On("GetSnapshot", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID}, nil)
				req := &csi.ListSnapshotsRequest{
					SnapshotId: validBlockVolumeID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(1))
				gomega.Expect(res.Entries[0].Snapshot.SnapshotId).To(gomega.Equal(validBlockVolumeID))
			})

			ginkgo.It("should return existing snapshot [NFS]", func() {
				clientMock.On("GetFsSnapshot", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{ID: validBaseVolID}, nil)
				req := &csi.ListSnapshotsRequest{
					SnapshotId: validNfsVolumeID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(1))
				gomega.Expect(res.Entries[0].Snapshot.SnapshotId).To(gomega.Equal(validNfsVolumeID))
			})

			ginkgo.It("should return empty response", func() {
				clientMock.On("GetSnapshot", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError())

				req := &csi.ListSnapshotsRequest{
					SnapshotId: validBlockVolumeID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(0))
			})

			ginkgo.It("should return error when GetFsSnapshot call fails", func() {
				clientMock.On("GetSnapshot", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusBadRequest,
						},
					})

				req := &csi.ListSnapshotsRequest{
					SnapshotId: validBlockVolumeID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to get block snapshot"))
			})

			ginkgo.It("should return empty response [NFS]", func() {
				clientMock.On("GetFsSnapshot", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{}, gopowerstore.NewNotFoundError())

				req := &csi.ListSnapshotsRequest{
					SnapshotId: validNfsVolumeID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(0))
			})

			ginkgo.It("should return error when GetFsSnapshot call fails [NFS]", func() {
				clientMock.On("GetFsSnapshot", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusBadRequest,
						},
					})

				req := &csi.ListSnapshotsRequest{
					SnapshotId: validNfsVolumeID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to get filesystem snapshot"))
			})

			ginkgo.It("should fail [incorrect id]", func() {
				randomID := "something-random"

				ginkgo.By("checking with default array", func() {
					mockCantParseVolumeID(randomID)
				})

				req := &csi.ListSnapshotsRequest{
					SnapshotId: randomID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ListSnapshotsResponse{}))
			})

			ginkgo.It("should fail [incorrect array id]", func() {
				req := &csi.ListSnapshotsRequest{SnapshotId: invalidBlockVolumeID}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to get array with arrayID"))
			})
		})

		ginkgo.When("passing source volume id", func() {
			ginkgo.It("should return all snapshots of that volume", func() {
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.Volume{{ID: "snap-id-1"}, {ID: "snap-id-2"}}, nil)
				req := &csi.ListSnapshotsRequest{
					SourceVolumeId: validBlockVolumeID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(2))
				gomega.Expect(res.Entries[0].Snapshot.SnapshotId).To(gomega.Equal("snap-id-1"))
				gomega.Expect(res.Entries[1].Snapshot.SnapshotId).To(gomega.Equal("snap-id-2"))
			})

			ginkgo.It("should return all snapshots of the filesystem", func() {
				clientMock.On("GetFsSnapshotsByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.FileSystem{{ID: "snap-id-1"}, {ID: "snap-id-2"}}, nil)
				req := &csi.ListSnapshotsRequest{
					SourceVolumeId: validNfsVolumeID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(len(res.Entries)).To(gomega.Equal(2))
				gomega.Expect(res.Entries[0].Snapshot.SnapshotId).To(gomega.Equal("snap-id-1"))
				gomega.Expect(res.Entries[1].Snapshot.SnapshotId).To(gomega.Equal("snap-id-2"))
			})

			ginkgo.It("should fail [incorrect id]", func() {
				randomID := "something-random"

				ginkgo.By("checking with default array", func() {
					mockCantParseVolumeID(randomID)
				})

				req := &csi.ListSnapshotsRequest{
					SourceVolumeId: randomID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)
				gomega.Expect(res).To(gomega.Equal(&csi.ListSnapshotsResponse{}))
				gomega.Expect(err).To(gomega.BeNil())
			})

			ginkgo.It("should fail [incorrect array id]", func() {
				req := &csi.ListSnapshotsRequest{SourceVolumeId: invalidBlockVolumeID}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to get array with arrayID"))
			})

			ginkgo.It("should return error when GetFsSnapshotsByVolumeID call fails", func() {
				clientMock.On("GetFsSnapshotsByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.FileSystem{}, gopowerstore.NewNotFoundError())

				req := &csi.ListSnapshotsRequest{
					SourceVolumeId: validNfsVolumeID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to list filesystem snapshots"))
			})

			ginkgo.It("should return error when GetSnapshotsByVolumeID call fails", func() {
				clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.Volume{}, gopowerstore.NewNotFoundError())

				req := &csi.ListSnapshotsRequest{
					SourceVolumeId: validBlockVolumeID,
				}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to list block snapshots"))
			})
		})

		ginkgo.When("get snapshots call fails", func() {
			ginkgo.It("should fail [block]", func() {
				clientMock.On("GetSnapshots", mock.Anything).
					Return([]gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				req := &csi.ListSnapshotsRequest{}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to list block snapshots"))
			})

			ginkgo.It("should fail [NFS]", func() {
				clientMock.On("GetSnapshots", mock.Anything).Return([]gopowerstore.Volume{}, nil)
				clientMock.On("GetFsSnapshots", mock.Anything).
					Return([]gopowerstore.FileSystem{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				req := &csi.ListSnapshotsRequest{}
				res, err := ctrlSvc.ListSnapshots(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to list filesystem snapshots"))
			})
		})
	})

	ginkgo.Describe("calling GetCapacity()", func() {
		ginkgo.When("everything is ok and arrayip is provided", func() {
			ginkgo.It("should succeed", func() {
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetCapacity", mock.Anything).Return(int64(123123123), nil)
				clientMock.On("GetMaxVolumeSize", mock.Anything).Return(int64(-1), nil)
				req := &csi.GetCapacityRequest{
					Parameters: map[string]string{
						"arrayIP": "192.168.0.1",
					},
				}
				res, err := ctrlSvc.GetCapacity(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.AvailableCapacity).To(gomega.Equal(int64(123123123)))
			})
		})

		ginkgo.When("everything is ok and array ip is not provided", func() {
			ginkgo.It("should succeed", func() {
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetCapacity", mock.Anything).Return(int64(123123123), nil)
				clientMock.On("GetMaxVolumeSize", mock.Anything).Return(int64(-1), nil)
				req := &csi.GetCapacityRequest{
					Parameters: map[string]string{},
				}
				res, err := ctrlSvc.GetCapacity(context.Background(), req)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.AvailableCapacity).To(gomega.Equal(int64(123123123)))
			})
		})

		ginkgo.When("wrong arrayIP in params", func() {
			ginkgo.It("should fail with predefined errmsg", func() {
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetCapacity", mock.Anything).Return(int64(123123123), nil)
				clientMock.On("GetMaxVolumeSize", mock.Anything).Return(int64(-1), nil)
				req := &csi.GetCapacityRequest{
					Parameters: map[string]string{
						"arrayID": "10.10.10.10",
					},
				}
				res, err := ctrlSvc.GetCapacity(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't find array with provided id 10.10.10.10"))
			})
		})

		ginkgo.When("everything is correct, but API failed", func() {
			ginkgo.It("should fail with predefined errmsg", func() {
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetCapacity", mock.Anything).Return(int64(123123123), errors.New("APIErrorUnexpected"))
				clientMock.On("GetMaxVolumeSize", mock.Anything).Return(int64(-1), nil)
				req := &csi.GetCapacityRequest{
					Parameters: map[string]string{
						"arrayIP": "192.168.0.1",
					},
				}
				res, err := ctrlSvc.GetCapacity(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("APIErrorUnexpected"))
			})
		})

		ginkgo.When("everything is correct, but GetMaxVolumeSize API failed", func() {
			ginkgo.It("MaximumVolumeSize should not be set in the response", func() {
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetCapacity", mock.Anything).Return(int64(123123123), nil)
				req := &csi.GetCapacityRequest{
					Parameters: map[string]string{},
				}
				clientMock.On("GetMaxVolumeSize", mock.Anything).Return(int64(-1), errors.New("APIErrorUnexpected"))

				res, err := ctrlSvc.GetCapacity(context.Background(), req)
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("negative MaximumVolumeSize", func() {
			ginkgo.It("MaximumVolumeSize should not be set in the response", func() {
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetCapacity", mock.Anything).Return(int64(123123123), nil)
				req := &csi.GetCapacityRequest{
					Parameters: map[string]string{},
				}
				clientMock.On("GetMaxVolumeSize", mock.Anything).Return(int64(-1), nil)

				res, err := ctrlSvc.GetCapacity(context.Background(), req)
				gomega.Expect(res.MaximumVolumeSize).To(gomega.BeNil())
				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("non negative MaximumVolumeSize", func() {
			ginkgo.It("MaximumVolumeSize should be set in the response", func() {
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetCapacity", mock.Anything).Return(int64(123123123), nil)
				req := &csi.GetCapacityRequest{
					Parameters: map[string]string{},
				}
				clientMock.On("GetMaxVolumeSize", mock.Anything).Return(int64(100000), nil)
				res, err := ctrlSvc.GetCapacity(context.Background(), req)

				gomega.Expect(res.MaximumVolumeSize).ToNot(gomega.BeNil())
				gomega.Expect(err).To(gomega.BeNil())
			})
		})
	})

	ginkgo.Describe("calling ValidateVolumeCapabilities()", func() {
		ginkgo.BeforeEach(func() { clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{}, nil) })

		ginkgo.When("everything is correct. Mode = SNW,block", func() {
			ginkgo.It("should succeed", func() {
				block := new(csi.VolumeCapability_BlockVolume)
				accessType := new(csi.VolumeCapability_Block)
				accessType.Block = block
				res, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      validBlockVolumeID,
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER},
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Confirmed).NotTo(gomega.BeNil())
			})
		})

		ginkgo.When("everything is correct. Mode = SNRO,block", func() {
			ginkgo.It("should succeed", func() {
				block := new(csi.VolumeCapability_BlockVolume)
				accessType := new(csi.VolumeCapability_Block)
				accessType.Block = block
				res, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      validBlockVolumeID,
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY},
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Confirmed).NotTo(gomega.BeNil())
			})
		})

		ginkgo.When("everything is correct. Mode = MNRO,block", func() {
			ginkgo.It("should succeed", func() {
				block := new(csi.VolumeCapability_BlockVolume)
				accessType := new(csi.VolumeCapability_Block)
				accessType.Block = block
				res, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      validBlockVolumeID,
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY},
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Confirmed).NotTo(gomega.BeNil())
			})
		})

		ginkgo.When("everything is correct. Mode = MNSW,block", func() {
			ginkgo.It("should succeed", func() {
				block := new(csi.VolumeCapability_BlockVolume)
				accessType := new(csi.VolumeCapability_Block)
				accessType.Block = block
				res, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      validBlockVolumeID,
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_SINGLE_WRITER},
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Confirmed).NotTo(gomega.BeNil())
			})
		})

		ginkgo.When("everything is correct. Mode = MNMW,block", func() {
			ginkgo.It("should fail", func() {
				block := new(csi.VolumeCapability_BlockVolume)
				accessType := new(csi.VolumeCapability_Block)
				accessType.Block = block
				res, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      validBlockVolumeID,
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER},
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Confirmed).NotTo(gomega.BeNil())
			})
		})

		ginkgo.When("wrong pair of AM and AT. Mode = MNMW,mount", func() {
			ginkgo.It("should fail", func() {
				mount := new(csi.VolumeCapability_MountVolume)
				accessType := new(csi.VolumeCapability_Mount)
				accessType.Mount = mount
				res, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      validBlockVolumeID,
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER},
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res.Confirmed).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("multi-node with writer(s) only supported for block access type"))
			})
		})

		ginkgo.When("wrong AT is given", func() {
			ginkgo.It("should fail", func() {
				accessType := new(csi.VolumeCapability_Mount)
				accessType.Mount = nil
				res, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      validBlockVolumeID,
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER},
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res.Confirmed).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unknown access type is not Block or Mount"))
			})
		})

		ginkgo.When("AM is nil", func() {
			ginkgo.It("should fail", func() {
				mount := new(csi.VolumeCapability_MountVolume)
				accessType := new(csi.VolumeCapability_Mount)
				accessType.Mount = mount
				res, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      validBlockVolumeID,
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_UNKNOWN},
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res.Confirmed).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("access mode cannot be UNKNOWN"))
			})
		})

		ginkgo.When("resource ID is null", func() {
			ginkgo.It("should fail", func() {
				mount := new(csi.VolumeCapability_MountVolume)
				accessType := new(csi.VolumeCapability_Mount)
				accessType.Mount = mount
				_, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      "",
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_UNKNOWN},
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("No such volume"))
			})
		})

		ginkgo.When("NFS volume is validated successfully", func() {
			ginkgo.It("should succeed", func() {
				clientMock.On("GetFS", mock.Anything, mock.Anything).Return(gopowerstore.FileSystem{}, nil)
				mount := new(csi.VolumeCapability_MountVolume)
				accessType := new(csi.VolumeCapability_Mount)
				accessType.Mount = mount
				res, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      validNfsVolumeID,
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER},
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Confirmed).NotTo(gomega.BeNil())
			})
		})

		ginkgo.When("AccessMode is nil", func() {
			ginkgo.It("should succeed and skip capability", func() {
				mount := new(csi.VolumeCapability_MountVolume)
				accessType := new(csi.VolumeCapability_Mount)
				accessType.Mount = mount
				res, err := ctrlSvc.ValidateVolumeCapabilities(context.Background(), &csi.ValidateVolumeCapabilitiesRequest{
					VolumeId:      validBlockVolumeID,
					VolumeContext: nil,
					VolumeCapabilities: []*csi.VolumeCapability{
						{
							AccessMode: nil,
							AccessType: accessType,
						},
					},
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.Confirmed).NotTo(gomega.BeNil())
			})
		})
	})

	ginkgo.Describe("calling ControllerGetCapabilities()", func() {
		ginkgo.When("plugin functions correctly with health monitor capabilities", func() {
			ginkgo.It("should return supported capabilities", func() {
				_ = csictx.Setenv(context.Background(), identifiers.EnvIsHealthMonitorEnabled, "true")
				_ = ctrlSvc.Init()
				res, err := ctrlSvc.ControllerGetCapabilities(context.Background(), &csi.ControllerGetCapabilitiesRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerGetCapabilitiesResponse{
					Capabilities: []*csi.ControllerServiceCapability{
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_CREATE_DELETE_VOLUME,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_PUBLISH_UNPUBLISH_VOLUME,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_GET_CAPACITY,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_CREATE_DELETE_SNAPSHOT,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_LIST_SNAPSHOTS,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_CLONE_VOLUME,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_EXPAND_VOLUME,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_SINGLE_NODE_MULTI_WRITER,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_MODIFY_VOLUME,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_GET_VOLUME,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_LIST_VOLUMES,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_LIST_VOLUMES_PUBLISHED_NODES,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_VOLUME_CONDITION,
								},
							},
						},
					},
				}))
			})
		})
		ginkgo.When("plugin functions correctly without health monitor capabilities", func() {
			ginkgo.It("should return supported capabilities", func() {
				_ = csictx.Setenv(context.Background(), identifiers.EnvIsHealthMonitorEnabled, "false")
				_ = ctrlSvc.Init()
				res, err := ctrlSvc.ControllerGetCapabilities(context.Background(), &csi.ControllerGetCapabilitiesRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerGetCapabilitiesResponse{
					Capabilities: []*csi.ControllerServiceCapability{
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_CREATE_DELETE_VOLUME,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_PUBLISH_UNPUBLISH_VOLUME,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_GET_CAPACITY,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_CREATE_DELETE_SNAPSHOT,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_LIST_SNAPSHOTS,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_CLONE_VOLUME,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_EXPAND_VOLUME,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_SINGLE_NODE_MULTI_WRITER,
								},
							},
						},
						{
							Type: &csi.ControllerServiceCapability_Rpc{
								Rpc: &csi.ControllerServiceCapability_RPC{
									Type: csi.ControllerServiceCapability_RPC_MODIFY_VOLUME,
								},
							},
						},
					},
				}))
			})
		})
	})

	ginkgo.Describe("calling DiscoverStorageProtectionGroup", func() {
		ginkgo.When("get info about protection group", func() {
			getLocalAndRemoteParams := func(localSystemName string, localAddress string,
				remoteSystemName string, remoteAddress string,
				remoteSerialNumber string, volumeGroupName string,
			) (map[string]string, map[string]string) {
				localParams := map[string]string{
					"globalID":                localAddress,
					"systemName":              localSystemName,
					"managementAddress":       localAddress,
					"remoteSystemName":        remoteSystemName,
					"remoteManagementAddress": remoteAddress,
					"remoteGlobalID":          remoteSerialNumber,
					"VolumeGroupName":         volumeGroupName,
				}

				remoteParams := map[string]string{
					"globalID":                remoteSerialNumber,
					"systemName":              remoteSystemName,
					"managementAddress":       remoteAddress,
					"remoteSystemName":        localSystemName,
					"remoteManagementAddress": localAddress,
					"VolumeGroupName":         volumeGroupName,
				}

				return localParams, remoteParams
			}

			ginkgo.It("should successfully discover protection group if everything is ok", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{{ID: validGroupID, Name: validVolumeGroupName}}}, nil)

				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validGroupID).
					Return(gopowerstore.ReplicationSession{
						RemoteSystemID:   validRemoteSystemID,
						LocalResourceID:  validGroupID,
						RemoteResourceID: validRemoteGroupID,
						StorageElementPairs: []gopowerstore.StorageElementPair{{
							LocalStorageElementID:  validBaseVolID,
							RemoteStorageElementID: validRemoteVolID,
						}},
					}, nil)

				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName, ManagementAddress: firstValidID}, nil)

				clientMock.On("GetRemoteSystem", mock.Anything, validRemoteSystemID).
					Return(gopowerstore.RemoteSystem{
						Name:              validRemoteSystemName,
						ManagementAddress: secondValidID,
						SerialNumber:      validRemoteSystemGlobalID,
					}, nil)

				req := &csiext.CreateStorageProtectionGroupRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/" + "iscsi",
				}

				res, err := ctrlSvc.CreateStorageProtectionGroup(context.Background(), req)

				localParams, remoteParams := getLocalAndRemoteParams(validClusterName, firstValidID,
					validRemoteSystemName, secondValidID, validRemoteSystemGlobalID, validVolumeGroupName)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csiext.CreateStorageProtectionGroupResponse{
					LocalProtectionGroupId:          validGroupID,
					RemoteProtectionGroupId:         validRemoteGroupID,
					LocalProtectionGroupAttributes:  localParams,
					RemoteProtectionGroupAttributes: remoteParams,
				}))
			})

			ginkgo.It("should fail if volume doesn't exists", func() {
				req := &csiext.CreateStorageProtectionGroupRequest{
					VolumeHandle: "",
				}

				res, err := ctrlSvc.CreateStorageProtectionGroup(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume ID is required"))
			})

			ginkgo.It("should fail if volume is single", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{}, gopowerstore.APIError{})
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName}, nil)
				req := &csiext.CreateStorageProtectionGroupRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/" + "iscsi",
				}

				res, err := ctrlSvc.CreateStorageProtectionGroup(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
			})

			ginkgo.It("should fail when volume group not in replication session", func() {
				// policy with replication rule not assigned
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{{ID: validGroupID}}}, nil)

				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validGroupID).
					Return(gopowerstore.ReplicationSession{}, gopowerstore.APIError{})
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName}, nil)

				req := &csiext.CreateStorageProtectionGroupRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/" + "iscsi",
				}

				res, err := ctrlSvc.CreateStorageProtectionGroup(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
			})
		})
	})

	ginkgo.Describe("calling CreateRemoteVolume", func() {
		ginkgo.When("creating remote volume", func() {
			ginkgo.It("should return info if everything is ok", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{{ID: validGroupID}}}, nil)

				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validGroupID).
					Return(gopowerstore.ReplicationSession{
						LocalResourceID:  validGroupID,
						RemoteResourceID: validRemoteGroupID,
						RemoteSystemID:   validRemoteSystemID,
						StorageElementPairs: []gopowerstore.StorageElementPair{
							{
								LocalStorageElementID:  validBaseVolID,
								RemoteStorageElementID: validRemoteVolID,
							},
						},
					}, nil)

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil)

				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName}, nil)

				clientMock.On("GetRemoteSystem", mock.Anything, validRemoteSystemID).
					Return(gopowerstore.RemoteSystem{Name: validRemoteSystemName, ManagementAddress: secondValidID, ID: validRemoteSystemID, SerialNumber: validRemoteSystemGlobalID}, nil)

				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/" + "iscsi",
				}

				res, err := ctrlSvc.CreateRemoteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(
					&csiext.CreateRemoteVolumeResponse{RemoteVolume: &csiext.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      validRemoteVolID + "/" + validRemoteSystemGlobalID + "/" + "iscsi",
						VolumeContext: map[string]string{
							"remoteSystem":      validClusterName,
							"managementAddress": secondValidID,
							"arrayID":           validRemoteSystemGlobalID,
						},
					}},
				))
			})
			ginkgo.It("should fail if volume id is empty", func() {
				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: "",
				}

				res, err := ctrlSvc.CreateRemoteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume ID is required"))
			})

			ginkgo.It("should fail if volume not in volumeGroup", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{}, gopowerstore.APIError{})

				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/" + "iscsi",
				}

				res, err := ctrlSvc.CreateRemoteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
			})

			ginkgo.It("should fail if parent volume group not replicated", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{}, gopowerstore.APIError{})

				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validGroupID).
					Return(gopowerstore.ReplicationSession{}, gopowerstore.APIError{})

				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/" + "iscsi",
				}
				res, err := ctrlSvc.CreateRemoteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
			})

			ginkgo.It("should fail if volume group not synced yet", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{{ID: validGroupID}}}, nil)

				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validGroupID).
					Return(gopowerstore.ReplicationSession{
						LocalResourceID:     validGroupID,
						RemoteResourceID:    validRemoteGroupID,
						RemoteSystemID:      validRemoteSystemID,
						StorageElementPairs: []gopowerstore.StorageElementPair{},
					}, nil)

				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/" + "iscsi",
				}
				res, err := ctrlSvc.CreateRemoteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(
					fmt.Sprintf("couldn't find volume id %s in storage element pairs of replication session", validBaseVolID),
				))
			})

			ginkgo.It("should fail if the array id is nil", func() {
				// create volume handle with nil array ID
				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/" + "/" + "iscsi",
				}
				res, err := ctrlSvc.CreateRemoteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(
					"failed to find array with given IP",
				))
			})

			ginkgo.It("should fail if a volume group does not exist for the volume", func() {
				// return an empty volume group
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil)

				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/" + "iscsi",
				}
				res, err := ctrlSvc.CreateRemoteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring(
					"replication of volumes that aren't assigned to group is not implemented yet",
				))
			})
			ginkgo.It("should fail if cluster retrieval fails", func() {
				clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).
					Return(gopowerstore.VolumeGroups{VolumeGroup: []gopowerstore.VolumeGroup{{ID: validGroupID}}}, nil)

				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validGroupID).
					Return(gopowerstore.ReplicationSession{
						LocalResourceID:  validGroupID,
						RemoteResourceID: validRemoteGroupID,
						RemoteSystemID:   validRemoteSystemID,
						StorageElementPairs: []gopowerstore.StorageElementPair{{
							LocalStorageElementID:  validBaseVolID,
							RemoteStorageElementID: validRemoteVolID,
						}},
					}, nil)

				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil)

				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{}, errors.New("cluster not found"))

				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/" + "iscsi",
				}
				res, err := ctrlSvc.CreateRemoteVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("cluster not found"))
			})
			ginkgo.It("should return info if everything is ok for NFS", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolID).Return(gopowerstore.FileSystem{ID: validBaseVolID}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).Return(gopowerstore.NFSExport{ID: validNasID}, nil)

				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.ReplicationSession{
						LocalResourceID:  validNfsVolumeID,
						RemoteResourceID: validRemoteGroupID,
						RemoteSystemID:   validRemoteSystemID,
						StorageElementPairs: []gopowerstore.StorageElementPair{
							{
								LocalStorageElementID:  validBaseVolID,
								RemoteStorageElementID: validRemoteVolID,
							},
						},
					}, nil)

				clientMock.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{Name: validClusterName}, nil)

				clientMock.On("GetRemoteSystem", mock.Anything, validRemoteSystemID).Return(gopowerstore.RemoteSystem{
					Name:              validRemoteSystemName,
					ManagementAddress: secondValidID,
					ID:                validRemoteSystemID,
					SerialNumber:      validRemoteSystemGlobalID,
				}, nil)

				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/" + "nfs",
				}

				res, err := ctrlSvc.CreateRemoteVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csiext.CreateRemoteVolumeResponse{RemoteVolume: &csiext.Volume{
					CapacityBytes: 0,
					VolumeId:      validBaseVolID + "/" + validRemoteSystemGlobalID + "/" + "nfs",
					VolumeContext: map[string]string{
						"remoteSystem":      validClusterName,
						"managementAddress": secondValidID,
						"arrayID":           validRemoteSystemGlobalID,
					},
				}}))
			})
			ginkgo.It("should handle error when NFS export retrieval fails and create a new export", func() {
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{}, errors.New("NFS export not found")).Once()

				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{ID: validBaseVolID, Name: "fs_name"}, nil)

				clientMock.On("CreateNFSExport", mock.Anything, mock.MatchedBy(func(req *gopowerstore.NFSExportCreate) bool {
					return req != nil &&
						req.FileSystemID == validBaseVolID &&
						req.Name == "auto_export_"+validBaseVolID[:8] &&
						req.Path == "/fs_name"
				})).Return(gopowerstore.CreateResponse{ID: "new-export-id"}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{ID: "new-export-id"}, nil).Once()
				clientMock.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{Name: validClusterName}, nil)

				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).
					Return(gopowerstore.ReplicationSession{
						RemoteSystemID:   validRemoteSystemID,
						LocalResourceID:  validBaseVolID,
						RemoteResourceID: validRemoteGroupID,
					}, nil)

				clientMock.On("GetRemoteSystem", mock.Anything, validRemoteSystemID).
					Return(gopowerstore.RemoteSystem{
						Name:              "remote-system",
						ManagementAddress: "10.0.0.2",
						SerialNumber:      "RSN-999",
					}, nil)

				arr := &array.PowerStoreArray{Client: clientMock}
				// reuse the existing test controller and inject the test array into its Arrays map
				arrays := ctrlSvc.Arrays()
				arrays["array-id"] = arr
				ctrlSvc.SetArrays(arrays)

				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/array-id/nfs",
				}

				res, err := ctrlSvc.CreateRemoteVolume(context.TODO(), req)

				gomega.Expect(err).ToNot(gomega.HaveOccurred())
				gomega.Expect(res).ToNot(gomega.BeNil())
				gomega.Expect(res.GetRemoteVolume().GetVolumeContext()["replication.NasServerID"]).To(gomega.Equal(""))
			})
			ginkgo.It("should return error when CreateNFSExport fails", func() {
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{}, gopowerstore.NewNotFoundError()).Once()

				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{ID: validBaseVolID, Name: "fs_name"}, nil)

				clientMock.On("CreateNFSExport", mock.Anything, mock.AnythingOfType("*gopowerstore.NFSExportCreate")).
					Return(gopowerstore.CreateResponse{}, errors.New("mock export creation failure"))

				arr := &array.PowerStoreArray{Client: clientMock}
				// reuse the existing test controller and inject the test array into its Arrays map
				arrays := ctrlSvc.Arrays()
				arrays["array-id"] = arr
				ctrlSvc.SetArrays(arrays)
				controller := ctrlSvc

				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/array-id/nfs",
				}

				res, err := controller.CreateRemoteVolume(context.TODO(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.Internal))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to create NFS export"))
			})
			ginkgo.It("should return error when replication session is not found", func() {
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{ID: "export-id"}, nil)

				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).
					Return(gopowerstore.ReplicationSession{}, errors.New("replication session not found"))

				arr := &array.PowerStoreArray{Client: clientMock}
				arrays := ctrlSvc.Arrays()
				arrays["array-id"] = arr
				ctrlSvc.SetArrays(arrays)
				controller := ctrlSvc

				req := &csiext.CreateRemoteVolumeRequest{
					VolumeHandle: validBaseVolID + "/array-id/nfs",
				}

				res, err := controller.CreateRemoteVolume(context.TODO(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.Internal))
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("no replication session found"))
			})
			ginkgo.It("should create storage protection group for NFS volume", func() {
				// Setup mocks
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{ID: validNasID}, nil)

				clientMock.On("GetReplicationSessionByLocalResourceID", mock.Anything, validBaseVolID).
					Return(gopowerstore.ReplicationSession{
						LocalResourceID:  validBaseVolID,
						RemoteResourceID: validRemoteGroupID,
						RemoteSystemID:   validRemoteSystemID,
						StorageElementPairs: []gopowerstore.StorageElementPair{
							{
								LocalStorageElementID:  validBaseVolID,
								RemoteStorageElementID: validRemoteVolID,
							},
						},
					}, nil)

				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{Name: validClusterName}, nil)

				clientMock.On("GetRemoteSystem", mock.Anything, validRemoteSystemID).
					Return(gopowerstore.RemoteSystem{
						Name:              validRemoteSystemName,
						ManagementAddress: secondValidID,
						ID:                validRemoteSystemID,
						SerialNumber:      validRemoteSystemGlobalID,
					}, nil)

				req := &csiext.CreateStorageProtectionGroupRequest{
					VolumeHandle: validBaseVolID + "/" + firstValidID + "/nfs",
				}

				res, err := ctrlSvc.CreateStorageProtectionGroup(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.LocalProtectionGroupAttributes).To(gomega.HaveKeyWithValue("systemName", "localSystemName"))
				gomega.Expect(res.RemoteProtectionGroupAttributes).To(gomega.HaveKeyWithValue("remoteSystemName", "localSystemName"))
			})
		})
	})
	ginkgo.Describe("calling EnsureProtectionPolicyExists", func() {
		ginkgo.When("ensure protection policy exists", func() {
			ginkgo.It("should failed if remote system not in list", func() {
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).
					Return(gopowerstore.RemoteSystem{}, gopowerstore.NewHostIsNotExistError())

				_, err := EnsureProtectionPolicyExists(context.Background(), ctrlSvc.DefaultArray(),
					validGroupName, validRemoteSystemName, validRPO)
				gomega.Expect(err).ToNot(gomega.BeNil())
			})

			ginkgo.It("should return existing policy", func() {
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).
					Return(gopowerstore.RemoteSystem{ID: validRemoteSystemID, Name: validRemoteSystemName}, nil)

				clientMock.On("GetProtectionPolicyByName", mock.Anything, validPolicyName).
					Return(gopowerstore.ProtectionPolicy{ID: validPolicyID, Name: validPolicyName}, nil)

				res, err := EnsureProtectionPolicyExists(context.Background(), ctrlSvc.DefaultArray(),
					validGroupName, validRemoteSystemName, validRPO)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(validPolicyID))
			})

			ginkgo.It("should successfully create new policy with existing rule", func() {
				clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).
					Return(gopowerstore.RemoteSystem{ID: validRemoteSystemID, Name: validRemoteSystemName}, nil)

				clientMock.On("GetProtectionPolicyByName", mock.Anything, validPolicyName).
					Return(gopowerstore.ProtectionPolicy{}, gopowerstore.APIError{})

				clientMock.On("GetReplicationRuleByName", mock.Anything, validRuleName).
					Return(gopowerstore.ReplicationRule{ID: validRuleID}, nil)

				clientMock.On("CreateProtectionPolicy", mock.Anything,
					&gopowerstore.ProtectionPolicyCreate{
						Name:               validPolicyName,
						ReplicationRuleIDs: []string{validRuleID},
					}).Return(gopowerstore.CreateResponse{ID: validPolicyID}, nil)
				res, err := EnsureProtectionPolicyExists(context.Background(), ctrlSvc.DefaultArray(),
					validGroupName, validRemoteSystemName, validRPO)
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(validPolicyID))
			})
		})
	})

	ginkgo.Describe("calling EnsureReplicationRuleExists", func() {
		ginkgo.When("ensure replication rule exists", func() {
			ginkgo.It("should successfully create new rule if it doesn't exists", func() {
				clientMock.On("GetReplicationRuleByName", mock.Anything, validRuleName).
					Return(gopowerstore.ReplicationRule{ID: validRuleID}, gopowerstore.APIError{})

				clientMock.On(
					"CreateReplicationRule", mock.Anything,
					&gopowerstore.ReplicationRuleCreate{
						Name:           validRuleName,
						Rpo:            validRPO,
						RemoteSystemID: validRemoteSystemID,
					},
				).Return(gopowerstore.CreateResponse{ID: validRuleID}, nil)

				res, err := EnsureReplicationRuleExists(context.Background(), ctrlSvc.DefaultArray(),
					validGroupName, validRemoteSystemID, gopowerstore.RpoFiveMinutes)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(validRuleID))
			})

			ginkgo.It("should return existing rule", func() {
				clientMock.On("GetReplicationRuleByName", mock.Anything, validRuleName).
					Return(gopowerstore.ReplicationRule{ID: validRuleID}, nil)

				res, err := EnsureReplicationRuleExists(context.Background(), ctrlSvc.DefaultArray(),
					validGroupName, validRemoteSystemID, validRPO)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(validRuleID))
			})

			ginkgo.It("should fail to create a replication rule", func() {
				clientMock.On("GetReplicationRuleByName", mock.Anything, validRuleName).Return(
					gopowerstore.ReplicationRule{ID: validRuleID},
					gopowerstore.NewNotFoundError(),
				)

				// generic error
				apiErr := gopowerstore.NewAPIError()
				apiErr.Message = "injected api error"

				clientMock.On(
					"CreateReplicationRule", mock.Anything,
					&gopowerstore.ReplicationRuleCreate{
						Name:           validRuleName,
						Rpo:            validRPO,
						RemoteSystemID: validRemoteSystemID,
					},
				).Return(gopowerstore.CreateResponse{}, gopowerstore.WrapErr(apiErr))

				res, err := EnsureReplicationRuleExists(context.Background(), ctrlSvc.DefaultArray(),
					validGroupName, validRemoteSystemID, validRPO)

				gomega.Expect(res).To(gomega.BeEmpty())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't create replication rule"))
			})
		})
	})

	ginkgo.Describe("calling ControllerGetVolume", func() {
		ginkgo.When("normal block volume exists on array", func() {
			ginkgo.It("should successfully get the volume", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, State: gopowerstore.VolumeStateEnumReady}, nil)

				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID}}, nil).Once()

				clientMock.On("GetHost", mock.Anything, validHostID).Return(gopowerstore.Host{ID: validHostID, Name: validHostName}, nil)

				req := &csi.ControllerGetVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerGetVolumeResponse{
					Volume: &csi.Volume{
						VolumeId: validBaseVolID,
					},
					Status: &csi.ControllerGetVolumeResponse_VolumeStatus{
						PublishedNodeIds: []string{validHostName},
						VolumeCondition: &csi.VolumeCondition{
							Abnormal: false,
							Message:  "",
						},
					},
				}))
			})
		})

		ginkgo.When("normal block volume exists on array with different state", func() {
			ginkgo.It("should fail", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, State: gopowerstore.VolumeStateEnumInitializing}, nil)

				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID}}, nil).Once()

				clientMock.On("GetHost", mock.Anything, validHostID).Return(gopowerstore.Host{ID: validHostID, Name: validHostName}, nil)

				req := &csi.ControllerGetVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerGetVolumeResponse{
					Volume: &csi.Volume{
						VolumeId: validBaseVolID,
					},
					Status: &csi.ControllerGetVolumeResponse_VolumeStatus{
						PublishedNodeIds: []string{validHostName},
						VolumeCondition: &csi.VolumeCondition{
							Abnormal: true,
							Message:  fmt.Sprintf("Volume %s is in Initializing state", validBaseVolID),
						},
					},
				}))
			})
		})

		ginkgo.When("normal block volume does not exist on array", func() {
			ginkgo.It("should fail", func() {
				var hosts []string
				clientMock.On("GetVolume", mock.Anything, mock.Anything).
					Return(gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				req := &csi.ControllerGetVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerGetVolumeResponse{
					Volume: &csi.Volume{
						VolumeId: validBaseVolID,
					},
					Status: &csi.ControllerGetVolumeResponse_VolumeStatus{
						PublishedNodeIds: hosts,
						VolumeCondition: &csi.VolumeCondition{
							Abnormal: true,
							Message:  fmt.Sprintf("Volume %s is not found", validBaseVolID),
						},
					},
				}))
			})
		})

		ginkgo.When("normal filesystem exists on array", func() {
			ginkgo.It("should successfully get the filesystem", func() {
				var hosts []string
				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{ID: validBaseVolID}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{}, nil)

				req := &csi.ControllerGetVolumeRequest{VolumeId: validNfsVolumeID}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerGetVolumeResponse{
					Volume: &csi.Volume{
						VolumeId: validBaseVolID,
					},
					Status: &csi.ControllerGetVolumeResponse_VolumeStatus{
						PublishedNodeIds: hosts,
						VolumeCondition: &csi.VolumeCondition{
							Abnormal: false,
							Message:  "",
						},
					},
				}))
			})
		})

		ginkgo.When("filesystem does not exist on array", func() {
			ginkgo.It("should fail", func() {
				var hosts []string
				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{}, nil)

				req := &csi.ControllerGetVolumeRequest{VolumeId: validNfsVolumeID}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.ControllerGetVolumeResponse{
					Volume: &csi.Volume{
						VolumeId: validBaseVolID,
					},
					Status: &csi.ControllerGetVolumeResponse_VolumeStatus{
						PublishedNodeIds: hosts,
						VolumeCondition: &csi.VolumeCondition{
							Abnormal: true,
							Message:  fmt.Sprintf("Filesystem %s is not found", validBaseVolID),
						},
					},
				}))
			})
		})

		ginkgo.When("volume id is empty", func() {
			ginkgo.It("should fail", func() {
				req := &csi.ControllerGetVolumeRequest{VolumeId: ""}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to parse the volume id"))
			})
		})

		ginkgo.When("block API call fails", func() {
			ginkgo.It("should fail [GetVolume]", func() {
				clientMock.On("GetVolume", mock.Anything, mock.Anything).
					Return(gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusBadRequest},
					})

				req := &csi.ControllerGetVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find volume"))
			})

			ginkgo.It("should fail [GetHostVolumeMappingByVolumeID]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, State: gopowerstore.VolumeStateEnumReady}, nil)

				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusBadRequest},
					})

				req := &csi.ControllerGetVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to get host volume mapping for volume"))
			})

			ginkgo.It("should fail [GetHost]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolID).
					Return(gopowerstore.Volume{ID: validBaseVolID, State: gopowerstore.VolumeStateEnumReady}, nil)

				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolID).
					Return([]gopowerstore.HostVolumeMapping{{HostID: validHostID}}, nil).Once()

				clientMock.On("GetHost", mock.Anything, validHostID).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusBadRequest},
					})

				req := &csi.ControllerGetVolumeRequest{VolumeId: validBlockVolumeID}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to get host"))
			})
		})

		ginkgo.When("filesystem API call fails", func() {
			ginkgo.It("should fail [GetFS]", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusBadRequest},
					})

				req := &csi.ControllerGetVolumeRequest{VolumeId: validNfsVolumeID}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find filesystem"))
			})

			ginkgo.It("should fail [GetNFSExportByFileSystemID]", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolID).
					Return(gopowerstore.FileSystem{ID: validBaseVolID}, nil)

				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolID).
					Return(gopowerstore.NFSExport{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusBadRequest},
					})

				req := &csi.ControllerGetVolumeRequest{VolumeId: validNfsVolumeID}
				res, err := ctrlSvc.ControllerGetVolume(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find nfs export for filesystem"))
			})
		})
	})
})

func getTypicalCreateVolumeRequest(name string, size int64) *csi.CreateVolumeRequest {
	req := new(csi.CreateVolumeRequest)
	params := make(map[string]string)
	req.Parameters = params
	req.Name = name
	capacityRange := new(csi.CapacityRange)
	capacityRange.RequiredBytes = size
	capacityRange.LimitBytes = size * 2
	req.CapacityRange = capacityRange
	block := new(csi.VolumeCapability_BlockVolume)
	capability := new(csi.VolumeCapability)
	accessType := new(csi.VolumeCapability_Block)
	accessType.Block = block
	capability.AccessType = accessType
	accessMode := new(csi.VolumeCapability_AccessMode)
	accessMode.Mode = csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER
	capability.AccessMode = accessMode
	capabilities := make([]*csi.VolumeCapability, 0)
	capabilities = append(capabilities, capability)
	req.VolumeCapabilities = capabilities

	return req
}

func getTypicalControllerExpandRequest(volid string, size int64) *csi.ControllerExpandVolumeRequest {
	return &csi.ControllerExpandVolumeRequest{
		VolumeId: volid,
		CapacityRange: &csi.CapacityRange{
			RequiredBytes: size,
			LimitBytes:    MaxVolumeSizeBytes,
		},
	}
}

func getVolumeCapabilityNFS() *csi.VolumeCapability {
	accessMode := new(csi.VolumeCapability_AccessMode)
	accessMode.Mode = csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER
	accessType := new(csi.VolumeCapability_Mount)
	mountVolume := new(csi.VolumeCapability_MountVolume)
	mountVolume.FsType = "nfs"
	accessType.Mount = mountVolume
	capability := new(csi.VolumeCapability)
	capability.AccessMode = accessMode
	capability.AccessType = accessType
	return capability
}

func getTypicalCreateVolumeNFSRequest(name string, size int64) *csi.CreateVolumeRequest {
	req := new(csi.CreateVolumeRequest)
	params := make(map[string]string)
	req.Parameters = params
	req.Name = name

	capacityRange := new(csi.CapacityRange)
	capacityRange.RequiredBytes = size
	capacityRange.LimitBytes = size * 2
	req.CapacityRange = capacityRange

	capabilities := make([]*csi.VolumeCapability, 0)
	capabilities = append(capabilities, getVolumeCapabilityNFS())
	req.VolumeCapabilities = capabilities

	nfsTopology := &csi.Topology{Segments: map[string]string{identifiers.Name + "/" + ctrlSvc.Arrays()[secondValidID].GetIP() + "-nfs": "true"}}
	preferred := []*csi.Topology{nfsTopology}
	accessibilityRequirements := &csi.TopologyRequirement{Preferred: preferred}
	req.AccessibilityRequirements = accessibilityRequirements
	return req
}

func getTypicalControllerPublishVolumeRequest(access, nodeID, volumeID string) *csi.ControllerPublishVolumeRequest {
	capability := new(csi.VolumeCapability)
	accessMode := new(csi.VolumeCapability_AccessMode)
	switch access {
	case "single-writer":
		accessMode.Mode = csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER
	case "multiple-reader":
		accessMode.Mode = csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY
	case "multiple-writer":
		accessMode.Mode = csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER
	case "unknown":
		accessMode.Mode = csi.VolumeCapability_AccessMode_UNKNOWN
	}
	capability.AccessMode = accessMode

	block := new(csi.VolumeCapability_BlockVolume)
	accessType := new(csi.VolumeCapability_Block)
	accessType.Block = block
	capability.AccessType = accessType

	fmt.Printf("capability.AccessType %v\n", capability.AccessType)
	fmt.Printf("capability.AccessMode %v\n", capability.AccessMode)

	req := new(csi.ControllerPublishVolumeRequest)
	req.VolumeId = volumeID
	req.NodeId = nodeID
	req.Readonly = false
	req.VolumeCapability = capability
	return req
}

func EnsureProtectionPolicyExistsMock() {
	// start ensure protection policy exists
	clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(gopowerstore.RemoteSystem{
		Name: validRemoteSystemName,
		ID:   validRemoteSystemID,
	}, nil)

	clientMock.On("GetProtectionPolicyByName", mock.Anything, validPolicyName).
		Return(gopowerstore.ProtectionPolicy{ID: validPolicyID}, nil)
}

func EnsureProtectionPolicyExistsMockSync() {
	// start ensure protection policy exists
	clientMock.On("GetRemoteSystemByName", mock.Anything, validRemoteSystemName).Return(gopowerstore.RemoteSystem{
		Name: validRemoteSystemName,
		ID:   validRemoteSystemID,
	}, nil)

	clientMock.On("GetProtectionPolicyByName", mock.Anything, validPolicyNameSync).
		Return(gopowerstore.ProtectionPolicy{ID: validPolicyID}, nil)
}

func TestSelectMetroArrayForCloneController(t *testing.T) {
	tests := []struct {
		name             string
		volumeHandle     array.VolumeHandle
		remoteSystemName string
		scArr1           string
		setupArrays      func(*gopowerstoremock.Client, *gopowerstoremock.Client) map[string]*array.PowerStoreArray
		wantErr          bool
		wantErrContain   string
	}{
		{
			name: "local array not found",
			volumeHandle: array.VolumeHandle{
				LocalUUID:           validBaseVolID,
				LocalArrayGlobalID:  "unknown-array",
				RemoteUUID:          validRemoteVolID,
				RemoteArrayGlobalID: secondValidID,
			},
			remoteSystemName: "",
			scArr1:           "unknown-array", // matches LocalArrayGlobalID -> non-Metro path, then getLocalAndRemoteArrays fails
			setupArrays: func(_, _ *gopowerstoremock.Client) map[string]*array.PowerStoreArray {
				return map[string]*array.PowerStoreArray{}
			},
			wantErr:        true,
			wantErrContain: "local array unknown-array not found",
		},
		{
			name: "remote array not found",
			volumeHandle: array.VolumeHandle{
				LocalUUID:           validBaseVolID,
				LocalArrayGlobalID:  firstValidID,
				RemoteUUID:          validRemoteVolID,
				RemoteArrayGlobalID: "unknown-remote",
			},
			remoteSystemName: "",
			scArr1:           firstValidID, // matches LocalArrayGlobalID -> non-Metro path, then getLocalAndRemoteArrays fails
			setupArrays: func(localMock, _ *gopowerstoremock.Client) map[string]*array.PowerStoreArray {
				return map[string]*array.PowerStoreArray{
					firstValidID: {GlobalID: firstValidID, Client: localMock},
				}
			},
			wantErr:        true,
			wantErrContain: "remote array unknown-remote not found",
		},
		{
			name: "source volume not found",
			volumeHandle: array.VolumeHandle{
				LocalUUID:           validBaseVolID,
				LocalArrayGlobalID:  firstValidID,
				RemoteUUID:          validRemoteVolID,
				RemoteArrayGlobalID: secondValidID,
			},
			remoteSystemName: "remote-system",
			scArr1:           firstValidID, // scArr2=secondValidID from GetRemoteSystemByName -> both match
			setupArrays: func(localMock, remoteMock *gopowerstoremock.Client) map[string]*array.PowerStoreArray {
				localMock.On("GetRemoteSystemByName", mock.Anything, "remote-system").Return(
					gopowerstore.RemoteSystem{SerialNumber: secondValidID}, nil,
				)
				localMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{}, errors.New("volume not found"),
				)
				remoteMock.On("GetVolume", mock.Anything, validRemoteVolID).Return(
					gopowerstore.Volume{}, errors.New("volume not found"),
				)
				return map[string]*array.PowerStoreArray{
					firstValidID:  {GlobalID: firstValidID, Client: localMock},
					secondValidID: {GlobalID: secondValidID, Client: remoteMock},
				}
			},
			wantErr:        true,
			wantErrContain: "unable to get source volume from either local or remote array",
		},
		{
			name: "local array offline, remote array works - successful fallback",
			volumeHandle: array.VolumeHandle{
				LocalUUID:           validBaseVolID,
				LocalArrayGlobalID:  firstValidID,
				RemoteUUID:          validRemoteVolID,
				RemoteArrayGlobalID: secondValidID,
			},
			remoteSystemName: "remote-system",
			scArr1:           firstValidID, // scArr2=secondValidID from GetRemoteSystemByName -> both match
			setupArrays: func(localMock, remoteMock *gopowerstoremock.Client) map[string]*array.PowerStoreArray {
				localMock.On("GetRemoteSystemByName", mock.Anything, "remote-system").Return(
					gopowerstore.RemoteSystem{SerialNumber: secondValidID}, nil,
				)
				localMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{}, errors.New("array offline"),
				)
				remoteMock.On("GetVolume", mock.Anything, validRemoteVolID).Return(
					gopowerstore.Volume{ID: validRemoteVolID, MetroReplicationSessionID: validSessionID}, nil,
				)
				remoteMock.On("GetReplicationSessionByID", mock.Anything, validSessionID).Return(
					gopowerstore.ReplicationSession{ID: validSessionID, Role: "Metro_Preferred", DataTransferState: "", LocalResourceID: validRemoteVolID, LocalResourceState: string(gopowerstore.ReplicationResourceStatePromoted)}, nil,
				)
				return map[string]*array.PowerStoreArray{
					firstValidID:  {GlobalID: firstValidID, Client: localMock},
					secondValidID: {GlobalID: secondValidID, Client: remoteMock},
				}
			},
			wantErr: false,
		},
		{
			name: "source volume has no metro session",
			volumeHandle: array.VolumeHandle{
				LocalUUID:           validBaseVolID,
				LocalArrayGlobalID:  firstValidID,
				RemoteUUID:          validRemoteVolID,
				RemoteArrayGlobalID: secondValidID,
			},
			remoteSystemName: "remote-system",
			scArr1:           firstValidID, // scArr2=secondValidID from GetRemoteSystemByName -> both match
			setupArrays: func(localMock, remoteMock *gopowerstoremock.Client) map[string]*array.PowerStoreArray {
				localMock.On("GetRemoteSystemByName", mock.Anything, "remote-system").Return(
					gopowerstore.RemoteSystem{SerialNumber: secondValidID}, nil,
				)
				localMock.On("GetVolume", mock.Anything, validBaseVolID).Return(
					gopowerstore.Volume{ID: validBaseVolID, MetroReplicationSessionID: ""}, nil,
				)
				return map[string]*array.PowerStoreArray{
					firstValidID:  {GlobalID: firstValidID, Client: localMock},
					secondValidID: {GlobalID: secondValidID, Client: remoteMock},
				}
			},
			wantErr:        true,
			wantErrContain: "is not a metro volume",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			localMock := new(gopowerstoremock.Client)
			remoteMock := new(gopowerstoremock.Client)
			arrays := tt.setupArrays(localMock, remoteMock)

			svc := &Service{}
			svc.SetArrays(arrays)

			// arr is used for GetRemoteSystemByName; prefer the registered local array so
			// its mock client captures the call; fall back to a bare dummy when not registered.
			arr := &array.PowerStoreArray{GlobalID: firstValidID, Client: localMock}
			if registered, ok := arrays[firstValidID]; ok {
				arr = registered
			}

			_, _, err := selectMetroArrayForClone(context.Background(), arr, tt.remoteSystemName, tt.scArr1, tt.volumeHandle, svc)

			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if tt.wantErrContain != "" && !strings.Contains(err.Error(), tt.wantErrContain) {
					t.Errorf("error = %v, want containing %q", err, tt.wantErrContain)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestControllerModifyVolume_EmptyVolumeID(t *testing.T) {
	setVariables()
	req := &csi.ControllerModifyVolumeRequest{
		VolumeId:          "",
		MutableParameters: map[string]string{"Description": "new"},
	}
	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument, got: %v", status.Code(err))
	}
	if !strings.Contains(err.Error(), "volume_id") {
		t.Fatalf("error should mention volume_id, got: %v", err)
	}
	if resp != nil {
		t.Fatalf("expected nil response, got: %v", resp)
	}
}

func TestControllerModifyVolume_NilMutableParameters(t *testing.T) {
	setVariables()
	req := &csi.ControllerModifyVolumeRequest{
		VolumeId:          validBlockVolumeID,
		MutableParameters: nil,
	}
	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument, got: %v", status.Code(err))
	}
	if resp != nil {
		t.Fatalf("expected nil response, got: %v", resp)
	}
}

func TestControllerModifyVolume_EmptyMutableParameters(t *testing.T) {
	setVariables()
	req := &csi.ControllerModifyVolumeRequest{
		VolumeId:          validBlockVolumeID,
		MutableParameters: map[string]string{},
	}
	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument, got: %v", status.Code(err))
	}
	if resp != nil {
		t.Fatalf("expected nil response, got: %v", resp)
	}
}

func TestControllerModifyVolume_UnknownParameterKey(t *testing.T) {
	setVariables()
	req := &csi.ControllerModifyVolumeRequest{
		VolumeId:          validBlockVolumeID,
		MutableParameters: map[string]string{"UnknownKey": "value"},
	}
	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument, got: %v", status.Code(err))
	}
	if !strings.Contains(err.Error(), "UnknownKey") {
		t.Fatalf("error should mention UnknownKey, got: %v", err)
	}
	if resp != nil {
		t.Fatalf("expected nil response, got: %v", resp)
	}
}

func TestControllerModifyVolume_BlockOnlyParamOnNFS(t *testing.T) {
	setVariables()
	req := &csi.ControllerModifyVolumeRequest{
		VolumeId:          validNfsVolumeID,
		MutableParameters: map[string]string{"AppType": "Relational_Databases"},
	}
	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument, got: %v", status.Code(err))
	}
	if !strings.Contains(err.Error(), "AppType") {
		t.Fatalf("error should mention AppType, got: %v", err)
	}
	if resp != nil {
		t.Fatalf("expected nil response, got: %v", resp)
	}
}

func TestControllerModifyVolume_BlockVolumeHappyPath(t *testing.T) {
	setVariables()
	clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(
		gopowerstore.Volume{
			ID:                  validBaseVolID,
			PerformancePolicyID: "old-perf",
			Description:         "old-desc",
		}, nil)
	clientMock.On("ModifyVolume", mock.Anything, mock.Anything, validBaseVolID).Return(gopowerstore.EmptyResponse(""), nil)

	req := &csi.ControllerModifyVolumeRequest{
		VolumeId:          validBlockVolumeID,
		MutableParameters: map[string]string{"PerformancePolicyID": "new-perf"},
	}
	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatalf("expected non-nil response")
	}
}

func TestControllerModifyVolume_BlockVolumeMultipleParams(t *testing.T) {
	setVariables()
	clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(
		gopowerstore.Volume{
			ID:                  validBaseVolID,
			PerformancePolicyID: "old-perf",
			Description:         "old-desc",
		}, nil)
	clientMock.On("ModifyVolume", mock.Anything, mock.Anything, validBaseVolID).Return(gopowerstore.EmptyResponse(""), nil)

	req := &csi.ControllerModifyVolumeRequest{
		VolumeId: validBlockVolumeID,
		MutableParameters: map[string]string{
			"PerformancePolicyID": "new-perf",
			"Description":         "new-desc",
		},
	}
	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatalf("expected non-nil response")
	}
}

func TestControllerModifyVolume_NFSVolumeDescription(t *testing.T) {
	setVariables()
	clientMock.On("GetFS", mock.Anything, mock.Anything).Return(
		gopowerstore.FileSystem{
			ID:          validBaseVolID,
			Description: "old-desc",
		}, nil)
	clientMock.On("ModifyFS", mock.Anything, mock.Anything, validBaseVolID).Return(gopowerstore.EmptyResponse(""), nil)

	req := &csi.ControllerModifyVolumeRequest{
		VolumeId:          validNfsVolumeID,
		MutableParameters: map[string]string{"Description": "new-desc"},
	}
	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatalf("expected non-nil response")
	}
}

func TestControllerModifyVolume_VolumeNotFound(t *testing.T) {
	setVariables()
	clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(
		gopowerstore.Volume{}, errors.New("not found"))

	req := &csi.ControllerModifyVolumeRequest{
		VolumeId:          validBlockVolumeID,
		MutableParameters: map[string]string{"Description": "new"},
	}
	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if status.Code(err) != codes.NotFound && status.Code(err) != codes.Internal {
		t.Fatalf("expected NotFound or Internal, got: %v", status.Code(err))
	}
	if resp != nil {
		t.Fatalf("expected nil response, got: %v", resp)
	}
}

func TestControllerModifyVolume_BackendError(t *testing.T) {
	setVariables()
	clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(
		gopowerstore.Volume{
			ID:          validBaseVolID,
			Description: "old-desc",
		}, nil)
	clientMock.On("ModifyVolume", mock.Anything, mock.Anything, validBaseVolID).Return(
		gopowerstore.EmptyResponse(""), errors.New("backend error"))

	req := &csi.ControllerModifyVolumeRequest{
		VolumeId:          validBlockVolumeID,
		MutableParameters: map[string]string{"Description": "new"},
	}
	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected Internal, got: %v", status.Code(err))
	}
	if !strings.Contains(err.Error(), "modify") {
		t.Fatalf("error should mention modify operation, got: %v", err)
	}
	if resp != nil {
		t.Fatalf("expected nil response, got: %v", resp)
	}
}

func TestControllerModifyVolume_Idempotency(t *testing.T) {
	setVariables()

	// Current volume state
	currentVol := gopowerstore.Volume{
		ID:                  validBaseVolID,
		Description:         "current_description",
		PerformancePolicyID: "default_high",
		ProtectionPolicyID:  "policy123",
		AppType:             gopowerstore.AppTypeEnum("Big_Data_Analytics_Other"),
		AppTypeOther:        "current_other",
	}

	clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(currentVol, nil)

	// Request with same values as current state
	req := &csi.ControllerModifyVolumeRequest{
		VolumeId: validBlockVolumeID,
		MutableParameters: map[string]string{
			"Description":         "current_description",
			"PerformancePolicyID": "default_high",
			"ProtectionPolicyID":  "policy123",
			"AppType":             "Big_Data_Analytics_Other",
			"AppTypeOther":        "current_other",
		},
	}

	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error for idempotent request: %v", err)
	}
	if resp == nil {
		t.Fatalf("expected non-nil response")
	}

	// Verify ModifyVolume was NOT called (idempotency check worked)
	clientMock.AssertNotCalled(t, "ModifyVolume")
}

func TestControllerModifyVolume_AppTypeOtherValidation(t *testing.T) {
	setVariables()

	// Test case 1: AppTypeOther should be allowed when AppType ends with "_Other"
	clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(
		gopowerstore.Volume{ID: validBaseVolID}, nil)
	clientMock.On("ModifyVolume", mock.Anything, mock.Anything, validBaseVolID).Return(
		gopowerstore.EmptyResponse(""), nil)

	req := &csi.ControllerModifyVolumeRequest{
		VolumeId: validBlockVolumeID,
		MutableParameters: map[string]string{
			"AppType":      "Big_Data_Analytics_Other",
			"AppTypeOther": "valid_value",
		},
	}

	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error for AppTypeOther with _Other AppType: %v", err)
	}
	if resp == nil {
		t.Fatalf("expected non-nil response")
	}
}

func TestControllerModifyVolume_ProtectionPolicyIDResolution(t *testing.T) {
	setVariables()

	clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(
		gopowerstore.Volume{
			ID:                  validBaseVolID,
			PerformancePolicyID: "default_high",
		}, nil)

	// Mock GetProtectionPolicyByName to return a policy with UUID
	clientMock.On("GetProtectionPolicyByName", mock.Anything, "pk-sync-pp").Return(
		gopowerstore.ProtectionPolicy{ID: "resolved-uuid-123"}, nil)

	req := &csi.ControllerModifyVolumeRequest{
		VolumeId: validBlockVolumeID,
		MutableParameters: map[string]string{
			"ProtectionPolicyID": "name:pk-sync-pp",
		},
	}

	clientMock.On("ModifyVolume", mock.Anything, mock.Anything, validBaseVolID).Return(
		gopowerstore.EmptyResponse(""), nil)

	resp, err := ctrlSvc.ControllerModifyVolume(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatalf("expected non-nil response")
	}
}

func TestControllerGetCapabilities_IncludesModifyVolume(t *testing.T) {
	setVariables()
	res, err := ctrlSvc.ControllerGetCapabilities(context.Background(), &csi.ControllerGetCapabilitiesRequest{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	found := false
	for _, cap := range res.GetCapabilities() {
		if cap.GetRpc().GetType() == csi.ControllerServiceCapability_RPC_MODIFY_VOLUME {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("MODIFY_VOLUME capability not found in response")
	}
}

func TestGetMetroSessionState(t *testing.T) {
	ctx := context.Background()
	mockClient := new(gopowerstoremock.Client)
	arr := &array.PowerStoreArray{
		Client: mockClient,
	}

	// Test successful session state retrieval
	mockClient.On("GetReplicationSessionByID", ctx, "session-123").Return(gopowerstore.ReplicationSession{
		ID:    "session-123",
		State: gopowerstore.RSStateEnum("OK"),
	}, nil)

	state, err := GetMetroSessionState(ctx, "session-123", arr)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if state != "OK" {
		t.Fatalf("expected state OK, got: %v", state)
	}

	mockClient.AssertExpectations(t)
}

func TestGetMetroSessionState_Error(t *testing.T) {
	ctx := context.Background()
	mockClient := new(gopowerstoremock.Client)
	arr := &array.PowerStoreArray{
		Client: mockClient,
	}

	// Test error case
	mockClient.On("GetReplicationSessionByID", ctx, "session-123").Return(gopowerstore.ReplicationSession{}, errors.New("session not found"))

	_, err := GetMetroSessionState(ctx, "session-123", arr)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}

	mockClient.AssertExpectations(t)
}

func TestGetCSIVolumeFromClone(t *testing.T) {
	volumeSource := &csi.VolumeContentSource_VolumeSource{
		VolumeId: "source-vol-123",
	}

	volume := getCSIVolumeFromClone("clone-vol-456", volumeSource, 1073741824) // 1GB

	if volume == nil {
		t.Fatalf("expected non-nil volume")
	}
	if volume.VolumeId != "clone-vol-456" {
		t.Fatalf("expected volume ID clone-vol-456, got: %v", volume.VolumeId)
	}
	if volume.CapacityBytes != 1073741824 {
		t.Fatalf("expected capacity 1073741824, got: %v", volume.CapacityBytes)
	}
	if volume.ContentSource == nil {
		t.Fatalf("expected non-nil content source")
	}
	if volume.ContentSource.GetVolume() == nil {
		t.Fatalf("expected non-nil volume source")
	}
	if volume.ContentSource.GetVolume().VolumeId != "source-vol-123" {
		t.Fatalf("expected source volume ID source-vol-123, got: %v", volume.ContentSource.GetVolume().VolumeId)
	}
}

func TestGetCSIVolumeFromClone_NilSource(t *testing.T) {
	volume := getCSIVolumeFromClone("clone-vol-456", nil, 1073741824)

	if volume == nil {
		t.Fatalf("expected non-nil volume")
	}
	if volume.ContentSource == nil {
		t.Fatalf("expected non-nil content source even with nil volume source")
	}
}

func TestProbeController(t *testing.T) {
	svc := &Service{}
	resp, err := svc.ProbeController(context.Background(), nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if resp == nil {
		t.Fatalf("expected non-nil response")
	}
	if !resp.Ready.GetValue() {
		t.Fatalf("expected ready to be true")
	}
	if resp.Name != identifiers.Name {
		t.Fatalf("expected name %s, got %s", identifiers.Name, resp.Name)
	}
	if resp.VendorVersion != identifiers.ManifestSemver {
		t.Fatalf("expected version %s, got %s", identifiers.ManifestSemver, resp.VendorVersion)
	}
}

func TestValidateSnapshotArrayForMetro(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name                    string
		snapshotArrayID         string
		localArrayID            string
		remoteArraySerialNumber string
		expectError             bool
		errorContains           string
	}{
		{
			name:                    "snapshot on local array - should pass",
			snapshotArrayID:         "PS111111111111",
			localArrayID:            "PS111111111111",
			remoteArraySerialNumber: "PS222222222222",
			expectError:             false,
		},
		{
			name:                    "snapshot on remote array - should pass",
			snapshotArrayID:         "PS222222222222",
			localArrayID:            "PS111111111111",
			remoteArraySerialNumber: "PS222222222222",
			expectError:             false,
		},
		{
			name:                    "snapshot on different array - should fail",
			snapshotArrayID:         "PS333333333333",
			localArrayID:            "PS111111111111",
			remoteArraySerialNumber: "PS222222222222",
			expectError:             true,
			errorContains:           "not part of the metro pair",
		},
		{
			name:                    "empty snapshot array ID (legacy) - should pass",
			snapshotArrayID:         "",
			localArrayID:            "PS111111111111",
			remoteArraySerialNumber: "PS222222222222",
			expectError:             false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateSnapshotArrayForMetro(ctx, tt.snapshotArrayID, tt.localArrayID, tt.remoteArraySerialNumber)
			if tt.expectError {
				if err == nil {
					t.Fatalf("expected error but got nil")
				}
				if tt.errorContains != "" && !strings.Contains(err.Error(), tt.errorContains) {
					t.Fatalf("expected error to contain %q, got: %v", tt.errorContains, err)
				}
				// Verify it's an InvalidArgument error
				st, ok := status.FromError(err)
				if !ok {
					t.Fatalf("expected gRPC status error")
				}
				if st.Code() != codes.InvalidArgument {
					t.Fatalf("expected InvalidArgument code, got: %v", st.Code())
				}
			} else {
				if err != nil {
					t.Fatalf("expected no error but got: %v", err)
				}
			}
		})
	}
}

func TestCheckMetroFractureForSnapshotRestore(t *testing.T) {
	ctx := context.Background()
	clientMock := new(gopowerstoremock.Client)

	origFunc := isMetroFracturedFunc
	defer func() { isMetroFracturedFunc = origFunc }()

	tests := []struct {
		name                       string
		snapVol                    gopowerstore.Volume
		getVolumeErr               error
		shouldCallIsMetroFractured bool
		metroResp                  *array.MetroFracturedResponse
		metroErr                   error
		expectError                bool
		errorContains              string
		expectedCode               codes.Code
	}{
		{
			name:                       "GetVolume returns error - should block (fail closed)",
			snapVol:                    gopowerstore.Volume{},
			getVolumeErr:               errors.New("get volume error"),
			shouldCallIsMetroFractured: false,
			expectError:                true,
			errorContains:              "cannot verify metro fracture state",
			expectedCode:               codes.Internal,
		},
		{
			name:                       "snapshot volume has no parent - should not block",
			snapVol:                    gopowerstore.Volume{ProtectionData: gopowerstore.ProtectionData{}},
			getVolumeErr:               nil,
			shouldCallIsMetroFractured: false,
			expectError:                false,
		},
		{
			name:                       "IsMetroFractured returns error - should block (fail closed)",
			snapVol:                    gopowerstore.Volume{ProtectionData: gopowerstore.ProtectionData{SourceID: "parent-vol-id"}},
			getVolumeErr:               nil,
			shouldCallIsMetroFractured: true,
			metroErr:                   errors.New("is metro fractured error"),
			expectError:                true,
			errorContains:              "cannot verify metro fracture state",
			expectedCode:               codes.Internal,
		},
		{
			name:                       "metro session is not fractured - should not block",
			snapVol:                    gopowerstore.Volume{ProtectionData: gopowerstore.ProtectionData{SourceID: "parent-vol-id"}},
			getVolumeErr:               nil,
			shouldCallIsMetroFractured: true,
			metroResp:                  &array.MetroFracturedResponse{IsFractured: false},
			expectError:                false,
		},
		{
			name:                       "metro session is fractured - should block",
			snapVol:                    gopowerstore.Volume{ProtectionData: gopowerstore.ProtectionData{SourceID: "parent-vol-id"}},
			getVolumeErr:               nil,
			shouldCallIsMetroFractured: true,
			metroResp:                  &array.MetroFracturedResponse{IsFractured: true},
			expectError:                true,
			errorContains:              "Restore blocked: metro session is fractured",
			expectedCode:               codes.FailedPrecondition,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.shouldCallIsMetroFractured {
				isMetroFracturedFunc = func(_ context.Context, _ gopowerstore.Client, _ string) (*array.MetroFracturedResponse, error) {
					return tt.metroResp, tt.metroErr
				}
			} else {
				isMetroFracturedFunc = func(_ context.Context, _ gopowerstore.Client, _ string) (*array.MetroFracturedResponse, error) {
					t.Fatalf("isMetroFracturedFunc should not have been called")
					return nil, nil
				}
			}

			clientMock.On("GetVolume", ctx, mock.Anything).Return(tt.snapVol, tt.getVolumeErr).Once()

			err := checkMetroFractureForSnapshotRestore(ctx, clientMock, "snap-id")
			if tt.expectError {
				if err == nil {
					t.Fatalf("expected error but got nil")
				}
				if tt.errorContains != "" && !strings.Contains(err.Error(), tt.errorContains) {
					t.Fatalf("expected error to contain %q, got: %v", tt.errorContains, err)
				}
				st, ok := status.FromError(err)
				if !ok {
					t.Fatalf("expected gRPC status error")
				}
				if tt.expectedCode != 0 && st.Code() != tt.expectedCode {
					t.Fatalf("expected %v code, got: %v", tt.expectedCode, st.Code())
				}
			} else {
				if err != nil {
					t.Fatalf("expected no error but got: %v", err)
				}
			}
		})
	}
}

func TestEmitMetroRestoreEvent(t *testing.T) {
	t.Run("nil event recorder - should not panic", func(_ *testing.T) {
		s := &Service{}
		s.emitMetroRestoreEvent(k8score.EventTypeNormal, EventReasonMetroRestoreStarted, "restore started", "my-vol", "test-namespace")
	})

	t.Run("with event recorder - should emit event", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		s := &Service{EventRecorder: recorder}
		s.emitMetroRestoreEvent(k8score.EventTypeNormal, EventReasonMetroRestoreStarted, "restore started", "my-vol", "test-namespace")

		select {
		case event := <-recorder.Events:
			expected := "Normal MetroRestoreStarted restore started"
			if event != expected {
				t.Fatalf("expected event %q, got %q", expected, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected event to be emitted")
		}
	})

	t.Run("empty namespace falls back to default", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		s := &Service{EventRecorder: recorder}
		s.emitMetroRestoreEvent(k8score.EventTypeNormal, EventReasonMetroRestoreStarted, "restore started", "my-vol", "")

		select {
		case event := <-recorder.Events:
			expected := "Normal MetroRestoreStarted restore started"
			if event != expected {
				t.Fatalf("expected event %q, got %q", expected, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected event to be emitted")
		}
	})
}

func TestEmitNAAPlacementEvent(t *testing.T) {
	t.Run("nil event recorder - should not panic", func(_ *testing.T) {
		s := &Service{}
		s.emitNAAPlacementEvent(context.Background(), k8score.EventTypeNormal, EventReasonXCOPYSuccess, "XCOPY eligible", "my-vol", "test-namespace")
	})

	t.Run("context cancellation during PVC lookup", func(t *testing.T) {
		// Test that context cancellation is respected during PVC lookup
		savedKubeclient := k8sutils.Kubeclient
		defer func() { k8sutils.Kubeclient = savedKubeclient }()

		k8sutils.Kubeclient = &k8sutils.K8sClient{
			Clientset: fake.NewClientset(),
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel() // Cancel immediately

		recorder := record.NewFakeRecorder(10)
		s := &Service{EventRecorder: recorder}
		s.emitNAAPlacementEvent(ctx, k8score.EventTypeNormal, EventReasonXCOPYSuccess,
			"XCOPY eligible", "my-vol", "test-namespace")

		// Event should still be emitted even if PVC lookup fails due to context cancellation
		select {
		case event := <-recorder.Events:
			expected := "Normal XCOPYSuccess XCOPY eligible"
			if event != expected {
				t.Fatalf("expected event %q, got %q", expected, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected event to be emitted")
		}
	})

	t.Run("PVC lookup timeout", func(t *testing.T) {
		// Test that PVC lookup timeout is respected
		savedKubeclient := k8sutils.Kubeclient
		defer func() { k8sutils.Kubeclient = savedKubeclient }()

		k8sutils.Kubeclient = &k8sutils.K8sClient{
			Clientset: fake.NewClientset(),
		}

		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
		defer cancel()

		recorder := record.NewFakeRecorder(10)
		s := &Service{EventRecorder: recorder}
		s.emitNAAPlacementEvent(ctx, k8score.EventTypeNormal, EventReasonXCOPYSuccess,
			"XCOPY eligible", "my-vol", "test-namespace")

		// Event should still be emitted even if PVC lookup times out
		select {
		case event := <-recorder.Events:
			expected := "Normal XCOPYSuccess XCOPY eligible"
			if event != expected {
				t.Fatalf("expected event %q, got %q", expected, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected event to be emitted")
		}
	})

	t.Run("XCOPYSuccess event", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		s := &Service{EventRecorder: recorder}
		s.emitNAAPlacementEvent(context.Background(), k8score.EventTypeNormal, EventReasonXCOPYSuccess,
			"Volume my-vol placed on same appliance as source; XCOPY-offload eligible", "my-vol", "test-namespace")

		select {
		case event := <-recorder.Events:
			expected := "Normal XCOPYSuccess Volume my-vol placed on same appliance as source; XCOPY-offload eligible"
			if event != expected {
				t.Fatalf("expected event %q, got %q", expected, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected event to be emitted")
		}
	})

	t.Run("HostCopyFallback event", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		s := &Service{EventRecorder: recorder}
		s.emitNAAPlacementEvent(context.Background(), k8score.EventTypeNormal, EventReasonHostCopyFallback,
			"Volume my-vol placed on different appliance than source; host-copy required", "my-vol", "test-namespace")

		select {
		case event := <-recorder.Events:
			expected := "Normal HostCopyFallback Volume my-vol placed on different appliance than source; host-copy required"
			if event != expected {
				t.Fatalf("expected event %q, got %q", expected, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected event to be emitted")
		}
	})

	t.Run("NAAResolutionSuccess event", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		s := &Service{EventRecorder: recorder}
		s.emitNAAPlacementEvent(context.Background(), k8score.EventTypeNormal, EventReasonNAAResolutionSuccess,
			"NAA ID resolution succeeded for volume my-vol; volume provisioned with affinity hint", "my-vol", "test-namespace")

		select {
		case event := <-recorder.Events:
			expected := "Normal NAAResolutionSuccess NAA ID resolution succeeded for volume my-vol; volume provisioned with affinity hint"
			if event != expected {
				t.Fatalf("expected event %q, got %q", expected, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected event to be emitted")
		}
	})

	t.Run("NAAResolutionFailed event", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		s := &Service{EventRecorder: recorder}
		s.emitNAAPlacementEvent(context.Background(), k8score.EventTypeWarning, EventReasonNAAResolutionFailed,
			"NAA ID resolution failed for volume my-vol; volume provisioned without affinity hint", "my-vol", "test-namespace")

		select {
		case event := <-recorder.Events:
			expected := "Warning NAAResolutionFailed NAA ID resolution failed for volume my-vol; volume provisioned without affinity hint"
			if event != expected {
				t.Fatalf("expected event %q, got %q", expected, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected event to be emitted")
		}
	})

	t.Run("PlacementVerificationFailed event", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		s := &Service{EventRecorder: recorder}
		s.emitNAAPlacementEvent(context.Background(), k8score.EventTypeWarning, EventReasonPlacementVerificationFailed,
			"Placement verification failed for volume my-vol; volume created successfully but placement outcome unknown", "my-vol", "test-namespace")

		select {
		case event := <-recorder.Events:
			expected := "Warning PlacementVerificationFailed Placement verification failed for volume my-vol; volume created successfully but placement outcome unknown"
			if event != expected {
				t.Fatalf("expected event %q, got %q", expected, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected event to be emitted")
		}
	})

	t.Run("empty namespace falls back to default", func(t *testing.T) {
		recorder := record.NewFakeRecorder(10)
		s := &Service{EventRecorder: recorder}
		s.emitNAAPlacementEvent(context.Background(), k8score.EventTypeNormal, EventReasonXCOPYSuccess, "XCOPY eligible", "my-vol", "")

		select {
		case event := <-recorder.Events:
			expected := "Normal XCOPYSuccess XCOPY eligible"
			if event != expected {
				t.Fatalf("expected event %q, got %q", expected, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected event to be emitted")
		}
	})

	t.Run("with PVC UID lookup success - verify ObjectReference fields", func(t *testing.T) {
		pvc := &k8score.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "my-pvc",
				Namespace:       "test-namespace",
				UID:             "test-uid-12345",
				ResourceVersion: "456",
			},
		}
		savedKubeclient := k8sutils.Kubeclient
		k8sutils.Kubeclient = &k8sutils.K8sClient{
			Clientset: fake.NewClientset([]runtime.Object{pvc}...),
		}
		defer func() { k8sutils.Kubeclient = savedKubeclient }()

		capturer := &capturingEventRecorder{}
		s := &Service{EventRecorder: capturer}
		s.emitNAAPlacementEvent(context.Background(), k8score.EventTypeNormal, EventReasonXCOPYSuccess,
			"XCOPY eligible", "my-pvc", "test-namespace")
		pvcEventsInFlight.wait() // the event is prepared in the background

		if capturer.lastObjRef == nil {
			t.Fatalf("expected ObjectReference to be captured")
		}
		assert.Equal(t, "v1", capturer.lastObjRef.APIVersion, "ObjectReference APIVersion should be v1")
		assert.Equal(t, "PersistentVolumeClaim", capturer.lastObjRef.Kind, "ObjectReference Kind should be PersistentVolumeClaim")
		assert.Equal(t, "my-pvc", capturer.lastObjRef.Name, "ObjectReference Name should match PVC name")
		assert.Equal(t, "test-namespace", capturer.lastObjRef.Namespace, "ObjectReference Namespace should match")
		assert.Equal(t, types.UID("test-uid-12345"), capturer.lastObjRef.UID, "ObjectReference UID should be populated from PVC")
		assert.Equal(t, "456", capturer.lastObjRef.ResourceVersion, "ObjectReference ResourceVersion should be populated from PVC")
		assert.Equal(t, k8score.EventTypeNormal, capturer.lastEventType)
		assert.Equal(t, EventReasonXCOPYSuccess, capturer.lastReason)
		assert.Equal(t, "XCOPY eligible", capturer.lastMessage)
	})

	t.Run("with PVC UID lookup failure - verify ObjectReference without UID", func(t *testing.T) {
		savedKubeclient := k8sutils.Kubeclient
		k8sutils.Kubeclient = &k8sutils.K8sClient{
			Clientset: fake.NewClientset(),
		}
		defer func() { k8sutils.Kubeclient = savedKubeclient }()

		capturer := &capturingEventRecorder{}
		s := &Service{EventRecorder: capturer}
		s.emitNAAPlacementEvent(context.Background(), k8score.EventTypeNormal, EventReasonNAAResolutionSuccess,
			"NAA resolved", "nonexistent-pvc", "test-namespace")
		pvcEventsInFlight.wait() // the event is prepared in the background

		if capturer.lastObjRef == nil {
			t.Fatalf("expected ObjectReference to be captured")
		}
		assert.Equal(t, "v1", capturer.lastObjRef.APIVersion, "ObjectReference APIVersion should be v1")
		assert.Equal(t, "PersistentVolumeClaim", capturer.lastObjRef.Kind)
		assert.Equal(t, "nonexistent-pvc", capturer.lastObjRef.Name)
		assert.Equal(t, "test-namespace", capturer.lastObjRef.Namespace)
		assert.Equal(t, types.UID(""), capturer.lastObjRef.UID, "UID should be empty when PVC lookup fails")
		assert.Equal(t, "", capturer.lastObjRef.ResourceVersion, "ResourceVersion should be empty when PVC lookup fails")
	})
}

// capturingEventRecorder is a custom event recorder that captures the full ObjectReference
// for assertions on APIVersion, UID, and ResourceVersion fields.
type capturingEventRecorder struct {
	lastObjRef    *k8score.ObjectReference
	lastEventType string
	lastReason    string
	lastMessage   string
}

func (c *capturingEventRecorder) Event(object runtime.Object, eventType, reason, message string) {
	if ref, ok := object.(*k8score.ObjectReference); ok {
		c.lastObjRef = ref
	}
	c.lastEventType = eventType
	c.lastReason = reason
	c.lastMessage = message
}

func (c *capturingEventRecorder) Eventf(object runtime.Object, eventType, reason, messageFmt string, args ...interface{}) {
	c.Event(object, eventType, reason, fmt.Sprintf(messageFmt, args...))
}

func (c *capturingEventRecorder) AnnotatedEventf(object runtime.Object, _ map[string]string, eventType, reason, messageFmt string, args ...interface{}) {
	c.Event(object, eventType, reason, fmt.Sprintf(messageFmt, args...))
}

func TestCreateEventRecorder(t *testing.T) {
	t.Run("successful event recorder creation", func(t *testing.T) {
		clientset := fake.NewClientset()
		recorder, broadcaster, err := createEventRecorder(clientset)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if recorder == nil {
			t.Fatalf("expected non-nil recorder")
		}
		if broadcaster == nil {
			t.Fatalf("expected non-nil broadcaster")
		}
		broadcaster.Shutdown()
	})
}

func TestServiceShutdown(t *testing.T) {
	t.Run("shutdown with nil broadcaster", func(_ *testing.T) {
		s := &Service{}
		s.Shutdown() // Should not panic
	})

	t.Run("shutdown with broadcaster", func(t *testing.T) {
		clientset := fake.NewClientset()
		recorder, broadcaster, err := createEventRecorder(clientset)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		s := &Service{
			EventRecorder:    recorder,
			EventBroadcaster: broadcaster,
		}
		s.Shutdown() // Should shutdown broadcaster
	})
}

func TestVerifyPlacement(t *testing.T) {
	result := verifyPlacement(context.Background(), nil, "vol-id", "appliance-id")
	if result.Outcome != PlacementHostCopyFallback {
		t.Fatalf("expected %s, got %s", PlacementHostCopyFallback, result.Outcome)
	}
}

func TestValidateHostIOSize(t *testing.T) {
	if got := validateHostIOSize("invalid"); got != gopowerstore.VMware8K {
		t.Fatalf("expected %s, got %s", gopowerstore.VMware8K, got)
	}
	if got := validateHostIOSize(gopowerstore.VMware64K); got != gopowerstore.VMware64K {
		t.Fatalf("expected %s, got %s", gopowerstore.VMware64K, got)
	}
}

func TestNewControllerEventRecorderError(t *testing.T) {
	savedKubeclient := k8sutils.Kubeclient
	savedInClusterConfig := k8sutils.InClusterConfigFunc
	defer func() {
		k8sutils.Kubeclient = savedKubeclient
		k8sutils.InClusterConfigFunc = savedInClusterConfig
	}()
	k8sutils.InClusterConfigFunc = func() (*rest.Config, error) { return nil, errors.New("not in cluster") }
	_, _, err := newControllerEventRecorder("/nonexistent/kubeconfig/path")
	if err == nil {
		t.Fatal("expected error from newControllerEventRecorder")
	}
}

func TestRegisterAdditionalServersNil(_ *testing.T) {
	var s *Service
	s.RegisterAdditionalServers(nil) // Should not panic in node mode
}

func TestControllerInit_NfsAutoSelect(t *testing.T) {
	tests := []struct {
		name          string
		envValue      string
		expected      bool
		expectError   bool
		errorContains string
	}{
		{
			name:        "env var unset defaults to false",
			envValue:    "",
			expected:    false,
			expectError: false,
		},
		{
			name:        "env var set to true",
			envValue:    "true",
			expected:    true,
			expectError: false,
		},
		{
			name:        "env var set to false",
			envValue:    "false",
			expected:    false,
			expectError: false,
		},
		{
			name:          "env var set to invalid value",
			envValue:      "enabled",
			expected:      false,
			expectError:   true,
			errorContains: "invalid value for X_CSI_POWERSTORE_NFS_AUTO_SELECT",
		},
		{
			name:        "env var set to TRUE (uppercase)",
			envValue:    "TRUE",
			expected:    true,
			expectError: false,
		},
		{
			name:        "env var set to FALSE (uppercase)",
			envValue:    "FALSE",
			expected:    false,
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set up test environment
			if tt.envValue != "" {
				t.Setenv(identifiers.EnvNfsAutoSelect, tt.envValue)
			} else {
				t.Setenv(identifiers.EnvNfsAutoSelect, "")
			}

			// Test the parsing logic directly via the shared helper function
			nfsAutoSelect, err := identifiers.ParseNfsAutoSelectEnv(context.Background())

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorContains)
				return
			}

			assert.NoError(t, err)
			assert.Equal(t, tt.expected, nfsAutoSelect)
		})
	}
}

func TestFormatCreateVolumeConnectivityError(t *testing.T) {
	endpoint := "https://[2001:db8::1]/api/rest"

	err := formatCreateVolumeError(errors.New("failed to acquire lock (acquireCtx) for API call, timeout expired"), endpoint)

	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Contains(t, err.Error(), endpoint)
	assert.Contains(t, err.Error(), "network configuration")
	assert.NotContains(t, err.Error(), "IPv6 firewall")
}
