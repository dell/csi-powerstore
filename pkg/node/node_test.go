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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/dell/csi-metadata-retriever/retriever"
	"github.com/dell/csi-powerstore/v2/mocks"
	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/controller"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	log "github.com/dell/csmlog"
	"github.com/dell/gobrick"
	csictx "github.com/dell/gocsi/context"
	"github.com/dell/gofsutil"
	"github.com/dell/goiscsi"
	"github.com/dell/gonvme"
	"github.com/dell/gopowerstore"
	"github.com/dell/gopowerstore/api"
	gopowerstoremock "github.com/dell/gopowerstore/mocks"
	"github.com/container-storage-interface/spec/lib/go/csi"
	ginkgo "github.com/onsi/ginkgo"
	"github.com/onsi/ginkgo/reporters"
	gomega "github.com/onsi/gomega"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
)

var (
	iscsiConnectorMock *mocks.ISCSIConnector
	nvmeConnectorMock  *mocks.NVMEConnector
	fcConnectorMock    *mocks.FcConnector
	utilMock           *mocks.UtilInterface
	fsMock             *mocks.FsInterface
	nodeSvc            *Service
	clientMock         *gopowerstoremock.Client
	ctrlMock           *mocks.ControllerInterface
	iscsiLibMock       *goiscsi.MockISCSI
	nvmeLibMock        *gonvme.MockNVMe
)

type MockMetadataRetrieverClient struct {
	mock.Mock
}

func (m *MockMetadataRetrieverClient) GetPVCLabels(ctx context.Context, req *retriever.GetPVCLabelsRequest) (*retriever.GetPVCLabelsResponse, error) {
	args := m.Called(ctx, req)
	return args.Get(0).(*retriever.GetPVCLabelsResponse), args.Error(1)
}

func (m *MockMetadataRetrieverClient) GetPVCLabelsByPVName(ctx context.Context, req *retriever.GetPVCLabelsByPVNameRequest) (*retriever.GetPVCLabelsByPVNameResponse, error) {
	args := m.Called(ctx, req)
	return args.Get(0).(*retriever.GetPVCLabelsByPVNameResponse), args.Error(1)
}

const (
	validBaseVolumeID       = "39bb1b5f-5624-490d-9ece-18f7b28a904e"
	validRemoteBaseVolumeID = "00000000-0000-0000-0000-000000000002"
	validClusterName        = "localSystemName"
	validNfsVolumeID        = "39bb1b5f-5624-490d-9ece-18f7b28a904e/gid2/nfs"
	validRemoteVolID        = "9f840c56-96e6-4de9-b5a3-27e7c20eaa77"
	invalidBlockVolumeID    = "39bb1b5f-5624-490d-9ece-18f7b28a904e/gid3/scsi"
	validVolSize            = 16 * 1024 * 1024 * 1024
	validLUNID              = "3"
	validLUNIDINT           = 3
	nodeStagePrivateDir     = "test/stage"
	validNodeID             = "csi-node-1a47a1b91c444a8a90193d8066669603-127.0.0.1"
	validNodeID2            = "csi-node-90193d80666696031a47a1b91c444a8a-127.0.0.1"
	validHostID             = "e8f4c5f8-c2fc-4df4-bd99-c292c12b55be"
	validHostName           = "csi-node-1a47a1b91c444a8a90193d8066669603"
	validDeviceWWN          = "68ccf09800e23ab798312a05426acae0"
	validDevName            = "sdag"
	validNfsExportPath      = "/mnt/nfs"
	validTargetPath         = "/var/lib/kubelet/pods/dac33335-a31d-11e9-b46e-005056917428/" +
		"volumes/kubernetes.io~csi/csi-d91431aba3/mount"
	validStagingPath = "/var/lib/kubelet/plugins/kubernetes.io/csi/volumeDevices/" +
		"staging/csi-44b46e98ae/c875b4f0-172e-4238-aec7-95b379eb55db"
	firstValidIP        = "gid1"
	secondValidIP       = "gid2"
	metroFirstValidIP   = "gid3"
	metroSecondValidIP  = "gid4"
	firstGlobalID       = "unique1"
	secondGlobalID      = "unique2"
	validNasName        = "my-nas-name"
	validNasID          = "e8f4c5f8-c2fc-4df4-bd99-c292c12b55be"
	validNfsServerID    = "e8f4c5f8-c2fc-4dd2-bd99-c292c12b55be"
	validEphemeralName  = "ephemeral-39bb1b5f-5624-490d-9ece-18f7b28a904e/gid1/scsi"
	ephemerallockfile   = "/var/lib/kubelet/plugins/kubernetes.io/csi/pv/ephemeral/39bb1b5f-5624-490d-9ece-18f7b28a904e/gid1/scsi/id"
	validMetroSessionID = "9abd0198-2733-4e46-b5fa-456e9c367184"
	ProtoSCSI           = "scsi"

	zoneLabelKey    = "topology.kubernetes.io/zone"
	zone1LabelValue = "zone1"
	zone2LabelValue = "zone2"
)

var (
	// format: <volume-uuid>/<array-global-ID>/<tx-protocol>
	validBlockVolumeHandle = filepath.Join(validBaseVolumeID, firstValidIP, ProtoSCSI)

	// format: <volume-uuid>/<array-global-id>/<tx-protocol>:<remote-volume-uuid>/<remote-array-global-id>
	validMetroVolumeHandle = filepath.Join(validBlockVolumeHandle+":"+validRemoteBaseVolumeID, secondValidIP)

	zone1Label = map[string]string{zoneLabelKey: zone1LabelValue}
	zone2Label = map[string]string{zoneLabelKey: zone2LabelValue}
)

var (
	validFCTargetsWWPN           = []string{"58ccf09348a003a3", "58ccf09348a002a3"}
	validFCTargetWWNNVMe         = []string{"58ccf090496008aa", "58ccf090496008aa"}
	validFCTargetWWNNode         = []string{"58ccf090c96008aa", "58ccf090c96008aa"}
	validFCTargetsWWPNPowerstore = []string{"58:cc:f0:93:48:a0:03:a3", "58:cc:f0:93:48:a0:02:a3"}
	validISCSIInitiators         = []string{"iqn.1994-05.com.redhat:4db86abbe3c", "iqn.1994-05.com.redhat:2950c9ca441b"}
	validISCSIPortals            = []string{"192.168.1.1", "192.168.1.2"}
	validISCSITargets            = []string{
		"iqn.2015-10.com.dell:dellemc-powerstore-fnm00180700173-a-39f17e0e",
		"iqn.2015-10.com.dell:dellemc-powerstore-fnm00180700173-b-10de15a5",
	}
	validNVMEInitiators = []string{
		"nqn.2014-08.org.nvmexpress:uuid:02a08600-57d6-4089-8736-bf1f7326990e",
		"nqn.2014-08.org.nvmexpress:uuid:fa363a22-1c74-44f3-9932-1c35d5cf5c4d",
	}
	validNVMETCPPortals = []string{"192.168.1.1", "192.168.1.2"}
	validNVMETCPTargets = []string{
		"nqn.1988-11.com.dell:powerstore:00:e6e2d5b871f1403E169D",
		"nqn.1988-11.com.dell:powerstore:00:e6e2d5b871f1403E169D",
	}
	validNVMEFCPortals = []string{"nn-0x11ccf090c9200b1a:pn-0x11ccf09149280b1a", "nn-0x11ccf090c9200b1a:pn-0x11ccf09149280b1a"}
	validNVMEFCTargets = []string{
		"nqn.1988-11.com.dell:powerstore:00:e6e2d5b871f1403E169D",
		"nqn.1988-11.com.dell:powerstore:00:e6e2d5b871f1403E169D",
	}

	validRemoteISCSIPortals = []string{"192.168.1.3", "192.168.1.4"}
	validRemoteISCSITargets = []string{
		"iqn.2015-10.com.dell:dellemc-powerstore-fnm00180700174-a-39f17e0e",
		"iqn.2015-10.com.dell:dellemc-powerstore-fnm00180700174-b-10de15a5",
	}
	validRemoteFCTargetsWWPN = []string{"58ccf09348a003a4", "58ccf09348a002a4"}
)

// default empty usage
var usage = []*csi.VolumeUsage{
	{
		Available: 0,
		Total:     0,
		Used:      0,
		Unit:      csi.VolumeUsage_BYTES,
	},
}

func setFSmocks() {
	fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
	fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
	fsMock.On("MkFileIdempotent", filepath.Join(nodeStagePrivateDir, validBaseVolumeID)).Return(true, nil)
	fsMock.On("GetUtil").Return(utilMock)
	utilMock.On("BindMount", mock.Anything, mock.Anything, mock.Anything).Return(nil)
}

func TestCSINodeService(t *testing.T) {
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
	junitReporter := reporters.NewJUnitReporter("node-svc.xml")
	ginkgo.RunSpecsWithDefaultAndCustomReporters(t, "CSINodeService testing suite", []ginkgo.Reporter{junitReporter})
}

func getTestArrays() map[string]*array.PowerStoreArray {
	arrays := make(map[string]*array.PowerStoreArray)
	first := &array.PowerStoreArray{
		Endpoint:      "https://192.168.0.1/api/rest",
		Username:      "admin",
		Password:      "pass",
		BlockProtocol: identifiers.ISCSITransport,
		Insecure:      true,
		IsDefault:     true,
		GlobalID:      firstGlobalID,
		Client:        clientMock,
		IP:            firstValidIP,
	}
	second := &array.PowerStoreArray{
		Endpoint:      "https://192.168.0.2:9400/api/rest",
		Username:      "admin",
		Password:      "pass",
		NasName:       validNasName,
		BlockProtocol: identifiers.NoneTransport,
		Insecure:      true,
		GlobalID:      secondGlobalID,
		Client:        clientMock,
		IP:            secondValidIP,
	}

	arrays[firstValidIP] = first
	arrays[secondValidIP] = second

	return arrays
}

func getMetroTestArrays() map[string]*array.PowerStoreArray {
	arrays := make(map[string]*array.PowerStoreArray)
	first := &array.PowerStoreArray{
		Endpoint:      "https://10.198.0.1/api/rest",
		GlobalID:      "Array3",
		Username:      "admin",
		Password:      "Pass",
		Insecure:      true,
		BlockProtocol: "auto",
		HostConnectivity: &array.HostConnectivity{
			Metro: array.MetroConnectivityOptions{
				ColocatedLocal: corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{
						{
							MatchExpressions: []corev1.NodeSelectorRequirement{
								{
									Key:      "topology.kubernetes.io/zone",
									Operator: corev1.NodeSelectorOpIn,
									Values:   []string{"zone1"},
								},
							},
						},
					},
				},
				ColocatedRemote: corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{
						{
							MatchExpressions: []corev1.NodeSelectorRequirement{
								{
									Key:      "topology.kubernetes.io/zone",
									Operator: corev1.NodeSelectorOpIn,
									Values:   []string{"zone2"},
								},
							},
						},
					},
				},
			},
		},
		IP:     metroFirstValidIP,
		Client: clientMock,
	}
	second := &array.PowerStoreArray{
		Endpoint:      "https://10.198.0.2/api/rest",
		GlobalID:      "Array4",
		Username:      "admin",
		Password:      "Pass",
		Insecure:      true,
		BlockProtocol: "auto",
		HostConnectivity: &array.HostConnectivity{
			Metro: array.MetroConnectivityOptions{
				ColocatedRemote: corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{
						{
							MatchExpressions: []corev1.NodeSelectorRequirement{
								{
									Key:      "topology.kubernetes.io/zone",
									Operator: corev1.NodeSelectorOpIn,
									Values:   []string{"zone2"},
								},
							},
						},
					},
				},
			},
		},
		IP:     metroSecondValidIP,
		Client: clientMock,
	}

	arrays[metroFirstValidIP] = first
	arrays[metroSecondValidIP] = second

	return arrays
}

func getBaseClient() *k8sutils.K8sClient {
	return &k8sutils.K8sClient{
		Clientset: fake.NewClientset([]runtime.Object{
			&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "node1",
					Labels: map[string]string{"topology.kubernetes.io/zone": "zone1"},
				},
			},
			&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "node2",
					Labels: map[string]string{"topology.kubernetes.io/zone": "zone2"},
				},
			},
		}...),
	}
}

type variableOptions struct {
	mockNumberOfNVMeTCPTargets int
	mockNumberOfISCSITargets   int
}

type variableOption func(*variableOptions)

func withMockNumberOfNVMeTCPTargets(count int) variableOption {
	return func(vo *variableOptions) {
		vo.mockNumberOfNVMeTCPTargets = count
	}
}

func withMockNumberOfISCSITargets(count int) variableOption {
	return func(vo *variableOptions) {
		vo.mockNumberOfISCSITargets = count
	}
}

func setVariables(options ...variableOption) {
	option := &variableOptions{}
	for _, vo := range options {
		vo(option)
	}

	mockNVMeOptions := make(map[string]string)
	mockISCSIOptions := make(map[string]string)
	if option.mockNumberOfNVMeTCPTargets != 0 {
		mockNVMeOptions[gonvme.MockNumberOfTCPTargets] = strconv.Itoa(option.mockNumberOfNVMeTCPTargets)
	}
	if option.mockNumberOfISCSITargets != 0 {
		mockISCSIOptions[goiscsi.MockNumberOfTargets] = strconv.Itoa(option.mockNumberOfISCSITargets)
	}

	iscsiConnectorMock = new(mocks.ISCSIConnector)
	nvmeConnectorMock = new(mocks.NVMEConnector)
	fcConnectorMock = new(mocks.FcConnector)
	utilMock = new(mocks.UtilInterface)
	fsMock = new(mocks.FsInterface)
	ctrlMock = new(mocks.ControllerInterface)
	clientMock = new(gopowerstoremock.Client)
	iscsiLibMock = goiscsi.NewMockISCSI(mockISCSIOptions)
	nvmeLibMock = gonvme.NewMockNVMe(mockNVMeOptions)

	// Pre-seed the metadata retriever singleton with a mock so that
	// NewFSCheckRunner does not attempt a real gRPC connection.
	mockMDR := new(MockMetadataRetrieverClient)
	mockMDR.On("GetPVCLabelsByPVName", mock.Anything, mock.Anything).Return(&retriever.GetPVCLabelsByPVNameResponse{}, nil)
	metadataRetrieverOnce.Do(func() {}) // mark as done so the real init is skipped
	cachedMetadataRetriever = mockMDR

	arrays := getTestArrays()

	nodeSvc = &Service{
		Fs:              fsMock,
		ctrlSvc:         ctrlMock,
		iscsiConnector:  iscsiConnectorMock,
		nvmeConnector:   nvmeConnectorMock,
		fcConnector:     fcConnectorMock,
		iscsiLib:        iscsiLibMock,
		nvmeLib:         nvmeLibMock,
		nodeID:          validNodeID,
		initialized:     true,
		isPodmonEnabled: false,
		opts: Opts{
			KubeNodeName: "node1",
		},
	}

	k8sutils.Kubeclient = getBaseClient()

	nodeSvc.iscsiTargets = make(map[string][]string)
	nodeSvc.nvmeTargets = make(map[string][]string)
	nodeSvc.useFC = make(map[string]bool)
	nodeSvc.useNVME = make(map[string]bool)
	old := ReachableEndPoint
	func() { ReachableEndPoint = old }()
	ReachableEndPoint = func(ip string) bool {
		if ip == "192.168.1.1" || ip == "192.168.1.2" || ip == "192.168.1.3" || ip == "192.168.1.4" {
			return true
		}
		return false
	}
	nodeSvc.SetArrays(arrays)
	nodeSvc.SetDefaultArray(arrays[firstValidIP])
}

func setDefaultNodeLabelsMock() {
}

var options []variableOption

var _ = ginkgo.Describe("CSINodeService", func() {
	_ = os.Setenv(identifiers.EnvKubeNodeName, "node1")

	ginkgo.BeforeEach(func() {
		setVariables(options...)
	})

	nasData := []gopowerstore.NAS{
		{
			NfsServers: []gopowerstore.NFSServerInstance{
				{
					IsNFSv4Enabled: true,
					IsNFSv3Enabled: false,
				},
			},
		},
	}
	ginkgo.Describe("calling Init()", func() {
		ginkgo.When("there is no suitable host", func() {
			ginkgo.It("should create this host", func() {
				nodeSvc.nodeID = ""
				fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
					Return(validFCTargetsWWPN, nil)

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				clientMock.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "not-matching-port-name",
							PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
						}},
						Name: "host-name",
					}}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
				setDefaultNodeLabelsMock()
				nodeSvc.opts.NodeNamePrefix = ""
				err := nodeSvc.Init()
				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("failed to read nodeID file", func() {
			ginkgo.It("should fail", func() {
				nodeSvc.nodeID = ""

				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), errors.New("no such file"))
				setDefaultNodeLabelsMock()

				err := nodeSvc.Init()
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("no such file"))
			})
		})
		ginkgo.When("failed to get outbound ip", func() {
			ginkgo.It("should fail", func() {
				nodeSvc.nodeID = ""

				fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					errors.New("failed to dial"),
				)
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
					Return(validFCTargetsWWPN, nil)

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				clientMock.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "not-matching-port-name",
							PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
						}},
						Name: "host-name",
					}}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
				setDefaultNodeLabelsMock()
				nodeSvc.opts.NodeNamePrefix = ""
				err := nodeSvc.Init()
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("Could not connect to PowerStore array"))
			})
		})
		ginkgo.When("failed to get node id", func() {
			ginkgo.It("should fail", func() {
				nodeSvc.nodeID = ""

				fsMock.On("ReadFile", mock.Anything).Return([]byte("toooooooooooooooooooooo-looooooooooooooooooooooooooooooooooooooooong"), nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
					Return(validFCTargetsWWPN, nil)

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				clientMock.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "not-matching-port-name",
							PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
						}},
						Name: "host-name",
					}}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
				setDefaultNodeLabelsMock()
				nodeSvc.opts.NodeNamePrefix = ""
				err := nodeSvc.Init()
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("node name prefix is too long"))
			})
		})

		ginkgo.When("there IS a suitable host", func() {
			ginkgo.When("nodeID != hostName", func() {
				ginkgo.It("should reuse host", func() {
					nodeSvc.nodeID = ""
					fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
					conn, _ := net.Dial("udp", "127.0.0.1:80")
					fsMock.On("NetDial", mock.Anything).Return(
						conn,
						nil,
					)
					iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
						Return(validISCSIInitiators, nil)
					nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
						Return(validNVMEInitiators, nil)
					fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
						Return(validFCTargetsWWPN, nil)

					clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
						Return(gopowerstore.Host{}, gopowerstore.APIError{
							ErrorMsg: &api.ErrorMsg{
								StatusCode: http.StatusNotFound,
							},
						})
					clientMock.On("GetHosts", mock.Anything).Return(
						[]gopowerstore.Host{{
							ID: "host-id",
							Initiators: []gopowerstore.InitiatorInstance{{
								PortName: validISCSIInitiators[0],
								PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
							}},
							Name: "host-name",
						}}, nil,
					)
					clientMock.On("ModifyHost", mock.Anything, mock.Anything, "host-id").
						Return(gopowerstore.CreateResponse{ID: "host-id"}, nil)
					setDefaultNodeLabelsMock()
					clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)

					err := nodeSvc.Init()
					gomega.Expect(err).To(gomega.BeNil())
				})

				ginkgo.It("should reuse host [CHAP]", func() {
					nodeSvc.nodeID = ""
					_ = csictx.Setenv(context.Background(), identifiers.EnvEnableCHAP, "true")
					conn, _ := net.Dial("udp", "127.0.0.1:80")
					fsMock.On("NetDial", mock.Anything).Return(
						conn,
						nil,
					)
					fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)

					iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
						Return(validISCSIInitiators, nil)
					nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
						Return(validNVMEInitiators, nil)
					fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
						Return(validFCTargetsWWPN, nil)

					clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
						Return(gopowerstore.Host{}, gopowerstore.APIError{
							ErrorMsg: &api.ErrorMsg{
								StatusCode: http.StatusNotFound,
							},
						})
					clientMock.On("GetHosts", mock.Anything).Return(
						[]gopowerstore.Host{{
							ID: "host-id",
							Initiators: []gopowerstore.InitiatorInstance{{
								PortName: validISCSIInitiators[0],
								PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
							}},
							Name: "host-name",
						}}, nil,
					)
					clientMock.On("ModifyHost", mock.Anything, mock.Anything, "host-id").
						Return(gopowerstore.CreateResponse{ID: "host-id"}, nil)
					setDefaultNodeLabelsMock()
					clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)

					err := nodeSvc.Init()
					gomega.Expect(err).To(gomega.BeNil())
				})
			})
		})

		ginkgo.When("using FC", func() {
			ginkgo.It("should create FC host", func() {
				nodeSvc.Arrays()[firstValidIP].BlockProtocol = identifiers.FcTransport
				nodeSvc.nodeID = ""
				nodeSvc.useFC[firstGlobalID] = true
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				_ = csictx.Setenv(context.Background(), identifiers.EnvFCPortsFilterFilePath, "filter-path")

				fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil).Once()
				fsMock.On("ReadFile", "filter-path").
					Return([]byte(validFCTargetsWWPNPowerstore[0]+","+validFCTargetsWWPNPowerstore[1]), nil).Once()

				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
					Return(validFCTargetsWWPN, nil)

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				clientMock.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "not-matching-port-name",
							PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
						}},
						Name: "host-name",
					}}, nil,
				)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
				setDefaultNodeLabelsMock()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)

				err := nodeSvc.Init()
				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("using NVMe", func() {
			ginkgo.It("should create NVMe host", func() {
				nodeSvc.Arrays()[firstValidIP].BlockProtocol = identifiers.NVMEFCTransport
				nodeSvc.nodeID = ""
				nodeSvc.useNVME[firstGlobalID] = true
				fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
					Return(validFCTargetsWWPN, nil)

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				clientMock.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "not-matching-port-name",
							PortType: gopowerstore.InitiatorProtocolTypeEnumNVME,
						}},
						Name: "host-name",
					}}, nil,
				)

				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
				setDefaultNodeLabelsMock()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)

				err := nodeSvc.Init()
				gomega.Expect(err).To(gomega.BeNil())
			})

			ginkgo.It("should create NVMe host and check for duplicate UUIDs", func() {
				nodeSvc.Arrays()[firstValidIP].BlockProtocol = identifiers.NVMEFCTransport
				nodeSvc.nodeID = ""
				nodeSvc.useNVME[firstGlobalID] = true
				fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
					Return(validFCTargetsWWPN, nil)

				nodeSvc.opts.KubeNodeName = identifiers.EnvKubeNodeName
				nodeSvc.opts.KubeConfigPath = identifiers.EnvKubeConfigPath

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				clientMock.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "not-matching-port-name",
							PortType: gopowerstore.InitiatorProtocolTypeEnumNVME,
						}},
						Name: "host-name",
					}}, nil,
				)

				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
				setDefaultNodeLabelsMock()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)

				_ = k8sutils.Kubeclient.SetNodeLabel(context.Background(), "node1", "hostnqn-uuid", "duplicate-uuid")
				_ = k8sutils.Kubeclient.SetNodeLabel(context.Background(), "node2", "hostnqn-uuid", "duplicate-uuid")

				err := nodeSvc.Init()
				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("protocol flag initialization", func() {
			ginkgo.It("should have correct entry for each array - NVMeTCP and iSCSI", func() {
				nodeSvc.Arrays()[firstValidIP].BlockProtocol = identifiers.NVMETCPTransport
				nodeSvc.Arrays()[secondValidIP].BlockProtocol = identifiers.ISCSITransport
				nodeSvc.nodeID = ""
				fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(conn, nil)
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
					Return(validFCTargetsWWPN, nil)

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				clientMock.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "not-matching-port-name",
							PortType: gopowerstore.InitiatorProtocolTypeEnumNVME,
						}},
						Name: "host-name",
					}}, nil,
				)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
				setDefaultNodeLabelsMock()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)

				err := nodeSvc.Init()
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(nodeSvc.useNVME[firstGlobalID]).To(gomega.BeTrue())
				gomega.Expect(nodeSvc.useFC[firstGlobalID]).To(gomega.BeFalse())
				gomega.Expect(nodeSvc.useNVME[secondGlobalID]).To(gomega.BeFalse())
				gomega.Expect(nodeSvc.useFC[secondGlobalID]).To(gomega.BeFalse())
			})

			ginkgo.It("should have correct entry for each array - iSCSI and NVMeFC", func() {
				nodeSvc.Arrays()[firstValidIP].BlockProtocol = identifiers.ISCSITransport
				nodeSvc.Arrays()[secondValidIP].BlockProtocol = identifiers.NVMEFCTransport
				nodeSvc.nodeID = ""
				fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(conn, nil)
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
					Return(validFCTargetsWWPN, nil)

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})
				clientMock.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "not-matching-port-name",
							PortType: gopowerstore.InitiatorProtocolTypeEnumNVME,
						}},
						Name: "host-name",
					}}, nil,
				)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
				setDefaultNodeLabelsMock()
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)

				err := nodeSvc.Init()
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(nodeSvc.useNVME[firstGlobalID]).To(gomega.BeFalse())
				gomega.Expect(nodeSvc.useFC[firstGlobalID]).To(gomega.BeFalse())
				gomega.Expect(nodeSvc.useNVME[secondGlobalID]).To(gomega.BeTrue())
				gomega.Expect(nodeSvc.useFC[secondGlobalID]).To(gomega.BeTrue())
			})

			ginkgo.It("should set useNVME/useFC when transport is not set", func() {
				nodeSvc.useNVME[firstGlobalID] = false
				nodeSvc.useFC[firstGlobalID] = false
				nodeSvc.nodeID = ""
				fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(conn, nil)
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
					Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
					Return(validFCTargetsWWPN, nil)

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
						},
					})

				clientMock.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "not-matching-port-name",
							PortType: gopowerstore.InitiatorProtocolTypeEnumNVME,
						}},
						Name: "host-name",
					}}, nil,
				)

				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
				setDefaultNodeLabelsMock()

				nodeSvc.Arrays()[firstValidIP].BlockProtocol = "default_protocol"
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)

				err := nodeSvc.Init()
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(nodeSvc.useNVME[firstGlobalID]).To(gomega.BeTrue())
				gomega.Expect(nodeSvc.useFC[firstGlobalID]).To(gomega.BeTrue())
			})
		})

		ginkgo.When("using NFS when length of all initiators is 0", func() {
			ginkgo.It("should probe successfully", func() {
				nodeSvc.nodeID = ""
				// setup mocks
				fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(conn, nil)
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
					Return([]string{}, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
					Return([]string{}, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
					Return([]string{}, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)

				err := nodeSvc.Init()
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(nodeSvc.useNVME[firstGlobalID]).To(gomega.BeFalse())
				gomega.Expect(nodeSvc.useFC[firstGlobalID]).To(gomega.BeFalse())
				gomega.Expect(nodeSvc.useNVME[secondGlobalID]).To(gomega.BeFalse())
				gomega.Expect(nodeSvc.useFC[secondGlobalID]).To(gomega.BeFalse())
				gomega.Expect(nodeSvc.useNFS).To(gomega.BeTrue())
			})
		})
	})

	ginkgo.Describe("calling nodeProbe", func() {
		ginkgo.When("failed to get host on array", func() {
			ginkgo.It("should fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
							Message:    "not found",
						},
					})
				arrays := getTestArrays()
				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("not found"))
			})
		})

		ginkgo.When("failed to get host on array but it's NFS only", func() {
			ginkgo.It("should not fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
					Return(gopowerstore.Host{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{
							StatusCode: http.StatusNotFound,
							Message:    "not found",
						},
					})
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				nodeSvc.useNFS = true
				arrays := getTestArrays()
				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				gomega.Expect(err).To(gomega.BeNil())
				nodeSvc.useNFS = false
			})
		})

		ginkgo.When("got host on array but iscsi initiators are not present", func() {
			ginkgo.It("should fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).Return(
					gopowerstore.Host{
						ID:         "host-id",
						Initiators: []gopowerstore.InitiatorInstance{},
						Name:       "host-name",
					}, nil,
				)

				arrays := getTestArrays()

				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{
						Name:    validClusterName,
						NVMeNQN: validNVMEInitiators[0],
					}, nil)
				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("no active iscsi sessions"))
			})
		})

		ginkgo.When("got host on array but nvme initiators are not present", func() {
			ginkgo.It("should fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).Return(
					gopowerstore.Host{
						ID:         "host-id",
						Initiators: []gopowerstore.InitiatorInstance{},
						Name:       "host-name",
					}, nil,
				)

				arrays := getTestArrays()
				nodeSvc.useNVME[firstGlobalID] = true
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{
						Name:    validClusterName,
						NVMeNQN: validNVMEInitiators[0],
					}, nil)
				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				nodeSvc.useNVME[firstGlobalID] = false
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("no active nvme sessions"))
			})
		})

		ginkgo.When("got host on array but iscsi initiators are not present and UseNFS is true at the beginning", func() {
			ginkgo.It("should not fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).Return(
					gopowerstore.Host{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{
							{
								PortName: validISCSIPortals[0],
								PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
							},
						},
						Name: "host-name",
					}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{
						Name:    validClusterName,
						NVMeNQN: validNVMEInitiators[0],
					}, nil)
				nodeSvc.useNFS = true
				arrays := getTestArrays()
				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				nodeSvc.useNFS = false
				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("got host on array but nvme initiators are not present and UseNFS is true at the beginning", func() {
			ginkgo.It("should not fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).Return(
					gopowerstore.Host{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{
							{
								PortName: validISCSIPortals[0],
								PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
							},
						},
						Name: "host-name",
					}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{
						Name:    validClusterName,
						NVMeNQN: validNVMEInitiators[0],
					}, nil)
				nodeSvc.useNFS = true
				nodeSvc.useNVME[firstGlobalID] = true
				arrays := getTestArrays()
				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				nodeSvc.useNFS = false
				nodeSvc.useNVME[firstGlobalID] = false
				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("got host on array but it's NFS type at the beginning but later found iscsi active sessions", func() {
			ginkgo.It("should not fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).Return(
					gopowerstore.Host{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{
							{
								ActiveSessions: []gopowerstore.ActiveSessionInstance{
									{
										PortName: validISCSITargets[0],
									},
								},
								PortName: validISCSIPortals[0],
								PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
							},
							{
								ActiveSessions: []gopowerstore.ActiveSessionInstance{
									{
										PortName: validISCSITargets[1],
									},
								},
								PortName: validISCSIPortals[1],
								PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
							},
						},
						Name: "host-name",
					}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				arrays := getTestArrays()
				nodeSvc.useNFS = true
				nodeSvc.iscsiTargets[firstGlobalID] = []string{"iqn.2015-10.com.dell:dellemc-foobar-123-a-7ceb34a0"}
				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(nodeSvc.useNFS).To(gomega.BeFalse())
			})
		})

		ginkgo.When("got host on array but it's NFS type at the beginning but later found nvme active sessions", func() {
			ginkgo.It("should not fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).Return(
					gopowerstore.Host{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{
							{
								ActiveSessions: []gopowerstore.ActiveSessionInstance{
									{
										PortName: validNVMETCPTargets[0],
									},
								},
								PortName: validNVMETCPPortals[0],
								PortType: gopowerstore.InitiatorProtocolTypeEnumNVME,
							},
							{
								ActiveSessions: []gopowerstore.ActiveSessionInstance{
									{
										PortName: validNVMETCPTargets[1],
									},
								},
								PortName: validNVMETCPPortals[1],
								PortType: gopowerstore.InitiatorProtocolTypeEnumNVME,
							},
						},
						Name: "host-name",
					}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				arrays := getTestArrays()
				nodeSvc.useNFS = true
				nodeSvc.useNVME[firstGlobalID] = true
				nodeSvc.nvmeTargets[firstGlobalID] = []string{"nqn.1988-11.com.dell.mock:00:e6e2d5b871f1403E169D0"}
				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				nodeSvc.useNVME[firstGlobalID] = false
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(nodeSvc.useNFS).To(gomega.BeFalse())
			})
		})

		ginkgo.When("host as well as initiators are present but active sessions are not present on node", func() {
			ginkgo.It("should fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).Return(
					gopowerstore.Host{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{
							{
								PortName: validISCSIInitiators[0],
								PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
							},
							{
								PortName: validISCSIInitiators[1],
								PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
							},
						},
						Name: "host-name",
					}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, nil)
				arrays := getTestArrays()
				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("no active iscsi sessions"))
			})
		})

		ginkgo.When("host as well as iscsi active sessions are present on array", func() {
			ginkgo.It("should not fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).Return(
					gopowerstore.Host{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{
							{
								PortName: validISCSIInitiators[0],
								PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
							},
							{
								PortName: validISCSIInitiators[1],
								PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
							},
						},
						Name: "host-name",
					}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				arrays := getTestArrays()
				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("no active iscsi sessions"))

				nodeSvc.iscsiTargets[firstGlobalID] = []string{"iqn.2015-10.com.dell:dellemc-foobar-123-a-7ceb34a0"}
				nodeSvc.startNodeToArrayConnectivityCheck(context.Background())

				err = nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("host as well as active sessions are present on array for FC protocol", func() {
			ginkgo.It("should not fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).Return(
					gopowerstore.Host{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{
							{
								ActiveSessions: []gopowerstore.ActiveSessionInstance{
									{
										PortName: validFCTargetsWWPN[0],
									},
								},
								PortName: validFCTargetsWWPN[0],
								PortType: gopowerstore.InitiatorProtocolTypeEnumFC,
							},
							{
								ActiveSessions: []gopowerstore.ActiveSessionInstance{
									{
										PortName: validFCTargetsWWPN[1],
									},
								},
								PortName: validFCTargetsWWPN[1],
								PortType: gopowerstore.InitiatorProtocolTypeEnumFC,
							},
						},
						Name: "host-name",
					}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				arrays := getTestArrays()
				if nodeSvc.useNVME[firstGlobalID] {
					nodeSvc.useNVME[firstGlobalID] = false
				}
				if !nodeSvc.useFC[firstGlobalID] {
					nodeSvc.useFC[firstGlobalID] = true
				}

				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("host entry is found but no Active session on array for FC protocol", func() {
			ginkgo.It("should not fail", func() {
				nodeSvc.nodeID = "some-random-text"

				clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).Return(
					gopowerstore.Host{
						ID:         "host-id",
						Initiators: []gopowerstore.InitiatorInstance{},
						Name:       "host-name",
					}, nil,
				)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				arrays := getTestArrays()
				if nodeSvc.useNVME[firstGlobalID] {
					nodeSvc.useNVME[firstGlobalID] = false
				}
				nodeSvc.useFC[firstGlobalID] = true

				err := nodeSvc.nodeProbe(context.Background(), arrays["gid1"])
				gomega.Expect(err).ToNot(gomega.BeNil())
				if nodeSvc.useFC[firstGlobalID] {
					nodeSvc.useFC[firstGlobalID] = false
				}
			})
		})
	})

	ginkgo.Describe("calling NodeStage()", func() {
		stagingPath := filepath.Join(nodeStagePrivateDir, validBaseVolumeID)
		ginkgo.When("using iSCSI", func() {
			ginkgo.It("should successfully stage iSCSI volume", func() {
				setDefaultClientMocks()
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				scsiStageVolumeOK(utilMock, fsMock)
				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
			})
		})

		ginkgo.When("using NVMeFC", func() {
			ginkgo.It("should successfully stage NVMeFC volume", func() {
				setDefaultClientMocks()
				nodeSvc.useNVME[firstGlobalID] = true
				nodeSvc.useFC[firstGlobalID] = true
				nvmeConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything, true).Return(gobrick.Device{}, nil)

				scsiStageVolumeOK(utilMock, fsMock)
				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
			})
		})

		ginkgo.When("using FC", func() {
			ginkgo.It("should successfully stage FC volume", func() {
				setDefaultClientMocks()
				nodeSvc.useFC[firstGlobalID] = true
				fcConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)

				scsiStageVolumeOK(utilMock, fsMock)
				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
			})
		})

		ginkgo.When("using NFS", func() {
			ginkgo.It("should successfully stage NFS volume", func() {
				stagingPath := filepath.Join(nodeStagePrivateDir, validBaseVolumeID)
				utilMock.On("Mount", mock.Anything, validNfsExportPath, stagingPath, "").Return(nil)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkdirAll", stagingPath, mock.Anything).Return(nil).Once()
				fsMock.On("MkdirAll", filepath.Join(stagingPath, commonNfsVolumeFolder), mock.Anything).Return(nil).Once()
				fsMock.On("Chmod", filepath.Join(stagingPath, commonNfsVolumeFolder), os.ModeSticky|os.ModePerm).Return(nil)
				fsMock.On("GetUtil").Return(utilMock)

				publishContext := make(map[string]string)
				publishContext["NfsExportPath"] = validNfsExportPath

				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validNfsVolumeID,
					PublishContext:    publishContext,
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "multi-writer", "nfs",
					),
				})

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
			})
		})

		ginkgo.When("using NFS with posix acls", func() {
			ginkgo.It("should successfully stage NFS volume", func() {
				nfsv4ACLsMock := new(mocks.NFSv4ACLsInterface)

				stagingPath := filepath.Join(nodeStagePrivateDir, validBaseVolumeID)
				utilMock.On("Mount", mock.Anything, validNfsExportPath, stagingPath, "").Return(nil)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkdirAll", stagingPath, mock.Anything).Return(nil).Once()
				fsMock.On("MkdirAll", filepath.Join(stagingPath, commonNfsVolumeFolder), mock.Anything).Return(nil).Once()
				fsMock.On("Chmod", filepath.Join(stagingPath, commonNfsVolumeFolder), os.ModeSticky|os.ModePerm).Return(nil)
				fsMock.On("GetUtil").Return(utilMock)

				publishContext := make(map[string]string)
				publishContext["NfsExportPath"] = validNfsExportPath
				publishContext[identifiers.KeyNasName] = validNasName
				publishContext[identifiers.KeyNfsACL] = "0777"

				nfsServers := []gopowerstore.NFSServerInstance{
					{
						ID:             validNfsServerID,
						IsNFSv4Enabled: true,
					},
				}

				clientMock.On("GetNfsServer", mock.Anything, validNasName).Return(gopowerstore.NFSServerInstance{ID: validNfsServerID, IsNFSv4Enabled: true}, nil)
				clientMock.On("GetNASByName", mock.Anything, validNasName).Return(gopowerstore.NAS{ID: validNasID, NfsServers: nfsServers}, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				nfsv4ACLsMock.On("SetNfsv4Acls", mock.Anything, mock.Anything).Return(nil)

				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validNfsVolumeID,
					PublishContext:    publishContext,
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "multi-writer", "nfs",
					),
				})

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
			})
		})

		ginkgo.When("using NFS with NFSv4 acls", func() {
			ginkgo.It("should successfully stage NFS volume", func() {
				nfsv4ACLsMock := new(mocks.NFSv4ACLsInterface)

				stagingPath := filepath.Join(nodeStagePrivateDir, validBaseVolumeID)
				utilMock.On("Mount", mock.Anything, validNfsExportPath, stagingPath, "").Return(nil)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkdirAll", stagingPath, mock.Anything).Return(nil).Once()
				fsMock.On("MkdirAll", filepath.Join(stagingPath, commonNfsVolumeFolder), mock.Anything).Return(nil).Once()
				fsMock.On("Chmod", filepath.Join(stagingPath, commonNfsVolumeFolder), os.ModeSticky|os.ModePerm).Return(nil)
				fsMock.On("GetUtil").Return(utilMock)

				publishContext := make(map[string]string)
				publishContext["NfsExportPath"] = validNfsExportPath
				publishContext[identifiers.KeyNfsACL] = "A::OWNER@:RWX"

				nfsServers := []gopowerstore.NFSServerInstance{
					{
						ID:             validNfsServerID,
						IsNFSv4Enabled: true,
					},
				}

				nfsv4ACLsMock.On("SetNfsv4Acls", mock.Anything, mock.Anything).Return(nil)
				clientMock.On("GetNASByName", mock.Anything, "").Return(gopowerstore.NAS{ID: validNasID, NfsServers: nfsServers}, nil)
				clientMock.On("GetNfsServer", mock.Anything, mock.Anything).Return(gopowerstore.NFSServerInstance{ID: validNfsServerID, IsNFSv4Enabled: true}, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				_, _ = nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validNfsVolumeID,
					PublishContext:    publishContext,
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "multi-writer", "nfs",
					),
				})
			})
		})

		ginkgo.When("using iSCSI for Metro volume", func() {
			ginkgo.When("hostConnectivity is not configured in the secret (backward compatibility)", func() {
				ginkgo.It("should successfully stage Metro iSCSI volume", func() {
					setDefaultClientMocks()
					iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil).Times(4)
					scsiStageVolumeOK(utilMock, fsMock)
					scsiStageRemoteMetroVolumeOK(utilMock, fsMock)
					metroVolumeID := fmt.Sprintf("%s:%s/%s", validBlockVolumeHandle, validRemoteVolID, secondValidIP)
					res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
						VolumeId:          metroVolumeID,
						PublishContext:    getValidUniformMetroPublishContext(),
						StagingTargetPath: nodeStagePrivateDir,
						VolumeCapability: getCapabilityWithVoltypeAccessFstype(
							"mount", "single-writer", "ext4",
						),
					})
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
				})
			})

			ginkgo.When("hostConnectivity is configured for non-uniform metro", func() {
				var defaultNodeID string
				ginkgo.BeforeEach(func() {
					defaultNodeID = nodeSvc.nodeID
					arrays := getTestArrays()
					arrays[firstValidIP].HostConnectivity = &array.HostConnectivity{
						Local: corev1.NodeSelector{
							NodeSelectorTerms: []corev1.NodeSelectorTerm{
								{
									MatchExpressions: []corev1.NodeSelectorRequirement{
										{
											Key:      zoneLabelKey,
											Operator: "In",
											Values:   []string{zone1LabelValue},
										},
									},
								},
							},
						},
					}
					arrays[secondValidIP].HostConnectivity = &array.HostConnectivity{
						Local: corev1.NodeSelector{
							NodeSelectorTerms: []corev1.NodeSelectorTerm{
								{
									MatchExpressions: []corev1.NodeSelectorRequirement{
										{
											Key:      zoneLabelKey,
											Operator: "In",
											Values:   []string{zone2LabelValue},
										},
									},
								},
							},
						},
					}
					nodeSvc.SetArrays(arrays)
					nodeSvc.SetDefaultArray(arrays[firstValidIP])
					k8sutils.Kubeclient = &k8sutils.K8sClient{
						Clientset: fake.NewClientset([]runtime.Object{
							&corev1.Node{
								ObjectMeta: metav1.ObjectMeta{
									Name:        validNodeID,
									Labels:      zone1Label,
									Annotations: map[string]string{identifiers.KeyNodeID: "{" + strconv.Quote(identifiers.Name) + ":" + strconv.Quote(validNodeID) + "}"},
								},
							},
							&corev1.Node{
								ObjectMeta: metav1.ObjectMeta{
									Name:        validNodeID2,
									Labels:      zone2Label,
									Annotations: map[string]string{identifiers.KeyNodeID: "{" + strconv.Quote(identifiers.Name) + ":" + strconv.Quote(validNodeID2) + "}"},
								},
							},
						}...),
					}
				})
				ginkgo.AfterEach(func() {
					// resetting for other tests, since we're all using the same instance
					arrays := getTestArrays()
					nodeSvc.SetArrays(arrays)
					nodeSvc.SetDefaultArray(arrays[firstValidIP])
					nodeSvc.nodeID = defaultNodeID
					k8sutils.Kubeclient = getBaseClient()
				})

				ginkgo.It("should not stage local volume when local array no connectivity to node", func() {
					// publish to the "remote" node
					nodeSvc.nodeID = validNodeID2

					clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).Return(gopowerstore.Volume{
						ID:                        validBaseVolID,
						MetroReplicationSessionID: validMetroSessionID,
					}, nil)
					clientMock.On("GetReplicationSessionByID", mock.Anything, validMetroSessionID).Return(gopowerstore.ReplicationSession{
						ID:                 validMetroSessionID,
						State:              gopowerstore.RsStateOk,
						LocalResourceState: string(gopowerstore.ReplicationResourceStatePromoted),
					}, nil)

					setDefaultClientMocks()
					iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil).Times(2)
					scsiStageRemoteMetroVolumeOK(utilMock, fsMock)
					metroVolumeID := fmt.Sprintf("%s:%s/%s", validBlockVolumeHandle, validRemoteVolID, secondValidIP)
					req := &csi.NodeStageVolumeRequest{
						VolumeId: metroVolumeID,
						// do not include identifiers.TargetMapDeviceWWN in publish context
						PublishContext:    getValidRemoteMetroPublishContext(),
						StagingTargetPath: nodeStagePrivateDir,
						VolumeCapability: getCapabilityWithVoltypeAccessFstype(
							"mount", "single-writer", "ext4",
						),
					}
					resp, err := nodeSvc.NodeStageVolume(context.Background(), req)
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(resp).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
				})

				ginkgo.It("should not stage remote metro volume remote array has no connectivity to node", func() {
					setDefaultClientMocks()
					iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil).Times(2)
					scsiStageVolumeOK(utilMock, fsMock)
					metroVolumeID := fmt.Sprintf("%s:%s/%s", validBlockVolumeHandle, validRemoteVolID, secondValidIP)
					req := &csi.NodeStageVolumeRequest{
						VolumeId: metroVolumeID,
						// do not include identifiers.TargetMapRemoteDeviceWWN in publish context
						PublishContext:    getValidPublishContext(),
						StagingTargetPath: nodeStagePrivateDir,
						VolumeCapability: getCapabilityWithVoltypeAccessFstype(
							"mount", "single-writer", "ext4",
						),
					}
					resp, err := nodeSvc.NodeStageVolume(context.Background(), req)
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(resp).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
				})
			})
		})

		ginkgo.When("volume is already staged", func() {
			ginkgo.It("should return that stage is successful [SCSI]", func() {
				setDefaultClientMocks()
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("", nil)

				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
			})

			ginkgo.It("should return that stage is successful [NFS]", func() {
				publishContext := getValidPublishContext()
				publishContext["NfsExportPath"] = validNfsExportPath

				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("", nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validNfsVolumeID,
					PublishContext:    publishContext,
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "multi-writer", "nfs",
					),
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
			})
		})

		ginkgo.When("missing volume capabilities", func() {
			ginkgo.It("should fail", func() {
				req := &csi.NodeStageVolumeRequest{}
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				res, err := nodeSvc.NodeStageVolume(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume capability is required"))
			})
		})

		ginkgo.When("missing volume VolumeID", func() {
			ginkgo.It("should fail", func() {
				req := &csi.NodeStageVolumeRequest{
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					StagingTargetPath: nodeStagePrivateDir,
				}
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				res, err := nodeSvc.NodeStageVolume(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume ID is required"))
			})
		})

		ginkgo.When("invalid array ID", func() {
			ginkgo.It("should fail", func() {
				req := &csi.NodeStageVolumeRequest{
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeId:          invalidBlockVolumeID,
				}
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				res, err := nodeSvc.NodeStageVolume(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't find array with ID"))
			})
		})

		ginkgo.When("missing volume stage path", func() {
			ginkgo.It("should fail", func() {
				req := &csi.NodeStageVolumeRequest{
					VolumeCapability: getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					VolumeId:         validBlockVolumeHandle,
				}
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				res, err := nodeSvc.NodeStageVolume(context.Background(), req)
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).NotTo(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("staging target path is required"))
			})
		})

		ginkgo.When("device is found but not ready", func() {
			ginkgo.BeforeEach(func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
						Source: "volume-deleted",
					},
				}

				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)

				// Stage
				utilMock.On("BindMount", mock.Anything, "/dev",
					filepath.Join(nodeStagePrivateDir, validBaseVolumeID)).Return(nil).Once()
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(4)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).
					Return(mountInfo, nil).Twice()
				fsMock.On("MkFileIdempotent", filepath.Join(nodeStagePrivateDir, validBaseVolumeID)).
					Return(true, nil).Once()
				fsMock.On("GetUtil").Return(utilMock)

				// Unstage
				fsMock.On("GetUtil").Return(utilMock).Once()
				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil).Once()
			})

			ginkgo.It("should unstage and stage again", func() {
				setDefaultClientMocks()
				fsMock.On("Remove", stagingPath).Return(nil).Once()

				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
			})

			ginkgo.When("unstaging fails", func() {
				setVariables()
				setDefaultClientMocks()
				ginkgo.It("should fail", func() {
					setDefaultClientMocks()
					e := errors.New("os-error")
					fsMock.On("Remove", stagingPath).Return(e).Once()
					fsMock.On("IsNotExist", e).Return(false)
					fsMock.On("IsDeviceOrResourceBusy", e).Return(false)

					res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
						VolumeId:          validBlockVolumeHandle,
						PublishContext:    getValidPublishContext(),
						StagingTargetPath: nodeStagePrivateDir,
						VolumeCapability: getCapabilityWithVoltypeAccessFstype(
							"mount", "single-writer", "ext4",
						),
					})
					gomega.Expect(err).ToNot(gomega.BeNil())
					gomega.Expect(res).To(gomega.BeNil())
					gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to unmount volume"))
				})
			})
		})

		ginkgo.When("publish context is incorrect", func() {
			ginkgo.It("should fail [deviceWWN]", func() {
				setDefaultClientMocks()
				setFSmocks()
				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true
				}
				defer func() { isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc }()
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId: validBlockVolumeHandle,
					PublishContext: map[string]string{
						identifiers.TargetMapLUNAddress: validLUNID,
					},
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("deviceWWN must be in publish context"))
			})

			ginkgo.It("should fail [iscsiTargets]", func() {
				setDefaultClientMocks()
				setFSmocks()
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				_, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId: validBlockVolumeHandle,
					PublishContext: map[string]string{
						identifiers.TargetMapDeviceWWN:  validDeviceWWN,
						identifiers.TargetMapLUNAddress: validLUNID,
					},
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).To(gomega.BeNil())
			})

			ginkgo.It("should fail [nvmefcTargets]", func() {
				setDefaultClientMocks()
				setFSmocks()
				nvmeConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything, true).Return(gobrick.Device{}, nil)
				nodeSvc.useNVME[firstGlobalID] = true
				nodeSvc.useFC[firstGlobalID] = true
				_, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId: validBlockVolumeHandle,
					PublishContext: map[string]string{
						identifiers.TargetMapDeviceWWN:  validDeviceWWN,
						identifiers.TargetMapLUNAddress: validLUNID,
					},
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).To(gomega.BeNil())
			})

			ginkgo.It("should fail [nvmetcpTargets]", func() {
				setDefaultClientMocks()
				setFSmocks()
				nvmeConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything, false).Return(gobrick.Device{}, nil)
				nodeSvc.useNVME[firstGlobalID] = true
				nodeSvc.useFC[firstGlobalID] = false
				_, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId: validBlockVolumeHandle,
					PublishContext: map[string]string{
						identifiers.TargetMapDeviceWWN:  validDeviceWWN,
						identifiers.TargetMapLUNAddress: validLUNID,
					},
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).To(gomega.BeNil())
			})

			ginkgo.It("should fail [fcTargets]", func() {
				setDefaultClientMocks()
				setFSmocks()
				fcConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				nodeSvc.useFC[firstGlobalID] = true
				_, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId: validBlockVolumeHandle,
					PublishContext: map[string]string{
						identifiers.TargetMapDeviceWWN:  validDeviceWWN,
						identifiers.TargetMapLUNAddress: validLUNID,
					},
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).To(gomega.BeNil())
			})
		})

		ginkgo.When("can not connect device", func() {
			ginkgo.It("should fail", func() {
				setDefaultClientMocks()
				e := errors.New("connection-error")
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, e)

				scsiStageVolumeOK(utilMock, fsMock)
				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("unable to find device after multiple discovery attempts"))
			})
		})

		ginkgo.When("mount fails", func() {
			ginkgo.It("should fail", func() {
				setDefaultClientMocks()
				e := errors.New("mount-error")
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkFileIdempotent", filepath.Join(nodeStagePrivateDir, validBaseVolumeID)).Return(true, nil)
				fsMock.On("GetUtil").Return(utilMock)

				utilMock.On("BindMount", mock.Anything, "/dev", filepath.Join(nodeStagePrivateDir, validBaseVolumeID)).Return(e)

				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("error bind disk"))
			})
		})

		ginkgo.When("when mount call fails [NFS]", func() {
			publishContext := getValidPublishContext()
			publishContext["NfsExportPath"] = validNfsExportPath
			var req *csi.NodeStageVolumeRequest
			ginkgo.BeforeEach(func() {
				req = &csi.NodeStageVolumeRequest{
					VolumeId:          validNfsVolumeID,
					PublishContext:    publishContext,
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "multi-writer", "nfs",
					),
				}
			})

			ginkgo.It("should fail [MkdirAll target folder]", func() {
				stagingPath := filepath.Join(nodeStagePrivateDir, validBaseVolumeID)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkdirAll", stagingPath, mock.Anything).Return(errors.New("some-error"))

				res, err := nodeSvc.NodeStageVolume(context.Background(), req)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't create target folder"))
			})

			ginkgo.It("should fail [Mount]", func() {
				stagingPath := filepath.Join(nodeStagePrivateDir, validBaseVolumeID)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkdirAll", stagingPath, mock.Anything).Return(nil).Once()
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("Mount", mock.Anything, validNfsExportPath, stagingPath, "").Return(errors.New("some-error"))

				res, err := nodeSvc.NodeStageVolume(context.Background(), req)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("error mount nfs share"))
			})

			ginkgo.It("should fail [MkdirAll common folder]", func() {
				stagingPath := filepath.Join(nodeStagePrivateDir, validBaseVolumeID)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkdirAll", stagingPath, mock.Anything).Return(nil).Once()
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("Mount", mock.Anything, validNfsExportPath, stagingPath, "").Return(nil)
				fsMock.On("MkdirAll", filepath.Join(stagingPath, commonNfsVolumeFolder), mock.Anything).Return(errors.New("some-error"))

				res, err := nodeSvc.NodeStageVolume(context.Background(), req)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't create common folder"))
			})

			ginkgo.It("should fail [Chmod]", func() {
				stagingPath := filepath.Join(nodeStagePrivateDir, validBaseVolumeID)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkdirAll", stagingPath, mock.Anything).Return(nil).Once()
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("Mount", mock.Anything, validNfsExportPath, stagingPath, "").Return(nil)
				fsMock.On("MkdirAll", filepath.Join(stagingPath, commonNfsVolumeFolder), mock.Anything).Return(nil)
				fsMock.On("Chmod", filepath.Join(stagingPath, commonNfsVolumeFolder), os.ModeSticky|os.ModePerm).Return(errors.New("some-error"))

				res, err := nodeSvc.NodeStageVolume(context.Background(), req)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't change permissions of folder"))
			})
		})

		ginkgo.When("when ModifyNFSExport call fails [NFS]", func() {
			ginkgo.It("should fail", func() {
				stagingPath := filepath.Join(nodeStagePrivateDir, validBaseVolumeID)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkdirAll", stagingPath, mock.Anything).Return(nil).Once()
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("Mount", mock.Anything, validNfsExportPath, stagingPath, "").Return(nil)
				fsMock.On("MkdirAll", filepath.Join(stagingPath, commonNfsVolumeFolder), mock.Anything).Return(nil)
				fsMock.On("Chmod", filepath.Join(stagingPath, commonNfsVolumeFolder), os.ModeSticky|os.ModePerm).Return(nil)
				clientMock.On("ModifyNFSExport", mock.Anything, mock.Anything, mock.Anything).Return(gopowerstore.CreateResponse{}, errors.New("some-error"))
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true
				}
				defer func() { isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc }()
				publishContext := getValidPublishContext()
				publishContext["NfsExportPath"] = validNfsExportPath
				publishContext["allowRoot"] = "false"
				publishContext["NatIP"] = "192.168.1.1"
				req := &csi.NodeStageVolumeRequest{
					VolumeId:          validNfsVolumeID,
					PublishContext:    publishContext,
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "multi-writer", "nfs",
					),
				}
				res, err := nodeSvc.NodeStageVolume(context.Background(), req)

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failure when modifying nfs export"))
			})
		})

		ginkgo.When("when a uniform metro session is fractured", func() {
			var defaultCreateOrUpdateJournalEntryFunc func(ctx context.Context, name string, volumeHandle array.VolumeHandle, deferredArrayID string, nodeName string, operation string, request []byte) error
			var defaultCheckMetroStateFunc func(ctx context.Context, volumeHandle array.VolumeHandle, client gopowerstore.Client, client2 gopowerstore.Client) (*array.MetroFracturedResponse, bool, error)

			ginkgo.BeforeEach(func() {
				defaultCreateOrUpdateJournalEntryFunc = createOrUpdateJournalEntryFunc
				defaultCheckMetroStateFunc = checkMetroStateFunc
			})
			ginkgo.AfterEach(func() {
				// resetting for other tests, since we're all using the same instance
				createOrUpdateJournalEntryFunc = defaultCreateOrUpdateJournalEntryFunc
				checkMetroStateFunc = defaultCheckMetroStateFunc
			})

			ginkgo.It("should create a journal entry when remote is not staged", func() {
				setDefaultClientMocks()
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true
				}
				defer func() { isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc }()
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				scsiStageVolumeOK(utilMock, fsMock)

				// RemoteVolume get fails. So remoteVolume stage fails.
				clientMock.On("GetVolume", mock.Anything, "00000000-0000-0000-0000-000000000002").Return(gopowerstore.Volume{}, errors.New("some-error"))
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return &array.MetroFracturedResponse{IsFractured: true, State: "Promoted"}, false, nil
				}
				createOrUpdateJournalEntryFunc = func(_ context.Context, _ string, _ array.VolumeHandle, _ string, _ string, _ string, _ []byte) error {
					return nil
				}

				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validMetroVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
			})

			ginkgo.It("should fail a deferred replay while the metro session is still fractured", func() {
				setDefaultClientMocks()
				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool { return true }
				defer func() { isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc }()
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return &array.MetroFracturedResponse{IsFractured: true, State: "System_Demoted"}, true, nil
				}
				createOrUpdateJournalEntryFunc = func(_ context.Context, _ string, _ array.VolumeHandle, _ string, _ string, _ string, _ []byte) error {
					ginkgo.Fail("replay must not create a journal entry")
					return nil
				}

				ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(array.DeferredMetadataKey, "true"))
				res, err := nodeSvc.NodeStageVolume(ctx, &csi.NodeStageVolumeRequest{
					VolumeId:          validMetroVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(status.Code(err)).To(gomega.Equal(codes.Unavailable))
			})

			ginkgo.It("fails when both arrays are unreachable", func() {
				// ensure checking metro state will fail
				clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).Return(gopowerstore.Volume{}, errors.New("source array offline"))
				clientMock.On("GetVolume", mock.Anything, validRemoteBaseVolumeID).Return(gopowerstore.Volume{}, errors.New("target array offline"))

				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true
				}
				defer func() { isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc }()

				setDefaultClientMocks()
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				scsiStageVolumeOK(utilMock, fsMock)
				// RemoteVolume get fails. So remoteVolume stage fails.
				clientMock.On("GetVolume", mock.Anything, "00000000-0000-0000-0000-000000000002").Return(gopowerstore.Volume{}, errors.New("some-error"))
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return nil, false, fmt.Errorf("failed to get metro session info")
				}

				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validMetroVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
			})

			ginkgo.It("skips staging the demoted local array and stages remote, creating a journal entry", func() {
				// when checking metro state, indicate it is fractured and local is demoted
				clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).Return(gopowerstore.Volume{
					ID:                        validBaseVolumeID,
					MetroReplicationSessionID: validMetroSessionID,
				}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, validMetroSessionID).Return(gopowerstore.ReplicationSession{
					State:              "Fractured",
					LocalResourceState: "Demoted",
				}, nil)

				clientMock.On("GetVolume", mock.Anything, validRemoteBaseVolumeID).Return(gopowerstore.Volume{
					ID:                        validRemoteBaseVolumeID,
					MetroReplicationSessionID: validMetroSessionID,
				}, nil).After(100 * time.Millisecond)
				clientMock.On("GetReplicationSessionByID", mock.Anything, validMetroSessionID).Return(gopowerstore.ReplicationSession{
					State:              "Fractured",
					LocalResourceState: "Promoted",
				}, nil)

				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true
				}
				defer func() { isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc }()

				createOrUpdateJournalEntryFunc = func(_ context.Context, _ string, _ array.VolumeHandle, _ string, _ string, _ string, _ []byte) error {
					return nil
				}

				setDefaultClientMocks()
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				scsiStageRemoteMetroVolumeOK(utilMock, fsMock)

				journalCreated := false
				createOrUpdateJournalEntryFunc = func(_ context.Context, _ string, _ array.VolumeHandle, _ string, _ string, _ string, _ []byte) error {
					journalCreated = true
					return nil
				}

				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validMetroVolumeHandle,
					PublishContext:    getValidUniformMetroPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
				// only the remote device is connected; the demoted local array is never contacted for staging
				iscsiConnectorMock.AssertNumberOfCalls(ginkgo.GinkgoT(), "ConnectVolume", 1)
				gomega.Expect(journalCreated).To(gomega.BeTrue())
			})

			ginkgo.It("creates a journal entry when staging remote fails", func() {
				// when checking metro state, indicate it is fractured and local is promoted
				clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).Return(gopowerstore.Volume{
					ID:                        validBaseVolumeID,
					MetroReplicationSessionID: validMetroSessionID,
				}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, validMetroSessionID).Return(gopowerstore.ReplicationSession{
					State:              "Fractured",
					LocalResourceState: "Promoted",
				}, nil)

				clientMock.On("GetVolume", mock.Anything, validRemoteBaseVolumeID).Return(gopowerstore.Volume{
					ID:                        validRemoteBaseVolumeID,
					MetroReplicationSessionID: validMetroSessionID,
				}, nil).After(100 * time.Millisecond)
				clientMock.On("GetReplicationSessionByID", mock.Anything, validMetroSessionID).Return(gopowerstore.ReplicationSession{
					State:              "Fractured",
					LocalResourceState: "Demoted",
				}, nil)

				createOrUpdateJournalEntryFunc = func(_ context.Context, _ string, _ array.VolumeHandle, _ string, _ string, _ string, _ []byte) error {
					return nil
				}
				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true
				}
				defer func() { isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc }()

				setDefaultClientMocks()
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				// successfully stage the local
				scsiStageVolumeOK(utilMock, fsMock)
				// fail staging the remote
				scsiStageVolumeFail(utilMock, fsMock)

				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validMetroVolumeHandle,
					PublishContext:    getValidUniformMetroPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeStageVolumeResponse{}))
			})

			ginkgo.It("fails to create journal entry", func() {
				// stage the local side, should fail on the remote, triggering the creation of the journal entry
				clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).Return(gopowerstore.Volume{
					ID:                        validBaseVolumeID,
					MetroReplicationSessionID: validMetroSessionID,
				}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, validMetroSessionID).Return(gopowerstore.ReplicationSession{
					State:              "Fractured",
					LocalResourceState: "Promoted",
				}, nil)

				clientMock.On("GetVolume", mock.Anything, validRemoteBaseVolumeID).Return(gopowerstore.Volume{
					ID:                        validRemoteBaseVolumeID,
					MetroReplicationSessionID: validMetroSessionID,
				}, nil)

				originalIsNodeConnectedToArrayFunc := isNodeConnectedToArrayFunc
				isNodeConnectedToArrayFunc = func(_ context.Context, _ string, _ *array.PowerStoreArray) bool {
					return true
				}
				defer func() { isNodeConnectedToArrayFunc = originalIsNodeConnectedToArrayFunc }()

				setDefaultClientMocks()
				clientMock.On("GetHostByName", mock.Anything, validNodeID).Return(gopowerstore.Host{ID: validHostID}, nil)
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				scsiStageVolumeOK(utilMock, fsMock)
				scsiStageVolumeFail(utilMock, fsMock)

				createOrUpdateJournalEntryFunc = func(_ context.Context, _ string, _ array.VolumeHandle, _ string, _ string, _ string, _ []byte) error {
					return fmt.Errorf("unable to create journal entry")
				}

				res, err := nodeSvc.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
					VolumeId:          validMetroVolumeHandle,
					PublishContext:    getValidUniformMetroPublishContext(),
					StagingTargetPath: nodeStagePrivateDir,
					VolumeCapability: getCapabilityWithVoltypeAccessFstype(
						"mount", "single-writer", "ext4",
					),
				})

				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(res).To(gomega.BeNil())
			})
		})
	})

	ginkgo.Describe("calling NodeUnstage()", func() {
		stagingPath := filepath.Join(nodeStagePrivateDir, validBaseVolumeID)

		ginkgo.When("unstaging block volume", func() {
			ginkgo.It("should succeed [iSCSI]", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil)

				fsMock.On("Remove", stagingPath).Return(nil)
				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID), []byte(validDevName), os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, validDevName).Return(nil)

				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID)).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
			})
			ginkgo.It("should not query the demoted array when the metro session is fractured", func() {
				defaultCheck, defaultCancel := checkMetroStateFunc, cancelJournalEntriesFunc
				defer func() { checkMetroStateFunc, cancelJournalEntriesFunc = defaultCheck, defaultCancel }()
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return &array.MetroFracturedResponse{IsFractured: true, State: "System_Demoted"}, true, nil
				}
				var cancelledNode string
				var cancelledOps []string
				cancelJournalEntriesFunc = func(_ context.Context, _ string, nodeName string, ops ...string) error {
					cancelledNode, cancelledOps = nodeName, ops
					return nil
				}
				// no GetVolume mock is registered: querying the demoted array would panic the mock
				mountInfo := []gofsutil.Info{{Device: validDevName, Path: stagingPath}}
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)
				fsMock.On("Remove", mock.Anything).Return(nil)
				fsMock.On("WriteFile", mock.Anything, mock.Anything, mock.Anything).Return(nil)
				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, mock.Anything).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validMetroVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
				gomega.Expect(cancelledNode).To(gomega.Equal(nodeSvc.opts.KubeNodeName))
				gomega.Expect(cancelledOps).To(gomega.Equal([]string{"NodeStageVolume"}))
			})
			ginkgo.It("should not query the array during fracture when the local side is promoted (survivor demoted)", func() {
				defaultCheck, defaultCancel := checkMetroStateFunc, cancelJournalEntriesFunc
				defer func() { checkMetroStateFunc, cancelJournalEntriesFunc = defaultCheck, defaultCancel }()
				checkMetroStateFunc = func(_ context.Context, _ array.VolumeHandle, _ gopowerstore.Client, _ gopowerstore.Client) (*array.MetroFracturedResponse, bool, error) {
					return &array.MetroFracturedResponse{IsFractured: true, State: "System_Demoted"}, false, nil
				}
				var cancelledNode string
				var cancelledOps []string
				cancelJournalEntriesFunc = func(_ context.Context, _ string, nodeName string, ops ...string) error {
					cancelledNode, cancelledOps = nodeName, ops
					return nil
				}
				// no GetVolume mock is registered: querying the demoted array would panic the mock
				mountInfo := []gofsutil.Info{{Device: validDevName, Path: stagingPath}}
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)
				fsMock.On("Remove", mock.Anything).Return(nil)
				fsMock.On("WriteFile", mock.Anything, mock.Anything, mock.Anything).Return(nil)
				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, mock.Anything).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validMetroVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
				gomega.Expect(cancelledNode).To(gomega.Equal(nodeSvc.opts.KubeNodeName))
				gomega.Expect(cancelledOps).To(gomega.Equal([]string{"NodeStageVolume"}))
			})
			ginkgo.It("should fail, no targetPath [iSCSI]", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil)

				fsMock.On("Remove", stagingPath).Return(nil)
				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID), []byte(validDevName), os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, validDevName).Return(nil)

				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID)).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				_, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					StagingTargetPath: "",
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("staging target path is required"))
			})
			ginkgo.It("should fail, invalid array ID", func() {
				_, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          invalidBlockVolumeID,
					StagingTargetPath: nodeStagePrivateDir,
				})
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't find array with ID"))
			})
			ginkgo.It("should fail, because no mounts [iSCSI]", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, errors.New("fail"))
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil)

				fsMock.On("Remove", stagingPath).Return(nil)
				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID), []byte(validDevName), os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, validDevName).Return(nil)

				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID)).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				_, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("could not reliably determine existing mount for path"))
			})
			ginkgo.It("should fail, failed to unmount [iSCSI]", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, stagingPath).Return(errors.New("failed unmount"))

				fsMock.On("Remove", stagingPath).Return(nil)
				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID), []byte(validDevName), os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, validDevName).Return(nil)

				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID)).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				_, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("could not unmount de"))
			})
			ginkgo.It("should succeed, without path in mouninfo [iSCSI]", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   "invalid",
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", mock.Anything).Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil)

				fsMock.On("Remove", stagingPath).Return(nil)
				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID), []byte(validDevName), os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, validDevName).Return(nil)

				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID)).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
			})

			ginkgo.It("should succeed for Metro volume [iSCSI]", func() {
				mountInfo := []gofsutil.Info{{Device: validDevName, Path: stagingPath}}
				remoteStagingPath := filepath.Join(nodeStagePrivateDir, validRemoteVolID)
				remoteMountInfo := []gofsutil.Info{{Device: validDevName, Path: remoteStagingPath}}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(4)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil).Once()
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(remoteMountInfo, nil).Once()

				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil).Once()
				utilMock.On("Unmount", mock.Anything, remoteStagingPath).Return(nil).Once()
				fsMock.On("Remove", stagingPath).Return(nil)
				fsMock.On("Remove", remoteStagingPath).Return(nil)
				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID), []byte(validDevName), os.FileMode(0o640)).Return(nil)
				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validRemoteVolID), []byte(validDevName), os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, validDevName).Return(nil)

				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID)).Return(nil).Once()
				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validRemoteVolID)).Return(nil).Once()
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				metroVolumeID := fmt.Sprintf("%s:%s/%s", validBlockVolumeHandle, validRemoteVolID, secondValidIP)
				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          metroVolumeID,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
			})

			ginkgo.It("should succeed [FC]", func() {
				nodeSvc.useFC[firstGlobalID] = true
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}

				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
					Wwn:         "naa.68ccf09800e23ab798312a05426acae0",
				}, nil)

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil)

				fsMock.On("Remove", stagingPath).Return(nil)
				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID), []byte(validDevName), os.FileMode(0o640)).Return(nil)
				fcConnectorMock.On("DisconnectVolumeByWWN", mock.Anything, validDeviceWWN).Return(errors.New("mock disconnect failure")).Once()
				fcConnectorMock.On("DisconnectVolumeByWWN", mock.Anything, validDeviceWWN).Return(nil)
				fcConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, validDevName).Return(nil)

				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID)).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
			})

			ginkgo.It("should succeed [NVMe]", func() {
				nodeSvc.useNVME[firstGlobalID] = true
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil)

				fsMock.On("Remove", stagingPath).Return(nil)
				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID), []byte(validDevName), os.FileMode(0o640)).Return(nil)

				nvmeConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, validDevName).Return(nil)

				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID)).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
			})
			ginkgo.It("should succeed, on device or resource busy error", func() {
				remnantStagingPath := "/noderoot/" + stagingPath
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					}, {
						Device: validDevName,
						Path:   remnantStagingPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(4)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil)

				fsMock.On("Remove", stagingPath).Return(errors.New("remove " + stagingPath + ": device or resource busy")).Once()
				fsMock.On("IsDeviceOrResourceBusy", mock.Anything).Return(true)
				utilMock.On("Unmount", mock.Anything, remnantStagingPath).Return(nil)
				fsMock.On("Remove", stagingPath).Return(nil).Once()
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID), []byte(validDevName), os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, validDevName).Return(nil)

				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID)).Return(nil)

				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
			})
			ginkgo.It("should succeed when volume has already been deleted on array [iSCSI]", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusNotFound,
					},
				})
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil)

				fsMock.On("Remove", stagingPath).Return(nil)
				fsMock.On("WriteFile", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID), []byte(validDevName), os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, validDevName).Return(nil)

				fsMock.On("Remove", path.Join(nodeSvc.opts.TmpDir, validBaseVolumeID)).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)

				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
			})
			ginkgo.It("should failed due to inability to get volume [iSCSI]", func() {
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusBadGateway,
					},
				})

				_, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).ToNot(gomega.BeNil())
			})
		})
		ginkgo.When("unstaging nfs volume", func() {
			ginkgo.It("should succeed", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ReadFile", stagingPath+".nfs-autoselect.json").Return(nil, os.ErrNotExist)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil)

				fsMock.On("Remove", stagingPath).Return(nil)

				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validNfsVolumeID,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
			})

			ginkgo.It("should clean up auto-select export entry even when nfsAutoSelect flag is disabled (flag-toggle scenario)", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   stagingPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil)
				fsMock.On("Remove", stagingPath).Return(nil)

				// Metadata file exists from staging while auto-select was enabled
				metadataPath := stagingPath + ".nfs-autoselect.json"
				metadataJSON := `{"nasIP":"10.20.30.40","exportID":"export-1","discoveredNodeIP":"10.247.97.234","nasName":"my-nas-name","hostsListType":"RWRootHosts"}`
				fsMock.On("ReadFile", metadataPath).Return([]byte(metadataJSON), nil)
				fsMock.On("Remove", metadataPath).Return(nil)

				// ModifyNFSExport on clientMock to remove the host entry
				clientMock.On("ModifyNFSExport", mock.Anything, mock.MatchedBy(func(req *gopowerstore.NFSExportModify) bool {
					return len(req.RemoveRWRootHosts) == 1 && req.RemoveRWRootHosts[0] == "10.247.97.234/255.255.255.255"
				}), "export-1").Return(gopowerstore.CreateResponse{}, nil)

				// Explicitly disable nfsAutoSelect on node service (simulating restart with flag disabled)
				nodeSvc.nfsAutoSelect = false

				res, err := nodeSvc.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
					VolumeId:          validNfsVolumeID,
					StagingTargetPath: nodeStagePrivateDir,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnstageVolumeResponse{}))
			})
		})
	})

	ginkgo.Describe("calling NodePublish()", func() {
		stagingPath := filepath.Join(validStagingPath, validBaseVolumeID)

		ginkgo.When("publishing block volume as mount", func() {
			ginkgo.It("should succeed", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
				utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("", nil)
				utilMock.On("FormatWithResult", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&gofsutil.XFSFormatResult{}, nil)
				utilMock.On("Mount", mock.Anything, stagingPath, validTargetPath, "").Return(nil)

				res, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", ""),
					Readonly:          false,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodePublishVolumeResponse{}))
			})
		})
		ginkgo.When("publishing block volume as mount with RO", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
				utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("", nil)
				utilMock.On("FormatWithResult", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&gofsutil.XFSFormatResult{}, nil)
				utilMock.On("Mount", mock.Anything, stagingPath, validTargetPath, "").Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", ""),
					Readonly:          true,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("RO mount required but no fs detected on staged volume"))
			})
		})
		ginkgo.When("publishing block volume as mount with RO, fs exists", func() {
			ginkgo.It("should succeed", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(4)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
				utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("ext4", nil)
				utilMock.On("FormatWithResult", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&gofsutil.XFSFormatResult{}, nil)
				utilMock.On("Mount", mock.Anything, stagingPath, validTargetPath, "ext4", "ro").Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					Readonly:          true,
				})
				gomega.Expect(err).To(gomega.BeNil())
			})
		})
		ginkgo.When("publishing block volume as mount and unable to create dirs", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(errors.New("failed"))
				utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("", nil)
				utilMock.On("FormatWithResult", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&gofsutil.XFSFormatResult{}, nil)
				utilMock.On("Mount", mock.Anything, stagingPath, validTargetPath, "").Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "multiple-reader", ""),
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't create target dir"))
			})
		})
		ginkgo.When("publishing block volume as mount and getformat fails", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
				utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("", errors.New("failed"))
				utilMock.On("FormatWithResult", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&gofsutil.XFSFormatResult{}, nil)
				utilMock.On("Mount", mock.Anything, stagingPath, validTargetPath, "").Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", ""),
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("error while trying to detect fs"))
			})
		})
		ginkgo.When("publishing block volume as mount and disk preformatted", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
				utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("ext4", nil)
				utilMock.On("FormatWithResult", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&gofsutil.XFSFormatResult{}, nil)
				utilMock.On("Mount", mock.Anything, stagingPath, validTargetPath, "ext4").Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "xfs"),
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("Target device already formatted"))
			})
		})
		ginkgo.When("publishing formatting failed", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
				utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("", nil)
				utilMock.On("FormatWithResult", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return((*gofsutil.XFSFormatResult)(nil), errors.New("failed"))
				utilMock.On("Mount", mock.Anything, stagingPath, validTargetPath, "").Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", ""),
					Readonly:          false,
				})
				gomega.Expect(err).To(gomega.HaveOccurred())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("format failed"))
			})
		})
		ginkgo.When("publishing block volume as mount with multi-writer", func() {
			ginkgo.It("should succeed", func() {
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("MkFileIdempotent", validTargetPath).Return(true, nil)
				utilMock.On("BindMount", mock.Anything, stagingPath, validTargetPath).Return(nil)
				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
				utilMock.On("GetDiskFormat", mock.Anything, stagingPath).Return("", nil)
				utilMock.On("FormatWithResult", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&gofsutil.XFSFormatResult{}, nil)
				utilMock.On("Mount", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)
				fsMock.On("RemoveAll", mock.Anything).Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "multiple-writer", ""),
					Readonly:          false,
				})
				gomega.Expect(err).To(gomega.BeNil())
			})
		})
		ginkgo.When("publishing block volume as raw block", func() {
			ginkgo.It("should succeed", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkFileIdempotent", validTargetPath).Return(true, nil)
				utilMock.On("BindMount", mock.Anything, stagingPath, validTargetPath).Return(nil)

				res, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("block", "single-writer", "ext4"),
					Readonly:          false,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodePublishVolumeResponse{}))
			})
		})
		ginkgo.When("publishing block volume as raw block with RO", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkFileIdempotent", validTargetPath).Return(true, nil)
				utilMock.On("BindMount", mock.Anything, stagingPath, validTargetPath, "ro").Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("block", "single-writer", "ext4"),
					Readonly:          true,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("read only not supported for Block Volume"))
			})
		})
		ginkgo.When("publishing block and unable to create target", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkFileIdempotent", validTargetPath).Return(false, errors.New("failed"))
				utilMock.On("BindMount", mock.Anything, stagingPath, validTargetPath).Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("block", "single-writer", "ext4"),
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't create target file"))
			})
		})
		ginkgo.When("publishing block and unable to bind disk", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				fsMock.On("MkFileIdempotent", validTargetPath).Return(true, nil)
				utilMock.On("BindMount", mock.Anything, stagingPath, validTargetPath).Return(errors.New("failed to bind"))

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("block", "single-writer", "ext4"),
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("error bind disk"))
			})
		})
		ginkgo.When("publishing block and unable to get target mounts", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, errors.New("fail"))

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("block", "single-writer", "ext4"),
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't check mounts for path"))
			})
		})
		ginkgo.When("publishing block but volume already mounted with different capabilities", func() {
			ginkgo.It("should fail", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
						Opts:   []string{"ro"},
					},
				}
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("block", "single-writer", "ext4"),
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume already mounted but with different capabilities"))
			})
		})
		ginkgo.When("publishing nfs volume", func() {
			ginkgo.It("should succeed", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("Stat", filepath.Join(stagingPath, commonNfsVolumeFolder)).Return(&mocks.FileInfo{}, nil)
				stagingPath := filepath.Join(stagingPath, commonNfsVolumeFolder)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
				utilMock.On("BindMount", mock.Anything, stagingPath, validTargetPath).Return(nil)

				res, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validNfsVolumeID,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "multi-writer", "nfs"),
					Readonly:          false,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodePublishVolumeResponse{}))
			})
		})
		ginkgo.When("No volume ID specified", func() {
			ginkgo.It("should fail", func() {
				res, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          "",
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("block", "single-writer", "ext4"),
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("volume ID is required"))
				gomega.Expect(res).To(gomega.BeNil())
			})
		})
		ginkgo.When("No target path specified", func() {
			ginkgo.It("should fail", func() {
				res, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        "",
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("block", "single-writer", "ext4"),
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("targetPath is required"))
				gomega.Expect(res).To(gomega.BeNil())
			})
		})
		ginkgo.When("Invalid volume capabilities specified", func() {
			ginkgo.It("should fail", func() {
				res, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  nil,
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("VolumeCapability is required"))
				gomega.Expect(res).To(gomega.BeNil())
			})
		})
		ginkgo.When("No staging target path specified", func() {
			ginkgo.It("should fail", func() {
				res, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: "",
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("block", "single-writer", "ext4"),
					Readonly:          false,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("stagingPath is required"))
				gomega.Expect(res).To(gomega.BeNil())
			})
		})
		ginkgo.When("unable to create target dir", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("Stat", filepath.Join(stagingPath, commonNfsVolumeFolder)).Return(&mocks.FileInfo{}, nil)
				stagingPath := filepath.Join(stagingPath, commonNfsVolumeFolder)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(errors.New("fail"))
				utilMock.On("BindMount", mock.Anything, stagingPath, validTargetPath).Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validNfsVolumeID,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "multi-writer", "nfs"),
					Readonly:          true,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't create target folder"))
			})
		})
		ginkgo.When("publishing nfs with ro", func() {
			ginkgo.It("should succeed", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("Stat", filepath.Join(stagingPath, commonNfsVolumeFolder)).Return(&mocks.FileInfo{}, nil)
				stagingPath := filepath.Join(stagingPath, commonNfsVolumeFolder)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
				utilMock.On("BindMount", mock.Anything, stagingPath, validTargetPath, "ro").Return(nil)

				res, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validNfsVolumeID,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "multi-writer", "nfs"),
					Readonly:          true,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodePublishVolumeResponse{}))
			})
		})
		ginkgo.When("unable to bind disk", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("Stat", filepath.Join(stagingPath, commonNfsVolumeFolder)).Return(&mocks.FileInfo{}, nil)
				stagingPath := filepath.Join(stagingPath, commonNfsVolumeFolder)

				fsMock.On("MkdirAll", validTargetPath, mock.Anything).Return(nil)
				utilMock.On("BindMount", mock.Anything, stagingPath, validTargetPath, "ro").Return(errors.New("bind failed"))

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validNfsVolumeID,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "multi-writer", "nfs"),
					Readonly:          true,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("error bind disk"))
			})
		})
	})

	ginkgo.Describe("calling NodeUnpublish()", func() {
		ginkgo.When("unpublishing block volume", func() {
			ginkgo.It("should succeed", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, os.ErrNotExist)
				utilMock.On("Unmount", mock.Anything, validTargetPath).Return(nil)
				fsMock.On("Remove", mock.Anything).Return(nil)

				res, err := nodeSvc.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
					VolumeId:   validBlockVolumeHandle,
					TargetPath: validTargetPath,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnpublishVolumeResponse{}))
			})
		})
		ginkgo.When("unpublishing nfs volume", func() {
			ginkgo.It("should succeed", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, os.ErrNotExist)
				utilMock.On("Unmount", mock.Anything, validTargetPath).Return(nil)
				fsMock.On("Remove", mock.Anything).Return(nil)

				res, err := nodeSvc.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
					VolumeId:   validNfsVolumeID,
					TargetPath: validTargetPath,
				})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeUnpublishVolumeResponse{}))
			})
		})
		ginkgo.When("No target path specified", func() {
			ginkgo.It("should fail", func() {
				res, err := nodeSvc.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
					VolumeId:   validBlockVolumeHandle,
					TargetPath: "",
				})
				gomega.Expect(err.Error()).To(gomega.Equal("rpc error: code = InvalidArgument desc = target path required"))
				gomega.Expect(res).To(gomega.BeNil())
			})
		})
		ginkgo.When("Unable to get volID", func() {
			ginkgo.It("should fail", func() {
				res, err := nodeSvc.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
					VolumeId:   "",
					TargetPath: validTargetPath,
				})
				gomega.Expect(err.Error()).To(gomega.Equal("rpc error: code = InvalidArgument desc = volume ID is required"))
				gomega.Expect(res).To(gomega.BeNil())
			})
		})
		ginkgo.When("Unable to get TargetMounts", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(nil, errors.New("error"))
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, os.ErrNotExist)
				res, err := nodeSvc.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
					VolumeId:   validBlockVolumeHandle,
					TargetPath: validTargetPath,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("could not reliably determine existing mount status"))
				gomega.Expect(res).To(gomega.BeNil())
			})
		})
		ginkgo.When("Unable to perform unmount", func() {
			ginkgo.It("should fail", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, os.ErrNotExist)
				utilMock.On("Unmount", mock.Anything, validTargetPath).Return(errors.New("Unmount failed"))
				res, err := nodeSvc.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
					VolumeId:   validBlockVolumeHandle,
					TargetPath: validTargetPath,
				})
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("could not unmount dev"))
				gomega.Expect(res).To(gomega.BeNil())
			})
		})
	})

	ginkgo.Describe("calling NodeExpandVolume() online", func() {
		stagingPath := filepath.Join(validStagingPath, validBaseVolumeID)
		ginkgo.When("everything is correct", func() {
			ginkgo.It("should succeed [ext4]", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "",
					MountPoint:  stagingPath,
				}, nil)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("FindFSType", mock.Anything, mock.Anything).Return("ext4", nil)
				fsMock.On("ExecCommandOutput", mock.Anything, mock.Anything, mock.Anything).Return([]byte("version 5.0.0"), nil)
				utilMock.On("ResizeFS", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodeExpandVolumeResponse{}))
			})
			ginkgo.It("should succeed when Auth is enabled and volume has tenant prefix in it[ext4]", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "tn1-csivol-123456",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "",
					MountPoint:  stagingPath,
				}, nil)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("FindFSType", mock.Anything, mock.Anything).Return("ext4", nil)
				fsMock.On("ExecCommandOutput", mock.Anything, mock.Anything, mock.Anything).Return([]byte("version 5.0.0"), nil)
				utilMock.On("ResizeFS", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				_ = os.Setenv("X_CSM_AUTH_ENABLED", "true")
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodeExpandVolumeResponse{}))
			})

			ginkgo.It("should succeed [xfs]", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "",
					MountPoint:  stagingPath,
				}, nil)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("FindFSType", mock.Anything, mock.Anything).Return("xfs", nil)
				fsMock.On("ExecCommandOutput", mock.Anything, mock.Anything, mock.Anything).Return([]byte("version 5.0.0"), nil)
				utilMock.On("ResizeFS", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodeExpandVolumeResponse{}))
			})
			ginkgo.It("should succeed [metro-volumes]", func() {
				fsMock.On("GetUtil").Return(utilMock)
				metroVolumeID := fmt.Sprintf("%s:%s/%s", validBlockVolumeHandle, validRemoteVolID, secondValidIP)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description:               "",
					ID:                        metroVolumeID,
					Name:                      "name",
					Size:                      controller.MaxVolumeSizeBytes / 200,
					MetroReplicationSessionID: validMetroSessionID,
				}, nil)
				clientMock.On("GetReplicationSessionByID", mock.Anything, validMetroSessionID).Return(gopowerstore.ReplicationSession{
					ID:    validMetroSessionID,
					State: gopowerstore.RsStateOk,
				}, nil).Times(1)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "",
					MountPoint:  stagingPath,
				}, nil)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("FindFSType", mock.Anything, mock.Anything).Return("ext4", nil)
				fsMock.On("ExecCommandOutput", mock.Anything, mock.Anything, mock.Anything).Return([]byte("version 5.0.0"), nil)
				utilMock.On("ResizeFS", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(metroVolumeID, false))
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodeExpandVolumeResponse{}))
			})
		})
		ginkgo.When("it failed to find mount info", func() {
			ginkgo.It("should fail ResizeFS() [xfs]", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "",
					MountPoint:  stagingPath,
				}, nil)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("FindFSType", mock.Anything, mock.Anything).Return("xfs", nil)
				fsMock.On("ExecCommandOutput", mock.Anything, mock.Anything, mock.Anything).Return([]byte("version 5.0.0"), nil)
				utilMock.On("ResizeFS", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(errors.New("resize Failed ext4"))
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("resize Failed ext4"))
				gomega.Ω(res).To(gomega.BeNil())
			})
			ginkgo.It("should fail ResizeFS() [ext4]", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "",
					MountPoint:  stagingPath,
				}, nil)

				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("FindFSType", mock.Anything, mock.Anything).Return("ext4", nil)
				fsMock.On("ExecCommandOutput", mock.Anything, mock.Anything, mock.Anything).Return([]byte("version 5.0.0"), nil)
				utilMock.On("ResizeFS", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(errors.New("resize Failed xfs"))
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("resize Failed xfs"))
				gomega.Ω(res).To(gomega.BeNil())
			})
		})
	})

	ginkgo.Describe("calling NodeExpandVolume() offline", func() {
		stagingPath := filepath.Join(validStagingPath, validBaseVolumeID)
		ginkgo.When("everything is correct", func() {
			ginkgo.It("should succeed [ext4]", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "",
					MountPoint:  stagingPath,
				}, errors.New("offline")).Times(1)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Mount", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)
				fsMock.On("RemoveAll", mock.Anything).Return(nil)

				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "",
					MountPoint:  stagingPath,
				}, nil).Times(1)

				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("FindFSType", mock.Anything, mock.Anything).Return("ext4", nil)
				fsMock.On("ExecCommandOutput", mock.Anything, mock.Anything, mock.Anything).Return([]byte("version 5.0.0"), nil)
				utilMock.On("ResizeFS", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodeExpandVolumeResponse{}))
			})
		})
		ginkgo.When("using multipath", func() {
			ginkgo.It("should succeed [ext4]", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, errors.New("offline")).Times(1)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Mount", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)
				fsMock.On("RemoveAll", mock.Anything).Return(nil)

				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, nil).Times(1)

				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("ResizeMultipath", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("FindFSType", mock.Anything, mock.Anything).Return("xfs", nil)
				fsMock.On("ExecCommandOutput", mock.Anything, mock.Anything, mock.Anything).Return([]byte("version 5.0.0"), nil)
				utilMock.On("ResizeFS", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodeExpandVolumeResponse{}))
			})
		})
		ginkgo.When("using block mode", func() {
			ginkgo.It("should succeed [ext4]", func() {
				fsMock.On("GetUtil").Return(utilMock)

				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
					Wwn:         "naa.6090a038f0cd4e5bdaa8248e6856d4fe:3",
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, errors.New("block")).Times(1)
				utilMock.On("GetSysBlockDevicesForVolumeWWN", mock.Anything, mock.Anything).Return([]string{"sda", "sdx"}, nil)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("GetMpathNameFromDevice", mock.Anything, mock.Anything).Return("mpatha", nil)
				utilMock.On("ResizeMultipath", mock.Anything, mock.Anything).Return(nil)
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, true))
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodeExpandVolumeResponse{}))
			})
		})
		ginkgo.When("using NFS mode", func() {
			// workaround for https://github.com/kubernetes/kubernetes/issues/131419
			ginkgo.It("should succeed [nfs]", func() {
				// nothing to mock as it is a NO-OP
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validNfsVolumeID, false))
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodeExpandVolumeResponse{}))
			})
		})
		ginkgo.When("the request is missing the Volume ID", func() {
			ginkgo.It("should fail", func() {
				_, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest("", true))
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("unable to parse volume handle. volumeHandle is empty"))
			})
		})
		ginkgo.When("the array ID is not valid", func() {
			ginkgo.It("should fail", func() {
				_, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(invalidBlockVolumeID, true))
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("failed to find array with given ID"))
			})
		})
		ginkgo.When("no target path", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)

				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
					Wwn:         "naa.6090a038f0cd4e5bdaa8248e6856d4fe:3",
				}, nil)

				_, err := nodeSvc.NodeExpandVolume(context.Background(), &csi.NodeExpandVolumeRequest{
					VolumeId:   validBlockVolumeHandle,
					VolumePath: "",
					CapacityRange: &csi.CapacityRange{
						RequiredBytes: 2234234,
						LimitBytes:    controller.MaxVolumeSizeBytes,
					},
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("targetPath is required"))
			})
		})
		ginkgo.When("volume is not found", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)

				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
					Wwn:         "naa.6090a038f0cd4e5bdaa8248e6856d4fe:3",
				}, errors.New("err")).Times(1)

				_, err := nodeSvc.NodeExpandVolume(context.Background(), &csi.NodeExpandVolumeRequest{
					VolumeId:   validBlockVolumeHandle,
					VolumePath: validTargetPath,
					CapacityRange: &csi.CapacityRange{
						RequiredBytes: 2234234,
						LimitBytes:    controller.MaxVolumeSizeBytes,
					},
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("Volume not found"))
			})
		})
		ginkgo.When("Unable to create mount target", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, errors.New("offline")).Times(1)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(errors.New("Unable to create dirs"))
				_, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("Failed to find mount info for"))
			})
		})
		ginkgo.When("Unable to perform mount", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, errors.New("offline")).Times(1)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Mount", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(errors.New("bad mount"))
				_, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("Failed to find mount info for"))
			})
		})
		ginkgo.When("Unable to perform unmount", func() {
			ginkgo.It("should succeed", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, errors.New("offline")).Times(1)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Mount", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(errors.New("unmount error"))
				fsMock.On("RemoveAll", mock.Anything).Return(errors.New("removeerror"))

				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, nil).Times(1)

				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("ResizeMultipath", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("FindFSType", mock.Anything, mock.Anything).Return("xfs", nil)
				fsMock.On("ExecCommandOutput", mock.Anything, mock.Anything, mock.Anything).Return([]byte("version 5.0.0"), nil)
				utilMock.On("ResizeFS", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				res, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodeExpandVolumeResponse{}))
			})
		})
		ginkgo.When("Unable to find mount info", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, errors.New("offline")).Times(1)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Mount", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(errors.New("unmount error"))
				fsMock.On("RemoveAll", mock.Anything).Return(errors.New("removeerror"))

				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, errors.New("again")).Times(1)

				_, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("Failed to find mount info for"))
			})
		})
		ginkgo.When("Unable to rescan the device", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, errors.New("offline")).Times(1)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Mount", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(errors.New("unmount error"))
				fsMock.On("RemoveAll", mock.Anything).Return(errors.New("removeerror"))

				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, nil).Times(1)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(errors.New("Failed to rescan device"))
				_, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("Failed to rescan device"))
			})
		})
		ginkgo.When("Unable to resize mpath", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("GetUtil").Return(utilMock)
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, errors.New("offline")).Times(1)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Mount", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(errors.New("unmount error"))
				fsMock.On("RemoveAll", mock.Anything).Return(errors.New("removeerror"))

				utilMock.On("GetMountInfoFromDevice", mock.Anything, mock.Anything).Return(&gofsutil.DeviceMountInfo{
					DeviceNames: []string{validDevName},
					MPathName:   "/dev/mpatha",
					MountPoint:  stagingPath,
				}, nil).Times(1)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("ResizeMultipath", mock.Anything, mock.Anything).Return(errors.New("mpath resize error"))
				_, err := nodeSvc.NodeExpandVolume(context.Background(), getNodeVolumeExpandValidRequest(validBlockVolumeHandle, false))
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("mpath resize error"))
			})
		})
	})

	ginkgo.Describe("Calling EphemeralNodePublish()", func() {
		ginkgo.When("everything's correct", func() {
			ginkgo.It("should succeed", func() {
				setDefaultClientMocks()
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil).Times(2)
				fsMock.On("Create", mock.Anything).Return(&os.File{}, nil)
				fsMock.On("WriteString", mock.Anything, mock.Anything).Return(0, nil)
				ctrlMock.On("CreateVolume", mock.Anything, mock.Anything).Return(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolumeID, firstValidIP, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID: firstValidIP,
						},
					},
				}, nil)
				ctrlMock.On("ControllerPublishVolume", mock.Anything, mock.Anything).Return(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"LUN_ADDRESS": validLUNID,
						"DEVICE_WWN":  validDeviceWWN,
						"PORTAL0":     validISCSIPortals[0],
						"PORTAL1":     validISCSIPortals[1],
						"TARGET0":     validISCSITargets[0],
						"TARGET1":     validISCSITargets[1],
						"FCWWPN0":     "58ccf09348a003a3",
						"FCWWPN1":     "58ccf09348a002a3",
					},
				}, nil)
				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("BindMount", mock.Anything, "/dev", mock.Anything).Return(nil)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkFileIdempotent", mock.Anything).Return(true, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil)
				utilMock.On("GetDiskFormat", mock.Anything, mock.Anything).Return("", nil)
				utilMock.On("FormatWithResult", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&gofsutil.XFSFormatResult{}, nil)
				utilMock.On("Mount", mock.Anything, mock.Anything, mock.Anything, "ext4").Return(nil)
				res, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					Readonly:          false,
					VolumeContext: map[string]string{
						"csi.storage.k8s.io/ephemeral": "true",
						"size":                         "2Gi",
					},
				})
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodePublishVolumeResponse{}))
			})
		})
		ginkgo.When("Child ControllerPublish() is failing", func() {
			capabilities := getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4")
			ginkgo.It("should cleanup and call unpublish", func() {
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil).Times(2)
				fsMock.On("Create", mock.Anything).Return(&os.File{}, nil)
				fsMock.On("WriteString", mock.Anything, mock.Anything).Return(0, nil)
				ctrlMock.On("CreateVolume", mock.Anything, &csi.CreateVolumeRequest{
					Name:               validEphemeralName,
					CapacityRange:      &csi.CapacityRange{LimitBytes: 2147483648, RequiredBytes: 2147483648},
					VolumeCapabilities: []*csi.VolumeCapability{capabilities},
					Parameters: map[string]string{
						"csi.storage.k8s.io/ephemeral": "true",
						"size":                         "2Gi",
					},
				}).Return(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolumeID, firstValidIP, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID: firstValidIP,
						},
					},
				}, nil)
				ctrlMock.On("ControllerPublishVolume", mock.Anything, &csi.ControllerPublishVolumeRequest{
					VolumeId: validBlockVolumeHandle,
					NodeId:   validNodeID,
					VolumeContext: map[string]string{
						identifiers.KeyArrayID: firstValidIP,
					},
					VolumeCapability: getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
				}).Return(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"LUN_ADDRESS": validLUNID,
						"DEVICE_WWN":  validDeviceWWN,
						"PORTAL0":     validISCSIPortals[0],
						"PORTAL1":     validISCSIPortals[1],
						"TARGET0":     validISCSITargets[0],
						"TARGET1":     validISCSITargets[1],
						"FCWWPN0":     "58ccf09348a003a3",
						"FCWWPN1":     "58ccf09348a002a3",
					},
				}, errors.New("Oops I failed"))
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", mock.Anything).Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, os.ErrNotExist)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)
				fsMock.On("Remove", mock.Anything).Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					Readonly:          false,
					VolumeContext: map[string]string{
						"csi.storage.k8s.io/ephemeral": "true",
						"size":                         "2Gi",
					},
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("inline ephemeral controller publish failed"))
			})
		})
		ginkgo.When("Child NodeStage() is failing", func() {
			ginkgo.It("should cleanup and call unpublish", func() {
				setDefaultClientMocks()
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil).Times(2)
				fsMock.On("Create", mock.Anything).Return(&os.File{}, nil)
				fsMock.On("WriteString", mock.Anything, mock.Anything).Return(0, nil)
				ctrlMock.On("CreateVolume", mock.Anything, mock.Anything).Return(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolumeID, firstValidIP, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID: firstValidIP,
						},
					},
				}, nil)
				ctrlMock.On("ControllerPublishVolume", mock.Anything, mock.Anything).Return(&csi.ControllerPublishVolumeResponse{
					PublishContext: map[string]string{
						"LUN_ADDRESS": validLUNID,
						"DEVICE_WWN":  validDeviceWWN,
						"PORTAL0":     validISCSIPortals[0],
						"PORTAL1":     validISCSIPortals[1],
						"TARGET0":     validISCSITargets[0],
						"TARGET1":     validISCSITargets[1],
						"FCWWPN0":     "58ccf09348a003a3",
						"FCWWPN1":     "58ccf09348a002a3",
					},
				}, nil)

				iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
				utilMock.On("BindMount", mock.Anything, "/dev", mock.Anything).Return(nil)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil).Times(2)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
				fsMock.On("MkFileIdempotent", mock.Anything).Return(true, errors.New("error"))
				fsMock.On("GetUtil").Return(utilMock)

				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", mock.Anything).Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, os.ErrNotExist)
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)

				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					Readonly:          false,
					VolumeContext: map[string]string{
						"csi.storage.k8s.io/ephemeral": "true",
						"size":                         "2Gi",
					},
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("inline ephemeral node stage failed"))
			})
		})
		ginkgo.When("Failed to parse size. Bad string", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil).Times(2)
				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					Readonly:          false,
					VolumeContext: map[string]string{
						"csi.storage.k8s.io/ephemeral": "true",
						"size":                         "Dear SP please give me enough capacity",
					},
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("inline ephemeral parse size failed"))
			})
		})
		ginkgo.When("Failed to create mount paths", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, os.ErrNotExist)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(errors.New("err")).Times(2)
				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					Readonly:          false,
					VolumeContext: map[string]string{
						"csi.storage.k8s.io/ephemeral": "true",
						"size":                         "2 Gi",
					},
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("Unable to create directory for mounting ephemeral volumes"))
			})
		})
		ginkgo.When("Inline ephemeral create volume fails", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil).Times(2)
				fsMock.On("Create", mock.Anything).Return(&os.File{}, nil)
				fsMock.On("WriteString", mock.Anything, mock.Anything).Return(0, nil)
				ctrlMock.On("CreateVolume", mock.Anything, mock.Anything).Return(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolumeID, firstValidIP, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID: firstValidIP,
						},
					},
				}, errors.New("Failed"))
				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					Readonly:          false,
					VolumeContext: map[string]string{
						"csi.storage.k8s.io/ephemeral": "true",
						"size":                         "2 Gi",
					},
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("inline ephemeral create volume failed"))
			})
		})
		ginkgo.When("fs.Create after createVolume fails", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil).Times(2)
				fsMock.On("Create", mock.Anything).Return(&os.File{}, errors.New("Failed to create"))
				fsMock.On("WriteString", mock.Anything, mock.Anything).Return(0, nil)
				ctrlMock.On("CreateVolume", mock.Anything, mock.Anything).Return(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolumeID, firstValidIP, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID: firstValidIP,
						},
					},
				}, nil)
				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					Readonly:          false,
					VolumeContext: map[string]string{
						"csi.storage.k8s.io/ephemeral": "true",
						"size":                         "2 Gi",
					},
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("Failed to create"))
			})
		})
		ginkgo.When("fs.Writestring fails", func() {
			ginkgo.It("should fail", func() {
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)
				fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil).Times(2)
				fsMock.On("Create", mock.Anything).Return(&os.File{}, nil)
				fsMock.On("WriteString", mock.Anything, mock.Anything).Return(0, errors.New("Failed to write string"))
				ctrlMock.On("CreateVolume", mock.Anything, mock.Anything).Return(&csi.CreateVolumeResponse{
					Volume: &csi.Volume{
						CapacityBytes: validVolSize,
						VolumeId:      filepath.Join(validBaseVolumeID, firstValidIP, "scsi"),
						VolumeContext: map[string]string{
							identifiers.KeyArrayID: firstValidIP,
						},
					},
				}, nil)
				_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
					VolumeId:          validBlockVolumeHandle,
					PublishContext:    getValidPublishContext(),
					StagingTargetPath: validStagingPath,
					TargetPath:        validTargetPath,
					VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "ext4"),
					Readonly:          false,
					VolumeContext: map[string]string{
						"csi.storage.k8s.io/ephemeral": "true",
						"size":                         "2 Gi",
					},
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("Failed to write string"))
			})
		})
	})
	ginkgo.When("everything's correct", func() {
		ginkgo.It("should succeed", func() {
			setDefaultClientMocks()
			fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)
			fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil).Times(2)
			fsMock.On("Create", mock.Anything).Return(&os.File{}, nil)
			fsMock.On("WriteString", mock.Anything, mock.Anything).Return(0, nil)
			ctrlMock.On("CreateVolume", mock.Anything, mock.Anything).Return(&csi.CreateVolumeResponse{
				Volume: &csi.Volume{
					CapacityBytes: validVolSize,
					VolumeId:      filepath.Join(validBaseVolumeID, firstValidIP, "scsi"),
					VolumeContext: map[string]string{
						identifiers.KeyArrayID: firstValidIP,
					},
				},
			}, nil)
			ctrlMock.On("ControllerPublishVolume", mock.Anything, mock.Anything).Return(&csi.ControllerPublishVolumeResponse{
				PublishContext: map[string]string{
					"LUN_ADDRESS": validLUNID,
					"DEVICE_WWN":  validDeviceWWN,
					"PORTAL0":     validISCSIPortals[0],
					"PORTAL1":     validISCSIPortals[1],
					"TARGET0":     validISCSITargets[0],
					"TARGET1":     validISCSITargets[1],
					"FCWWPN0":     "58ccf09348a003a3",
					"FCWWPN1":     "58ccf09348a002a3",
				},
			}, nil)
			iscsiConnectorMock.On("ConnectVolume", mock.Anything, mock.Anything).Return(gobrick.Device{}, nil)
			fsMock.On("GetUtil").Return(utilMock)
			utilMock.On("BindMount", mock.Anything, "/dev", mock.Anything).Return(nil)
			fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
			fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
			fsMock.On("MkFileIdempotent", mock.Anything).Return(true, nil)
			fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)
			fsMock.On("MkdirAll", mock.Anything, mock.Anything).Return(nil)
			utilMock.On("GetDiskFormat", mock.Anything, mock.Anything).Return("", nil)
			utilMock.On("FormatWithResult", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&gofsutil.XFSFormatResult{}, nil)
			utilMock.On("Mount", mock.Anything, mock.Anything, mock.Anything, "xfs", mock.Anything).Return(errors.New("err"))
			_, err := nodeSvc.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
				VolumeId:          validBlockVolumeHandle,
				PublishContext:    getValidPublishContext(),
				StagingTargetPath: validStagingPath,
				TargetPath:        validTargetPath,
				VolumeCapability:  getCapabilityWithVoltypeAccessFstype("mount", "single-writer", "xfs"),
				Readonly:          false,
				VolumeContext: map[string]string{
					"csi.storage.k8s.io/ephemeral": "true",
					"size":                         "2Gi",
				},
			})
			gomega.Ω(err.Error()).To(gomega.ContainSubstring("inline ephemeral node publish failed"))
		})
	})

	ginkgo.Describe("Calling EphemeralNodeUnPublish()", func() {
		ginkgo.When("everything is correct", func() {
			ginkgo.It("should succeed", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				fsMock.On("ReadFile", ephemerallockfile).Return([]byte(validBlockVolumeHandle), nil)
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)

				fsMock.On("Remove", mock.Anything).Return(nil)
				fsMock.On("WriteFile", mock.Anything, mock.Anything, os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, mock.Anything).Return(nil)

				fsMock.On("Remove", mock.Anything).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)
				fsMock.On("ReadFile", mock.Anything).Return([]byte("Some data"), nil)
				ctrlMock.On("ControllerUnpublishVolume", mock.Anything, &csi.ControllerUnpublishVolumeRequest{
					VolumeId: validBlockVolumeHandle,
					NodeId:   validNodeID,
				}).Return(&csi.ControllerUnpublishVolumeResponse{}, nil)
				ctrlMock.On("DeleteVolume", mock.Anything, &csi.DeleteVolumeRequest{
					VolumeId: validBlockVolumeHandle,
				}).Return(&csi.DeleteVolumeResponse{}, nil)
				res, err := nodeSvc.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
					VolumeId:   validBlockVolumeHandle,
					TargetPath: validTargetPath,
				})
				gomega.Ω(err).To(gomega.BeNil())
				gomega.Ω(res).To(gomega.Equal(&csi.NodeUnpublishVolumeResponse{}))
			})
		})
		ginkgo.When("no vlocak file", func() {
			ginkgo.It("should fail", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}
				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)

				fsMock.On("Remove", mock.Anything).Return(nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", ephemerallockfile).Return([]byte(validBlockVolumeHandle), os.ErrNotExist)
				_, err := nodeSvc.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
					VolumeId:   validBlockVolumeHandle,
					TargetPath: validTargetPath,
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("Was unable to read lockfile"))
			})
		})
		ginkgo.When("controller unpublish fails", func() {
			ginkgo.It("should fail", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				fsMock.On("ReadFile", ephemerallockfile).Return([]byte(validBlockVolumeHandle), nil)
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)

				fsMock.On("Remove", mock.Anything).Return(nil)
				fsMock.On("WriteFile", mock.Anything, mock.Anything, os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, mock.Anything).Return(nil)

				fsMock.On("Remove", mock.Anything).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)
				fsMock.On("ReadFile", mock.Anything).Return([]byte("Some data"), nil)
				ctrlMock.On("ControllerUnpublishVolume", mock.Anything, &csi.ControllerUnpublishVolumeRequest{
					VolumeId: validBlockVolumeHandle,
					NodeId:   validNodeID,
				}).Return(&csi.ControllerUnpublishVolumeResponse{}, errors.New("failed"))
				ctrlMock.On("DeleteVolume", mock.Anything, &csi.DeleteVolumeRequest{
					VolumeId: validBlockVolumeHandle,
				}).Return(&csi.DeleteVolumeResponse{}, nil)
				_, err := nodeSvc.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
					VolumeId:   validBlockVolumeHandle,
					TargetPath: validTargetPath,
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("Inline ephemeral controller unpublish"))
			})
		})
		ginkgo.When("controller delete volume fails", func() {
			ginkgo.It("should fail", func() {
				mountInfo := []gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}
				clientMock.On("GetVolume", mock.Anything, mock.Anything).Return(gopowerstore.Volume{
					Description: "",
					ID:          validBlockVolumeHandle,
					Name:        "name",
					Size:        controller.MaxVolumeSizeBytes / 200,
				}, nil)
				fsMock.On("ReadFile", ephemerallockfile).Return([]byte(validBlockVolumeHandle), nil)
				fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)

				fsMock.On("GetUtil").Return(utilMock)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil)

				utilMock.On("Unmount", mock.Anything, mock.Anything).Return(nil)

				fsMock.On("Remove", mock.Anything).Return(nil)
				fsMock.On("WriteFile", mock.Anything, mock.Anything, os.FileMode(0o640)).Return(nil)

				iscsiConnectorMock.On("DisconnectVolumeByDeviceName", mock.Anything, mock.Anything).Return(nil)

				fsMock.On("Remove", mock.Anything).Return(nil)
				fsMock.On("IsNotExist", mock.Anything).Return(false)
				fsMock.On("ReadFile", mock.Anything).Return([]byte("Some data"), nil)
				ctrlMock.On("ControllerUnpublishVolume", mock.Anything, &csi.ControllerUnpublishVolumeRequest{
					VolumeId: validBlockVolumeHandle,
					NodeId:   validNodeID,
				}).Return(&csi.ControllerUnpublishVolumeResponse{}, nil)
				ctrlMock.On("DeleteVolume", mock.Anything, &csi.DeleteVolumeRequest{
					VolumeId: validBlockVolumeHandle,
				}).Return(&csi.DeleteVolumeResponse{}, errors.New("failed"))
				_, err := nodeSvc.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
					VolumeId:   validBlockVolumeHandle,
					TargetPath: validTargetPath,
				})
				gomega.Ω(err.Error()).To(gomega.ContainSubstring("failed"))
			})
		})
	})

	ginkgo.Describe("calling NodeGetInfo()", func() {
		ginkgo.When("managing multiple arrays", func() {
			ginkgo.It("should return correct topology segments when nfs is enabled", func() {
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
						{
							Address: "192.168.1.2",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn2"},
						},
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				setDefaultNodeLabelsMock()

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":   "true",
							identifiers.Name + "/" + firstValidIP + "-iscsi": "true",
							identifiers.Name + "/" + secondValidIP + "-nfs":  "true",
						},
					},
					MaxVolumesPerNode: 0,
				}))
			})
			ginkgo.It("should return correct topology segments when Auth V2 is enabled", func() {
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
						{
							Address: "192.168.1.2",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn2"},
						},
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:9400")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				setDefaultNodeLabelsMock()

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":   "true",
							identifiers.Name + "/" + firstValidIP + "-iscsi": "true",
							identifiers.Name + "/" + secondValidIP + "-nfs":  "true",
						},
					},
					MaxVolumesPerNode: 0,
				}))
			})
		})
		ginkgo.When("managing multiple arrays", func() {
			ginkgo.It("should return correct topology segments when nfs is disabled", func() {
				// disable nfs server to to check negetive behaviour
				nasData[0].NfsServers[0].IsNFSv4Enabled = false
				nasData[0].NfsServers[0].IsNFSv3Enabled = false
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
						{
							Address: "192.168.1.2",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn2"},
						},
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				setDefaultNodeLabelsMock()

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-iscsi": "true",
						},
					},
					MaxVolumesPerNode: 0,
				}))
			})
		})
		ginkgo.When("node label max-powerstore-volumes-per-node is set and retrieved successfully", func() {
			ginkgo.It("should return correct MaxVolumesPerNode in response", func() {
				// enabling back nfs servers
				nasData[0].NfsServers[0].IsNFSv4Enabled = true
				nasData[0].NfsServers[0].IsNFSv3Enabled = false
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
						{
							Address: "192.168.1.2",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn2"},
						},
					}, nil)

				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)

				_ = k8sutils.Kubeclient.SetNodeLabel(context.Background(), nodeSvc.opts.KubeNodeName, "max-powerstore-volumes-per-node", "2")

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":   "true",
							identifiers.Name + "/" + firstValidIP + "-iscsi": "true",
							identifiers.Name + "/" + secondValidIP + "-nfs":  "true",
						},
					},
					MaxVolumesPerNode: 2,
				}))
			})
		})

		ginkgo.When("there is some issue while retrieving node labels", func() {
			ginkgo.It("should return proper error", func() {
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
						{
							Address: "192.168.1.2",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn2"},
						},
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":   "true",
							identifiers.Name + "/" + firstValidIP + "-iscsi": "true",
							identifiers.Name + "/" + secondValidIP + "-nfs":  "true",
						},
					},
					MaxVolumesPerNode: 0,
				}))
			})
		})

		ginkgo.When("calling NodeGetInfo with metro and match labels for zone1", func() {
			ginkgo.It("should return correct NodeGetInfoResponse", func() {
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
						{
							Address: "192.168.1.2",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn2"},
						},
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)

				nodeSvc.SetArrays(getMetroTestArrays())
				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.AccessibleTopology.Segments).To(gomega.HaveKeyWithValue("topology.kubernetes.io/zone", "zone1"))
			})
		})
		ginkgo.When("calling NodeGetInfo with metro and match labels for zone2", func() {
			ginkgo.It("should return correct NodeGetInfo response", func() {
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
						{
							Address: "192.168.1.2",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn2"},
						},
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				nodeSvc.SetArrays(getMetroTestArrays())

				_ = k8sutils.Kubeclient.SetNodeLabel(context.Background(), nodeSvc.opts.KubeNodeName, "topology.kubernetes.io/zone", "zone2")

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res.AccessibleTopology.Segments).To(gomega.HaveKeyWithValue("topology.kubernetes.io/zone", "zone2"))
			})
		})

		ginkgo.When("MaxVolumesPerNode is set via environment variable at the time of installation", func() {
			ginkgo.It("should return correct MaxVolumesPerNode in response", func() {
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
						{
							Address: "192.168.1.2",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn2"},
						},
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				setDefaultNodeLabelsMock()
				nodeSvc.opts.MaxVolumesPerNode = 2

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":   "true",
							identifiers.Name + "/" + firstValidIP + "-iscsi": "true",
							identifiers.Name + "/" + secondValidIP + "-nfs":  "true",
						},
					},
					MaxVolumesPerNode: 2,
				}))
			})
		})

		ginkgo.When("Portals are not discoverable", func() {
			ginkgo.It("should return correct topology segments", func() {
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.5",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
						{
							Address: "192.168.1.6",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn2"},
						},
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				setDefaultNodeLabelsMock()

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":  "true",
							identifiers.Name + "/" + secondValidIP + "-nfs": "true",
						},
					},
					MaxVolumesPerNode: 0,
				}))
			})
		})

		ginkgo.When("we can not get targets from array", func() {
			ginkgo.It("should not return iscsi topology key", func() {
				e := "internal error"
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{}, errors.New(e))
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				setDefaultNodeLabelsMock()

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":  "true",
							identifiers.Name + "/" + secondValidIP + "-nfs": "true",
						},
					},
					MaxVolumesPerNode: 0,
				}))
			})
		})

		ginkgo.When("target can not be discovered", func() {
			ginkgo.It("should not return iscsi topology key", func() {
				goiscsi.GOISCSIMock.InduceDiscoveryError = true
				gonvme.GONVMEMock.InduceDiscoveryError = true
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).
					Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				setDefaultNodeLabelsMock()

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":  "true",
							identifiers.Name + "/" + secondValidIP + "-nfs": "true",
						},
					},
					MaxVolumesPerNode: 0,
				}))
				gonvme.GONVMEMock.InduceDiscoveryError = false
			})
		})

		ginkgo.When("using FC", func() {
			ginkgo.It("should return FC topology segments", func() {
				nodeSvc.useFC[firstGlobalID] = true
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				clientMock.On("GetHostByName", mock.Anything, nodeSvc.nodeID).
					Return(gopowerstore.Host{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{
							{
								ActiveSessions: []gopowerstore.ActiveSessionInstance{
									{
										PortName: validFCTargetsWWPN[0],
									},
								},
								PortName: validFCTargetsWWPN[0],
								PortType: gopowerstore.InitiatorProtocolTypeEnumFC,
							},
							{
								ActiveSessions: []gopowerstore.ActiveSessionInstance{
									{
										PortName: validFCTargetsWWPN[1],
									},
								},
								PortName: validFCTargetsWWPN[1],
								PortType: gopowerstore.InitiatorProtocolTypeEnumFC,
							},
						},
						Name: "host-name",
					}, nil)
				setDefaultNodeLabelsMock()

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":  "true",
							identifiers.Name + "/" + firstValidIP + "-fc":   "true",
							identifiers.Name + "/" + secondValidIP + "-nfs": "true",
						},
					},
					MaxVolumesPerNode: 0,
				}))
			})

			ginkgo.When("we can not get info about hosts from array", func() {
				ginkgo.It("should not return FC topology key", func() {
					nodeSvc.useFC[firstGlobalID] = true
					e := "internal error"
					clientMock.On("GetNASServers", mock.Anything).
						Return(nasData, nil)
					clientMock.On("GetHostByName", mock.Anything, nodeSvc.nodeID).
						Return(gopowerstore.Host{}, errors.New(e))
					conn, _ := net.Dial("udp", "127.0.0.1:80")
					fsMock.On("NetDial", mock.Anything).Return(
						conn,
						nil,
					)
					setDefaultNodeLabelsMock()

					res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
						NodeId: nodeSvc.nodeID,
						AccessibleTopology: &csi.Topology{
							Segments: map[string]string{
								identifiers.Name + "/" + firstValidIP + "-nfs":  "true",
								identifiers.Name + "/" + secondValidIP + "-nfs": "true",
							},
						},
						MaxVolumesPerNode: 0,
					}))
				})
			})

			ginkgo.When("host initiators is empty", func() {
				ginkgo.It("should not return FC topology key", func() {
					nodeSvc.useFC[firstGlobalID] = true
					clientMock.On("GetNASServers", mock.Anything).
						Return(nasData, nil)
					clientMock.On("GetHostByName", mock.Anything, nodeSvc.nodeID).
						Return(gopowerstore.Host{
							ID:         "host-id",
							Initiators: []gopowerstore.InitiatorInstance{},
							Name:       "host-name",
						}, nil)
					conn, _ := net.Dial("udp", "127.0.0.1:80")
					fsMock.On("NetDial", mock.Anything).Return(
						conn,
						nil,
					)
					setDefaultNodeLabelsMock()

					res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
						NodeId: nodeSvc.nodeID,
						AccessibleTopology: &csi.Topology{
							Segments: map[string]string{
								identifiers.Name + "/" + firstValidIP + "-nfs":  "true",
								identifiers.Name + "/" + secondValidIP + "-nfs": "true",
							},
						},
						MaxVolumesPerNode: 0,
					}))
				})
			})

			ginkgo.When("there is no active sessions", func() {
				ginkgo.It("should not return FC topology key", func() {
					nodeSvc.useFC[firstGlobalID] = true
					conn, _ := net.Dial("udp", "127.0.0.1:80")
					clientMock.On("GetNASServers", mock.Anything).
						Return(nasData, nil)
					fsMock.On("NetDial", mock.Anything).Return(
						conn,
						nil,
					)
					clientMock.On("GetHostByName", mock.Anything, nodeSvc.nodeID).
						Return(gopowerstore.Host{
							ID: "host-id",
							Initiators: []gopowerstore.InitiatorInstance{
								{
									PortName: validFCTargetsWWPN[0],
									PortType: gopowerstore.InitiatorProtocolTypeEnumFC,
								},
								{
									PortName: validFCTargetsWWPN[1],
									PortType: gopowerstore.InitiatorProtocolTypeEnumFC,
								},
							},
							Name: "host-name",
						}, nil)
					setDefaultNodeLabelsMock()

					res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
						NodeId: nodeSvc.nodeID,
						AccessibleTopology: &csi.Topology{
							Segments: map[string]string{
								identifiers.Name + "/" + firstValidIP + "-nfs":  "true",
								identifiers.Name + "/" + secondValidIP + "-nfs": "true",
							},
						},
						MaxVolumesPerNode: 0,
					}))
				})
			})
		})

		ginkgo.When("using NVMeFC", func() {
			ginkgo.It("should return NVMeFC topology segments", func() {
				nodeSvc.useNVME[firstGlobalID] = true
				nodeSvc.useFC[firstGlobalID] = true
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{
						Name:    validClusterName,
						NVMeNQN: validNVMEInitiators[0],
					}, nil)
				clientMock.On("GetFCPorts", mock.Anything).
					Return([]gopowerstore.FcPort{
						{
							WwnNVMe:  validFCTargetWWNNVMe[0],
							WwnNode:  validFCTargetWWNNode[0],
							IsLinkUp: true,
						},
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				setDefaultNodeLabelsMock()

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":    "true",
							identifiers.Name + "/" + firstValidIP + "-nvmefc": "true",
							identifiers.Name + "/" + secondValidIP + "-nfs":   "true",
						},
					},
					MaxVolumesPerNode: 0,
				}))
			})

			ginkgo.When("NVMeFC targets cannot be discovered", func() {
				ginkgo.It("should not return NVMeFC topology segments", func() {
					nodeSvc.useNVME[firstGlobalID] = true
					nodeSvc.useFC[firstGlobalID] = true
					clientMock.On("GetNASServers", mock.Anything).
						Return(nasData, nil)
					clientMock.On("GetCluster", mock.Anything).
						Return(gopowerstore.Cluster{
							Name:    validClusterName,
							NVMeNQN: validNVMEInitiators[0],
						}, nil)
					clientMock.On("GetFCPorts", mock.Anything).
						Return([]gopowerstore.FcPort{
							{
								WwnNVMe: validFCTargetWWNNVMe[0],
								WwnNode: validFCTargetWWNNode[0],
							},
						}, nil)
					conn, _ := net.Dial("udp", "127.0.0.1:80")
					fsMock.On("NetDial", mock.Anything).Return(
						conn,
						nil,
					)
					setDefaultNodeLabelsMock()

					res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
						NodeId: nodeSvc.nodeID,
						AccessibleTopology: &csi.Topology{
							Segments: map[string]string{
								identifiers.Name + "/" + firstValidIP + "-nfs":  "true",
								identifiers.Name + "/" + secondValidIP + "-nfs": "true",
							},
						},
						MaxVolumesPerNode: 0,
					}))
				})
			})
		})

		ginkgo.When("using NVMeTCP", func() {
			ginkgo.It("should return NVMeTCP topology segments", func() {
				nodeSvc.useNVME[firstGlobalID] = true
				nodeSvc.useFC[firstGlobalID] = false
				clientMock.On("GetNASServers", mock.Anything).
					Return(nasData, nil)
				clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{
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
				clientMock.On("GetCluster", mock.Anything).
					Return(gopowerstore.Cluster{
						Name:    validClusterName,
						NVMeNQN: validNVMEInitiators[0],
					}, nil)
				conn, _ := net.Dial("udp", "127.0.0.1:80")
				fsMock.On("NetDial", mock.Anything).Return(
					conn,
					nil,
				)
				setDefaultNodeLabelsMock()

				res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
					NodeId: nodeSvc.nodeID,
					AccessibleTopology: &csi.Topology{
						Segments: map[string]string{
							identifiers.Name + "/" + firstValidIP + "-nfs":     "true",
							identifiers.Name + "/" + firstValidIP + "-nvmetcp": "true",
							identifiers.Name + "/" + secondValidIP + "-nfs":    "true",
						},
					},
					MaxVolumesPerNode: 0,
				}))
			})

			ginkgo.When("using iSCSI on multiple networks", func() {
				ginkgo.BeforeEach(func() {
					options = []variableOption{withMockNumberOfISCSITargets(4)}
				})
				ginkgo.AfterEach(func() {
					options = []variableOption{}
				})
				ginkgo.It("should return iSCSI topology segments", func() {
					goiscsi.GOISCSIMock.InduceDiscoveryError = false
					nodeSvc.useNVME[firstGlobalID] = false
					nodeSvc.useNFS = false
					clientMock.On("GetNASServers", mock.Anything).
						Return([]gopowerstore.NAS{}, nil)
					clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{
						{
							Address:   "192.168.1.1",
							IPPort:    gopowerstore.IPPortInstance{TargetIqn: "nqn"},
							NetworkID: "NW1",
						},
						{
							Address:   "192.168.1.2",
							IPPort:    gopowerstore.IPPortInstance{TargetIqn: "nqn"},
							NetworkID: "NW1",
						},
						{
							Address:   "192.168.2.1",
							IPPort:    gopowerstore.IPPortInstance{TargetIqn: "nqn"},
							NetworkID: "NW2",
						},
						{
							Address:   "192.168.2.2",
							IPPort:    gopowerstore.IPPortInstance{TargetIqn: "nqn"},
							NetworkID: "NW2",
						},
					}, nil)
					clientMock.On("GetCluster", mock.Anything).
						Return(gopowerstore.Cluster{
							Name:    validClusterName,
							NVMeNQN: validNVMEInitiators[0],
						}, nil)
					conn, _ := net.Dial("udp", "127.0.0.1:80")
					fsMock.On("NetDial", mock.Anything).Return(
						conn,
						nil,
					)
					setDefaultNodeLabelsMock()

					res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
						NodeId: nodeSvc.nodeID,
						AccessibleTopology: &csi.Topology{
							Segments: map[string]string{
								identifiers.Name + "/" + firstValidIP + "-iscsi": "true",
							},
						},
						MaxVolumesPerNode: 0,
					}))
				})
			})

			ginkgo.When("using NVMeTCP on multiple networks", func() {
				ginkgo.BeforeEach(func() {
					options = []variableOption{withMockNumberOfNVMeTCPTargets(2)}
				})
				ginkgo.AfterEach(func() {
					options = []variableOption{}
				})
				ginkgo.It("should return NVMeTCP topology segments", func() {
					nodeSvc.useNVME[firstGlobalID] = true
					nodeSvc.useFC[firstGlobalID] = false
					clientMock.On("GetNASServers", mock.Anything).
						Return(nasData, nil)
					clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
					}, nil)
					clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
						Return([]gopowerstore.IPPoolAddress{
							{
								Address:   "192.168.1.1",
								IPPort:    gopowerstore.IPPortInstance{TargetIqn: "nqn"},
								NetworkID: "NW1",
							},
							{
								Address:   "192.168.1.2",
								IPPort:    gopowerstore.IPPortInstance{TargetIqn: "nqn"},
								NetworkID: "NW1",
							},
							{
								Address:   "192.168.2.1",
								IPPort:    gopowerstore.IPPortInstance{TargetIqn: "nqn"},
								NetworkID: "NW2",
							},
							{
								Address:   "192.168.2.2",
								IPPort:    gopowerstore.IPPortInstance{TargetIqn: "nqn"},
								NetworkID: "NW2",
							},
						}, nil)
					clientMock.On("GetCluster", mock.Anything).
						Return(gopowerstore.Cluster{
							Name:    validClusterName,
							NVMeNQN: validNVMEInitiators[0],
						}, nil)
					conn, _ := net.Dial("udp", "127.0.0.1:80")
					fsMock.On("NetDial", mock.Anything).Return(
						conn,
						nil,
					)
					setDefaultNodeLabelsMock()

					res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
						NodeId: nodeSvc.nodeID,
						AccessibleTopology: &csi.Topology{
							Segments: map[string]string{
								identifiers.Name + "/" + firstValidIP + "-nfs":     "true",
								identifiers.Name + "/" + firstValidIP + "-nvmetcp": "true",
								identifiers.Name + "/" + secondValidIP + "-nfs":    "true",
							},
						},
						MaxVolumesPerNode: 0,
					}))
				})
			})

			ginkgo.When("target can not be discovered", func() {
				ginkgo.It("should not return nvme topology key", func() {
					goiscsi.GOISCSIMock.InduceDiscoveryError = true
					gonvme.GONVMEMock.InduceDiscoveryError = true
					nodeSvc.useNVME[firstGlobalID] = true
					nodeSvc.useFC[firstGlobalID] = false
					clientMock.On("GetNASServers", mock.Anything).
						Return(nasData, nil)
					clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{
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
					clientMock.On("GetCluster", mock.Anything).
						Return(gopowerstore.Cluster{
							Name:    validClusterName,
							NVMeNQN: validNVMEInitiators[0],
						}, nil)
					conn, _ := net.Dial("udp", "127.0.0.1:80")
					fsMock.On("NetDial", mock.Anything).Return(
						conn,
						nil,
					)
					setDefaultNodeLabelsMock()

					res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
						NodeId: nodeSvc.nodeID,
						AccessibleTopology: &csi.Topology{
							Segments: map[string]string{
								identifiers.Name + "/" + firstValidIP + "-nfs":  "true",
								identifiers.Name + "/" + secondValidIP + "-nfs": "true",
							},
						},
						MaxVolumesPerNode: 0,
					}))
					gonvme.GONVMEMock.InduceDiscoveryError = false
				})
			})

			ginkgo.When("we cannot get NVMeTCP targets from the array", func() {
				ginkgo.It("should not return NVMeTCP topology segments", func() {
					nodeSvc.useNVME[firstGlobalID] = true
					nodeSvc.useFC[firstGlobalID] = false
					e := "internalerror"
					clientMock.On("GetNASServers", mock.Anything).
						Return(nasData, nil)
					clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{
						{
							Address: "192.168.1.1",
							IPPort:  gopowerstore.IPPortInstance{TargetIqn: "iqn"},
						},
					}, nil)
					clientMock.On("GetStorageNVMETCPTargetAddresses", mock.Anything).
						Return([]gopowerstore.IPPoolAddress{}, errors.New(e))
					clientMock.On("GetCluster", mock.Anything).
						Return(gopowerstore.Cluster{
							Name:    validClusterName,
							NVMeNQN: validNVMEInitiators[0],
						}, nil)
					conn, _ := net.Dial("udp", "127.0.0.1:80")
					fsMock.On("NetDial", mock.Anything).Return(
						conn,
						nil,
					)
					setDefaultNodeLabelsMock()

					res, err := nodeSvc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
					gomega.Expect(err).To(gomega.BeNil())
					gomega.Expect(res).To(gomega.Equal(&csi.NodeGetInfoResponse{
						NodeId: nodeSvc.nodeID,
						AccessibleTopology: &csi.Topology{
							Segments: map[string]string{
								identifiers.Name + "/" + firstValidIP + "-nfs":  "true",
								identifiers.Name + "/" + secondValidIP + "-nfs": "true",
							},
						},
						MaxVolumesPerNode: 0,
					}))
				})
			})
		})
	})

	ginkgo.Describe("Calling NodeGetCapabilities()", func() {
		ginkgo.It("should return predefined parameters with health monitor", func() {
			_ = csictx.Setenv(context.Background(), identifiers.EnvIsHealthMonitorEnabled, "true")

			nodeSvc.nodeID = ""

			fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
			conn, _ := net.Dial("udp", "127.0.0.1:80")
			fsMock.On("NetDial", mock.Anything).Return(
				conn,
				nil,
			)
			iscsiConnectorMock.On("GetInitiatorName", mock.Anything).
				Return(validISCSIInitiators, nil)
			nvmeConnectorMock.On("GetInitiatorName", mock.Anything).
				Return(validNVMEInitiators, nil)
			fcConnectorMock.On("GetInitiatorPorts", mock.Anything).
				Return(validFCTargetsWWPN, nil)

			clientMock.On("GetHostByName", mock.Anything, mock.AnythingOfType("string")).
				Return(gopowerstore.Host{}, gopowerstore.APIError{
					ErrorMsg: &api.ErrorMsg{
						StatusCode: http.StatusNotFound,
					},
				})
			clientMock.On("GetHosts", mock.Anything).Return(
				[]gopowerstore.Host{{
					ID: "host-id",
					Initiators: []gopowerstore.InitiatorInstance{{
						PortName: "not-matching-port-name",
						PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
					}},
					Name: "host-name",
				}}, nil,
			)
			// clientMock.On("GetStorageISCSITargetAddresses", mock.Anything).Return([]gopowerstore.IPPoolAddress{}, nil)
			clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
			clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
			clientMock.On("CreateHost", mock.Anything, mock.Anything).
				Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
			setDefaultNodeLabelsMock()
			nodeSvc.opts.NodeNamePrefix = ""
			err := nodeSvc.Init()
			gomega.Ω(err).To(gomega.BeNil())
			// Keep a block-protocol assertion here to guard the ordering change:
			// health-monitor parsing must not alter normal block-node initialization.
			gomega.Ω(nodeSvc.useNFS).To(gomega.BeFalse())
			gomega.Ω(nodeSvc.isHealthMonitorEnabled).To(gomega.BeTrue())

			res, err := nodeSvc.NodeGetCapabilities(context.Background(), &csi.NodeGetCapabilitiesRequest{})
			gomega.Ω(err).To(gomega.BeNil())
			gomega.Ω(res).To(gomega.Equal(&csi.NodeGetCapabilitiesResponse{
				Capabilities: []*csi.NodeServiceCapability{
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_STAGE_UNSTAGE_VOLUME,
							},
						},
					},
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_EXPAND_VOLUME,
							},
						},
					},
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_SINGLE_NODE_MULTI_WRITER,
							},
						},
					},
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_GET_VOLUME_STATS,
							},
						},
					},
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_VOLUME_CONDITION,
							},
						},
					},
				},
			}))
		})

		// Tests for CSME-355 / defect #854:
		// NFS-only nodes must advertise GET_VOLUME_STATS and VOLUME_CONDITION when
		// X_CSI_HEALTH_MONITOR_ENABLED=true, even though Init() returns early after
		// detecting no block-protocol initiators.
		ginkgo.It("should advertise GET_VOLUME_STATS and VOLUME_CONDITION for NFS-only node with health monitor enabled", func() {
			_ = csictx.Setenv(context.Background(), identifiers.EnvIsHealthMonitorEnabled, "true")
			defer func() {
				_ = csictx.Setenv(context.Background(), identifiers.EnvIsHealthMonitorEnabled, "false")
			}()

			nodeSvc.nodeID = ""
			fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
			conn, _ := net.Dial("udp", "127.0.0.1:80")
			fsMock.On("NetDial", mock.Anything).Return(conn, nil)
			// Return empty initiators so Init() takes the NFS-only early-return path.
			iscsiConnectorMock.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
			nvmeConnectorMock.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
			fcConnectorMock.On("GetInitiatorPorts", mock.Anything).Return([]string{}, nil)

			err := nodeSvc.Init()
			gomega.Ω(err).To(gomega.BeNil())
			gomega.Ω(nodeSvc.useNFS).To(gomega.BeTrue())
			gomega.Ω(nodeSvc.isHealthMonitorEnabled).To(gomega.BeTrue())

			res, err := nodeSvc.NodeGetCapabilities(context.Background(), &csi.NodeGetCapabilitiesRequest{})
			gomega.Ω(err).To(gomega.BeNil())
			gomega.Ω(res).To(gomega.Equal(&csi.NodeGetCapabilitiesResponse{
				Capabilities: []*csi.NodeServiceCapability{
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_STAGE_UNSTAGE_VOLUME,
							},
						},
					},
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_EXPAND_VOLUME,
							},
						},
					},
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_SINGLE_NODE_MULTI_WRITER,
							},
						},
					},
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_GET_VOLUME_STATS,
							},
						},
					},
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_VOLUME_CONDITION,
							},
						},
					},
				},
			}))
		})

		ginkgo.It("should not advertise GET_VOLUME_STATS or VOLUME_CONDITION for NFS-only node with health monitor disabled", func() {
			_ = csictx.Setenv(context.Background(), identifiers.EnvIsHealthMonitorEnabled, "false")
			defer func() {
				_ = csictx.Setenv(context.Background(), identifiers.EnvIsHealthMonitorEnabled, "false")
			}()

			nodeSvc.nodeID = ""
			fsMock.On("ReadFile", mock.Anything).Return([]byte("my-host-id"), nil)
			conn, _ := net.Dial("udp", "127.0.0.1:80")
			fsMock.On("NetDial", mock.Anything).Return(conn, nil)
			// Return empty initiators so Init() takes the NFS-only early-return path.
			iscsiConnectorMock.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
			nvmeConnectorMock.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
			fcConnectorMock.On("GetInitiatorPorts", mock.Anything).Return([]string{}, nil)

			err := nodeSvc.Init()
			gomega.Ω(err).To(gomega.BeNil())
			gomega.Ω(nodeSvc.useNFS).To(gomega.BeTrue())
			gomega.Ω(nodeSvc.isHealthMonitorEnabled).To(gomega.BeFalse())

			res, err := nodeSvc.NodeGetCapabilities(context.Background(), &csi.NodeGetCapabilitiesRequest{})
			gomega.Ω(err).To(gomega.BeNil())
			gomega.Ω(res).To(gomega.Equal(&csi.NodeGetCapabilitiesResponse{
				Capabilities: []*csi.NodeServiceCapability{
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_STAGE_UNSTAGE_VOLUME,
							},
						},
					},
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_EXPAND_VOLUME,
							},
						},
					},
					{
						Type: &csi.NodeServiceCapability_Rpc{
							Rpc: &csi.NodeServiceCapability_RPC{
								Type: csi.NodeServiceCapability_RPC_SINGLE_NODE_MULTI_WRITER,
							},
						},
					},
				},
			}))
		})
	})

	ginkgo.Describe("Calling getInitiators()", func() {
		ginkgo.When("Only iSCSI initiators are on node", func() {
			ginkgo.It("should succeed", func() {
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).Return([]string{}, nil)
				iinit, fcinit, nvmeinit, err := nodeSvc.getInitiators()
				gomega.Ω(iinit).To(gomega.Equal([]string{
					"iqn.1994-05.com.redhat:4db86abbe3c",
					"iqn.1994-05.com.redhat:2950c9ca441b",
				}))
				gomega.Ω(nvmeinit).To(gomega.Equal([]string{}))
				gomega.Ω(fcinit).To(gomega.BeNil())
				gomega.Ω(err).To(gomega.BeNil())
			})
		})
		ginkgo.When("Only NVMe initiators are on node", func() {
			ginkgo.It("should succeed", func() {
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).Return([]string{}, nil)
				iinit, fcinit, nvmeinit, err := nodeSvc.getInitiators()
				gomega.Ω(nvmeinit).To(gomega.Equal([]string{
					"nqn.2014-08.org.nvmexpress:uuid:02a08600-57d6-4089-8736-bf1f7326990e",
					"nqn.2014-08.org.nvmexpress:uuid:fa363a22-1c74-44f3-9932-1c35d5cf5c4d",
				}))
				gomega.Ω(iinit).To(gomega.Equal([]string{}))
				gomega.Ω(fcinit).To(gomega.BeNil())
				gomega.Ω(err).To(gomega.BeNil())
			})
		})
		ginkgo.When("NVMe, FC and iSCSI initiators are on node", func() {
			ginkgo.It("should succeed", func() {
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).Return(validISCSIInitiators, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).Return(validNVMEInitiators, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).Return(validFCTargetsWWPN, nil)
				iinit, fcinit, nvmeinit, err := nodeSvc.getInitiators()
				gomega.Ω(iinit).To(gomega.Equal([]string{
					"iqn.1994-05.com.redhat:4db86abbe3c",
					"iqn.1994-05.com.redhat:2950c9ca441b",
				}))
				gomega.Ω(nvmeinit).To(gomega.Equal([]string{
					"nqn.2014-08.org.nvmexpress:uuid:02a08600-57d6-4089-8736-bf1f7326990e",
					"nqn.2014-08.org.nvmexpress:uuid:fa363a22-1c74-44f3-9932-1c35d5cf5c4d",
				}))
				gomega.Ω(fcinit).To(gomega.Equal([]string{
					"58:cc:f0:93:48:a0:03:a3",
					"58:cc:f0:93:48:a0:02:a3",
				}))
				gomega.Ω(err).To(gomega.BeNil())
			})
		})
		ginkgo.When("Neither NVMe nor FC nor iSCSI initiators are found on node", func() {
			ginkgo.It("should succeed [NFS only]", func() {
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).Return([]string{}, nil)
				iinit, fcinit, nvmeinit, err := nodeSvc.getInitiators()
				gomega.Ω(len(iinit)).To(gomega.Equal(0))
				gomega.Ω(len(nvmeinit)).To(gomega.Equal(0))
				gomega.Ω(len(fcinit)).To(gomega.Equal(0))
				gomega.Ω(err).To(gomega.BeNil())
			})
		})
		ginkgo.When("Only FC initiators are on node", func() {
			ginkgo.It("should succeed", func() {
				iscsiConnectorMock.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
				fcConnectorMock.On("GetInitiatorPorts", mock.Anything).Return(validFCTargetsWWPN, nil)
				nvmeConnectorMock.On("GetInitiatorName", mock.Anything).Return([]string{}, nil)
				iinit, fcinit, nvmeinit, err := nodeSvc.getInitiators()
				gomega.Ω(iinit).To(gomega.Equal([]string{}))
				gomega.Ω(nvmeinit).To(gomega.Equal([]string{}))
				gomega.Ω(fcinit).To(gomega.Equal([]string{
					"58:cc:f0:93:48:a0:03:a3",
					"58:cc:f0:93:48:a0:02:a3",
				}))
				gomega.Ω(err).To(gomega.BeNil())
			})
		})
	})
	ginkgo.Describe("calling NodeExpandRawBlockVolume() offline", func() {
		ginkgo.When("Error is encountered", func() {
			ginkgo.It("should return error ", func() {
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("GetSysBlockDevicesForVolumeWWN", mock.Anything, mock.Anything).Return(
					[]string{"nvme0n1,nvme0n2"},
					errors.New("Error"),
				)
				_, err := nodeSvc.nodeExpandRawBlockVolume(context.Background(), "")
				gomega.Expect(err).ToNot(gomega.BeNil())
			})
		})
		ginkgo.When("Devicenames is empty", func() {
			ginkgo.It("should return error ", func() {
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("GetSysBlockDevicesForVolumeWWN", mock.Anything, mock.Anything).Return(
					[]string{},
					nil,
				)
				_, err := nodeSvc.nodeExpandRawBlockVolume(context.Background(), "")
				gomega.Expect(err).ToNot(gomega.BeNil())
			})
		})
		ginkgo.When("error encountered in getnvmecontroller", func() {
			ginkgo.It("should return error ", func() {
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("GetSysBlockDevicesForVolumeWWN", mock.Anything, mock.Anything).Return(
					[]string{"nvme0n1,nvme0n2"},
					nil,
				)
				utilMock.On("GetNVMeController", mock.Anything).Return(
					"nvmecontroller-dev1",
					errors.New("Error"),
				)
				_, err := nodeSvc.nodeExpandRawBlockVolume(context.Background(), "")
				gomega.Expect(err).ToNot(gomega.BeNil())
			})
		})
		ginkgo.When("DeviceRescan fail", func() {
			ginkgo.It("should return error", func() {
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("GetSysBlockDevicesForVolumeWWN", mock.Anything, mock.Anything).Return(
					[]string{"fcnvme0n1,fcnvme0n2"},
					nil,
				)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(
					errors.New("Error"),
				)
				utilMock.On("GetMpathNameFromDevice", mock.Anything, mock.Anything).Return(
					"",
					errors.New("Error"),
				)
				_, err := nodeSvc.nodeExpandRawBlockVolume(context.Background(), "")
				gomega.Expect(err).ToNot(gomega.BeNil())
			})
		})
		ginkgo.When("GetMpathNameFromDevice fail", func() {
			ginkgo.It("should return error", func() {
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("GetSysBlockDevicesForVolumeWWN", mock.Anything, mock.Anything).Return(
					[]string{"fcnvme0n1,fcnvme0n2"},
					nil,
				)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(
					nil,
				)
				utilMock.On("GetMpathNameFromDevice", mock.Anything, mock.Anything).Return(
					"",
					errors.New("Error"),
				)
				_, err := nodeSvc.nodeExpandRawBlockVolume(context.Background(), "")
				gomega.Expect(err).ToNot(gomega.BeNil())
			})
		})
		ginkgo.When("ResizeMultipath fail", func() {
			ginkgo.It("should return error", func() {
				fsMock.On("GetUtil").Return(utilMock)
				utilMock.On("GetSysBlockDevicesForVolumeWWN", mock.Anything, mock.Anything).Return(
					[]string{"fcnvme0n1,fcnvme0n2"},
					nil,
				)
				utilMock.On("DeviceRescan", mock.Anything, mock.Anything).Return(
					nil,
				)
				utilMock.On("GetMpathNameFromDevice", mock.Anything, mock.Anything).Return(
					"mpath",
					nil,
				)
				utilMock.On("ResizeMultipath", mock.Anything, mock.Anything).Return(
					errors.New("Error"),
				)
				_, err := nodeSvc.nodeExpandRawBlockVolume(context.Background(), "")
				gomega.Expect(err).ToNot(gomega.BeNil())
			})
		})
	})
	ginkgo.Describe("calling NodeGetVolumeStats()", func() {
		ginkgo.When("volume ID is missing", func() {
			ginkgo.It("should fail", func() {
				req := &csi.NodeGetVolumeStatsRequest{VolumeId: "", VolumePath: ""}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("no volume ID provided"))
			})
		})

		ginkgo.When("volume path is missing", func() {
			ginkgo.It("should fail", func() {
				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validBlockVolumeHandle, VolumePath: ""}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("no volume Path provided"))
			})
		})

		ginkgo.When("array ID is invalid", func() {
			ginkgo.It("should fail", func() {
				req := &csi.NodeGetVolumeStatsRequest{VolumeId: invalidBlockVolumeID, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find array with given ID"))
			})
		})

		ginkgo.When("API call fails [block]", func() {
			ginkgo.It("should fail [GetVolume]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusBadRequest},
					})

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validBlockVolumeHandle, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find volume"))
			})

			ginkgo.It("should fail [GetHostVolumeMappingByVolumeID]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.Volume{ID: validBaseVolumeID, Size: controller.MaxVolumeSizeBytes / 200}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolumeID).
					Return([]gopowerstore.HostVolumeMapping{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusBadRequest},
					})

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validBlockVolumeHandle, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to get host volume mapping for volume"))
			})
		})

		ginkgo.When("API call fails with not found error [block]", func() {
			ginkgo.It("should return stats as abnormal [GetVolume]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.Volume{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusNotFound},
					})

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validBlockVolumeHandle, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					Usage: usage,
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("Volume %s is not found", validBaseVolumeID),
					},
				}))
			})
		})

		ginkgo.When("host mapping not found as expected [block]", func() {
			ginkgo.It("should return stats as abnormal [no active initiator]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.Volume{ID: validBaseVolumeID, Size: controller.MaxVolumeSizeBytes / 200}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolumeID).
					Return([]gopowerstore.HostVolumeMapping{{
						HostID: validHostID,
						Host:   gopowerstore.Host{ID: validHostID, Name: validHostName},
					}}, nil)

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validBlockVolumeHandle, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("host %s has no active initiator connection", validNodeID),
					},
				}))
			})

			ginkgo.It("should return stats as abnormal [not attached]", func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.Volume{ID: validBaseVolumeID, Size: controller.MaxVolumeSizeBytes / 200}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolumeID).
					Return([]gopowerstore.HostVolumeMapping{{
						HostID: validHostID,
						Host: gopowerstore.Host{
							ID:   validHostID,
							Name: validHostName,
							Initiators: []gopowerstore.InitiatorInstance{
								{
									ActiveSessions: []gopowerstore.ActiveSessionInstance{
										{
											PortName: validISCSITargets[0],
										},
									},
									PortName: validISCSIPortals[0],
									PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
								},
							},
						},
					}}, nil)

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validBlockVolumeHandle, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					Usage: usage,
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("host %s is not attached to volume %s", validNodeID, validBaseVolumeID),
					},
				}))
			})
		})

		ginkgo.When("API call fails [NFS]", func() {
			ginkgo.It("should fail [GetFS]", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusBadRequest},
					})

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validNfsVolumeID, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find filesystem "))
			})

			ginkgo.It("should fail [GetNFSExportByFileSystemID]", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{ID: validBaseVolumeID}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.NFSExport{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusBadRequest},
					})

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validNfsVolumeID, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("failed to find nfs export for filesystem"))
			})
		})

		ginkgo.When("API call fails with not found error [NFS]", func() {
			ginkgo.It("should return stats as abnormal [GetFS]", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusNotFound},
					})

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validNfsVolumeID, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					Usage: usage,
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("Filesystem %s is not found", validBaseVolumeID),
					},
				}))
			})

			ginkgo.It("should return stats as abnormal [GetNFSExportByFileSystemID]", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{ID: validBaseVolumeID}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.NFSExport{}, gopowerstore.APIError{
						ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusNotFound},
					})

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validNfsVolumeID, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					Usage: usage,
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("NFS export for volume %s is not found", validBaseVolumeID),
					},
				}))
			})
		})

		ginkgo.When("NFS export not found as expected [NFS]", func() {
			ginkgo.It("should return stats as abnormal [not attached]", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{ID: validBaseVolumeID}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.NFSExport{
						ID:      "some-export-id",
						ROHosts: []string{},
					}, nil)

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validNfsVolumeID, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					Usage: usage,
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("host %s is not attached to NFS export for filesystem %s", validNodeID, validBaseVolumeID),
					},
				}))
			})
		})

		// Issue #887: NFS auto-select attachment-validation fix.
		// The discovered storage-NIC IP (not the management IP) is added to the export during stage.
		ginkgo.When("NFS auto-select is enabled [NFS]", func() {
			const discoveredIP = "10.247.100.5"
			const stagingMetaPath = nodeStagePrivateDir + ".nfs-autoselect.json"

			ginkgo.BeforeEach(func() {
				nodeSvc.nfsAutoSelect = true
			})
			ginkgo.AfterEach(func() {
				nodeSvc.nfsAutoSelect = false
			})

			ginkgo.It("should recognise the discovered storage-NIC IP as attached [not abnormal]", func() {
				// Export contains the discovered storage-NIC IP, NOT the management IP (127.0.0.1).
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{ID: validBaseVolumeID}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.NFSExport{
						ID:          "some-export-id",
						RWRootHosts: []string{discoveredIP + "/255.255.255.255"},
					}, nil)

				// Metadata file is present and records the discovered IP.
				metaBytes, _ := json.Marshal(nfsAutoSelectMetadata{
					DiscoveredNodeIP: discoveredIP,
					NasIP:            "10.247.27.113",
					ExportID:         "some-export-id",
					HostsListType:    "RWRootHosts",
				})
				fsMock.On("ReadFile", stagingMetaPath).Return(metaBytes, nil)
				// Mount and ReadDir succeed so we reach the FsInfo path.
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{
					{Device: validDevName, Path: validTargetPath},
				}, nil)

				req := &csi.NodeGetVolumeStatsRequest{
					VolumeId:          validNfsVolumeID,
					VolumePath:        validTargetPath,
					StagingTargetPath: nodeStagePrivateDir,
				}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				// ReadDir on the real host path is not accessible in unit tests,
				// so the response will report "volume path not accessible" — not "not attached".
				// This confirms that the attachment check passed.
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				gomega.Expect(res.VolumeCondition.Message).NotTo(gomega.ContainSubstring("is not attached to NFS export"))
			})

			ginkgo.It("should return abnormal when metadata file is missing and management IP not in export", func() {
				// Export contains only the discovered storage-NIC IP, no metadata file.
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{ID: validBaseVolumeID}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.NFSExport{
						ID:          "some-export-id",
						RWRootHosts: []string{discoveredIP + "/255.255.255.255"},
					}, nil)

				// Metadata file is absent.
				fsMock.On("ReadFile", stagingMetaPath).Return(nil, os.ErrNotExist)

				req := &csi.NodeGetVolumeStatsRequest{
					VolumeId:          validNfsVolumeID,
					VolumePath:        validTargetPath,
					StagingTargetPath: nodeStagePrivateDir,
				}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				// With the interface fallback the driver enumerates local addresses; since
				// the test machine does not have discoveredIP the response remains abnormal.
				gomega.Expect(res.VolumeCondition.Abnormal).To(gomega.BeTrue())
				gomega.Expect(res.VolumeCondition.Message).To(gomega.ContainSubstring("is not attached to NFS export"))
			})

			// Issue #887 review (critical): Kubelet's volume_stat_calculator passes only
			// VolumeId and VolumePath — StagingTargetPath is OPTIONAL in CSI spec v1.11.0
			// and is intentionally omitted for routine metric scrapes. The driver must not
			// crash and must attempt the interface-address fallback.
			ginkgo.It("should not panic when StagingTargetPath is empty [Kubelet-style call]", func() {
				// Export contains only the auto-selected storage-NIC IP.
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{ID: validBaseVolumeID}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.NFSExport{
						ID:          "some-export-id",
						RWRootHosts: []string{discoveredIP + "/255.255.255.255"},
					}, nil)
				// No fsMock.ReadFile expectation: StagingTargetPath is "" so metadata is not read.

				req := &csi.NodeGetVolumeStatsRequest{
					VolumeId:          validNfsVolumeID,
					VolumePath:        validTargetPath,
					StagingTargetPath: "", // Kubelet omits this for routine metric scrapes
				}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				// The fallback enumerates local interfaces; since the test machine does not
				// have discoveredIP as a local address the result is abnormal, but crucially
				// no panic occurs and the interface-fallback code path is exercised.
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				gomega.Expect(res.VolumeCondition).NotTo(gomega.BeNil())
			})
		})

		// Issue #887: externalAccess / exclusive-access CIDR matching fix.
		// The NFS export contains a CIDR range entry instead of an exact host IP.
		ginkgo.When("NFS export uses CIDR range (externalAccess / exclusive-access) [NFS]", func() {
			ginkgo.It("should recognise nodeIP within the CIDR as attached [not abnormal]", func() {
				// 127.0.0.0/255.0.0.0 covers validNodeID's IP 127.0.0.1.
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{ID: validBaseVolumeID}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.NFSExport{
						ID:      "some-export-id",
						RWHosts: []string{"127.0.0.0/255.0.0.0"},
					}, nil)

				// Mount check succeeds.
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{
					{Device: validDevName, Path: validTargetPath},
				}, nil)

				req := &csi.NodeGetVolumeStatsRequest{
					VolumeId:   validNfsVolumeID,
					VolumePath: validTargetPath,
				}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				// ReadDir fails (unit-test host path), confirming attachment check passed.
				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).NotTo(gomega.BeNil())
				gomega.Expect(res.VolumeCondition.Message).NotTo(gomega.ContainSubstring("is not attached to NFS export"))
			})

			ginkgo.It("should return abnormal when nodeIP is outside the CIDR range", func() {
				// 10.0.0.0/255.0.0.0 does NOT cover 127.0.0.1.
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{ID: validBaseVolumeID}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.NFSExport{
						ID:      "some-export-id",
						RWHosts: []string{"10.0.0.0/255.0.0.0"},
					}, nil)

				req := &csi.NodeGetVolumeStatsRequest{VolumeId: validNfsVolumeID, VolumePath: validTargetPath}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					Usage: usage,
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("host %s is not attached to NFS export for filesystem %s", validNodeID, validBaseVolumeID),
					},
				}))
			})
		})

		ginkgo.When("NFS export found as expected [NFS]", func() {
			ginkgo.It("should return stats as abnormal with ReadDir() error", func() {
				clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.FileSystem{ID: validBaseVolumeID}, nil)
				clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.NFSExport{
						ID:      "some-export-id",
						ROHosts: []string{"127.0.0.1/255.255.255.0"},
					}, nil)
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}, nil)

				req := &csi.NodeGetVolumeStatsRequest{
					VolumeId:          validNfsVolumeID,
					VolumePath:        validTargetPath,
					StagingTargetPath: "",
				}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					Usage: usage,
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("volume path %s not accessible for volume %s", validTargetPath, validBaseVolumeID),
					},
				}))
			})
		})

		ginkgo.When("there are issues with mount paths", func() {
			ginkgo.BeforeEach(func() {
				clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).
					Return(gopowerstore.Volume{ID: validBaseVolumeID, Size: controller.MaxVolumeSizeBytes / 200}, nil)
				clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolumeID).
					Return([]gopowerstore.HostVolumeMapping{{
						HostID: validHostID,
						Host: gopowerstore.Host{
							ID:   validHostID,
							Name: validNodeID,
							Initiators: []gopowerstore.InitiatorInstance{
								{
									ActiveSessions: []gopowerstore.ActiveSessionInstance{
										{
											PortName: validISCSITargets[0],
										},
									},
									PortName: validISCSIPortals[0],
									PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
								},
							},
						},
						LogicalUnitNumber: 1,
					}}, nil)
			})

			ginkgo.It("should fail for getTargetMount() error [stagingPath]", func() {
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, errors.New("fail"))

				req := &csi.NodeGetVolumeStatsRequest{
					VolumeId:          validBlockVolumeHandle,
					VolumePath:        validTargetPath,
					StagingTargetPath: nodeStagePrivateDir,
				}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't check mounts for path"))
			})

			ginkgo.It("should return stats as abnormal for getTargetMount() error [stagingPath]", func() {
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				req := &csi.NodeGetVolumeStatsRequest{
					VolumeId:          validBlockVolumeHandle,
					VolumePath:        validTargetPath,
					StagingTargetPath: nodeStagePrivateDir,
				}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					Usage: usage,
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("staging target path %s not mounted for volume %s", nodeStagePrivateDir, validBaseVolumeID),
					},
				}))
			})

			ginkgo.It("should fail for getTargetMount() error [volumePath]", func() {
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, errors.New("fail"))

				req := &csi.NodeGetVolumeStatsRequest{
					VolumeId:          validBlockVolumeHandle,
					VolumePath:        validTargetPath,
					StagingTargetPath: "",
				}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(res).To(gomega.BeNil())
				gomega.Expect(err).ToNot(gomega.BeNil())
				gomega.Expect(err.Error()).To(gomega.ContainSubstring("can't check mounts for path"))
			})

			ginkgo.It("should return stats as abnormal for getTargetMount() error [volumePath]", func() {
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil)

				req := &csi.NodeGetVolumeStatsRequest{
					VolumeId:          validBlockVolumeHandle,
					VolumePath:        validTargetPath,
					StagingTargetPath: "",
				}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					Usage: usage,
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("volume path %s not mounted for volume %s", validTargetPath, validBaseVolumeID),
					},
				}))
			})

			ginkgo.It("should return stats as abnormal for ReadDir() error", func() {
				fsMock.On("ReadFile", "/proc/self/mountinfo").Return([]byte{}, nil)
				fsMock.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{
					{
						Device: validDevName,
						Path:   validTargetPath,
					},
				}, nil)

				req := &csi.NodeGetVolumeStatsRequest{
					VolumeId:          validBlockVolumeHandle,
					VolumePath:        validTargetPath,
					StagingTargetPath: "",
				}
				res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)

				gomega.Expect(err).To(gomega.BeNil())
				gomega.Expect(res).To(gomega.Equal(&csi.NodeGetVolumeStatsResponse{
					Usage: usage,
					VolumeCondition: &csi.VolumeCondition{
						Abnormal: true,
						Message:  fmt.Sprintf("volume path %s not accessible for volume %s", validTargetPath, validBaseVolumeID),
					},
				}))
			})
		})
	})
})

func TestInitConnectors(t *testing.T) {
	arrays := getTestArrays()
	nodeSvc = &Service{
		Fs:             fsMock,
		ctrlSvc:        nil,
		iscsiConnector: nil,
		fcConnector:    nil,
		iscsiLib:       nil,
		nodeID:         validNodeID,
		initialized:    true,
	}
	nodeSvc.SetArrays(arrays)
	nodeSvc.SetDefaultArray(arrays[firstValidIP])
	t.Run("success test", func(_ *testing.T) {
		nodeSvc.initConnectors()
	})
}

func TestGetNodeOptions(t *testing.T) {
	arrays := getTestArrays()
	nodeSvc = &Service{
		Fs:             fsMock,
		ctrlSvc:        nil,
		iscsiConnector: nil,
		fcConnector:    nil,
		iscsiLib:       nil,
		nodeID:         validNodeID,
		initialized:    true,
	}
	nodeSvc.SetArrays(arrays)
	nodeSvc.SetDefaultArray(arrays[firstValidIP])

	t.Run("success test with valid maxVolumesPerNode", func(_ *testing.T) {
		ctx := context.Background()
		_ = csictx.Setenv(ctx, identifiers.EnvNodeIDFilePath, "")
		_ = csictx.Setenv(ctx, identifiers.EnvNodeNamePrefix, "")
		_ = csictx.Setenv(ctx, identifiers.EnvKubeNodeName, "")
		_ = csictx.Setenv(ctx, identifiers.EnvNodeChrootPath, "")
		_ = csictx.Setenv(ctx, identifiers.EnvTmpDir, "")
		_ = csictx.Setenv(ctx, identifiers.EnvFCPortsFilterFilePath, "")
		_ = csictx.Setenv(ctx, identifiers.EnvEnableCHAP, "")
		_ = csictx.Setenv(ctx, identifiers.EnvMaxVolumesPerNode, "42") // ✅ valid value
		_ = csictx.Setenv(ctx, identifiers.EnvKubeConfigPath, "myConfigPath")

		opts := getNodeOptions()
		if opts.MaxVolumesPerNode != 42 {
			t.Errorf("expected MaxVolumesPerNode to be 42, got %d", opts.MaxVolumesPerNode)
		}
	})

	t.Run("fallback test with invalid maxVolumesPerNode", func(_ *testing.T) {
		ctx := context.Background()
		_ = csictx.Setenv(ctx, identifiers.EnvMaxVolumesPerNode, "invalid") // ❌ invalid value

		opts := getNodeOptions()
		if opts.MaxVolumesPerNode != 0 {
			t.Errorf("expected MaxVolumesPerNode to default to 0, got %d", opts.MaxVolumesPerNode)
		}
	})

	// ER-K8S-BR88942-001 FR-1: zone-topology-key driver parameter default/override.
	t.Run("default zone topology key when unset", func(t *testing.T) {
		ctx := context.Background()
		_ = csictx.Setenv(ctx, identifiers.EnvZoneTopologyKey, "")

		opts := getNodeOptions()
		assert.Equal(t, "topology.kubernetes.io/zone", opts.ZoneTopologyKey)
	})

	t.Run("custom zone topology key accepted and plumbed through", func(t *testing.T) {
		ctx := context.Background()
		_ = csictx.Setenv(ctx, identifiers.EnvZoneTopologyKey, "topology.example.com/zone")
		defer func() { _ = csictx.Setenv(ctx, identifiers.EnvZoneTopologyKey, "") }()

		opts := getNodeOptions()
		assert.Equal(t, "topology.example.com/zone", opts.ZoneTopologyKey)
	})
}

func getNodeVolumeExpandValidRequest(volid string, isBlock bool) *csi.NodeExpandVolumeRequest {
	var size int64 = controller.MaxVolumeSizeBytes / 100
	if !isBlock {
		req := csi.NodeExpandVolumeRequest{
			VolumeId:   volid,
			VolumePath: validTargetPath,
			CapacityRange: &csi.CapacityRange{
				RequiredBytes: size,
				LimitBytes:    controller.MaxVolumeSizeBytes,
			},
		}
		return &req
	}
	req := csi.NodeExpandVolumeRequest{
		VolumeId:   volid,
		VolumePath: validTargetPath + "/csi/volumeDevices/publish/",
		CapacityRange: &csi.CapacityRange{
			RequiredBytes: size,
			LimitBytes:    controller.MaxVolumeSizeBytes,
		},
	}
	return &req
}

type MockService struct {
	// Add fields to mock dependencies if needed
	*Service
}

func TestIsRemoteToOtherArray(t *testing.T) {
	originalGetAllRemoteSystemsFunc := getAllRemoteSystemsFunc
	defer func() {
		getAllRemoteSystemsFunc = originalGetAllRemoteSystemsFunc
	}()
	tests := []struct {
		name       string
		s          *Service
		arrA       *array.PowerStoreArray
		arrB       *array.PowerStoreArray
		setupMocks func()
		wantErr    bool
		want       bool
	}{
		{
			name: "Array B is not remote to Array A",
			arrA: &array.PowerStoreArray{GlobalID: "arrayA"},
			arrB: &array.PowerStoreArray{GlobalID: "arrayB"},
			setupMocks: func() {
				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "arrayA" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "arrayC",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}

					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "arrayD",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}
			},
			wantErr: false,
			want:    false,
		},
		{
			name: "Error fetching remotes for Array A",
			arrA: &array.PowerStoreArray{GlobalID: "arrayA"},
			arrB: &array.PowerStoreArray{GlobalID: "arrayB"},
			setupMocks: func() {
				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "arrayA" {
						return nil, fmt.Errorf("failed to get remoteSystem")
					}

					return nil, nil
				}
			},
			wantErr: true,
			want:    false,
		},
		{
			name: "Error fetching remotes for Array B",
			arrA: &array.PowerStoreArray{GlobalID: "arrayA"},
			arrB: &array.PowerStoreArray{GlobalID: "arrayB"},
			setupMocks: func() {
				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "arrayB" {
						return nil, fmt.Errorf("failed to get remoteSystem")
					}

					return nil, nil
				}
			},
			wantErr: true,
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setupMocks()
			got := tt.s.isRemoteToOtherArray(context.Background(), tt.arrA, tt.arrB)

			if got == tt.want {
				log.Info("Success")
			} else {
				t.Errorf("Service.isRemoteToOtherArray() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHandleNoLabelMatchRegistration(t *testing.T) {
	originalGetArrayfn := getArrayfn
	originalGetIsHostAlreadyRegistered := getIsHostAlreadyRegistered
	originalGetAllRemoteSystemsFunc := getAllRemoteSystemsFunc
	originalGetIsRemoteToOtherArray := getIsRemoteToOtherArray
	originalRegisterHostFunc := registerHostFunc

	defer func() {
		getArrayfn = originalGetArrayfn
		getIsHostAlreadyRegistered = originalGetIsHostAlreadyRegistered
		getAllRemoteSystemsFunc = originalGetAllRemoteSystemsFunc
		getIsRemoteToOtherArray = originalGetIsRemoteToOtherArray
		registerHostFunc = originalRegisterHostFunc
	}()

	tests := []struct {
		s              *MockService
		name           string
		initiators     []string
		nodeLabels     map[string]string
		arrayAddedList map[string]bool
		arr            *array.PowerStoreArray
		setupMocks     func()
		wantErr        bool
		want           bool
	}{
		{
			name:           "No array labels match node labels",
			initiators:     []string{"init1"},
			nodeLabels:     map[string]string{"topology.kubernetes.io/zone1": "zone1"},
			arrayAddedList: map[string]bool{},
			arr: &array.PowerStoreArray{
				Endpoint:      "https://10.198.0.1/api/rest",
				GlobalID:      "Array1",
				Username:      "admin",
				Password:      "Pass",
				Insecure:      true,
				BlockProtocol: "auto",
				//nolint:staticcheck // MetroTopology is deprecated but used for backward compatibility testing
				MetroTopology: "Uniform",
				Labels:        map[string]string{"topology.kubernetes.io/zone2": "zone2"},
				IP:            "10.198.0.1",
			},
			setupMocks: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.2",
						},
					}
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return true
				}
			},
			wantErr: false,
			want:    true,
		},
		{
			name:           "Success Host Registration",
			initiators:     []string{"init1"},
			nodeLabels:     map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
			arrayAddedList: map[string]bool{},
			arr: &array.PowerStoreArray{
				Endpoint:      "https://10.198.0.1/api/rest",
				GlobalID:      "Array1",
				Username:      "admin",
				Password:      "Pass",
				Insecure:      true,
				BlockProtocol: "auto",
				//nolint:staticcheck // MetroTopology is deprecated but used for backward compatibility testing
				MetroTopology: "Uniform",
				Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone3"},
				IP:            "10.198.0.1",
			},
			setupMocks: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.2",
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}

					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return true
				}

				registerHostFunc = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ string, _ []string, _ gopowerstore.HostConnectivityEnum) error {
					log.Info("Inside RegisterHost")
					return nil
				}
			},
			wantErr: false,
			want:    true,
		},
		{
			name:           "Host Already register",
			initiators:     []string{"init1"},
			nodeLabels:     map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
			arrayAddedList: map[string]bool{},
			arr: &array.PowerStoreArray{
				Endpoint:      "https://10.198.0.1/api/rest",
				GlobalID:      "Array1",
				Username:      "admin",
				Password:      "Pass",
				Insecure:      true,
				BlockProtocol: "auto",
				//nolint:staticcheck // MetroTopology is deprecated but used for backward compatibility testing
				MetroTopology: "Uniform",
				Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone3"},
				IP:            "10.198.0.1",
			},
			setupMocks: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.2",
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}

					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return true
				}

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return true
				}

				registerHostFunc = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ string, _ []string, _ gopowerstore.HostConnectivityEnum) error {
					log.Info("Inside RegisterHost")
					return nil
				}
			},
			wantErr: false,
			want:    true,
		},
		{
			name:           "Local connectivity",
			initiators:     []string{"init1"},
			nodeLabels:     map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
			arrayAddedList: map[string]bool{},
			arr: &array.PowerStoreArray{
				Endpoint:      "https://10.198.0.1/api/rest",
				GlobalID:      "Array1",
				Username:      "admin",
				Password:      "Pass",
				Insecure:      true,
				BlockProtocol: "auto",
				//nolint:staticcheck // MetroTopology is deprecated but used for backward compatibility testing
				MetroTopology: "Uniform",
				Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
				IP:            "10.198.0.1",
			},
			setupMocks: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}

					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return true
				}

				registerHostFunc = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ string, _ []string, _ gopowerstore.HostConnectivityEnum) error {
					log.Info("Inside RegisterHost")
					return nil
				}
			},
			wantErr: false,
			want:    true,
		},
		{
			name:           "Failed to Register host",
			initiators:     []string{"init1"},
			nodeLabels:     map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
			arrayAddedList: map[string]bool{},
			arr: &array.PowerStoreArray{
				Endpoint:      "https://10.198.0.1/api/rest",
				GlobalID:      "Array1",
				Username:      "admin",
				Password:      "Pass",
				Insecure:      true,
				BlockProtocol: "auto",
				//nolint:staticcheck // MetroTopology is deprecated but used for backward compatibility testing
				MetroTopology: "Uniform",
				Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
				IP:            "10.198.0.1",
			},
			setupMocks: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.2",
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}

					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return true
				}

				registerHostFunc = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ string, _ []string, _ gopowerstore.HostConnectivityEnum) error {
					log.Info("Inside RegisterHost")
					return fmt.Errorf("failed to registerHost")
				}
			},
			wantErr: true,
			want:    false,
		},
		{
			name:           "Fail to get remote system",
			initiators:     []string{"init1"},
			nodeLabels:     map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
			arrayAddedList: map[string]bool{},
			arr: &array.PowerStoreArray{
				Endpoint:      "https://10.198.0.1/api/rest",
				GlobalID:      "Array1",
				Username:      "admin",
				Password:      "Pass",
				Insecure:      true,
				BlockProtocol: "auto",
				//nolint:staticcheck // MetroTopology is deprecated but used for backward compatibility testing
				MetroTopology: "Uniform",
				Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
				IP:            "10.198.0.1",
			},
			setupMocks: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.2",
						},
					}
				}

				getAllRemoteSystemsFunc = func(_ *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					log.Info("Inside Remote Systems")
					return nil, fmt.Errorf("failed to get remoteSystem")
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return true
				}

				registerHostFunc = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ string, _ []string, _ gopowerstore.HostConnectivityEnum) error {
					log.Info("Inside RegisterHost")
					return fmt.Errorf("failed to registerHost")
				}
			},
			wantErr: true,
			want:    false,
		},
		// Add more test cases here
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockService := new(MockService)
			tt.setupMocks()

			log.Info("Test")
			got, err := mockService.handleNoLabelMatchRegistration(context.Background(), tt.arr, tt.initiators, tt.nodeLabels, tt.arrayAddedList)

			if (err != nil) != tt.wantErr {
				t.Errorf("Service.handleLabelMatchRegistration() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if got == tt.want {
				log.Info("Success")
			}
		})
	}
}

func TestHandleLabelMatchRegistration(t *testing.T) {
	originalGetArrayfn := getArrayfn
	originalGetIsHostAlreadyRegistered := getIsHostAlreadyRegistered
	originalGetAllRemoteSystemsFunc := getAllRemoteSystemsFunc
	originalGetIsRemoteToOtherArray := getIsRemoteToOtherArray
	originalRegisterHostFunc := registerHostFunc

	defer func() {
		getArrayfn = originalGetArrayfn
		getIsHostAlreadyRegistered = originalGetIsHostAlreadyRegistered
		getAllRemoteSystemsFunc = originalGetAllRemoteSystemsFunc
		getIsRemoteToOtherArray = originalGetIsRemoteToOtherArray
		registerHostFunc = originalRegisterHostFunc
	}()

	tests := []struct {
		s              *MockService
		name           string
		initiators     []string
		nodeLabels     map[string]string
		arrayAddedList map[string]bool
		arr            *array.PowerStoreArray
		setupMocks     func()
		wantErr        bool
		want           bool
	}{
		{
			name:           "No array labels match node labels",
			initiators:     []string{"init1"},
			nodeLabels:     map[string]string{"topology.kubernetes.io/zone1": "zone1"},
			arrayAddedList: map[string]bool{},
			arr: &array.PowerStoreArray{
				Endpoint:      "https://10.198.0.1/api/rest",
				GlobalID:      "Array1",
				Username:      "admin",
				Password:      "Pass",
				Insecure:      true,
				BlockProtocol: "auto",
				//nolint:staticcheck // MetroTopology is deprecated but used for backward compatibility testing
				MetroTopology: "Uniform",
				Labels:        map[string]string{"topology.kubernetes.io/zone2": "zone2"},
				IP:            "10.198.0.1",
			},
			setupMocks: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.2",
						},
					}
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return true
				}
			},
			wantErr: false,
			want:    false,
		},
		{
			name:           "No array labels match node labels -2",
			initiators:     []string{"init1"},
			nodeLabels:     map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
			arrayAddedList: map[string]bool{},
			arr: &array.PowerStoreArray{
				Endpoint:      "https://10.198.0.1/api/rest",
				GlobalID:      "Array1",
				Username:      "admin",
				Password:      "Pass",
				Insecure:      true,
				BlockProtocol: "auto",
				//nolint:staticcheck // MetroTopology is deprecated but used for backward compatibility testing
				MetroTopology: "Uniform",
				Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone3"},
				IP:            "10.198.0.1",
			},
			setupMocks: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.2",
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}

					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return true
				}

				registerHostFunc = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ string, _ []string, _ gopowerstore.HostConnectivityEnum) error {
					log.Info("Inside RegisterHost")
					return nil
				}
			},
			wantErr: false,
			want:    false,
		},
		{
			name:           "No array labels match node labels - 3",
			initiators:     []string{"init1"},
			nodeLabels:     map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
			arrayAddedList: map[string]bool{},
			arr: &array.PowerStoreArray{
				Endpoint:      "https://10.198.0.1/api/rest",
				GlobalID:      "Array1",
				Username:      "admin",
				Password:      "Pass",
				Insecure:      true,
				BlockProtocol: "auto",
				//nolint:staticcheck // MetroTopology is deprecated but used for backward compatibility testing
				MetroTopology: "Uniform",
				Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone3"},
				IP:            "10.198.0.1",
			},
			setupMocks: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.2",
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}

					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return true
				}

				registerHostFunc = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ string, _ []string, _ gopowerstore.HostConnectivityEnum) error {
					log.Info("Inside RegisterHost")
					return fmt.Errorf("failed to registerHost")
				}
			},
			wantErr: true,
			want:    true,
		},
		{
			name:           "Host Already Registered",
			initiators:     []string{"init1"},
			nodeLabels:     map[string]string{"topology.kubernetes.io/zone1": "zone1"},
			arrayAddedList: map[string]bool{},
			arr: &array.PowerStoreArray{
				Endpoint:      "https://10.198.0.1/api/rest",
				GlobalID:      "Array1",
				Username:      "admin",
				Password:      "Pass",
				Insecure:      true,
				BlockProtocol: "auto",
				//nolint:staticcheck // MetroTopology is deprecated but used for backward compatibility testing
				MetroTopology: "Uniform",
				Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
				IP:            "10.198.0.1",
			},
			setupMocks: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}

					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return true
				}

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return true
				}

				registerHostFunc = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ string, _ []string, _ gopowerstore.HostConnectivityEnum) error {
					log.Info("Inside RegisterHost")
					return fmt.Errorf("failed to registerHost")
				}
			},
			wantErr: false,
			want:    false,
		},
		// Add more test cases here
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockService := new(MockService)
			tt.setupMocks()

			log.Info("Test")
			got, err := mockService.handleLabelMatchRegistration(context.Background(), tt.arr, tt.initiators, tt.nodeLabels, tt.arrayAddedList)

			if (err != nil) != tt.wantErr {
				t.Errorf("Service.handleLabelMatchRegistration() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if got == tt.want {
				log.Info("Test passed")
			}
		})
	}
}

// Unit test for createHost
func TestService_createHost(t *testing.T) {
	defaultK8sConfigFunc := k8sutils.InClusterConfigFunc
	defaultK8sClientsetFunc := k8sutils.NewForConfigFunc

	beforeEach := func() {
		k8sutils.InClusterConfigFunc = func() (*rest.Config, error) {
			return &rest.Config{}, nil
		}
		k8sutils.NewForConfigFunc = func(_ *rest.Config) (kubernetes.Interface, error) {
			return fake.NewClientset(), nil
		}

		// Base initialize k8sclient
		k8sutils.Kubeclient = &k8sutils.K8sClient{
			Clientset: fake.NewClientset([]runtime.Object{
				&corev1.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name:   "node1",
						Labels: map[string]string{"topology.kubernetes.io/zone1": "zone1"},
					},
				},
			}...),
		}
	}

	afterEach := func() {
		k8sutils.InClusterConfigFunc = defaultK8sConfigFunc
		k8sutils.NewForConfigFunc = defaultK8sClientsetFunc
	}

	originalGetArrayfn := getArrayfn
	originalGetIsHostAlreadyRegistered := getIsHostAlreadyRegistered
	originalGetAllRemoteSystemsFunc := getAllRemoteSystemsFunc
	originalGetIsRemoteToOtherArray := getIsRemoteToOtherArray
	originalRegisterHostFunc := registerHostFunc
	clientMock = new(gopowerstoremock.Client)
	clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
	clientMock.On("CreateHost", mock.Anything, mock.Anything).
		Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
	clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
	clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())

	defer func() {
		getArrayfn = originalGetArrayfn
		getIsHostAlreadyRegistered = originalGetIsHostAlreadyRegistered
		getAllRemoteSystemsFunc = originalGetAllRemoteSystemsFunc
		getIsRemoteToOtherArray = originalGetIsRemoteToOtherArray
		registerHostFunc = originalRegisterHostFunc
	}()

	getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
		return false
	}

	getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
		if arr.GlobalID == "Array2" {
			return []gopowerstore.RemoteSystem{
				{
					ID:                  "arrayid1",
					Name:                "Pstore1",
					Description:         "",
					SerialNumber:        "Array1",
					ManagementAddress:   "10.198.0.1",
					DataConnectionState: "OK",
					Capabilities:        []string{"Synchronous_Block_Replication"},
				},
			}, nil
		}

		return []gopowerstore.RemoteSystem{
			{
				ID:                  "arrayid2",
				Name:                "Pstore2",
				Description:         "",
				SerialNumber:        "Array2",
				ManagementAddress:   "10.198.0.2",
				DataConnectionState: "OK",
				Capabilities:        []string{"Synchronous_Block_Replication"},
			},
		}, nil
	}

	type args struct {
		ctx        context.Context
		initiators []string
	}

	tests := []struct {
		name    string
		s       *MockService
		setup   func()
		args    args
		want    []string
		wantErr bool
	}{
		{
			name: "Successful host creation 1",
			s: &MockService{
				Service: &Service{
					opts: Opts{
						KubeNodeName: "node1",
					},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}
			},
			want:    []string{"Array1", "Array2"},
			wantErr: false,
		},
		{
			name: "Successful host creation 2",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}
			},
			want:    []string{"Array1", "Array2"},
			wantErr: false,
		},
		{
			name: "Successful host creation 3",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}
			},
			want:    []string{"Array1", "Array2"},
			wantErr: false,
		},
		{
			name: "Host Registration Success - For New HostConnectivity Secret - LocalOnly",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override the k8s client
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{
						&corev1.Node{
							ObjectMeta: metav1.ObjectMeta{
								Name:   "node1",
								Labels: map[string]string{"topology.kubernetes.io/zone": "zone1"},
							},
						},
					}...),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							HostConnectivity: &array.HostConnectivity{
								Local: corev1.NodeSelector{
									NodeSelectorTerms: []corev1.NodeSelectorTerm{
										{
											MatchExpressions: []corev1.NodeSelectorRequirement{
												{
													Key:      "topology.kubernetes.io/zone",
													Operator: corev1.NodeSelectorOpIn,
													Values:   []string{"zone1"},
												},
											},
										},
									},
								},
							},
							IP:     "10.198.0.1",
							Client: clientMock,
						},
					}
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}
			},
			want:    []string{"Array1"},
			wantErr: false,
		},
		{
			name: "Host Registration Success - For New HostConnectivity Secret - Metro ColocatedLocal and Remote",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override the k8s client
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{
						&corev1.Node{
							ObjectMeta: metav1.ObjectMeta{
								Name:   "node1",
								Labels: map[string]string{"topology.kubernetes.io/zone": "zone1"},
							},
						},
					}...),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							HostConnectivity: &array.HostConnectivity{
								Metro: array.MetroConnectivityOptions{
									ColocatedLocal: corev1.NodeSelector{
										NodeSelectorTerms: []corev1.NodeSelectorTerm{
											{
												MatchExpressions: []corev1.NodeSelectorRequirement{
													{
														Key:      "topology.kubernetes.io/zone",
														Operator: corev1.NodeSelectorOpIn,
														Values:   []string{"zone1"},
													},
												},
											},
										},
									},
								},
							},
							IP:     "10.198.0.1",
							Client: clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							HostConnectivity: &array.HostConnectivity{
								Metro: array.MetroConnectivityOptions{
									ColocatedRemote: corev1.NodeSelector{
										NodeSelectorTerms: []corev1.NodeSelectorTerm{
											{
												MatchExpressions: []corev1.NodeSelectorRequirement{
													{
														Key:      "topology.kubernetes.io/zone",
														Operator: corev1.NodeSelectorOpIn,
														Values:   []string{"zone1"},
													},
												},
											},
										},
									},
								},
							},
							IP:     "10.198.0.2",
							Client: clientMock,
						},
					}
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}
			},
			want:    []string{"Array1", "Array2"},
			wantErr: false,
		},
		{
			name: "Host Registration Success - For New HostConnectivity Secret - Metro ColocatedBoth",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override the k8s client
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{
						&corev1.Node{
							ObjectMeta: metav1.ObjectMeta{
								Name:   "node1",
								Labels: map[string]string{"topology.kubernetes.io/zone": "zone1"},
							},
						},
					}...),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							HostConnectivity: &array.HostConnectivity{
								Metro: array.MetroConnectivityOptions{
									ColocatedBoth: corev1.NodeSelector{
										NodeSelectorTerms: []corev1.NodeSelectorTerm{
											{
												MatchExpressions: []corev1.NodeSelectorRequirement{
													{
														Key:      "topology.kubernetes.io/zone",
														Operator: corev1.NodeSelectorOpIn,
														Values:   []string{"zone1"},
													},
												},
											},
										},
									},
								},
							},
							IP:     "10.198.0.1",
							Client: clientMock,
						},
					}
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}
			},
			want:    []string{"Array1"},
			wantErr: false,
		},
		{
			name: "Failure host creation - Label don't match",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}
			},
			want:    []string{},
			wantErr: true,
		},
		{
			name: "Host Registration Failure - For New HostConnectivity Secret - Label don't match",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override k8sclient
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{
						&corev1.Node{
							ObjectMeta: metav1.ObjectMeta{
								Name:   "node1",
								Labels: map[string]string{"topology.kubernetes.io/zone": "zoneX"},
							},
						},
					}...),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							HostConnectivity: &array.HostConnectivity{
								Local: corev1.NodeSelector{
									NodeSelectorTerms: []corev1.NodeSelectorTerm{
										{
											MatchExpressions: []corev1.NodeSelectorRequirement{
												{
													Key:      "topology.kubernetes.io/zone",
													Operator: corev1.NodeSelectorOpIn,
													Values:   []string{"nomatch"},
												},
											},
										},
									},
								},
							},
							IP:     "10.198.0.1",
							Client: clientMock,
						},
					}
				}
			},
			want:    []string{""},
			wantErr: true,
		},
		{
			name: "Host Registration Failure - For New HostConnectivity Secret - Label duplicated match",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override k8sclient
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{
						&corev1.Node{
							ObjectMeta: metav1.ObjectMeta{
								Name:   "node1",
								Labels: map[string]string{"topology.kubernetes.io/zone": "zone1"},
							},
						},
					}...),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							HostConnectivity: &array.HostConnectivity{
								Metro: array.MetroConnectivityOptions{
									ColocatedLocal: corev1.NodeSelector{
										NodeSelectorTerms: []corev1.NodeSelectorTerm{
											{
												MatchExpressions: []corev1.NodeSelectorRequirement{
													{
														Key:      "topology.kubernetes.io/zone",
														Operator: corev1.NodeSelectorOpIn,
														Values:   []string{"zone1"},
													},
												},
											},
										},
									},
									ColocatedBoth: corev1.NodeSelector{
										NodeSelectorTerms: []corev1.NodeSelectorTerm{
											{
												MatchExpressions: []corev1.NodeSelectorRequirement{
													{
														Key:      "topology.kubernetes.io/zone",
														Operator: corev1.NodeSelectorOpIn,
														Values:   []string{"zone1"},
													},
												},
											},
										},
									},
								},
							},
							IP:     "10.198.0.1",
							Client: clientMock,
						},
					}
				}
			},
			want:    []string{""},
			wantErr: true,
		},
		{
			name: "Host Registration Failure - For New HostConnectivity Secret - Metrotopology set",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override k8sclient
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{
						&corev1.Node{
							ObjectMeta: metav1.ObjectMeta{
								Name:   "node1",
								Labels: map[string]string{"topology.kubernetes.io/zone": "zoneX"},
							},
						},
					}...),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							HostConnectivity: &array.HostConnectivity{
								Local: corev1.NodeSelector{
									NodeSelectorTerms: []corev1.NodeSelectorTerm{
										{
											MatchExpressions: []corev1.NodeSelectorRequirement{
												{
													Key:      "topology.kubernetes.io/zone",
													Operator: corev1.NodeSelectorOpIn,
													Values:   []string{"nomatch"},
												},
											},
										},
									},
								},
							},
							IP:     "10.198.0.1",
							Client: clientMock,
						},
					}
				}
			},
			want:    []string{""},
			wantErr: true,
		},
		{
			name: "Failed to get node labels",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override the k8s client
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset(),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}
			},
			want:    []string{},
			wantErr: true,
		},
		{
			name: "Host Registration Failure: Both array more than one labels",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}
			},
			want:    []string{},
			wantErr: true,
		},
		{
			name: "Host Registration Failure: One array has more than one labels",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override the k8s client
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{
						&corev1.Node{
							ObjectMeta: metav1.ObjectMeta{
								Name:   "node1",
								Labels: map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							},
						},
					}...),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}
			},
			want:    []string{},
			wantErr: true,
		},
		{
			name: "Failed: To get remote systems when both Array Label matches with Node Labels",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override the k8s client
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{
						&corev1.Node{
							ObjectMeta: metav1.ObjectMeta{
								Name:   "node1",
								Labels: map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
							},
						},
					}...),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}

				getAllRemoteSystemsFunc = func(_ *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					return nil, fmt.Errorf("failed to get remote systems")
				}
			},
			want:    []string{},
			wantErr: true,
		},
		{
			name: "Failed: To get remote systems when one Array Label matches with Node Labels",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}

				getAllRemoteSystemsFunc = func(_ *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					return nil, fmt.Errorf("failed to get remote systems")
				}
			},
			want:    []string{},
			wantErr: true,
		},
		{
			name: "Host Registration Failure - Array belongs to different zones",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override the k8s client
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{
						&corev1.Node{
							ObjectMeta: metav1.ObjectMeta{
								Name:   "node1",
								Labels: map[string]string{"topology.kubernetes.io/zone1": "zone1", "topology.kubernetes.io/zone2": "zone2"},
							},
						},
					}...),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}
					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}
			},
			want:    []string{},
			wantErr: true,
		},
		{
			name: "Successful Host Registration with Co-Local and Co-remote",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				// Override the k8s client
				k8sutils.Kubeclient = &k8sutils.K8sClient{
					Clientset: fake.NewClientset([]runtime.Object{
						&corev1.Node{
							ObjectMeta: metav1.ObjectMeta{
								Name:   "node1",
								Labels: map[string]string{"topology.kubernetes.io/zone2": "zone2"},
							},
						},
					}...),
				}
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone2": "zone2"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}
					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}
			},
			want:    []string{"Array1", "Array2"},
			wantErr: false,
		},
		{
			name: "Host Registration Failure - Host Already registerd",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}

				getAllRemoteSystemsFunc = func(_ *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					return nil, fmt.Errorf("failed to get remote systems")
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return true
				}
			},
			want:    []string{"Array1", "Array2"},
			wantErr: false,
		},
		{
			name: "Host Registration Failure - Host Already registerd with hostconnectivity",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							HostConnectivity: &array.HostConnectivity{
								Local: corev1.NodeSelector{
									NodeSelectorTerms: []corev1.NodeSelectorTerm{
										{
											MatchExpressions: []corev1.NodeSelectorRequirement{
												{
													Key:      "topology.kubernetes.io/zone",
													Operator: corev1.NodeSelectorOpIn,
													Values:   []string{"zone1"},
												},
											},
										},
									},
								},
							},
							IP:     "10.198.0.1",
							Client: clientMock,
						},
					}
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return true
				}
			},
			want:    []string{"Array1"},
			wantErr: false,
		},
		{
			name: "Host Registration Failure - Create Host API fail",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}
					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				clientMock = new(gopowerstoremock.Client)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{}, fmt.Errorf("failed to create host"))
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			},
			want:    []string{},
			wantErr: true,
		},
		{
			name: "Host Registration Failure with Local only",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							Client:        clientMock,
						},
					}
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				clientMock = new(gopowerstoremock.Client)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{}, fmt.Errorf("failed to create host"))
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())
			},
			want:    []string{},
			wantErr: true,
		},
		{
			name: "Host Registration Failure - getIsRemoteToOtherArray",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					log.Info("InsideGetArray")

					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}

					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				clientMock = new(gopowerstoremock.Client)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{ID: validHostID}, nil)
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())

				getIsRemoteToOtherArray = func(_ *Service, _ context.Context, _, _ *array.PowerStoreArray) bool {
					return false
				}
			},
			want:    []string{"Array1", "Array2"},
			wantErr: false,
		},
		{
			name: "Host Registration Failure - Register Host fail",
			s: &MockService{
				Service: &Service{
					opts: Opts{KubeNodeName: "node1"},
				},
			},
			args: args{
				ctx:        context.TODO(),
				initiators: []string{"initiator1", "initiator2"},
			},
			setup: func() {
				getArrayfn = func(_ *Service) map[string]*array.PowerStoreArray {
					return map[string]*array.PowerStoreArray{
						"Array1": {
							Endpoint:      "https://10.198.0.1/api/rest",
							GlobalID:      "Array1",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone2"},
							IP:            "10.198.0.1",
							Client:        clientMock,
						},
						"Array2": {
							Endpoint:      "https://10.198.0.2/api/rest",
							GlobalID:      "Array2",
							Username:      "admin",
							Password:      "Pass",
							Insecure:      true,
							BlockProtocol: "auto",
							MetroTopology: "Uniform",
							Labels:        map[string]string{"topology.kubernetes.io/zone1": "zone1"},
							IP:            "10.198.0.2",
							Client:        clientMock,
						},
					}
				}

				getAllRemoteSystemsFunc = func(arr *array.PowerStoreArray, _ context.Context) ([]gopowerstore.RemoteSystem, error) {
					if arr.GlobalID == "Array2" {
						return []gopowerstore.RemoteSystem{
							{
								ID:                  "arrayid1",
								Name:                "Pstore1",
								Description:         "",
								SerialNumber:        "Array1",
								ManagementAddress:   "10.198.0.1",
								DataConnectionState: "OK",
								Capabilities:        []string{"Synchronous_Block_Replication"},
							},
						}, nil
					}
					return []gopowerstore.RemoteSystem{
						{
							ID:                  "arrayid2",
							Name:                "Pstore2",
							Description:         "",
							SerialNumber:        "Array2",
							ManagementAddress:   "10.198.0.2",
							DataConnectionState: "OK",
							Capabilities:        []string{"Synchronous_Block_Replication"},
						},
					}, nil
				}

				getIsHostAlreadyRegistered = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ []string) bool {
					return false
				}

				clientMock = new(gopowerstoremock.Client)
				clientMock.On("SetCustomHTTPHeaders", mock.Anything).Return(nil)
				clientMock.On("CreateHost", mock.Anything, mock.Anything).
					Return(gopowerstore.CreateResponse{}, fmt.Errorf("failed to create host"))
				clientMock.On("GetSoftwareMajorMinorVersion", context.Background()).Return(float32(3.0), nil)
				clientMock.On("GetCustomHTTPHeaders").Return(api.NewSafeHeader().GetHeader())

				registerHostFunc = func(_ *Service, _ context.Context, _ gopowerstore.Client, _ string, _ []string, _ gopowerstore.HostConnectivityEnum) error {
					return fmt.Errorf("failed to register Host")
				}
			},
			want:    []string{},
			wantErr: true,
		},
		// Add more test cases as needed
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			beforeEach()
			defer afterEach()
			tt.setup()
			got, err := tt.s.createHost(tt.args.ctx, tt.args.initiators)

			if (err != nil) != tt.wantErr {
				t.Errorf("Service.createHost() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if len(tt.want) == 0 && got == "" {
				// Special case: want is empty and got is empty
				return
			}

			found := false
			for _, expected := range tt.want {
				log.Infof("got %v expected %v", got, expected)
				if got == expected {
					found = true
					break
				}
			}

			if !found {
				t.Errorf("Service.createHost() = %v, want one of %v", got, tt.want)
			}
		})
	}
}

func TestCheckIQNS(t *testing.T) {
	tests := []struct {
		name       string
		IQNs       []string
		host       gopowerstore.Host
		wantAdd    []string
		wantDelete []string
	}{
		{
			name: "IQNs to add and delete",
			IQNs: []string{"iqn1", "iqn2", "iqn3"},
			host: gopowerstore.Host{
				Initiators: []gopowerstore.InitiatorInstance{
					{PortName: "iqn2"},
					{PortName: "iqn4"},
				},
			},
			wantAdd:    []string{"iqn1", "iqn3"},
			wantDelete: []string{"iqn4"},
		},
		{
			name: "No IQNs to add or delete",
			IQNs: []string{"iqn1", "iqn2"},
			host: gopowerstore.Host{
				Initiators: []gopowerstore.InitiatorInstance{
					{PortName: "iqn1"},
					{PortName: "iqn2"},
				},
			},
			wantAdd:    []string{},
			wantDelete: []string{},
		},
		{
			name: "All IQNs to add",
			IQNs: []string{"iqn1", "iqn2"},
			host: gopowerstore.Host{
				Initiators: []gopowerstore.InitiatorInstance{},
			},
			wantAdd:    []string{"iqn1", "iqn2"},
			wantDelete: []string{},
		},
		{
			name: "All IQNs to delete",
			IQNs: []string{},
			host: gopowerstore.Host{
				Initiators: []gopowerstore.InitiatorInstance{
					{PortName: "iqn1"},
					{PortName: "iqn2"},
				},
			},
			wantAdd:    []string{},
			wantDelete: []string{"iqn1", "iqn2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log.Infof("Test: %s", tt.name)
			gotAdd, gotDelete := checkIQNS(tt.IQNs, tt.host)

			if !elementsMatch(gotAdd, tt.wantAdd) {
				t.Errorf("checkIQNS() = gotAdd %v, wantAdd %v", gotAdd, tt.wantAdd)
			}

			if !elementsMatch(gotDelete, tt.wantDelete) {
				t.Errorf("checkIQNS() = gotDelete %v, wantDelete %v", gotDelete, tt.wantDelete)
			}

			if elementsMatch(gotAdd, tt.wantAdd) && elementsMatch(gotDelete, tt.wantDelete) {
				log.Info("Success")
			}
		})
	}
}

func elementsMatch(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := make(map[string]int)
	for _, v := range a {
		m[v]++
	}
	for _, v := range b {
		if m[v] == 0 {
			return false
		}
		m[v]--
	}
	return true
}

func TestExtractPort(t *testing.T) {
	tests := []struct {
		name        string
		url         string
		expected    string
		expectError bool
	}{
		{
			name:        "Valid URL with port",
			url:         "http://localhost:8080",
			expected:    "8080",
			expectError: false,
		},
		{
			name:        "Valid URL without port",
			url:         "http://localhost",
			expected:    "",
			expectError: true,
		},
		{
			name:        "Invalid URL format",
			url:         "://bad-url",
			expected:    "",
			expectError: true,
		},
		{
			name:        "HTTPS URL with port",
			url:         "https://example.com:443",
			expected:    "443",
			expectError: false,
		},
		{
			name:        "URL with path and port",
			url:         "http://example.com:9000/path",
			expected:    "9000",
			expectError: false,
		},
		{
			name:        "Empty string input",
			url:         "",
			expected:    "",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, err := ExtractPort(tt.url)

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error, got none. Port: %s", port)
				}
			} else {
				if err != nil {
					t.Errorf("Unexpected error: %v", err)
				}
				if port != tt.expected {
					t.Errorf("Expected port: %s, got: %s", tt.expected, port)
				}
			}
		})
	}
}

func TestService_updateHost(t *testing.T) {
	tests := []struct {
		name string // description of this test case
		// Named input parameters for target function.
		initiators   []string
		client       gopowerstore.Client
		host         gopowerstore.Host
		arrayID      string
		connectivity *gopowerstore.HostConnectivityEnum
		wantErr      bool
	}{
		{
			name:         "Update host",
			initiators:   []string{},
			client:       nil,
			host:         gopowerstore.Host{},
			arrayID:      "f16c:f7ec:cfa2:e1c5:9a3c:cb08:801f:36b8",
			connectivity: nil,
			wantErr:      false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// TODO: construct the receiver type.
			var s Service
			gotErr := s.updateHost(context.Background(), tt.initiators, tt.client, tt.host, tt.arrayID, tt.connectivity)
			if gotErr != nil {
				if !tt.wantErr {
					t.Errorf("updateHost() failed: %v", gotErr)
				}
				return
			}
			if tt.wantErr {
				t.Fatal("updateHost() succeeded unexpectedly")
			}
		})
	}
}

func TestMetroMatchNodeSelectorTerms(t *testing.T) {
	tests := []struct {
		name       string
		terms      []corev1.NodeSelectorTerm
		nodeLabels map[string]string
		wantMatch  bool
		wantLabels map[string]string
	}{
		{
			name: "Match with NodeSelectorOpIn",
			terms: []corev1.NodeSelectorTerm{
				{
					MatchExpressions: []corev1.NodeSelectorRequirement{
						{
							Key:      "zone",
							Operator: corev1.NodeSelectorOpIn,
							Values:   []string{"us-east-1a", "us-east-1b"},
						},
					},
				},
			},
			nodeLabels: map[string]string{"zone": "us-east-1a"},
			wantMatch:  true,
			wantLabels: map[string]string{"zone": "us-east-1a"},
		},
		{
			name: "Mismatch with NodeSelectorOpIn",
			terms: []corev1.NodeSelectorTerm{
				{
					MatchExpressions: []corev1.NodeSelectorRequirement{
						{
							Key:      "zone",
							Operator: corev1.NodeSelectorOpIn,
							Values:   []string{"us-west-1a"},
						},
					},
				},
			},
			nodeLabels: map[string]string{"zone": "us-east-1a"},
			wantMatch:  false,
			wantLabels: nil,
		},
		{
			name: "Match with NodeSelectorOpExists",
			terms: []corev1.NodeSelectorTerm{
				{
					MatchExpressions: []corev1.NodeSelectorRequirement{
						{
							Key:      "diskType",
							Operator: corev1.NodeSelectorOpExists,
						},
					},
				},
			},
			nodeLabels: map[string]string{"diskType": "ssd"},
			wantMatch:  true,
			wantLabels: map[string]string{"diskType": "ssd"},
		},
		{
			name: "Mismatch with NodeSelectorOpDoesNotExist",
			terms: []corev1.NodeSelectorTerm{
				{
					MatchExpressions: []corev1.NodeSelectorRequirement{
						{
							Key:      "gpu",
							Operator: corev1.NodeSelectorOpDoesNotExist,
						},
					},
				},
			},
			nodeLabels: map[string]string{"gpu": "nvidia"},
			wantMatch:  false,
			wantLabels: nil,
		},
		{
			name: "Match with NodeSelectorOpNotIn",
			terms: []corev1.NodeSelectorTerm{
				{
					MatchExpressions: []corev1.NodeSelectorRequirement{
						{
							Key:      "env",
							Operator: corev1.NodeSelectorOpNotIn,
							Values:   []string{"prod"},
						},
					},
				},
			},
			nodeLabels: map[string]string{"env": "dev"},
			wantMatch:  true,
			wantLabels: map[string]string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotMatch, gotLabels := metroMatchNodeSelectorTerms(tt.terms, tt.nodeLabels)
			assert.Equal(t, tt.wantMatch, gotMatch)
			assert.Equal(t, tt.wantLabels, gotLabels)
		})
	}
}

func TestService_setupHost(t *testing.T) {
	tests := []struct {
		name string
		// Named input parameters for target function.
		initiators []string
		client     gopowerstore.Client
		arrayIP    string
		arrayID    string
		wantErr    bool
	}{
		{
			name:       "Setup host",
			initiators: []string{},
			client:     nil,
			arrayIP:    "f16c:f7ec:cfa2:e1c5:9a3c:cb08:801f:36b8",
			arrayID:    "f16c:f7ec:cfa2:e1c5:9a3c:cb08:801f:36b8",
			wantErr:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s Service
			gotErr := s.setupHost(tt.initiators, tt.client, tt.arrayIP, tt.arrayID)
			if gotErr != nil {
				if !tt.wantErr {
					t.Errorf("setupHost() failed: %v", gotErr)
				}
				return
			}
			if tt.wantErr {
				t.Fatal("setupHost() succeeded unexpectedly")
			}
		})
	}
}

func TestService_setupHostWithRetry(t *testing.T) {
	// Test that setupHost succeeds when host already exists on the array with matching nodeID
	mockClient := new(gopowerstoremock.Client)

	iqn := "iqn.1994-05.com.redhat:test"
	hostID := "host-123"
	// nodeID matches host Name/ID so modifyHostName is not triggered
	mockClient.On("GetHosts", mock.Anything).Return([]gopowerstore.Host{
		{
			ID:   hostID,
			Name: "test-node",
			Initiators: []gopowerstore.InitiatorInstance{
				{
					PortName: iqn,
					PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
				},
			},
		},
	}, nil)

	var s Service
	s.opts = Opts{}
	s.nodeID = hostID // matches existingHost.ID so modifyHostName is skipped
	s.useNVME = map[string]bool{}

	err := s.setupHost([]string{iqn}, mockClient, "10.0.0.1", "array-1")
	if err != nil {
		t.Errorf("setupHost() failed: %v", err)
	}

	mockClient.AssertExpectations(t)
}

func TestService_setupHostConnectionRefused(t *testing.T) {
	// Test that setupHost returns error after exhausting retries
	mockClient := new(gopowerstoremock.Client)

	// Fail all retries with error
	mockClient.On("GetHosts", mock.Anything).Return([]gopowerstore.Host{}, fmt.Errorf("internal server error"))

	var s Service
	s.opts = Opts{}
	s.nodeID = "test-node"
	s.useNVME = map[string]bool{}

	err := s.setupHost([]string{"iqn.test"}, mockClient, "10.0.0.1", "array-1")
	if err == nil {
		t.Error("setupHost() should have failed after retries but succeeded")
	}

	mockClient.AssertExpectations(t)
}

func TestService_setupHostRetryOnFailure(t *testing.T) {
	// Test that setupHost retries when GetHosts fails, then succeeds
	mockClient := new(gopowerstoremock.Client)

	iqn := "iqn.1994-05.com.redhat:test"
	hostID := "host-123"

	// First call fails with error
	mockClient.On("GetHosts", mock.Anything).Return([]gopowerstore.Host{}, fmt.Errorf("dial tcp 127.0.0.1:9400: connect: connection refused")).Once()
	// Second call succeeds
	mockClient.On("GetHosts", mock.Anything).Return([]gopowerstore.Host{
		{
			ID:   hostID,
			Name: "test-node",
			Initiators: []gopowerstore.InitiatorInstance{
				{
					PortName: iqn,
					PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
				},
			},
		},
	}, nil)

	var s Service
	s.opts = Opts{}
	s.nodeID = hostID // matches existingHost.ID so modifyHostName is skipped
	s.useNVME = map[string]bool{}

	err := s.setupHost([]string{iqn}, mockClient, "10.0.0.1", "array-1")
	if err != nil {
		t.Errorf("setupHost() should have retried and succeeded but failed: %v", err)
	}

	mockClient.AssertExpectations(t)
}

func TestIsHostAlreadyRegistered(t *testing.T) {
	tests := []struct {
		name string
		// Named input parameters for target function.
		initiators []string
		client     gopowerstore.Client
		before     func(*gopowerstoremock.Client)
		wantResult bool
	}{
		{
			name:       "IsHostAlreadyRegistered - true",
			initiators: []string{"my-port"},
			client:     new(gopowerstoremock.Client),
			before: func(client *gopowerstoremock.Client) {
				client.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "my-port",
							PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
						}},
						Name: "host-name",
					}}, nil,
				)
			},
			wantResult: true,
		},
		{
			name:       "IsHostAlreadyRegistered - not found",
			initiators: []string{},
			client:     new(gopowerstoremock.Client),
			before: func(client *gopowerstoremock.Client) {
				client.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{{
						ID: "host-id",
						Initiators: []gopowerstore.InitiatorInstance{{
							PortName: "my-port",
							PortType: gopowerstore.InitiatorProtocolTypeEnumISCSI,
						}},
						Name: "host-name",
					}}, nil,
				)
			},
			wantResult: false,
		},
		{
			name:       "IsHostAlreadyRegistered - unable to get hosts",
			initiators: []string{},
			client:     new(gopowerstoremock.Client),
			before: func(client *gopowerstoremock.Client) {
				client.On("GetHosts", mock.Anything).Return(
					[]gopowerstore.Host{}, fmt.Errorf("unable to get hosts"),
				)
			},
			wantResult: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s Service
			if tt.before != nil {
				tt.before(tt.client.(*gopowerstoremock.Client))
			}
			gotResult := s.isHostAlreadyRegistered(context.Background(), tt.client, tt.initiators)
			if gotResult != tt.wantResult {
				t.Errorf("isHostAlreadyRegistered() = %v, want %v", gotResult, tt.wantResult)
			}
		})
	}
}

func TestRemoveRemnantMounts(t *testing.T) {
	t.Run("fails to get remnant target mounts", func(t *testing.T) {
		mockFs := new(mocks.FsInterface)
		mockFs.On("ReadFile", mock.Anything).Return(nil, fmt.Errorf("error"))

		_, err := removeRemnantMounts(context.Background(), "/var/lib/test", mockFs, log.Fields{})
		if err == nil {
			t.Errorf("expected an error, got nil")
		}
	})

	t.Run("no remnant target mounts", func(t *testing.T) {
		mockFs := new(mocks.FsInterface)
		mockFs.On("ReadFile", mock.Anything).Return([]byte("data"), nil)
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{
			{
				Path: "/var/lib/other",
			},
		}, nil)
		_, err := removeRemnantMounts(context.Background(), "/var/lib/test", mockFs, log.Fields{})
		if err == nil {
			t.Errorf("expected an error, got nil")
		}
	})
}

func TestGetRemnantTargetMountsMatchesSymlinkedKubeletPath(t *testing.T) {
	target := "/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/volume"
	remnantPath := "/noderoot/apps/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/volume"
	mockFs := new(mocks.FsInterface)
	mockFs.On("ReadFile", procMountsPath).Return([]byte("data"), nil).Twice()
	mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{
		{Device: "/dev/nvme1n1", Path: remnantPath},
	}, nil)

	mounts, found, err := getRemnantTargetMounts(context.Background(), target, mockFs)

	assert.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, []gofsutil.Info{{Device: "/dev/nvme1n1", Path: remnantPath}}, mounts)
	mockFs.AssertExpectations(t)
}

func TestIsEquivalentStagingMountPath(t *testing.T) {
	const kubeletTarget = "/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1"
	tests := []struct {
		name      string
		mountPath string
		target    string
		want      bool
	}{
		{"exact path", kubeletTarget, kubeletTarget, true},
		{"exact path with trailing slash", kubeletTarget + "/", kubeletTarget, true},
		{"chroot prefixed kubelet path", "/noderoot" + kubeletTarget, kubeletTarget, true},
		{"chroot prefixed relative path", "/noderoot/test/stage/vol1", "test/stage/vol1", true},
		{"chroot prefixed with double slash", "/noderoot//test/stage/vol1", "test/stage/vol1", true},
		{"symlinked kubelet root", "/noderoot/apps/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1", kubeletTarget, true},
		{"symlinked kubelet root without kubelet folder", "/noderoot/data/k8s-node/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1", kubeletTarget, true},
		{"custom kubelet dir prefixed by chroot", "/noderoot/var/data/k8s/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1", "/var/data/k8s/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1", true},
		{"kubelet folder repeated in host path", "/noderoot/kubelet/root/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1", kubeletTarget, true},
		{"block staging path symlinked", "/noderoot/apps/kubelet/plugins/kubernetes.io/csi/volumeDevices/staging/pv1/vol1", "/var/lib/kubelet/plugins/kubernetes.io/csi/volumeDevices/staging/pv1/vol1", true},
		{"volume id prefix of another volume", "/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol10", kubeletTarget, false},
		{"chroot prefixed volume id prefix", "/noderoot/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol10", kubeletTarget, false},
		{"partial folder name before target", "/noderoot/xtest/stage/vol1", "test/stage/vol1", false},
		{"different staging hash", "/noderoot/apps/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/other/globalmount/vol1", kubeletTarget, false},
		{"different driver", "/noderoot/apps/kubelet/plugins/kubernetes.io/csi/other.dellemc.com/hash/globalmount/vol1", kubeletTarget, false},
		{"nested mount is not equivalent", kubeletTarget + "/sub", kubeletTarget, false},
		{"unrelated path", "/var/lib/other", "/var/lib/test", false},
		{"root target", "/var/lib/test", "/", false},
		{"empty target", "/var/lib/test", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isEquivalentStagingMountPath(tt.mountPath, tt.target))
		})
	}
}

func TestIsRemnantTargetMount(t *testing.T) {
	const target = "/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1"
	tests := []struct {
		name      string
		mountPath string
		want      bool
	}{
		{"staging path", target, true},
		{"nested under staging path", target + "/sub/dir", true},
		{"nested under symlinked chroot view", "/noderoot/apps/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1/sub", true},
		{"parent of staging path", "/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount", false},
		{"sibling volume", "/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol10/sub", false},
		{"root", "/", false},
		{"relative path", "other/path", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isRemnantTargetMount(tt.mountPath, target))
		})
	}
}

func TestRemnantDeviceName(t *testing.T) {
	tests := []struct {
		name  string
		mount gofsutil.Info
		want  string
	}{
		{"filesystem mount", gofsutil.Info{Device: "/dev/nvme1n1", Source: "/dev/nvme1n1"}, "nvme1n1"},
		{"multipath filesystem mount", gofsutil.Info{Device: "/dev/mapper/mpatha", Source: "/dev/mapper/mpatha"}, "mpatha"},
		{"devtmpfs bind mount", gofsutil.Info{Device: "devtmpfs", Source: "/dev/sdb"}, "sdb"},
		{"udev bind mount", gofsutil.Info{Device: "udev", Source: "/dev/sdc"}, "sdc"},
		{"deleted device bind mount", gofsutil.Info{Device: "devtmpfs", Source: "/dev/nvme1n1/deleted"}, "nvme1n1"},
		{"unresolved devtmpfs source", gofsutil.Info{Device: "devtmpfs", Source: "devtmpfs"}, ""},
		{"empty device", gofsutil.Info{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, remnantDeviceName(tt.mount))
		})
	}
}

func TestGetRemnantTargetMounts(t *testing.T) {
	const target = "/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1"

	t.Run("matches chroot prefixed kubelet path", func(t *testing.T) {
		remnant := gofsutil.Info{Device: "devtmpfs", Source: "/dev/sdb", Path: "/noderoot" + target}
		mockFs := new(mocks.FsInterface)
		mockFs.On("ReadFile", procMountsPath).Return([]byte("data"), nil).Twice()
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{
			remnant,
			{Device: "/dev/sdc", Path: "/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol10"},
		}, nil).Once()

		mounts, found, err := getRemnantTargetMounts(context.Background(), target, mockFs)

		assert.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, []gofsutil.Info{remnant}, mounts)
		mockFs.AssertExpectations(t)
	})

	t.Run("orders nested mounts before their parents", func(t *testing.T) {
		parent := gofsutil.Info{Device: "/dev/sdb", Path: "/noderoot/apps/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1"}
		nested := gofsutil.Info{Device: "/dev/sdc", Path: target + "/sub/dir"}
		staging := gofsutil.Info{Device: "/dev/sdb", Path: target}
		mockFs := new(mocks.FsInterface)
		mockFs.On("ReadFile", procMountsPath).Return([]byte("data"), nil).Twice()
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{staging, parent, nested}, nil).Once()

		mounts, found, err := getRemnantTargetMounts(context.Background(), target, mockFs)

		assert.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, []gofsutil.Info{nested, staging, parent}, mounts)
		mockFs.AssertExpectations(t)
	})

	t.Run("no match", func(t *testing.T) {
		mockFs := new(mocks.FsInterface)
		mockFs.On("ReadFile", procMountsPath).Return([]byte("data"), nil).Twice()
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{
			{Device: "/dev/sdc", Path: "/noderoot/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/other/globalmount/vol1"},
		}, nil).Once()

		mounts, found, err := getRemnantTargetMounts(context.Background(), target, mockFs)

		assert.NoError(t, err)
		assert.False(t, found)
		assert.Empty(t, mounts)
		mockFs.AssertExpectations(t)
	})
}

func TestRemoveRemnantMountsPropagatedViews(t *testing.T) {
	const stagingPath = "/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1"
	chrootView := gofsutil.Info{Device: "devtmpfs", Source: "/dev/nvme1n1", Path: "/noderoot/apps/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1"}
	stagingView := gofsutil.Info{Device: "devtmpfs", Source: "/dev/nvme1n1", Path: stagingPath}
	unmountErr := errors.New("unmount failed: invalid argument")

	t.Run("skips a view removed by propagation", func(t *testing.T) {
		mockFs := new(mocks.FsInterface)
		utilMock := new(mocks.UtilInterface)
		mockFs.On("GetUtil").Return(utilMock)
		mockFs.On("ReadFile", procMountsPath).Return([]byte("data"), nil).Times(4)
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{stagingView, chrootView}, nil).Once()
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil).Once()
		utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil).Once()
		utilMock.On("Unmount", mock.Anything, chrootView.Path).Return(unmountErr).Once()
		mockFs.On("Remove", stagingPath).Return(nil).Once()

		device, err := removeRemnantMounts(context.Background(), stagingPath, mockFs, log.Fields{})

		assert.NoError(t, err)
		assert.Equal(t, "nvme1n1", device)
		mockFs.AssertExpectations(t)
		utilMock.AssertExpectations(t)
	})

	t.Run("fails when a view is still mounted", func(t *testing.T) {
		mockFs := new(mocks.FsInterface)
		utilMock := new(mocks.UtilInterface)
		mockFs.On("GetUtil").Return(utilMock)
		mockFs.On("ReadFile", procMountsPath).Return([]byte("data"), nil).Times(4)
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{stagingView, chrootView}, nil).Twice()
		utilMock.On("Unmount", mock.Anything, stagingPath).Return(unmountErr).Once()

		_, err := removeRemnantMounts(context.Background(), stagingPath, mockFs, log.Fields{})

		assert.ErrorContains(t, err, "could not unmount path "+stagingPath)
		mockFs.AssertExpectations(t)
		utilMock.AssertExpectations(t)
	})

	t.Run("returns no device when only nested mounts remain", func(t *testing.T) {
		nested := gofsutil.Info{Device: "/dev/sdc", Path: stagingPath + "/sub"}
		mockFs := new(mocks.FsInterface)
		utilMock := new(mocks.UtilInterface)
		mockFs.On("GetUtil").Return(utilMock)
		mockFs.On("ReadFile", procMountsPath).Return([]byte("data"), nil).Twice()
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{nested}, nil).Once()
		utilMock.On("Unmount", mock.Anything, nested.Path).Return(nil).Once()
		mockFs.On("Remove", stagingPath).Return(nil).Once()

		device, err := removeRemnantMounts(context.Background(), stagingPath, mockFs, log.Fields{})

		assert.NoError(t, err)
		assert.Empty(t, device)
		mockFs.AssertExpectations(t)
		utilMock.AssertExpectations(t)
	})
}

func TestUnstageVolumeRemnantMounts(t *testing.T) {
	busyErr := errors.New("device or resource busy")

	t.Run("unmounts chroot prefixed remnant after active mount", func(t *testing.T) {
		const stagingPath = "test/stage/vol1"
		remnantPath := "/noderoot/" + stagingPath
		mountInfo := []gofsutil.Info{{Device: "/dev/sdb", Path: stagingPath}, {Device: "/dev/sdb", Path: remnantPath}}
		mockFs := new(mocks.FsInterface)
		utilMock := new(mocks.UtilInterface)
		mockFs.On("GetUtil").Return(utilMock)
		mockFs.On("ReadFile", procMountsPath).Return([]byte("data"), nil).Times(4)
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return(mountInfo, nil).Twice()
		utilMock.On("Unmount", mock.Anything, stagingPath).Return(nil).Twice()
		mockFs.On("Remove", stagingPath).Return(busyErr).Once()
		mockFs.On("IsDeviceOrResourceBusy", busyErr).Return(true).Once()
		utilMock.On("Unmount", mock.Anything, remnantPath).Return(nil).Once()
		mockFs.On("Remove", stagingPath).Return(nil).Once()

		device, err := unstageVolume(context.Background(), stagingPath, "vol1", log.Fields{}, mockFs)

		assert.NoError(t, err)
		assert.Equal(t, "sdb", device)
		mockFs.AssertExpectations(t)
		utilMock.AssertExpectations(t)
	})

	t.Run("repeated unstage cleans symlinked remnant then is idempotent", func(t *testing.T) {
		const stagingPath = "/var/lib/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1"
		remnant := gofsutil.Info{
			Device: "devtmpfs",
			Source: "/dev/nvme1n1/deleted",
			Path:   "/noderoot/apps/kubelet/plugins/kubernetes.io/csi/csi-powerstore.dellemc.com/hash/globalmount/vol1",
		}
		notExistErr := errors.New("no such file or directory")
		mockFs := new(mocks.FsInterface)
		utilMock := new(mocks.UtilInterface)
		mockFs.On("GetUtil").Return(utilMock)
		mockFs.On("ReadFile", procMountsPath).Return([]byte("data"), nil).Times(6)

		// Retry after the first attempt: no active mount, only the remnant view.
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{remnant}, nil).Twice()
		mockFs.On("Remove", stagingPath).Return(busyErr).Once()
		mockFs.On("IsDeviceOrResourceBusy", busyErr).Return(true).Once()
		utilMock.On("Unmount", mock.Anything, remnant.Path).Return(nil).Once()
		mockFs.On("Remove", stagingPath).Return(nil).Once()

		device, err := unstageVolume(context.Background(), stagingPath, "vol1", log.Fields{}, mockFs)

		assert.NoError(t, err)
		assert.Equal(t, "nvme1n1", device)

		// Kubelet retries again after cleanup succeeded.
		mockFs.On("ParseProcMounts", mock.Anything, mock.Anything).Return([]gofsutil.Info{}, nil).Once()
		mockFs.On("Remove", stagingPath).Return(notExistErr).Once()
		mockFs.On("IsDeviceOrResourceBusy", notExistErr).Return(false).Once()
		mockFs.On("IsNotExist", notExistErr).Return(true).Once()

		device, err = unstageVolume(context.Background(), stagingPath, "vol1", log.Fields{}, mockFs)

		assert.NoError(t, err)
		assert.Empty(t, device)
		mockFs.AssertExpectations(t)
		utilMock.AssertExpectations(t)
	})
}

func TestCountActiveSessionsInitiators(t *testing.T) {
	tests := []struct {
		name      string
		host      gopowerstore.Host
		wantCount int
	}{
		{
			name: "single initiator with one ActiveSessions",
			host: gopowerstore.Host{
				Initiators: []gopowerstore.InitiatorInstance{
					{ActiveSessions: []gopowerstore.ActiveSessionInstance{{ApplianceID: "s1"}}},
					{ActiveSessions: nil},
					{ActiveSessions: []gopowerstore.ActiveSessionInstance{}},
				},
			},
			wantCount: 1,
		},
		{
			name: "single initiator with two ActiveSessions",
			host: gopowerstore.Host{
				Initiators: []gopowerstore.InitiatorInstance{
					{ActiveSessions: []gopowerstore.ActiveSessionInstance{{ApplianceID: "s1"}}},
					{ActiveSessions: nil},
					{ActiveSessions: []gopowerstore.ActiveSessionInstance{{ApplianceID: "s2"}}},
				},
			},
			wantCount: 2,
		},
		{
			name: "single initiator with no ActiveSessions",
			host: gopowerstore.Host{
				Initiators: []gopowerstore.InitiatorInstance{
					{ActiveSessions: nil},
					{ActiveSessions: nil},
					{ActiveSessions: []gopowerstore.ActiveSessionInstance{}},
				},
			},
			wantCount: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			numOfInitiatorsWithActiveSession := countActiveSessionsInitiators(tc.host)
			if numOfInitiatorsWithActiveSession != tc.wantCount {
				t.Errorf("countActiveSessionsInitiators() = %d, want %d", numOfInitiatorsWithActiveSession, tc.wantCount)
			}
		})
	}
}

func TestContains(t *testing.T) {
	tests := []struct {
		name     string
		list     []string
		item     string
		expected bool
	}{
		{
			name:     "item exists",
			list:     []string{"a", "b", "c"},
			item:     "b",
			expected: true,
		},
		{
			name:     "item does not exist",
			list:     []string{"a", "b", "c"},
			item:     "d",
			expected: false,
		},
		{
			name:     "empty list",
			list:     []string{},
			item:     "a",
			expected: false,
		},
		{
			name:     "empty item",
			list:     []string{"a", "b", ""},
			item:     "",
			expected: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := contains(tc.list, tc.item)
			if result != tc.expected {
				t.Errorf("contains() = %v, want %v", result, tc.expected)
			}
		})
	}
}

func TestFormatWWPN(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "16 character WWPN",
			input:    "58ccf09348a003a3",
			expected: "58:cc:f0:93:48:a0:03:a3",
		},
		{
			name:     "8 character WWPN",
			input:    "58ccf093",
			expected: "58:cc:f0:93",
		},
		{
			name:     "empty string",
			input:    "",
			expected: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := formatWWPN(tc.input)
			if err != nil {
				t.Errorf("formatWWPN() error = %v", err)
			}
			if result != tc.expected {
				t.Errorf("formatWWPN() = %v, want %v", result, tc.expected)
			}
		})
	}
}

func TestDeleteMapping(t *testing.T) {
	// Initialize fsMock if not already done
	if fsMock == nil {
		fsMock = new(mocks.FsInterface)
	}

	// Test successful deletion
	fsMock.On("Remove", mock.Anything).Return(nil)
	fsMock.On("IsNotExist", mock.Anything).Return(false)
	err := deleteMapping("vol-123", "/tmp", fsMock)
	if err != nil {
		t.Errorf("deleteMapping() error = %v", err)
	}

	// Test file doesn't exist (should return nil)
	fsMock.ExpectedCalls = nil
	fsMock.On("Remove", mock.Anything).Return(&os.PathError{Err: os.ErrNotExist})
	fsMock.On("IsNotExist", mock.Anything).Return(true)

	err = deleteMapping("vol-456", "/tmp", fsMock)
	if err != nil {
		t.Errorf("deleteMapping() with non-existent file should return nil, got %v", err)
	}
}

func TestGetMapping(t *testing.T) {
	// Initialize fsMock if not already done
	if fsMock == nil {
		fsMock = new(mocks.FsInterface)
	}

	// Test successful read
	fsMock.On("ReadFile", mock.Anything).Return([]byte("sda"), nil)
	device, err := getMapping("vol-123", "/tmp", fsMock)
	if err != nil {
		t.Errorf("getMapping() error = %v", err)
	}
	if device != "sda" {
		t.Errorf("getMapping() = %v, want sda", device)
	}

	// Test file read error
	fsMock.ExpectedCalls = nil
	fsMock.On("ReadFile", mock.Anything).Return([]byte{}, errors.New("read error"))
	_, err = getMapping("vol-456", "/tmp", fsMock)
	if err == nil {
		t.Errorf("getMapping() with read error should return error")
	}

	// Test empty data
	fsMock.ExpectedCalls = nil
	fsMock.On("ReadFile", mock.Anything).Return([]byte{}, nil)
	_, err = getMapping("vol-789", "/tmp", fsMock)
	if err == nil {
		t.Errorf("getMapping() with empty data should return error")
	}
}

func TestGetStagingPath(t *testing.T) {
	tests := []struct {
		name        string
		sp          string
		volID       string
		wantVolID   string
		wantStaging string
	}{
		{
			name:        "both empty",
			sp:          "",
			volID:       "",
			wantVolID:   "",
			wantStaging: "",
		},
		{
			name:        "sp empty",
			sp:          "",
			volID:       "vol-123",
			wantVolID:   "vol-123",
			wantStaging: "",
		},
		{
			name:        "volID empty",
			sp:          "/tmp",
			volID:       "",
			wantVolID:   "",
			wantStaging: "/tmp",
		},
		{
			name:        "both set",
			sp:          "/tmp",
			volID:       "vol-123",
			wantVolID:   "vol-123",
			wantStaging: "/tmp/vol-123",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			volID, stagingPath := getStagingPath(context.Background(), tc.sp, tc.volID)
			if volID != tc.wantVolID {
				t.Errorf("getStagingPath() volID = %v, want %v", volID, tc.wantVolID)
			}
			if stagingPath != tc.wantStaging {
				t.Errorf("getStagingPath() stagingPath = %v, want %v", stagingPath, tc.wantStaging)
			}
		})
	}
}

func TestFileExists(t *testing.T) {
	// Initialize fsMock if not already done
	if fsMock == nil {
		fsMock = new(mocks.FsInterface)
	}
	if nodeSvc == nil {
		nodeSvc = &Service{}
	}
	nodeSvc.Fs = fsMock

	// Test file exists
	fsMock.On("Stat", mock.Anything).Return(&mocks.FileInfo{}, nil)
	exists := nodeSvc.fileExists("/tmp/test")
	if !exists {
		t.Errorf("fileExists() = false, want true")
	}

	// Test file does not exist
	fsMock.ExpectedCalls = nil
	fsMock.On("Stat", mock.Anything).Return(nil, os.ErrNotExist)
	exists = nodeSvc.fileExists("/tmp/notexist")
	if exists {
		t.Errorf("fileExists() = true, want false for non-existent file")
	}

	// Test stat error (not IsNotExist)
	fsMock.ExpectedCalls = nil
	fsMock.On("Stat", mock.Anything).Return(nil, errors.New("stat error"))
	exists = nodeSvc.fileExists("/tmp/error")
	if exists {
		t.Errorf("fileExists() = true, want false for stat error")
	}
}

func TestBuildInitiatorsArrayModify(t *testing.T) {
	if nodeSvc == nil {
		nodeSvc = &Service{}
	}
	nodeSvc.opts = Opts{
		EnableCHAP:   true,
		CHAPUsername: "user",
		CHAPPassword: "pass",
	}
	nodeSvc.useFC = make(map[string]bool)
	arrayID := "array-1"

	// Test with CHAP enabled and FC not used
	nodeSvc.useFC[arrayID] = false
	initiators := []string{"iqn1", "iqn2"}
	result := nodeSvc.buildInitiatorsArrayModify(initiators, arrayID)
	if len(result) != 2 {
		t.Errorf("buildInitiatorsArrayModify() returned %d items, want 2", len(result))
	}
	if result[0].ChapSingleUsername == nil || *result[0].ChapSingleUsername != "user" {
		t.Errorf("buildInitiatorsArrayModify() CHAP username not set correctly")
	}

	// Test with FC used
	nodeSvc.useFC[arrayID] = true
	result = nodeSvc.buildInitiatorsArrayModify(initiators, arrayID)
	if len(result) != 2 {
		t.Errorf("buildInitiatorsArrayModify() returned %d items, want 2", len(result))
	}
	if result[0].ChapSingleUsername != nil {
		t.Errorf("buildInitiatorsArrayModify() CHAP username should be nil when FC is used")
	}

	// Test with CHAP disabled
	nodeSvc.useFC[arrayID] = false
	nodeSvc.opts.EnableCHAP = false
	result = nodeSvc.buildInitiatorsArrayModify(initiators, arrayID)
	if len(result) != 2 {
		t.Errorf("buildInitiatorsArrayModify() returned %d items, want 2", len(result))
	}
	if result[0].ChapSingleUsername != nil {
		t.Errorf("buildInitiatorsArrayModify() CHAP username should be nil when CHAP is disabled")
	}
}

func TestReadFCPortsFilterFile(t *testing.T) {
	if nodeSvc == nil {
		nodeSvc = &Service{}
	}
	if fsMock == nil {
		fsMock = new(mocks.FsInterface)
	}
	nodeSvc.Fs = fsMock

	// Test with empty file path
	nodeSvc.opts.FCPortsFilterFilePath = ""
	result, err := nodeSvc.readFCPortsFilterFile()
	if err != nil {
		t.Errorf("readFCPortsFilterFile() error = %v", err)
	}
	if result != nil {
		t.Errorf("readFCPortsFilterFile() result should be nil when file path is empty")
	}

	// Test with file not found
	nodeSvc.opts.FCPortsFilterFilePath = "/tmp/nonexistent"
	fsMock.On("ReadFile", mock.Anything).Return([]byte{}, os.ErrNotExist)
	fsMock.On("IsNotExist", mock.Anything).Return(true)
	result, err = nodeSvc.readFCPortsFilterFile()
	if err != nil {
		t.Errorf("readFCPortsFilterFile() error = %v", err)
	}
	if result != nil {
		t.Errorf("readFCPortsFilterFile() result should be nil when file not found")
	}

	// Test with read error
	fsMock.ExpectedCalls = nil
	fsMock.On("ReadFile", mock.Anything).Return([]byte{}, errors.New("read error"))
	_, err = nodeSvc.readFCPortsFilterFile()
	if err == nil {
		t.Errorf("readFCPortsFilterFile() should return error on read error")
	}

	// Test with empty data
	fsMock.ExpectedCalls = nil
	fsMock.On("ReadFile", mock.Anything).Return([]byte{}, nil)
	result, err = nodeSvc.readFCPortsFilterFile()
	if err != nil {
		t.Errorf("readFCPortsFilterFile() error = %v", err)
	}
	if result != nil {
		t.Errorf("readFCPortsFilterFile() result should be nil with empty data")
	}

	// Test with invalid format (no colons)
	fsMock.ExpectedCalls = nil
	fsMock.On("ReadFile", mock.Anything).Return([]byte("invalid"), nil)
	result, err = nodeSvc.readFCPortsFilterFile()
	if err != nil {
		t.Errorf("readFCPortsFilterFile() error = %v", err)
	}
	if result != nil {
		t.Errorf("readFCPortsFilterFile() result should be nil with invalid format")
	}

	// Test with valid data
	fsMock.ExpectedCalls = nil
	fsMock.On("ReadFile", mock.Anything).Return([]byte("wwpn1:wwpn2,wwpn3:wwpn4"), nil)
	result, err = nodeSvc.readFCPortsFilterFile()
	if err != nil {
		t.Errorf("readFCPortsFilterFile() error = %v", err)
	}
	if len(result) != 2 {
		t.Errorf("readFCPortsFilterFile() returned %d items, want 2", len(result))
	}
}

// TestCheckForDuplicateUUIDs tests the checkForDuplicateUUIDs function
func TestCheckForDuplicateUUIDs(_ *testing.T) {
	// Save original kubeclient
	originalClient := k8sutils.Kubeclient
	defer func() { k8sutils.Kubeclient = originalClient }()

	// Test case 1: Error getting UUIDs
	mockClient := &k8sutils.K8sClient{}
	k8sutils.Kubeclient = mockClient
	// Mock will return error since GetNVMeUUIDs will fail with nil client

	s := &Service{}
	s.checkForDuplicateUUIDs() // Should handle error gracefully

	// Test case 2 & 3: Just verify function doesn't panic
	// Full testing would require mocking the entire k8s client
	s.checkForDuplicateUUIDs()
}

// TestModifyHostInitiators tests the modifyHostInitiators function
func TestModifyHostInitiators(t *testing.T) {
	ctx := context.Background()

	// Test case 1: Delete initiators
	mockClient := new(gopowerstoremock.Client)
	mockClient.On("ModifyHost", mock.Anything, mock.Anything, "host123").Return(gopowerstore.CreateResponse{ID: "host123"}, nil)

	s := &Service{}
	err := s.modifyHostInitiators(ctx, "host123", mockClient, []string{}, []string{"iqn1", "iqn2"}, []string{}, "array1", nil)
	assert.NoError(t, err)

	// Test case 2: Delete initiators error
	mockClient2 := new(gopowerstoremock.Client)
	mockClient2.On("ModifyHost", mock.Anything, mock.Anything, "host123").Return(gopowerstore.CreateResponse{}, fmt.Errorf("delete error"))

	err = s.modifyHostInitiators(ctx, "host123", mockClient2, []string{}, []string{"iqn8"}, []string{}, "array1", nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to remove initiators")

	// Test case 3: Update connectivity
	mockClient3 := new(gopowerstoremock.Client)
	connectivity := gopowerstore.HostConnectivityEnum("LocalOnly")
	mockClient3.On("ModifyHost", mock.Anything, mock.Anything, "host123").Return(gopowerstore.CreateResponse{ID: "host123"}, nil)

	err = s.modifyHostInitiators(ctx, "host123", mockClient3, []string{}, []string{}, []string{}, "array1", &connectivity)
	assert.NoError(t, err)

	// Test case 4: Connectivity update error
	mockClient4 := new(gopowerstoremock.Client)
	mockClient4.On("ModifyHost", mock.Anything, mock.Anything, "host123").Return(gopowerstore.CreateResponse{}, fmt.Errorf("connectivity error"))

	err = s.modifyHostInitiators(ctx, "host123", mockClient4, []string{}, []string{}, []string{}, "array1", &connectivity)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to update host connectivity")
}

// TestNodeGetVolumeStats_NoGetHostPerCall verifies that host details are
// taken from the volume mapping response and GetHost is not called.
func TestNodeGetVolumeStats_NoGetHostPerCall(t *testing.T) {
	setVariables()

	clientMock.On("GetVolume", mock.Anything, validBaseVolumeID).
		Return(gopowerstore.Volume{ID: validBaseVolumeID, Size: controller.MaxVolumeSizeBytes / 200}, nil).Once()
	clientMock.On("GetHostVolumeMappingByVolumeID", mock.Anything, validBaseVolumeID).
		Return([]gopowerstore.HostVolumeMapping{
			{
				HostID: validHostID,
				Host: gopowerstore.Host{
					ID:   validHostID,
					Name: validNodeID,
				},
				LogicalUnitNumber: 1,
			},
			{
				HostID: validHostID,
				Host: gopowerstore.Host{
					ID:   validHostID,
					Name: validHostName,
				},
				LogicalUnitNumber: 2,
			},
		}, nil).Once()

	req := &csi.NodeGetVolumeStatsRequest{
		VolumeId:   validBlockVolumeHandle,
		VolumePath: validTargetPath,
	}

	_, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)
	assert.NoError(t, err)

	clientMock.AssertExpectations(t)
}

// TestNodeGetVolumeStats_NonAbsolutePath verifies that a non-absolute volume path is rejected.
func TestNodeGetVolumeStats_NonAbsolutePath(t *testing.T) {
	setVariables()

	req := &csi.NodeGetVolumeStatsRequest{
		VolumeId:   validBlockVolumeHandle,
		VolumePath: "not/absolute",
	}

	res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)
	assert.Nil(t, res)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no volume Path provided")
}

// TestNodeGetVolumeStats_NFSNodeIDNoIP verifies the error returned when the node ID has no IP.
func TestNodeGetVolumeStats_NFSNodeIDNoIP(t *testing.T) {
	setVariables()

	nodeSvc.nodeID = "noip"

	clientMock.On("GetFS", mock.Anything, validBaseVolumeID).
		Return(gopowerstore.FileSystem{ID: validBaseVolumeID}, nil).Once()
	clientMock.On("GetNFSExportByFileSystemID", mock.Anything, validBaseVolumeID).
		Return(gopowerstore.NFSExport{ID: "some-export-id"}, nil).Once()

	req := &csi.NodeGetVolumeStatsRequest{
		VolumeId:   validNfsVolumeID,
		VolumePath: validTargetPath,
	}

	res, err := nodeSvc.NodeGetVolumeStats(context.Background(), req)
	assert.Nil(t, res)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to find IP in nodeID")
}

func TestNodeInit_NfsAutoSelect(t *testing.T) {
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

// FR-3.1: Node ID colon encoding — IPv6 colons must be encoded as dashes so
// that the node ID can be used safely as a Kubernetes topology label value.
func TestEncodeIPForNodeID(t *testing.T) {
	t.Run("IPv6 address encodes colons as dashes", func(t *testing.T) {
		ip := net.ParseIP("2001:db8::1")
		result := encodeIPForNodeID(ip)
		assert.NotContains(t, result, ":", "IPv6 colons must be encoded as dashes in node ID")
		assert.Equal(t, "2001-db8--1", result)
	})

	t.Run("IPv6 all-zeros encodes correctly", func(t *testing.T) {
		ip := net.ParseIP("::1")
		result := encodeIPForNodeID(ip)
		assert.NotContains(t, result, ":", "loopback IPv6 colons must be encoded as dashes")
		assert.Equal(t, "--1", result)
	})

	t.Run("IPv4 address is unchanged", func(t *testing.T) {
		ip := net.ParseIP("10.0.0.1")
		result := encodeIPForNodeID(ip)
		assert.Equal(t, "10.0.0.1", result, "IPv4 node ID format must be unchanged")
	})
}

// ---------------------------------------------------------------------------
// ER-K8S-BR88942-001 FR-2 Scenario: NodeGetInfo zone topology (CG-1)
// ---------------------------------------------------------------------------

// buildZoneNodeSvc creates a minimal node Service for zone topology tests.
// localClient is the gopowerstore mock for array API calls; kubeClient is the K8s fake client.
func buildZoneNodeSvc(zoneKey string, localArrays map[string]*array.PowerStoreArray, kubeClient *k8sutils.K8sClient) *Service {
	// Use a local fs mock so we don't share state with the Ginkgo global fsMock.
	localFs := new(mocks.FsInterface)
	svc := &Service{
		Fs:          localFs,
		nodeID:      validNodeID,
		initialized: true,
		opts: Opts{
			KubeNodeName:    "node1",
			ZoneTopologyKey: zoneKey,
		},
	}
	svc.iscsiTargets = make(map[string][]string)
	svc.nvmeTargets = make(map[string][]string)
	svc.useFC = make(map[string]bool)
	svc.useNVME = make(map[string]bool)
	svc.SetArrays(localArrays)
	for _, a := range localArrays {
		svc.SetDefaultArray(a)
		break
	}
	k8sutils.Kubeclient = kubeClient
	return svc
}

// ER-K8S-BR88942-001 FR-2 NodeGetInfo Scenario (CG-1): when zone config is active and the node
// has the zone label, the zone segment is included in AccessibleTopology.
func TestNodeGetInfo_ZoneSegment_Included_CG1(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	// getBaseClient returns node "node1" with label topology.kubernetes.io/zone = "zone1".
	kubeClient := getBaseClient()

	// Use a fresh local mock for array API calls.
	localClient := new(gopowerstoremock.Client)
	// GetNASServers returns empty → NFS disabled → only zone segment in response.
	localClient.On("GetNASServers", mock.Anything).Return([]gopowerstore.NAS{}, nil).Once()

	// One array with Zone="zone1" — zone config is active.
	ps001 := &array.PowerStoreArray{
		GlobalID:      "PS-001",
		Endpoint:      "https://192.168.1.1/api/rest",
		BlockProtocol: identifiers.NoneTransport,
		Zone:          "zone1",
		Client:        localClient,
	}

	svc := buildZoneNodeSvc("topology.kubernetes.io/zone",
		map[string]*array.PowerStoreArray{"PS-001": ps001}, kubeClient)

	resp, err := svc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
	assert.NoError(t, err)
	assert.NotNil(t, resp)
	assert.NotNil(t, resp.AccessibleTopology)
	assert.Equal(t, "zone1", resp.AccessibleTopology.Segments["topology.kubernetes.io/zone"],
		"zone topology segment must be present when node has zone label and zone config is active (CG-1)")
}

// ER-K8S-BR88942-001 FR-2 NodeGetInfo Scenario (CG-1): when zone config is active but the node
// has NO zone label, the zone segment is omitted (not an error).
func TestNodeGetInfo_ZoneSegment_Omitted_WhenNodeHasNoLabel_CG1(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	noZoneLabelClient := &k8sutils.K8sClient{
		Clientset: fake.NewClientset([]runtime.Object{
			&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "node1",
					Labels: map[string]string{}, // no zone label
				},
			},
		}...),
	}

	localClient := new(gopowerstoremock.Client)
	localClient.On("GetNASServers", mock.Anything).Return([]gopowerstore.NAS{}, nil).Once()

	ps001 := &array.PowerStoreArray{
		GlobalID:      "PS-001",
		Endpoint:      "https://192.168.1.1/api/rest",
		BlockProtocol: identifiers.NoneTransport,
		Zone:          "zone1",
		Client:        localClient,
	}

	svc := buildZoneNodeSvc("topology.kubernetes.io/zone",
		map[string]*array.PowerStoreArray{"PS-001": ps001}, noZoneLabelClient)

	resp, err := svc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
	assert.NoError(t, err, "missing zone label must not cause an error (CG-1)")
	assert.NotNil(t, resp)
	assert.NotNil(t, resp.AccessibleTopology)
	_, hasZoneSeg := resp.AccessibleTopology.Segments["topology.kubernetes.io/zone"]
	assert.False(t, hasZoneSeg, "zone segment must be omitted when node has no zone label (CG-1)")
}

// ER-K8S-BR88942-001 FR-2 NodeGetInfo Scenario (CG-1): zone segment coexists with
// protocol-connectivity segments (both present in AccessibleTopology).
func TestNodeGetInfo_ZoneSegment_CoexistsWithProtocolSegments_CG1(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	kubeClient := getBaseClient() // "node1" has zone label topology.kubernetes.io/zone = "zone1"

	localClient := new(gopowerstoremock.Client)
	// Return a NAS server → NFS topology segment will be emitted alongside the zone segment.
	localClient.On("GetNASServers", mock.Anything).Return([]gopowerstore.NAS{
		{NfsServers: []gopowerstore.NFSServerInstance{{IsNFSv4Enabled: true}}},
	}, nil).Once()

	// Use a fresh fs mock so NetDial can be mocked without touching the Ginkgo global.
	localFs := new(mocks.FsInterface)
	conn, _ := net.Dial("udp", "127.0.0.1:80")
	localFs.On("NetDial", mock.Anything).Return(conn, nil).Once()

	const testIP = "192.168.1.1"
	ps001 := &array.PowerStoreArray{
		GlobalID:      "PS-001",
		Endpoint:      "https://" + testIP + "/api/rest",
		IP:            testIP, // must be set; GetIP() returns IP, not parsed from Endpoint
		BlockProtocol: identifiers.NoneTransport,
		Zone:          "zone1",
		Client:        localClient,
	}

	svc := buildZoneNodeSvc("topology.kubernetes.io/zone",
		map[string]*array.PowerStoreArray{"PS-001": ps001}, kubeClient)
	svc.Fs = localFs // override to the local fs mock that has NetDial

	resp, err := svc.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
	assert.NoError(t, err)
	assert.NotNil(t, resp)
	assert.NotNil(t, resp.AccessibleTopology)

	// Zone segment present.
	assert.Equal(t, "zone1", resp.AccessibleTopology.Segments["topology.kubernetes.io/zone"],
		"zone segment must be present alongside NFS topology segment")
	// NFS connectivity segment also present (key derived from arr.GetIP() = testIP).
	nfsKey := identifiers.Name + "/" + identifiers.EncodeIPForKubernetes(testIP) + "-nfs"
	assert.Equal(t, "true", resp.AccessibleTopology.Segments[nfsKey],
		"NFS topology segment must still be present alongside zone segment")
}

// TestNFSIPMatchesExportHost exercises the CIDR-aware attachment check (issue #887).
func TestNFSIPMatchesExportHost(t *testing.T) {
	tests := []struct {
		name     string
		ip       string
		host     string
		expected bool
	}{
		// Exact match — normal NFS mode (management IP added with /32 mask).
		{"exact match with dotted-decimal /32", "10.0.0.1", "10.0.0.1/255.255.255.255", true},
		// Exact match against a bare IP host entry.
		{"exact match bare IP", "10.0.0.1", "10.0.0.1", true},
		// Exact IP mismatch.
		{"exact mismatch", "10.0.0.2", "10.0.0.1/255.255.255.255", false},
		// NFS auto-select: discovered storage-NIC IP matches /32 entry.
		{"auto-select discovered IP matches", "10.247.100.5", "10.247.100.5/255.255.255.255", true},
		// Exclusive-access CIDR (dotted-decimal mask): nodeIP inside range.
		{"CIDR dotted-decimal contains nodeIP", "10.247.27.52", "10.247.0.0/255.255.0.0", true},
		// Exclusive-access CIDR: nodeIP outside range.
		{"CIDR dotted-decimal does not contain nodeIP", "10.248.0.1", "10.247.0.0/255.255.0.0", false},
		// CIDR prefix-length notation: nodeIP inside range.
		{"CIDR prefix notation contains nodeIP", "192.168.1.50", "192.168.1.0/24", true},
		// CIDR prefix-length notation: nodeIP outside range.
		{"CIDR prefix notation does not contain nodeIP", "192.168.2.1", "192.168.1.0/24", false},
		// Class-A CIDR covers loopback (127.x.x.x).
		{"class-A CIDR covers 127.0.0.1", "127.0.0.1", "127.0.0.0/255.0.0.0", true},
		// Class-A CIDR does not cover 10.x.x.x.
		{"class-A CIDR does not cover 10.0.0.1", "10.0.0.1", "127.0.0.0/255.0.0.0", false},
		// Invalid/garbage host entry — must not panic.
		{"invalid host entry", "10.0.0.1", "not-an-ip", false},
		// Empty host entry.
		{"empty host entry", "10.0.0.1", "", false},
		// Empty candidate IP — must not match anything (issue #887 review: early validation).
		{"empty IP", "", "10.0.0.1", false},
		// Bracketed IPv6 single host entry — exact address match (issue #887 review: bracket strip).
		{"bracketed IPv6 exact host", "2001:db8::1", "[2001:db8::1]/128", true},
		// Bracketed IPv6 CIDR entry — node IP is within the prefix (issue #887 review: bracket strip).
		{"bracketed IPv6 CIDR", "2001:db8::10", "[2001:db8::]/64", true},
		// Bracketed IPv6 CIDR — node IP is outside the prefix.
		{"bracketed IPv6 CIDR no match", "2001:db8:1::10", "[2001:db8::]/64", false},
		// Bare IPv6 host entry — exact address match.
		{"bare IPv6 host match", "2001:db8::1", "[2001:db8::1]", true},
		// Bare IPv6 host entry — semantic equality with formatting variation.
		{"bare IPv6 host semantic match with formatting variation", "2001:db8::1", "[2001:0db8::1]", true},
		// Bare IPv6 host entry — mismatch.
		{"bare IPv6 host mismatch", "2001:db8::1", "[2001:db8::2]", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := nfsIPMatchesExportHost(tt.ip, tt.host)
			assert.Equal(t, tt.expected, got, "nfsIPMatchesExportHost(%q, %q)", tt.ip, tt.host)
		})
	}
}

// TestReadNFSAutoSelectDiscoveredIP exercises the metadata-file reader (issue #887).
func TestReadNFSAutoSelectDiscoveredIP(t *testing.T) {
	// The metadata file path is stagingPath + ".nfs-autoselect.json" (no trailing slash).
	t.Run("returns discovered IP when metadata file is valid", func(t *testing.T) {
		fsMock := new(mocks.FsInterface)
		meta := nfsAutoSelectMetadata{
			DiscoveredNodeIP: "10.247.100.5",
			NasIP:            "10.247.27.113",
			ExportID:         "export-123",
			HostsListType:    "RWRootHosts",
		}
		data, _ := json.Marshal(meta)
		fsMock.On("ReadFile", "/staging.nfs-autoselect.json").Return(data, nil)

		got := readNFSAutoSelectDiscoveredIP("/staging", fsMock)
		assert.Equal(t, "10.247.100.5", got)
	})

	t.Run("returns empty string when metadata file is absent", func(t *testing.T) {
		fsMock := new(mocks.FsInterface)
		fsMock.On("ReadFile", "/staging.nfs-autoselect.json").Return(nil, os.ErrNotExist)

		got := readNFSAutoSelectDiscoveredIP("/staging", fsMock)
		assert.Equal(t, "", got)
	})

	t.Run("returns empty string when metadata file is malformed", func(t *testing.T) {
		fsMock := new(mocks.FsInterface)
		fsMock.On("ReadFile", "/staging.nfs-autoselect.json").Return([]byte("not-json"), nil)

		got := readNFSAutoSelectDiscoveredIP("/staging", fsMock)
		assert.Equal(t, "", got)
	})
}
