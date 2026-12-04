/*
 *
 * Copyright © 2021-2025 Dell Inc. or its subsidiaries. All Rights Reserved.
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

package interceptors

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/dell/csi-metadata-retriever/retriever"
	controller "github.com/dell/csi-powerstore/v2/pkg/controller"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	csictx "github.com/dell/gocsi/context"
	"github.com/akutz/gosync"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	validBlockVolumeID = "39bb1b5f-5624-490d-9ece-18f7b28a904e/192.168.0.1/scsi"
	validNfsVolumeID   = "39bb1b5f-5624-490d-9ece-18f7b28a904e/192.168.0.2/nfs"
	testID             = "111"
)

func getSleepHandler(millisec int) grpc.UnaryHandler {
	return func(_ context.Context, _ interface{}) (interface{}, error) {
		fmt.Println("start sleep")
		time.Sleep(time.Duration(millisec) * time.Millisecond)
		fmt.Println("stop sleep")
		return nil, nil
	}
}

func testHandler(ctx context.Context, _ interface{}) (interface{}, error) {
	return ctx, nil
}

func TestRewriteRequestIDInterceptor_RequestIDExist(t *testing.T) {
	handleInterceptor := NewRewriteRequestIDInterceptor()
	md := metadata.Pairs()
	ctx := metadata.NewIncomingContext(context.Background(), md)
	md[csictx.RequestIDKey] = []string{testID}

	newCtx, _ := handleInterceptor(ctx, nil, nil, testHandler)
	requestID, ok := newCtx.(context.Context).Value(csictx.RequestIDKey).(string)

	assert.Equal(t, ok, true)
	assert.Equal(t, requestID, fmt.Sprintf("%s-%s", csictx.RequestIDKey, testID))
}

func TestNewCustomSerialLock(t *testing.T) {
	ctx := context.Background()
	serialLock := NewCustomSerialLock("controller")

	runTest := func(req1 interface{}, req2 interface{}) error {
		wg := sync.WaitGroup{}
		h := getSleepHandler(300)
		wg.Add(1)
		go func() {
			_, _ = serialLock(ctx, req1, nil, h)
			wg.Done()
		}()
		time.Sleep(time.Millisecond * 100)
		_, err := serialLock(ctx, req2, nil, h)
		wg.Wait()
		return err
	}
	t.Run("NodeStage for same volume concurrent call", func(t *testing.T) {
		err := runTest(&csi.NodeStageVolumeRequest{VolumeId: validBlockVolumeID},
			&csi.NodeStageVolumeRequest{VolumeId: validBlockVolumeID})
		assert.NotNil(t, err)
		assert.Contains(t, err.Error(), "pending")
	})

	t.Run("NodeUnstage for same volume concurrent call", func(t *testing.T) {
		err := runTest(&csi.NodeUnstageVolumeRequest{VolumeId: validBlockVolumeID},
			&csi.NodeUnstageVolumeRequest{VolumeId: validBlockVolumeID})
		assert.NotNil(t, err)
		assert.Contains(t, err.Error(), "pending")
	})

	t.Run("NodeUnstage for different volumes", func(t *testing.T) {
		err := runTest(&csi.NodeUnstageVolumeRequest{VolumeId: validBlockVolumeID},
			&csi.NodeUnstageVolumeRequest{VolumeId: validNfsVolumeID})
		assert.Nil(t, err)
	})

	t.Run("NodeStage for different volumes", func(t *testing.T) {
		err := runTest(&csi.NodeStageVolumeRequest{VolumeId: validBlockVolumeID},
			&csi.NodeStageVolumeRequest{VolumeId: validNfsVolumeID})
		assert.Nil(t, err)
	})

	t.Run("NodePublish for same volume concurrent call", func(t *testing.T) {
		err := runTest(&csi.NodePublishVolumeRequest{VolumeId: validBlockVolumeID},
			&csi.NodePublishVolumeRequest{VolumeId: validBlockVolumeID})
		assert.NotNil(t, err)
		assert.Contains(t, err.Error(), "pending")
	})

	t.Run("NodePublish and NodeStage for same volume concurrent call", func(t *testing.T) {
		err := runTest(&csi.NodeStageVolumeRequest{VolumeId: validBlockVolumeID},
			&csi.NodePublishVolumeRequest{VolumeId: validBlockVolumeID})
		assert.NotNil(t, err)
		assert.Contains(t, err.Error(), "pending")
	})

	t.Run("CreateVolume for same volume concurrent call", func(t *testing.T) {
		err := runTest(&csi.CreateVolumeRequest{Name: validBlockVolumeID},
			&csi.CreateVolumeRequest{Name: validBlockVolumeID})
		assert.NotNil(t, err)
		assert.Contains(t, err.Error(), "pending")
	})
	t.Run("CreateVolume for different volumes", func(t *testing.T) {
		err := runTest(&csi.CreateVolumeRequest{Name: validBlockVolumeID},
			&csi.CreateVolumeRequest{Name: validNfsVolumeID})
		assert.Nil(t, err)
	})
}

func TestGetLockWithName(t *testing.T) {
	// Test case: Requesting a lock for a name that doesn't exist
	i := &lockProvider{
		volNameLocks: map[string]gosync.TryLocker{},
	}
	lock, err := i.GetLockWithName(context.Background(), "test")
	if err != nil {
		t.Errorf("Expected no error, got %v", err)
	}
	if lock == nil {
		t.Error("Expected a lock, got nil")
	}

	// Test case: Requesting a lock for a name that already exists
	lock2, err := i.GetLockWithName(context.Background(), "test")
	if err != nil {
		t.Errorf("Expected no error, got %v", err)
	}
	if lock2 != lock {
		t.Error("Expected the same lock, got a different lock")
	}
}

func TestGetLockWithID(t *testing.T) {
	// Test case: Get lock for an ID that doesn't exist
	i := &lockProvider{
		volIDLocks: map[string]gosync.TryLocker{},
	}
	lock, err := i.GetLockWithID(context.Background(), "test")
	if err != nil {
		t.Errorf("Expected no error, got %v", err)
	}
	if lock == nil {
		t.Error("Expected a lock, got nil")
	}

	// Test case: Get lock for an ID that already exists
	lock2, err := i.GetLockWithID(context.Background(), "test")
	if err != nil {
		t.Errorf("Expected no error, got %v", err)
	}
	if lock2 != lock {
		t.Error("Expected the same lock, got a different lock")
	}
}

func TestCreateMetadataRetrieverClient(t *testing.T) {
	// Create a new interceptor
	i := &interceptor{
		opts: opts{
			MetadataSidecarClient: nil,
		},
	}

	// Create a new context with the environment variable set
	ctx := context.WithValue(context.Background(), csictx.RequestIDKey, "requestID") //nolint:staticcheck // SA1029: key type from external gocsi library
	ctx = csictx.WithEnviron(ctx, []string{fmt.Sprintf("%s=%s", identifiers.EnvMetadataRetrieverEndpoint, "endpoint")})

	// Call the function
	i.createMetadataRetrieverClient(ctx)

	// Check if the client was created
	if i.opts.MetadataSidecarClient == nil {
		t.Error("Expected MetadataSidecarClient to be set, but it was nil")
	}
}

// Define the Locker interface
type Locker interface {
	GetLockWithID(ctx context.Context, id string) (gosync.TryLocker, error)
}

// Define the MetadataSidecarClient interface
type MetadataSidecarClient interface {
	GetPVCLabels(ctx context.Context, req *retriever.GetPVCLabelsRequest) (*retriever.GetPVCLabelsResponse, error)
}

// Mock implementations for dependencies
type MockLocker struct {
	mock.Mock
}

func (m *MockLocker) GetLockWithID(ctx context.Context, id string) (gosync.TryLocker, error) {
	args := m.Called(ctx, id)
	return args.Get(0).(gosync.TryLocker), args.Error(1)
}

func (m *MockLocker) GetLockWithName(ctx context.Context, name string) (gosync.TryLocker, error) {
	args := m.Called(ctx, name)
	return args.Get(0).(gosync.TryLocker), args.Error(1)
}

type MockLock struct {
	mock.Mock
}

func (m *MockLock) TryLock(timeout time.Duration) bool {
	args := m.Called(timeout)
	return args.Bool(0)
}

func (m *MockLock) Unlock() {
	m.Called()
}

func (m *MockLock) Close() error {
	args := m.Called()
	return args.Error(0)
}

// Add the Lock method to satisfy the gosync.TryLocker interface
func (m *MockLock) Lock() {
	m.Called()
}

type MockMetadataSidecarClient struct {
	mock.Mock
}

func (m *MockMetadataSidecarClient) GetPVCLabels(ctx context.Context, req *retriever.GetPVCLabelsRequest) (*retriever.GetPVCLabelsResponse, error) {
	args := m.Called(ctx, req)
	return args.Get(0).(*retriever.GetPVCLabelsResponse), args.Error(1)
}

func (m *MockMetadataSidecarClient) GetPVCLabelsByPVName(ctx context.Context, req *retriever.GetPVCLabelsByPVNameRequest) (*retriever.GetPVCLabelsByPVNameResponse, error) {
	args := m.Called(ctx, req)
	return args.Get(0).(*retriever.GetPVCLabelsByPVNameResponse), args.Error(1)
}

func TestCreateVolume(t *testing.T) {
	ctx := context.Background()
	handler := func(_ context.Context, _ interface{}) (interface{}, error) {
		return "success", nil
	}

	t.Run("successful volume creation", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			Name: "test-volume",
			Parameters: map[string]string{
				controller.KeyCSIPVCName:      "test-pvc",
				controller.KeyCSIPVCNamespace: "default",
			},
		}
		mockLocker := new(MockLocker)
		mockLock := new(MockLock)
		mockMetadataClient := new(MockMetadataSidecarClient)

		i := &interceptor{
			opts: opts{
				locker:                mockLocker,
				MetadataSidecarClient: mockMetadataClient,
				timeout:               5 * time.Second,
			},
		}

		mockLocker.On("GetLockWithID", ctx, req.Name).Return(mockLock, nil)
		mockLock.On("TryLock", i.opts.timeout).Return(true)
		mockLock.On("Unlock").Return()
		mockLock.On("Close").Return(nil)
		mockMetadataClient.On("GetPVCLabels", ctx, mock.Anything).Return(&retriever.GetPVCLabelsResponse{
			Parameters: map[string]string{"label1": "value1"},
		}, nil)

		res, err := i.createVolume(ctx, req, nil, handler)
		assert.NoError(t, err)
		assert.Equal(t, "success", res)
	})

	t.Run("metadata retrieval failure", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			Name: "test-volume",
			Parameters: map[string]string{
				controller.KeyCSIPVCName:      "test-pvc",
				controller.KeyCSIPVCNamespace: "default",
			},
		}
		mockLocker := new(MockLocker)
		mockLock := new(MockLock)
		mockMetadataClient := new(MockMetadataSidecarClient)

		i := &interceptor{
			opts: opts{
				locker:                mockLocker,
				MetadataSidecarClient: mockMetadataClient,
				timeout:               5 * time.Second,
			},
		}

		mockLocker.On("GetLockWithID", ctx, req.Name).Return(mockLock, nil)
		mockLock.On("TryLock", i.opts.timeout).Return(true)
		mockLock.On("Unlock").Return()
		mockLock.On("Close").Return(nil)
		mockMetadataClient.On("GetPVCLabels", ctx, mock.Anything).Return((*retriever.GetPVCLabelsResponse)(nil), errors.New("metadata error"))

		res, err := i.createVolume(ctx, req, nil, handler)
		assert.NoError(t, err)
		assert.Equal(t, "success", res)
	})

	t.Run("GetLockWithID error", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			Name: "test-volume",
			Parameters: map[string]string{
				controller.KeyCSIPVCName:      "test-pvc",
				controller.KeyCSIPVCNamespace: "default",
			},
		}
		mockLocker := new(MockLocker)
		mockLocker.On("GetLockWithID", ctx, req.Name).Return((*MockLock)(nil), errors.New("lock error"))

		i := &interceptor{
			opts: opts{
				locker:  mockLocker,
				timeout: 5 * time.Second,
			},
		}

		_, err := i.createVolume(ctx, req, nil, handler)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "lock error")
	})

	t.Run("nil MetadataSidecarClient", func(t *testing.T) {
		req := &csi.CreateVolumeRequest{
			Name: "test-volume",
			Parameters: map[string]string{
				controller.KeyCSIPVCName:      "test-pvc",
				controller.KeyCSIPVCNamespace: "default",
			},
		}
		mockLocker := new(MockLocker)
		mockLock := new(MockLock)

		i := &interceptor{
			opts: opts{
				locker:                mockLocker,
				MetadataSidecarClient: nil,
				timeout:               5 * time.Second,
			},
		}

		mockLocker.On("GetLockWithID", ctx, req.Name).Return(mockLock, nil)
		mockLock.On("TryLock", i.opts.timeout).Return(true)
		mockLock.On("Unlock").Return()
		mockLock.On("Close").Return(nil)

		res, err := i.createVolume(ctx, req, nil, handler)
		assert.NoError(t, err)
		assert.Equal(t, "success", res)
	})

}

// withFakeKubeClient installs a fake Kubernetes clientset holding objs as the
// controller's Kubernetes client for the duration of the test.
func withFakeKubeClient(t *testing.T, objs ...runtime.Object) *fake.Clientset {
	t.Helper()
	orig := k8sutils.Kubeclient
	t.Cleanup(func() { k8sutils.Kubeclient = orig })
	cs := fake.NewClientset(objs...)
	k8sutils.Kubeclient = &k8sutils.K8sClient{Clientset: cs}
	return cs
}

func importTestPVC(annotations map[string]string) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{
		Name: "test-pvc", Namespace: "default", Annotations: annotations,
	}}
}

// TestCreateVolumeImportAnnotation covers FR-7: the import annotation is read
// from the PVC object and is the only way to set the import source.
func TestCreateVolumeImportAnnotation(t *testing.T) {
	ctx := context.Background()

	newInterceptor := func(_ *testing.T, labels map[string]string) *interceptor {
		mockLocker := new(MockLocker)
		mockLock := new(MockLock)
		mockLocker.On("GetLockWithID", ctx, "test-volume").Return(mockLock, nil)
		mockLock.On("TryLock", 5*time.Second).Return(true)
		mockLock.On("Unlock").Return()
		mockLock.On("Close").Return(nil)
		i := &interceptor{opts: opts{locker: mockLocker, timeout: 5 * time.Second}}
		if labels != nil {
			mockMetadataClient := new(MockMetadataSidecarClient)
			mockMetadataClient.On("GetPVCLabels", ctx, mock.Anything).Return(&retriever.GetPVCLabelsResponse{Parameters: labels}, nil)
			i.opts.MetadataSidecarClient = mockMetadataClient
		}
		return i
	}
	newRequest := func(extra map[string]string) *csi.CreateVolumeRequest {
		params := map[string]string{
			controller.KeyCSIPVCName:      "test-pvc",
			controller.KeyCSIPVCNamespace: "default",
		}
		for k, v := range extra {
			params[k] = v
		}
		return &csi.CreateVolumeRequest{Name: "test-volume", Parameters: params}
	}
	run := func(_ *testing.T, i *interceptor, req *csi.CreateVolumeRequest) (*csi.CreateVolumeRequest, error) {
		var gotReq *csi.CreateVolumeRequest
		_, err := i.createVolume(ctx, req, nil, func(_ context.Context, in interface{}) (interface{}, error) {
			gotReq = in.(*csi.CreateVolumeRequest)
			return "success", nil
		})
		return gotReq, err
	}

	t.Run("annotation on the PVC reaches the CreateVolumeRequest (FR-7.2)", func(t *testing.T) {
		withFakeKubeClient(t, importTestPVC(map[string]string{
			controller.KeyImportVolumeName: " source-vol-prod-db ",
			"other.tool/trace-id":          "xyz",
		}))
		gotReq, err := run(t, newInterceptor(t, nil), newRequest(nil))
		assert.NoError(t, err)
		if assert.NotNil(t, gotReq) {
			assert.Equal(t, "source-vol-prod-db", gotReq.Parameters[controller.KeyImportVolumeName])
			assert.NotContains(t, gotReq.Parameters, "other.tool/trace-id")
		}
	})

	t.Run("import-enabled StorageClass: labels are not merged, the annotation is", func(t *testing.T) {
		withFakeKubeClient(t, importTestPVC(map[string]string{controller.KeyImportVolumeName: "source-vol-prod-db"}))
		req := newRequest(map[string]string{
			controller.KeyImportEnabled:           "true",
			controller.KeyImportAllowedNamespaces: "default",
		})
		gotReq, err := run(t, newInterceptor(t, map[string]string{"label1": "value1"}), req)
		assert.NoError(t, err)
		if assert.NotNil(t, gotReq) {
			assert.Equal(t, "source-vol-prod-db", gotReq.Parameters[controller.KeyImportVolumeName])
			assert.Equal(t, "true", gotReq.Parameters[controller.KeyImportEnabled])
			assert.NotContains(t, gotReq.Parameters, "label1")
		}
	})

	t.Run("non-import StorageClass: labels are merged, import-prefixed labels are dropped", func(t *testing.T) {
		withFakeKubeClient(t, importTestPVC(map[string]string{controller.KeyImportVolumeName: "source-vol-prod-db"}))
		labels := map[string]string{
			"label1":                       "value1",
			controller.KeyImportEnabled:    "true",
			controller.KeyImportVolumeName: "label-pinned-source",
		}
		gotReq, err := run(t, newInterceptor(t, labels), newRequest(nil))
		assert.NoError(t, err)
		if assert.NotNil(t, gotReq) {
			assert.Equal(t, "value1", gotReq.Parameters["label1"])
			assert.NotContains(t, gotReq.Parameters, controller.KeyImportEnabled, "a PVC label must not enable import")
			// Forwarded so the controller rejects the import on a StorageClass that is not import-enabled.
			assert.Equal(t, "source-vol-prod-db", gotReq.Parameters[controller.KeyImportVolumeName])
		}
	})

	t.Run("StorageClass cannot pin the import source", func(t *testing.T) {
		withFakeKubeClient(t, importTestPVC(nil))
		gotReq, err := run(t, newInterceptor(t, nil), newRequest(map[string]string{controller.KeyImportVolumeName: "sc-pinned-source"}))
		assert.NoError(t, err)
		if assert.NotNil(t, gotReq) {
			assert.NotContains(t, gotReq.Parameters, controller.KeyImportVolumeName)
		}
	})

	t.Run("empty annotation is not forwarded", func(t *testing.T) {
		withFakeKubeClient(t, importTestPVC(map[string]string{controller.KeyImportVolumeName: "  "}))
		gotReq, err := run(t, newInterceptor(t, nil), newRequest(nil))
		assert.NoError(t, err)
		if assert.NotNil(t, gotReq) {
			assert.NotContains(t, gotReq.Parameters, controller.KeyImportVolumeName)
		}
	})

	t.Run("PVC not found: no import, normal provisioning", func(t *testing.T) {
		withFakeKubeClient(t)
		gotReq, err := run(t, newInterceptor(t, nil), newRequest(nil))
		assert.NoError(t, err)
		if assert.NotNil(t, gotReq) {
			assert.NotContains(t, gotReq.Parameters, controller.KeyImportVolumeName)
		}
	})

	t.Run("no PVC parameters: PVC lookup skipped", func(t *testing.T) {
		cs := withFakeKubeClient(t)
		req := &csi.CreateVolumeRequest{Name: "test-volume", Parameters: map[string]string{}}
		gotReq, err := run(t, newInterceptor(t, nil), req)
		assert.NoError(t, err)
		assert.NotNil(t, gotReq)
		assert.Empty(t, cs.Actions())
	})

	t.Run("no Kubernetes client: no import", func(t *testing.T) {
		orig := k8sutils.Kubeclient
		t.Cleanup(func() { k8sutils.Kubeclient = orig })
		k8sutils.Kubeclient = nil
		gotReq, err := run(t, newInterceptor(t, nil), newRequest(nil))
		assert.NoError(t, err)
		if assert.NotNil(t, gotReq) {
			assert.NotContains(t, gotReq.Parameters, controller.KeyImportVolumeName)
		}
	})

	t.Run("PVC read error fails the request so it is retried", func(t *testing.T) {
		cs := withFakeKubeClient(t)
		cs.PrependReactor("get", "persistentvolumeclaims", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver unavailable")
		})
		gotReq, err := run(t, newInterceptor(t, nil), newRequest(nil))
		assert.Nil(t, gotReq, "the driver must not be called")
		assert.Equal(t, codes.Unavailable, status.Code(err))
		assert.ErrorContains(t, err, "apiserver unavailable")
	})
}

func TestNodeStageVolume(t *testing.T) {
	ctx := context.Background()
	handler := func(_ context.Context, _ interface{}) (interface{}, error) {
		return "success", nil
	}

	t.Run("GetLockWithID error", func(t *testing.T) {
		req := &csi.NodeStageVolumeRequest{VolumeId: validBlockVolumeID}
		mockLocker := new(MockLocker)
		mockLocker.On("GetLockWithID", ctx, req.VolumeId).Return((*MockLock)(nil), errors.New("lock error"))

		i := &interceptor{
			opts: opts{
				locker:  mockLocker,
				timeout: 5 * time.Second,
			},
		}

		_, err := i.nodeStageVolume(ctx, req, nil, handler)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "lock error")
	})

	t.Run("successful with closer", func(t *testing.T) {
		req := &csi.NodeStageVolumeRequest{VolumeId: validBlockVolumeID}
		mockLocker := new(MockLocker)
		mockLock := new(MockLock)

		mockLocker.On("GetLockWithID", ctx, req.VolumeId).Return(mockLock, nil)
		mockLock.On("TryLock", mock.Anything).Return(true)
		mockLock.On("Unlock").Return()
		mockLock.On("Close").Return(nil)

		i := &interceptor{
			opts: opts{
				locker:  mockLocker,
				timeout: 5 * time.Second,
			},
		}

		res, err := i.nodeStageVolume(ctx, req, nil, handler)
		assert.NoError(t, err)
		assert.Equal(t, "success", res)
		mockLock.AssertCalled(t, "Close")
	})
}

func TestNodeUnstageVolume(t *testing.T) {
	ctx := context.Background()
	handler := func(_ context.Context, _ interface{}) (interface{}, error) {
		return "success", nil
	}

	t.Run("GetLockWithID error", func(t *testing.T) {
		req := &csi.NodeUnstageVolumeRequest{VolumeId: validBlockVolumeID}
		mockLocker := new(MockLocker)
		mockLocker.On("GetLockWithID", ctx, req.VolumeId).Return((*MockLock)(nil), errors.New("lock error"))

		i := &interceptor{
			opts: opts{
				locker:  mockLocker,
				timeout: 5 * time.Second,
			},
		}

		_, err := i.nodeUnstageVolume(ctx, req, nil, handler)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "lock error")
	})

	t.Run("successful with closer", func(t *testing.T) {
		req := &csi.NodeUnstageVolumeRequest{VolumeId: validBlockVolumeID}
		mockLocker := new(MockLocker)
		mockLock := new(MockLock)

		mockLocker.On("GetLockWithID", ctx, req.VolumeId).Return(mockLock, nil)
		mockLock.On("TryLock", mock.Anything).Return(true)
		mockLock.On("Unlock").Return()
		mockLock.On("Close").Return(nil)

		i := &interceptor{
			opts: opts{
				locker:  mockLocker,
				timeout: 5 * time.Second,
			},
		}

		res, err := i.nodeUnstageVolume(ctx, req, nil, handler)
		assert.NoError(t, err)
		assert.Equal(t, "success", res)
		mockLock.AssertCalled(t, "Close")
	})
}
