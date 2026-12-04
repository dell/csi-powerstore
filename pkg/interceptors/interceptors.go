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

// Package interceptors contains custom unary gRPC interceptors.
package interceptors

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	controller "github.com/dell/csi-powerstore/v2/pkg/controller"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	"github.com/dell/gocsi/middleware/serialvolume"
	"github.com/akutz/gosync"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	log "github.com/dell/csmlog"
	csictx "github.com/dell/gocsi/context"
	mwtypes "github.com/dell/gocsi/middleware/serialvolume/lockprovider"

	"github.com/dell/csi-metadata-retriever/retriever"
	"github.com/kubernetes-csi/csi-lib-utils/connection"
	"github.com/kubernetes-csi/csi-lib-utils/metrics"
)

type rewriteRequestIDInterceptor struct{}

func (r *rewriteRequestIDInterceptor) handleServer(ctx context.Context, req interface{},
	_ *grpc.UnaryServerInfo, handler grpc.UnaryHandler,
) (interface{}, error) {
	// Retrieve the gRPC metadata from the incoming context.
	md, mdOK := metadata.FromIncomingContext(ctx)

	// Check the metadata from the request ID.
	if mdOK {
		ID, IDOK := md[csictx.RequestIDKey]
		if IDOK {
			newIDValue := fmt.Sprintf("%s-%s", csictx.RequestIDKey, ID[0])
			ctx = context.WithValue(ctx, interface{}(csictx.RequestIDKey), newIDValue) //nolint:staticcheck // SA1029: key type from external gocsi library
		}
	}

	return handler(ctx, req)
}

// NewRewriteRequestIDInterceptor creates new unary interceptor that rewrites request IDs
func NewRewriteRequestIDInterceptor() grpc.UnaryServerInterceptor {
	interceptor := &rewriteRequestIDInterceptor{}
	return interceptor.handleServer
}

type lockProvider struct {
	volIDLocksL   sync.Mutex
	volNameLocksL sync.Mutex
	volIDLocks    map[string]gosync.TryLocker
	volNameLocks  map[string]gosync.TryLocker
}

func (i *lockProvider) GetLockWithID(_ context.Context, id string) (gosync.TryLocker, error) {
	i.volIDLocksL.Lock()
	defer i.volIDLocksL.Unlock()

	lock := i.volIDLocks[id]
	if lock == nil {
		lock = &gosync.TryMutex{}
		i.volIDLocks[id] = lock
	}

	return lock, nil
}

func (i *lockProvider) GetLockWithName(_ context.Context, name string) (gosync.TryLocker, error) {
	i.volNameLocksL.Lock()
	defer i.volNameLocksL.Unlock()

	lock := i.volNameLocks[name]
	if lock == nil {
		lock = &gosync.TryMutex{}
		i.volNameLocks[name] = lock
	}

	return lock, nil
}

type opts struct {
	timeout               time.Duration
	locker                mwtypes.VolumeLockerProvider
	MetadataSidecarClient retriever.MetadataRetrieverClient
}

type interceptor struct {
	opts opts
}

// NewCustomSerialLock creates new unary interceptor that locks gRPC requests
func NewCustomSerialLock(mode string) grpc.UnaryServerInterceptor {
	locker := &lockProvider{
		volIDLocks:   map[string]gosync.TryLocker{},
		volNameLocks: map[string]gosync.TryLocker{},
	}

	gocsiSerializer := serialvolume.New(serialvolume.WithLockProvider(locker))

	i := &interceptor{opts{locker: locker, timeout: 0}}
	// To avoid unnecessary call, we can add a conditional check to prevent this logic from being called unnecessarily in node pods.
	if mode == "controller" {
		i.createMetadataRetrieverClient(context.Background())
	}
	handle := func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		switch t := req.(type) {
		case *csi.CreateVolumeRequest:
			return i.createVolume(ctx, t, info, handler)
		case *csi.NodeStageVolumeRequest:
			return i.nodeStageVolume(ctx, t, info, handler)
		case *csi.NodeUnstageVolumeRequest:
			return i.nodeUnstageVolume(ctx, t, info, handler)
		default:
			return gocsiSerializer(ctx, req, info, handler)
		}
	}
	return handle
}

func (i *interceptor) createMetadataRetrieverClient(ctx context.Context) {
	metricsManager := metrics.NewCSIMetricsManagerWithOptions("csi-metadata-retriever",
		metrics.WithProcessStartTime(false),
		metrics.WithSubsystem(metrics.SubsystemSidecar))
	if retrieverAddress, ok := csictx.LookupEnv(ctx, identifiers.EnvMetadataRetrieverEndpoint); ok {
		rpcConn, err := connection.Connect(retrieverAddress, metricsManager, connection.OnConnectionLoss(connection.ExitOnConnectionLoss()))
		if err != nil {
			log.WithContext(ctx).Error(err.Error())
		}

		retrieverClient := retriever.NewMetadataRetrieverClient(rpcConn, 100*time.Second)
		if retrieverClient == nil {
			log.WithContext(ctx).Error("Cannot get csi-metadata-retriever client")
		}

		i.opts.MetadataSidecarClient = retrieverClient
	} else {
		log.WithContext(ctx).Warnf("env var not found: %s", identifiers.EnvMetadataRetrieverEndpoint)
	}
}

const pending = "pending"

func (i *interceptor) nodeStageVolume(ctx context.Context, req *csi.NodeStageVolumeRequest,
	_ *grpc.UnaryServerInfo, handler grpc.UnaryHandler,
) (res interface{}, resErr error) {
	lock, err := i.opts.locker.GetLockWithID(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}

	if closer, ok := lock.(io.Closer); ok {
		defer func() { _ = closer.Close() }() // #nosec G307
	}

	if !lock.TryLock(i.opts.timeout) {
		return nil, status.Error(codes.Aborted, pending)
	}
	defer lock.Unlock()

	return handler(ctx, req)
}

func (i *interceptor) nodeUnstageVolume(ctx context.Context, req *csi.NodeUnstageVolumeRequest,
	_ *grpc.UnaryServerInfo, handler grpc.UnaryHandler,
) (res interface{}, resErr error) {
	lock, err := i.opts.locker.GetLockWithID(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	if closer, ok := lock.(io.Closer); ok {
		defer func() { _ = closer.Close() }() // #nosec G307
	}
	if !lock.TryLock(i.opts.timeout) {
		return nil, status.Error(codes.Aborted, pending)
	}
	defer lock.Unlock()

	return handler(ctx, req)
}

func (i *interceptor) createVolume(ctx context.Context, req *csi.CreateVolumeRequest,
	_ *grpc.UnaryServerInfo, handler grpc.UnaryHandler,
) (res interface{}, resErr error) {
	lock, err := i.opts.locker.GetLockWithID(ctx, req.Name)
	if err != nil {
		return nil, err
	}

	if closer, ok := lock.(io.Closer); ok {
		defer func() { _ = closer.Close() }() // #nosec G307
	}

	if !lock.TryLock(i.opts.timeout) {
		return nil, status.Error(codes.Aborted, pending)
	}
	defer lock.Unlock()

	metadataReq := &retriever.GetPVCLabelsRequest{
		Name:      req.Parameters[controller.KeyCSIPVCName],
		NameSpace: req.Parameters[controller.KeyCSIPVCNamespace],
	}

	// Volume import (ER-K8S-BR47246-001): the interceptor only transports
	// the source name. The import source may come only from the exact PVC
	// annotation, never from StorageClass parameters or PVC labels, and gate
	// values (enabled/allowedNamespaces/allowedSources/allowMappedSource) can
	// come only from the StorageClass. The controller enforces the gate and
	// fails closed when an import-enabled StorageClass gets no annotation.
	importEnabled := controller.IsImportEnabledStorageClass(req.Parameters)
	delete(req.Parameters, controller.KeyImportVolumeName)
	// CreateVolumeRequest.Parameters never carries PVC annotations, so the
	// annotation is read from the PVC object, as in the PowerMax driver
	// (BR-51893). It is forwarded for every StorageClass so that the
	// controller rejects an annotated PVC on a StorageClass that is not
	// import-enabled instead of provisioning an empty volume.
	importSource, err := importAnnotationFromPVC(ctx, req.Parameters)
	if err != nil {
		log.WithContext(ctx).Error(err.Error())
		return nil, status.Errorf(codes.Unavailable, "volume import could not be evaluated: %s", err.Error())
	}

	if i.opts.MetadataSidecarClient != nil {
		metadataRes, err := i.opts.MetadataSidecarClient.GetPVCLabels(ctx, metadataReq)
		if err != nil {
			log.WithContext(ctx).Errorf("Cannot retrieve labels for PVC %s in namespace: %s, error: %v",
				controller.KeyCSIPVCName,
				controller.KeyCSIPVCNamespace,
				err.Error())
		}

		if metadataRes != nil {
			// Labels are not applied to imports, and can never set import keys.
			if !importEnabled {
				for k, v := range metadataRes.Parameters {
					if !strings.HasPrefix(k, controller.KeyImportPrefix) {
						req.Parameters[k] = v
					}
				}
			}
		} else {
			log.WithContext(ctx).Warnf("Metadata retrieved is nil for PVC %s in namespace: %s",
				controller.KeyCSIPVCName,
				controller.KeyCSIPVCNamespace)
		}
	}
	if importSource != "" {
		req.Parameters[controller.KeyImportVolumeName] = importSource
	}

	return handler(ctx, req)
}

// importAnnotationFromPVC returns the trimmed import annotation of the PVC
// named in the external-provisioner parameters, or "" when no import was
// requested. Missing PVC parameters, no Kubernetes client, or a PVC that
// does not exist mean no import. Any other lookup failure is returned, so
// that an import is never silently replaced by normal provisioning.
func importAnnotationFromPVC(ctx context.Context, params map[string]string) (string, error) {
	name, namespace := params[controller.KeyCSIPVCName], params[controller.KeyCSIPVCNamespace]
	if name == "" || namespace == "" || k8sutils.Kubeclient == nil || k8sutils.Kubeclient.Clientset == nil {
		log.WithContext(ctx).Debugf("volume import: PVC lookup skipped (PVC %q in namespace %q, Kubernetes client available: %t)",
			name, namespace, k8sutils.Kubeclient != nil && k8sutils.Kubeclient.Clientset != nil)
		return "", nil
	}
	pvc, err := k8sutils.Kubeclient.Clientset.CoreV1().PersistentVolumeClaims(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		log.WithContext(ctx).Debugf("volume import: PVC %s/%s not found, provisioning normally", namespace, name)
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("could not read PVC %s/%s: %w", namespace, name, err)
	}
	return strings.TrimSpace(pvc.Annotations[controller.KeyImportVolumeName]), nil
}
