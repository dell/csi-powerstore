/*
Copyright © 2026 Dell Inc. or its subsidiaries. All Rights Reserved.

* Dell Technologies, Dell and other trademarks are trademarks of Dell Inc.
* or its subsidiaries. Other trademarks may be trademarks of their respective
* owners.
*
*/
package groupcontroller

import (
	"context"
	"fmt"
	"os"
	"strconv"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	log "github.com/dell/csmlog"
	csictx "github.com/dell/gocsi/context"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/record"
)

// Interface provides most important groupcontroller methods.
// This essentially serves as a wrapper for groupcontroller service that is used in ephemeral volumes.
type Interface interface {
	CreateVolumeGroupSnapshot(ctx context.Context, req *csi.CreateVolumeGroupSnapshotRequest) (*csi.CreateVolumeGroupSnapshotResponse, error)
	DeleteVolumeGroupSnapshot(ctx context.Context, req *csi.DeleteVolumeGroupSnapshotRequest) (*csi.DeleteVolumeGroupSnapshotResponse, error)
	GetVolumeGroupSnapshot(ctx context.Context, req *csi.GetVolumeGroupSnapshotRequest) (*csi.GetVolumeGroupSnapshotResponse, error)
	array.Consumer
}

// Service is a group controller service that contains array connection information and implements GroupControllerServer API
type Service struct {
	csi.UnimplementedGroupControllerServer
	Fs fs.Interface

	array.Locker
	isHealthMonitorEnabled      bool
	isAutoRoundOffFsSizeEnabled bool
	groupSnapshotManager        *VolumeGroupSnapshotManager
	// eventRecorder emits K8s Warning events for config-reload failures (CG-5, FR-1-B).
	// nil-safe: all emit calls are guarded by a nil check.
	eventRecorder    record.EventRecorder
	eventBroadcaster record.EventBroadcaster
}

// Init is a method that initializes internal variables of group controller service
func (s *Service) Init() error {
	ctx := context.Background()
	kubeConfigPath, _ := csictx.LookupEnv(ctx, identifiers.EnvKubeConfigPath)
	kubeclient, err := k8sutils.CreateKubeClientSet(kubeConfigPath)
	if err != nil {
		return fmt.Errorf("failed to create Kubernetes client: %s", err.Error())
	}

	// FR-1-B (CG-5): initialize event recorder so ZoneAwareReload can emit Warning events on
	// config-reload failures. The broadcaster is shut down when the process exits.
	rec, broadcaster, recErr := k8sutils.CreateEventRecorder(kubeclient.Clientset, identifiers.Name)
	if recErr != nil {
		log.WithFields(log.Fields{log.FieldError: recErr.Error()}).Warn("groupcontroller: failed to create event recorder; reload Warning events will be suppressed")
	} else {
		s.eventRecorder = rec
		s.eventBroadcaster = broadcaster
	}

	if isHealthMonitorEnabled, ok := csictx.LookupEnv(ctx, identifiers.EnvIsHealthMonitorEnabled); ok {
		s.isHealthMonitorEnabled, _ = strconv.ParseBool(isHealthMonitorEnabled)
	}

	if isAutoRoundOffFsSizeEnabled, ok := csictx.LookupEnv(ctx, identifiers.EnvAllowAutoRoundOffFilesystemSize); ok {
		log.Warn("Auto round off Filesystem size has been enabled! This will round off NFS PVC size to 3Gi when the requested size is less than 3Gi.")
		s.isAutoRoundOffFsSizeEnabled, _ = strconv.ParseBool(isAutoRoundOffFsSizeEnabled)
	}

	// Initialize group snapshot manager with arrays reference
	s.groupSnapshotManager = NewVolumeGroupSnapshotManager()
	// Set arrays immediately to avoid stale data issues
	s.groupSnapshotManager.SetArrays(s.Arrays())

	return nil
}

// Shutdown stops the event broadcaster goroutines started by Init. Safe to call multiple times.
func (s *Service) Shutdown() {
	if s.eventBroadcaster != nil {
		s.eventBroadcaster.Shutdown()
	}
}

// ZoneAwareReload updates the array configuration and emits a CG-5 Warning Kubernetes event if
// the reload fails (FR-1-B). On success the previous valid configuration is replaced atomically.
func (s *Service) ZoneAwareReload(configPath string, f fs.Interface, metricsRegistry ...prometheus.Registerer) error {
	var reg prometheus.Registerer
	if len(metricsRegistry) > 0 {
		reg = metricsRegistry[0]
	}

	if err := s.UpdateArrays(configPath, f, reg); err != nil {
		log.WithFields(log.Fields{
			log.FieldComponent: "groupcontroller",
			log.FieldOperation: "ZoneAwareReload",
			log.FieldError:     err.Error(),
		}).Error("zone-config reload failed; retaining previous valid configuration")

		// CG-5: emit a Warning K8s event so the operator is alerted to the reload failure.
		// Use the same env-var contract as the controller (EnvPodName / EnvDriverNamespace).
		if s.eventRecorder != nil {
			podName := os.Getenv(identifiers.EnvPodName)
			if podName == "" {
				return err // no pod identity — cannot attach event to a namespaced object
			}
			namespace := os.Getenv(identifiers.EnvDriverNamespace)
			if namespace == "" {
				namespace = "default"
			}
			ref := &corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Name:       podName,
				Namespace:  namespace,
			}
			s.eventRecorder.Event(ref, corev1.EventTypeWarning, "PowerStoreConfigReloadFailed",
				fmt.Sprintf("GroupController array config reload failed, retaining previous configuration: %s", err))
		}
		return err
	}

	s.refreshSnapshotManagerArrays()
	return nil
}

// ApplyArrays replaces the arrays and the default array with a configuration that has already been
// parsed and validated elsewhere, instead of parsing the configuration file again. The controller
// service reloads first; handing its result to the group controller keeps both services on exactly
// the same arrays, and means the group controller cannot end up on a different configuration because
// its own reload failed. The group snapshot manager is refreshed so it uses the new arrays.
func (s *Service) ApplyArrays(arrays map[string]*array.PowerStoreArray, defaultArray *array.PowerStoreArray) {
	s.SetArrays(arrays)
	s.SetDefaultArray(defaultArray)
	s.refreshSnapshotManagerArrays()
}

// refreshSnapshotManagerArrays points the group snapshot manager at the current arrays. Init gives
// it the arrays only once, so without this it would keep the pre-reload arrays and their clients.
func (s *Service) refreshSnapshotManagerArrays() {
	if s.groupSnapshotManager != nil {
		s.groupSnapshotManager.SetArrays(s.Arrays())
	}
}

// GroupControllerGetCapabilities returns list of capabilities that are supported by the driver.
func (s *Service) GroupControllerGetCapabilities(_ context.Context, _ *csi.GroupControllerGetCapabilitiesRequest) (*csi.GroupControllerGetCapabilitiesResponse, error) {
	newCap := func(capability csi.GroupControllerServiceCapability_RPC_Type) *csi.GroupControllerServiceCapability {
		return &csi.GroupControllerServiceCapability{
			Type: &csi.GroupControllerServiceCapability_Rpc{
				Rpc: &csi.GroupControllerServiceCapability_RPC{
					Type: capability,
				},
			},
		}
	}

	var capabilities []*csi.GroupControllerServiceCapability
	for _, capability := range []csi.GroupControllerServiceCapability_RPC_Type{
		csi.GroupControllerServiceCapability_RPC_CREATE_DELETE_GET_VOLUME_GROUP_SNAPSHOT,
	} {
		capabilities = append(capabilities, newCap(capability))
	}

	return &csi.GroupControllerGetCapabilitiesResponse{
		Capabilities: capabilities,
	}, nil
}

// CreateVolumeGroupSnapshot create volumegroup snapshot
func (s *Service) CreateVolumeGroupSnapshot(ctx context.Context, req *csi.CreateVolumeGroupSnapshotRequest) (*csi.CreateVolumeGroupSnapshotResponse, error) {
	log.Infof("CreateVolumeGroupSnapshot called with req: %s", req)

	// Basic validation first (before checking arrays)
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "group snapshot name cannot be empty")
	}

	// Get default array from Locker for validation
	defaultArray := s.DefaultArray()
	if defaultArray == nil {
		// If no default array is set, use the first available array for volume ID parsing
		arrays := s.Arrays()
		if len(arrays) == 0 {
			return nil, status.Error(codes.Internal, "no arrays available for validation")
		}
		for _, arr := range arrays {
			defaultArray = arr
			break
		}
	}

	// Delegate to the group snapshot manager with default array for validation
	return s.groupSnapshotManager.CreateVolumeGroupSnapshot(ctx, req, defaultArray)
}

func (s *Service) DeleteVolumeGroupSnapshot(ctx context.Context, req *csi.DeleteVolumeGroupSnapshotRequest) (*csi.DeleteVolumeGroupSnapshotResponse, error) {
	log.Infof("DeleteVolumeGroupSnapshot called with req: %+v", req)

	// Delegate to the group snapshot manager (arrays already set in Init)
	return s.groupSnapshotManager.DeleteVolumeGroupSnapshot(ctx, req)
}

func (s *Service) GetVolumeGroupSnapshot(ctx context.Context, req *csi.GetVolumeGroupSnapshotRequest) (*csi.GetVolumeGroupSnapshotResponse, error) {
	log.Infof("GetVolumeGroupSnapshot called with req: %s", req)

	// Delegate to the group snapshot manager (arrays already set in Init)
	return s.groupSnapshotManager.GetVolumeGroupSnapshot(ctx, req)
}
