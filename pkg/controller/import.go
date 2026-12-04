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

// This file implements the CSI volume-import copy-offload path for
// RDM-backed PowerStore source volumes per ER-K8S-BR47246-001.
//
// Scope (RDM-only MVP, see the ER Summary):
//   - FR-1  annotation detection in CreateVolume
//   - FR-2  source lookup and block-type validation
//   - FR-3  clone-based import execution and idempotency
//   - FR-5  reclaim-policy semantics (clone follows SC reclaim; source untouched)
//   - FR-8  import security gate (StorageClass opt-in + allowedNamespaces +
//     optional allowedSources)
//   - FR-9  source consistency guard (reject if host mapping present, unless
//     the StorageClass sets allowMappedSource for cold-migration use)
//   - FR-10 protocol boundary (NFS rejected at runtime; every block
//     transport is accepted; FC and NVMe/FC, which are supported but not
//     validated, get a non-blocking warning)
//
// VVol-source import is out of scope: the PowerStore REST API has no
// VVol clone endpoint on 4.4 / 5.0 / 5.1. See the ER for the full
// justification and escalation path.

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	log "github.com/dell/csmlog"
	"github.com/dell/gopowerstore"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/record"
)

// --- Import-specific parameter keys and event reasons ---------------------

const (
	// KeyImportPrefix is the prefix of every volume-import key. PVC labels
	// with this prefix are never merged into CSI request parameters, so a
	// label can never set an import key.
	KeyImportPrefix = "import.storage.dell.com/"

	// KeyImportVolumeName is the PVC annotation that names the PowerStore
	// source volume to be imported. The CreateVolume interceptor reads it
	// from the PVC object and forwards it into the CSI request parameters.
	//
	// Final key name is subject to confirmation with Red Hat MTV per
	// BR-47246 open question Q3; if Red Hat requires a different key,
	// this constant and the forklift PowerStore resolver must change together.
	KeyImportVolumeName = KeyImportPrefix + "volumeName"

	// KeyImportEnabled is a StorageClass parameter. Imports are only
	// honoured when it is literally "true" (case-insensitive) — anything
	// else, including absence, is a hard reject (FR-8, Req-SEC-I-5).
	KeyImportEnabled = "import.storage.dell.com/enabled"

	// KeyImportAllowedNamespaces is a StorageClass parameter containing a
	// comma-delimited list of namespaces allowed to use this import-enabled
	// StorageClass. It is mandatory when import is enabled.
	KeyImportAllowedNamespaces = "import.storage.dell.com/allowedNamespaces"

	// KeyImportAllowedSources is a StorageClass parameter containing a
	// newline-delimited list of source volume names allowed to be
	// imported through this StorageClass. If unset, any source volume
	// that passes the other guards is accepted; if set, the annotation
	// value must appear in the list.
	KeyImportAllowedSources = "import.storage.dell.com/allowedSources"

	// KeyImportAllowMappedSource is an optional StorageClass parameter. When
	// "true", a source volume that still has a PowerStore host mapping is
	// cloned with a Warning event instead of being rejected (FR-9). Intended
	// for StorageClasses used by MTV cold migration, where the source VM is
	// powered off before the import PVC is created but the RDM LUN stays
	// mapped to the ESXi host.
	KeyImportAllowMappedSource = "import.storage.dell.com/allowMappedSource"
)

const (
	// EventReasonVolumeImportStarted — import annotation detected, gate
	// passed, source lookup beginning.
	EventReasonVolumeImportStarted = "VolumeImportStarted"
	// EventReasonVolumeImportSucceeded — clone completed, PV bound.
	EventReasonVolumeImportSucceeded = "VolumeImportSucceeded"
	// EventReasonVolumeImportFailed — array-side failure (source not
	// found, clone error, API failure).
	EventReasonVolumeImportFailed = "VolumeImportFailed"
	// EventReasonVolumeImportValidationFailed — request-side failure
	// discovered after the gate passed (empty annotation, unsupported
	// volume type, active host mapping).
	EventReasonVolumeImportValidationFailed = "VolumeImportValidationFailed"
	// EventReasonVolumeImportRejected — FR-8 gate rejection (StorageClass
	// not opted in, source not on allowlist) or FR-10 protocol rejection.
	EventReasonVolumeImportRejected = "VolumeImportRejected"
	// EventReasonVolumeImportSourceMapped — the source is still host-mapped
	// and was cloned anyway because the StorageClass allows it (FR-9).
	EventReasonVolumeImportSourceMapped = "VolumeImportSourceMapped"
)

// --- Pure helpers --------------------------------------------------------

// HasImportAnnotation reports whether the import annotation key is present
// in the CSI request parameters, regardless of its value.
func HasImportAnnotation(params map[string]string) bool {
	_, ok := params[KeyImportVolumeName]
	return ok
}

// IsImportRequest reports whether the CSI parameters carry a non-empty
// import.storage.dell.com/volumeName annotation value.
func IsImportRequest(params map[string]string) bool {
	return strings.TrimSpace(params[KeyImportVolumeName]) != ""
}

// ImportSourceName returns the trimmed source-volume name from the
// annotation. It is only meaningful when IsImportRequest is true.
func ImportSourceName(params map[string]string) string {
	return strings.TrimSpace(params[KeyImportVolumeName])
}

// ParseAllowedNamespaces normalises the StorageClass allowedNamespaces
// value. Entries are comma-delimited per the ER. Empty/whitespace entries
// are dropped. An empty result means "missing or invalid allowlist".
func ParseAllowedNamespaces(raw string) []string {
	if raw == "" {
		return nil
	}
	out := make([]string, 0, 4)
	for _, part := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// IsNamespaceAllowed returns true if namespace appears in allowed; a nil
// allowed slice means "missing allowlist".
func IsNamespaceAllowed(namespace string, allowed []string) bool {
	if len(allowed) == 0 {
		return false
	}
	for _, s := range allowed {
		if s == namespace {
			return true
		}
	}
	return false
}

// IsImportEnabledStorageClass reports whether the StorageClass has
// explicitly opted in to the volume-import path. Any value other than
// "true" (case-insensitive) is treated as not opted in.
func IsImportEnabledStorageClass(params map[string]string) bool {
	return strings.EqualFold(strings.TrimSpace(params[KeyImportEnabled]), "true")
}

// IsMappedSourceAllowed reports whether the StorageClass accepts a source
// volume that still has a host mapping (FR-9).
func IsMappedSourceAllowed(params map[string]string) bool {
	return strings.EqualFold(strings.TrimSpace(params[KeyImportAllowMappedSource]), "true")
}

// parseAllowedSources normalises the StorageClass allowedSources value.
// Entries are newline-delimited per the ER (phase-plan "newline-delimited,
// not comma-separated"). Empty/whitespace entries are dropped. An empty
// result means "no allowlist configured".
func parseAllowedSources(raw string) []string {
	if raw == "" {
		return nil
	}
	out := make([]string, 0, 4)
	for _, line := range strings.Split(raw, "\n") {
		if v := strings.TrimSpace(line); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// isSourceAllowed returns true if sourceName appears in allowed; a nil
// allowed slice means "no allowlist, accept anything".
func isSourceAllowed(sourceName string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, s := range allowed {
		if s == sourceName {
			return true
		}
	}
	return false
}

// --- Gate / validation outcomes ------------------------------------------

// ImportRejectReason categorises why an import attempt was refused. The
// value maps 1:1 to a Kubernetes event reason + message so callers can
// stay dumb and just forward it to the EventRecorder.
type ImportRejectReason string

const (
	// RejectStorageClassNotEnabled — FR-8.1
	RejectStorageClassNotEnabled ImportRejectReason = "StorageClassNotEnabled"
	// RejectAllowedNamespacesMissing — FR-8.2
	RejectAllowedNamespacesMissing ImportRejectReason = "AllowedNamespacesMissing"
	// RejectNamespaceNotAllowlisted — FR-8.2
	RejectNamespaceNotAllowlisted ImportRejectReason = "NamespaceNotAllowlisted"
	// RejectEmptyAnnotation — FR-1.1 / AC-005
	RejectEmptyAnnotation ImportRejectReason = "EmptyAnnotation"
	// RejectSourceNotAllowlisted — FR-8.3
	RejectSourceNotAllowlisted ImportRejectReason = "SourceNotAllowlisted"
	// RejectUnsupportedProtocol — FR-10
	RejectUnsupportedProtocol ImportRejectReason = "UnsupportedProtocol"
	// RejectUnsupportedVolumeType — FR-2.2
	RejectUnsupportedVolumeType ImportRejectReason = "UnsupportedVolumeType"
	// RejectSourceMapped — FR-9
	RejectSourceMapped ImportRejectReason = "SourceMapped"
	// RejectCloneNameConflict — FR-3.2: a volume with the clone name exists
	// but was not cloned from the requested source.
	RejectCloneNameConflict ImportRejectReason = "CloneNameConflict"
	// RejectArrayIDMissing — FR-1.2: the import StorageClass does not name
	// the array the source volume lives on.
	RejectArrayIDMissing ImportRejectReason = "ArrayIDMissing"
	// RejectReplicationEnabled — FR-1.2: replication is not supported for
	// imported volumes.
	RejectReplicationEnabled ImportRejectReason = "ReplicationEnabled"
	// RejectContentSourceConflict — FR-1.2: the PVC also has a dataSource.
	RejectContentSourceConflict ImportRejectReason = "ContentSourceConflict"
)

// ImportRejection is produced by the gate when an import must be refused
// before any PowerStore API call. It carries the Kubernetes event reason
// and a human-readable message safe to surface on the PVC.
type ImportRejection struct {
	Reason  ImportRejectReason
	Event   string // Kubernetes event reason (always VolumeImportRejected)
	Message string // Human-readable message
}

func (r *ImportRejection) Error() string { return r.Message }

// --- Gate implementations ------------------------------------------------

// EvaluateImportGate enforces FR-8. It MUST be called before the driver
// makes any PowerStore API call on behalf of an import request.
//
//   - params           : CSI CreateVolumeRequest.Parameters (which already
//     carry the StorageClass params + the forwarded exact import annotation)
//   - importNamespace  : the PVC namespace
//   - importSourceName : the resolved annotation value.
//
// Returns nil if the gate passes, otherwise a non-nil *ImportRejection.
func EvaluateImportGate(params map[string]string, importNamespace, importSourceName string) *ImportRejection {
	if !IsImportEnabledStorageClass(params) {
		return &ImportRejection{
			Reason: RejectStorageClassNotEnabled,
			Event:  EventReasonVolumeImportRejected,
			Message: fmt.Sprintf(
				"Volume import rejected: StorageClass is not import-enabled. "+
					"Set parameter %q to %q on the StorageClass to enable imports.",
				KeyImportEnabled, "true"),
		}
	}

	allowedNamespaces := ParseAllowedNamespaces(params[KeyImportAllowedNamespaces])
	if len(allowedNamespaces) == 0 {
		return &ImportRejection{
			Reason:  RejectAllowedNamespacesMissing,
			Event:   EventReasonVolumeImportRejected,
			Message: fmt.Sprintf("Volume import rejected: import-enabled StorageClass must set %q.", KeyImportAllowedNamespaces),
		}
	}
	if !IsNamespaceAllowed(importNamespace, allowedNamespaces) {
		return &ImportRejection{
			Reason: RejectNamespaceNotAllowlisted,
			Event:  EventReasonVolumeImportRejected,
			Message: fmt.Sprintf(
				"Volume import rejected: namespace %q is not permitted to import volumes.",
				importNamespace),
		}
	}

	allowed := parseAllowedSources(params[KeyImportAllowedSources])
	if !isSourceAllowed(importSourceName, allowed) {
		return &ImportRejection{
			Reason: RejectSourceNotAllowlisted,
			Event:  EventReasonVolumeImportRejected,
			Message: fmt.Sprintf(
				"Volume import rejected: source volume %q is not on the import allowlist for this StorageClass.",
				importSourceName),
		}
	}
	return nil
}

// EvaluateImportRequest enforces FR-1.2: it rejects import requests the
// import path cannot honour. It runs after the FR-8 gate and before any
// PowerStore API call.
//
//   - The StorageClass must set arrayID: the annotation carries only a volume
//     name, so without it the source would be looked up on the default or a
//     zone-selected array and a same-named volume on another array could be
//     cloned.
//   - Replication is not supported: the import path does not create
//     replicated volumes, so a replication-enabled StorageClass is rejected
//     instead of silently provisioning a non-replicated clone.
//   - A PVC dataSource is rejected: the request cannot honour two sources.
func EvaluateImportRequest(req *csi.CreateVolumeRequest, replicationEnabledKey string) *ImportRejection {
	params := req.GetParameters()
	switch {
	case strings.TrimSpace(params[identifiers.KeyArrayID]) == "":
		return &ImportRejection{
			Reason: RejectArrayIDMissing,
			Event:  EventReasonVolumeImportRejected,
			Message: fmt.Sprintf("Volume import rejected: an import-enabled StorageClass must set %q to the array that holds the source volume.",
				identifiers.KeyArrayID),
		}
	case params[replicationEnabledKey] == "true":
		return &ImportRejection{
			Reason:  RejectReplicationEnabled,
			Event:   EventReasonVolumeImportRejected,
			Message: "Volume import rejected: replication is not supported for volume import. Use an import StorageClass without replication.",
		}
	case req.GetVolumeContentSource() != nil:
		return &ImportRejection{
			Reason:  RejectContentSourceConflict,
			Event:   EventReasonVolumeImportValidationFailed,
			Message: "Volume import rejected: the PVC has both an import annotation and a dataSource; only one source is allowed.",
		}
	}
	return nil
}

// EvaluateImportProtocol enforces the FR-10 runtime gate: NFS
// StorageClasses are rejected because the import path clones block
// volumes only.
//
// `protocol` is the value selected earlier in CreateVolume: "nfs" for
// file StorageClasses and "scsi" for every block StorageClass. The block
// transport (iSCSI, FC, NVMe/TCP, NVMe/FC) is not known at CreateVolume
// time — it comes from the array's blockProtocol setting and, with AUTO,
// is chosen per node at attach time. Every block transport is therefore
// accepted; validation scope is reported by ImportTransportWarning, never
// enforced here.
func EvaluateImportProtocol(protocol string) *ImportRejection {
	if strings.EqualFold(protocol, "nfs") {
		return &ImportRejection{
			Reason:  RejectUnsupportedProtocol,
			Event:   EventReasonVolumeImportRejected,
			Message: "Volume import rejected: NFS StorageClasses are not supported for import. Only block protocols are supported.",
		}
	}
	return nil
}

// ImportTransportWarning returns a non-empty, non-blocking warning when the
// array is explicitly configured for a block transport that is supported but
// not validated for import (FC, NVMe/FC). Volume import is validated on
// iSCSI and NVMe/TCP only; other block transports are never blocked because
// the clone is an ordinary block volume, but operators are told the
// configuration is not validated. AUTO, ISCSI, NVMETCP and NONE return "".
func ImportTransportWarning(blockProtocol identifiers.TransportType) string {
	switch blockProtocol {
	case identifiers.FcTransport, identifiers.NVMEFCTransport:
		return fmt.Sprintf(
			"array blockProtocol is %s; volume import is validated on iSCSI and NVMe/TCP only", blockProtocol)
	default:
		return ""
	}
}

// --- Source lookup + consistency guard (FR-2 / FR-9) ---------------------

// ImportSourceClient is the slice of the PowerStore client surface the
// import path actually uses. It exists so unit tests can inject a stub
// without pulling in the full gopowerstore mocks.
type ImportSourceClient interface {
	GetVolumeByName(ctx context.Context, name string) (gopowerstore.Volume, error)
	GetHostVolumeMappingByVolumeID(ctx context.Context, volumeID string) ([]gopowerstore.HostVolumeMapping, error)
	CloneVolume(ctx context.Context, params *gopowerstore.VolumeClone, volID string) (gopowerstore.CreateResponse, error)
	ModifyVolume(ctx context.Context, modifyParams *gopowerstore.VolumeModify, volID string) (gopowerstore.EmptyResponse, error)
}

// ImportSource is the validated source volume plus the host-mapping
// snapshot used by the consistency guard.
type ImportSource struct {
	Volume       gopowerstore.Volume
	HostMappings []gopowerstore.HostVolumeMapping
}

// ValidateImportSource implements FR-2 + FR-9.
//
// It looks the source up by name, confirms it is a block (non-snapshot)
// volume, and checks host mappings. A mapped source is rejected unless
// allowMapped is true, in which case the mappings are returned so the
// caller can warn. The returned error is one of:
//
//   - *ImportRejection      — request-side rejection (type, FR-9 mapping)
//   - a plain error from the client — surfaced as VolumeImportFailed
//   - nil                   — source is OK to clone
//
// We deliberately do NOT translate gopowerstore errors into gRPC status
// errors here — the caller in CreateVolume owns that translation.
func ValidateImportSource(
	ctx context.Context,
	client ImportSourceClient,
	sourceName string,
	allowMapped bool,
) (*ImportSource, error) {
	if client == nil {
		return nil, errors.New("import: PowerStore client is nil")
	}
	if strings.TrimSpace(sourceName) == "" {
		return nil, &ImportRejection{
			Reason:  RejectEmptyAnnotation,
			Event:   EventReasonVolumeImportValidationFailed,
			Message: "Volume import failed: annotation 'import.storage.dell.com/volumeName' is empty or missing.",
		}
	}

	vol, err := client.GetVolumeByName(ctx, sourceName)
	if err != nil {
		// Pass through — caller categorises NotFound vs other.
		return nil, err
	}
	return validateImportVolume(ctx, client, vol, sourceName, allowMapped)
}

// validateImportVolume runs the FR-2 type check and the FR-9 host-mapping
// guard on a source volume that has already been looked up.
func validateImportVolume(
	ctx context.Context,
	client ImportSourceClient,
	vol gopowerstore.Volume,
	sourceName string,
	allowMapped bool,
) (*ImportSource, error) {
	// Reject anything that is not a Primary/Clone block volume.
	// Snapshots cannot be the source of an "import" in the ER's sense
	// and the ER explicitly scopes NFS/VVol out at design time.
	switch vol.Type {
	case gopowerstore.VolumeTypeEnumPrimary, gopowerstore.VolumeTypeEnumClone:
		// OK
	default:
		return nil, &ImportRejection{
			Reason: RejectUnsupportedVolumeType,
			Event:  EventReasonVolumeImportValidationFailed,
			Message: fmt.Sprintf(
				"Volume import rejected: source volume %q has unsupported type %q; "+
					"only block volumes are supported.",
				sourceName, vol.Type),
		}
	}

	mappings, err := client.GetHostVolumeMappingByVolumeID(ctx, vol.ID)
	if err != nil {
		return nil, err
	}

	if len(mappings) > 0 && !allowMapped {
		return nil, &ImportRejection{
			Reason: RejectSourceMapped,
			Event:  EventReasonVolumeImportValidationFailed,
			Message: fmt.Sprintf(
				"Volume import rejected: source volume %q still has an active host mapping (%s). "+
					"Power off the source VM and unmap the volume on PowerStore, or set %q to %q "+
					"on a StorageClass used only for cold migration, then retry.",
				sourceName, mappedHostSummary(mappings), KeyImportAllowMappedSource, "true"),
		}
	}

	return &ImportSource{Volume: vol, HostMappings: mappings}, nil
}

// mappedHostSummary returns a short, non-sensitive list of the hosts and
// host groups a volume is mapped to.
func mappedHostSummary(mappings []gopowerstore.HostVolumeMapping) string {
	hosts := make([]string, 0, len(mappings))
	for _, m := range mappings {
		switch {
		case m.HostID != "":
			hosts = append(hosts, "host:"+m.HostID)
		case m.HostGroupID != "":
			hosts = append(hosts, "hostgroup:"+m.HostGroupID)
		}
	}
	return strings.Join(hosts, ",")
}

// existingImportClone returns the volume named cloneName, or nil if it does
// not exist. A volume with that name that was not cloned from sourceID is a
// conflict and must never be handed back as the import result. PowerStore
// records a clone's origin in protection_data (source_id/parent_id), while an
// ordinary volume has neither, so a volume without that provenance is also a
// conflict.
func existingImportClone(ctx context.Context, client ImportSourceClient, cloneName, sourceID string) (*gopowerstore.Volume, error) {
	vol, err := client.GetVolumeByName(ctx, cloneName)
	if err != nil || vol.ID == "" {
		return nil, nil
	}
	pd := vol.ProtectionData
	if sourceID == "" {
		if pd.SourceID == "" && pd.ParentID == "" {
			return nil, &ImportRejection{
				Reason:  RejectCloneNameConflict,
				Event:   EventReasonVolumeImportFailed,
				Message: fmt.Sprintf("Volume import failed: volume %q already exists on the array but is not an import clone.", cloneName),
			}
		}
		return &vol, nil
	}
	if pd.SourceID != sourceID && pd.ParentID != sourceID {
		return nil, &ImportRejection{
			Reason:  RejectCloneNameConflict,
			Event:   EventReasonVolumeImportFailed,
			Message: fmt.Sprintf("Volume import failed: volume %q already exists on the array but is not a clone of the requested source.", cloneName),
		}
	}
	return &vol, nil
}

// --- Clone execution (FR-3) ----------------------------------------------

// CloneImportSource clones the validated source volume. The clone's name
// is derived from the PVC-generated request name so retries are
// idempotent via PowerStore's existing name-uniqueness semantics
// (gopowerstore returns VolumeNameIsAlreadyUse, which the caller can
// map to the existing clone via GetVolumeByName). Like any CSI clone, the
// clone carries the PV/PVC metadata from the request parameters.
func CloneImportSource(
	ctx context.Context,
	client ImportSourceClient,
	src *ImportSource,
	cloneName string,
	params map[string]string,
) (gopowerstore.CreateResponse, error) {
	if client == nil || src == nil {
		return gopowerstore.CreateResponse{}, errors.New("import: client or source is nil")
	}
	if strings.TrimSpace(cloneName) == "" {
		return gopowerstore.CreateResponse{}, errors.New("import: clone name is empty")
	}
	name := cloneName
	clone := &gopowerstore.VolumeClone{Name: &name}
	setMetaData(params, clone)
	return client.CloneVolume(ctx, clone, src.Volume.ID)
}

// --- Event helper --------------------------------------------------------

// EmitImportEvent emits a Kubernetes event on the PVC that triggered the
// import attempt. It is a no-op if the recorder is nil, which keeps unit
// tests simple and preserves the existing behavior where the controller
// may run without a recorder in sanity test harnesses.
func EmitImportEvent(
	recorder record.EventRecorder,
	eventType, reason, message, pvcName, pvcNamespace string,
) {
	if recorder == nil {
		return
	}
	if pvcNamespace == "" {
		pvcNamespace = "default"
	}
	objRef := &corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "PersistentVolumeClaim",
		Name:       pvcName,
		Namespace:  pvcNamespace,
	}
	recorder.Event(objRef, eventType, reason, message)
}

// --- CreateVolume integration -------------------------------------------

// handleImportRequest executes the end-to-end import path for an import
// annotation that has already been detected. The caller MUST only invoke
// it when IsImportRequest(req.Parameters) is true.
//
// Returns (response, true, nil) on success; (nil, true, err) on failure;
// (nil, false, nil) when the request is NOT an import — kept for
// symmetry so the caller can write a single-line check.
//
// Idempotency: if a clone named req.Name already exists on the array,
// we return it instead of calling CloneVolume again (BR Req 5, AC-008).
func (s *Service) handleImportRequest(
	ctx context.Context,
	req *csi.CreateVolumeRequest,
	arr *array.PowerStoreArray,
	protocol string,
	sizeInBytes, limitBytes int64,
	topology []*csi.Topology,
	zoneSel *SelectionResult,
) (*csi.CreateVolumeResponse, bool, error) {
	params := req.GetParameters()
	importEnabled := IsImportEnabledStorageClass(params)
	pvcName := params[KeyCSIPVCName]
	pvcNS := params[KeyCSIPVCNamespace]
	sourceName := ImportSourceName(params)
	cloneName := req.GetName()
	logf := log.WithContext(ctx).WithFields(log.Fields{
		log.FieldComponent:      "controller",
		log.FieldOperation:      "CreateVolume.Import",
		log.FieldVolumeName:     cloneName,
		"import_source_name":    sourceName,
		"import_annotation_key": KeyImportVolumeName,
		"import_mode":           "clone",
		"pvc":                   pvcName,
		"pvc_namespace":         pvcNS,
		"array_endpoint":        arr.Endpoint,
	})
	if !HasImportAnnotation(params) {
		if importEnabled {
			msg := fmt.Sprintf("Volume import rejected: the PVC has no %q annotation, but its StorageClass is import-enabled. "+
				"Add the annotation, or use a StorageClass without import enabled for normal provisioning.",
				KeyImportVolumeName)
			EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning, EventReasonVolumeImportRejected, msg, pvcName, pvcNS)
			logf.Warn(msg)
			return nil, true, status.Error(codes.FailedPrecondition, msg)
		}
		return nil, false, nil
	}
	logf.Info("volume-import request detected")
	if sourceName == "" {
		msg := "Volume import failed: annotation 'import.storage.dell.com/volumeName' is empty or missing. Ensure the PVC has a valid import annotation."
		EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning, EventReasonVolumeImportValidationFailed, msg, pvcName, pvcNS)
		logf.Warn(msg)
		return nil, true, status.Error(codes.FailedPrecondition, msg)
	}

	// FR-8 security gate.
	if rej := EvaluateImportGate(params, pvcNS, sourceName); rej != nil {
		EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning, rej.Event, rej.Message, pvcName, pvcNS)
		logf.WithFields(log.Fields{"import_gate_result": string(rej.Reason)}).Warn(rej.Message)
		return nil, true, status.Error(codes.FailedPrecondition, rej.Message)
	}

	// FR-1.2 request constraints.
	if rej := EvaluateImportRequest(req, s.WithRP(KeyReplicationEnabled)); rej != nil {
		EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning, rej.Event, rej.Message, pvcName, pvcNS)
		logf.WithFields(log.Fields{"import_gate_result": string(rej.Reason)}).Warn(rej.Message)
		return nil, true, status.Error(codes.FailedPrecondition, rej.Message)
	}

	// FR-10 protocol boundary.
	if rej := EvaluateImportProtocol(protocol); rej != nil {
		EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning, rej.Event, rej.Message, pvcName, pvcNS)
		logf.WithFields(log.Fields{"import_gate_result": string(rej.Reason)}).Warn(rej.Message)
		return nil, true, status.Error(codes.FailedPrecondition, rej.Message)
	}

	startMsg := fmt.Sprintf("Volume import starting: source %q, StorageClass gate passed.", sourceName)
	if warn := ImportTransportWarning(arr.BlockProtocol); warn != "" {
		logf.WithFields(log.Fields{"block_protocol": string(arr.BlockProtocol)}).Warn(warn)
		startMsg += " Note: " + warn + "."
	}
	EmitImportEvent(s.EventRecorder, corev1.EventTypeNormal,
		EventReasonVolumeImportStarted, startMsg, pvcName, pvcNS)

	client := arr.GetClient()
	// FR-3.2 / BR Req 5: a retry after the clone was created must return that
	// clone even if the source has since been mapped, renamed or deleted, so
	// the clone is looked up before the source is validated. When the source
	// still exists, its ID pins the clone's provenance.
	sourceVol, srcErr := client.GetVolumeByName(ctx, sourceName)
	if srcErr != nil {
		if apiErr, ok := srcErr.(gopowerstore.APIError); !ok || !apiErr.NotFound() {
			return nil, true, s.failImport(srcErr, sourceName, arr, pvcName, pvcNS, logf)
		}
	}
	clone, err := existingImportClone(ctx, client, cloneName, sourceVol.ID)
	if err != nil {
		return nil, true, s.failImport(err, sourceName, arr, pvcName, pvcNS, logf)
	}
	if clone != nil {
		logf.WithFields(log.Fields{"import_clone_id": clone.ID}).Info("import idempotent: existing clone found by name")
		// An earlier attempt may have created the clone but failed to expand it.
		capacity := max(sizeInBytes, clone.Size)
		if err := s.expandImportClone(ctx, client, clone, capacity, cloneName, pvcName, pvcNS, logf); err != nil {
			return nil, true, err
		}
		return s.buildImportResponse(ctx, req, arr, clone.ID, protocol, capacity, sourceName, topology, zoneSel), true, nil
	}
	if srcErr != nil {
		return nil, true, s.failImport(srcErr, sourceName, arr, pvcName, pvcNS, logf)
	}

	// FR-2 + FR-9 — validate the source and consistency guard.
	src, err := validateImportVolume(ctx, client, sourceVol, sourceName, IsMappedSourceAllowed(params))
	if err != nil {
		return nil, true, s.failImport(err, sourceName, arr, pvcName, pvcNS, logf)
	}
	// Req-SEC-I-3: source volume UUIDs are logged at Debug level only.
	logf.WithFields(log.Fields{"import_source_id": src.Volume.ID}).Debug("volume-import source resolved")
	consistencyResult := "unmapped"
	if len(src.HostMappings) > 0 {
		consistencyResult = "mapped"
	}
	logf = logf.WithFields(log.Fields{"import_consistency_result": consistencyResult})
	logf.WithFields(log.Fields{"import_gate_result": "pass"}).Info("volume-import gate and consistency guard passed")
	if len(src.HostMappings) > 0 {
		msg := fmt.Sprintf("Volume import: source volume %q is still mapped (%s); cloning because the StorageClass sets %q. "+
			"The source VM must be powered off.", sourceName, mappedHostSummary(src.HostMappings), KeyImportAllowMappedSource)
		EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning, EventReasonVolumeImportSourceMapped, msg, pvcName, pvcNS)
		logf.Warn(msg)
	}
	if limitBytes > 0 && src.Volume.Size > limitBytes {
		msg := fmt.Sprintf("Volume import failed: source volume %q is %d bytes, which exceeds the requested limit of %d bytes.", sourceName, src.Volume.Size, limitBytes)
		EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning, EventReasonVolumeImportFailed, msg, pvcName, pvcNS)
		logf.Warn(msg)
		return nil, true, status.Error(codes.OutOfRange, msg)
	}

	// FR-3 — clone, named after the request so CSI retries are idempotent.
	resp, cloneErr := CloneImportSource(ctx, client, src, cloneName, params)
	if apiErr, ok := cloneErr.(gopowerstore.APIError); ok && apiErr.VolumeNameIsAlreadyUse() {
		// Lost a race with a concurrent retry — reuse its clone.
		if clone, err = existingImportClone(ctx, client, cloneName, src.Volume.ID); err != nil {
			return nil, true, s.failImport(err, sourceName, arr, pvcName, pvcNS, logf)
		}
		if clone != nil {
			cloneErr = nil
		}
	} else if cloneErr == nil {
		clone = &gopowerstore.Volume{ID: resp.ID, Size: src.Volume.Size}
	}
	if cloneErr != nil || clone == nil {
		msg := fmt.Sprintf("Volume import failed: clone of %q failed: %v", sourceName, cloneErr)
		EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning, EventReasonVolumeImportFailed, msg, pvcName, pvcNS)
		logf.Error(msg)
		return nil, true, status.Error(codes.Internal, msg)
	}

	// A clone inherits the source size. It can grow to the requested size
	// but never shrink, so the reported capacity is the larger of the two.
	capacity := max(sizeInBytes, src.Volume.Size, clone.Size)
	if err := s.expandImportClone(ctx, client, clone, capacity, cloneName, pvcName, pvcNS, logf); err != nil {
		return nil, true, err
	}

	logf.WithFields(log.Fields{"import_clone_id": clone.ID, "capacity_bytes": capacity}).
		Info("volume-import clone succeeded")
	EmitImportEvent(s.EventRecorder, corev1.EventTypeNormal,
		EventReasonVolumeImportSucceeded,
		fmt.Sprintf("Volume %q imported from source %q (clone id %s). The source volume and its host mappings are unchanged; "+
			"to roll back, power the source VM back on and delete this PVC.", cloneName, sourceName, clone.ID),
		pvcName, pvcNS)

	return s.buildImportResponse(ctx, req, arr, clone.ID, protocol, capacity, sourceName, topology, zoneSel), true, nil
}

// expandImportClone grows the clone to capacity when it is smaller.
func (s *Service) expandImportClone(ctx context.Context, client ImportSourceClient, clone *gopowerstore.Volume, capacity int64,
	cloneName, pvcName, pvcNS string, logf *log.CsmLog,
) error {
	if clone.Size >= capacity {
		return nil
	}
	if _, err := client.ModifyVolume(ctx, &gopowerstore.VolumeModify{Size: capacity}, clone.ID); err != nil {
		msg := fmt.Sprintf("Volume import failed: could not expand clone %q to %d bytes: %v", cloneName, capacity, err)
		EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning, EventReasonVolumeImportFailed, msg, pvcName, pvcNS)
		logf.Error(msg)
		return status.Error(codes.Internal, msg)
	}
	return nil
}

// failImport converts a ValidateImportSource error into a status.Error,
// emitting the right PVC event along the way.
func (s *Service) failImport(err error, sourceName string, arr *array.PowerStoreArray, pvcName, pvcNS string, logf *log.CsmLog) error {
	// Rejection path — already carries a safe message + event reason.
	var rej *ImportRejection
	if errors.As(err, &rej) {
		EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning, rej.Event, rej.Message, pvcName, pvcNS)
		logf.Warn(rej.Message)
		return status.Error(codes.FailedPrecondition, rej.Message)
	}
	// Array-side error path.
	if apiErr, ok := err.(gopowerstore.APIError); ok && apiErr.NotFound() {
		msg := fmt.Sprintf("Volume import failed: source volume %q was not found on array %q (%s). Verify the annotation value is correct.", sourceName, arr.GetGlobalID(), arr.Endpoint)
		EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning,
			EventReasonVolumeImportFailed, msg, pvcName, pvcNS)
		logf.Warn(msg)
		return status.Error(codes.NotFound, msg)
	}
	msg := fmt.Sprintf("Volume import failed for source %q on array %q (%s): %v", sourceName, arr.GetGlobalID(), arr.Endpoint, err)
	EmitImportEvent(s.EventRecorder, corev1.EventTypeWarning,
		EventReasonVolumeImportFailed, msg, pvcName, pvcNS)
	logf.Error(msg)
	return status.Error(codes.Internal, msg)
}

// buildImportResponse constructs the final CSI response for a successful
// import, matching the standard CreateVolume path's volumeHandle format
// (<id>/<globalID>/<protocol>) and surfacing a few import-specific
// VolumeContext keys for operator visibility.
func (s *Service) buildImportResponse(ctx context.Context, req *csi.CreateVolumeRequest, arr *array.PowerStoreArray, cloneID, protocol string, size int64, sourceName string, topology []*csi.Topology, zoneSel *SelectionResult) *csi.CreateVolumeResponse {
	vol := getCSIVolume(cloneID, size)
	// GetServiceTag looks the volume up on the array, so it needs the bare
	// clone ID, as in the standard CreateVolume path.
	serviceTag := GetServiceTag(ctx, req, arr, cloneID, protocol)
	vol.VolumeId = cloneID + "/" + arr.GetGlobalID() + "/" + protocol
	vol.VolumeContext = req.Parameters
	if vol.VolumeContext == nil {
		vol.VolumeContext = map[string]string{}
	}
	vol.VolumeContext[identifiers.KeyArrayID] = arr.GetGlobalID()
	vol.VolumeContext[identifiers.KeyArrayVolumeName] = req.Name
	vol.VolumeContext[identifiers.KeyProtocol] = protocol
	vol.VolumeContext[identifiers.KeyServiceTag] = serviceTag
	vol.VolumeContext[KeyImportVolumeName] = sourceName
	if zoneSel != nil && s.zoneTopologyKey != "" {
		vol.VolumeContext[identifiers.KeyZone] = arr.Zone
		vol.VolumeContext[identifiers.KeyZoneSystemGlobalID] = arr.GetGlobalID()
	}
	vol.AccessibleTopology = topology
	if zoneSel != nil {
		s.reportZoneSelection(ctx, req.Parameters, zoneSel)
	}
	return &csi.CreateVolumeResponse{Volume: vol}
}
