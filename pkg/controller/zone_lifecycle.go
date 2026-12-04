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

package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	log "github.com/dell/csmlog"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Zone lifecycle event reason constants.
const (
	// EventReasonReloadFailed is emitted as a Warning when a hot-reload of the array
	// configuration fails. The driver retains the previous valid configuration (CG-5).
	EventReasonReloadFailed = "PowerStoreConfigReloadFailed"

	// EventReasonZoneEntryRemoved is emitted when a system's zone field is cleared (zone-field-only
	// removal) or the entire entry is removed from the config. The system stays active/unzoned for
	// zone-field removal; a hard warning is emitted if PVs exist on a fully removed system (FG-04).
	EventReasonZoneEntryRemoved = "PowerStoreZoneEntryRemoved"

	// EventReasonOrphanedPVs is emitted when a system leaves its zone on hot-reload and existing
	// PVs are found on that system (Q13).
	EventReasonOrphanedPVs = "PowerStoreOrphanedPVsOnZoneChange"

	// EventReasonZoneToZoneMove is emitted when a system's zone field is changed from one non-empty
	// zone to another non-empty zone (FG-11).
	EventReasonZoneToZoneMove = "PowerStoreSystemZoneChanged"
)

// ZoneAwareReload updates the array configuration and handles zone lifecycle events.
//
// CG-5: on any reload failure the previous valid configuration is retained, the error is logged
// at ERROR level, a Warning Kubernetes event is emitted, and the driver does NOT terminate.
//
// On success the method compares the previous and new array sets and emits Warning Kubernetes
// events for any of the following zone lifecycle transitions:
//   - System moved from one zone to another (FG-11)
//   - System's zone field cleared (zone-field-only removal, FG-04)
//   - System fully removed from config while PVs exist on it (FG-04)
//   - System removed from its zone while PVs exist on it (orphaned-PV warning, Q13)
func (s *Service) ZoneAwareReload(configPath string, f fs.Interface, metricsRegistry *prometheus.Registry) error {
	prev := s.Arrays()

	var reg prometheus.Registerer
	if metricsRegistry != nil {
		reg = metricsRegistry
	}

	if err := s.UpdateArrays(configPath, f, reg); err != nil {
		log.WithFields(log.Fields{
			log.FieldComponent: "controller",
			log.FieldOperation: "ZoneAwareReload",
			log.FieldError:     err.Error(),
		}).Error("zone-config reload failed; retaining previous valid configuration")
		s.emitDriverSelfEvent(corev1.EventTypeWarning, EventReasonReloadFailed,
			fmt.Sprintf("Array config reload failed, retaining previous configuration: %s", err))
		return err
	}

	// FR-1-A (FG-09): emit one Warning K8s event per zone rejected by protocol-homogeneity
	// validation. UpdateArrays stores the rejected zone names in Locker.lastRejectedZones so
	// the caller (which holds the EventRecorder) can emit the events on their behalf.
	s.emitZoneValidationFailedEvents()

	curr := s.Arrays()

	// FR-3 / concurrency: rebuild zone pools immediately after the new array map is published
	// by UpdateArrays. Doing this inside ZoneAwareReload minimises the window during which
	// s.Arrays() returns new arrays but ZonePoolMgr still holds the old pool membership.
	// RefreshCapacity is still called separately by the caller after this returns.
	if s.ZonePoolMgr != nil {
		s.ZonePoolMgr.BuildPools(curr)
	}

	s.emitZoneActivationEventIfNeeded()
	s.emitZoneLifecycleEvents(prev, curr)
	// FR-1-D (CG-CERT): re-emit TLS skip warnings after a successful reload so that any newly
	// added systems with skipCertificateValidation: true receive the required Warning event.
	// emitInsecureTLSEvents is idempotent (nil-checks the recorder) so this is always safe.
	s.emitInsecureTLSEvents()
	return nil
}

// emitZoneLifecycleEvents compares the previous and current array maps and emits Warning K8s
// events for zone lifecycle transitions: zone-to-zone moves (FG-11), zone-field-only removals
// (FG-04), full entry removals with existing PVs (FG-04), and orphaned-PV warnings (Q13).
func (s *Service) emitZoneLifecycleEvents(prev, curr map[string]*array.PowerStoreArray) {
	if s.EventRecorder == nil {
		return
	}

	var kubeclient kubernetes.Interface
	if k8sutils.Kubeclient != nil {
		kubeclient = k8sutils.Kubeclient.Clientset
	}

	for globalID, prevArr := range prev {
		newArr, exists := curr[globalID]

		if !exists {
			// Full entry removed (FG-04).
			pvNames := listPVsForSystem(kubeclient, globalID)
			if len(pvNames) > 0 {
				s.emitDriverSelfEvent(corev1.EventTypeWarning, EventReasonZoneEntryRemoved,
					fmt.Sprintf("PowerStore system %q removed from config but %d PV(s) still reference it: %s",
						globalID, len(pvNames), strings.Join(pvNames, ", ")))
			}
			continue
		}

		prevZone := prevArr.Zone
		newZone := newArr.Zone

		switch {
		case prevZone != "" && newZone != "" && prevZone != newZone:
			// Zone-to-zone move (FG-11): system moved from one zone to another.
			pvNames := listPVsForSystem(kubeclient, globalID)
			s.emitDriverSelfEvent(corev1.EventTypeWarning, EventReasonZoneToZoneMove,
				fmt.Sprintf("PowerStore system %q moved from zone %q to zone %q; %d existing PV(s) retain their original zone/NodeAffinity",
					globalID, prevZone, newZone, len(pvNames)))

		case prevZone != "" && newZone == "":
			// Zone-field-only removal or FG-09 last-known-good restore keeps zone,
			// so Zone=="" after reload means the user deliberately cleared it (FG-04).
			pvNames := listPVsForSystem(kubeclient, globalID)
			if len(pvNames) > 0 {
				// Orphaned PVs: system left its zone while PVs exist on it (Q13, FG-04).
				s.emitDriverSelfEvent(corev1.EventTypeWarning, EventReasonOrphanedPVs,
					fmt.Sprintf("PowerStore system %q removed from zone %q; %d PV(s) on this system may be orphaned: %s",
						globalID, prevZone, len(pvNames), strings.Join(pvNames, ", ")))
			} else {
				s.emitDriverSelfEvent(corev1.EventTypeWarning, EventReasonZoneEntryRemoved,
					fmt.Sprintf("PowerStore system %q zone field cleared (was %q); system remains active as unzoned",
						globalID, prevZone))
			}
		}
	}
}

// ---------------------------------------------------------------------------
// FR-2 / CG-1: zone-based array selection for CreateVolume
// ---------------------------------------------------------------------------

// isZoneConfigActive returns true when at least one configured array has a non-empty Zone field.
// Used by CreateVolume to decide whether to route via zone topology rather than the default array.
func (s *Service) isZoneConfigActive() bool {
	for _, arr := range s.Arrays() {
		if arr.Zone != "" {
			return true
		}
	}
	return false
}

// hasZoneTopologyInRequest returns true when the given AccessibilityRequirements contains
// the configured zone topology key in either Preferred or Requisite segments.
//
// FR-7-A / AC-008: zone routing only fires when zone topology is present in the request.
// Pre-existing unzoned StorageClasses (no zone topology in AR) fall through to DefaultArray.
// Checking Requisite as well as Preferred handles topology-only-in-requisite configurations
// (e.g. Immediate binding with allowedTopologies that produces only Requisite entries).
func (s *Service) hasZoneTopologyInRequest(ar *csi.TopologyRequirement) bool {
	if ar == nil {
		return false
	}
	for _, topo := range ar.GetPreferred() {
		if topo == nil {
			continue
		}
		if _, ok := topo.Segments[s.zoneTopologyKey]; ok {
			return true
		}
	}
	for _, topo := range ar.GetRequisite() {
		if topo == nil {
			continue
		}
		if _, ok := topo.Segments[s.zoneTopologyKey]; ok {
			return true
		}
	}
	return false
}

// storageClassHasZoneTopology reports whether the StorageClass of the PVC being provisioned
// declares allowedTopologies on the configured zone topology key (Q3, FG-01).
//
// The CreateVolume AccessibilityRequirements cannot answer this question: the external-provisioner
// fills Requisite from the cluster's node topologies whenever the StorageClass has no
// allowedTopologies, so zone segments are present for every request once nodes publish the zone
// key. The StorageClass is therefore resolved from the PVC identified by the
// --extra-create-metadata parameters (PVC -> spec.storageClassName -> StorageClass).
//
// The answer is "no conflict" (false, nil) only when the metadata is confirmed absent, that is,
// there is nothing to look up: no Kubernetes client, no PVC name or namespace in the request, or a
// PVC that names no StorageClass. Existing arrayID StorageClasses on such requests keep working.
//
// Any failure of a lookup that was attempted is returned as an error, whatever its cause (API
// timeout, connection error, server error, a PVC or StorageClass the API reports as not found, or
// access denied). The conflict cannot be ruled out in those cases, and treating them as "no
// conflict" would let a StorageClass that sets both arrayID and zone allowedTopologies bypass the
// mutual-exclusion contract. The caller maps this error to a retriable gRPC Unavailable.
func (s *Service) storageClassHasZoneTopology(ctx context.Context, params map[string]string) (bool, error) {
	pvcName, namespace := params[KeyCSIPVCName], params[KeyCSIPVCNamespace]
	if pvcName == "" || namespace == "" || k8sutils.Kubeclient == nil || k8sutils.Kubeclient.Clientset == nil {
		return false, nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, pvcLookupTimeout)
	defer cancel()
	clientset := k8sutils.Kubeclient.Clientset
	pvc, err := clientset.CoreV1().PersistentVolumeClaims(namespace).Get(lookupCtx, pvcName, metav1.GetOptions{})
	if err != nil {
		return false, fmt.Errorf("cannot resolve PVC %s/%s to check StorageClass allowedTopologies: %w", namespace, pvcName, err)
	}
	if pvc.Spec.StorageClassName == nil || *pvc.Spec.StorageClassName == "" {
		return false, nil
	}
	scName := *pvc.Spec.StorageClassName
	sc, err := clientset.StorageV1().StorageClasses().Get(lookupCtx, scName, metav1.GetOptions{})
	if err != nil {
		return false, fmt.Errorf("cannot resolve StorageClass %q to check allowedTopologies: %w", scName, err)
	}
	for _, term := range sc.AllowedTopologies {
		for _, expr := range term.MatchLabelExpressions {
			if expr.Key == s.zoneTopologyKey {
				return true, nil
			}
		}
	}
	return false, nil
}

// extractZoneFromAccessibilityRequirements extracts the zone value from an AccessibilityRequirements
// object using the configured zone topology key (s.zoneTopologyKey). Preferred topology is searched
// first; Requisite is the fallback, matching hasZoneTopologyInRequest, so a request that carries the
// zone only in Requisite is not rejected after passing the routing gate.
//
// Returns:
//   - the zone string if found in the Preferred segments, otherwise in the Requisite segments
//   - gRPC InvalidArgument (NG-3) if zone config is active but no zone segment is present
func (s *Service) extractZoneFromAccessibilityRequirements(ar *csi.TopologyRequirement) (string, error) {
	if ar == nil {
		return "", status.Errorf(codes.InvalidArgument,
			"zone config is active but no AccessibilityRequirements provided; "+
				"set volumeBindingMode: WaitForFirstConsumer and ensure the StorageClass uses "+
				"zone topology key %q", s.zoneTopologyKey)
	}
	for _, topologies := range [][]*csi.Topology{ar.GetPreferred(), ar.GetRequisite()} {
		for _, topo := range topologies {
			if topo == nil {
				continue
			}
			if zone, ok := topo.Segments[s.zoneTopologyKey]; ok && zone != "" {
				return zone, nil
			}
		}
	}
	return "", status.Errorf(codes.InvalidArgument,
		"zone config is active but request contains no %q topology segment; "+
			"ensure the node has the zone label and the StorageClass uses WaitForFirstConsumer",
		s.zoneTopologyKey)
}

// selectArrayByZone selects a system for the given zone without node connectivity information.
// Used by non-CreateVolume paths (e.g. ControllerPublishVolume zone checks). See selectArrayByZoneDetailed.
func (s *Service) selectArrayByZone(zone string) (*array.PowerStoreArray, error) {
	arr, _, err := s.selectArrayByZoneDetailed(zone, 0, nil)
	return arr, err
}

// selectArrayByZoneDetailed selects a system for the given zone and returns the full decision
// record. Every zone known to the ZonePoolManager - pooled (FR-3) or dedicated single-system
// (FR-2) - goes through the same availability gate, so unreachable or at-capacity systems are
// skipped with failover and a fully unavailable zone returns the identical
// *AllSystemsUnavailableError (FG-20). requestedBytes drives the per-request at-capacity check
// (FG-16). conn carries per-array IP connectivity information extracted from topology segments
// (FR-3-A, ER §2.3 Q2); pass nil to skip protocol/connectivity filtering.
// Returns gRPC InvalidArgument if no array is mapped to the requested zone.
func (s *Service) selectArrayByZoneDetailed(zone string, requestedBytes int64, conn NodeConnectivity) (*array.PowerStoreArray, *SelectionResult, error) {
	if s.ZonePoolMgr != nil && s.ZonePoolMgr.HasZone(zone) {
		res, err := s.ZonePoolMgr.SelectSystemDetailed(zone, conn, requestedBytes)
		if err != nil {
			return nil, nil, err
		}
		log.WithFields(log.Fields{
			log.FieldComponent: "controller",
			log.FieldOperation: "CreateVolume",
			log.FieldArrayID:   res.Array.GetGlobalID(),
			"zone":             zone,
			"connectivity_ips": len(conn),
		}).Info("array selected via zone-pool capacity-based selection")
		return res.Array, res, nil
	}

	// No pool manager: first matching array
	for _, arr := range s.Arrays() {
		if arr.Zone == zone {
			return arr, &SelectionResult{
				Zone: zone, Array: arr, Evaluated: []string{arr.GetGlobalID()},
				Reason: "dedicated system", Outcome: OutcomeSelected,
			}, nil
		}
	}
	return nil, nil, status.Errorf(codes.InvalidArgument,
		"no PowerStore system is mapped to zone %q; "+
			"check the array configuration secret and ensure at least one array entry has zone: %q",
		zone, zone)
}

// ---------------------------------------------------------------------------
// FG-02: single-zone topology pinning and ControllerPublishVolume zone check
// ---------------------------------------------------------------------------

// buildSingleZoneTopology returns a one-element topology slice that pins the CreateVolume
// response to the zone of the selected array. Kubernetes uses this AccessibleTopology to
// generate a NodeAffinity rule on the PV, restricting future pod scheduling to the same zone.
//
// When zone-pool routing is active (arr.Zone != "") and the request did NOT specify an explicit
// arrayID (arrayIDSpecified == false), callers MUST replace the pass-through preferred topology
// with this narrowed response (FG-02).
func (s *Service) buildSingleZoneTopology(arr *array.PowerStoreArray) []*csi.Topology {
	return []*csi.Topology{
		{Segments: map[string]string{s.zoneTopologyKey: arr.Zone}},
	}
}

// checkZoneAffinity is the defense-in-depth zone affinity check for ControllerPublishVolume
// (FG-02). It retrieves the Kubernetes node for the given CSI node ID, reads the node's zone
// label, and rejects the publish request when the node's zone does not match the volume's zone.
//
// Graceful degradation: if the Kubernetes client is unavailable or the node lookup fails, the
// check is skipped with a warning log — the driver never blocks a publish due to a K8s API error.
func (s *Service) checkZoneAffinity(ctx context.Context, csiNodeID string, volumeContext map[string]string) error {
	volumeZone, ok := volumeContext[identifiers.KeyZone]
	if !ok || volumeZone == "" {
		return nil // unzoned volume — no zone affinity check needed
	}
	if s.zoneTopologyKey == "" {
		return nil // zone config not active on this instance
	}
	if k8sutils.Kubeclient == nil {
		log.WithContext(ctx).WithFields(log.Fields{
			log.FieldComponent: "controller",
			log.FieldOperation: "ControllerPublishVolume",
			log.FieldNodeID:    csiNodeID,
		}).Warn("zone affinity check: Kubernetes client is unavailable; skipping check")
		return nil
	}

	node, err := k8sutils.Kubeclient.GetNodeByCSINodeID(ctx, identifiers.Name, csiNodeID, identifiers.CSINodeIDAnnotation)
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{
			log.FieldComponent: "controller",
			log.FieldOperation: "ControllerPublishVolume",
			log.FieldNodeID:    csiNodeID,
			log.FieldError:     err.Error(),
		}).Warn("zone affinity check: K8s node lookup failed; skipping check (graceful degradation)")
		return nil
	}
	return s.verifyNodeZone(ctx, csiNodeID, volumeZone, node)
}

// verifyNodeZone rejects the publish when the zone label of node differs from the volume's zone.
// A nil node (a lookup that returned neither a node nor an error) is treated like a failed lookup:
// the check is skipped with a warning instead of dereferencing the missing node.
func (s *Service) verifyNodeZone(ctx context.Context, csiNodeID, volumeZone string, node *corev1.Node) error {
	if node == nil {
		log.WithContext(ctx).WithFields(log.Fields{
			log.FieldComponent: "controller",
			log.FieldOperation: "ControllerPublishVolume",
			log.FieldNodeID:    csiNodeID,
		}).Warn("zone affinity check: K8s node lookup returned no node; skipping check (graceful degradation)")
		return nil
	}

	nodeZone := node.Labels[s.zoneTopologyKey]
	if nodeZone != volumeZone {
		return status.Errorf(codes.InvalidArgument,
			"zone affinity violation: volume zone %q does not match node zone %q "+
				"(topology key: %q, node: %q)",
			volumeZone, nodeZone, s.zoneTopologyKey, node.Name)
	}
	return nil
}

const (
	// pvListTimeout bounds the whole PersistentVolume listing done during a config reload, so a
	// hung Kubernetes API cannot block the reload indefinitely.
	pvListTimeout = 10 * time.Second

	// pvListPageSize is the page size used when listing PersistentVolumes, so a cluster with many
	// volumes is read in chunks instead of one very large response.
	pvListPageSize = 500
)

// listPVsForSystem returns the names of PersistentVolumes whose CSI volume handle contains the
// given system globalID. Returns nil (no warning) if the Kubernetes client is unavailable. The
// listing is paginated and bounded by pvListTimeout; if it fails or times out the result is nil,
// as for any other failure to determine the volumes.
func listPVsForSystem(clientset kubernetes.Interface, globalID string) []string {
	if clientset == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), pvListTimeout)
	defer cancel()

	var names []string
	needle := "/" + globalID + "/"
	opts := metav1.ListOptions{Limit: pvListPageSize}
	for {
		pvList, err := clientset.CoreV1().PersistentVolumes().List(ctx, opts)
		if err != nil {
			log.WithFields(log.Fields{
				log.FieldComponent: "controller",
				log.FieldOperation: "listPVsForSystem",
				log.FieldError:     err.Error(),
			}).Warn("could not list PersistentVolumes for orphaned-PV check")
			return nil
		}
		for i := range pvList.Items {
			pv := &pvList.Items[i]
			if pv.Spec.CSI != nil && strings.Contains(pv.Spec.CSI.VolumeHandle, needle) {
				names = append(names, pv.Name)
			}
		}
		if pvList.Continue == "" {
			return names
		}
		opts.Continue = pvList.Continue
	}
}

// emitZoneValidationFailedEvents emits one Warning K8s event per zone currently stored in
// Locker.lastRejectedZones for the hot-reload path. Where a last-known-good zone assignment
// exists, it is restored so arrays remain in their previous zone pool; if post-LKG revalidation
// also fails (e.g. a member changed protocol), the arrays are left unzoned instead.
func (s *Service) emitZoneValidationFailedEvents() {
	for _, zone := range s.LastRejectedZones() {
		s.emitDriverSelfEvent(corev1.EventTypeWarning, EventReasonZoneValidationFailed,
			fmt.Sprintf("Zone %q failed protocol-homogeneity validation (FG-09): mixed block protocols "+
				"detected. All arrays in a zone must use the same protocol (FC, iSCSI, or NVMe/TCP). "+
				"Zone membership for affected arrays has been rolled back to the last-known-good zone "+
				"assignment where possible, or cleared if protocol changes prevent restoration. "+
				"Correct the zone configuration in the secret to resolve this issue.", zone))
	}
}

// emitStartupZoneValidationFailedEvents emits one Warning K8s event per zone rejected during
// startup. Unlike the reload path, no last-known-good exists at startup; rejected zone members
// are left unzoned (isolated from zone-based provisioning) until the configuration is corrected.
// The administrator can correct the secret and the driver will pick up the fix via hot-reload
// (no restart required).
func (s *Service) emitStartupZoneValidationFailedEvents() {
	for _, zone := range s.LastRejectedZones() {
		s.emitDriverSelfEvent(corev1.EventTypeWarning, EventReasonZoneValidationFailed,
			fmt.Sprintf("Zone %q failed protocol-homogeneity validation (FG-09): mixed block protocols "+
				"detected. All arrays in a zone must use the same protocol (FC, iSCSI, or NVMe/TCP). "+
				"Affected arrays have been left unzoned (no last-known-good config exists at startup). "+
				"Correct the zone configuration in the secret; the driver will pick up the fix "+
				"automatically via hot-reload without a restart.", zone))
	}
}

// EmitStartupZoneValidationEvents emits Warning K8s events for any zones that were rejected by
// FG-09 protocol-homogeneity validation during startup. Must be called after Init() (which
// creates the EventRecorder) and after UpdateArrays (which populates lastRejectedZones).
func (s *Service) EmitStartupZoneValidationEvents() {
	s.emitStartupZoneValidationFailedEvents()
}
