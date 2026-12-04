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
	"os"
	"sync"
	"time"

	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	log "github.com/dell/csmlog"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/record"
)

// newControllerEventRecorder creates a Kubernetes event recorder and broadcaster for the controller service.
// The caller must call broadcaster.Shutdown() during service shutdown to stop background goroutines.
func newControllerEventRecorder(kubeConfigPath string) (record.EventRecorder, record.EventBroadcaster, error) {
	kubeclient, err := k8sutils.CreateKubeClientSet(kubeConfigPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create Kubernetes client for event recorder: %w", err)
	}
	return createEventRecorder(kubeclient.Clientset)
}

// createEventRecorder creates a record.EventRecorder and EventBroadcaster from a Kubernetes clientset.
// Delegates to k8sutils.CreateEventRecorder so the factory is shared across services (FR-1-B).
func createEventRecorder(clientset kubernetes.Interface) (record.EventRecorder, record.EventBroadcaster, error) {
	return k8sutils.CreateEventRecorder(clientset, identifiers.Name)
}

// Metro restore event reasons
const (
	EventReasonMetroRestoreStarted    = "MetroRestoreStarted"
	EventReasonMetroConfigInitiated   = "MetroConfigurationInitiated"
	EventReasonMetroConfigSucceeded   = "MetroConfigurationSucceeded"
	EventReasonMetroConfigFailed      = "MetroConfigurationFailed"
	EventReasonMetroRestoreRolledBack = "MetroRestoreRolledBack"
	EventReasonMetroRestoreComplete   = "MetroRestoreComplete"
	EventReasonMetroArrayMismatch     = "MetroArrayMismatch"
	EventReasonMetroFractureBlocked   = "MetroFractureBlocked"
)

// EventReasonInsecureTLS is the reason used for the startup WARNING event emitted when a
// PowerStore system has certificate validation disabled (NFR-3, CG-CERT).
const EventReasonInsecureTLS = "PowerStoreCertificateValidationSkipped"

// EventReasonZoneActivated is the reason used for the one-time Warning event emitted when
// zone-based provisioning first activates (ER §8 Risk 3, BR Risk 3).
const EventReasonZoneActivated = "PowerStoreZoneProvisioningActivated"

// EventReasonZoneValidationFailed is emitted once per rejected zone when FG-09 protocol-
// homogeneity validation isolates a zone from zone-based provisioning (FR-1-A, FG-09).
const EventReasonZoneValidationFailed = "PowerStoreZoneValidationFailed"

// Zone provisioning event reasons (FR-4, FR-5).
const (
	// EventReasonZoneSystemUnavailable is the Warning emitted on the PVC when provisioning succeeded
	// only because a system in the zone was skipped as unavailable (unreachable or at capacity).
	EventReasonZoneSystemUnavailable = "PowerStoreZoneSystemUnavailable"
	// EventReasonZoneSystemSelected is the Normal event emitted on the PVC for every successful
	// zone-pool provisioning decision.
	EventReasonZoneSystemSelected = "PowerStoreZoneSystemSelected"
	// EventReasonZoneAllSystemsUnavailable is the Warning emitted on the PVC when every system in
	// the zone is unavailable (FG-10).
	EventReasonZoneAllSystemsUnavailable = "PowerStoreZoneAllSystemsUnavailable"
	// EventReasonZoneSystemBecameUnavailable is the Warning emitted on the driver Pod when a
	// system transitions from reachable to unreachable during a background health poll (FR-3-C,
	// ER §2.5). Emitted at detection time, not deferred to the next provisioning attempt.
	EventReasonZoneSystemBecameUnavailable = "PowerStoreZoneSystemBecameUnavailable"
)

// NAA placement event reasons for multi-appliance MTV migration
const (
	EventReasonNAAResolutionSuccess        = "NAAResolutionSuccess"
	EventReasonNAAResolutionFailed         = "NAAResolutionFailed"
	EventReasonXCOPYSuccess                = "XCOPYSuccess"
	EventReasonHostCopyFallback            = "HostCopyFallback"
	EventReasonPlacementVerificationFailed = "PlacementVerificationFailed"
)

// emitMetroRestoreEvent emits a Kubernetes event for metro restore milestones.
// If the event recorder is nil, this is a no-op.
// The namespace parameter should be the PVC namespace from req.Parameters[KeyCSIPVCNamespace].
// If empty, the event is emitted in "default" as a fallback.
func (s *Service) emitMetroRestoreEvent(eventType, reason, message, volumeName, namespace string) {
	if s.EventRecorder == nil {
		return
	}
	if namespace == "" {
		namespace = "default"
	}
	objRef := &corev1.ObjectReference{
		Kind:      "PersistentVolumeClaim",
		Name:      volumeName,
		Namespace: namespace,
	}
	s.EventRecorder.Event(objRef, eventType, reason, message)
}

// pendingEvents counts the PVC events still being prepared in the background, so shutdown (and
// tests) can wait for them to be handed to the recorder.
type pendingEvents struct {
	mu   sync.Mutex
	cond *sync.Cond
	n    int
}

func newPendingEvents() *pendingEvents {
	p := &pendingEvents{}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *pendingEvents) add() {
	p.mu.Lock()
	p.n++
	p.mu.Unlock()
}

func (p *pendingEvents) done() {
	p.mu.Lock()
	p.n--
	if p.n == 0 {
		p.cond.Broadcast()
	}
	p.mu.Unlock()
}

// wait blocks until no PVC event is being prepared.
func (p *pendingEvents) wait() {
	p.mu.Lock()
	for p.n > 0 {
		p.cond.Wait()
	}
	p.mu.Unlock()
}

// waitWithDeadline blocks until no PVC event is being prepared or the deadline elapses.
// Returns true if all events drained before the deadline, false if the deadline elapsed first.
// The deadline is enforced by firing a Broadcast after d, which unblocks any waiters; each
// waiter then re-checks the counter and exits if the deadline has passed.
func (p *pendingEvents) waitWithDeadline(d time.Duration) bool {
	deadline := time.Now().Add(d)
	t := time.AfterFunc(d, func() {
		p.cond.Broadcast()
	})
	defer t.Stop()

	p.mu.Lock()
	defer p.mu.Unlock()
	for p.n > 0 {
		if time.Now().After(deadline) {
			return false
		}
		p.cond.Wait()
	}
	return true
}

// pvcEventsInFlight tracks every background PVC event emission started by emitPVCEventsAsync.
var pvcEventsInFlight = newPendingEvents()

// pvcEventsShutdownTimeout is the maximum time Shutdown() will wait for in-flight PVC event
// goroutines to complete. Each goroutine performs at most one Kubernetes API lookup (bounded by
// the client's default request timeout) before handing the event to the recorder, so 10 seconds
// is a generous bound that prevents an indefinitely hung goroutine from blocking the driver shutdown.
const pvcEventsShutdownTimeout = 10 * time.Second

// pvcEventSink holds what is needed to emit events on a PVC. It is captured when an event is
// scheduled, so the background work never reads the Service or the shared Kubernetes client again.
type pvcEventSink struct {
	recorder  record.EventRecorder
	clientset kubernetes.Interface
}

// emitPVCEventsAsync runs emit in the background so that preparing an event, which may need a
// Kubernetes API lookup of the PVC, never delays the CSI call that triggered it. Events are
// best-effort: emit gets a context detached from the request, so it still completes after the CSI
// call returns or is cancelled, and the events of one emit call are sent in order. It does nothing
// when no event recorder is configured.
func (s *Service) emitPVCEventsAsync(ctx context.Context, emit func(ctx context.Context, sink *pvcEventSink)) {
	if s.EventRecorder == nil {
		return
	}
	sink := &pvcEventSink{recorder: s.EventRecorder}
	if k8sutils.Kubeclient != nil && k8sutils.Kubeclient.Clientset != nil {
		sink.clientset = k8sutils.Kubeclient.Clientset
	}
	detached := context.WithoutCancel(ctx)
	pvcEventsInFlight.add()
	go func() {
		defer pvcEventsInFlight.done()
		emit(detached, sink)
	}()
}

// emitNAAPlacementEvent emits a Kubernetes event for NAA placement outcomes.
// If the event recorder is nil, this is a no-op.
// The namespace parameter should be the PVC namespace from req.Parameters[KeyCSIPVCNamespace].
// If empty, the event is emitted in "default" as a fallback.
// The event is prepared in the background (see emitPVCEventsAsync): the PVC is fetched there to get
// its UID for proper event association in kubectl describe.
func (s *Service) emitNAAPlacementEvent(ctx context.Context, eventType, reason, message, volumeName, namespace string) {
	s.emitPVCEventsAsync(ctx, func(ctx context.Context, sink *pvcEventSink) {
		sink.emit(ctx, eventType, reason, message, volumeName, namespace)
	})
}

// emit sends a Kubernetes event on the named PersistentVolumeClaim. An empty namespace falls back to
// "default". The PVC is looked up (best effort) to attach its UID so the event shows in kubectl
// describe; the event is sent without it if the lookup fails.
func (k *pvcEventSink) emit(ctx context.Context, eventType, reason, message, pvcName, namespace string) {
	if namespace == "" {
		namespace = "default"
	}

	objRef := &corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "PersistentVolumeClaim",
		Name:       pvcName,
		Namespace:  namespace,
	}

	// Fetch PVC to get its UID for proper event association
	if k.clientset != nil {
		lookupCtx, cancel := context.WithTimeout(ctx, pvcLookupTimeout)
		defer cancel()
		pvc, err := k.clientset.CoreV1().PersistentVolumeClaims(namespace).Get(lookupCtx, pvcName, metav1.GetOptions{})
		if err == nil {
			objRef.UID = pvc.UID
			objRef.ResourceVersion = pvc.ResourceVersion
		} else {
			log.Warnf("Failed to fetch PVC %s/%s for event UID: %v", namespace, pvcName, err)
		}
	}

	k.recorder.Event(objRef, eventType, reason, message)
}

// pvcLookupTimeout is the timeout for fetching PVC details for event emission
const pvcLookupTimeout = 5 * time.Second

// emitDriverSelfEvent emits a Kubernetes event referencing the driver's own Pod, identified via
// the POD_NAME/X_CSI_DRIVER_NAMESPACE environment variables. If the event recorder is nil or
// POD_NAME is unset (e.g. running outside a Pod in a test), this is a no-op.
func (s *Service) emitDriverSelfEvent(eventType, reason, message string) {
	if s.EventRecorder == nil {
		return
	}
	podName := os.Getenv(identifiers.EnvPodName)
	if podName == "" {
		return
	}
	namespace := os.Getenv(identifiers.EnvDriverNamespace)
	if namespace == "" {
		namespace = "default"
	}
	objRef := &corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "Pod",
		Name:       podName,
		Namespace:  namespace,
	}
	s.EventRecorder.Event(objRef, eventType, reason, message)
}

// emitInsecureTLSEvents emits a WARNING Kubernetes event for every configured PowerStore system
// with certificate validation disabled (skipCertificateValidation: true), per NFR-3 CG-CERT.
func (s *Service) emitInsecureTLSEvents() {
	if s.EventRecorder == nil {
		return
	}
	for _, arr := range s.Arrays() {
		if !arr.Insecure {
			continue
		}
		s.emitDriverSelfEvent(corev1.EventTypeWarning, EventReasonInsecureTLS,
			fmt.Sprintf("PowerStore system %q has certificate validation disabled (skipCertificateValidation: true)", arr.GlobalID))
	}
}

// EmitZoneSystemUnavailableEvent emits a Warning K8s event on the driver's own Pod when a
// background health poll detects that a system has transitioned from reachable to unreachable
// (FR-3-C, ER §2.5). This is called via the ZonePoolManager notifier callback so the manager
// does not need to import k8s.io/client-go directly.
func (s *Service) EmitZoneSystemUnavailableEvent(zone, systemID, reason string) {
	s.emitDriverSelfEvent(corev1.EventTypeWarning, EventReasonZoneSystemBecameUnavailable,
		fmt.Sprintf("Zone %s: system %s became unavailable: %s", zone, systemID, reason))
}

// emitZoneActivationEventIfNeeded emits a one-time Warning event the first time zone-based
// provisioning activates (at least one configured array has a non-empty Zone), reminding
// administrators that multi-AZ zone provisioning is provisioning-locality only and is NOT a
// substitute for Metro data replication or disaster recovery (ER §8 Risk 3, BR Risk 3).
// Subsequent calls while zone config remains active do not repeat the event.
func (s *Service) emitZoneActivationEventIfNeeded() {
	if s.zoneConfigActivated.Load() {
		return
	}
	active := false
	for _, arr := range s.Arrays() {
		if arr.Zone != "" {
			active = true
			break
		}
	}
	if !active {
		return
	}
	// Only the caller that flips the flag emits the event, even if reload and init race.
	if !s.zoneConfigActivated.CompareAndSwap(false, true) {
		return
	}
	s.emitDriverSelfEvent(corev1.EventTypeWarning, EventReasonZoneActivated,
		"Multi-AZ zone-based provisioning is now active. This provides provisioning locality only and is NOT a substitute for Metro data replication or disaster recovery.")
}
