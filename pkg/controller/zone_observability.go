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
	"fmt"

	log "github.com/dell/csmlog"
	corev1 "k8s.io/api/core/v1"
)

// reportZoneSelection publishes the telemetry for a successful zone-pool provisioning decision:
// the provisioning counter, the Normal selection event, a Warning per system skipped on the way
// (failover), and the audit-log entry (Q16, Q17).
func (s *Service) reportZoneSelection(ctx context.Context, params map[string]string, sel *SelectionResult) {
	if sel == nil || sel.Array == nil {
		return
	}
	system := sel.Array.GetGlobalID()
	if s.ZonePoolMgr != nil {
		s.ZonePoolMgr.RecordProvisioning(sel.Zone, system)
	}
	auditZoneDecision("CreateVolume", params[KeyCSIPVCName], sel.Zone, system, sel.Evaluated, sel.Reason, sel.Outcome)

	pvcName := params[KeyCSIPVCName]
	if pvcName == "" {
		return
	}
	namespace := params[KeyCSIPVCNamespace]
	// The events need a PVC lookup, so they are prepared in the background, in order, and never delay
	// the CreateVolume response.
	s.emitPVCEventsAsync(ctx, func(ctx context.Context, sink *pvcEventSink) {
		sink.emit(ctx, corev1.EventTypeNormal, EventReasonZoneSystemSelected,
			fmt.Sprintf("Selected system %s in zone %s", system, sel.Zone), pvcName, namespace)
		emitFailoverEvents(ctx, sink, params, sel)
	})
}

// reportZoneSelectionFailure publishes the telemetry for a zone selection that failed because
// every system in the zone is unavailable (AC-007, FG-10): an audit-log entry and a Warning event
// that carries the same per-system detail as the returned error. Other errors are not reported here.
func (s *Service) reportZoneSelectionFailure(ctx context.Context, params map[string]string, err error) {
	unavailable, ok := AsAllSystemsUnavailable(err)
	if !ok {
		return
	}
	evaluated := make([]string, 0, len(unavailable.Failures))
	for _, f := range unavailable.Failures {
		evaluated = append(evaluated, f.SystemID)
	}
	auditZoneDecision("CreateVolume", params[KeyCSIPVCName], unavailable.Zone, "", evaluated, unavailable.Error(), OutcomeAllUnavailable)

	if pvcName := params[KeyCSIPVCName]; pvcName != "" {
		namespace := params[KeyCSIPVCNamespace]
		s.emitPVCEventsAsync(ctx, func(ctx context.Context, sink *pvcEventSink) {
			sink.emit(ctx, corev1.EventTypeWarning, EventReasonZoneAllSystemsUnavailable,
				unavailable.Error(), pvcName, namespace)
		})
	}
}

// emitFailoverEvents emits one Warning event per system that was skipped as unavailable while the
// zone kept provisioning on another system (ER §2.5). A zone whose systems are all healthy emits none.
func emitFailoverEvents(ctx context.Context, sink *pvcEventSink, params map[string]string, sel *SelectionResult) {
	pvcName := params[KeyCSIPVCName]
	if pvcName == "" || sel.Array == nil {
		return
	}
	for _, f := range sel.Failures {
		sink.emit(ctx, corev1.EventTypeWarning, EventReasonZoneSystemUnavailable,
			fmt.Sprintf("Zone %s: system %s unavailable (%s); volume provisioned on system %s via failover",
				sel.Zone, f.SystemID, f.Reason, sel.Array.GetGlobalID()),
			pvcName, params[KeyCSIPVCNamespace])
	}
}

// auditZoneDecision writes the structured audit entry for a zone-aware provisioning operation
// (NFR-4, FG-21, Q16). CreateVolume and DeleteVolume share this exact field set so the entries
// can be correlated and queried together.
func auditZoneDecision(operation, volumeName, zone, system string, evaluated []string, reason string, outcome SelectionOutcome) {
	log.WithFields(log.Fields{
		log.FieldComponent:  "zone-audit",
		log.FieldOperation:  operation,
		log.FieldVolumeName: volumeName,
		"zone":              zone,
		"system_selected":   system,
		"systems_evaluated": evaluated,
		"selection_reason":  reason,
		"outcome":           string(outcome),
	}).Info("zone selection decision")
}
