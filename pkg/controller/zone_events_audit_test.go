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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func eventsWithPrefix(events chan string, prefix string) []string {
	var out []string
	for _, e := range drainEvents(events) {
		if strings.HasPrefix(e, prefix) {
			out = append(out, e)
		}
	}
	return out
}

// --- Phase 4, Task 1: Kubernetes events on provisioning decisions ---

func TestEvents_NormalEventOnSuccessfulSelectionNamesSystemAndZone(t *testing.T) {
	svc, events := newEventTestService(t)
	arrays, _ := makeTestArrays()

	svc.reportZoneSelection(context.Background(), pvcParams(), &SelectionResult{
		Zone: zA, Array: arrays["PS-001"], Evaluated: []string{"PS-001", "PS-002"},
		Reason: "lowest capacity utilization: 40%", Outcome: OutcomeSelected,
	})

	normals := eventsWithPrefix(events, "Normal ")
	require.Len(t, normals, 1)
	assert.Contains(t, normals[0], EventReasonZoneSystemSelected)
	assert.Contains(t, normals[0], "Selected system PS-001 in zone us-east-1a")
}

func TestEvents_FailoverEmitsBothNormalSelectionAndWarning(t *testing.T) {
	svc, events := newEventTestService(t)
	arrays, _ := makeTestArrays()

	svc.reportZoneSelection(context.Background(), pvcParams(), &SelectionResult{
		Zone: zA, Array: arrays["PS-002"], Evaluated: []string{"PS-001", "PS-002"},
		Failures: []SystemFailure{{SystemID: "PS-001", Reason: FailureReasonUnreachable}},
		Reason:   "lowest capacity utilization: 60%", Outcome: OutcomeFailover,
	})

	all := drainEvents(events)
	var normal, warning int
	for _, e := range all {
		switch {
		case strings.HasPrefix(e, "Normal "):
			normal++
			assert.Contains(t, e, "Selected system PS-002 in zone us-east-1a")
		case strings.HasPrefix(e, "Warning "):
			warning++
		}
	}
	assert.Equal(t, 1, normal, "Normal provisioning event is emitted in addition to the Warning")
	assert.Equal(t, 1, warning)
}

func TestEvents_AllUnavailableWarningCarriesPerSystemReasonsAndCount_FG10(t *testing.T) {
	svc, events := newEventTestService(t)
	err := &AllSystemsUnavailableError{Zone: zA, Failures: []SystemFailure{
		{SystemID: "PS-001", Reason: FailureReasonUnreachable},
		{SystemID: "PS-002", Reason: FailureReasonCapacityExhausted},
	}}

	svc.reportZoneSelectionFailure(context.Background(), pvcParams(), err)

	warnings := eventsWithPrefix(events, "Warning ")
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], EventReasonZoneAllSystemsUnavailable)
	assert.Contains(t, warnings[0],
		"All systems in zone us-east-1a unavailable (2 attempted): PS-001: system unreachable; PS-002: capacity exhausted")
	assert.Empty(t, eventsWithPrefix(events, "Normal "))
}

func TestEvents_SelectionFailureThatIsNotAllUnavailableEmitsNothing(t *testing.T) {
	svc, events := newEventTestService(t)

	svc.reportZoneSelectionFailure(context.Background(), pvcParams(), assert.AnError)

	assert.Empty(t, drainEvents(events))
}

func TestEvents_NoPVCMetadata_NoEvents(t *testing.T) {
	svc, events := newEventTestService(t)
	arrays, _ := makeTestArrays()

	svc.reportZoneSelection(context.Background(), map[string]string{}, &SelectionResult{
		Zone: zA, Array: arrays["PS-001"], Outcome: OutcomeSelected,
	})
	svc.reportZoneSelectionFailure(context.Background(), map[string]string{},
		&AllSystemsUnavailableError{Zone: zA, Failures: []SystemFailure{{SystemID: "PS-001", Reason: FailureReasonUnreachable}}})

	assert.Empty(t, drainEvents(events))
}

// --- Phase 4, Task 2: audit logging of selection decisions (Q16) ---

func TestAudit_SelectedDecisionLogsZoneSystemEvaluatedReasonOutcome(t *testing.T) {
	sink := captureLogs(t)
	svc, _ := newEventTestService(t)
	arrays, _ := makeTestArrays()

	svc.reportZoneSelection(context.Background(), pvcParams(), &SelectionResult{
		Zone: zA, Array: arrays["PS-001"], Evaluated: []string{"PS-001", "PS-002"},
		Reason: "lowest capacity utilization: 40%", Outcome: OutcomeSelected,
	})

	lines := logLinesContaining(sink, "zone selection decision")
	require.Len(t, lines, 1, "exactly one audit entry per decision")
	line := lines[0]
	assert.Regexp(t, `(?i)"level":"info"`, line)
	assert.Contains(t, line, `"zone":"us-east-1a"`)
	assert.Contains(t, line, `"system_selected":"PS-001"`)
	assert.Contains(t, line, `"systems_evaluated":["PS-001","PS-002"]`)
	assert.Contains(t, line, `"selection_reason":"lowest capacity utilization: 40%"`)
	assert.Contains(t, line, `"outcome":"Selected"`)
	assert.Contains(t, line, `"operation":"CreateVolume"`)
}

func TestAudit_FailoverOutcomeIsRecorded(t *testing.T) {
	sink := captureLogs(t)
	svc, _ := newEventTestService(t)
	arrays, _ := makeTestArrays()

	svc.reportZoneSelection(context.Background(), pvcParams(), &SelectionResult{
		Zone: zA, Array: arrays["PS-002"], Evaluated: []string{"PS-001", "PS-002"},
		Failures: []SystemFailure{{SystemID: "PS-001", Reason: FailureReasonUnreachable}},
		Reason:   "lowest capacity utilization: 60%", Outcome: OutcomeFailover,
	})

	lines := logLinesContaining(sink, "zone selection decision")
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"outcome":"Failover"`)
	assert.Contains(t, lines[0], `"system_selected":"PS-002"`)
}

func TestAudit_AllUnavailableOutcomeIsRecorded(t *testing.T) {
	sink := captureLogs(t)
	svc, _ := newEventTestService(t)

	svc.reportZoneSelectionFailure(context.Background(), pvcParams(), &AllSystemsUnavailableError{
		Zone: zA, Failures: []SystemFailure{
			{SystemID: "PS-001", Reason: FailureReasonUnreachable},
			{SystemID: "PS-002", Reason: FailureReasonCapacityExhausted},
		},
	})

	lines := logLinesContaining(sink, "zone selection decision")
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"outcome":"AllUnavailable"`)
	assert.Contains(t, lines[0], `"zone":"us-east-1a"`)
	assert.Contains(t, lines[0], `"systems_evaluated":["PS-001","PS-002"]`)
	assert.Contains(t, lines[0], `"system_selected":""`)
	assert.Contains(t, lines[0], FailureReasonUnreachable)
	assert.Contains(t, lines[0], FailureReasonCapacityExhausted)
}

func TestAudit_NotEmittedForNonAllUnavailableFailure(t *testing.T) {
	sink := captureLogs(t)
	svc, _ := newEventTestService(t)

	svc.reportZoneSelectionFailure(context.Background(), pvcParams(), assert.AnError)

	assert.Empty(t, logLinesContaining(sink, "zone selection decision"))
}
