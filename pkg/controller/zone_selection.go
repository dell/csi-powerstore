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
	"errors"
	"fmt"
	"strings"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Per-system failure reasons reported in all-unavailable errors, failover logs and events (FG-10).
const (
	// FailureReasonUnreachable is reported for a system whose capacity poll did not succeed.
	FailureReasonUnreachable = "system unreachable"
	// FailureReasonCapacityExhausted is reported for a system that cannot fit the requested volume (FG-16).
	FailureReasonCapacityExhausted = "capacity exhausted"
)

// SelectionOutcome classifies the result of a zone system-selection decision.
type SelectionOutcome string

const (
	// OutcomeSelected means a system was chosen and every evaluated system was available.
	OutcomeSelected SelectionOutcome = "Selected"
	// OutcomeFailover means a system was chosen but at least one other system in the zone was skipped as unavailable.
	OutcomeFailover SelectionOutcome = "Failover"
	// OutcomeAllUnavailable means no system in the zone could be used.
	OutcomeAllUnavailable SelectionOutcome = "AllUnavailable"
)

// SystemFailure describes why one system in a zone was not usable for a request.
type SystemFailure struct {
	SystemID string
	Reason   string
}

// SelectionResult is the full record of a zone selection decision. It feeds failover
// logging, Kubernetes events, the audit log and Prometheus metrics.
type SelectionResult struct {
	Zone string
	// Array is the selected system. Nil when no system was available.
	Array *array.PowerStoreArray
	// Evaluated lists every system in the zone that was considered, sorted by globalID.
	Evaluated []string
	// Failures lists the systems skipped because they were unavailable.
	Failures []SystemFailure
	// Reason explains why Array was chosen (e.g. "lowest capacity utilization: 40%").
	Reason  string
	Outcome SelectionOutcome
}

// AllSystemsUnavailableError is returned when no system in a zone can serve a request (AC-007, FG-10).
// Dedicated single-system zones return the identical format with a count of 1 (FG-20).
type AllSystemsUnavailableError struct {
	Zone     string
	Failures []SystemFailure
}

// Error renders the contract message:
// "All systems in zone <zone> unavailable (<n> attempted): <id>: <reason>; <id>: <reason>".
func (e *AllSystemsUnavailableError) Error() string {
	details := make([]string, 0, len(e.Failures))
	for _, f := range e.Failures {
		details = append(details, fmt.Sprintf("%s: %s", f.SystemID, f.Reason))
	}
	return fmt.Sprintf("All systems in zone %s unavailable (%d attempted): %s",
		e.Zone, len(e.Failures), strings.Join(details, "; "))
}

// GRPCStatus maps the error to ResourceExhausted so the external-provisioner can
// reschedule the pod rather than retry the same selection indefinitely.
func (e *AllSystemsUnavailableError) GRPCStatus() *status.Status {
	return status.New(codes.ResourceExhausted, e.Error())
}

// AsAllSystemsUnavailable extracts an *AllSystemsUnavailableError from err, if present.
func AsAllSystemsUnavailable(err error) (*AllSystemsUnavailableError, bool) {
	var target *AllSystemsUnavailableError
	if errors.As(err, &target) {
		return target, true
	}
	return nil, false
}

// requestedBytes returns the minimum size the CO asked for, used for the per-request
// at-capacity check (FG-16). Zero means "no explicit size": only full systems are excluded.
func requestedBytes(cr *csi.CapacityRange) int64 {
	if cr == nil {
		return 0
	}
	return cr.GetRequiredBytes()
}

// effectiveRequestedBytes returns the size that CheckSize will actually allocate for a volume
// of the given CapacityRange after applying the driver's floor and alignment rules.
// Using this value for pool capacity selection (instead of raw RequiredBytes) prevents
// selecting an array that then lacks capacity for the rounded-up effective volume size (ISSUE-005).
//
// Rules applied (matching SCSICreator.CheckSize and NfsCreator.CheckSize):
//   - floor at MinVolumeSizeBytes when RequiredBytes is 0
//   - round up to the next VolumeSizeMultiple boundary
//   - when nfsAutoRoundOff is true (NFS volume with auto round-off enabled), apply the
//     MinFilesystemSizeBytes floor; block volumes never get this floor
func effectiveRequestedBytes(cr *csi.CapacityRange, nfsAutoRoundOff bool) int64 {
	size := requestedBytes(cr)
	if size == 0 {
		size = MinVolumeSizeBytes
	}
	if mod := size % VolumeSizeMultiple; mod > 0 {
		size = size + VolumeSizeMultiple - mod
	}
	if nfsAutoRoundOff && size < MinFilesystemSizeBytes {
		size = MinFilesystemSizeBytes
	}
	return size
}

// isNFSRequest reports whether CreateVolume will use the NFS creator: the first volume capability
// has fsType nfs, or the parameters request fsType nfs (same rule as CreateVolume).
// Both the modern key (KeyFsType = "csi.storage.k8s.io/fstype") and the legacy key
// (KeyFsTypeOld = "FsType") are recognised so that all callers — including
// extractNodeConnectivity — behave consistently.
func isNFSRequest(req *csi.CreateVolumeRequest) bool {
	if caps := req.GetVolumeCapabilities(); len(caps) > 0 && caps[0].GetMount().GetFsType() == "nfs" {
		return true
	}
	params := req.GetParameters()
	return params[KeyFsType] == "nfs" || params[KeyFsTypeOld] == "nfs"
}
