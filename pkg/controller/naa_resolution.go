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
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	log "github.com/dell/csmlog"
	"github.com/dell/gopowerstore"
)

// naaWWNPattern matches NAA WWN identifiers (naa. prefix followed by hex digits).
// Used to sanitize log error_details fields so that NAA WWNs are not exposed in Warn-level logs.
var naaWWNPattern = regexp.MustCompile(`(?i)naa\.[0-9a-fA-F]+`)

// sanitizeAPIError redacts NAA WWN values from an error message before it is written to logs.
// PowerStore API errors can echo the queried WWN; exposing it at Warn level would violate
// the security NFR that prohibits logging volume identifiers in discoverable log fields.
func sanitizeAPIError(err error) string {
	if err == nil {
		return ""
	}
	return naaWWNPattern.ReplaceAllString(err.Error(), "naa.[REDACTED]")
}

// NAA resolution constants
const (
	// KeyAffinitySourceNAA is the PVC label key for MTV source volume NAA ID
	// This label is merged directly into req.Parameters by csi-metadata-retriever sidecar
	KeyAffinitySourceNAA = "volume.csi.k8s.io/affinity-source-naa"

	// NAAPrefix is the standard NAA ID prefix
	NAAPrefix = "naa."

	// MinFirmwareVersionForNAA is the minimum PowerStore firmware version for NAA resolution (5.1)
	MinFirmwareVersionForNAA float32 = 5.1

	// NAAResolutionMaxRetries is the maximum number of retry attempts for NAA resolution
	NAAResolutionMaxRetries = 3

	// NAAResolutionInitialBackoff is the initial backoff duration for retries
	NAAResolutionInitialBackoff = 100 * time.Millisecond
)

// PlacementOutcome represents the result of placement verification
type PlacementOutcome string

const (
	// PlacementXCOPYSuccess indicates target is on same appliance as source (XCOPY eligible)
	PlacementXCOPYSuccess PlacementOutcome = "XCOPYSuccess"
	// PlacementHostCopyFallback indicates target is on different appliance (host-copy required)
	PlacementHostCopyFallback PlacementOutcome = "HostCopyFallback"
	// PlacementVerificationFailed indicates placement verification query failed
	PlacementVerificationFailed PlacementOutcome = "PlacementVerificationFailed"
)

// PlacementVerificationResult contains the result of placement verification
type PlacementVerificationResult struct {
	Outcome           PlacementOutcome
	TargetApplianceID string
	SourceApplianceID string
	Error             error
}

// NAAResolutionResult contains the result of NAA ID resolution
type NAAResolutionResult struct {
	SourceVolumeID    string
	SourceApplianceID string
	Success           bool
	FailureReason     string
}

// extractNAALabelFromParams extracts the NAA ID label value from request parameters
// The csi-metadata-retriever sidecar merges PVC labels directly into req.Parameters
func extractNAALabelFromParams(params map[string]string) string {
	naaValue, ok := params[KeyAffinitySourceNAA]
	if !ok {
		return ""
	}

	return strings.TrimSpace(naaValue)
}

// normalizeNAAID normalizes the NAA ID by ensuring the "naa." prefix is present
// The hex portion of the NAA ID is preserved as-is since PowerStore API handles case
func normalizeNAAID(naaID string) string {
	if naaID == "" {
		return ""
	}

	// Check if prefix already exists (case-insensitive)
	lowerNAA := strings.ToLower(naaID)
	if strings.HasPrefix(lowerNAA, NAAPrefix) {
		// Replace any case variant of "naa." with lowercase "naa."
		return NAAPrefix + naaID[len(NAAPrefix):]
	}

	return NAAPrefix + naaID
}

// naaHexPattern matches a purely hexadecimal string of the length range used by PowerStore NAA6 WWNs.
var naaHexPattern = regexp.MustCompile(`^[0-9a-fA-F]{16,64}$`)

// isValidNAAFormat returns false when the supplied NAA ID is obviously malformed — i.e., the
// hex portion (after stripping any "naa." prefix) contains non-hex characters.  This catches
// label values like "ZZZZ-not-a-valid-naa-id-00000" before an unnecessary API round-trip and
// retry cycle is initiated.
func isValidNAAFormat(naaID string) bool {
	if naaID == "" {
		return false
	}
	hex := strings.TrimPrefix(strings.ToLower(naaID), NAAPrefix)
	return naaHexPattern.MatchString(hex)
}

// isTransientError checks if the HTTP status code indicates a transient error that should be retried
func isTransientError(statusCode int) bool {
	switch statusCode {
	case http.StatusTooManyRequests, // 429
		http.StatusInternalServerError, // 500
		http.StatusBadGateway,          // 502
		http.StatusServiceUnavailable,  // 503
		http.StatusGatewayTimeout:      // 504
		return true
	default:
		return false
	}
}

// resolveNAAToVolumeID resolves a NAA ID to source volume ID and appliance ID
func resolveNAAToVolumeID(ctx context.Context, client gopowerstore.Client, naaID string) (*NAAResolutionResult, error) {
	if naaID == "" {
		return &NAAResolutionResult{
			Success:       false,
			FailureReason: "empty NAA ID",
		}, nil
	}

	// Reject obviously malformed NAA values before issuing any API call.
	// This avoids unnecessary round-trips and retries for values that can never
	// match a volume WWN (e.g. Kubernetes label values that are not hex strings).
	if !isValidNAAFormat(naaID) {
		log.WithFields(log.Fields{
			log.FieldComponent:  "controller",
			log.FieldOperation:  "NAAResolution",
			"resolution_status": "failure",
		}).Warnf("NAA ID has invalid format; provisioning without affinity hint")
		return &NAAResolutionResult{
			Success:       false,
			FailureReason: "malformed NAA ID format",
		}, nil
	}

	normalizedNAA := normalizeNAAID(naaID)
	log.WithFields(log.Fields{
		log.FieldComponent: "controller",
		log.FieldOperation: "NAAResolution",
		"normalized_naa":   normalizedNAA,
	}).Debugf("Resolving NAA ID with normalized value")

	var lastErr error
	backoff := NAAResolutionInitialBackoff

	for attempt := 1; attempt <= NAAResolutionMaxRetries; attempt++ {
		volumes, err := client.GetVolumesWithFilter(ctx, map[string]string{
			"wwn": "eq." + normalizedNAA,
		})

		if err == nil {
			if len(volumes) == 0 {
				log.WithFields(log.Fields{
					log.FieldComponent:  "controller",
					log.FieldOperation:  "NAAResolution",
					"resolution_status": "failure",
				}).Warnf("NAA ID not found; provisioning without affinity hint")
				return &NAAResolutionResult{
					Success:       false,
					FailureReason: "NAA ID not found",
				}, nil
			}

			// Use first matching volume
			vol := volumes[0]
			log.WithFields(log.Fields{
				log.FieldComponent:    "controller",
				log.FieldOperation:    "NAAResolution",
				"source_volume_id":    vol.ID,
				"source_appliance_id": vol.ApplianceID,
				"resolution_status":   "success",
			}).Infof("NAA ID resolution succeeded")
			return &NAAResolutionResult{
				SourceVolumeID:    vol.ID,
				SourceApplianceID: vol.ApplianceID,
				Success:           true,
			}, nil
		}

		// Check if error is retryable
		apiErr, ok := err.(gopowerstore.APIError)
		if ok {
			statusCode := apiErr.StatusCode
			if !isTransientError(statusCode) {
				// Permanent error - don't retry
				log.WithFields(log.Fields{
					log.FieldComponent:  "controller",
					log.FieldOperation:  "NAAResolution",
					"resolution_status": "failure",
					"error_details":     sanitizeAPIError(err),
				}).Warnf("NAA ID resolution failed (HTTP %d); provisioning without affinity hint", statusCode)
				return &NAAResolutionResult{
					Success:       false,
					FailureReason: sanitizeAPIError(err),
				}, nil
			}
		}

		lastErr = err
		if attempt < NAAResolutionMaxRetries {
			log.Debugf("NAA ID resolution attempt %d failed, retrying after %v", attempt, backoff)
			select {
			case <-time.After(backoff):
				// backoff elapsed, proceed to retry
			case <-ctx.Done():
				log.WithFields(log.Fields{
					log.FieldComponent:  "controller",
					log.FieldOperation:  "NAAResolution",
					"resolution_status": "failure",
					"error_details":     sanitizeAPIError(ctx.Err()),
				}).Warnf("NAA ID resolution cancelled during backoff")
				return &NAAResolutionResult{
					Success:       false,
					FailureReason: sanitizeAPIError(ctx.Err()),
				}, nil
			}
			backoff *= 2 // Exponential backoff
		}
	}

	log.WithFields(log.Fields{
		log.FieldComponent:  "controller",
		log.FieldOperation:  "NAAResolution",
		"resolution_status": "failure",
		"error_details":     sanitizeAPIError(lastErr),
	}).Warnf("NAA ID resolution failed after %d attempts; provisioning without affinity hint", NAAResolutionMaxRetries)
	return &NAAResolutionResult{
		Success:       false,
		FailureReason: sanitizeAPIError(lastErr),
	}, nil
}

// NAAResolutionConfig tracks NAA resolution enablement state per array
type NAAResolutionConfig struct {
	enabled        bool
	checkedVersion bool
}

var (
	naaConfigMu  sync.Mutex
	naaConfigMap = make(map[string]*NAAResolutionConfig)
)

// CheckFirmwareVersion checks if the PowerStore firmware supports NAA resolution.
// Results are cached per arrayID to support multi-array deployments correctly.
func CheckFirmwareVersion(ctx context.Context, client gopowerstore.Client, arrayID string) bool {
	naaConfigMu.Lock()
	defer naaConfigMu.Unlock()

	cfg, exists := naaConfigMap[arrayID]
	if exists && cfg.checkedVersion {
		return cfg.enabled
	}

	if cfg == nil {
		cfg = &NAAResolutionConfig{}
		naaConfigMap[arrayID] = cfg
	}

	version, err := client.GetSoftwareMajorMinorVersion(ctx)
	if err != nil {
		log.WithFields(log.Fields{
			log.FieldComponent: "controller",
			log.FieldOperation: "FirmwareVersionCheck",
			log.FieldArrayID:   arrayID,
			"error_details":    sanitizeAPIError(err),
		}).Warnf("Firmware version detection failed; multi-appliance NAA resolution disabled")
		cfg.enabled = false
		cfg.checkedVersion = true
		return false
	}

	// Compare version (float32)
	if version >= MinFirmwareVersionForNAA {
		log.WithFields(log.Fields{
			log.FieldComponent: "controller",
			log.FieldOperation: "FirmwareVersionCheck",
			log.FieldArrayID:   arrayID,
		}).Infof("PowerStore firmware %.1f detected; multi-appliance NAA resolution enabled", version)
		cfg.enabled = true
	} else {
		log.WithFields(log.Fields{
			log.FieldComponent: "controller",
			log.FieldOperation: "FirmwareVersionCheck",
			log.FieldArrayID:   arrayID,
		}).Warnf("PowerStore firmware %.1f detected (< %.1f required); multi-appliance NAA resolution disabled",
			version, MinFirmwareVersionForNAA)
		cfg.enabled = false
	}
	cfg.checkedVersion = true
	return cfg.enabled
}

// ResetNAAConfig resets the NAA configuration for all arrays (for testing)
func ResetNAAConfig() {
	naaConfigMu.Lock()
	defer naaConfigMu.Unlock()
	naaConfigMap = make(map[string]*NAAResolutionConfig)
}

// resolveNAAForColocation is the main entry point for NAA resolution in CreateVolume
// It extracts NAA label, checks firmware version, and resolves NAA to volume ID.
// The arrayID parameter is used to cache firmware version results per array.
func resolveNAAForColocation(ctx context.Context, params map[string]string, client gopowerstore.Client, arrayID string) *NAAResolutionResult {
	pvcName := params[KeyCSIPVCName]

	// Extract NAA label from PVC labels
	naaID := extractNAALabelFromParams(params)
	if naaID == "" {
		// Check if label key exists but value is empty
		if _, exists := params[KeyAffinitySourceNAA]; exists {
			log.WithFields(log.Fields{
				log.FieldComponent:  "controller",
				log.FieldOperation:  "NAAResolution",
				"pvc_name":          pvcName,
				"resolution_status": "failure",
			}).Warnf("NAA label present but empty; provisioning without affinity hint")
			return &NAAResolutionResult{
				Success:       false,
				FailureReason: "empty NAA ID",
			}
		}
		// No NAA label present - this is normal for non-MTV volumes
		return nil
	}

	// Check firmware version (cached per array after first check)
	if !CheckFirmwareVersion(ctx, client, arrayID) {
		log.WithFields(log.Fields{
			log.FieldComponent:  "controller",
			log.FieldOperation:  "NAAResolution",
			"pvc_name":          pvcName,
			log.FieldArrayID:    arrayID,
			"resolution_status": "failure",
		}).Warnf("NAA label present but firmware < %.1f; provisioning without affinity hint", MinFirmwareVersionForNAA)
		return &NAAResolutionResult{
			Success:       false,
			FailureReason: "firmware version too old",
		}
	}

	// Resolve NAA to volume ID
	result, err := resolveNAAToVolumeID(ctx, client, naaID)
	if err != nil {
		log.WithFields(log.Fields{
			log.FieldComponent:  "controller",
			log.FieldOperation:  "NAAResolution",
			"pvc_name":          pvcName,
			"resolution_status": "failure",
			"error_details":     sanitizeAPIError(err),
		}).Warnf("NAA resolution error; provisioning without affinity hint")
		return &NAAResolutionResult{
			Success:       false,
			FailureReason: sanitizeAPIError(err),
		}
	}

	return result
}

// verifyPlacement queries the created target volume to determine actual appliance placement
// and compares it with the source appliance ID to determine if XCOPY is possible
func verifyPlacement(ctx context.Context, client gopowerstore.Client, targetVolumeID, sourceApplianceID string) *PlacementVerificationResult {
	if client == nil {
		return &PlacementVerificationResult{
			Outcome:           PlacementHostCopyFallback,
			SourceApplianceID: sourceApplianceID,
		}
	}

	if targetVolumeID == "" || sourceApplianceID == "" {
		return &PlacementVerificationResult{
			Outcome: PlacementVerificationFailed,
			Error:   nil,
		}
	}

	// Query target volume to get its appliance ID
	targetVolume, err := client.GetVolume(ctx, targetVolumeID)
	if err != nil {
		log.WithFields(log.Fields{
			log.FieldComponent:  "controller",
			log.FieldOperation:  "PlacementVerification",
			"target_volume_id":  targetVolumeID,
			"placement_outcome": "unknown",
			"error_details":     sanitizeAPIError(err),
		}).Warnf("Placement verification failed; volume created successfully but placement outcome unknown")
		return &PlacementVerificationResult{
			Outcome:           PlacementVerificationFailed,
			SourceApplianceID: sourceApplianceID,
			Error:             err,
		}
	}

	targetApplianceID := targetVolume.ApplianceID

	// Compare appliance IDs
	if targetApplianceID == sourceApplianceID {
		log.WithFields(log.Fields{
			log.FieldComponent:    "controller",
			log.FieldOperation:    "PlacementVerification",
			"target_volume_id":    targetVolumeID,
			"target_appliance_id": targetApplianceID,
			"source_appliance_id": sourceApplianceID,
			"placement_outcome":   "xcopy",
		}).Infof("Placement verification: target on same appliance as source (XCOPY-offload eligible)")
		return &PlacementVerificationResult{
			Outcome:           PlacementXCOPYSuccess,
			TargetApplianceID: targetApplianceID,
			SourceApplianceID: sourceApplianceID,
		}
	}

	log.WithFields(log.Fields{
		log.FieldComponent:    "controller",
		log.FieldOperation:    "PlacementVerification",
		"target_volume_id":    targetVolumeID,
		"target_appliance_id": targetApplianceID,
		"source_appliance_id": sourceApplianceID,
		"placement_outcome":   "host-copy",
	}).Infof("Placement verification: target on different appliance than source (host-copy required)")
	return &PlacementVerificationResult{
		Outcome:           PlacementHostCopyFallback,
		TargetApplianceID: targetApplianceID,
		SourceApplianceID: sourceApplianceID,
	}
}
