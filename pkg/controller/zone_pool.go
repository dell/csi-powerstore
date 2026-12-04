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
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	log "github.com/dell/csmlog"
	"github.com/dell/gopowerstore"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// DefaultCapacityPollInterval is the default interval for background capacity cache refresh.
	DefaultCapacityPollInterval = 5 * time.Minute
	// MaxCapacityPollTimeout caps a single system's capacity query. A system that does not answer
	// within min(poll interval, MaxCapacityPollTimeout) is marked unavailable for this cycle, so an
	// unreachable array cannot hold a poll for the full REST client timeout (120 s).
	MaxCapacityPollTimeout = 30 * time.Second
)

// CapacityInfo holds cached capacity data for a single PowerStore system.
type CapacityInfo struct {
	// PhysicalTotal is the total physical capacity in bytes.
	PhysicalTotal int64
	// PhysicalUsed is the used physical capacity in bytes.
	PhysicalUsed int64
	// LastUpdated is the timestamp of the last successful capacity query.
	LastUpdated time.Time
}

// Utilization returns the capacity utilization as a fraction in [0.0, 1.0].
// Returns 0.0 if PhysicalTotal is zero to avoid division by zero.
func (c *CapacityInfo) Utilization() float64 {
	if c.PhysicalTotal <= 0 {
		return 0.0
	}
	util := float64(c.PhysicalUsed) / float64(c.PhysicalTotal)
	if util < 0 {
		return 0.0
	}
	if util > 1.0 {
		return 1.0
	}
	return util
}

// FreeSpace returns the remaining usable capacity in bytes.
func (c *CapacityInfo) FreeSpace() int64 {
	free := c.PhysicalTotal - c.PhysicalUsed
	if free < 0 {
		return 0
	}
	return free
}

// IsAtCapacity reports whether the system cannot accept a volume of requestedBytes (FG-16).
// The decision is made against the API-reported free space and the requested size, never
// against a fixed utilization percentage. A system that reports no total capacity is treated
// as "unknown" rather than full.
//
// Physical capacity semantics: FreeSpace uses PhysicalTotal - PhysicalUsed from the
// SpaceMetricsByCluster endpoint. PowerStore's PhysicalUsed already accounts for data
// reduction, deduplication, and compression, so the remaining physical free space is the
// correct measure of provisionability. Comparing the logical requested size against physical
// free space is intentionally conservative for thin-provisioned environments: it ensures
// headroom exists on the physical media. In heavily deduplicated environments this may
// occasionally reject requests that PowerStore could technically accept; that is the
// accepted trade-off for the FG-16 API-driven capacity check.
func (c *CapacityInfo) IsAtCapacity(requestedBytes int64) bool {
	if c.PhysicalTotal <= 0 {
		return false
	}
	free := c.FreeSpace()
	return free <= 0 || free < requestedBytes
}

// CapacityQuerier abstracts the capacity query for testability.
// In production this wraps gopowerstore.Client.SpaceMetricsByCluster.
type CapacityQuerier interface {
	// QueryCapacity returns (physicalTotal, physicalUsed, error) for a system.
	QueryCapacity(ctx context.Context, client gopowerstore.Client) (int64, int64, error)
}

// defaultCapacityQuerier queries capacity via the SpaceMetricsByCluster API (Q7).
// No new endpoint or gopowerstore change is introduced — this uses the existing
// space_metrics_by_cluster endpoint that returns PhysicalTotal and PhysicalUsed.
type defaultCapacityQuerier struct{}

func (d *defaultCapacityQuerier) QueryCapacity(ctx context.Context, client gopowerstore.Client) (int64, int64, error) {
	resp, err := client.SpaceMetricsByCluster(ctx, "0", gopowerstore.FiveMins)
	if err != nil {
		return 0, 0, err
	}
	if len(resp) == 0 {
		return 0, 0, status.Error(codes.Internal, "no capacity metrics returned from system")
	}
	// Latest entry contains the most recent metrics
	last := resp[len(resp)-1]
	var total, used int64
	if last.PhysicalTotal != nil {
		total = *last.PhysicalTotal
	}
	if last.PhysicalUsed != nil {
		used = *last.PhysicalUsed
	}
	return total, used, nil
}

// ZonePoolManager manages per-zone pools of PowerStore systems and their capacity caches.
// It implements FR-3's capacity-based selection algorithm with zone-level mutex scoping (FG-12).
type ZonePoolManager struct {
	// mu protects the zonePools map structure itself (add/remove zones).
	mu sync.RWMutex

	// zonePools maps zone name → list of system globalIDs in that zone.
	zonePools map[string][]string

	// capacityCache maps system globalID → cached capacity info.
	capacityCache map[string]*CapacityInfo

	// unreachable holds systems whose most recent capacity poll failed, i.e. systems with no
	// successful poll within the current capacity-poll-interval (FR-5).
	unreachable map[string]bool

	// metrics holds the Multi-AZ Prometheus metrics; nil when metrics are not configured.
	metrics *ZoneMetrics

	// zoneMutexes provides per-zone mutexes for the selection decision (FG-12).
	// The mutex scopes cache-read + selection only; it is released before any REST call.
	zoneMutexes map[string]*sync.Mutex

	// pollInterval is the background refresh interval.
	pollInterval time.Duration

	// querier abstracts the capacity query for testability.
	querier CapacityQuerier

	// arrays provides access to the current array configuration.
	arrays func() map[string]*array.PowerStoreArray

	// stopCh signals the background refresh loop to stop.
	stopCh chan struct{}

	// stopped tracks whether Stop has been called.
	stopped bool

	// started tracks whether Start has launched the background loop; a second Start is a no-op.
	started bool

	// lifeCtx is cancelled by Stop so capacity queries still in flight are abandoned instead of
	// holding shutdown until they time out.
	lifeCtx    context.Context
	lifeCancel context.CancelFunc

	// wg tracks the background loop and every in-flight capacity refresh so Stop can wait for them.
	wg sync.WaitGroup

	// refreshGen and appliedGen order concurrent capacity refreshes of one system. A refresh takes
	// the next generation before it queries; its result is applied only if no refresh that started
	// later has already been applied, so a slow old answer cannot overwrite a newer one.
	refreshGen map[string]uint64
	appliedGen map[string]uint64

	// notifySystemUnavailable is an optional callback invoked exactly once when a system
	// transitions from reachable to unreachable during a background capacity poll (FR-3-C,
	// ER §2.5). The callback is set by the controller Service via SetSystemUnavailableNotifier
	// so the ZonePoolManager does not need to import k8s.io/client-go.
	notifySystemUnavailable func(zone, systemID, reason string)
}

// NewZonePoolManager creates a new ZonePoolManager with the given poll interval and array accessor.
func NewZonePoolManager(pollInterval time.Duration, arraysFn func() map[string]*array.PowerStoreArray) *ZonePoolManager {
	if pollInterval <= 0 {
		pollInterval = DefaultCapacityPollInterval
	}
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	return &ZonePoolManager{
		zonePools:     make(map[string][]string),
		capacityCache: make(map[string]*CapacityInfo),
		unreachable:   make(map[string]bool),
		zoneMutexes:   make(map[string]*sync.Mutex),
		pollInterval:  pollInterval,
		querier:       &defaultCapacityQuerier{},
		arrays:        arraysFn,
		stopCh:        make(chan struct{}),
		lifeCtx:       lifeCtx,
		lifeCancel:    lifeCancel,
		refreshGen:    make(map[string]uint64),
		appliedGen:    make(map[string]uint64),
	}
}

// SetQuerier overrides the capacity querier (used in tests).
func (zpm *ZonePoolManager) SetQuerier(q CapacityQuerier) {
	zpm.querier = q
}

// SetMetrics attaches the Multi-AZ Prometheus metrics. Passing nil disables metric updates.
func (zpm *ZonePoolManager) SetMetrics(m *ZoneMetrics) {
	zpm.metrics = m
}

// SetSystemUnavailableNotifier registers a callback that is invoked exactly once when a system
// transitions from reachable to unreachable during a background capacity poll (FR-3-C, ER §2.5).
// The callback receives the zone name, system globalID, and a human-readable reason string.
// Passing nil disables the notification.
func (zpm *ZonePoolManager) SetSystemUnavailableNotifier(fn func(zone, systemID, reason string)) {
	zpm.notifySystemUnavailable = fn
}

// RecordProvisioning counts one successful zone-aware provisioning on the given system.
func (zpm *ZonePoolManager) RecordProvisioning(zone, system string) {
	zpm.metrics.IncProvisioning(zone, system)
}

// publishSystemStateLocked pushes a system's availability and utilization to the Prometheus
// gauges. A system is available when its last poll succeeded and it is not completely full.
// The caller must hold zpm.mu.
func (zpm *ZonePoolManager) publishSystemStateLocked(zone, globalID string) {
	info, cached := zpm.capacityCache[globalID]
	zpm.metrics.SetSystemAvailable(zone, globalID, !zpm.unreachable[globalID] && !(cached && info.IsAtCapacity(0)))
	if cached && info.PhysicalTotal > 0 {
		zpm.metrics.SetSystemUtilization(zone, globalID, info.Utilization())
	}
}

// BuildPools scans the current array configuration and builds zone → system mappings.
// Called on startup and on config hot-reload.
func (zpm *ZonePoolManager) BuildPools(arrays map[string]*array.PowerStoreArray) {
	zpm.mu.Lock()
	defer zpm.mu.Unlock()

	newPools := make(map[string][]string)
	for globalID, arr := range arrays {
		if arr.Zone == "" {
			continue
		}
		newPools[arr.Zone] = append(newPools[arr.Zone], globalID)
	}

	// Sort each zone's system list by globalID for deterministic ordering
	for zone, systems := range newPools {
		sort.Strings(systems)
		newPools[zone] = systems
	}

	zpm.zonePools = newPools

	// Drop gauges of systems that left the configuration, then republish the ones that remain
	// from the cache so there is no reporting gap until the next poll.
	zpm.metrics.resetSystemSeries()
	zpm.metrics.SetZoneCount(len(newPools))
	for zone, systems := range newPools {
		for _, globalID := range systems {
			zpm.publishSystemStateLocked(zone, globalID)
		}
	}

	// Ensure zone mutexes exist for all zones
	for zone := range newPools {
		if _, ok := zpm.zoneMutexes[zone]; !ok {
			zpm.zoneMutexes[zone] = &sync.Mutex{}
		}
	}

	log.WithFields(log.Fields{
		log.FieldComponent: "zone-pool",
		log.FieldOperation: "BuildPools",
		"zone_count":       len(newPools),
	}).Info("zone pools rebuilt")

	for zone, systems := range newPools {
		log.WithFields(log.Fields{
			log.FieldComponent: "zone-pool",
			log.FieldOperation: "BuildPools",
			"zone":             zone,
			"system_count":     len(systems),
			"systems":          systems,
		}).Info("zone pool configuration")
	}
}

// IsPooledZone returns true if the given zone has more than one system (i.e., it's a pool).
func (zpm *ZonePoolManager) IsPooledZone(zone string) bool {
	zpm.mu.RLock()
	defer zpm.mu.RUnlock()
	return len(zpm.zonePools[zone]) > 1
}

// HasZone returns true if the given zone has at least one system mapped.
func (zpm *ZonePoolManager) HasZone(zone string) bool {
	zpm.mu.RLock()
	defer zpm.mu.RUnlock()
	return len(zpm.zonePools[zone]) > 0
}

// SystemsInZone returns the list of system globalIDs in the given zone.
func (zpm *ZonePoolManager) SystemsInZone(zone string) []string {
	zpm.mu.RLock()
	defer zpm.mu.RUnlock()
	systems := zpm.zonePools[zone]
	result := make([]string, len(systems))
	copy(result, systems)
	return result
}

// GetCapacity returns the cached capacity info for a system, or nil if not cached.
func (zpm *ZonePoolManager) GetCapacity(globalID string) *CapacityInfo {
	zpm.mu.RLock()
	defer zpm.mu.RUnlock()
	if info, ok := zpm.capacityCache[globalID]; ok {
		cp := *info
		return &cp
	}
	return nil
}

// SelectSystem selects the best system from a pooled zone for provisioning.
// It implements the lowest-capacity-utilization algorithm with:
// - Protocol-compatibility filtering against the requesting node
// - Lexicographically-lowest globalID tiebreaker (FG-19)
// - Zone-level mutex scoped to cache-read + selection only (FG-12)
//
// The conn parameter carries per-array connectivity information for protocol filtering.
// Pass nil when connectivity filtering is not needed (all systems eligible). For NFS volumes the
// map carries the systems for which the node published an NFS label (see extractNodeConnectivity).
//
// SelectSystem does not know the requested volume size, so it only excludes systems that are
// unreachable or completely full. Use SelectSystemForSize to apply the per-request FG-16 check.
func (zpm *ZonePoolManager) SelectSystem(zone string, conn NodeConnectivity) (*array.PowerStoreArray, error) {
	return zpm.SelectSystemForSize(zone, conn, 0)
}

// SelectSystemForSize selects the best eligible system in the zone for a volume of requestedBytes.
// Before the lowest-utilization comparison runs, systems that are unreachable (no successful
// poll) or at-capacity for this request (FG-16) are removed from the candidate set.
func (zpm *ZonePoolManager) SelectSystemForSize(zone string, conn NodeConnectivity, requestedBytes int64) (*array.PowerStoreArray, error) {
	res, err := zpm.SelectSystemDetailed(zone, conn, requestedBytes)
	if err != nil {
		return nil, err
	}
	return res.Array, nil
}

// NodeConnectivity maps each reachable array's Kubernetes-encoded IP address to the set of
// transport protocols via which the node can reach it. The map is built from CreateVolume
// AccessibilityRequirements topology segments that follow the format:
//
//	<driver-name>/<encodedIP>-<protocol>: "true"
//
// where <protocol> is one of: iscsi, fc, nvmetcp, nvmefc.
//
// For NFS volumes the segments are <driver-name>/<encodedIP>-nfs and the recorded transport is
// NoneTransport.
//
// nil means no connectivity information is available (topology-less requests) and disables
// per-array filtering so all systems remain eligible.
type NodeConnectivity map[string][]identifiers.TransportType

// CanReach reports whether the node can reach the given array using a protocol compatible with
// the array's configured block protocol.  Returns true when the connectivity map is nil (no
// filtering requested) or when the array's encoded IP is in the map with a matching protocol.
func (nc NodeConnectivity) CanReach(arr *array.PowerStoreArray) bool {
	if nc == nil {
		return true
	}
	encodedIP := identifiers.EncodeIPForKubernetes(arr.GetIP())
	protos, ok := nc[encodedIP]
	if !ok {
		// No topology label for this array IP — node has no known connectivity to it.
		return false
	}
	for _, proto := range protos {
		if isProtocolCompatible(arr.BlockProtocol, proto) {
			return true
		}
	}
	return false
}

// SelectSystemDetailed behaves like SelectSystemForSize but returns the full decision record
// (systems evaluated, systems skipped and why, selection reason, outcome). When every system in
// the zone is unavailable it returns an *AllSystemsUnavailableError (AC-007, FG-10, FG-20); this
// applies equally to dedicated single-system zones.
func (zpm *ZonePoolManager) SelectSystemDetailed(zone string, conn NodeConnectivity, requestedBytes int64) (*SelectionResult, error) {
	start := time.Now()
	zpm.mu.RLock()
	systems, ok := zpm.zonePools[zone]
	if !ok || len(systems) == 0 {
		zpm.mu.RUnlock()
		return nil, status.Errorf(codes.InvalidArgument,
			"no systems mapped to zone %q; check zone-to-system configuration in the driver secret", zone)
	}
	zoneMu, hasMu := zpm.zoneMutexes[zone]
	zpm.mu.RUnlock()

	if !hasMu {
		return nil, status.Errorf(codes.Internal, "zone mutex not found for zone %q", zone)
	}

	defer func() { zpm.metrics.ObserveSelection(zone, time.Since(start)) }()

	// FG-12: zone-level mutex scopes cache-read + selection decision only.
	// It is released before any PowerStore REST call.
	zoneMu.Lock()
	defer zoneMu.Unlock()

	arrays := zpm.arrays()
	type candidate struct {
		globalID    string
		arr         *array.PowerStoreArray
		utilization float64
		cached      bool
	}

	var candidates []candidate
	var evaluated []string
	var failures []SystemFailure
	for _, globalID := range systems {
		arr, exists := arrays[globalID]
		if !exists {
			continue
		}

		// Per-array connectivity filtering (FR-3-A, ER §2.3 Q2): exclude systems the node
		// cannot reach via a compatible protocol (for NFS: systems without a node NFS label).
		// conn.CanReach returns true for nil conn (no-info) so topology-less requests pass
		// through unfiltered.
		if !conn.CanReach(arr) {
			log.WithFields(log.Fields{
				log.FieldComponent: "zone-pool",
				log.FieldOperation: "SelectSystem",
				"zone":             zone,
				"system":           globalID,
				"system_protocol":  arr.BlockProtocol,
			}).Debug("system excluded: node has no reachable connectivity label for this array")
			continue
		}
		evaluated = append(evaluated, globalID)

		// Uncached systems (capacity query not yet completed) are treated as
		// least-preferred (utilization = 1.0) to avoid routing traffic to a system whose
		// health is unknown. Once the capacity cache refreshes, the real utilization takes over.
		util := float64(1.0) // default: least-preferred
		zpm.mu.RLock()
		info, cached := zpm.capacityCache[globalID]
		unreachable := zpm.unreachable[globalID]
		atCapacity := cached && info.IsAtCapacity(requestedBytes)
		if cached && info.PhysicalTotal > 0 {
			util = info.Utilization()
		}
		zpm.mu.RUnlock()

		// FR-5 eligibility gate: unreachable and at-capacity systems never reach the
		// utilization comparison.
		if unreachable || atCapacity {
			reason := FailureReasonCapacityExhausted
			if unreachable {
				reason = FailureReasonUnreachable
			}
			failures = append(failures, SystemFailure{SystemID: globalID, Reason: reason})
			log.WithFields(log.Fields{
				log.FieldComponent: "zone-pool",
				log.FieldOperation: "SelectSystem",
				"zone":             zone,
				"system":           globalID,
				"reason":           reason,
			}).Debug("system excluded: unavailable")
			continue
		}

		candidates = append(candidates, candidate{
			globalID:    globalID,
			arr:         arr,
			utilization: util,
			cached:      cached && info.PhysicalTotal > 0,
		})
	}

	if len(candidates) == 0 && len(failures) > 0 {
		unavailableErr := &AllSystemsUnavailableError{Zone: zone, Failures: failures}
		log.WithFields(log.Fields{
			log.FieldComponent: "zone-pool",
			log.FieldOperation: "SelectSystem",
			"zone":             zone,
			"attempted":        len(failures),
			log.FieldError:     unavailableErr.Error(),
		}).Error("all systems in zone unavailable")
		return nil, unavailableErr
	}
	if len(candidates) == 0 {
		return nil, status.Errorf(codes.ResourceExhausted,
			"no reachable protocol-compatible systems available in zone %q", zone)
	}

	// Sort by utilization ascending, then by globalID ascending for deterministic tiebreak (FG-19)
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].utilization != candidates[j].utilization {
			return candidates[i].utilization < candidates[j].utilization
		}
		return candidates[i].globalID < candidates[j].globalID
	})

	selected := candidates[0]
	reason := "capacity not yet known"
	if len(systems) == 1 {
		reason = "dedicated system"
	} else if selected.cached {
		reason = fmt.Sprintf("lowest capacity utilization: %.0f%%", selected.utilization*100)
	}
	outcome := OutcomeSelected
	if len(failures) > 0 {
		outcome = OutcomeFailover
		failed := make([]string, 0, len(failures))
		details := make([]string, 0, len(failures))
		for _, f := range failures {
			failed = append(failed, f.SystemID)
			details = append(details, fmt.Sprintf("%s: %s", f.SystemID, f.Reason))
		}
		log.WithFields(log.Fields{
			log.FieldComponent: "zone-pool",
			log.FieldOperation: "SelectSystem",
			"zone":             zone,
			"failed_systems":   failed,
			"failover_target":  selected.globalID,
			"reasons":          strings.Join(details, "; "),
		}).Warn("zone failover: provisioning on remaining available system")
	}
	log.WithFields(log.Fields{
		log.FieldComponent: "zone-pool",
		log.FieldOperation: "SelectSystem",
		"zone":             zone,
		"selected_system":  selected.globalID,
		"utilization":      selected.utilization,
		"candidates":       len(candidates),
	}).Info("system selected from zone pool")

	return &SelectionResult{
		Zone:      zone,
		Array:     selected.arr,
		Evaluated: evaluated,
		Failures:  failures,
		Reason:    reason,
		Outcome:   outcome,
	}, nil
}

// IsSystemReachable reports whether the system's most recent capacity poll succeeded.
// A system that has not been polled yet is reported as reachable (state unknown).
func (zpm *ZonePoolManager) IsSystemReachable(globalID string) bool {
	zpm.mu.RLock()
	defer zpm.mu.RUnlock()
	return !zpm.unreachable[globalID]
}

// isProtocolCompatible checks whether a system's block protocol is compatible
// with the requesting node's transport protocol.
// NFS volumes pass NoneTransport, which is compatible with all systems.
// AUTO transport systems are compatible with any node protocol.
func isProtocolCompatible(systemProtocol, nodeProtocol identifiers.TransportType) bool {
	// NFS volumes don't need block protocol compatibility
	if nodeProtocol == identifiers.NoneTransport || nodeProtocol == "" {
		return true
	}
	// AUTO-detect systems are compatible with any node protocol
	if systemProtocol == identifiers.AutoDetectTransport {
		return true
	}
	// Exact match
	return systemProtocol == nodeProtocol
}

// RefreshCapacity queries capacity for all systems in all zones and updates the cache.
// Systems are polled concurrently and each query is bounded by pollTimeout(), so one unreachable
// system neither delays the others nor holds the cycle (including the initial synchronous refresh
// in Start) for longer than that bound.
func (zpm *ZonePoolManager) RefreshCapacity(ctx context.Context) {
	arrays := zpm.arrays()

	zpm.mu.RLock()
	allSystems := make(map[string]bool)
	for _, systems := range zpm.zonePools {
		for _, globalID := range systems {
			allSystems[globalID] = true
		}
	}
	zpm.mu.RUnlock()

	var wg sync.WaitGroup
	for globalID := range allSystems {
		arr, ok := arrays[globalID]
		if !ok {
			continue
		}
		wg.Add(1)
		go func(id string, a *array.PowerStoreArray) {
			defer wg.Done()
			zpm.refreshSystemCapacity(ctx, id, a)
		}(globalID, arr)
	}
	wg.Wait()
}

// RefreshSystemCapacity queries and updates the capacity cache for a single system.
// Called on provisioning failure to allow subsequent requests to select a different system (NFR-2).
func (zpm *ZonePoolManager) RefreshSystemCapacity(ctx context.Context, globalID string) {
	arrays := zpm.arrays()
	arr, ok := arrays[globalID]
	if !ok {
		return
	}
	zpm.refreshSystemCapacity(ctx, globalID, arr)
}

// pollTimeout returns the per-system capacity query bound: min(poll interval, MaxCapacityPollTimeout).
func (zpm *ZonePoolManager) pollTimeout() time.Duration {
	return min(zpm.pollInterval, MaxCapacityPollTimeout)
}

// zoneOfLocked returns the zone whose pool currently holds globalID. The caller must hold zpm.mu.
func (zpm *ZonePoolManager) zoneOfLocked(globalID string) (string, bool) {
	for zone, systems := range zpm.zonePools {
		if slices.Contains(systems, globalID) {
			return zone, true
		}
	}
	return "", false
}

// beginApplyLocked decides whether the result of the refresh with generation gen may be applied to
// globalID and returns the zone to publish it under. It rejects a result that a later refresh has
// already superseded, and a result for a system that has since left its zone pool (a hot-reload
// moved or removed it while the query was in flight). The zone is taken from the live pools, not from
// the array object captured before the query. The caller must hold zpm.mu.
func (zpm *ZonePoolManager) beginApplyLocked(globalID string, gen uint64, capturedZone string) (string, bool) {
	if gen < zpm.appliedGen[globalID] {
		return "", false
	}
	zone, pooled := zpm.zoneOfLocked(globalID)
	if !pooled {
		if capturedZone != "" {
			return "", false
		}
		zone = capturedZone
	}
	zpm.appliedGen[globalID] = gen
	return zone, true
}

func (zpm *ZonePoolManager) refreshSystemCapacity(ctx context.Context, globalID string, arr *array.PowerStoreArray) {
	zpm.mu.Lock()
	if zpm.stopped {
		zpm.mu.Unlock()
		return
	}
	zpm.wg.Add(1)
	zpm.refreshGen[globalID]++
	gen := zpm.refreshGen[globalID]
	zpm.mu.Unlock()
	defer zpm.wg.Done()

	queryCtx, cancel := context.WithTimeout(ctx, zpm.pollTimeout())
	abandonOnStop := context.AfterFunc(zpm.lifeCtx, cancel)
	defer func() {
		abandonOnStop()
		cancel()
	}()
	total, used, err := zpm.querier.QueryCapacity(queryCtx, arr.GetClient())
	if zpm.lifeCtx.Err() != nil {
		return // shut down while querying: drop the result, do not report it as an outage
	}
	if err != nil {
		zpm.mu.Lock()
		zone, apply := zpm.beginApplyLocked(globalID, gen, arr.Zone)
		if !apply {
			zpm.mu.Unlock()
			return
		}
		// Conservative behavior (ER FG-16): any capacity-query error — including
		// timeouts, empty responses, and hard connectivity failures — marks the system
		// unreachable for the current poll interval (default 5 min). This is
		// intentionally strict because the PowerStore SpaceMetricsByCluster API does
		// not distinguish "metrics endpoint temporarily unavailable" from "array
		// unreachable"; treating them identically avoids provisioning on a full array
		// when only the stats service has restarted. The tradeoff is that a transient
		// metrics-API hiccup on an otherwise healthy array may cause a brief
		// provisioning outage until the next poll. This was flagged in PR review (Issue
		// 4, meghana-gm #7147953); keeping the conservative path pending a decision on
		// whether the PowerStore client should distinguish error categories (e.g.,
		// returning a typed ErrMetricsUnavailable that the zone-pool could use to
		// apply a last-known-good fallback).
		wasReachable := !zpm.unreachable[globalID]
		zpm.unreachable[globalID] = true
		zpm.publishSystemStateLocked(zone, globalID)
		zpm.mu.Unlock()
		if wasReachable {
			log.WithFields(log.Fields{
				log.FieldComponent: "zone-pool",
				log.FieldOperation: "RefreshCapacity",
				log.FieldArrayID:   globalID,
			}).Warn("system marked unavailable: capacity poll failed")
			// FR-3-C, ER §2.5: emit K8s Warning event at detection time (not deferred to next
			// provisioning attempt). The notifier is set by the controller Service so the
			// ZonePoolManager does not need to import k8s.io/client-go directly.
			if zpm.notifySystemUnavailable != nil {
				zpm.notifySystemUnavailable(zone, globalID, "capacity poll failed")
			}
		}
		log.WithFields(log.Fields{
			log.FieldComponent: "zone-pool",
			log.FieldOperation: "RefreshCapacity",
			log.FieldArrayID:   globalID,
			log.FieldError:     err.Error(),
		}).Warn("failed to query capacity for system")
		return
	}

	zpm.mu.Lock()
	zone, apply := zpm.beginApplyLocked(globalID, gen, arr.Zone)
	if !apply {
		zpm.mu.Unlock()
		return
	}
	zpm.capacityCache[globalID] = &CapacityInfo{
		PhysicalTotal: total,
		PhysicalUsed:  used,
		LastUpdated:   time.Now(),
	}
	wasUnreachable := zpm.unreachable[globalID]
	delete(zpm.unreachable, globalID)
	zpm.publishSystemStateLocked(zone, globalID)
	zpm.mu.Unlock()
	if wasUnreachable {
		log.WithFields(log.Fields{
			log.FieldComponent: "zone-pool",
			log.FieldOperation: "RefreshCapacity",
			log.FieldArrayID:   globalID,
		}).Info("system recovered: capacity poll succeeded, re-entering selection pool")
	}

	var utilizationPct interface{}
	if total > 0 {
		utilizationPct = float64(used) / float64(total) * 100
	}
	log.WithFields(log.Fields{
		log.FieldComponent: "zone-pool",
		log.FieldOperation: "RefreshCapacity",
		log.FieldArrayID:   globalID,
		"physical_total":   total,
		"physical_used":    used,
		"utilization_pct":  utilizationPct,
	}).Debug("capacity cache updated")
}

// Start begins the background capacity refresh loop. It runs the loop at most once: a second call,
// or a call after Stop, does nothing.
func (zpm *ZonePoolManager) Start(ctx context.Context) {
	zpm.mu.Lock()
	if zpm.started || zpm.stopped {
		zpm.mu.Unlock()
		return
	}
	zpm.started = true
	zpm.wg.Add(1)
	zpm.mu.Unlock()

	// Do an initial refresh before starting the ticker
	zpm.RefreshCapacity(ctx)

	go func() {
		defer zpm.wg.Done()
		ticker := time.NewTicker(zpm.pollInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				zpm.RefreshCapacity(ctx)
			case <-zpm.stopCh:
				return
			case <-ctx.Done():
				return
			}
		}
	}()

	log.WithFields(log.Fields{
		log.FieldComponent: "zone-pool",
		log.FieldOperation: "Start",
		"poll_interval":    zpm.pollInterval.String(),
	}).Info("background capacity refresh started")
}

// Stop signals the background refresh loop to stop, abandons capacity queries still in flight, and
// waits for the loop and any running refresh to finish. It is safe to call more than once.
func (zpm *ZonePoolManager) Stop() {
	zpm.mu.Lock()
	if !zpm.stopped {
		close(zpm.stopCh)
		zpm.stopped = true
		zpm.lifeCancel()
	}
	zpm.mu.Unlock()
	zpm.wg.Wait()
}

// extractNodeConnectivity builds a NodeConnectivity map from the CreateVolume request's
// AccessibilityRequirements topology segments (both Preferred and Requisite).
//
// For NFS volumes, only the NFS segments (csi-powerstore.dellemc.com/<encodedIP>-nfs: "true")
// are collected. Each is recorded with NoneTransport, which isProtocolCompatible accepts for any
// system, so the only filtering applied is "the node published an NFS label for this system".
// A node publishes that label only when the system has an NFS-enabled NAS server, so this keeps
// systems that cannot serve NFS out of pooled selection. FG-09 homogeneity validation does not
// cover this: it compares block protocols only and never looks at NAS configuration.
// For block volumes, inspects topology segment keys injected by the external-provisioner from
// CSINode labels. Keys follow the format:
//
//	csi-powerstore.dellemc.com/<encodedIP>-<protocol>: "true"
//
// where <encodedIP> is the array IP encoded for Kubernetes label syntax (dots/colons → dashes)
// and <protocol> is one of: iscsi, fc, nvmetcp, nvmefc.
//
// Only segments with value "true" are counted. Each array's encoded IP maps to the set of
// protocols via which the node can reach it. nil is returned when no block-protocol segments
// (or, for NFS volumes, no NFS segments) are found (flat topology / topology-less) — callers
// treat nil as "allow all systems".
//
// Checking "-nvmefc" before "-fc" prevents an NVMe/FC key from being mis-classified as plain
// FC (HasSuffix("-nvmefc", "-fc") is true; the ordered switch handles this).
//
// This satisfies ER §2.3 Q2: "filter systems by transport protocol compatibility with the node."
func extractNodeConnectivity(req *csi.CreateVolumeRequest) NodeConnectivity {
	// Use isNFSRequest so both the modern csi.storage.k8s.io/fstype key and the legacy FsType
	// key are recognised consistently across the codebase.
	nfs := isNFSRequest(req)

	ar := req.GetAccessibilityRequirements()
	if ar == nil {
		return nil
	}

	prefix := identifiers.Name + "/"
	result := make(NodeConnectivity)

	// Scan both Preferred and Requisite so that topology-only-in-requisite configurations
	// (e.g. certain Immediate binding scenarios) are handled correctly.
	allTopos := append(ar.GetPreferred(), ar.GetRequisite()...)
	for _, topo := range allTopos {
		for key, val := range topo.GetSegments() {
			if val != "true" {
				continue // only count active connectivity labels
			}
			if !strings.HasPrefix(key, prefix) {
				continue // not a csi-powerstore topology key
			}
			rest := key[len(prefix):]
			var proto identifiers.TransportType
			var encodedIP string
			switch {
			case nfs:
				if !strings.HasSuffix(rest, "-nfs") {
					continue // block-protocol keys are irrelevant to NFS volumes
				}
				proto = identifiers.NoneTransport
				encodedIP = rest[:len(rest)-4]
			case strings.HasSuffix(rest, "-iscsi"):
				proto = identifiers.ISCSITransport
				encodedIP = rest[:len(rest)-6]
			case strings.HasSuffix(rest, "-nvmetcp"):
				proto = identifiers.NVMETCPTransport
				encodedIP = rest[:len(rest)-8]
			case strings.HasSuffix(rest, "-nvmefc"):
				// Check "-nvmefc" before "-fc" to avoid mis-classification.
				proto = identifiers.NVMEFCTransport
				encodedIP = rest[:len(rest)-7]
			case strings.HasSuffix(rest, "-fc"):
				proto = identifiers.FcTransport
				encodedIP = rest[:len(rest)-3]
			default:
				continue // not a block-protocol key (e.g. "-nfs")
			}
			if encodedIP != "" {
				result[encodedIP] = append(result[encodedIP], proto)
			}
		}
	}

	if len(result) == 0 {
		return nil // no block-protocol connectivity found; allow all systems
	}
	log.WithFields(log.Fields{
		log.FieldComponent: "zone-pool",
		log.FieldOperation: "extractNodeConnectivity",
		"reachable_arrays": len(result),
	}).Debug("node connectivity extracted from AccessibilityRequirements topology segments")
	return result
}

// ParseCapacityPollInterval parses the capacity poll interval from the environment.
func ParseCapacityPollInterval() time.Duration {
	val := os.Getenv(identifiers.EnvCapacityPollInterval)
	if val == "" {
		return DefaultCapacityPollInterval
	}
	d, err := time.ParseDuration(val)
	if err != nil {
		log.WithFields(log.Fields{
			log.FieldComponent: "zone-pool",
			log.FieldOperation: "ParseCapacityPollInterval",
			log.FieldError:     err.Error(),
			"raw_value":        val,
		}).Warn("invalid capacity-poll-interval, using default 5m")
		return DefaultCapacityPollInterval
	}
	if d <= 0 {
		log.WithFields(log.Fields{
			log.FieldComponent: "zone-pool",
			log.FieldOperation: "ParseCapacityPollInterval",
			"raw_value":        val,
		}).Warn("capacity-poll-interval must be positive, using default 5m")
		return DefaultCapacityPollInterval
	}
	return d
}
