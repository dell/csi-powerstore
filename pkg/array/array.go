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

// Package array provides structs and methods for configuring connection to PowerStore array.
package array

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	"github.com/dell/csi-powerstore/v2/pkg/metrics"
	"github.com/dell/csm-dr/pkg/storage"
	log "github.com/dell/csmlog"
	csictx "github.com/dell/gocsi/context"
	"github.com/dell/gopowerstore"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	k8score "k8s.io/api/core/v1"
	"k8s.io/component-helpers/scheduling/corev1/nodeaffinity"
	"sigs.k8s.io/yaml"
)

var (
	// IPToArray - Store Array IPs
	IPToArray                map[string]string
	ipToArrayMux             sync.Mutex
	defaultMultiNasThreshold = 5
	defaultMultiNasCooldown  = 5 * time.Minute
)

// Consumer provides methods for safe management of arrays
type Consumer interface {
	Arrays() map[string]*PowerStoreArray
	SetArrays(map[string]*PowerStoreArray)
	DefaultArray() *PowerStoreArray
	SetDefaultArray(*PowerStoreArray)
	UpdateArrays(string, fs.Interface, ...prometheus.Registerer) error
}

// Locker provides implementation for safe management of arrays
type Locker struct {
	arraysLock       sync.Mutex
	defaultArrayLock sync.Mutex
	arrays           map[string]*PowerStoreArray
	defaultArray     *PowerStoreArray
	// lastRejectedZones holds the zone names that were rejected by FG-09 protocol-homogeneity
	// validation during the most recent UpdateArrays call. Protected by arraysLock. Read by
	// ZoneAwareReload to emit per-zone Warning K8s events (FR-1-A).
	lastRejectedZones []string
}

// LastRejectedZones returns the zone names that were rejected by zone protocol-homogeneity
// validation during the most recent UpdateArrays call (FG-09, FR-1-A). The returned slice
// is a copy and safe for the caller to hold after the lock is released.
func (s *Locker) LastRejectedZones() []string {
	s.arraysLock.Lock()
	defer s.arraysLock.Unlock()
	if len(s.lastRejectedZones) == 0 {
		return nil
	}
	cp := make([]string, len(s.lastRejectedZones))
	copy(cp, s.lastRejectedZones)
	return cp
}

// Get returns a PowerStoreArray associated with the globalID
// if one exists in the Locker.
//
// Satisfies the ArrayLister interface for csm-dr
func (s *Locker) Get(globalID string) (storage.HealthChecker, error) {
	log.Debugf("getting array for global ID %q", globalID)
	return s.GetOneArray(globalID)
}

// IsOnline returns true if the PowerStoreArray is online; false otherwise.
// Array status is determined by submitting a REST request for the array cluster
// using the gopowerstore API.
//
// Satisfies the HealthChecker interface for csm-dr.
func (psa *PowerStoreArray) IsOnline(ctx context.Context) bool {
	log.Debugf("checking if array %q is online", psa.GlobalID)
	_, err := psa.GetClient().GetCluster(ctx)
	if err != nil {
		log.Errorf("array %q is offline: %v", psa.GlobalID, err)
	}

	return err == nil
}

// Arrays is a getter for list of arrays
func (s *Locker) Arrays() map[string]*PowerStoreArray {
	s.arraysLock.Lock()
	defer s.arraysLock.Unlock()
	return s.arrays
}

// GetOneArray is a getter for an arrays based on globalID
func (s *Locker) GetOneArray(globalID string) (*PowerStoreArray, error) {
	s.arraysLock.Lock()
	defer s.arraysLock.Unlock()
	if arrayConfig, ok := s.arrays[globalID]; ok {
		return arrayConfig, nil
	}
	log.Errorf("array having globalID %s is not found in cache", globalID)
	return nil, fmt.Errorf("array not found")
}

// SetArrays adds an array
func (s *Locker) SetArrays(arrays map[string]*PowerStoreArray) {
	s.arraysLock.Lock()
	defer s.arraysLock.Unlock()
	s.arrays = arrays
}

// RemoveArray atomically removes the array with the given globalID from the published map; it is
// a no-op when the globalID is not present. Used by the node hot-reload path to withdraw an array
// whose host setup failed (SC-14). If the removed array was the default array, the remaining array
// with the lowest globalID becomes the default (nil when none remain), mirroring the fallback used
// when the config has no isDefault entry.
func (s *Locker) RemoveArray(globalID string) {
	s.arraysLock.Lock()
	if _, ok := s.arrays[globalID]; !ok {
		s.arraysLock.Unlock()
		return
	}
	updated := make(map[string]*PowerStoreArray, len(s.arrays)-1)
	for id, arr := range s.arrays {
		if id != globalID {
			updated[id] = arr
		}
	}
	s.arrays = updated
	s.arraysLock.Unlock()

	s.defaultArrayLock.Lock()
	defer s.defaultArrayLock.Unlock()
	if s.defaultArray == nil || s.defaultArray.GlobalID != globalID {
		return
	}
	s.defaultArray = nil
	if ids := slices.Sorted(maps.Keys(updated)); len(ids) > 0 {
		s.defaultArray = updated[ids[0]]
	}
	log.WithFields(log.Fields{
		log.FieldComponent: "array",
		log.FieldOperation: "RemoveArray",
		log.FieldArrayID:   globalID,
	}).Warn("removed array was the default array; default reassigned")
}

// DefaultArray is a getter for default array
func (s *Locker) DefaultArray() *PowerStoreArray {
	s.defaultArrayLock.Lock()
	defer s.defaultArrayLock.Unlock()
	return s.defaultArray
}

// SetDefaultArray sets default array
func (s *Locker) SetDefaultArray(array *PowerStoreArray) {
	s.defaultArrayLock.Lock()
	defer s.defaultArrayLock.Unlock()
	s.defaultArray = array
}

// setIPToArray safely updates the IPToArray matcher.
func setIPToArray(matcher map[string]string) {
	ipToArrayMux.Lock()
	defer ipToArrayMux.Unlock()
	IPToArray = matcher
}

// extractRawZoneLabels reads the config file and returns a map of globalID → raw zone label as
// written in the YAML, BEFORE any FG-09 validation stripping. Used to implement last-known-good
// semantics for rejected zones during hot-reload: if a zone fails validation in the new config,
// we can distinguish a user-intentional zone removal (Zone="" in raw YAML) from an FG-09-forced
// stripping (Zone="X" in raw YAML but stripped to "" after validation).
// Returns nil on any read/parse error (treated as unknown, partial-reload logic skipped).
func extractRawZoneLabels(f fs.Interface, filePath string) map[string]string {
	type minimalArray struct {
		GlobalID string `yaml:"globalID"`
		Zone     string `yaml:"zone"`
	}
	type minimalConfig struct {
		Arrays []*minimalArray `yaml:"arrays"`
	}
	data, err := f.ReadFile(filepath.Clean(filePath))
	if err != nil {
		return nil
	}
	var cfg minimalConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil
	}
	result := make(map[string]string, len(cfg.Arrays))
	for _, arr := range cfg.Arrays {
		if arr != nil && arr.GlobalID != "" {
			result[arr.GlobalID] = arr.Zone
		}
	}
	return result
}

// restoreRejectedZones replaces, in arrays, every system whose raw (pre-validation) zone in the new
// config is one of rejectedZones with its complete previous object from prevArrays (FG-09). Systems
// with no previous object are left as returned by getPowerStoreArrays (unzoned). The IP matcher is
// re-pointed at the restored endpoint and the returned default array is the restored object when
// the default system was restored.
func restoreRejectedZones(arrays, prevArrays map[string]*PowerStoreArray, rawZoneByID map[string]string,
	rejectedZones []string, matcher map[string]string, defaultArray *PowerStoreArray,
) *PowerStoreArray {
	for globalID, newArr := range arrays {
		rawZone := rawZoneByID[globalID]
		if rawZone == "" || !slices.Contains(rejectedZones, rawZone) {
			continue
		}
		prevArr, ok := prevArrays[globalID]
		if !ok {
			continue
		}
		// Publish a copy: later revalidation may unzone it, and the previous object is still
		// being read by in-flight requests. The copy shares the existing client session.
		restored := *prevArr
		arrays[globalID] = &restored
		if newArr.IP != restored.IP && matcher[newArr.IP] == globalID {
			delete(matcher, newArr.IP)
		}
		if restored.IP != "" {
			matcher[restored.IP] = globalID
		}
		if defaultArray == newArr {
			defaultArray = &restored
		}
		log.WithFields(log.Fields{
			log.FieldComponent: "array",
			log.FieldOperation: "UpdateArrays",
			"globalID":         globalID,
			"zone":             rawZone,
			"retained_zone":    prevArr.Zone,
		}).Warn("FG-09 partial reload: zone validation failed; retaining complete last-known-good configuration for system")
	}
	return defaultArray
}

// UpdateArrays updates array info
func (s *Locker) UpdateArrays(configPath string, f fs.Interface, metricsRegistry ...prometheus.Registerer) error {
	log.Info("updating array info")
	var reg prometheus.Registerer
	if len(metricsRegistry) > 0 {
		reg = metricsRegistry[0]
	}

	// FG-09 partial hot-reload: snapshot the current arrays and the raw zone labels from the
	// incoming config before GetPowerStoreArrays strips invalid zones. This lets us restore the
	// last-known-good zone assignment for systems in rejected zones (FG-09), distinguishing an
	// FG-09-forced strip (rawZone != "") from a deliberate user removal (rawZone == "").
	prevArrays := s.Arrays()
	rawZoneByID := extractRawZoneLabels(f, configPath)

	arrays, matcher, defaultArray, rejectedZones, err := getPowerStoreArrays(f, configPath, reg)
	if err != nil {
		return fmt.Errorf("can't get config for arrays: %s", err.Error())
	}

	// FG-09 partial reload: every system the new config places in a rejected zone retains its
	// complete last-known-good array object (endpoint, credentials, protocol, zone, ...), not just
	// its previous zone string, while systems in valid zones update normally. Brand-new systems in
	// a rejected zone have no last-known-good object and stay unzoned.
	if len(prevArrays) > 0 && len(rawZoneByID) > 0 && len(rejectedZones) > 0 {
		defaultArray = restoreRejectedZones(arrays, prevArrays, rawZoneByID, rejectedZones, matcher, defaultArray)

		// Restoring an object returns the system to its previous zone, which can make that zone
		// mixed-protocol if its other members changed protocol in the new config. Such zones are
		// isolated (unzoned) as GetPowerStoreArrays would have done, and reported as rejected.
		for zone, zoneErr := range validateZoneProtocolHomogeneity(arrays) {
			log.WithFields(log.Fields{
				log.FieldComponent: "array",
				log.FieldOperation: "UpdateArrays",
				"zone":             zone,
			}).Warnf("FG-09 post-restore revalidation: zone invalid, isolating zone from zone-based provisioning: %v", zoneErr)
			if !slices.Contains(rejectedZones, zone) {
				rejectedZones = append(rejectedZones, zone)
			}
			for _, arr := range arrays {
				if arr.Zone == zone {
					arr.Zone = ""
				}
			}
		}
	}

	// FR-1-C: log the zone mapping status AFTER the LKG restore loop above so the diagnostic
	// reflects the actual effective runtime state (including restored zones), not the
	// pre-restore state that GetPowerStoreArrays returned.
	logZoneMappingStatus(arrays, rejectedZones)

	s.SetArrays(arrays)
	setIPToArray(matcher)
	s.SetDefaultArray(defaultArray)

	// FR-1-A: store rejected zones so ZoneAwareReload can emit per-zone K8s Warning events.
	s.arraysLock.Lock()
	s.lastRejectedZones = rejectedZones
	s.arraysLock.Unlock()

	log.WithFields(log.Fields{
		log.FieldComponent: "array",
		log.FieldOperation: "UpdateArrays",
		"array_count":      len(arrays),
	}).Info("array configuration updated")
	return nil
}

type NASCooldownTracker interface {
	MarkFailure(nas string)
	IsInCooldown(nas string) bool
	ResetFailure(nas string)
	FallbackRetry(nasList []string) string
}

type NASStatus struct {
	Failures      int
	CooldownUntil time.Time
}

type NASCooldown struct {
	statusMap      map[string]*NASStatus
	cooldownPeriod time.Duration
	threshold      int
	mu             sync.Mutex
}

// NewNASCooldown returns a new instance of NASCooldown.
func NewNASCooldown(cooldownPeriod time.Duration, threshold int) *NASCooldown {
	return &NASCooldown{
		statusMap:      make(map[string]*NASStatus),
		cooldownPeriod: cooldownPeriod,
		threshold:      threshold,
		mu:             sync.Mutex{},
	}
}

// GetStatusMap is a getter for statusMap
func (n *NASCooldown) GetStatusMap() map[string]*NASStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	// Return a copy of statusMap so that the original statusMap cannot be updated by the caller
	statusMapCopy := make(map[string]*NASStatus)
	for key, value := range n.statusMap {
		statusMapCopy[key] = value
	}
	return statusMapCopy
}

// GetCooldownPeriod is a getter for cooldownPeriod
func (n *NASCooldown) GetCooldownPeriod() time.Duration {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cooldownPeriod
}

// GetThreshold is a getter for threshold
func (n *NASCooldown) GetThreshold() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.threshold
}

// Mark NAS as failed; only enter cooldown if threshold exceeded
func (n *NASCooldown) MarkFailure(nas string) {
	n.mu.Lock()
	defer n.mu.Unlock()

	status, exists := n.statusMap[nas]
	if !exists {
		status = &NASStatus{}
		n.statusMap[nas] = status
	}

	status.Failures++
	if status.Failures >= n.threshold {
		status.CooldownUntil = time.Now().Add(n.cooldownPeriod)
	}
}

// Check if NAS is in cooldown
func (n *NASCooldown) IsInCooldown(nas string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()

	if status, exists := n.statusMap[nas]; exists {
		return time.Now().Before(status.CooldownUntil)
	}
	return false
}

// Reset failure count on successful FS creation
func (n *NASCooldown) ResetFailure(nas string) {
	n.mu.Lock()
	defer n.mu.Unlock()

	delete(n.statusMap, nas)
}

// Fallback logic - Retry all NAS servers, prioritizing least failed ones
func (n *NASCooldown) FallbackRetry(nasList []string) string {
	n.mu.Lock()
	defer n.mu.Unlock()

	sort.Slice(nasList, func(i, j int) bool {
		if n.statusMap[nasList[i]] == nil {
			return true
		} else if n.statusMap[nasList[j]] == nil {
			return false
		}
		return n.statusMap[nasList[i]].Failures < n.statusMap[nasList[j]].Failures
	})

	return nasList[0] // Pick NAS with least failures
}

// PowerStoreArray is a struct that stores all PowerStore connection information.
// It stores gopowerstore client that can be directly used to invoke PowerStore API calls.
// This structure is supposed to be parsed from config and mainly is created by getPowerStoreArrays function.
type PowerStoreArray struct {
	Endpoint      string                    `yaml:"endpoint" json:"endpoint"`
	GlobalID      string                    `yaml:"globalID" json:"globalID"`
	Username      string                    `yaml:"username" json:"username"`
	Password      string                    `yaml:"password" json:"password"`
	NasName       string                    `yaml:"nasName" json:"nasName"`
	BlockProtocol identifiers.TransportType `yaml:"blockProtocol" json:"blockProtocol"`
	Insecure      bool                      `yaml:"skipCertificateValidation" json:"skipCertificateValidation"`
	IsDefault     bool                      `yaml:"isDefault" json:"isDefault"`
	NfsAcls       string                    `yaml:"nfsAcls" json:"nfsAcls"`

	// Zone identifies the topology zone this array is collocated with. Arrays
	// sharing a zone value are candidates for zone-based volume provisioning;
	// an empty value leaves the array unzoned (isolated from zone-based selection).
	Zone string `yaml:"zone" json:"zone,omitempty"`

	// MetroTopology describes the desired topology of the hosts configured for
	// metro replication. Accepted values are "Uniform" and "Non-Uniform", with
	// "Non-Uniform" not yet being implemented.
	//
	// Deprecated: MetroTopology is deprecated and remains only for purposes of
	// backward compatibility. Use HostConnectivity instead.
	MetroTopology string `yaml:"metroTopology" json:"metroTopology"`
	// Labels is a set of labels, ANDed to build a node selector query. Used in
	// conjunction with MetroTopology to identify nodes that should register
	// metro hosts in this PowerStore system.
	Labels map[string]string `yaml:"labels" json:"labels"`

	// HostConnectivity describes how nodes should register their hosts
	// for this PowerStore system.
	HostConnectivity *HostConnectivity `yaml:"hostConnectivity" json:"hostConnectivity"`

	Client             gopowerstore.Client
	IP                 string
	NASCooldownTracker NASCooldownTracker
}

// HostConnectivity provides two host connectivity options for nodes that will
// register hosts in a PowerStore system -- Local and Metro.
type HostConnectivity struct {
	// Local contains a NodeSelector term used to identify nodes that are locally
	// connected to the current PowerStore array and should register their hosts locally.
	Local k8score.NodeSelector `yaml:"local" json:"local"`
	// Metro contains more-specific options for how to register a host for
	// use with uniform metro replication. For non-uniform metro replication,
	// hosts should be registered as Local.
	Metro MetroConnectivityOptions `yaml:"metro" json:"metro"`
}

// MetroConnectivityOptions provides options for how a host should be registered
// to optimize the connection for uniform metro replication.
type MetroConnectivityOptions struct {
	// ColocatedLocal contains a NodeSelector term used to identify nodes that are
	// colocated with the current PowerStore array and should register a host with the system.
	ColocatedLocal k8score.NodeSelector `yaml:"colocatedLocal" json:"colocatedLocal"`
	// ColocatedRemote contains a NodeSelector term used to identify nodes that are
	// NOT colocated with the current PowerStore array, but are instead colocated with the
	// metro replication target and should still register a host with this system as a secondary path.
	ColocatedRemote k8score.NodeSelector `yaml:"colocatedRemote" json:"colocatedRemote"`
	// ColocatedBoth contains a NodeSelector term used to identify nodes that are
	// colocated with both the current PowerStore array and the metro replication target PowerStore
	// array and should register a host with the current system.
	ColocatedBoth k8score.NodeSelector `yaml:"colocatedBoth" json:"colocatedBoth"`
}

// GetNasName is a getter that returns name of configured NAS
func (psa *PowerStoreArray) GetNasName() string {
	return psa.NasName
}

// GetClient is a getter that returns gopowerstore Client interface
func (psa *PowerStoreArray) GetClient() gopowerstore.Client {
	return psa.Client
}

// GetIP is a getter that returns IP address of the array
func (psa *PowerStoreArray) GetIP() string {
	return psa.IP
}

// GetGlobalID is a getter that returns GlobalID address of the array
func (psa *PowerStoreArray) GetGlobalID() string {
	return psa.GlobalID
}

// NormalizeEndpoint ensures the array endpoint uses bracketed IPv6 host notation.
// Bare IPv6 addresses (e.g. "https://2001:db8::1/api/rest") are normalized to
// "https://[2001:db8::1]/api/rest". Zone IDs are preserved. Already-bracketed,
// IPv4, and FQDN endpoints are returned unchanged.
// FR-8.1, FR-8.2, FR-10.1
func NormalizeEndpoint(raw string) (string, error) {
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		return "", fmt.Errorf("invalid array endpoint %q: missing scheme", raw)
	}
	afterScheme := raw[schemeEnd+3:]

	hostPart := afterScheme
	pathPart := ""
	if slashIdx := strings.Index(afterScheme, "/"); slashIdx >= 0 {
		hostPart = afterScheme[:slashIdx]
		pathPart = afterScheme[slashIdx:]
	}
	if hostPart == "" {
		return "", fmt.Errorf("invalid array endpoint %q: missing host", raw)
	}

	if strings.HasPrefix(hostPart, "[") {
		parsed, err := url.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("invalid array endpoint %q: %w", raw, err)
		}
		host := strings.Replace(parsed.Hostname(), "%25", "%", 1)
		if addr, err := netip.ParseAddr(host); err != nil || !addr.Is6() {
			return "", fmt.Errorf("invalid array endpoint %q: invalid IPv6 host", raw)
		}
		return raw, nil
	}

	if !strings.Contains(hostPart, ":") {
		return raw, nil
	}

	hostForParse := strings.Replace(hostPart, "%25", "%", 1)
	addr, err := netip.ParseAddr(hostForParse)
	if err == nil && addr.Is6() {
		hostForURL := strings.ReplaceAll(addr.String(), "%", "%25")
		return raw[:schemeEnd+3] + "[" + hostForURL + "]" + pathPart, nil
	}
	if _, _, splitErr := net.SplitHostPort(hostPart); splitErr == nil {
		return raw, nil
	}
	return "", fmt.Errorf("invalid array endpoint %q: invalid IPv6 host", raw)
}

// checkDualStack returns an error if the supplied IP list spans both IPv4 and
// IPv6 address families. PowerStore does not support simultaneous IPv4 and IPv6
// array endpoints (dual-stack), so the driver rejects such a configuration at
// startup with a clear, actionable error message.
// FR-9.1
func checkDualStack(ips []string) error {
	hasIPv4, hasIPv6 := false, false
	for _, ip := range ips {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		if addr.Is4() {
			hasIPv4 = true
		} else if addr.Is6() {
			hasIPv6 = true
		}
	}
	if hasIPv4 && hasIPv6 {
		return errors.New("dual-stack configuration detected: PowerStore does not support simultaneous IPv4 and IPv6 array endpoints")
	}
	return nil
}

// GetPowerStoreArrays parses config.yaml file, initializes gopowerstore Clients and composes map
// of arrays for ease of access. It returns the array map, zone-to-globalID matcher map, and the
// default array. metricsRegistry is optional (pass nil to skip metrics instrumentation).
//
// Deprecated: prefer UpdateArrays (via the Consumer interface) for production use; it handles
// zone-validation diagnostics, last-known-good restore, and rejected-zone tracking. This exported
// wrapper is preserved for backwards compatibility of external callers.
func GetPowerStoreArrays(f fs.Interface, filePath string, metricsRegistry prometheus.Registerer) (map[string]*PowerStoreArray, map[string]string, *PowerStoreArray, error) {
	arrays, matcher, defaultArray, _, err := getPowerStoreArrays(f, filePath, metricsRegistry)
	return arrays, matcher, defaultArray, err
}

// getPowerStoreArrays is the internal implementation of GetPowerStoreArrays that also returns
// rejected zone names from FG-09 protocol-homogeneity validation. Only UpdateArrays calls this.
func getPowerStoreArrays(fs fs.Interface, filePath string, metricsRegistry prometheus.Registerer) (map[string]*PowerStoreArray, map[string]string, *PowerStoreArray, []string, error) {
	type config struct {
		Arrays []*PowerStoreArray `yaml:"arrays"`
	}

	data, err := fs.ReadFile(filepath.Clean(filePath))
	if err != nil {
		log.Errorf("cannot read file %s : %s", filePath, err.Error())
		return nil, nil, nil, nil, err
	}

	var cfg config
	err = yaml.Unmarshal(data, &cfg)
	if err != nil {
		log.Errorf("cannot unmarshal data: %s", err.Error())
		return nil, nil, nil, nil, err
	}

	arrayMap := make(map[string]*PowerStoreArray)
	mapper := make(map[string]string)
	var defaultArray *PowerStoreArray
	foundDefault := false

	if len(cfg.Arrays) == 0 {
		return arrayMap, mapper, defaultArray, nil, nil
	}

	// FR-8.1, FR-9.1: Pre-validate all endpoints before creating any clients.
	// Normalize bare IPv6 hosts and reject dual-stack configurations early so
	// the error is immediate and clear rather than buried in a TLS handshake.
	var preIPs []string
	for _, arr := range cfg.Arrays {
		if arr == nil {
			continue
		}
		normalized, normErr := NormalizeEndpoint(arr.Endpoint)
		if normErr != nil {
			return nil, nil, nil, nil, fmt.Errorf("array %s: %v", arr.GlobalID, normErr)
		}
		arr.Endpoint = normalized
		// GetIPListFromString strips brackets and returns bare address.
		if ips := identifiers.GetIPListFromString(arr.Endpoint); len(ips) > 0 {
			preIPs = append(preIPs, ips[0])
		}
	}
	if err := checkDualStack(preIPs); err != nil {
		return nil, nil, nil, nil, err
	}

	// Safeguard if user doesn't set any array as default, we just use first one
	defaultArray = cfg.Arrays[0]

	// Convert to map for convenience and init gopowerstore.Client
	seenGlobalIDs := make(map[string]bool)
	for _, array := range cfg.Arrays {
		array := array
		if array == nil {
			return arrayMap, mapper, defaultArray, nil, nil
		}
		if array.GlobalID == "" {
			return nil, nil, nil, nil, errors.New("no GlobalID field found in config.yaml - update config.yaml according to the documentation")
		}
		if seenGlobalIDs[array.GlobalID] {
			return nil, nil, nil, nil, fmt.Errorf("duplicate globalID %q found in config.yaml - each array entry must have a unique globalID", array.GlobalID)
		}
		seenGlobalIDs[array.GlobalID] = true
		clientOptions := gopowerstore.NewClientOptions()
		log.Debugf("PowerStore REST API timeout set to %s", identifiers.PowerstoreRESTApiTimeout)
		clientOptions.SetDefaultTimeout(identifiers.PowerstoreRESTApiTimeout)
		clientOptions.SetInsecure(array.Insecure)

		if throttlingRateLimit, ok := csictx.LookupEnv(context.Background(), identifiers.EnvThrottlingRateLimit); ok {
			rateLimit, err := strconv.Atoi(throttlingRateLimit)
			if err != nil {
				log.Errorf("can't get throttling rate limit, using default")
			} else if rateLimit < 0 {
				log.Errorf("throttling rate limit is negative, using default")
			} else {
				clientOptions.SetRateLimit(rateLimit)
			}
		}

		log.WithFields(log.Fields{
			log.FieldComponent: "array",
			log.FieldOperation: "GetPowerStoreArrays",
			log.FieldArrayID:   array.GlobalID,
			"endpoint":         array.Endpoint,
		}).Info("establishing connection to PowerStore array")

		metricsEnabled, _ := csictx.LookupEnv(context.Background(), identifiers.EnvMetricsEnabled)
		if strings.EqualFold(metricsEnabled, "true") && metricsRegistry != nil {
			if observer, err := metrics.NewPowerStoreAPIObserver(metricsRegistry, array.GlobalID); err != nil {
				log.Errorf("failed to create PowerStore API observer for array %s: %v", array.GlobalID, err)
			} else {
				clientOptions.SetRequestObserver(observer)
				log.Infof("Metrics enabled for array %s - PowerStore API observer activated", array.GlobalID)
			}
		}

		c, err := gopowerstore.NewClientWithArgs(
			array.Endpoint, array.Username, array.Password, clientOptions,
		)
		if err != nil {
			log.WithFields(log.Fields{
				log.FieldComponent: "array",
				log.FieldOperation: "GetPowerStoreArrays",
				log.FieldArrayID:   array.GlobalID,
				log.FieldError:     err.Error(),
			}).Error("failed to create client for array")
			return nil, nil, nil, nil, status.Errorf(codes.FailedPrecondition,
				"unable to create PowerStore client: %s", err.Error())
		}
		log.WithFields(log.Fields{
			log.FieldComponent: "array",
			log.FieldOperation: "GetPowerStoreArrays",
			log.FieldArrayID:   array.GlobalID,
			"endpoint":         array.Endpoint,
			"insecure":         array.Insecure,
		}).Info("successfully authenticated to PowerStore array")
		c.SetCustomHTTPHeaders(http.Header{
			"Application-Type": {fmt.Sprintf("%s/%s", identifiers.VerboseName, identifiers.ManifestSemver)},
		})

		c.SetLogger(&identifiers.CustomLogger{})

		array.Client = c

		if array.BlockProtocol == "" {
			array.BlockProtocol = identifiers.AutoDetectTransport
		}
		array.BlockProtocol = identifiers.TransportType(strings.ToUpper(string(array.BlockProtocol)))
		var ip string
		ips := identifiers.GetIPListFromString(array.Endpoint)
		if ips == nil {
			log.Warnf("didn't found an IP from the provided endPoint, it could be a FQDN. Please make sure to enter a valid FQDN in https://abc.com/api/rest format")
			sub := strings.Split(array.Endpoint, "/")
			if len(sub) > 2 {
				ip = sub[2]
				if regexp.MustCompile(`^[0-9.]*$`).MatchString(sub[2]) {
					return nil, nil, nil, nil, fmt.Errorf("can't get ips from endpoint: %s", array.Endpoint)
				}
			} else {
				return nil, nil, nil, nil, fmt.Errorf("can't get ips from endpoint: %s", array.Endpoint)
			}
		} else {
			ip = ips[0]
		}
		array.IP = ip
		log.Infof("%s,%s,%s,%t,%t,%s,%s", array.Endpoint, array.GlobalID, array.NasName, array.Insecure, array.IsDefault, array.BlockProtocol, ip)
		arrayMap[array.GlobalID] = array
		mapper[ip] = array.GlobalID
		if array.IsDefault && !foundDefault {
			defaultArray = array
			foundDefault = true
		}
		failureThreshold := defaultMultiNasThreshold
		if threshold, ok := csictx.LookupEnv(context.Background(), identifiers.EnvMultiNASFailureThreshold); ok {
			if thresholdInt, err := strconv.Atoi(threshold); err != nil {
				log.Warnf("can't parse multi NAS failure threshold, using default %d", failureThreshold)
			} else if thresholdInt <= 0 {
				log.Warnf("multi NAS filure threshold is 0 or negative, using default %d", failureThreshold)
			} else {
				log.Debugf("use multi NAS failure threshold as %d", thresholdInt)
				failureThreshold = thresholdInt
			}
		}
		cooldownPeriod := defaultMultiNasCooldown
		if cp, ok := csictx.LookupEnv(context.Background(), identifiers.EnvMultiNASCooldownPeriod); ok {
			if duration, err := time.ParseDuration(cp); err != nil {
				log.Warnf("can't parse multi NAS cooldown period, using default %v", cooldownPeriod)
			} else if duration <= 0 {
				log.Warnf("multi NAS cooldown period 0 or negative, using default %d", failureThreshold)
			} else {
				log.Debugf("use multi NAS cooldown period as %v", duration)
				cooldownPeriod = duration
			}
		}
		array.NASCooldownTracker = NewNASCooldown(cooldownPeriod, failureThreshold)
	}

	// FG-09: a zone-level validation failure must isolate only the offending zone, not abort
	// startup. Invalid zones are excluded from zone-based provisioning (their member entries
	// become unzoned) while valid zones and already-unzoned entries proceed normally.
	// Rejected zone names are returned to the caller so it can: (a) emit K8s Warning events
	// (FR-1-A), and (b) call logZoneMappingStatus after any LKG restore (FR-1-C).
	var rejectedZones []string
	for zone, zoneErr := range validateZoneProtocolHomogeneity(arrayMap) {
		rejectedZones = append(rejectedZones, zone)
		log.WithFields(log.Fields{
			log.FieldComponent: "array",
			log.FieldOperation: "GetPowerStoreArrays",
			"zone":             zone,
		}).Warnf("zone validation failed, isolating zone from zone-based provisioning: %v", zoneErr)
		for _, arr := range arrayMap {
			if arr.Zone == zone {
				arr.Zone = ""
			}
		}
	}

	log.WithFields(log.Fields{
		log.FieldComponent: "array",
		log.FieldOperation: "GetPowerStoreArrays",
		"array_count":      len(arrayMap),
		"default_array":    defaultArray.GlobalID,
	}).Info("array initialization completed")

	return arrayMap, mapper, defaultArray, rejectedZones, nil
}

// VolumeHandle represents the components of a unique csi-powerstore volume identifier and any remote
// volumes associated with the volume via data replication.
type VolumeHandle struct {
	// The UUID of a volume provisioned by a PowerStore system that is locally managed by this driver.
	LocalUUID string
	// The Global ID of the PowerStore system that is locally managed by this driver. The Global ID
	// can be found in the PowerStore UI under Settings > Properties
	LocalArrayGlobalID string
	// The UUID of a volume provisioned by a PowerStore system that is paired for replication with the
	// PowerStore system managed by this driver. Currently only used for Metro replicated volume handles.
	RemoteUUID string
	// The Global ID of the PowerStore system that is paired for replication with the PowerStore system
	// managed by this driver. Currently only used for Metro replicated volume handles.
	// The Global ID can be found in the PowerStore UI under Settings > Properties
	RemoteArrayGlobalID string
	// One of "scsi" or "nfs"
	Protocol string
}

// ParseVolumeID parses a volume id from the CO (Kubernetes) and tries to extract local and remote PowerStore volume UUID, Global ID, and protocol.
//
// Example:
//
//	ParseVolumeID("1cd254s/192.168.0.1/scsi") assuming 192.168.0.1 is the IP array PSabc0123def will return
//		VolumeHandle{
//			LocalUUID: "1cd254s",
//			LocalArrayGlobalID: "PSabc0123def",
//			RemoteUUID: "",
//			RemoteArrayGlobalID: "",
//			Protocol: "scsi",
//		}, nil
//
// Example:
//
//	ParseVolumeID("9f840c56-96e6-4de9-b5a3-27e7c20eaa77/PSabcdef0123/scsi:9f840c56-96e6-4de9-b5a3-27e7c20eaa77/PS0123abcdef") returns
//		VolumeHandle{
//			LocalUUID: "9f840c56-96e6-4de9-b5a3-27e7c20eaa77",
//			LocalArrayGlobalID: "PSabcdef0123",
//			RemoteUUID: "9f840c56-96e6-4de9-b5a3-27e7c20eaa77",
//			RemoteArrayGlobalID: "PS0123abcdef",
//			Protocol: "scsi",
//		}, nil
//
// This function is backwards compatible and will try to understand volume protocol even if there is no such information in volume id.
// It will do that by querying default powerstore array passed as one of the arguments
func ParseVolumeID(ctx context.Context, volumeHandleRaw string,
	defaultArray *PowerStoreArray, /*legacy support*/
	vc *csi.VolumeCapability, /*legacy support*/
) (volumeHandle VolumeHandle, err error) {
	log.WithContext(ctx).Debugf("ParseVolumeID: parsing volume handle %s", volumeHandleRaw)

	if volumeHandleRaw == "" {
		return volumeHandle, status.Errorf(codes.FailedPrecondition,
			"unable to parse volume handle. volumeHandle is empty")
	}

	// metro volume handles will have a colon separating the local
	// volume handle and remote volume handle
	// e.g. 9f840c56-96e6-4de9-b5a3-27e7c20eaa77/PSabcdef0123/scsi:9f840c56-96e6-4de9-b5a3-27e7c20eaa77/PS0123abcdef
	volumeHandles := strings.Split(volumeHandleRaw, ":")

	// parse the first (potentially only) volume handle
	localVolumeHandle := strings.Split(volumeHandles[0], "/")
	volumeHandle.LocalUUID = localVolumeHandle[0]
	log.WithContext(ctx).Debugf("ParseVolumeID: local volume handle: %s", localVolumeHandle)

	if len(localVolumeHandle) == 1 {
		// Legacy support where the volume name consists of only the volume ID.

		// We've got a volume from previous version
		// We assume that we should use default array for that
		// Try to understand whether it is an nfs or scsi based volume

		volumeHandle.LocalArrayGlobalID = defaultArray.GetGlobalID()

		// If we have volume capability in request we can check FsType
		if vc != nil && vc.GetMount() != nil {
			if vc.GetMount().GetFsType() == "nfs" {
				volumeHandle.Protocol = "nfs"
			} else {
				volumeHandle.Protocol = "scsi"
			}
		} else {
			// Try to just find out volume type by querying it's id from array
			_, err := defaultArray.GetClient().GetVolume(ctx, volumeHandle.LocalUUID)
			if err == nil {
				volumeHandle.Protocol = "scsi"
			} else {
				_, err := defaultArray.GetClient().GetFS(ctx, volumeHandle.LocalUUID)
				if err == nil {
					volumeHandle.Protocol = "nfs"
				} else {
					if apiError, ok := err.(gopowerstore.APIError); ok && apiError.NotFound() {
						return volumeHandle, apiError
					}
					return volumeHandle, status.Errorf(codes.Unknown, "failure checking volume status: %s", err.Error())
				}
			}
		}
	} else {
		if len(localVolumeHandle) < 3 {
			return volumeHandle, status.Error(codes.InvalidArgument, "malformed volume id")
		}

		if ips := identifiers.GetIPListFromString(localVolumeHandle[1]); ips != nil {
			// Legacy support where IP is used in the volume name in place of a PowerStore Global ID.
			volumeHandle.LocalArrayGlobalID = IPToArray[ips[0]]
		} else {
			volumeHandle.LocalArrayGlobalID = localVolumeHandle[1]
		}
		volumeHandle.Protocol = localVolumeHandle[2]
	}

	// Parse the second portion of a metro volume handle
	if len(volumeHandles) > 1 {
		remoteVolumeHandle := strings.Split(volumeHandles[1], "/")
		log.WithContext(ctx).Debugf("ParseVolumeID: remote volume handle: %s", remoteVolumeHandle)

		if len(remoteVolumeHandle) < 2 {
			return volumeHandle, status.Error(codes.InvalidArgument, "malformed volume id")
		}

		volumeHandle.RemoteUUID = remoteVolumeHandle[0]
		volumeHandle.RemoteArrayGlobalID = remoteVolumeHandle[1]
	}

	log.WithContext(ctx).Debugf(
		"ParseVolumeID: volumeID: %s, arrayID: %s, protocol: %s, remoteVolumeID: %s, remoteArrayID: %s",
		volumeHandle.LocalUUID, volumeHandle.LocalArrayGlobalID, volumeHandle.Protocol, volumeHandle.RemoteUUID, volumeHandle.RemoteArrayGlobalID,
	)
	return volumeHandle, nil
}

// IsMetro determines if the volume handle belongs to a metro volume by checking
// if the RemoteUUID field is non-empty.
func (v *VolumeHandle) IsMetro() bool {
	return v.RemoteUUID != "" && v.RemoteArrayGlobalID != ""
}

// GetVolumeUUIDPrefix extracts the prefix, if any exists, from a volume ID with a UUID format.
// The prefix is assumed to be all characters preceding the volume UUID including separators/delimiters,
// e.g. '-'. If no prefix is found, or the volume ID is not of the UUID format, the function returns an
// empty string.
func GetVolumeUUIDPrefix(volumeID string) (prefix string) {
	matchUUID := regexp.MustCompile(`[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}`)

	// if the ID does not contain a UUID, return as-is.
	if matchUUID.FindString(volumeID) == "" {
		return ""
	}

	// get the index of the UUID in the volumeID and use that
	// to extract the prefix.
	i := matchUUID.FindStringIndex(volumeID)
	// create a slice from the beginning of the volume ID up to,
	// but excluding, the UUID. This is the prefix.
	prefix = volumeID[:i[0]]

	return prefix
}

// GetLeastUsedActiveNAS finds the active NAS with the least FS count
func GetLeastUsedActiveNAS(ctx context.Context, arr *PowerStoreArray, nasServers []string) (string, error) {
	nasList, err := arr.Client.GetNASServers(ctx)
	if err != nil {
		log.WithContext(ctx).Errorf("Failed to fetch NAS servers: %v", err)
		return "", err
	}

	nasMap := createNASMap(nasServers)
	leastUsedNAS := findLeastUsedActiveNAS(arr, nasList, nasMap)

	if leastUsedNAS == nil {
		nasInCooldown := GetNASInCooldown(arr, nasServers)
		if len(nasInCooldown) != 0 {
			log.WithContext(ctx).Debugf("some NAS servers are in cooldown, moving to fallback retry")
			return arr.NASCooldownTracker.FallbackRetry(nasInCooldown), nil
		}
		log.WithContext(ctx).Warnf("all NAS servers are inactive")
		return "", fmt.Errorf("no suitable NAS server found, please ensure the NAS is running")
	}

	return leastUsedNAS.Name, nil
}

func createNASMap(nasServers []string) map[string]bool {
	nasMap := make(map[string]bool)
	for _, nasServer := range nasServers {
		nasMap[nasServer] = true
	}
	return nasMap
}

func findLeastUsedActiveNAS(arr *PowerStoreArray, nasList []gopowerstore.NAS, nasMap map[string]bool) *gopowerstore.NAS {
	var leastUsedNAS *gopowerstore.NAS
	for i := range nasList {
		nas := &nasList[i]
		if !isEligibleNAS(arr, nas, nasMap) {
			continue
		}
		if leastUsedNAS == nil || IsLessUsed(nas, leastUsedNAS) {
			leastUsedNAS = nas
		}
	}
	return leastUsedNAS
}

func isEligibleNAS(arr *PowerStoreArray, nas *gopowerstore.NAS, nasMap map[string]bool) bool {
	if !nasMap[nas.Name] {
		return false
	}
	if arr.NASCooldownTracker.IsInCooldown(nas.Name) {
		return false
	}
	if nas.OperationalStatus != gopowerstore.Started {
		return false
	}
	return true
}

func IsLessUsed(nas, current *gopowerstore.NAS) bool {
	if len(nas.FileSystems) < len(current.FileSystems) {
		return true
	}
	if len(nas.FileSystems) == len(current.FileSystems) && nas.Name < current.Name {
		return true
	}
	return false
}

// GetNASInCooldown returns a list of NAS servers that are in cooldown
func GetNASInCooldown(arr *PowerStoreArray, nasServers []string) []string {
	nasInCooldown := make([]string, 0)
	for _, nas := range nasServers {
		if arr.NASCooldownTracker.IsInCooldown(nas) {
			nasInCooldown = append(nasInCooldown, nas)
		}
	}
	return nasInCooldown
}

// HasHostEntry checks if kubeNode matches metro selector.
func (psa *PowerStoreArray) HasHostEntry(ctx context.Context, kubeNodeID string) bool {
	var err error

	// Check for backward compatibility
	if psa.HostConnectivity == nil {
		log.Warnf("HostConnectivity is not defined in secret for array %s", psa.Endpoint)
		return true
	}
	node, err := k8sutils.GetNodeByCSINodeID(ctx, identifiers.Name, kubeNodeID, identifiers.KeyNodeID)
	if err != nil {
		log.Errorf("GetNodeByCSINodeID error %s kubeNodeID %s", err, kubeNodeID)
		return false
	}
	log.Debugf("checking if kubeNode %s matches metro selector. volume for metro array %+v", kubeNodeID, *psa.HostConnectivity)
	if psa.DoesNodeMatchMetroSelectors(node) {
		log.Debugf("selector matched.volume for uniform array %s, on kubeNodeID %s", psa.Endpoint, kubeNodeID)
		return true
	}
	localSelector, localErr := nodeaffinity.NewNodeSelector(&psa.HostConnectivity.Local)
	if localErr == nil && localSelector.Match(node) { // Check if node matches any of the local  selectors in array(for non-unform array)
		log.Debugf("Local selector matched for non-uniform array %s, on kubeNodeID %s", psa.Endpoint, kubeNodeID)
		return true
	}

	return false
}

// DoesNodeMatchMetroSelectors checks if the given node matches any of the provided metro selectors in secret
func (psa *PowerStoreArray) DoesNodeMatchMetroSelectors(node *k8score.Node) bool {
	local, errLocal := nodeaffinity.NewNodeSelector(&psa.HostConnectivity.Metro.ColocatedLocal)
	if errLocal != nil {
		log.Debugf("Error creating local node selector: %v", errLocal)
	}

	if errLocal == nil && local != nil && local.Match(node) {
		return true
	}

	remote, errRemote := nodeaffinity.NewNodeSelector(&psa.HostConnectivity.Metro.ColocatedRemote)
	if errRemote != nil {
		log.Debugf("Error creating remote node selector: %v", errRemote)
	}

	if errRemote == nil && remote != nil && remote.Match(node) {
		return true
	}

	colocate, errColocate := nodeaffinity.NewNodeSelector(&psa.HostConnectivity.Metro.ColocatedBoth)
	if errColocate != nil {
		log.Debugf("Error creating colocated node selector: %v", errColocate)
	}

	if errColocate == nil && colocate != nil && colocate.Match(node) {
		return true
	}
	log.Debug("Node does not match any metro selectors")
	return false
}

// Builds the full handle like: "9f840c56-96e6-4de9-b5a3-27e7c20eaa77/PSabcdef0123/scsi:9f840c56-96e6-4de9-b5a3-27e7c20eaa77/PS0123abcdef"
func (v *VolumeHandle) ToString() string {
	if v.RemoteUUID == "" {
		return fmt.Sprintf("%s/%s/%s", v.LocalUUID, v.LocalArrayGlobalID, v.Protocol)
	}
	return fmt.Sprintf("%s/%s/%s:%s/%s", v.LocalUUID, v.LocalArrayGlobalID, v.Protocol, v.RemoteUUID, v.RemoteArrayGlobalID)
}

// logZoneMappingStatus logs the resolved zone-to-system mapping (Q18, NFR-4): each zone's member
// globalIDs, unzoned entry globalIDs, and the names of zones rejected by validation. Only
// globalIDs and zone names are logged, never credential fields (CG-SECRETS).
func logZoneMappingStatus(arrayMap map[string]*PowerStoreArray, rejectedZones []string) {
	zoneMembers := make(map[string][]string)
	var unzoned []string
	for _, arr := range arrayMap {
		if arr.Zone == "" {
			unzoned = append(unzoned, arr.GlobalID)
			continue
		}
		zoneMembers[arr.Zone] = append(zoneMembers[arr.Zone], arr.GlobalID)
	}
	sort.Strings(unzoned)
	for zone := range zoneMembers {
		sort.Strings(zoneMembers[zone])
	}
	sort.Strings(rejectedZones)

	log.WithFields(log.Fields{
		log.FieldComponent: "array",
		log.FieldOperation: "GetPowerStoreArrays",
		"zones":            zoneMembers,
		"unzoned_entries":  unzoned,
		"rejected_zones":   rejectedZones,
	}).Info("resolved zone-to-system mapping")
}

// validateZoneProtocolHomogeneity ensures every zoned array entry shares the same BlockProtocol
// as its zone peers. Unzoned entries (empty Zone) are not subject to this check. Returns a map of
// invalid zone name to the error describing the protocol conflict found in that zone; zones not
// present in the returned map are homogeneous (or unzoned) and require no action.
func validateZoneProtocolHomogeneity(arrayMap map[string]*PowerStoreArray) map[string]error {
	zoneProtocols := make(map[string]identifiers.TransportType)
	invalidZones := make(map[string]error)
	for _, arr := range arrayMap {
		if arr.Zone == "" {
			continue
		}
		if _, alreadyInvalid := invalidZones[arr.Zone]; alreadyInvalid {
			continue
		}
		if existing, ok := zoneProtocols[arr.Zone]; ok {
			if existing != arr.BlockProtocol {
				invalidZones[arr.Zone] = fmt.Errorf("zone %q has mixed block protocols (%s and %s); all systems in a zone must use the same protocol",
					arr.Zone, existing, arr.BlockProtocol)
			}
			continue
		}
		zoneProtocols[arr.Zone] = arr.BlockProtocol
	}
	return invalidZones
}
