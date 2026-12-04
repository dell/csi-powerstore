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
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Multi-AZ Prometheus metric names (FR-4, Q10, Q17).
const (
	MetricProvisioningTotal      = "dell_csi_powerstore_provisioning_total"
	MetricSystemCapacityUtil     = "dell_csi_powerstore_system_capacity_utilization"
	MetricSystemAvailable        = "dell_csi_powerstore_system_available"
	MetricSelectionLatencySecond = "dell_csi_powerstore_selection_latency_seconds"
	MetricMultiAZZonesTotal      = "dell_csi_powerstore_multiaz_zones_total"
)

// selectionLatencyBuckets resolve the NFR-1 100ms budget: 100µs .. 1s with a bucket edge at 100ms.
var selectionLatencyBuckets = []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1}

// ZoneMetrics holds the Multi-AZ Prometheus metrics. All methods are safe to call on a nil receiver,
// so metrics stay optional for callers (and tests) that do not provide a registry.
type ZoneMetrics struct {
	provisioningTotal   *prometheus.CounterVec
	capacityUtilization *prometheus.GaugeVec
	systemAvailable     *prometheus.GaugeVec
	selectionLatency    *prometheus.HistogramVec
	zonesTotal          prometheus.Gauge
}

// NewZoneMetrics creates the five Multi-AZ metrics and registers them with reg.
func NewZoneMetrics(reg prometheus.Registerer) (*ZoneMetrics, error) {
	m := &ZoneMetrics{
		provisioningTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: MetricProvisioningTotal,
			Help: "Number of volumes provisioned per PowerStore system through zone-aware provisioning.",
		}, []string{"zone", "system"}),
		capacityUtilization: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricSystemCapacityUtil,
			Help: "Capacity utilization percentage (0-100) of a PowerStore system as of the last successful capacity poll.",
		}, []string{"zone", "system"}),
		systemAvailable: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricSystemAvailable,
			Help: "1 if the PowerStore system is reachable and has free capacity as of the last capacity poll, otherwise 0.",
		}, []string{"zone", "system"}),
		selectionLatency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    MetricSelectionLatencySecond,
			Help:    "Time taken to select a PowerStore system within a zone.",
			Buckets: selectionLatencyBuckets,
		}, []string{"zone"}),
		zonesTotal: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: MetricMultiAZZonesTotal,
			Help: "Number of zones with a zone configuration (driver-wide).",
		}),
	}
	for _, c := range []prometheus.Collector{
		m.provisioningTotal, m.capacityUtilization, m.systemAvailable, m.selectionLatency, m.zonesTotal,
	} {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("couldn't register multi-az metric: %w", err)
		}
	}
	return m, nil
}

// IncProvisioning counts one successful zone-aware provisioning on system.
func (m *ZoneMetrics) IncProvisioning(zone, system string) {
	if m == nil {
		return
	}
	m.provisioningTotal.WithLabelValues(zone, system).Inc()
}

// ObserveSelection records how long a zone selection took.
func (m *ZoneMetrics) ObserveSelection(zone string, d time.Duration) {
	if m == nil {
		return
	}
	m.selectionLatency.WithLabelValues(zone).Observe(d.Seconds())
}

// SetZoneCount sets the driver-wide number of configured zones.
func (m *ZoneMetrics) SetZoneCount(n int) {
	if m == nil {
		return
	}
	m.zonesTotal.Set(float64(n))
}

// SetSystemAvailable publishes the 1/0 availability of a system.
func (m *ZoneMetrics) SetSystemAvailable(zone, system string, available bool) {
	if m == nil {
		return
	}
	v := 0.0
	if available {
		v = 1.0
	}
	m.systemAvailable.WithLabelValues(zone, system).Set(v)
}

// SetSystemUtilization publishes a system's capacity utilization as a percentage (0-100).
func (m *ZoneMetrics) SetSystemUtilization(zone, system string, fraction float64) {
	if m == nil {
		return
	}
	m.capacityUtilization.WithLabelValues(zone, system).Set(fraction * 100)
}

// resetSystemSeries drops the per-system gauges so systems removed from the configuration stop
// being reported. They are repopulated by the next capacity poll.
func (m *ZoneMetrics) resetSystemSeries() {
	if m == nil {
		return
	}
	m.capacityUtilization.Reset()
	m.systemAvailable.Reset()
}
