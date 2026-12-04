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
	"sort"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// findMetric returns the sample of the named family whose labels exactly match want, or nil.
func findMetric(t *testing.T, reg *prometheus.Registry, name string, want map[string]string) *dto.Metric {
	t.Helper()
	families, err := reg.Gather()
	require.NoError(t, err)
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			got := map[string]string{}
			for _, l := range m.GetLabel() {
				got[l.GetName()] = l.GetValue()
			}
			if len(got) == len(want) {
				match := true
				for k, v := range want {
					match = match && got[k] == v
				}
				if match {
					return m
				}
			}
		}
	}
	return nil
}

func labelNames(t *testing.T, reg *prometheus.Registry, name string) []string {
	t.Helper()
	families, err := reg.Gather()
	require.NoError(t, err)
	for _, f := range families {
		if f.GetName() == name && len(f.GetMetric()) > 0 {
			var names []string
			for _, l := range f.GetMetric()[0].GetLabel() {
				names = append(names, l.GetName())
			}
			sort.Strings(names)
			return names
		}
	}
	return nil
}

func metricsZone(t *testing.T) (*ZonePoolManager, *mockCapacityQuerierByID, *prometheus.Registry) {
	t.Helper()
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)
	reg := prometheus.NewRegistry()
	m, err := NewZoneMetrics(reg)
	require.NoError(t, err)
	zpm.SetMetrics(m)
	return zpm, querier, reg
}

func TestZoneMetrics_AllFiveMetricsRegisteredWithSpecLabels(t *testing.T) {
	reg := prometheus.NewRegistry()
	m, err := NewZoneMetrics(reg)
	require.NoError(t, err)

	m.IncProvisioning(zA, "PS-001")
	m.SetSystemUtilization(zA, "PS-001", 0.4)
	m.SetSystemAvailable(zA, "PS-001", true)
	m.ObserveSelection(zA, time.Millisecond)
	m.SetZoneCount(2)

	assert.Equal(t, []string{"system", "zone"}, labelNames(t, reg, "dell_csi_powerstore_provisioning_total"))
	assert.Equal(t, []string{"system", "zone"}, labelNames(t, reg, "dell_csi_powerstore_system_capacity_utilization"))
	assert.Equal(t, []string{"system", "zone"}, labelNames(t, reg, "dell_csi_powerstore_system_available"))
	assert.Equal(t, []string{"zone"}, labelNames(t, reg, "dell_csi_powerstore_selection_latency_seconds"))
	assert.NotNil(t, findMetric(t, reg, "dell_csi_powerstore_multiaz_zones_total", map[string]string{}), "driver-wide gauge has no labels")

	hist := findMetric(t, reg, "dell_csi_powerstore_selection_latency_seconds", map[string]string{"zone": zA})
	require.NotNil(t, hist)
	assert.NotNil(t, hist.GetHistogram(), "selection latency is a histogram")
}

func TestZoneMetrics_DuplicateRegistrationIsAnError(t *testing.T) {
	reg := prometheus.NewRegistry()
	_, err := NewZoneMetrics(reg)
	require.NoError(t, err)
	_, err = NewZoneMetrics(reg)
	assert.Error(t, err)
}

func TestZoneMetrics_NilReceiverIsSafe(t *testing.T) {
	var m *ZoneMetrics
	assert.NotPanics(t, func() {
		m.IncProvisioning(zA, "PS-001")
		m.SetSystemUtilization(zA, "PS-001", 0.5)
		m.SetSystemAvailable(zA, "PS-001", false)
		m.ObserveSelection(zA, time.Second)
		m.SetZoneCount(1)
		m.resetSystemSeries()
	})
}

func TestZoneMetrics_UtilizationAndAvailabilityUpdatedOnCapacityPoll(t *testing.T) {
	zpm, querier, reg := metricsZone(t)
	ctx := context.Background()

	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 1000, nil) // completely full
	querier.Set("PS-003", 500, 100, nil)
	zpm.RefreshCapacity(ctx)

	util := findMetric(t, reg, "dell_csi_powerstore_system_capacity_utilization", map[string]string{"zone": zA, "system": "PS-001"})
	require.NotNil(t, util)
	assert.InDelta(t, 40.0, util.GetGauge().GetValue(), 0.001, "utilization is a percentage")

	avail1 := findMetric(t, reg, "dell_csi_powerstore_system_available", map[string]string{"zone": zA, "system": "PS-001"})
	require.NotNil(t, avail1)
	assert.Equal(t, 1.0, avail1.GetGauge().GetValue())

	avail2 := findMetric(t, reg, "dell_csi_powerstore_system_available", map[string]string{"zone": zA, "system": "PS-002"})
	require.NotNil(t, avail2)
	assert.Equal(t, 0.0, avail2.GetGauge().GetValue(), "a completely full system is not available for provisioning")

	// PS-001 stops answering.
	querier.Set("PS-001", 0, 0, assert.AnError)
	zpm.RefreshCapacity(ctx)
	avail1 = findMetric(t, reg, "dell_csi_powerstore_system_available", map[string]string{"zone": zA, "system": "PS-001"})
	assert.Equal(t, 0.0, avail1.GetGauge().GetValue(), "unreachable system reports 0")

	// And recovers.
	querier.Set("PS-001", 1000, 400, nil)
	zpm.RefreshCapacity(ctx)
	avail1 = findMetric(t, reg, "dell_csi_powerstore_system_available", map[string]string{"zone": zA, "system": "PS-001"})
	assert.Equal(t, 1.0, avail1.GetGauge().GetValue())
}

func TestZoneMetrics_ZonesTotalSetByBuildPools(t *testing.T) {
	zpm, _, reg := metricsZone(t)
	arrays, _ := makeTestArrays()

	zpm.BuildPools(arrays)
	g := findMetric(t, reg, "dell_csi_powerstore_multiaz_zones_total", map[string]string{})
	require.NotNil(t, g)
	assert.Equal(t, 2.0, g.GetGauge().GetValue())

	delete(arrays, "PS-003") // zone us-east-1b disappears on reload
	zpm.BuildPools(arrays)
	g = findMetric(t, reg, "dell_csi_powerstore_multiaz_zones_total", map[string]string{})
	assert.Equal(t, 1.0, g.GetGauge().GetValue())
}

func TestZoneMetrics_BuildPoolsDropsSeriesOfRemovedSystems(t *testing.T) {
	zpm, querier, reg := metricsZone(t)
	arrays, _ := makeTestArrays()
	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 400, nil)
	querier.Set("PS-003", 500, 100, nil)
	zpm.RefreshCapacity(context.Background())
	require.NotNil(t, findMetric(t, reg, "dell_csi_powerstore_system_available", map[string]string{"zone": "us-east-1b", "system": "PS-003"}))

	delete(arrays, "PS-003")
	zpm.BuildPools(arrays)

	assert.Nil(t, findMetric(t, reg, "dell_csi_powerstore_system_available", map[string]string{"zone": "us-east-1b", "system": "PS-003"}),
		"removed system must stop being reported")
}

func TestZoneMetrics_SelectionLatencyObservedUnder100ms(t *testing.T) {
	zpm, querier, reg := metricsZone(t)
	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 600, nil)
	zpm.RefreshCapacity(context.Background())

	_, err := zpm.SelectSystemDetailed(zA, nil, 10)
	require.NoError(t, err)

	hist := findMetric(t, reg, "dell_csi_powerstore_selection_latency_seconds", map[string]string{"zone": zA})
	require.NotNil(t, hist)
	assert.Equal(t, uint64(1), hist.GetHistogram().GetSampleCount())
	assert.Less(t, hist.GetHistogram().GetSampleSum(), 0.1, "NFR-1: selection under 100ms")
}

func TestZoneMetrics_SelectionLatencyAlsoObservedWhenAllUnavailable(t *testing.T) {
	zpm, querier, reg := metricsZone(t)
	querier.Set("PS-001", 0, 0, assert.AnError)
	querier.Set("PS-002", 0, 0, assert.AnError)
	zpm.RefreshCapacity(context.Background())

	_, err := zpm.SelectSystemDetailed(zA, nil, 10)
	require.Error(t, err)

	hist := findMetric(t, reg, "dell_csi_powerstore_selection_latency_seconds", map[string]string{"zone": zA})
	require.NotNil(t, hist)
	assert.Equal(t, uint64(1), hist.GetHistogram().GetSampleCount())
}

func TestZoneMetrics_ProvisioningTotalCountsPerZoneAndSystem(t *testing.T) {
	zpm, _, reg := metricsZone(t)

	zpm.RecordProvisioning(zA, "PS-001")
	zpm.RecordProvisioning(zA, "PS-001")
	zpm.RecordProvisioning(zA, "PS-002")

	c1 := findMetric(t, reg, "dell_csi_powerstore_provisioning_total", map[string]string{"zone": zA, "system": "PS-001"})
	c2 := findMetric(t, reg, "dell_csi_powerstore_provisioning_total", map[string]string{"zone": zA, "system": "PS-002"})
	require.NotNil(t, c1)
	require.NotNil(t, c2)
	assert.Equal(t, 2.0, c1.GetCounter().GetValue())
	assert.Equal(t, 1.0, c2.GetCounter().GetValue())
}

func TestZoneMetrics_ManagerWithoutMetricsIsUnaffected(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)
	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 600, nil)

	assert.NotPanics(t, func() {
		zpm.RefreshCapacity(context.Background())
		_, _ = zpm.SelectSystemDetailed(zA, nil, 10)
		zpm.RecordProvisioning(zA, "PS-001")
		zpm.BuildPools(arrays)
	})
}
