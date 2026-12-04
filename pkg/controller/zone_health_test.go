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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	gib = int64(1) << 30
	zA  = "us-east-1a"
)

// --- Phase 1, Task 1: reachability health state on the existing poll cadence ---

func TestReachability_FailedPollMarksUnavailable_SuccessfulPollClears(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)
	ctx := context.Background()

	querier.Set("PS-001", 1000, 400, nil)
	querier.Set("PS-002", 1000, 400, nil)
	zpm.RefreshCapacity(ctx)
	assert.True(t, zpm.IsSystemReachable("PS-001"))
	assert.True(t, zpm.IsSystemReachable("PS-002"))

	// PS-001 stops answering: the poll in this interval does not succeed.
	querier.Set("PS-001", 0, 0, assert.AnError)
	zpm.RefreshCapacity(ctx)
	assert.False(t, zpm.IsSystemReachable("PS-001"), "no successful poll in the interval => unavailable")
	assert.True(t, zpm.IsSystemReachable("PS-002"), "other systems are unaffected")

	// PS-001 answers again: a successful poll clears the state.
	querier.Set("PS-001", 1000, 400, nil)
	zpm.RefreshCapacity(ctx)
	assert.True(t, zpm.IsSystemReachable("PS-001"))
}

func TestReachability_NeverPolledSystemIsNotMarkedUnavailable(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, _ := setupZonePoolManager(t, arrays)

	assert.True(t, zpm.IsSystemReachable("PS-001"), "no poll has run yet: state is unknown, not unavailable")
}

func TestReachability_SingleSystemRefreshUpdatesState(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	querier.Set("PS-001", 0, 0, assert.AnError)
	zpm.RefreshSystemCapacity(context.Background(), "PS-001")

	assert.False(t, zpm.IsSystemReachable("PS-001"))
}

// --- Phase 1, Task 2: at-capacity determination (FG-16) ---

func TestCapacityInfo_IsAtCapacity(t *testing.T) {
	tests := map[string]struct {
		total, used, requested int64
		want                   bool
	}{
		"fully utilized, no size requested":       {total: 1000, used: 1000, requested: 0, want: true},
		"free space below requested size":         {total: 1000, used: 400, requested: 700, want: true},
		"free space exactly equals requested":     {total: 1000, used: 400, requested: 600, want: false},
		"free space above requested size":         {total: 1000, used: 400, requested: 100, want: false},
		"95% used but request still fits":         {total: 1000, used: 950, requested: 10, want: false},
		"over-provisioned reports no free space":  {total: 1000, used: 1500, requested: 1, want: true},
		"unknown total (no metrics) is not full":  {total: 0, used: 0, requested: 10, want: false},
		"nothing used, huge request does not fit": {total: 1000, used: 0, requested: 2000, want: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			c := &CapacityInfo{PhysicalTotal: tt.total, PhysicalUsed: tt.used}
			assert.Equal(t, tt.want, c.IsAtCapacity(tt.requested))
		})
	}
}

func TestAtCapacity_EvaluatedPerRequestSize(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// PS-001: 90% used, 100 GiB free.  PS-002: 50% used (lowest utilization), only 50 GiB free.
	querier.Set("PS-001", 1000*gib, 900*gib, nil)
	querier.Set("PS-002", 100*gib, 50*gib, nil)
	zpm.RefreshCapacity(context.Background())

	t.Run("small request: both eligible, lowest utilization wins", func(t *testing.T) {
		sel, err := zpm.SelectSystemForSize(zA, nil, 5*gib)
		require.NoError(t, err)
		assert.Equal(t, "PS-002", sel.GlobalID)
	})

	t.Run("mid request: PS-002 is at-capacity for THIS request only", func(t *testing.T) {
		sel, err := zpm.SelectSystemForSize(zA, nil, 60*gib)
		require.NoError(t, err)
		assert.Equal(t, "PS-001", sel.GlobalID)
	})

	t.Run("request larger than any free space: nothing eligible", func(t *testing.T) {
		_, err := zpm.SelectSystemForSize(zA, nil, 500*gib)
		require.Error(t, err)
	})

	t.Run("same system is eligible again for a smaller request (not sticky)", func(t *testing.T) {
		sel, err := zpm.SelectSystemForSize(zA, nil, 1*gib)
		require.NoError(t, err)
		assert.Equal(t, "PS-002", sel.GlobalID)
	})
}

func TestAtCapacity_NotAFixedPercentageThreshold(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// Both systems are > 95% utilized; a fixed-percentage rule would exclude both.
	querier.Set("PS-001", 1000*gib, 960*gib, nil)
	querier.Set("PS-002", 1000*gib, 970*gib, nil)
	zpm.RefreshCapacity(context.Background())

	sel, err := zpm.SelectSystemForSize(zA, nil, 10*gib)
	require.NoError(t, err)
	assert.Equal(t, "PS-001", sel.GlobalID, "a 96%-full system is eligible when the request fits")
}

func TestAtCapacity_FreedCapacityReentersPoolOnNextPoll(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)
	ctx := context.Background()

	querier.Set("PS-001", 1000, 1000, nil) // 100% full
	querier.Set("PS-002", 1000, 800, nil)
	zpm.RefreshCapacity(ctx)

	sel, err := zpm.SelectSystemForSize(zA, nil, 100)
	require.NoError(t, err)
	assert.Equal(t, "PS-002", sel.GlobalID)

	// Capacity is freed on PS-001; after the next poll it wins on utilization again.
	querier.Set("PS-001", 1000, 100, nil)
	zpm.RefreshCapacity(ctx)

	sel, err = zpm.SelectSystemForSize(zA, nil, 100)
	require.NoError(t, err)
	assert.Equal(t, "PS-001", sel.GlobalID)
}

// --- Phase 1, Task 3: gate pool selection on availability state ---

func TestSelect_UnreachableSystemExcludedBeforeUtilizationComparison(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)
	ctx := context.Background()

	// PS-001 is the emptiest system (10%) when first polled, then stops answering.
	querier.Set("PS-001", 1000, 100, nil)
	querier.Set("PS-002", 1000, 900, nil)
	zpm.RefreshCapacity(ctx)
	querier.Set("PS-001", 0, 0, assert.AnError)
	zpm.RefreshCapacity(ctx)

	sel, err := zpm.SelectSystemForSize(zA, nil, 10)
	require.NoError(t, err)
	assert.Equal(t, "PS-002", sel.GlobalID, "stale low-utilization cache of an unreachable system must not win")
}

func TestSelect_AtCapacitySystemExcludedEvenWhenLowestUtilization(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// PS-001: 50% used but only 500 free.  PS-002: 60% used with 40000 free.
	querier.Set("PS-001", 1000, 500, nil)
	querier.Set("PS-002", 100000, 60000, nil)
	zpm.RefreshCapacity(context.Background())

	sel, err := zpm.SelectSystemForSize(zA, nil, 600)
	require.NoError(t, err)
	assert.Equal(t, "PS-002", sel.GlobalID)
}

func TestSelect_SelectSystemWithoutSizeStillExcludesFullSystems(t *testing.T) {
	arrays, _ := makeTestArrays()
	zpm, querier := setupZonePoolManager(t, arrays)

	// PS-001 is full (utilization 1.0); PS-002 reports no metrics (unknown, also sorted as 1.0).
	// Without the gate the globalID tiebreak would pick the full PS-001.
	querier.Set("PS-001", 1000, 1000, nil)
	querier.Set("PS-002", 0, 0, nil)
	zpm.RefreshCapacity(context.Background())

	sel, err := zpm.SelectSystem(zA, nil)
	require.NoError(t, err)
	assert.Equal(t, "PS-002", sel.GlobalID)
}
