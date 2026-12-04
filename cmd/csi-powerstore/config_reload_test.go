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

package main

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDebouncedReloader_CoalescesBurstIntoOneReload(t *testing.T) {
	var calls atomic.Int32
	var lastEvent atomic.Value
	reloader := newDebouncedReloader(150*time.Millisecond, func(e fsnotify.Event) {
		lastEvent.Store(e.Name)
		calls.Add(1)
	})

	for i := 0; i < 5; i++ {
		reloader.Trigger(fsnotify.Event{Name: fmt.Sprintf("event-%d", i)})
		time.Sleep(5 * time.Millisecond)
	}

	require.Eventually(t, func() bool { return calls.Load() >= 1 }, 3*time.Second, 10*time.Millisecond)
	time.Sleep(400 * time.Millisecond)
	assert.Equal(t, int32(1), calls.Load(), "a burst of events must produce a single reload")
	assert.Equal(t, "event-4", lastEvent.Load(), "the reload must carry the newest event")
}

func TestDebouncedReloader_SeparatedBurstsReloadSeparately(t *testing.T) {
	var calls atomic.Int32
	reloader := newDebouncedReloader(30*time.Millisecond, func(fsnotify.Event) { calls.Add(1) })

	reloader.Trigger(fsnotify.Event{Name: "first"})
	require.Eventually(t, func() bool { return calls.Load() == 1 }, 3*time.Second, 10*time.Millisecond)

	reloader.Trigger(fsnotify.Event{Name: "second"})
	require.Eventually(t, func() bool { return calls.Load() == 2 }, 3*time.Second, 10*time.Millisecond)
}

func TestDebouncedReloader_NeverRunsReloadsConcurrently(t *testing.T) {
	var inFlight, maxInFlight, calls atomic.Int32
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	reloader := newDebouncedReloader(10*time.Millisecond, func(fsnotify.Event) {
		n := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
		calls.Add(1)
		started <- struct{}{}
		<-release
		inFlight.Add(-1)
	})

	reloader.Trigger(fsnotify.Event{Name: "first"})
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("the first reload did not start")
	}

	// A new event arrives while the first reload is still running; its reload must wait.
	reloader.Trigger(fsnotify.Event{Name: "second"})
	time.Sleep(200 * time.Millisecond)
	assert.Equal(t, int32(1), inFlight.Load(), "a second reload must not start while the first is running")

	close(release)
	require.Eventually(t, func() bool { return calls.Load() == 2 }, 3*time.Second, 10*time.Millisecond)
	assert.Equal(t, int32(1), maxInFlight.Load(), "reloads must never overlap")
}
