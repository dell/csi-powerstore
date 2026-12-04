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
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// configReloadDebounce is the quiet period after the last config-file event before the arrays are
// reloaded. A single Kubernetes Secret update typically raises several fsnotify events (Write,
// Create, symlink swap) within a few milliseconds; they are coalesced into one reload.
const configReloadDebounce = 500 * time.Millisecond

// debouncedReloader coalesces bursts of config-file events into a single reload and guarantees that
// reloads never run concurrently. Each reload re-reads the configuration file when it runs, so
// running one reload for a burst always applies the newest content.
type debouncedReloader struct {
	delay  time.Duration
	reload func(fsnotify.Event)

	mu      sync.Mutex // guards timer and pending
	timer   *time.Timer
	pending fsnotify.Event

	runMu sync.Mutex // serializes executions of reload
}

func newDebouncedReloader(delay time.Duration, reload func(fsnotify.Event)) *debouncedReloader {
	return &debouncedReloader{delay: delay, reload: reload}
}

// Trigger records the event and (re)starts the quiet-period timer. The reload runs once the timer
// expires without a newer event.
func (d *debouncedReloader) Trigger(e fsnotify.Event) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending = e
	if d.timer == nil {
		d.timer = time.AfterFunc(d.delay, d.run)
		return
	}
	d.timer.Reset(d.delay)
}

func (d *debouncedReloader) run() {
	d.mu.Lock()
	e := d.pending
	d.mu.Unlock()

	d.runMu.Lock()
	defer d.runMu.Unlock()
	d.reload(e)
}
