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

// FR-4-B (ER-K8S-BR88942-001, NFR-4, FG-21): the DeleteVolume audit entry names the zone and system the
// volume was provisioned with (read from the PV), not the zone the system has in the configuration now.
// These tests drive the real DeleteVolume path and read the audit entry back from the log, so they fail if
// the PV identity is ignored, unlike a test that only checks that the PV lookup was called.

import (
	"context"
	"os"
	"testing"

	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	log "github.com/dell/csmlog"
	"github.com/dell/gopowerstore"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const fr4bCurrentZone = "us-east-1b"

// deleteAuditLines deletes a block volume on firstValidID, whose configured zone is liveZone, while the PV
// lookup answers (pvZone, pvSystem, found), and returns the DeleteVolume zone audit entries.
func deleteAuditLines(t *testing.T, liveZone, pvZone, pvSystem string, found bool) []string {
	t.Helper()
	setVariables()
	ctrlSvc.Arrays()[firstValidID].Zone = liveZone

	orig := k8sutils.GetPVZoneIdentity
	t.Cleanup(func() { k8sutils.GetPVZoneIdentity = orig })
	k8sutils.GetPVZoneIdentity = func(context.Context, string, string) (string, string, bool) {
		return pvZone, pvSystem, found
	}

	sink := &syncBuffer{}
	log.SetOutput(sink)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	clientMock.On("GetSnapshotsByVolumeID", mock.Anything, validBaseVolID).Return([]gopowerstore.Volume{}, nil).Once()
	clientMock.On("GetVolumeGroupsByVolumeID", mock.Anything, validBaseVolID).Return(gopowerstore.VolumeGroups{}, nil).Once()
	clientMock.On("GetVolume", mock.Anything, validBaseVolID).Return(gopowerstore.Volume{ID: validBaseVolID, Size: validVolSize}, nil).Once()
	clientMock.On("DeleteVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeDelete"), validBaseVolID).
		Return(gopowerstore.EmptyResponse(""), nil).Once()

	_, err := ctrlSvc.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: validBlockVolumeID})
	require.NoError(t, err)
	return logLinesContaining(sink, "zone selection decision", `"operation":"DeleteVolume"`)
}

// The system was re-zoned after the volume was provisioned: the audit keeps the provisioning-time zone and system.
func TestFR4B_DeleteVolumeAudit_PVIdentityWinsOverCurrentConfig(t *testing.T) {
	lines := deleteAuditLines(t, fr4bCurrentZone, zA, "PS-PV-SYSTEM", true)
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"zone":"`+zA+`"`)
	assert.Contains(t, lines[0], `"system_selected":"PS-PV-SYSTEM"`)
	assert.Contains(t, lines[0], `"systems_evaluated":["PS-PV-SYSTEM"]`)
	assert.NotContains(t, lines[0], fr4bCurrentZone, "the current zone of the system must not appear in the entry")
}

// A PV that records a zone but no system keeps the zone and takes the system from the volume handle.
func TestFR4B_DeleteVolumeAudit_PVZoneWithoutSystemUsesVolumeHandleSystem(t *testing.T) {
	lines := deleteAuditLines(t, fr4bCurrentZone, zA, "", true)
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"zone":"`+zA+`"`)
	assert.Contains(t, lines[0], `"system_selected":"`+firstValidID+`"`)
}

// The system lost its zone after provisioning: the audit entry is still written, from the PV identity.
func TestFR4B_DeleteVolumeAudit_PVIdentityKeptWhenSystemIsDezoned(t *testing.T) {
	lines := deleteAuditLines(t, "", zA, firstValidID, true)
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"zone":"`+zA+`"`)
	assert.Contains(t, lines[0], `"system_selected":"`+firstValidID+`"`)
}

// Without PV zone identity (for example a volume provisioned before multi-AZ) the audit falls back to the current zone.
func TestFR4B_DeleteVolumeAudit_FallsBackToCurrentZoneWithoutPVIdentity(t *testing.T) {
	lines := deleteAuditLines(t, fr4bCurrentZone, "", "", false)
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"zone":"`+fr4bCurrentZone+`"`)
	assert.Contains(t, lines[0], `"system_selected":"`+firstValidID+`"`)
}

// No PV zone identity and no current zone: nothing is audited, as for any unzoned volume.
func TestFR4B_DeleteVolumeAudit_NoEntryWhenNeitherSourceHasAZone(t *testing.T) {
	assert.Empty(t, deleteAuditLines(t, "", "", "", false))
}
