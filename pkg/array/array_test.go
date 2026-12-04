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

package array_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/dell/csi-powerstore/v2/mocks"
	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	"github.com/dell/csm-dr/pkg/storage"
	log "github.com/dell/csmlog"
	"github.com/dell/gofsutil"
	"github.com/dell/gopowerstore"
	"github.com/dell/gopowerstore/api"
	gopowerstoremock "github.com/dell/gopowerstore/mocks"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	k8score "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	validPowerStoreIP = "127.0.0.1"

	validBlockVolumeUUID       = "39bb1b5f-5624-490d-9ece-18f7b28a904e"
	validRemoteBlockVolumeUUID = "9f840c56-96e6-4de9-b5a3-27e7c20eaa77"

	validFileSystemUUID = "66d815e3-52c2-126f-e29f-3e95021dcb9b"

	validGlobalID       = "globalvolid1"
	validRemoteGlobalID = "globalvolid2"

	scsi = "scsi"
	nfs  = "nfs"
)

var (
	validBlockVolumeNameSCSI      = buildVolumeName(validBlockVolumeUUID, validGlobalID, scsi)
	validMetroBlockVolumeNameSCSI = buildMetroVolumeName(validBlockVolumeUUID, validGlobalID, scsi, validRemoteBlockVolumeUUID, validRemoteGlobalID)
)

func buildVolumeName(uuid, globalID, transport string) string {
	return uuid + "/" + globalID + "/" + transport
}

func buildMetroVolumeName(uuid, globalID, transport, remoteUUID, remoteGlobalID string) string {
	return buildVolumeName(uuid, globalID, transport) + ":" + remoteUUID + "/" + remoteGlobalID
}

func TestGetPowerStoreArrays(t *testing.T) {
	type args struct {
		fs   fs.Interface
		data string
	}
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	tests := []struct {
		name    string
		args    args
		want    map[string]*array.PowerStoreArray
		wantErr bool
	}{
		{
			name:    "two arrays",
			args:    args{data: "./testdata/two-arr.yaml", fs: &fs.Fs{Util: &gofsutil.FS{}}},
			wantErr: false,
			want: map[string]*array.PowerStoreArray{
				"gid1": {
					Endpoint:      "https://127.0.0.1/api/rest",
					Username:      "admin",
					Password:      "password",
					Insecure:      true,
					IsDefault:     true,
					BlockProtocol: identifiers.ISCSITransport,
				},
				"gid2": {
					Endpoint:      "https://127.0.0.2/api/rest",
					Username:      "user",
					Password:      "password",
					Insecure:      true,
					IsDefault:     false,
					BlockProtocol: identifiers.AutoDetectTransport,
				},
			},
		},
		{
			name:    "one array",
			args:    args{data: "./testdata/one-arr.yaml", fs: &fs.Fs{Util: &gofsutil.FS{}}},
			wantErr: false,
			want: map[string]*array.PowerStoreArray{
				"gid1": {
					Endpoint:      "https://127.0.0.1/api/rest",
					Username:      "admin",
					Password:      "password",
					Insecure:      true,
					IsDefault:     true,
					BlockProtocol: identifiers.AutoDetectTransport,
				},
			},
		},
		{
			name:    "empty arrays",
			args:    args{data: "./testdata/no-arr.yaml", fs: &fs.Fs{Util: &gofsutil.FS{}}},
			wantErr: false,
			want:    map[string]*array.PowerStoreArray{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _, _, err := array.GetPowerStoreArrays(tt.args.fs, tt.args.data, nil)
			if (err != nil) != tt.wantErr {
				t.Errorf("getPowerStoreArrays() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			for k, v1 := range tt.want {
				assert.Equal(t, v1.Password, got[k].Password)
				assert.Equal(t, v1.Username, got[k].Username)
				assert.Equal(t, v1.Endpoint, got[k].Endpoint)
				assert.Equal(t, v1.Insecure, got[k].Insecure)
				assert.Equal(t, v1.IsDefault, got[k].IsDefault)
				assert.Equal(t, v1.BlockProtocol, got[k].BlockProtocol)
				got[k].NASCooldownTracker.(*array.NASCooldown).GetCooldownPeriod()
				assert.Equal(t, 10, got[k].NASCooldownTracker.(*array.NASCooldown).GetThreshold())
				assert.Equal(t, 2*time.Minute, got[k].NASCooldownTracker.(*array.NASCooldown).GetCooldownPeriod())
			}
		})
	}

	t.Run("failed to read file", func(t *testing.T) {
		e := errors.New("some-error")
		path := "some-path"
		fsMock := new(mocks.FsInterface)
		fsMock.On("ReadFile", path).Return([]byte{}, e)

		_, _, _, err := array.GetPowerStoreArrays(fsMock, path, nil)
		assert.Error(t, err)
		assert.Equal(t, e, err)
	})

	t.Run("can't unmarshal data", func(t *testing.T) {
		path := "some-path"
		fsMock := new(mocks.FsInterface)
		fsMock.On("ReadFile", path).Return([]byte("some12frandomgtqxt\nhere"), nil)

		_, _, _, err := array.GetPowerStoreArrays(fsMock, path, nil)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "cannot unmarshal")
	})

	t.Run("incorrect endpoint", func(t *testing.T) {
		f := &fs.Fs{Util: &gofsutil.FS{}}
		_, _, _, err := array.GetPowerStoreArrays(f, "./testdata/incorrect-endpoint.yaml", nil)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "can't get ips from endpoint")
	})

	t.Run("invalid endpoint", func(t *testing.T) {
		// FR-8.1: normalizeEndpoint now catches missing-scheme endpoints earlier
		// with a clearer error than the old "can't get ips from endpoint" message.
		f := &fs.Fs{Util: &gofsutil.FS{}}
		_, _, _, err := array.GetPowerStoreArrays(f, "./testdata/invalid-endpoint.yaml", nil)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid array endpoint")
	})
	t.Run("no global ID", func(t *testing.T) {
		f := &fs.Fs{Util: &gofsutil.FS{}}
		_, _, _, err := array.GetPowerStoreArrays(f, "./testdata/no-globalID.yaml", nil)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "no GlobalID field found in config.yaml")
	})

	t.Run("incorrect throttling limit", func(t *testing.T) {
		_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "abc")
		f := &fs.Fs{Util: &gofsutil.FS{}}
		_, _, _, err := array.GetPowerStoreArrays(f, "./testdata/one-arr.yaml", nil)
		assert.NoError(t, err)
	})

	t.Run("incorrect EnvMultiNASFailureThreshold & EnvMultiNASCooldownPeriod value", func(t *testing.T) {
		_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "0")
		_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "0m")
		f := &fs.Fs{Util: &gofsutil.FS{}}
		got, _, _, err := array.GetPowerStoreArrays(f, "./testdata/one-arr.yaml", nil)
		assert.NoError(t, err)
		assert.Equal(t, 5, got["gid1"].NASCooldownTracker.(*array.NASCooldown).GetThreshold())
		assert.Equal(t, 5*time.Minute, got["gid1"].NASCooldownTracker.(*array.NASCooldown).GetCooldownPeriod())
	})

	t.Run("invalid format EnvMultiNASFailureThreshold & EnvMultiNASCooldownPeriod", func(t *testing.T) {
		_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "abc")
		_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "abc")

		f := &fs.Fs{Util: &gofsutil.FS{}}
		got, _, _, err := array.GetPowerStoreArrays(f, "./testdata/one-arr.yaml", nil)
		assert.NoError(t, err)
		assert.Equal(t, 5, got["gid1"].NASCooldownTracker.(*array.NASCooldown).GetThreshold())
		assert.Equal(t, 5*time.Minute, got["gid1"].NASCooldownTracker.(*array.NASCooldown).GetCooldownPeriod())
	})
}

type LegacyParseVolumeTestSuite struct {
	suite.Suite

	// Used to mock gopowerstore
	mockAPI struct {
		APIError gopowerstore.APIError
		Client   *gopowerstoremock.Client

		GetVolume *mock.Call
		GetFS     *mock.Call
	}

	psArray *array.PowerStoreArray
}

func TestLegacyParseVolumeSuite(t *testing.T) {
	suite.Run(t, new(LegacyParseVolumeTestSuite))
}

func (s *LegacyParseVolumeTestSuite) SetupSuite() {
	s.mockAPI.Client = new(gopowerstoremock.Client)
	s.psArray = &array.PowerStoreArray{Client: s.mockAPI.Client, IP: validPowerStoreIP, GlobalID: validGlobalID}
}

func (s *LegacyParseVolumeTestSuite) SetupTest() {
	// A standard setup for mocking these API functions for these tests.
	// Functions can be modified in the test implementation if needed.
	s.mockAPI.GetVolume = s.mockAPI.Client.On("GetVolume", mock.Anything, mock.Anything)
	s.mockAPI.GetFS = s.mockAPI.Client.On("GetFS", mock.Anything, mock.Anything)
}

func (s *LegacyParseVolumeTestSuite) TearDownTest() {
	// Unset any mocks that were configured during the test.
	s.mockAPI.GetVolume.Unset()
	s.mockAPI.GetFS.Unset()

	// Reset the API error for the next test run.
	s.mockAPI.APIError = *gopowerstore.NewAPIError()
}

func (s *LegacyParseVolumeTestSuite) TestVolumeCapabilityNFS() {
	// When VolumeCapability (with mountVolume.FsType = "nfs") and default PowerStore array are passed to ParseVolumeID,
	// use the capability to get the protocol and default array to get the PowerStore Global ID.
	id := "1cd254s"
	ip := "gid1"
	getVolCap := func() *csi.VolumeCapability {
		accessMode := new(csi.VolumeCapability_AccessMode)
		accessMode.Mode = csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER
		accessType := new(csi.VolumeCapability_Mount)
		mountVolume := new(csi.VolumeCapability_MountVolume)
		mountVolume.FsType = nfs
		accessType.Mount = mountVolume
		capability := new(csi.VolumeCapability)
		capability.AccessMode = accessMode
		capability.AccessType = accessType
		return capability
	}

	volCap := getVolCap()
	gotID, err := array.ParseVolumeID(context.Background(), id, &array.PowerStoreArray{IP: ip, GlobalID: "gid1"}, volCap)
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), id, gotID.LocalUUID)
	assert.Equal(s.T(), ip, gotID.LocalArrayGlobalID)
	assert.Equal(s.T(), "nfs", gotID.Protocol)
}

func (s *LegacyParseVolumeTestSuite) TestVolumeCapabilitySCSI() {
	// When VolumeCapability (with mountVolume.FsType = "scsi") and default PowerStore array are passed to ParseVolumeID,
	// use the capability to get the protocol and default array to get the PowerStore Global ID.
	id := validBlockVolumeUUID
	ip := validPowerStoreIP
	getVolCap := func() *csi.VolumeCapability {
		accessMode := new(csi.VolumeCapability_AccessMode)
		accessMode.Mode = csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER
		accessType := new(csi.VolumeCapability_Mount)
		mountVolume := new(csi.VolumeCapability_MountVolume)
		mountVolume.FsType = scsi
		accessType.Mount = mountVolume
		capability := new(csi.VolumeCapability)
		capability.AccessMode = accessMode
		capability.AccessType = accessType
		return capability
	}

	volCap := getVolCap()
	gotID, err := array.ParseVolumeID(context.Background(), id, &array.PowerStoreArray{IP: ip, GlobalID: validGlobalID}, volCap)
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), id, gotID.LocalUUID)
	assert.Equal(s.T(), validGlobalID, gotID.LocalArrayGlobalID)
	assert.Equal(s.T(), scsi, gotID.Protocol)
}

func (s *LegacyParseVolumeTestSuite) TestMissingSCSIProtocol() {
	// When the protocol is not included in the volume name,
	// if GetVolume returns without error, the protocol should be scsi.
	s.mockAPI.GetVolume.Return(gopowerstore.Volume{ID: validBlockVolumeUUID}, nil)

	gotID, err := array.ParseVolumeID(context.Background(), validBlockVolumeUUID, s.psArray, nil)
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), validBlockVolumeUUID, gotID.LocalUUID)
	assert.Equal(s.T(), s.psArray.GlobalID, gotID.LocalArrayGlobalID)
	assert.Equal(s.T(), scsi, gotID.Protocol)
}

func (s *LegacyParseVolumeTestSuite) TestGetNFSProtocolFromAPIClient() {
	// When the protocol is not included in the volume name,
	// if GetVolume returns an error and GetFS returns without error,
	// the protocol should be nfs.
	s.mockAPI.GetVolume.Return(gopowerstore.Volume{}, errors.New("error"))
	s.mockAPI.GetFS.Return(gopowerstore.FileSystem{ID: validFileSystemUUID}, nil)

	id, err := array.ParseVolumeID(context.Background(), validFileSystemUUID, s.psArray, nil)
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), validFileSystemUUID, id.LocalUUID)
	assert.Equal(s.T(), validGlobalID, id.LocalArrayGlobalID)
	assert.Equal(s.T(), nfs, id.Protocol)
}

func (s *LegacyParseVolumeTestSuite) TestVolumeNotFound() {
	// When the protocol is not included in the volume name,
	// and both GetVolume and GetFS return with errors,
	// and the error returned by GetFS is http.StatusNotFound (404),
	// then ParseVolumeID should return a related error.
	s.mockAPI.GetVolume.Return(gopowerstore.Volume{}, errors.New("error"))
	s.mockAPI.APIError = gopowerstore.APIError{
		ErrorMsg: &api.ErrorMsg{
			StatusCode: http.StatusNotFound,
			Message:    "volume not found",
		},
	}

	s.mockAPI.GetFS.Return(gopowerstore.FileSystem{}, error(s.mockAPI.APIError))

	_, err := array.ParseVolumeID(context.Background(), validFileSystemUUID, s.psArray, nil)
	assert.ErrorIs(s.T(), err, error(s.mockAPI.APIError))
}

func (s *LegacyParseVolumeTestSuite) TestVolumeUnknownError() {
	// When the protocol is not included in the volume name,
	// and both GetVolume and GetFS return with errors,
	// and the error returned by GetFS is NOT http.StatusNotFound (404),
	// then ParseVolumeID should return a related error.
	s.mockAPI.GetVolume.Return(gopowerstore.Volume{}, errors.New("error"))
	s.mockAPI.APIError = gopowerstore.APIError{
		ErrorMsg: &api.ErrorMsg{
			StatusCode: http.StatusBadRequest,
			Message:    "bad request",
		},
	}

	s.mockAPI.GetFS.Return(gopowerstore.FileSystem{}, error(s.mockAPI.APIError))

	_, err := array.ParseVolumeID(context.Background(), validFileSystemUUID, s.psArray, nil)
	assert.ErrorContains(s.T(), err, s.mockAPI.APIError.Message)
}

func (s *LegacyParseVolumeTestSuite) TestIPAsArrayID() {
	// When a volume name contains an IP as the second element delimited by a forward slash,
	// ParseVolumeID should get the PowerStore Global ID from the IP.

	// Map the PowerStore IP to a valid Global ID
	array.IPToArray = map[string]string{validPowerStoreIP: validGlobalID}

	// Build a volume ID using an IP in place of a PowerStore Global ID
	volID := buildVolumeName(validBlockVolumeUUID, validPowerStoreIP, scsi)

	id, err := array.ParseVolumeID(context.Background(), volID, nil, nil)
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), validBlockVolumeUUID, id.LocalUUID)
	assert.Equal(s.T(), validGlobalID, id.LocalArrayGlobalID)
	assert.Equal(s.T(), scsi, id.Protocol)
}

func TestParseVolumeID(t *testing.T) {
	t.Run("parse volume name", func(t *testing.T) {
		id, err := array.ParseVolumeID(context.Background(), validBlockVolumeNameSCSI, nil, nil)
		assert.NoError(t, err)
		assert.Equal(t, validBlockVolumeUUID, id.LocalUUID)
		assert.Equal(t, validGlobalID, id.LocalArrayGlobalID)
		assert.Equal(t, scsi, id.Protocol)
	})

	t.Run("incorrect volume id", func(t *testing.T) {
		_, err := array.ParseVolumeID(context.Background(), "", nil, nil)
		assert.Error(t, err)
	})

	t.Run("parse metro volume name", func(t *testing.T) {
		id, err := array.ParseVolumeID(context.Background(), validMetroBlockVolumeNameSCSI, nil, nil)
		assert.NoError(t, err)
		assert.Equal(t, validBlockVolumeUUID, id.LocalUUID)
		assert.Equal(t, validRemoteBlockVolumeUUID, id.RemoteUUID)
		assert.Equal(t, validGlobalID, id.LocalArrayGlobalID)
		assert.Equal(t, validRemoteGlobalID, id.RemoteArrayGlobalID)
		assert.Equal(t, scsi, id.Protocol)
	})
}

func TestParseVolumeIDRejectsMalformedVolumeHandles(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{
			name: "local handle has fewer than three tokens",
			raw:  validBlockVolumeUUID + "/" + validGlobalID,
		},
		{
			name: "metro remote handle has fewer than two tokens",
			raw:  validBlockVolumeNameSCSI + ":" + validRemoteBlockVolumeUUID,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err error

			assert.NotPanics(t, func() {
				_, err = array.ParseVolumeID(context.Background(), tt.raw, nil, nil)
			})
			if t.Failed() {
				return
			}

			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Equal(t, "malformed volume id", status.Convert(err).Message())
		})
	}
}

func TestLocker_UpdateArrays(t *testing.T) {
	lck := array.Locker{}
	err := lck.UpdateArrays("./testdata/one-arr.yaml", &fs.Fs{Util: &gofsutil.FS{}}, nil)
	assert.NoError(t, err)
	assert.Equal(t, lck.DefaultArray().Endpoint, "https://127.0.0.1/api/rest")
}

func TestLocker_RemoveArray(t *testing.T) {
	newLocker := func() (*array.Locker, map[string]*array.PowerStoreArray) {
		arrs := map[string]*array.PowerStoreArray{
			"PS-A": {GlobalID: "PS-A"}, "PS-B": {GlobalID: "PS-B"}, "PS-C": {GlobalID: "PS-C"},
		}
		lck := &array.Locker{}
		lck.SetArrays(arrs)
		lck.SetDefaultArray(arrs["PS-C"])
		return lck, arrs
	}

	t.Run("removes a non-default array and keeps the previous map intact", func(t *testing.T) {
		lck, arrs := newLocker()
		before := lck.Arrays()
		lck.RemoveArray("PS-B")
		assert.NotContains(t, lck.Arrays(), "PS-B")
		assert.Len(t, lck.Arrays(), 2)
		assert.Contains(t, before, "PS-B", "readers holding the old map are not affected")
		assert.Same(t, arrs["PS-C"], lck.DefaultArray())
	})
	t.Run("unknown globalID is a no-op", func(t *testing.T) {
		lck, _ := newLocker()
		lck.RemoveArray("PS-X")
		assert.Len(t, lck.Arrays(), 3)
	})
	t.Run("removing the default reassigns the lowest remaining globalID", func(t *testing.T) {
		lck, arrs := newLocker()
		lck.RemoveArray("PS-C")
		assert.Same(t, arrs["PS-A"], lck.DefaultArray())
	})
	t.Run("removing the last array clears the default", func(t *testing.T) {
		lck := &array.Locker{}
		only := &array.PowerStoreArray{GlobalID: "PS-A"}
		lck.SetArrays(map[string]*array.PowerStoreArray{"PS-A": only})
		lck.SetDefaultArray(only)
		lck.RemoveArray("PS-A")
		assert.Empty(t, lck.Arrays())
		assert.Nil(t, lck.DefaultArray())
	})
}

func TestLocker_GetOneArray(t *testing.T) {
	lck := array.Locker{}
	arrayMap := make(map[string]*array.PowerStoreArray)
	array := &array.PowerStoreArray{GlobalID: "globalId1"}
	arrayMap["globalId1"] = array
	lck.SetArrays(arrayMap)
	fetched, err := lck.GetOneArray("globalId1")
	assert.NoError(t, err)
	assert.Equal(t, fetched, array)
	fetched, err = lck.GetOneArray("globalId2")
	assert.Error(t, err)
	assert.NotEqual(t, fetched, array)
}

func TestGetLeastUsedActiveNAS(t *testing.T) {
	ctx := context.Background()
	clientMock := new(gopowerstoremock.Client)

	// Define NAS servers for different test cases
	validNAS1 := gopowerstore.NAS{
		Name:              "nasA",
		OperationalStatus: gopowerstore.Started,
		FileSystems:       make([]gopowerstore.FileSystem, 3), // 3 FS
	}

	validNAS2 := gopowerstore.NAS{
		Name:              "nasB",
		OperationalStatus: gopowerstore.Started,
		FileSystems:       make([]gopowerstore.FileSystem, 2), // 2 FS (should be chosen)
	}

	validNAS3 := gopowerstore.NAS{
		Name:              "nasC",
		OperationalStatus: gopowerstore.Started,
		FileSystems:       make([]gopowerstore.FileSystem, 2), // 2 FS, but lexicographically larger
	}

	validNAS4 := gopowerstore.NAS{
		Name:              "nasD",
		OperationalStatus: gopowerstore.Started,
		FileSystems:       make([]gopowerstore.FileSystem, 1),
	}

	invalidNAS1 := gopowerstore.NAS{
		Name:              "nasX",
		OperationalStatus: gopowerstore.Stopped, // Inactive NAS
		FileSystems:       make([]gopowerstore.FileSystem, 1),
	}

	invalidNAS2 := gopowerstore.NAS{
		Name:              "nasY",
		OperationalStatus: gopowerstore.Started,
		FileSystems:       make([]gopowerstore.FileSystem, 1),
	}

	invalidNAS3 := gopowerstore.NAS{
		Name:              "nasZ",
		OperationalStatus: gopowerstore.Started,
		FileSystems:       make([]gopowerstore.FileSystem, 1),
	}

	inactiveNAS := gopowerstore.NAS{
		Name:              "nasInactive",
		OperationalStatus: gopowerstore.Stopped,
		FileSystems:       make([]gopowerstore.FileSystem, 1),
	}

	tests := []struct {
		name           string
		nasList        []gopowerstore.NAS
		expectedNAS    *gopowerstore.NAS
		markForFailure []string
		nasServersInSc []string

		expectedErrMsg string
	}{
		{
			name:           "Valid NAS selection (least FS count wins)",
			nasList:        []gopowerstore.NAS{validNAS1, validNAS2, validNAS3, validNAS4, invalidNAS1, invalidNAS2},
			expectedNAS:    &validNAS4, // nasD has the least FS count (1)
			nasServersInSc: []string{"nasA", "nasD"},
		},
		{
			name:           "NAS not in nasServers map",
			nasList:        []gopowerstore.NAS{invalidNAS3},
			expectedErrMsg: "no suitable NAS server found",
			nasServersInSc: []string{"nasA", "nasD"},
		},
		{
			name:           "NAS not active",
			nasList:        []gopowerstore.NAS{invalidNAS1},
			expectedErrMsg: "no suitable NAS server found",
			nasServersInSc: []string{"nasA", "nasD", "nasX"},
		},
		{
			name:           "NAS without health details is still eligible",
			nasList:        []gopowerstore.NAS{invalidNAS2},
			expectedNAS:    &invalidNAS2,
			nasServersInSc: []string{"nasA", "nasD", "nasY"},
		},
		{
			name:           "All NAS servers inactive or unhealthy",
			nasList:        []gopowerstore.NAS{invalidNAS1, inactiveNAS},
			expectedErrMsg: "no suitable NAS server found",
			nasServersInSc: []string{"nasA", "nasB", "nasC", "nasD", "nasX", "nasY", "nasZ", "nasInactive"},
		},
		{
			name:           "All NAS servers are in cooldown 1",
			nasList:        []gopowerstore.NAS{validNAS1, validNAS2, validNAS3, validNAS4, invalidNAS1, invalidNAS2},
			expectedNAS:    &validNAS4, // nasD has the least Failure count (1)
			markForFailure: []string{"nasA", "nasD"},
			nasServersInSc: []string{"nasD", "nasA"},
		},
		{
			name:           "All NAS servers are in cooldown 2",
			nasList:        []gopowerstore.NAS{validNAS1, validNAS2, validNAS3, validNAS4, invalidNAS1, invalidNAS2},
			expectedNAS:    &validNAS1, // nasA has the least Failure count (1)
			markForFailure: []string{"nasA", "nasD", "nasD"},
			nasServersInSc: []string{"nasD", "nasA"},
		},
		{
			name:           "Few NAS servers inactive or unhealthy and rest are in cooldown",
			nasList:        []gopowerstore.NAS{invalidNAS1, invalidNAS2, validNAS3, validNAS4},
			expectedNAS:    &invalidNAS2, // nasY is the only eligible NAS (not in cooldown)
			markForFailure: []string{"nasC", "nasD", "nasD"},
			nasServersInSc: []string{"nasA", "nasB", "nasC", "nasD", "nasX", "nasY", "nasZ"},
		},
		{
			name:           "Empty NAS list",
			nasList:        []gopowerstore.NAS{},
			expectedErrMsg: "no suitable NAS server found",
		},
		{
			name:           "Error fetching NAS servers",
			nasList:        nil,
			expectedErrMsg: "failed to fetch NAS servers",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Setup mock expectations
			if tc.nasList == nil {
				clientMock.On("GetNASServers", ctx).Return(nil, errors.New("failed to fetch NAS servers")).Once()
			} else {
				clientMock.On("GetNASServers", ctx).Return(tc.nasList, nil).Once()
			}

			arr := &array.PowerStoreArray{Client: clientMock, NASCooldownTracker: array.NewNASCooldown(30*time.Minute, 1)}
			for _, nas := range tc.markForFailure {
				arr.NASCooldownTracker.MarkFailure(nas)
			}

			// Call the function
			result, err := array.GetLeastUsedActiveNAS(ctx, arr, tc.nasServersInSc)

			// Assertions
			if tc.expectedErrMsg != "" {
				assert.Empty(t, result)
				assert.Error(t, err)
				assert.ErrorContains(t, err, tc.expectedErrMsg)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, result)
				assert.Equal(t, tc.expectedNAS.Name, result)
			}

			clientMock.AssertExpectations(t)
		})
	}
}

func TestIsLessUsed(t *testing.T) {
	makeFS := func(count int) []gopowerstore.FileSystem {
		return make([]gopowerstore.FileSystem, count)
	}

	tests := []struct {
		name     string
		nas      *gopowerstore.NAS
		current  *gopowerstore.NAS
		expected bool
	}{
		{
			name:     "NAS has fewer filesystems than current",
			nas:      &gopowerstore.NAS{Name: "nasA", FileSystems: makeFS(2)},
			current:  &gopowerstore.NAS{Name: "nasB", FileSystems: makeFS(3)},
			expected: true,
		},
		{
			name:     "NAS has more filesystems than current",
			nas:      &gopowerstore.NAS{Name: "nasA", FileSystems: makeFS(4)},
			current:  &gopowerstore.NAS{Name: "nasB", FileSystems: makeFS(3)},
			expected: false,
		},
		{
			name:     "NAS and current have same FS count, NAS name is lexicographically smaller",
			nas:      &gopowerstore.NAS{Name: "nasA", FileSystems: makeFS(2)},
			current:  &gopowerstore.NAS{Name: "nasB", FileSystems: makeFS(2)},
			expected: true,
		},
		{
			name:     "NAS and current have same FS count, NAS name is lexicographically larger",
			nas:      &gopowerstore.NAS{Name: "nasC", FileSystems: makeFS(2)},
			current:  &gopowerstore.NAS{Name: "nasB", FileSystems: makeFS(2)},
			expected: false,
		},
		{
			name:     "NAS and current are identical",
			nas:      &gopowerstore.NAS{Name: "nasA", FileSystems: makeFS(2)},
			current:  &gopowerstore.NAS{Name: "nasA", FileSystems: makeFS(2)},
			expected: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := array.IsLessUsed(tc.nas, tc.current)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestResetFailure(t *testing.T) {
	tests := []struct {
		name             string
		nasList          []string
		markForFailure   []string
		expectedFailures int
		expectedCooldown time.Duration
		expectedMapLen   int
	}{
		{
			name:             "1 failure",
			markForFailure:   []string{"nas1"},
			expectedFailures: 1,
			expectedCooldown: 1 * time.Minute,
		},
		{
			name:             "2 failures",
			markForFailure:   []string{"nas1", "nas1"},
			expectedFailures: 2,
			expectedCooldown: 1 * time.Minute,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			nas := array.NewNASCooldown(tc.expectedCooldown, 1)
			for _, nasName := range tc.markForFailure {
				nas.MarkFailure(nasName)
			}
			assert.Equal(t, tc.expectedFailures, nas.GetStatusMap()["nas1"].Failures)
			assert.WithinDuration(t, time.Now(), nas.GetStatusMap()["nas1"].CooldownUntil, tc.expectedCooldown)

			nas.ResetFailure("nas1")
			assert.Empty(t, nas.GetStatusMap()["nas1"])
		})
	}
}

func TestFallbackRetry(t *testing.T) {
	nas := array.NewNASCooldown(1*time.Minute, 1)
	nas.MarkFailure("nas1")
	nas.MarkFailure("nas1")
	nas.MarkFailure("nas3")

	tests := []struct {
		name    string
		nasList []string
		want    string
	}{
		{
			name:    "Test FallbackRetry with nas1, nas2, nas3",
			nasList: []string{"nas1", "nas2", "nas3"},
			want:    "nas2",
		},
		{
			name:    "Test FallbackRetry with nas1, nas2",
			nasList: []string{"nas1", "nas2"},
			want:    "nas2",
		},
		{
			name:    "Test FallbackRetry with nas1",
			nasList: []string{"nas1"},
			want:    "nas1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := nas.FallbackRetry(tt.nasList)
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_getVolumeIDPrefix(t *testing.T) {
	legacyVolumeID := "1cd254s"

	type args struct {
		ID string
	}
	tests := []struct {
		name       string
		args       args
		wantPrefix string
	}{
		{
			name: "legacy volume ID",
			args: args{
				ID: legacyVolumeID,
			},
			wantPrefix: "",
		},
		{
			name: "volume UUID with no prefix",
			args: args{
				ID: validBlockVolumeUUID,
			},
			wantPrefix: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotPrefix := array.GetVolumeUUIDPrefix(tt.args.ID)
			if gotPrefix != tt.wantPrefix {
				t.Errorf("getVolumeIDPrefix() gotPrefix = %v, want %v", gotPrefix, tt.wantPrefix)
			}
		})
	}
}

func TestLocker_Get(t *testing.T) {
	tests := []struct {
		name string // description of this test case
		// Named input parameters for target function.
		globalID string
		locker   func(tt *testing.T) *array.Locker
		want     storage.HealthChecker
		wantErr  bool
	}{
		{
			name:     "fail",
			globalID: "bad-id",
			locker: func(_ *testing.T) *array.Locker {
				return &array.Locker{}
			},
			want:    nil,
			wantErr: true,
		},
		{
			name:     "success",
			globalID: validGlobalID,
			locker: func(_ *testing.T) *array.Locker {
				locker := array.Locker{}
				locker.SetArrays(map[string]*array.PowerStoreArray{
					validGlobalID: {
						GlobalID: validGlobalID,
					},
				})
				return &locker
			},
			want:    &array.PowerStoreArray{},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.locker(t)
			got, gotErr := s.Get(tt.globalID)
			if gotErr != nil {
				if !tt.wantErr {
					t.Errorf("Get() failed: %v", gotErr)
				}
				return
			}
			if tt.wantErr {
				t.Fatal("Get() succeeded unexpectedly")
			}

			if !tt.wantErr && got == nil {
				t.Errorf("Get() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPowerStoreArray_IsOnline(t *testing.T) {
	tests := []struct {
		name  string // description of this test case
		array func(tt *testing.T) *array.PowerStoreArray
		want  bool
	}{
		{
			name: "is online",
			array: func(tt *testing.T) *array.PowerStoreArray {
				mArray := gopowerstoremock.NewClient(tt)
				mArray.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{}, nil)

				return &array.PowerStoreArray{
					Client: mArray,
				}
			},
			want: true,
		},
		{
			name: "is online",
			array: func(tt *testing.T) *array.PowerStoreArray {
				mArray := gopowerstoremock.NewClient(tt)
				mArray.On("GetCluster", mock.Anything).Return(gopowerstore.Cluster{}, errors.New("failed to get cluster"))

				return &array.PowerStoreArray{
					Client: mArray,
				}
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			psa := tt.array(t)

			got := psa.IsOnline(context.Background())

			if got != tt.want {
				t.Errorf("IsOnline() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestVolumeHandle_IsMetro(t *testing.T) {
	tests := []struct {
		name         string
		volumeHandle array.VolumeHandle
		want         bool
	}{
		{
			name: "is metro",
			volumeHandle: array.VolumeHandle{
				LocalUUID:           validBlockVolumeUUID,
				LocalArrayGlobalID:  validGlobalID,
				Protocol:            scsi,
				RemoteUUID:          validRemoteBlockVolumeUUID,
				RemoteArrayGlobalID: validRemoteGlobalID,
			},
			want: true,
		},
		{
			name: "is not metro",
			volumeHandle: array.VolumeHandle{
				LocalUUID:           validBlockVolumeUUID,
				LocalArrayGlobalID:  validGlobalID,
				Protocol:            scsi,
				RemoteUUID:          "",
				RemoteArrayGlobalID: "",
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := tt.volumeHandle

			got := v.IsMetro()

			if got != tt.want {
				t.Errorf("IsMetro() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDoesNodeMatchMetroSelectors(t *testing.T) {
	t.Run("Node matches local node selector", func(t *testing.T) {
		node := &k8score.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nodeid",
				Labels: map[string]string{
					"zone1": "local", // does not match the node selector
				},
				Annotations: map[string]string{
					"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"nodeid"}`,
				},
			},
		}
		metroArr := &array.PowerStoreArray{
			HostConnectivity: &array.HostConnectivity{
				Metro: array.MetroConnectivityOptions{
					ColocatedLocal: k8score.NodeSelector{
						NodeSelectorTerms: []k8score.NodeSelectorTerm{
							{
								MatchExpressions: []k8score.NodeSelectorRequirement{
									{
										Key:      "zone1",
										Operator: k8score.NodeSelectorOpIn,
										Values:   []string{"local"},
									},
								},
							},
						},
					},
				},
			},
			GlobalID: "APM0012345",
			Endpoint: "https://192.168.0.3/api/rest",
			Username: "admin",
			Password: "pass",
			Insecure: true,
			IP:       "192.168.0.3",
		}
		result := metroArr.DoesNodeMatchMetroSelectors(node)
		assert.True(t, result)
	})

	t.Run("Node matches colocated node selector", func(t *testing.T) {
		node := &k8score.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nodeid",
				Labels: map[string]string{
					"zone3": "both", // does not match the node selector
				},
				Annotations: map[string]string{
					"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"nodeid"}`,
				},
			},
		}
		metroArr := &array.PowerStoreArray{
			HostConnectivity: &array.HostConnectivity{
				Metro: array.MetroConnectivityOptions{
					ColocatedBoth: k8score.NodeSelector{
						NodeSelectorTerms: []k8score.NodeSelectorTerm{
							{
								MatchExpressions: []k8score.NodeSelectorRequirement{
									{
										Key:      "zone3",
										Operator: k8score.NodeSelectorOpIn,
										Values:   []string{"both"},
									},
								},
							},
						},
					},
				},
			},
			GlobalID: "APM0012345",
			Endpoint: "https://192.168.0.3/api/rest",
			Username: "admin",
			Password: "pass",
			Insecure: true,
			IP:       "192.168.0.3",
		}
		result := metroArr.DoesNodeMatchMetroSelectors(node)
		assert.True(t, result)
	})

	t.Run("Node matches remote node selector", func(t *testing.T) {
		node := &k8score.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nodeid",
				Labels: map[string]string{
					"zone2": "remote", // does not match the node selector
				},
				Annotations: map[string]string{
					"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"nodeid"}`,
				},
			},
		}
		metroArr := &array.PowerStoreArray{
			HostConnectivity: &array.HostConnectivity{
				Metro: array.MetroConnectivityOptions{
					ColocatedRemote: k8score.NodeSelector{
						NodeSelectorTerms: []k8score.NodeSelectorTerm{
							{
								MatchExpressions: []k8score.NodeSelectorRequirement{
									{
										Key:      "zone2",
										Operator: k8score.NodeSelectorOpIn,
										Values:   []string{"remote"},
									},
								},
							},
						},
					},
				},
			},
			GlobalID: "APM0012345",
			Endpoint: "https://192.168.0.3/api/rest",
			Username: "admin",
			Password: "pass",
			Insecure: true,
			IP:       "192.168.0.3",
		}
		result := metroArr.DoesNodeMatchMetroSelectors(node)
		assert.True(t, result)
	})

	t.Run("Node does not match any node selector", func(t *testing.T) {
		node := &k8score.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nodeid",
				Labels: map[string]string{
					"zone2": "local", // does not match the node selector
				},
				Annotations: map[string]string{
					"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"nodeid"}`,
				},
			},
		}
		metroArr := &array.PowerStoreArray{
			HostConnectivity: &array.HostConnectivity{
				Metro: array.MetroConnectivityOptions{
					ColocatedRemote: k8score.NodeSelector{
						NodeSelectorTerms: []k8score.NodeSelectorTerm{
							{
								MatchExpressions: []k8score.NodeSelectorRequirement{
									{
										Key:      "zone2",
										Operator: k8score.NodeSelectorOpIn,
										Values:   []string{"remote"},
									},
								},
							},
						},
					},
				},
			},
			GlobalID: "APM0012345",
			Endpoint: "https://192.168.0.3/api/rest",
			Username: "admin",
			Password: "pass",
			Insecure: true,
			IP:       "192.168.0.3",
		}
		result := metroArr.DoesNodeMatchMetroSelectors(node)
		assert.False(t, result)
	})

	t.Run("Error creating local node selector", func(t *testing.T) {
		node := &k8score.Node{}
		arr := &array.PowerStoreArray{
			HostConnectivity: &array.HostConnectivity{
				Metro: array.MetroConnectivityOptions{
					ColocatedLocal: k8score.NodeSelector{
						NodeSelectorTerms: []k8score.NodeSelectorTerm{
							{
								MatchExpressions: []k8score.NodeSelectorRequirement{
									{
										Key:      "",
										Operator: k8score.NodeSelectorOpIn,
										Values:   []string{"value"},
									},
								},
							},
						},
					},
				},
			},
		}
		result := arr.DoesNodeMatchMetroSelectors(node)
		assert.False(t, result)
	})
	t.Run("Error creating remote node selector", func(t *testing.T) {
		node := &k8score.Node{}
		arr := &array.PowerStoreArray{
			HostConnectivity: &array.HostConnectivity{
				Metro: array.MetroConnectivityOptions{
					ColocatedRemote: k8score.NodeSelector{
						NodeSelectorTerms: []k8score.NodeSelectorTerm{
							{
								MatchExpressions: []k8score.NodeSelectorRequirement{
									{
										Key:      "",
										Operator: k8score.NodeSelectorOpIn,
										Values:   []string{"value"},
									},
								},
							},
						},
					},
				},
			},
		}
		result := arr.DoesNodeMatchMetroSelectors(node)
		assert.False(t, result)
	})
	t.Run("Error creating Both node selector", func(t *testing.T) {
		node := &k8score.Node{}
		arr := &array.PowerStoreArray{
			HostConnectivity: &array.HostConnectivity{
				Metro: array.MetroConnectivityOptions{
					ColocatedBoth: k8score.NodeSelector{
						NodeSelectorTerms: []k8score.NodeSelectorTerm{
							{
								MatchExpressions: []k8score.NodeSelectorRequirement{
									{
										Key:      "",
										Operator: k8score.NodeSelectorOpIn,
										Values:   []string{"value"},
									},
								},
							},
						},
					},
				},
			},
		}
		result := arr.DoesNodeMatchMetroSelectors(node)
		assert.False(t, result)
	})
	t.Run("Node does not find any metronode selector", func(t *testing.T) {
		node := &k8score.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nodeid",
				Labels: map[string]string{
					"zone2": "local", // does not match the node selector
				},
				Annotations: map[string]string{
					"csi.volume.kubernetes.io/nodeid": `{"csi-powerstore.dellemc.com":"nodeid"}`,
				},
			},
		}
		metroArr := &array.PowerStoreArray{
			HostConnectivity: &array.HostConnectivity{
				Local: k8score.NodeSelector{
					NodeSelectorTerms: []k8score.NodeSelectorTerm{
						{
							MatchExpressions: []k8score.NodeSelectorRequirement{
								{
									Key:      "zone4",
									Operator: k8score.NodeSelectorOpIn,
									Values:   []string{"local"},
								},
							},
						},
					},
				},
			},
			GlobalID: "APM0012345",
			Endpoint: "https://192.168.0.3/api/rest",
			Username: "admin",
			Password: "pass",
			Insecure: true,
			IP:       "192.168.0.3",
		}
		result := metroArr.DoesNodeMatchMetroSelectors(node)
		assert.False(t, result)
	})
}

func TestArrays(t *testing.T) {
	locker := array.Locker{}
	arrays := map[string]*array.PowerStoreArray{
		"gid1": {
			Endpoint:  "https://127.0.0.1/api/rest",
			GlobalID:  "gid1",
			Username:  "admin",
			Password:  "password",
			Insecure:  true,
			IsDefault: true,
		},
		"gid2": {
			Endpoint:  "https://127.0.0.2/api/rest",
			GlobalID:  "gid2",
			Username:  "admin",
			Password:  "password",
			Insecure:  true,
			IsDefault: false,
		},
	}
	locker.SetArrays(arrays)

	result := locker.Arrays()
	assert.Equal(t, 2, len(result))
	assert.Equal(t, "gid1", result["gid1"].GlobalID)
	assert.Equal(t, "gid2", result["gid2"].GlobalID)
}

func TestGetNasName(t *testing.T) {
	arr := &array.PowerStoreArray{
		NasName: "nas-server-1",
	}
	result := arr.GetNasName()
	assert.Equal(t, "nas-server-1", result)
}

func TestGetNasName_Empty(t *testing.T) {
	arr := &array.PowerStoreArray{
		NasName: "",
	}
	result := arr.GetNasName()
	assert.Equal(t, "", result)
}

func TestGetIP(t *testing.T) {
	arr := &array.PowerStoreArray{
		IP: "192.168.1.100",
	}
	result := arr.GetIP()
	assert.Equal(t, "192.168.1.100", result)
}

func TestGetIP_Empty(t *testing.T) {
	arr := &array.PowerStoreArray{
		IP: "",
	}
	result := arr.GetIP()
	assert.Equal(t, "", result)
}

func TestVolumeHandle_ToString(t *testing.T) {
	tests := []struct {
		name     string
		handle   *array.VolumeHandle
		expected string
	}{
		{
			name: "local volume only",
			handle: &array.VolumeHandle{
				LocalUUID:           "vol-123",
				LocalArrayGlobalID:  "gid-1",
				Protocol:            "scsi",
				RemoteUUID:          "",
				RemoteArrayGlobalID: "",
			},
			expected: "vol-123/gid-1/scsi",
		},
		{
			name: "metro volume with remote",
			handle: &array.VolumeHandle{
				LocalUUID:           "vol-123",
				LocalArrayGlobalID:  "gid-1",
				Protocol:            "scsi",
				RemoteUUID:          "vol-456",
				RemoteArrayGlobalID: "gid-2",
			},
			expected: "vol-123/gid-1/scsi:vol-456/gid-2",
		},
		{
			name: "empty local UUID",
			handle: &array.VolumeHandle{
				LocalUUID:           "",
				LocalArrayGlobalID:  "gid-1",
				Protocol:            "scsi",
				RemoteUUID:          "",
				RemoteArrayGlobalID: "",
			},
			expected: "/gid-1/scsi",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.handle.ToString()
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestUpdateArrays_Error(t *testing.T) {
	lck := array.Locker{}
	err := lck.UpdateArrays("./testdata/nonexistent.yaml", &fs.Fs{Util: &gofsutil.FS{}}, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "can't get config for arrays")
}

func TestGetPowerStoreArrays_EmptyGlobalID(t *testing.T) {
	// Create a temporary config file with empty GlobalID
	configContent := `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    username: "admin"
    password: "password"
    insecure: true
    globalID: ""
`
	tmpFile, err := os.CreateTemp("", "config-*.yaml")
	assert.NoError(t, err)
	defer func() {
		_ = os.Remove(tmpFile.Name())
	}()

	_, err = tmpFile.WriteString(configContent)
	assert.NoError(t, err)
	_ = tmpFile.Close()

	_, _, _, err = array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, tmpFile.Name(), nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no GlobalID field found")
}

// FR-8.1: bare IPv6 endpoint in config must be normalized to bracketed form
// before the gopowerstore client is created.
func TestGetPowerStoreArrays_BareIPv6EndpointNormalized(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	// Use ::1 (IPv6 loopback) to avoid network timeouts in CI.
	configContent := `
arrays:
  - endpoint: "https://::1/api/rest"
    globalID: "gid-ipv6"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
`
	tmpFile, err := os.CreateTemp("", "config-ipv6-bare-*.yaml")
	assert.NoError(t, err)
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_, err = tmpFile.WriteString(configContent)
	assert.NoError(t, err)
	_ = tmpFile.Close()

	got, _, _, err := array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, tmpFile.Name(), nil)
	assert.NoError(t, err, "bare IPv6 endpoint must be accepted after normalization")
	arr, ok := got["gid-ipv6"]
	assert.True(t, ok, "array gid-ipv6 must be present")
	// Endpoint must have been normalized to bracketed form
	assert.Equal(t, "https://[::1]/api/rest", arr.Endpoint, "bare IPv6 endpoint must be normalized to bracketed form")
}

// FR-8.1 regression: already-bracketed IPv6 endpoint must be accepted as-is
func TestGetPowerStoreArrays_BracketedIPv6EndpointUnchanged(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	configContent := `
arrays:
  - endpoint: "https://[::1]/api/rest"
    globalID: "gid-ipv6-bracketed"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
`
	tmpFile, err := os.CreateTemp("", "config-ipv6-bracketed-*.yaml")
	assert.NoError(t, err)
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_, err = tmpFile.WriteString(configContent)
	assert.NoError(t, err)
	_ = tmpFile.Close()

	got, _, _, err := array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, tmpFile.Name(), nil)
	assert.NoError(t, err, "bracketed IPv6 endpoint must be accepted")
	arr, ok := got["gid-ipv6-bracketed"]
	assert.True(t, ok, "array must be present")
	assert.Equal(t, "https://[::1]/api/rest", arr.Endpoint, "already-bracketed endpoint must be unchanged")
}

// FR-9.1: configuring both an IPv4 and an IPv6 array in the same secret must
// be rejected with a clear "dual-stack" error message. Uses loopback addresses
// to avoid network timeouts in CI.
func TestGetPowerStoreArrays_DualStackRejected(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	configContent := `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "gid-ipv4"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true

  - endpoint: "https://[::1]/api/rest"
    globalID: "gid-ipv6"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
`
	tmpFile, err := os.CreateTemp("", "config-dual-stack-*.yaml")
	assert.NoError(t, err)
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_, err = tmpFile.WriteString(configContent)
	assert.NoError(t, err)
	_ = tmpFile.Close()

	_, _, _, err = array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, tmpFile.Name(), nil)
	require.EqualError(t, err, "dual-stack configuration detected: PowerStore does not support simultaneous IPv4 and IPv6 array endpoints")
}

func TestGetPowerStoreArrays_DualStackMappedIPv6Rejected(t *testing.T) {
	configContent := `
arrays:
  - endpoint: "https://192.0.2.1/api/rest"
    globalID: "gid-ipv4"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
  - endpoint: "https://[::ffff:192.0.2.1]/api/rest"
    globalID: "gid-mapped-ipv6"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
`
	tmpFile, err := os.CreateTemp("", "config-dual-stack-mapped-*.yaml")
	assert.NoError(t, err)
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_, err = tmpFile.WriteString(configContent)
	assert.NoError(t, err)
	_ = tmpFile.Close()

	_, _, _, err = array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, tmpFile.Name(), nil)
	require.EqualError(t, err, "dual-stack configuration detected: PowerStore does not support simultaneous IPv4 and IPv6 array endpoints")
}

// FR-10.1: link-local bare IPv6 with zone ID must normalize to bracketed form
// preserving the zone ID suffix.
func TestNormalizeEndpoint_LinkLocalWithZone(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
		wantErr  bool
	}{
		{
			name:     "bare link-local with zone ID",
			input:    "https://fe80::1%eth0/api/rest",
			expected: "https://[fe80::1%25eth0]/api/rest",
		},
		{
			name:     "bare link-local without zone ID",
			input:    "https://fe80::1/api/rest",
			expected: "https://[fe80::1]/api/rest",
		},
		{
			name:     "bare global unicast IPv6",
			input:    "https://2001:db8::1/api/rest",
			expected: "https://[2001:db8::1]/api/rest",
		},
		{
			name:     "already-bracketed link-local with zone",
			input:    "https://[fe80::1%25eth0]/api/rest",
			expected: "https://[fe80::1%25eth0]/api/rest",
		},
		{
			name:     "IPv4 endpoint unchanged",
			input:    "https://192.168.1.1/api/rest",
			expected: "https://192.168.1.1/api/rest",
		},
		{
			name:     "FQDN endpoint unchanged",
			input:    "https://powerstore.example.com/api/rest",
			expected: "https://powerstore.example.com/api/rest",
		},
		{
			name:    "missing scheme returns error",
			input:   "powerstore.example.com/api/rest",
			wantErr: true,
		},
		{
			name:    "malformed bare IPv6 returns error",
			input:   "https://2001:db8::invalid/api/rest",
			wantErr: true,
		},
		{
			name:    "malformed bracketed IPv6 returns error",
			input:   "https://[2001:db8::invalid]/api/rest",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := array.NormalizeEndpoint(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "invalid array endpoint")
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.expected, got)
		})
	}
}

// FR-9.1 regression: two IPv4 arrays must NOT be rejected as dual-stack
func TestGetPowerStoreArrays_TwoIPv4ArraysAllowed(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	_, _, _, err := array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, "./testdata/two-arr.yaml", nil)
	assert.NoError(t, err, "two IPv4 arrays must not trigger dual-stack rejection")
}

// ER-K8S-BR88942-001 FR-1: zone field (de)serialization on PowerStoreArray.
func TestGetPowerStoreArrays_ZoneField(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	configContent := `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "gid-zoned"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "gid-unzoned"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: ""
  - endpoint: "https://127.0.0.3/api/rest"
    globalID: "gid-absent"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
`
	tmpFile, err := os.CreateTemp("", "config-zone-*.yaml")
	assert.NoError(t, err)
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_, err = tmpFile.WriteString(configContent)
	assert.NoError(t, err)
	_ = tmpFile.Close()

	got, _, _, err := array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, tmpFile.Name(), nil)
	assert.NoError(t, err)

	zoned, ok := got["gid-zoned"]
	assert.True(t, ok)
	assert.Equal(t, "us-east-1a", zoned.Zone, "zone present must be parsed")

	unzoned, ok := got["gid-unzoned"]
	assert.True(t, ok)
	assert.Equal(t, "", unzoned.Zone, "zone explicitly empty must parse as empty string")

	absent, ok := got["gid-absent"]
	assert.True(t, ok)
	assert.Equal(t, "", absent.Zone, "zone absent must default to empty string")
}

// ER-K8S-BR88942-001 FR-1 (NG-2): duplicate globalID rejection across array entries.
func TestGetPowerStoreArrays_DuplicateGlobalID(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	t.Run("same globalID with two different zones rejected", func(t *testing.T) {
		configContent := `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "gid-dup"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "gid-dup"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1b"
`
		tmpFile, err := os.CreateTemp("", "config-dup-globalid-*.yaml")
		assert.NoError(t, err)
		defer func() { _ = os.Remove(tmpFile.Name()) }()
		_, err = tmpFile.WriteString(configContent)
		assert.NoError(t, err)
		_ = tmpFile.Close()

		_, _, _, err = array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, tmpFile.Name(), nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "gid-dup", "error must identify the duplicated globalID")
	})

	t.Run("same globalID appearing once accepted", func(t *testing.T) {
		configContent := `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "gid-single"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
`
		tmpFile, err := os.CreateTemp("", "config-single-globalid-*.yaml")
		assert.NoError(t, err)
		defer func() { _ = os.Remove(tmpFile.Name()) }()
		_, err = tmpFile.WriteString(configContent)
		assert.NoError(t, err)
		_ = tmpFile.Close()

		_, _, _, err = array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, tmpFile.Name(), nil)
		assert.NoError(t, err)
	})
}

// ER-K8S-BR88942-001 FR-1 (FG-09): a single invalid zone must not abort driver startup; only the
// invalid zone is isolated (excluded from zone-based provisioning), valid zones and unzoned
// entries proceed normally. Mirrors ER §2.1 scenario "Zone validation failure rejects only the
// invalid zone (FG-09)".
func TestGetPowerStoreArrays_ZoneLevelIsolation(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	configContent := `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-002"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1b"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.3/api/rest"
    globalID: "PS-003"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1b"
    blockProtocol: "FC"
`
	tmpFile, err := os.CreateTemp("", "config-zone-isolation-*.yaml")
	assert.NoError(t, err)
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_, err = tmpFile.WriteString(configContent)
	assert.NoError(t, err)
	_ = tmpFile.Close()

	got, _, _, err := array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, tmpFile.Name(), nil)
	require.NoError(t, err, "a single invalid zone must not abort driver startup")

	ps001, ok := got["PS-001"]
	assert.True(t, ok)
	assert.Equal(t, "us-east-1a", ps001.Zone, "valid zone us-east-1a must start normally")

	ps002, ok := got["PS-002"]
	assert.True(t, ok)
	assert.Equal(t, "", ps002.Zone, "rejected zone us-east-1b entries must be isolated (excluded from zone-based provisioning)")

	ps003, ok := got["PS-003"]
	assert.True(t, ok)
	assert.Equal(t, "", ps003.Zone, "rejected zone us-east-1b entries must be isolated (excluded from zone-based provisioning)")
}

// ER-K8S-BR88942-001 FR-1 (Q18, NFR-4): zone-mapping status diagnostics logged at startup (and,
// since UpdateArrays re-invokes GetPowerStoreArrays, on every reload) — zones with their member
// systems, unzoned entries, and rejected zones, with no credential values present (CG-SECRETS).
// FR-1-C: logZoneMappingStatus is called from UpdateArrays (after LKG restore), not from
// GetPowerStoreArrays. This test therefore calls UpdateArrays to trigger the diagnostic log.
func TestGetPowerStoreArrays_ZoneMappingStatusDiagnostics(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	const secretValue = "SuperSecretPW123"
	configContent := `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "` + secretValue + `"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-002"
    username: "admin"
    password: "` + secretValue + `"
    skipCertificateValidation: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.3/api/rest"
    globalID: "PS-003"
    username: "admin"
    password: "` + secretValue + `"
    skipCertificateValidation: true
    zone: "us-east-1b"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.4/api/rest"
    globalID: "PS-004"
    username: "admin"
    password: "` + secretValue + `"
    skipCertificateValidation: true
    zone: "us-east-1b"
    blockProtocol: "FC"
  - endpoint: "https://127.0.0.5/api/rest"
    globalID: "PS-005"
    username: "admin"
    password: "` + secretValue + `"
    skipCertificateValidation: true
`
	tmpFile, err := os.CreateTemp("", "config-zone-diagnostics-*.yaml")
	assert.NoError(t, err)
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_, err = tmpFile.WriteString(configContent)
	assert.NoError(t, err)
	_ = tmpFile.Close()

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	// FR-1-C: logZoneMappingStatus is now called inside UpdateArrays (after LKG restore), not
	// inside GetPowerStoreArrays, so that it reflects post-restore effective runtime state.
	var locker array.Locker
	err = locker.UpdateArrays(tmpFile.Name(), &fs.Fs{Util: &gofsutil.FS{}})
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "us-east-1a", "resolved mapping must log the valid zone")
	assert.Contains(t, output, "PS-001", "resolved mapping must log zone member systems")
	assert.Contains(t, output, "PS-002", "resolved mapping must log zone member systems")
	assert.Contains(t, output, "us-east-1b", "resolved mapping must log the rejected zone")
	assert.Contains(t, output, "PS-005", "resolved mapping must log unzoned entries")
	assert.NotContains(t, output, secretValue, "credential values must never appear in zone-mapping diagnostics (CG-SECRETS)")
	// NFR-3-A: username must not appear in any log line (neither in structured fields nor inline).
	// The fix removed array.Username from the "successfully authenticated" structured log and the
	// CSV diagnostic log. Verify neither the field key nor the actual username value leaks into
	// the captured output.
	assert.NotContains(t, output, `"user"`, "username field key must be absent from all log output (NFR-3-A / CG-SECRETS)")
	assert.NotContains(t, output, `"admin"`, "username value must be absent from all log output (NFR-3-A / CG-SECRETS)")
}

// ER-K8S-BR88942-001 FR-1: per-zone protocol homogeneity validation at startup.
// zoneWriteConfig is a package-level helper that writes a YAML config to a temp file and
// registers a cleanup. Used by zone hot-reload tests below.
func zoneWriteConfig(t *testing.T, content string) string {
	t.Helper()
	tmpFile, err := os.CreateTemp("", "config-zone-*.yaml")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(tmpFile.Name()) })
	_, err = tmpFile.WriteString(content)
	require.NoError(t, err)
	_ = tmpFile.Close()
	return tmpFile.Name()
}

// ER-K8S-BR88942-001 FR-1 Scenario 5 (Q13 — hot-reload): valid zone config changes are applied
// on hot-reload without driver restart.
func TestUpdateArrays_ValidZoneReload_FR1_Scenario5(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	initialCfg := zoneWriteConfig(t, `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
`)
	updatedCfg := zoneWriteConfig(t, `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-004"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
`)
	realFS := &fs.Fs{Util: &gofsutil.FS{}}

	lck := array.Locker{}
	require.NoError(t, lck.UpdateArrays(initialCfg, realFS, nil))
	assert.Equal(t, "us-east-1a", lck.Arrays()["PS-001"].Zone)

	// Hot-reload: PS-004 added to the same zone without restart.
	require.NoError(t, lck.UpdateArrays(updatedCfg, realFS, nil))
	assert.Equal(t, "us-east-1a", lck.Arrays()["PS-001"].Zone, "existing system zone must be retained")
	assert.Equal(t, "us-east-1a", lck.Arrays()["PS-004"].Zone, "newly added system must appear in zone pool")
}

// ER-K8S-BR88942-001 FR-1 Scenario 8 (CG-5): hot-reload with a malformed config retains the
// previous valid config; UpdateArrays returns an error and the Locker state is unchanged.
func TestUpdateArrays_MalformedConfigRetainsPrevious_FR1_Scenario8(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	validCfg := zoneWriteConfig(t, `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
`)
	malformedCfg := zoneWriteConfig(t, `arrays: [[[invalid yaml`)

	realFS := &fs.Fs{Util: &gofsutil.FS{}}

	lck := array.Locker{}
	require.NoError(t, lck.UpdateArrays(validCfg, realFS, nil))
	require.NotNil(t, lck.Arrays()["PS-001"])

	// Reload with malformed config must return an error and preserve the previous state.
	err := lck.UpdateArrays(malformedCfg, realFS, nil)
	assert.Error(t, err, "malformed config reload must return an error")
	// Previous config is retained — PS-001 is still in zone us-east-1a.
	require.NotNil(t, lck.Arrays()["PS-001"], "previous config must be retained")
	assert.Equal(t, "us-east-1a", lck.Arrays()["PS-001"].Zone, "previous zone assignment must be retained")
}

// ER-K8S-BR88942-001 FR-1 Hot-reload (FG-09 partial): when one zone fails validation in the new
// config, valid zones and unzoned entries update normally while the invalid zone's systems retain
// their last-known-good zone assignment (not silently become unzoned).
func TestUpdateArrays_PartialReloadFG09_InvalidZoneRetainsLastKnownGood(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	// Initial config: PS-001 in zone A (ISCSI), PS-002 in zone B (FC).
	initialCfg := zoneWriteConfig(t, `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-002"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1b"
    blockProtocol: "FC"
`)
	// New config: zone A gets PS-003 (FC) alongside PS-001 (ISCSI) → mixed protocol → INVALID.
	// Zone B updates normally (PS-002 stays FC).
	// A new unzoned PS-004 is added.
	updatedCfg := zoneWriteConfig(t, `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.3/api/rest"
    globalID: "PS-003"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1a"
    blockProtocol: "FC"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-002"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1b"
    blockProtocol: "FC"
  - endpoint: "https://127.0.0.4/api/rest"
    globalID: "PS-004"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    blockProtocol: "ISCSI"
`)
	realFS := &fs.Fs{Util: &gofsutil.FS{}}

	lck := array.Locker{}
	require.NoError(t, lck.UpdateArrays(initialCfg, realFS, nil))

	// Partial reload: zone A is invalid in the new config.
	require.NoError(t, lck.UpdateArrays(updatedCfg, realFS, nil))

	got := lck.Arrays()

	// PS-001: was in zone A, zone A is invalid in new config → FG-09 strips zone.
	// Partial reload must restore last-known-good: PS-001 keeps zone A.
	assert.Equal(t, "us-east-1a", got["PS-001"].Zone,
		"PS-001 must retain last-known-good zone us-east-1a after FG-09 partial reload")

	// PS-003: new system added directly into invalid zone A → no last-known-good → stays unzoned.
	assert.Equal(t, "", got["PS-003"].Zone,
		"PS-003 is new to the invalid zone and has no last-known-good zone; must stay unzoned")

	// PS-002: zone B is valid in the new config → updated normally.
	assert.Equal(t, "us-east-1b", got["PS-002"].Zone,
		"PS-002 in valid zone B must be updated normally")

	// PS-004: unzoned in new config → stays unzoned.
	assert.Equal(t, "", got["PS-004"].Zone,
		"PS-004 is unzoned in new config and must remain unzoned")
}

// TestUpdateArrays_LKGRestoreRevalidation_FR1_C verifies that a member's protocol change that makes
// its zone mixed-protocol is not published: the rejected zone retains the complete last-known-good
// array objects (protocol included), not just the zone string (FG-09).
//
// Scenario: PS-001 and PS-002 are iSCSI in zone-a (valid). The new config changes PS-001 to FC
// while keeping it in zone-a. FG-09 rejects zone-a (mixed FC+iSCSI); both members are restored to
// their complete prior objects (iSCSI, zone-a), so the zone stays operational and the post-restore
// revalidation finds nothing to isolate.
func TestUpdateArrays_LKGRestoreRevalidation_FR1_C(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	// Initial: both arrays iSCSI in zone-a → valid.
	initialCfg := zoneWriteConfig(t, `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "zone-a"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-002"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "zone-a"
    blockProtocol: "ISCSI"
`)
	// Reload: PS-001 changes to FC. Zone-a now has FC+iSCSI → FG-09 rejects, and both
	// members retain their complete LKG objects (iSCSI, zone-a).
	reloadCfg := zoneWriteConfig(t, `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "zone-a"
    blockProtocol: "FC"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-002"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "zone-a"
    blockProtocol: "ISCSI"
`)
	realFS := &fs.Fs{Util: &gofsutil.FS{}}
	lck := array.Locker{}
	require.NoError(t, lck.UpdateArrays(initialCfg, realFS, nil))

	// Reload with protocol change — the rejected zone must retain its full LKG objects.
	require.NoError(t, lck.UpdateArrays(reloadCfg, realFS, nil))

	got := lck.Arrays()
	// Both must be restored to their full LKG state (iSCSI, zone-a): the protocol change
	// (PS-001 iSCSI→FC) is reverted so the zone remains operational with its valid prior config.
	assert.Equal(t, "zone-a", got["PS-001"].Zone,
		"PS-001 must retain zone-a: full LKG object restored (protocol change reverted)")
	assert.Equal(t, identifiers.ISCSITransport, got["PS-001"].BlockProtocol,
		"PS-001 protocol must be reverted to iSCSI (the LKG value)")
	assert.Equal(t, "zone-a", got["PS-002"].Zone,
		"PS-002 must retain zone-a: full LKG object restored")
	assert.Equal(t, identifiers.ISCSITransport, got["PS-002"].BlockProtocol,
		"PS-002 protocol must remain iSCSI (unchanged)")
}

// TestUpdateArrays_RejectedZoneRetainsCompleteLKG_FG09 covers ISSUE-002: when a reload makes
// zone-a mixed-protocol (new FC system PS-003) and, in the same edit, changes PS-001's endpoint,
// PS-001 must keep its complete last-known-good object (old endpoint/IP, zone-a), the new system
// stays unzoned, the IP matcher points at the retained endpoint, and valid zone-b updates normally.
func TestUpdateArrays_RejectedZoneRetainsCompleteLKG_FG09(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	initialCfg := zoneWriteConfig(t, `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "zone-a"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "PS-002"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "zone-b"
    blockProtocol: "ISCSI"
`)
	reloadCfg := zoneWriteConfig(t, `
arrays:
  - endpoint: "https://127.0.0.11/api/rest"
    globalID: "PS-001"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "zone-a"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.22/api/rest"
    globalID: "PS-002"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "zone-b"
    blockProtocol: "ISCSI"
  - endpoint: "https://127.0.0.3/api/rest"
    globalID: "PS-003"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "zone-a"
    blockProtocol: "FC"
`)
	realFS := &fs.Fs{Util: &gofsutil.FS{}}
	lck := array.Locker{}
	require.NoError(t, lck.UpdateArrays(initialCfg, realFS, nil))
	prevPS001 := lck.Arrays()["PS-001"]

	require.NoError(t, lck.UpdateArrays(reloadCfg, realFS, nil))
	got := lck.Arrays()

	assert.Equal(t, "zone-a", got["PS-001"].Zone, "PS-001 retains zone-a")
	assert.Equal(t, "https://127.0.0.1/api/rest", got["PS-001"].Endpoint, "PS-001 retains its LKG endpoint, not the rejected edit")
	assert.Equal(t, "127.0.0.1", got["PS-001"].IP)
	assert.Same(t, prevPS001.Client, got["PS-001"].Client, "retained object keeps the existing client session")
	assert.NotSame(t, prevPS001, got["PS-001"], "a copy is published, the live LKG object is not mutated")
	assert.Equal(t, "", got["PS-003"].Zone, "new system in the rejected zone has no LKG and stays unzoned")
	assert.Equal(t, "zone-b", got["PS-002"].Zone)
	assert.Equal(t, "https://127.0.0.22/api/rest", got["PS-002"].Endpoint, "valid zone-b updates normally")
	assert.Equal(t, "PS-001", array.IPToArray["127.0.0.1"], "matcher points at the retained endpoint")
	_, staleIP := array.IPToArray["127.0.0.11"]
	assert.False(t, staleIP, "matcher must not keep the rejected endpoint")
	assert.Same(t, got["PS-001"], lck.DefaultArray(), "default array is the retained object")
	assert.Contains(t, lck.LastRejectedZones(), "zone-a")
}

// TestUpdateArrays_RestoreMakesPreviousZoneMixed_Isolated_FG09: PS-001 is moved from zone-x into
// zone-a, which the same reload makes mixed-protocol. Retaining PS-001's LKG object returns it
// (iSCSI) to zone-x, whose remaining member PS-004 changed to FC, so zone-x is isolated and reported.
func TestUpdateArrays_RestoreMakesPreviousZoneMixed_Isolated_FG09(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	entry := func(ip, id, zone, proto string) string {
		return fmt.Sprintf(`
  - endpoint: "https://%s/api/rest"
    globalID: "%s"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "%s"
    blockProtocol: "%s"`, ip, id, zone, proto)
	}
	initialCfg := zoneWriteConfig(t, "arrays:"+
		entry("127.0.0.1", "PS-001", "zone-x", "ISCSI")+
		entry("127.0.0.4", "PS-004", "zone-x", "ISCSI")+"\n")
	reloadCfg := zoneWriteConfig(t, "arrays:"+
		entry("127.0.0.1", "PS-001", "zone-a", "ISCSI")+
		entry("127.0.0.3", "PS-003", "zone-a", "FC")+
		entry("127.0.0.4", "PS-004", "zone-x", "FC")+"\n")

	realFS := &fs.Fs{Util: &gofsutil.FS{}}
	lck := array.Locker{}
	require.NoError(t, lck.UpdateArrays(initialCfg, realFS, nil))
	require.NoError(t, lck.UpdateArrays(reloadCfg, realFS, nil))

	got := lck.Arrays()
	for _, id := range []string{"PS-001", "PS-003", "PS-004"} {
		assert.Equal(t, "", got[id].Zone, "%s must be unzoned", id)
	}
	assert.ElementsMatch(t, []string{"zone-a", "zone-x"}, lck.LastRejectedZones())
}

func TestGetPowerStoreArrays_ZoneProtocolHomogeneity(t *testing.T) {
	_ = os.Setenv(identifiers.EnvThrottlingRateLimit, "1000")
	_ = os.Setenv(identifiers.EnvMultiNASFailureThreshold, "10")
	_ = os.Setenv(identifiers.EnvMultiNASCooldownPeriod, "2m")

	writeConfig := func(t *testing.T, content string) string {
		tmpFile, err := os.CreateTemp("", "config-zone-protocol-*.yaml")
		assert.NoError(t, err)
		t.Cleanup(func() { _ = os.Remove(tmpFile.Name()) })
		_, err = tmpFile.WriteString(content)
		assert.NoError(t, err)
		_ = tmpFile.Close()
		return tmpFile.Name()
	}

	t.Run("mixed protocols in same zone isolated with zone identified", func(t *testing.T) {
		// FG-09 supersedes the original fail-whole-config behavior: a mixed-protocol zone is
		// isolated (excluded from zone-based provisioning), not a startup-aborting error.
		configContent := `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "gid-fc"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "FC"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "gid-iscsi"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1a"
    blockProtocol: "ISCSI"
`
		got, _, _, err := array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, writeConfig(t, configContent), nil)
		require.NoError(t, err, "a mixed-protocol zone must not abort driver startup")
		assert.Equal(t, "", got["gid-fc"].Zone, "offending zone must be isolated from zone-based provisioning")
		assert.Equal(t, "", got["gid-iscsi"].Zone, "offending zone must be isolated from zone-based provisioning")
	})

	t.Run("same protocol in same zone accepted", func(t *testing.T) {
		configContent := `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "gid-fc-1"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "FC"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "gid-fc-2"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1a"
    blockProtocol: "FC"
`
		_, _, _, err := array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, writeConfig(t, configContent), nil)
		assert.NoError(t, err)
	})

	t.Run("mixed protocols across different zones accepted", func(t *testing.T) {
		configContent := `
arrays:
  - endpoint: "https://127.0.0.1/api/rest"
    globalID: "gid-zone-a"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    isDefault: true
    zone: "us-east-1a"
    blockProtocol: "FC"
  - endpoint: "https://127.0.0.2/api/rest"
    globalID: "gid-zone-b"
    username: "admin"
    password: "password"
    skipCertificateValidation: true
    zone: "us-east-1b"
    blockProtocol: "ISCSI"
`
		_, _, _, err := array.GetPowerStoreArrays(&fs.Fs{Util: &gofsutil.FS{}}, writeConfig(t, configContent), nil)
		assert.NoError(t, err)
	})
}

// ER-K8S-BR88942-001 §2.1 — 12 FR-1 Gherkin Scenarios Coverage Map
//
// This test enumerates all 12 ER §2.1 Gherkin scenarios and maps each to the Go test(s) that
// cover it.  It acts as a greppable traceability index: `grep -r "FR1_Scenario"` in this
// package finds all scenario-to-test bindings.
//
// NOTE: This driver does NOT use godog/Cucumber; all BDD scenarios are implemented as standard
// table-driven Go tests using testify, in alignment with the csi-powerstore test convention.
func TestFR1_AllGherkinScenarios_CoverageMap(t *testing.T) {
	// Each row names an ER §2.1 scenario and the Go test function(s) that verify it.
	// The test itself is a no-op — the real assertions are in the referenced functions.
	// Running `go test -v -run TestFR1_AllGherkinScenarios` prints the full traceability map.
	scenarios := []struct {
		id        string
		name      string
		coveredBy string
	}{
		{
			"FR1-S01", "Valid zone configuration accepted at startup (AC-001)",
			"TestGetPowerStoreArrays_ZoneField",
		},
		{
			"FR1-S02", "Multi-system zone pool formed from entries with same zone value (AC-003)",
			"TestGetPowerStoreArrays_ZoneMappingStatusDiagnostics",
		},
		{
			"FR1-S03", "Mixed-protocol zone rejected at startup (Q9)",
			"TestGetPowerStoreArrays_ZoneProtocolHomogeneity/mixed_protocols_in_same_zone_isolated",
		},
		{
			"FR1-S04", "Unzoned entry coexists with zoned entries (Q4)",
			"TestGetPowerStoreArrays_ZoneField (zone absent/empty sub-cases)",
		},
		{
			"FR1-S05", "Hot-reload of zone configuration changes (Q13)",
			"TestUpdateArrays_ValidZoneReload_FR1_Scenario5 + TestZoneAwareReload_ValidReload_AppliesChanges_FR1_Scenario5",
		},
		{
			"FR1-S06", "Orphaned PV warning on system removal from zone (Q13)",
			"TestZoneLifecycle_OrphanedPVWarning_Q13_FR1_Scenario6",
		},
		{
			"FR1-S07", "Duplicate globalID with different zones rejected at startup (NG-2)",
			"TestGetPowerStoreArrays_DuplicateGlobalID",
		},
		{
			"FR1-S08", "Hot-reload with invalid configuration retains previous config (CG-5)",
			"TestUpdateArrays_MalformedConfigRetainsPrevious_FR1_Scenario8 + TestZoneAwareReload_ReloadFailure_RetainsPreviousConfig_CG5 + TestHandleConfigChange_*_MalformedConfig_NoTerminate_CG5",
		},
		{
			"FR1-S09", "Zone validation failure rejects only the invalid zone (FG-09)",
			"TestGetPowerStoreArrays_ZoneLevelIsolation + TestUpdateArrays_PartialReloadFG09_InvalidZoneRetainsLastKnownGood",
		},
		{
			"FR1-S10", "System zone-field-only removal — safe (FG-04)",
			"TestZoneLifecycle_ZoneFieldOnlyRemoval_SystemRemainsActive_FG04_FR1_Scenario10",
		},
		{
			"FR1-S11", "Full array entry removed with PVs present — hard warning emitted (FG-04)",
			"TestZoneLifecycle_FullEntryRemoval_HardWarning_FG04_FR1_Scenario11",
		},
		{
			"FR1-S12", "System moved between zones via zone field change (FG-11)",
			"TestZoneLifecycle_ZoneToZoneMove_WarningEvent_FG11_FR1_Scenario12",
		},
	}

	for _, s := range scenarios {
		t.Logf("[%s] %s — covered by: %s", s.id, s.name, s.coveredBy)
		// Validate the coverage claim is non-empty (trivial, but documents intent).
		assert.NotEmpty(t, s.coveredBy, "scenario %s must have at least one covering test", s.id)
	}
}
