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
	"errors"
	"net/http"
	"testing"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/gopowerstore"
	"github.com/dell/gopowerstore/api"
	psmocks "github.com/dell/gopowerstore/mocks"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/record"
)

// --- Fakes ---------------------------------------------------------------

type fakeImportClient struct {
	getVolumeByNameFn func(ctx context.Context, name string) (gopowerstore.Volume, error)
	getMappingsFn     func(ctx context.Context, volumeID string) ([]gopowerstore.HostVolumeMapping, error)
	cloneVolumeFn     func(ctx context.Context, params *gopowerstore.VolumeClone, volID string) (gopowerstore.CreateResponse, error)
}

func (f *fakeImportClient) ModifyVolume(_ context.Context, _ *gopowerstore.VolumeModify, _ string) (gopowerstore.EmptyResponse, error) {
	return "", nil
}

func (f *fakeImportClient) GetVolumeByName(ctx context.Context, name string) (gopowerstore.Volume, error) {
	return f.getVolumeByNameFn(ctx, name)
}

func (f *fakeImportClient) GetHostVolumeMappingByVolumeID(ctx context.Context, volumeID string) ([]gopowerstore.HostVolumeMapping, error) {
	return f.getMappingsFn(ctx, volumeID)
}

func (f *fakeImportClient) CloneVolume(ctx context.Context, params *gopowerstore.VolumeClone, volID string) (gopowerstore.CreateResponse, error) {
	return f.cloneVolumeFn(ctx, params, volID)
}

// --- IsImportRequest / ImportSourceName / IsImportEnabledStorageClass ---

func TestIsImportRequest(t *testing.T) {
	cases := []struct {
		name   string
		params map[string]string
		want   bool
	}{
		{"present and non-empty", map[string]string{KeyImportVolumeName: "src-1"}, true},
		{"present but empty", map[string]string{KeyImportVolumeName: ""}, false},
		{"present but whitespace", map[string]string{KeyImportVolumeName: "   "}, false},
		{"absent", map[string]string{}, false},
		{"nil map", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, IsImportRequest(c.params))
		})
	}
}

func TestImportSourceName_Trims(t *testing.T) {
	assert.Equal(t, "src-1", ImportSourceName(map[string]string{KeyImportVolumeName: "  src-1  "}))
	assert.Equal(t, "", ImportSourceName(nil))
}

func TestIsImportEnabledStorageClass(t *testing.T) {
	cases := []struct {
		name   string
		params map[string]string
		want   bool
	}{
		{"true lower", map[string]string{KeyImportEnabled: "true"}, true},
		{"True mixed", map[string]string{KeyImportEnabled: "True"}, true},
		{"TRUE upper with spaces", map[string]string{KeyImportEnabled: "  TRUE  "}, true},
		{"false", map[string]string{KeyImportEnabled: "false"}, false},
		{"yes", map[string]string{KeyImportEnabled: "yes"}, false},
		{"empty", map[string]string{KeyImportEnabled: ""}, false},
		{"absent", map[string]string{}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, IsImportEnabledStorageClass(c.params))
		})
	}
}

// --- parseAllowedSources / isSourceAllowed ------------------------------

func TestParseAllowedSources(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{"empty", "", nil},
		{"single", "src-1", []string{"src-1"}},
		{"multi newline", "src-1\nsrc-2\nsrc-3", []string{"src-1", "src-2", "src-3"}},
		{"blank + whitespace lines ignored", "\n  \nsrc-1\n\n   src-2  \n", []string{"src-1", "src-2"}},
		{"only whitespace", "   \n   \n", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseAllowedSources(c.raw)
			if len(c.want) == 0 {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, c.want, got)
		})
	}
}

func TestIsSourceAllowed(t *testing.T) {
	// Empty allowlist = permit any source
	assert.True(t, isSourceAllowed("anything", nil))
	assert.True(t, isSourceAllowed("anything", []string{}))

	// Hit
	assert.True(t, isSourceAllowed("src-2", []string{"src-1", "src-2", "src-3"}))

	// Miss
	assert.False(t, isSourceAllowed("src-x", []string{"src-1", "src-2"}))
}

// --- EvaluateImportGate --------------------------------------------------

func TestEvaluateImportGate_NotEnabled(t *testing.T) {
	rej := EvaluateImportGate(map[string]string{}, "tenant-a", "src-1")
	if assert.NotNil(t, rej) {
		assert.Equal(t, RejectStorageClassNotEnabled, rej.Reason)
		assert.Equal(t, EventReasonVolumeImportRejected, rej.Event)
		assert.Contains(t, rej.Message, "not import-enabled")
		assert.Contains(t, rej.Error(), "not import-enabled")
	}
}

func TestEvaluateImportGate_MissingAllowedNamespaces(t *testing.T) {
	rej := EvaluateImportGate(map[string]string{KeyImportEnabled: "true"}, "tenant-a", "src-1")
	if assert.NotNil(t, rej) {
		assert.Equal(t, RejectAllowedNamespacesMissing, rej.Reason)
		assert.Equal(t, EventReasonVolumeImportRejected, rej.Event)
		assert.Contains(t, rej.Message, "allowedNamespaces")
	}
}

func TestEvaluateImportGate_NamespaceOnAllowlist(t *testing.T) {
	params := map[string]string{
		KeyImportEnabled:           "true",
		KeyImportAllowedNamespaces: "tenant-a, migration",
		KeyImportAllowedSources:    "src-1\nsrc-2\n",
	}
	assert.Nil(t, EvaluateImportGate(params, "tenant-a", "src-2"))
}

func TestEvaluateImportGate_NamespaceNotOnAllowlist(t *testing.T) {
	params := map[string]string{
		KeyImportEnabled:           "true",
		KeyImportAllowedNamespaces: "tenant-a, migration",
		KeyImportAllowedSources:    "src-1\nsrc-2\n",
	}
	rej := EvaluateImportGate(params, "tenant-b", "src-2")
	if assert.NotNil(t, rej) {
		assert.Equal(t, RejectNamespaceNotAllowlisted, rej.Reason)
		assert.Equal(t, EventReasonVolumeImportRejected, rej.Event)
		assert.Contains(t, rej.Message, "not permitted")
	}
}

func TestEvaluateImportGate_SourceNotOnAllowlist(t *testing.T) {
	params := map[string]string{
		KeyImportEnabled:           "true",
		KeyImportAllowedNamespaces: "tenant-a, migration",
		KeyImportAllowedSources:    "src-1\nsrc-2\n",
	}
	rej := EvaluateImportGate(params, "tenant-a", "src-x")
	if assert.NotNil(t, rej) {
		assert.Equal(t, RejectSourceNotAllowlisted, rej.Reason)
		assert.Equal(t, EventReasonVolumeImportRejected, rej.Event)
		assert.Contains(t, rej.Message, "allowlist")
	}
}

// --- EvaluateImportProtocol ---------------------------------------------

func TestEvaluateImportProtocol(t *testing.T) {
	// CreateVolume only ever produces "scsi" (all block StorageClasses,
	// whatever the eventual transport) or "nfs". Only NFS is a runtime reject.
	cases := []struct {
		proto      string
		wantReject bool
	}{
		{"scsi", false},
		{"SCSI", false},
		{"nfs", true},
		{"NFS", true},
	}
	for _, c := range cases {
		t.Run(c.proto, func(t *testing.T) {
			rej := EvaluateImportProtocol(c.proto)
			if !c.wantReject {
				assert.Nil(t, rej)
				return
			}
			if assert.NotNil(t, rej) {
				assert.Equal(t, RejectUnsupportedProtocol, rej.Reason)
				assert.Equal(t, EventReasonVolumeImportRejected, rej.Event)
				assert.Contains(t, rej.Message, "NFS StorageClasses are not supported for import")
			}
		})
	}
}

func TestImportTransportWarning(t *testing.T) {
	cases := []struct {
		bp       identifiers.TransportType
		wantWarn bool
	}{
		{identifiers.NVMETCPTransport, false},
		{identifiers.NVMEFCTransport, true},
		{identifiers.ISCSITransport, false},
		{identifiers.FcTransport, true},
		{identifiers.AutoDetectTransport, false},
		{identifiers.NoneTransport, false},
		{"", false},
	}
	for _, c := range cases {
		t.Run(string(c.bp), func(t *testing.T) {
			got := ImportTransportWarning(c.bp)
			if !c.wantWarn {
				assert.Empty(t, got)
				return
			}
			assert.Contains(t, got, string(c.bp))
			assert.Contains(t, got, "validated on iSCSI and NVMe/TCP only")
		})
	}
}

// --- ValidateImportSource -----------------------------------------------

func TestValidateImportSource_NilClient(t *testing.T) {
	src, err := ValidateImportSource(context.Background(), nil, "src-1", false)
	assert.Nil(t, src)
	assert.ErrorContains(t, err, "PowerStore client is nil")
}

func TestValidateImportSource_EmptyName(t *testing.T) {
	fc := &fakeImportClient{}
	src, err := ValidateImportSource(context.Background(), fc, "   ", false)
	assert.Nil(t, src)
	var rej *ImportRejection
	if assert.ErrorAs(t, err, &rej) {
		assert.Equal(t, EventReasonVolumeImportValidationFailed, rej.Event)
	}
}

func TestValidateImportSource_LookupError(t *testing.T) {
	wantErr := errors.New("array unreachable")
	fc := &fakeImportClient{
		getVolumeByNameFn: func(_ context.Context, _ string) (gopowerstore.Volume, error) {
			return gopowerstore.Volume{}, wantErr
		},
	}
	src, err := ValidateImportSource(context.Background(), fc, "src-1", false)
	assert.Nil(t, src)
	assert.Equal(t, wantErr, err)
}

func TestValidateImportSource_UnsupportedType(t *testing.T) {
	fc := &fakeImportClient{
		getVolumeByNameFn: func(_ context.Context, _ string) (gopowerstore.Volume, error) {
			return gopowerstore.Volume{
				ID:   "vol-1",
				Name: "src-1",
				Type: gopowerstore.VolumeTypeEnumSnapshot,
			}, nil
		},
	}
	src, err := ValidateImportSource(context.Background(), fc, "src-1", false)
	assert.Nil(t, src)
	var rej *ImportRejection
	if assert.ErrorAs(t, err, &rej) {
		assert.Equal(t, RejectUnsupportedVolumeType, rej.Reason)
		assert.Equal(t, EventReasonVolumeImportValidationFailed, rej.Event)
		assert.Contains(t, rej.Message, "unsupported type")
	}
}

func TestValidateImportSource_MappingError(t *testing.T) {
	wantErr := errors.New("mapping query failed")
	fc := &fakeImportClient{
		getVolumeByNameFn: func(_ context.Context, _ string) (gopowerstore.Volume, error) {
			return gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary}, nil
		},
		getMappingsFn: func(_ context.Context, _ string) ([]gopowerstore.HostVolumeMapping, error) {
			return nil, wantErr
		},
	}
	src, err := ValidateImportSource(context.Background(), fc, "src-1", false)
	assert.Nil(t, src)
	assert.Equal(t, wantErr, err)
}

func TestValidateImportSource_SingleHostMappingRejected(t *testing.T) {
	fc := &fakeImportClient{
		getVolumeByNameFn: func(_ context.Context, _ string) (gopowerstore.Volume, error) {
			return gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary}, nil
		},
		getMappingsFn: func(_ context.Context, _ string) ([]gopowerstore.HostVolumeMapping, error) {
			return []gopowerstore.HostVolumeMapping{{ID: "m-1", HostID: "host-esxi-01", VolumeID: "vol-1"}}, nil
		},
	}
	src, err := ValidateImportSource(context.Background(), fc, "src-1", false)
	assert.Nil(t, src)
	var rej *ImportRejection
	if assert.ErrorAs(t, err, &rej) {
		assert.Equal(t, EventReasonVolumeImportValidationFailed, rej.Event)
		assert.Equal(t, RejectSourceMapped, rej.Reason)
		assert.Contains(t, rej.Message, "active host mapping")
		assert.Contains(t, rej.Message, "host-esxi-01")
		assert.Contains(t, rej.Message, KeyImportAllowMappedSource)
	}
}

func TestValidateImportSource_MultipleMappingsRejected(t *testing.T) {
	fc := &fakeImportClient{
		getVolumeByNameFn: func(_ context.Context, _ string) (gopowerstore.Volume, error) {
			return gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary}, nil
		},
		getMappingsFn: func(_ context.Context, _ string) ([]gopowerstore.HostVolumeMapping, error) {
			return []gopowerstore.HostVolumeMapping{
				{ID: "m-1", HostID: "host-esxi-01", VolumeID: "vol-1"},
				{ID: "m-2", HostGroupID: "hg-cluster", VolumeID: "vol-1"},
			}, nil
		},
	}
	src, err := ValidateImportSource(context.Background(), fc, "src-1", false)
	assert.Nil(t, src)
	var rej *ImportRejection
	if assert.ErrorAs(t, err, &rej) {
		assert.Equal(t, RejectSourceMapped, rej.Reason)
		assert.Contains(t, rej.Message, "host:host-esxi-01,hostgroup:hg-cluster")
	}
}

func TestValidateImportSource_MappedAllowedReturnsMappings(t *testing.T) {
	fc := &fakeImportClient{
		getVolumeByNameFn: func(_ context.Context, _ string) (gopowerstore.Volume, error) {
			return gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary}, nil
		},
		getMappingsFn: func(_ context.Context, _ string) ([]gopowerstore.HostVolumeMapping, error) {
			return []gopowerstore.HostVolumeMapping{{ID: "m-1", HostID: "host-esxi-01", VolumeID: "vol-1"}}, nil
		},
	}
	src, err := ValidateImportSource(context.Background(), fc, "src-1", true)
	assert.NoError(t, err)
	if assert.NotNil(t, src) {
		assert.Len(t, src.HostMappings, 1)
	}
}

func TestIsMappedSourceAllowed(t *testing.T) {
	assert.True(t, IsMappedSourceAllowed(map[string]string{KeyImportAllowMappedSource: " True "}))
	assert.False(t, IsMappedSourceAllowed(map[string]string{KeyImportAllowMappedSource: "yes"}))
	assert.False(t, IsMappedSourceAllowed(map[string]string{}))
}

func TestValidateImportSource_Success(t *testing.T) {
	fc := &fakeImportClient{
		getVolumeByNameFn: func(_ context.Context, _ string) (gopowerstore.Volume, error) {
			return gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil
		},
		getMappingsFn: func(_ context.Context, _ string) ([]gopowerstore.HostVolumeMapping, error) {
			return []gopowerstore.HostVolumeMapping{}, nil
		},
	}
	src, err := ValidateImportSource(context.Background(), fc, "src-1", false)
	assert.NoError(t, err)
	if assert.NotNil(t, src) {
		assert.Equal(t, "vol-1", src.Volume.ID)
		assert.Empty(t, src.HostMappings)
	}
}

// --- CloneImportSource --------------------------------------------------

func TestCloneImportSource_InputValidation(t *testing.T) {
	// Nil client / nil source
	_, err := CloneImportSource(context.Background(), nil, nil, "n", nil)
	assert.ErrorContains(t, err, "nil")

	fc := &fakeImportClient{}
	_, err = CloneImportSource(context.Background(), fc, nil, "n", nil)
	assert.ErrorContains(t, err, "nil")

	// Empty name
	src := &ImportSource{Volume: gopowerstore.Volume{ID: "vol-1"}}
	_, err = CloneImportSource(context.Background(), fc, src, "   ", nil)
	assert.ErrorContains(t, err, "clone name is empty")
}

func TestCloneImportSource_InvokesCloneWithCorrectArgs(t *testing.T) {
	var gotID string
	var gotName string
	var gotMeta map[string]string
	fc := &fakeImportClient{
		cloneVolumeFn: func(_ context.Context, params *gopowerstore.VolumeClone, volID string) (gopowerstore.CreateResponse, error) {
			gotID = volID
			if params != nil && params.Name != nil {
				gotName = *params.Name
			}
			gotMeta = map[string]string{
				HeaderPersistentVolumeName:           params.MetaData().Get(HeaderPersistentVolumeName),
				HeaderPersistentVolumeClaimName:      params.MetaData().Get(HeaderPersistentVolumeClaimName),
				HeaderPersistentVolumeClaimNamespace: params.MetaData().Get(HeaderPersistentVolumeClaimNamespace),
			}
			return gopowerstore.CreateResponse{ID: "clone-123"}, nil
		},
	}
	src := &ImportSource{Volume: gopowerstore.Volume{ID: "vol-1"}}
	params := map[string]string{
		CSIPersistentVolumeName:           "pv-abc",
		CSIPersistentVolumeClaimName:      "import-pvc-001",
		CSIPersistentVolumeClaimNamespace: "tenant-a",
	}
	resp, err := CloneImportSource(context.Background(), fc, src, "pvc-abc-import", params)
	assert.NoError(t, err)
	assert.Equal(t, "clone-123", resp.ID)
	assert.Equal(t, "vol-1", gotID)
	assert.Equal(t, "pvc-abc-import", gotName)
	// Like any CSI clone, the imported clone carries the PV/PVC metadata.
	assert.Equal(t, map[string]string{
		HeaderPersistentVolumeName:           "pv-abc",
		HeaderPersistentVolumeClaimName:      "import-pvc-001",
		HeaderPersistentVolumeClaimNamespace: "tenant-a",
	}, gotMeta)
}

func TestCloneImportSource_PropagatesClientError(t *testing.T) {
	wantErr := errors.New("array busy")
	fc := &fakeImportClient{
		cloneVolumeFn: func(_ context.Context, _ *gopowerstore.VolumeClone, _ string) (gopowerstore.CreateResponse, error) {
			return gopowerstore.CreateResponse{}, wantErr
		},
	}
	src := &ImportSource{Volume: gopowerstore.Volume{ID: "vol-1"}}
	_, err := CloneImportSource(context.Background(), fc, src, "pvc-abc-import", nil)
	assert.Equal(t, wantErr, err)
}

// --- EmitImportEvent -----------------------------------------------------

func TestEmitImportEvent_NilRecorderNoOp(_ *testing.T) {
	// Must not panic.
	EmitImportEvent(nil, corev1.EventTypeWarning, EventReasonVolumeImportRejected,
		"msg", "pvc-1", "ns")
}

func TestEmitImportEvent_UsesPVCRefAndDefaultsNamespace(t *testing.T) {
	fake := record.NewFakeRecorder(5)

	EmitImportEvent(fake, corev1.EventTypeWarning, EventReasonVolumeImportRejected,
		"source not on allowlist", "pvc-1", "")

	select {
	case ev := <-fake.Events:
		assert.Contains(t, ev, "Warning")
		assert.Contains(t, ev, EventReasonVolumeImportRejected)
		assert.Contains(t, ev, "source not on allowlist")
	default:
		t.Fatalf("expected an event, got none")
	}
}

func TestEmitImportEvent_NormalEvent(t *testing.T) {
	fake := record.NewFakeRecorder(5)
	EmitImportEvent(fake, corev1.EventTypeNormal, EventReasonVolumeImportStarted,
		"starting import", "pvc-2", "tenant-a")

	select {
	case ev := <-fake.Events:
		assert.Contains(t, ev, "Normal")
		assert.Contains(t, ev, EventReasonVolumeImportStarted)
	default:
		t.Fatalf("expected an event, got none")
	}
}

// --- ImportRejection error wrapping -------------------------------------

func TestImportRejectionIsError(t *testing.T) {
	rej := &ImportRejection{Reason: RejectUnsupportedProtocol, Message: "nope"}
	var target *ImportRejection
	assert.ErrorAs(t, rej, &target)
	assert.Equal(t, "nope", target.Error())
}

// --- handleImportRequest integration ------------------------------------
//
// These tests exercise the Service method with the real gopowerstore
// mockery mock plus a PowerStoreArray carrying it. The goal is to prove
// the end-to-end routing through FR-8, FR-10, FR-2, FR-9, FR-3 behaves
// as the ER requires without touching the standard provisioning path.

func buildArray(client *psmocks.Client) *array.PowerStoreArray {
	return &array.PowerStoreArray{
		Endpoint: "https://10.0.0.1/api/rest",
		GlobalID: "PSGLOBAL-1",
		Client:   client,
		Zone:     "zone-a",
	}
}

func importRequest(name, source, enabled, allowedSources string) *csi.CreateVolumeRequest {
	params := map[string]string{
		KeyCSIPVCName:          "pvc-" + name,
		KeyCSIPVCNamespace:     "tenant-a",
		identifiers.KeyArrayID: "PSGLOBAL-1",
	}
	if enabled != "" {
		params[KeyImportEnabled] = enabled
	}
	if source != "" {
		params[KeyImportVolumeName] = source
	}
	if allowedSources != "" {
		params[KeyImportAllowedSources] = allowedSources
	}
	return &csi.CreateVolumeRequest{Name: name, Parameters: params}
}

func importRequestWithNamespaces(name, source, enabled, allowedNamespaces, allowedSources string) *csi.CreateVolumeRequest {
	req := importRequest(name, source, enabled, allowedSources)
	if allowedNamespaces != "" {
		req.Parameters["import.storage.dell.com/allowedNamespaces"] = allowedNamespaces
	}
	return req
}

func TestHandleImportRequest_NotAnImport(t *testing.T) {
	s := &Service{}
	req := &csi.CreateVolumeRequest{Name: "pvc-std", Parameters: map[string]string{}}
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(nil), "scsi", 8192, 0, nil, nil)
	assert.False(t, handled)
	assert.Nil(t, resp)
	assert.NoError(t, err)
}

func TestHandleImportRequest_ImportEnabledMissingAnnotationFailsClosed(t *testing.T) {
	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(nil), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "has no \"import.storage.dell.com/volumeName\" annotation")
	assert.NotContains(t, err.Error(), "retriever")
}

func TestEvaluateImportRequest(t *testing.T) {
	const repKey = "replication.storage.dell.com/isReplicationEnabled"
	cases := []struct {
		name       string
		mutate     func(r *csi.CreateVolumeRequest)
		wantReason ImportRejectReason
	}{
		{"valid request", func(_ *csi.CreateVolumeRequest) {}, ""},
		{"arrayID missing", func(r *csi.CreateVolumeRequest) { delete(r.Parameters, identifiers.KeyArrayID) }, RejectArrayIDMissing},
		{"arrayID blank", func(r *csi.CreateVolumeRequest) { r.Parameters[identifiers.KeyArrayID] = "  " }, RejectArrayIDMissing},
		{"replication enabled", func(r *csi.CreateVolumeRequest) { r.Parameters[repKey] = "true" }, RejectReplicationEnabled},
		{"replication disabled", func(r *csi.CreateVolumeRequest) { r.Parameters[repKey] = "false" }, ""},
		{"dataSource set", func(r *csi.CreateVolumeRequest) {
			r.VolumeContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{
				Volume: &csi.VolumeContentSource_VolumeSource{VolumeId: "vol-x/PSGLOBAL-1/scsi"},
			}}
		}, RejectContentSourceConflict},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
			c.mutate(req)
			rej := EvaluateImportRequest(req, repKey)
			if c.wantReason == "" {
				assert.Nil(t, rej)
				return
			}
			if assert.NotNil(t, rej) {
				assert.Equal(t, c.wantReason, rej.Reason)
			}
		})
	}
}

// FR-1.2: request shapes the import path cannot honour are rejected after the
// gate and before any PowerStore API call.
func TestHandleImportRequest_RequestConstraintsRejectedBeforeAPICall(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(s *Service, r *csi.CreateVolumeRequest)
		wantEvent string
		wantMsg   string
	}{
		{"StorageClass without arrayID", func(_ *Service, r *csi.CreateVolumeRequest) {
			delete(r.Parameters, identifiers.KeyArrayID)
		}, EventReasonVolumeImportRejected, "must set \"arrayID\""},
		{"replication-enabled StorageClass", func(s *Service, r *csi.CreateVolumeRequest) {
			r.Parameters[s.WithRP(KeyReplicationEnabled)] = "true"
		}, EventReasonVolumeImportRejected, "replication is not supported for volume import"},
		{"PVC also has a dataSource", func(_ *Service, r *csi.CreateVolumeRequest) {
			r.VolumeContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
				Snapshot: &csi.VolumeContentSource_SnapshotSource{SnapshotId: "snap-1/PSGLOBAL-1/scsi"},
			}}
		}, EventReasonVolumeImportValidationFailed, "both an import annotation and a dataSource"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &psmocks.Client{}
			rec := record.NewFakeRecorder(5)
			s := &Service{EventRecorder: rec}
			req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
			c.mutate(s, req)
			resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
			assert.True(t, handled)
			assert.Nil(t, resp)
			assert.Equal(t, codes.FailedPrecondition, status.Code(err))
			assert.ErrorContains(t, err, c.wantMsg)
			assert.Contains(t, <-rec.Events, c.wantEvent)
			m.AssertNotCalled(t, "GetVolumeByName", mock.Anything, mock.Anything)
			m.AssertNotCalled(t, "CloneVolume", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleImportRequest_EmptyAnnotationValueRejected(t *testing.T) {
	m := &psmocks.Client{}
	rec := record.NewFakeRecorder(5)
	s := &Service{EventRecorder: rec}
	req := importRequestWithNamespaces("pvc-abc", "", "true", "tenant-a", "")
	req.Parameters[KeyImportVolumeName] = "   "
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.ErrorContains(t, err, "empty or missing")
	assert.Contains(t, <-rec.Events, EventReasonVolumeImportValidationFailed)
	m.AssertNotCalled(t, "GetVolumeByName", mock.Anything, mock.Anything)
}

func TestHandleImportRequest_ImportEnabledMissingAllowedNamespacesRejected(t *testing.T) {
	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(nil), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "allowedNamespaces")
}

func TestHandleImportRequest_ImportEnabledNamespaceNotAllowedRejected(t *testing.T) {
	m := &psmocks.Client{}

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "other-ns", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "not permitted")
	m.AssertNotCalled(t, "GetVolumeByName", mock.Anything, mock.Anything)
	m.AssertNotCalled(t, "GetHostVolumeMappingByVolumeID", mock.Anything, mock.Anything)
	m.AssertNotCalled(t, "CloneVolume", mock.Anything, mock.Anything, mock.Anything)
}

func TestHandleImportRequest_GateRejectsNotEnabled(t *testing.T) {
	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(nil), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.ErrorContains(t, err, "not import-enabled")
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestHandleImportRequest_GateRejectsAllowlistMiss(t *testing.T) {
	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-x", "true", "tenant-a", "src-1\nsrc-2\n")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(nil), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.ErrorContains(t, err, "allowlist")
}

func TestHandleImportRequest_ProtocolRejectedNFS(t *testing.T) {
	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(nil), "nfs", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.ErrorContains(t, err, "NFS StorageClasses are not supported")
}

func TestHandleImportRequest_SourceNotFoundReturnsNotFound(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()

	rec := record.NewFakeRecorder(5)
	s := &Service{EventRecorder: rec}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.NotFound, status.Code(err))
	startEvent := <-rec.Events
	assert.Contains(t, startEvent, "VolumeImportStarted")
	event := <-rec.Events
	assert.Contains(t, event, "source volume")
	assert.Contains(t, event, "src-1")
	assert.Contains(t, event, "array \"PSGLOBAL-1\"")
	assert.Contains(t, event, "Verify the annotation value is correct")
	m.AssertExpectations(t)
}

func TestHandleImportRequest_SourceStillMappedRejected(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary}, nil).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{{ID: "m-1", HostID: "host-01", VolumeID: "vol-1"}}, nil).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.ErrorContains(t, err, "active host mapping")
	m.AssertExpectations(t)
}

func TestHandleImportRequest_CloneSuccess(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
	m.On("CloneVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeClone"), "vol-1").
		Return(gopowerstore.CreateResponse{ID: "clone-abc"}, nil).Once()
	// The service tag lookup must use the bare clone ID, not the volume handle.
	m.On("GetVolume", mock.Anything, "clone-abc").
		Return(gopowerstore.Volume{ID: "clone-abc", ApplianceID: "appliance-1"}, nil).Once()
	m.On("GetAppliance", mock.Anything, "appliance-1").
		Return(gopowerstore.ApplianceInstance{ServiceTag: "SVCTAG1"}, nil).Once()

	topology := []*csi.Topology{{Segments: map[string]string{"topology.kubernetes.io/zone": "zone-a"}}}
	zoneSel := &SelectionResult{Zone: "zone-a"}
	s := &Service{EventRecorder: record.NewFakeRecorder(5), zoneTopologyKey: "topology.kubernetes.io/zone"}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, topology, zoneSel)
	assert.True(t, handled)
	assert.NoError(t, err)
	if assert.NotNil(t, resp) && assert.NotNil(t, resp.Volume) {
		assert.Equal(t, "clone-abc/PSGLOBAL-1/scsi", resp.Volume.VolumeId)
		assert.Equal(t, int64(8192), resp.Volume.CapacityBytes)
		assert.Equal(t, topology, resp.Volume.AccessibleTopology)
		assert.Equal(t, "pvc-abc", resp.Volume.VolumeContext[identifiers.KeyArrayVolumeName])
		assert.Equal(t, "PSGLOBAL-1", resp.Volume.VolumeContext[identifiers.KeyArrayID])
		assert.Equal(t, "scsi", resp.Volume.VolumeContext[identifiers.KeyProtocol])
		assert.Equal(t, "SVCTAG1", resp.Volume.VolumeContext[identifiers.KeyServiceTag])
		assert.Equal(t, "src-1", resp.Volume.VolumeContext[KeyImportVolumeName])
		assert.Equal(t, "zone-a", resp.Volume.VolumeContext[identifiers.KeyZone])
		assert.Equal(t, "PSGLOBAL-1", resp.Volume.VolumeContext[identifiers.KeyZoneSystemGlobalID])
	}
	m.AssertExpectations(t)
}

func TestCreateVolume_ImportPathCarriesTopologyAndContext(t *testing.T) {
	m := &psmocks.Client{}
	arr := buildArray(m)
	// Non-zoned cluster: the topology from the request is passed through as is.
	arr.Zone = ""
	svc, _ := zlcTestService(t, map[string]*array.PowerStoreArray{arr.GetGlobalID(): arr})

	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
	m.On("CloneVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeClone"), "vol-1").
		Return(gopowerstore.CreateResponse{ID: "clone-abc"}, nil).Once()
	m.On("GetVolume", mock.Anything, "clone-abc").
		Return(gopowerstore.Volume{ID: "clone-abc"}, nil).Once()

	req := getTypicalCreateVolumeRequest("pvc-abc", 8192)
	req.Parameters = importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "").Parameters
	req.Parameters[identifiers.KeyArrayID] = arr.GetGlobalID()
	req.AccessibilityRequirements = &csi.TopologyRequirement{
		Preferred: []*csi.Topology{{Segments: map[string]string{"test-topology": "zone-a"}}},
	}

	resp, err := svc.CreateVolume(context.Background(), req)
	assert.NoError(t, err)
	if assert.NotNil(t, resp) && assert.NotNil(t, resp.Volume) {
		assert.Equal(t, "clone-abc/PSGLOBAL-1/scsi", resp.Volume.VolumeId)
		assert.Equal(t, req.AccessibilityRequirements.Preferred, resp.Volume.AccessibleTopology)
		assert.Equal(t, arr.GetGlobalID(), resp.Volume.VolumeContext[identifiers.KeyArrayID])
		assert.Equal(t, "scsi", resp.Volume.VolumeContext[identifiers.KeyProtocol])
		assert.Equal(t, "src-1", resp.Volume.VolumeContext[KeyImportVolumeName])
	}
	m.AssertExpectations(t)
}

func TestHandleImportRequest_IdempotentExistingCloneByName(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
	// Idempotency hit — a clone of this source already exists under the request name.
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{ID: "clone-already", Name: "pvc-abc", Type: gopowerstore.VolumeTypeEnumClone, Size: 8192,
			ProtectionData: gopowerstore.ProtectionData{SourceID: "vol-1"}}, nil).Once()
	m.On("GetVolume", mock.Anything, "clone-already").
		Return(gopowerstore.Volume{ID: "clone-already"}, nil).Once()
	topology := []*csi.Topology{{Segments: map[string]string{"topology.kubernetes.io/zone": "zone-a"}}}
	zoneSel := &SelectionResult{Zone: "zone-a"}

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, topology, zoneSel)
	assert.True(t, handled)
	assert.NoError(t, err)
	assert.Equal(t, "clone-already/PSGLOBAL-1/scsi", resp.Volume.VolumeId)
	assert.Equal(t, topology, resp.Volume.AccessibleTopology)
	assert.Equal(t, "pvc-abc", resp.Volume.VolumeContext[identifiers.KeyArrayVolumeName])
	assert.Equal(t, "src-1", resp.Volume.VolumeContext[KeyImportVolumeName])
	// The existing clone is returned before the source is re-validated, so a
	// source mapped after the clone was created cannot fail the retry.
	m.AssertNotCalled(t, "GetHostVolumeMappingByVolumeID", mock.Anything, mock.Anything)
	m.AssertNotCalled(t, "CloneVolume", mock.Anything, mock.Anything, mock.Anything)
	m.AssertExpectations(t)
}

// A retry after the clone was created succeeds even when the source volume
// has since been deleted or renamed (FR-3.2, BR Req 5).
func TestHandleImportRequest_IdempotentRetryAfterSourceDeleted(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{ID: "clone-already", Name: "pvc-abc", Type: gopowerstore.VolumeTypeEnumClone, Size: 8192,
			ProtectionData: gopowerstore.ProtectionData{SourceID: "vol-1", ParentID: "vol-1"}}, nil).Once()
	m.On("GetVolume", mock.Anything, "clone-already").
		Return(gopowerstore.Volume{ID: "clone-already"}, nil).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.NoError(t, err)
	assert.Equal(t, "clone-already/PSGLOBAL-1/scsi", resp.Volume.VolumeId)
	m.AssertNotCalled(t, "CloneVolume", mock.Anything, mock.Anything, mock.Anything)
	m.AssertExpectations(t)
}

func TestHandleImportRequest_CloneNameInUseFallsBackToExisting(t *testing.T) {
	m := &psmocks.Client{}
	// Source lookup OK.
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
	// Upfront idempotency lookup: not found.
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
	// A concurrent request created the clone first.
	m.On("CloneVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeClone"), "vol-1").
		Return(gopowerstore.CreateResponse{}, gopowerstore.APIError{ErrorMsg: &api.ErrorMsg{StatusCode: http.StatusUnprocessableEntity}}).Once()
	// Fallback lookup finds the existing clone.
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{ID: "clone-existing", Name: "pvc-abc", Type: gopowerstore.VolumeTypeEnumClone, Size: 8192,
			ApplianceID: "appliance-1", ProtectionData: gopowerstore.ProtectionData{SourceID: "vol-1", ParentID: "vol-1"}}, nil).Once()
	m.On("GetVolume", mock.Anything, "clone-existing").
		Return(gopowerstore.Volume{ID: "clone-existing", ApplianceID: "appliance-1"}, nil).Once()
	m.On("GetAppliance", mock.Anything, "appliance-1").
		Return(gopowerstore.ApplianceInstance{ServiceTag: "zone-a"}, nil).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.NoError(t, err)
	assert.Equal(t, "clone-existing/PSGLOBAL-1/scsi", resp.Volume.VolumeId)
	m.AssertExpectations(t)
}

func TestHandleImportRequest_CloneGenericErrorReturnsInternal(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary}, nil).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
	m.On("CloneVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeClone"), "vol-1").
		Return(gopowerstore.CreateResponse{}, errors.New("array busy")).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.ErrorContains(t, err, "clone of \"src-1\" failed")
	m.AssertExpectations(t)
}

func TestHandleImportRequest_MappingAPIErrorPropagates(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary}, nil).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{}, errors.New("array unreachable")).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.Internal, status.Code(err))
	m.AssertExpectations(t)
}

// FC and NVMe/FC are supported but not validated for import: an array
// configured for either must still import successfully, with a non-blocking
// warning in the VolumeImportStarted event. No block transport is rejected.
func TestHandleImportRequest_NonValidatedBlockTransportWarnsButProceeds(t *testing.T) {
	for _, bp := range []identifiers.TransportType{identifiers.FcTransport, identifiers.NVMEFCTransport} {
		t.Run(string(bp), func(t *testing.T) {
			m := &psmocks.Client{}
			m.On("GetVolumeByName", mock.Anything, "pvc-abc").
				Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
			m.On("GetVolumeByName", mock.Anything, "src-1").
				Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
			m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
				Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
			m.On("CloneVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeClone"), "vol-1").
				Return(gopowerstore.CreateResponse{ID: "clone-nvme"}, nil).Once()
			m.On("GetVolume", mock.Anything, "clone-nvme").
				Return(gopowerstore.Volume{ID: "clone-nvme"}, nil).Once()

			arr := buildArray(m)
			arr.BlockProtocol = bp
			rec := record.NewFakeRecorder(10)
			s := &Service{EventRecorder: rec}

			resp, handled, err := s.handleImportRequest(context.Background(),
				importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", ""), arr, "scsi", 8192, 0, nil, nil)
			assert.True(t, handled)
			assert.NoError(t, err)
			assert.Equal(t, "clone-nvme/PSGLOBAL-1/scsi", resp.Volume.VolumeId)

			started := <-rec.Events
			assert.Contains(t, started, EventReasonVolumeImportStarted)
			assert.Contains(t, started, "validated on iSCSI and NVMe/TCP only")
			m.AssertExpectations(t)
		})
	}
}

// iSCSI and NVMe/TCP are the validated transports; AUTO and NONE carry no
// explicit transport. None of them adds a transport warning.
func TestHandleImportRequest_ValidatedTransportNoWarning(t *testing.T) {
	for _, bp := range []identifiers.TransportType{identifiers.ISCSITransport, identifiers.NVMETCPTransport, identifiers.AutoDetectTransport, identifiers.NoneTransport} {
		t.Run(string(bp), func(t *testing.T) {
			m := &psmocks.Client{}
			m.On("GetVolumeByName", mock.Anything, "pvc-abc").
				Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
			m.On("GetVolumeByName", mock.Anything, "src-1").
				Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
			m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
				Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
			m.On("CloneVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeClone"), "vol-1").
				Return(gopowerstore.CreateResponse{ID: "clone-iscsi"}, nil).Once()
			m.On("GetVolume", mock.Anything, "clone-iscsi").
				Return(gopowerstore.Volume{ID: "clone-iscsi"}, nil).Once()

			arr := buildArray(m)
			arr.BlockProtocol = bp
			rec := record.NewFakeRecorder(10)
			s := &Service{EventRecorder: rec}

			_, handled, err := s.handleImportRequest(context.Background(),
				importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", ""), arr, "scsi", 8192, 0, nil, nil)
			assert.True(t, handled)
			assert.NoError(t, err)

			started := <-rec.Events
			assert.Contains(t, started, EventReasonVolumeImportStarted)
			assert.NotContains(t, started, "validated on iSCSI and NVMe/TCP only")
			m.AssertExpectations(t)
		})
	}
}

// A volume that already uses the clone name but was cloned from a different
// source must never be returned as the import result.
func TestHandleImportRequest_CloneNameConflictRejected(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{ID: "other", Name: "pvc-abc", Size: 8192,
			ProtectionData: gopowerstore.ProtectionData{SourceID: "vol-other", ParentID: "vol-other"}}, nil).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.ErrorContains(t, err, "not a clone of the requested source")
	m.AssertNotCalled(t, "CloneVolume", mock.Anything, mock.Anything, mock.Anything)
	m.AssertExpectations(t)
}

// An ordinary volume (no clone provenance in protection_data) that happens to
// use the clone name must be rejected, not returned as the import result.
func TestHandleImportRequest_CloneNameUsedByOrdinaryVolumeRejected(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{ID: "plain", Name: "pvc-abc", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.ErrorContains(t, err, "not a clone of the requested source")
	m.AssertNotCalled(t, "CloneVolume", mock.Anything, mock.Anything, mock.Anything)
	m.AssertExpectations(t)
}

// With the source gone, an ordinary volume holding the clone name is still
// rejected rather than returned as the import result.
func TestHandleImportRequest_SourceGoneOrdinaryVolumeRejected(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{ID: "plain", Name: "pvc-abc", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.ErrorContains(t, err, "not an import clone")
	m.AssertNotCalled(t, "CloneVolume", mock.Anything, mock.Anything, mock.Anything)
	m.AssertExpectations(t)
}

// A transient array error on the source lookup fails the request (so the
// provisioner retries) instead of being treated as "source not found".
func TestHandleImportRequest_SourceLookupArrayErrorReturnsInternal(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{}, errors.New("connection reset")).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.ErrorContains(t, err, "connection reset")
	m.AssertNotCalled(t, "CloneVolume", mock.Anything, mock.Anything, mock.Anything)
	m.AssertExpectations(t)
}

// The request is larger than the source: the clone is expanded and the
// expanded size is reported.
func TestHandleImportRequest_ExpandsCloneToRequestedSize(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("CloneVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeClone"), "vol-1").
		Return(gopowerstore.CreateResponse{ID: "clone-abc"}, nil).Once()
	m.On("ModifyVolume", mock.Anything, &gopowerstore.VolumeModify{Size: 16384}, "clone-abc").
		Return(gopowerstore.EmptyResponse(""), nil).Once()
	m.On("GetVolume", mock.Anything, "clone-abc").
		Return(gopowerstore.Volume{ID: "clone-abc"}, nil).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 16384, 0, nil, nil)
	assert.True(t, handled)
	assert.NoError(t, err)
	assert.Equal(t, int64(16384), resp.Volume.CapacityBytes)
	m.AssertExpectations(t)
}

// The request is smaller than the source: no expand, the real (source)
// size is reported because a clone cannot shrink.
func TestHandleImportRequest_ReportsSourceSizeWhenLarger(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 32768}, nil).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("CloneVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeClone"), "vol-1").
		Return(gopowerstore.CreateResponse{ID: "clone-abc"}, nil).Once()
	m.On("GetVolume", mock.Anything, "clone-abc").
		Return(gopowerstore.Volume{ID: "clone-abc"}, nil).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.NoError(t, err)
	assert.Equal(t, int64(32768), resp.Volume.CapacityBytes)
	m.AssertExpectations(t)
}

func TestHandleImportRequest_SourceTooLargeForLimitBytesReturnsOutOfRange(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 16384}, nil).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	req.CapacityRange = &csi.CapacityRange{LimitBytes: 8192}
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 16384, 8192, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.OutOfRange, status.Code(err))
	assert.ErrorContains(t, err, "exceeds the requested limit")
	m.AssertNotCalled(t, "CloneVolume", mock.Anything, mock.Anything, mock.Anything)
	m.AssertExpectations(t)
}

func TestHandleImportRequest_ExpandFailureReturnsInternal(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{}, nil).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("CloneVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeClone"), "vol-1").
		Return(gopowerstore.CreateResponse{ID: "clone-abc"}, nil).Once()
	m.On("ModifyVolume", mock.Anything, mock.Anything, "clone-abc").
		Return(gopowerstore.EmptyResponse(""), errors.New("array busy")).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 16384, 0, nil, nil)
	assert.True(t, handled)
	assert.Nil(t, resp)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.ErrorContains(t, err, "could not expand clone")
	m.AssertExpectations(t)
}

// A retry after a failed expand finds the clone by name and expands it, so
// the reported capacity matches the volume.
func TestHandleImportRequest_IdempotentRetryExpandsUndersizedClone(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{ID: "clone-abc", Name: "pvc-abc", Type: gopowerstore.VolumeTypeEnumClone, Size: 8192,
			ProtectionData: gopowerstore.ProtectionData{SourceID: "vol-1"}}, nil).Once()
	m.On("ModifyVolume", mock.Anything, &gopowerstore.VolumeModify{Size: 16384}, "clone-abc").
		Return(gopowerstore.EmptyResponse(""), nil).Once()
	m.On("GetVolume", mock.Anything, "clone-abc").
		Return(gopowerstore.Volume{ID: "clone-abc"}, nil).Once()

	s := &Service{EventRecorder: record.NewFakeRecorder(5)}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 16384, 0, nil, nil)
	assert.True(t, handled)
	assert.NoError(t, err)
	assert.Equal(t, int64(16384), resp.Volume.CapacityBytes)
	m.AssertNotCalled(t, "CloneVolume", mock.Anything, mock.Anything, mock.Anything)
	m.AssertExpectations(t)
}

// FR-9 opt-in: a still-mapped source is cloned with a Warning event when the
// StorageClass sets allowMappedSource.
func TestHandleImportRequest_MappedSourceAllowedWarnsAndClones(t *testing.T) {
	m := &psmocks.Client{}
	m.On("GetVolumeByName", mock.Anything, "src-1").
		Return(gopowerstore.Volume{ID: "vol-1", Name: "src-1", Type: gopowerstore.VolumeTypeEnumPrimary, Size: 8192}, nil).Once()
	m.On("GetHostVolumeMappingByVolumeID", mock.Anything, "vol-1").
		Return([]gopowerstore.HostVolumeMapping{{ID: "m-1", HostID: "host-01", VolumeID: "vol-1"}}, nil).Once()
	m.On("GetVolumeByName", mock.Anything, "pvc-abc").
		Return(gopowerstore.Volume{}, gopowerstore.NewNotFoundError()).Once()
	m.On("CloneVolume", mock.Anything, mock.AnythingOfType("*gopowerstore.VolumeClone"), "vol-1").
		Return(gopowerstore.CreateResponse{ID: "clone-abc"}, nil).Once()
	m.On("GetVolume", mock.Anything, "clone-abc").
		Return(gopowerstore.Volume{ID: "clone-abc"}, nil).Once()

	rec := record.NewFakeRecorder(10)
	s := &Service{EventRecorder: rec}
	req := importRequestWithNamespaces("pvc-abc", "src-1", "true", "tenant-a", "")
	req.Parameters[KeyImportAllowMappedSource] = "true"
	resp, handled, err := s.handleImportRequest(context.Background(), req, buildArray(m), "scsi", 8192, 0, nil, nil)
	assert.True(t, handled)
	assert.NoError(t, err)
	assert.Equal(t, "clone-abc/PSGLOBAL-1/scsi", resp.Volume.VolumeId)

	<-rec.Events // VolumeImportStarted
	mapped := <-rec.Events
	assert.Contains(t, mapped, EventReasonVolumeImportSourceMapped)
	assert.Contains(t, mapped, "host:host-01")
	succeeded := <-rec.Events
	assert.Contains(t, succeeded, EventReasonVolumeImportSucceeded)
	assert.Contains(t, succeeded, "source volume and its host mappings are unchanged")
	assert.Contains(t, succeeded, "to roll back, power the source VM back on and delete this PVC")
	m.AssertExpectations(t)
}
