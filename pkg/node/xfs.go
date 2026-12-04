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

package node

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/dell/csi-powerstore/v2/pkg/controller"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	log "github.com/dell/csmlog"
	"github.com/dell/gofsutil"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/record"
)

func xfsFormatOption(version string) []string {
	if version == "" {
		return nil
	}
	return []string{gofsutil.XFSFormatVersionPrefix + version}
}

func mapPowerStoreXFSFormatError(err error, volumeID, filesystem string) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, gofsutil.ErrXFSv4Unsupported):
		return status.Errorf(
			codes.FailedPrecondition,
			"XFS V4 unsupported for volume %s: this node is V5-only; remove %s:v4 or migrate the volume",
			volumeID,
			identifiers.KeyXFSFormatVersion,
		)
	case errors.Is(err, gofsutil.ErrXFSCapabilityUnknown):
		return status.Errorf(
			codes.FailedPrecondition,
			"XFS V4 support could not be determined for volume %s: %v; no V4 volume was created; remove %s:v4 or fix node capability detection",
			volumeID,
			err,
			identifiers.KeyXFSFormatVersion,
		)
	case errors.Is(err, gofsutil.ErrXFSv4FormatOptionRejected):
		return status.Errorf(
			codes.InvalidArgument,
			"XFS V4 format options rejected for volume %s: use %s:v4 instead: %v",
			volumeID,
			identifiers.KeyXFSFormatVersion,
			err,
		)
	default:
		if strings.EqualFold(filesystem, "xfs") {
			return status.Errorf(codes.Internal, "XFS format failed for volume %s: %v", volumeID, err)
		}
		return status.Errorf(codes.Internal, "format failed for volume %s: %v", volumeID, err)
	}
}

func validatePowerStoreExistingXFS(
	ctx context.Context,
	util fs.UtilInterface,
	eventRecorder record.EventRecorder,
	volumeContext map[string]string,
	devicePath, filesystem, volumeID string,
) error {
	if !strings.EqualFold(filesystem, "xfs") {
		return nil
	}

	version, err := util.GetXFSFormatVersion(ctx, devicePath)
	if err != nil {
		return status.Errorf(codes.Internal, "could not determine XFS format for volume %s: %v", volumeID, err)
	}
	if version != gofsutil.XFSFormatVersionV4 {
		return nil
	}

	capability, err := util.DetectNodeXFSCapability(ctx)
	if err == nil && capability != nil && capability.SupportsV4 {
		return nil
	}
	if err == nil {
		err = gofsutil.ErrXFSv4Unsupported
	}

	var message string
	if errors.Is(err, gofsutil.ErrXFSCapabilityUnknown) {
		message = fmt.Sprintf(
			"XFS V4 support could not be determined for volume %s: %v; no fsck or mount was attempted; schedule the volume on a V4-capable node or migrate it to V5, or fix node capability detection",
			volumeID,
			err,
		)
	} else {
		message = fmt.Sprintf(
			"XFS V4 unsupported: volume %s uses V4, this node cannot safely mount it; schedule the volume on a V4-capable node or migrate it to V5",
			volumeID,
		)
	}
	emitPowerStoreXFSWarning(ctx, eventRecorder, volumeContext, "XFSv4Unsupported", message)
	return status.Error(codes.FailedPrecondition, message)
}

func emitPowerStoreXFSWarning(
	ctx context.Context,
	eventRecorder record.EventRecorder,
	volumeContext map[string]string,
	reason, message string,
) {
	log.WithContext(ctx).Warn(message)
	if eventRecorder == nil || volumeContext == nil {
		return
	}
	pvcName := volumeContext[controller.KeyCSIPVCName]
	pvcNamespace := volumeContext[controller.KeyCSIPVCNamespace]
	if pvcName == "" {
		log.WithContext(ctx).Info("PVC reference unavailable; retaining XFS warning in the driver log")
		return
	}
	if pvcNamespace == "" {
		pvcNamespace = "default"
	}
	eventRecorder.Event(
		&corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "PersistentVolumeClaim",
			Name:       pvcName,
			Namespace:  pvcNamespace,
		},
		corev1.EventTypeWarning,
		reason,
		message,
	)
}

func xfsContextFromFSCheck(fsck *FsCheckRunner) map[string]string {
	if fsck == nil {
		return nil
	}
	return map[string]string{
		controller.KeyCSIPVName:       fsck.pvName,
		controller.KeyCSIPVCName:      fsck.pvcName,
		controller.KeyCSIPVCNamespace: fsck.pvcNamespace,
	}
}

func xfsMetadataFromFSCheck(fsck *FsCheckRunner) (record.EventRecorder, string) {
	if fsck == nil {
		return nil, ""
	}
	return fsck.eventRecorder, fsck.fullVolumeID
}

func mapAndEmitPowerStoreXFSFormatError(
	ctx context.Context,
	eventRecorder record.EventRecorder,
	volumeContext map[string]string,
	volumeID string,
	filesystem string,
	err error,
) error {
	mapped := mapPowerStoreXFSFormatError(err, volumeID, filesystem)
	if errors.Is(err, gofsutil.ErrXFSv4Unsupported) ||
		errors.Is(err, gofsutil.ErrXFSCapabilityUnknown) {
		emitPowerStoreXFSWarning(
			ctx,
			eventRecorder,
			volumeContext,
			"XFSv4Unsupported",
			status.Convert(mapped).Message(),
		)
	}
	return mapped
}
