/* Copyright © 2026 Dell Inc. or its subsidiaries. All Rights Reserved.

 * Dell Technologies, Dell and other trademarks are trademarks of Dell Inc.
 * or its subsidiaries. Other trademarks may be trademarks of their respective
 * owners.
 *
 */

package groupcontroller

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	fsutil "github.com/dell/csi-powerstore/v2/pkg/identifiers/fs"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers/k8sutils"
	csictx "github.com/dell/gocsi/context"
	"github.com/dell/gofsutil"
	csi "github.com/container-storage-interface/spec/lib/go/csi"
	ginkgo "github.com/onsi/ginkgo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	gomega "github.com/onsi/gomega"

	"github.com/onsi/ginkgo/reporters"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/record"
)

type testEnv struct {
	groupClient *Service
}

var env *testEnv

func getTestEnv() *testEnv {
	return &testEnv{
		groupClient: &Service{},
	}
}

func TestCSIGroupControllerService(t *testing.T) {
	defaultK8sConfigFunc := k8sutils.InClusterConfigFunc
	defaultK8sClientsetFunc := k8sutils.NewForConfigFunc

	k8sutils.InClusterConfigFunc = func() (*rest.Config, error) {
		return &rest.Config{}, nil
	}
	k8sutils.NewForConfigFunc = func(_ *rest.Config) (kubernetes.Interface, error) {
		return fake.NewClientset(), nil
	}

	defer func() {
		k8sutils.InClusterConfigFunc = defaultK8sConfigFunc
		k8sutils.NewForConfigFunc = defaultK8sClientsetFunc
	}()

	gomega.RegisterFailHandler(ginkgo.Fail)
	junitReporter := reporters.NewJUnitReporter("grp-ctrl-svc.xml")
	ginkgo.RunSpecsWithDefaultAndCustomReporters(t, "CSIGroupControllerService testing suite", []ginkgo.Reporter{junitReporter})
}

func setVariables() {
	env = getTestEnv()
	if err := csictx.Setenv(context.Background(), identifiers.EnvIsHealthMonitorEnabled, "true"); err != nil {
		panic(fmt.Sprintf("Failed to set %s: %v", identifiers.EnvIsHealthMonitorEnabled, err))
	}
	if err := csictx.Setenv(context.Background(), identifiers.EnvAllowAutoRoundOffFilesystemSize, "true"); err != nil {
		panic(fmt.Sprintf("Failed to set %s: %v", identifiers.EnvAllowAutoRoundOffFilesystemSize, err))
	}
	_ = env.groupClient.Init()
}

var _ = ginkgo.Describe("CSI GroupController service", func() {
	ginkgo.BeforeEach(func() {
		setVariables()
	})

	ginkgo.It("advertises CREATE_DELETE_GET_VOLUME_GROUP_SNAPSHOT capability", func() {
		resp, err := env.groupClient.GroupControllerGetCapabilities(context.Background(), &csi.GroupControllerGetCapabilitiesRequest{})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(resp.GetCapabilities()).To(gomega.HaveLen(1))
		got := resp.GetCapabilities()[0].GetRpc().GetType()
		gomega.Expect(got).To(gomega.Equal(csi.GroupControllerServiceCapability_RPC_CREATE_DELETE_GET_VOLUME_GROUP_SNAPSHOT))
	})

	ginkgo.It("returns error for CreateVolumeGroupSnapshot with empty name", func() {
		req := &csi.CreateVolumeGroupSnapshotRequest{
			Name: "",
		}
		_, err := env.groupClient.CreateVolumeGroupSnapshot(context.Background(), req)
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("name cannot be empty"))
	})

	ginkgo.It("returns error for CreateVolumeGroupSnapshot when no arrays configured", func() {
		req := &csi.CreateVolumeGroupSnapshotRequest{
			Name:            "test-snapshot",
			SourceVolumeIds: []string{"vol1/array1/scsi"},
		}
		_, err := env.groupClient.CreateVolumeGroupSnapshot(context.Background(), req)
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("no arrays available for validation"))
	})

	ginkgo.It("uses fallback array when no default array is set", func() {
		// This test covers the fallback logic where there are arrays but no default is set
		// Set up arrays without setting a default array
		testArrays := map[string]*array.PowerStoreArray{
			"array1": {
				GlobalID: "array1",
			},
		}
		env.groupClient.SetArrays(testArrays)
		// Don't set default array - this should trigger fallback logic

		req := &csi.CreateVolumeGroupSnapshotRequest{
			Name:            "test-snapshot",
			SourceVolumeIds: []string{"vol1/array1/scsi"},
		}

		// The test should reach the fallback logic and then fail at volume validation
		// since the volume ID parsing will fail with the fallback array
		_, err := env.groupClient.CreateVolumeGroupSnapshot(context.Background(), req)
		gomega.Expect(err).To(gomega.HaveOccurred())
		// Should fail at volume validation stage, not at array availability stage
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("array array1 not found"))
	})

	ginkgo.It("returns error for GetVolumeGroupSnapshot with empty ID", func() {
		req := &csi.GetVolumeGroupSnapshotRequest{
			GroupSnapshotId: "",
		}
		_, err := env.groupClient.GetVolumeGroupSnapshot(context.Background(), req)
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("group snapshot ID cannot be empty"))
	})

	ginkgo.It("returns error for DeleteVolumeGroupSnapshot with empty ID", func() {
		req := &csi.DeleteVolumeGroupSnapshotRequest{
			GroupSnapshotId: "",
		}
		_, err := env.groupClient.DeleteVolumeGroupSnapshot(context.Background(), req)
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("group snapshot ID cannot be empty"))
	})
})

// TestZoneAwareReload_GroupController_EmitsWarningEventOnFailure_FR1_B verifies that
// ZoneAwareReload emits a CG-5 Warning Kubernetes event when the config reload fails
// (FR-1-B). The test injects a fake event recorder directly into the Service struct
// (same package access) so no real Kubernetes API call is needed.
func TestZoneAwareReload_GroupController_EmitsWarningEventOnFailure_FR1_B(t *testing.T) {
	t.Setenv(identifiers.EnvPodName, "csi-powerstore-groupcontroller-0")
	t.Setenv(identifiers.EnvDriverNamespace, "powerstore")

	fakeRecorder := record.NewFakeRecorder(10)
	svc := &Service{
		eventRecorder: fakeRecorder,
	}

	// Supply a nonexistent config path so UpdateArrays returns a file-read error,
	// triggering the CG-5 Warning event path in ZoneAwareReload.
	realFS := &fsutil.Fs{Util: &gofsutil.FS{}}
	err := svc.ZoneAwareReload("/nonexistent-groupctrl-config.yaml", realFS)
	require.Error(t, err, "ZoneAwareReload must propagate the reload error to the caller")

	// Drain the event channel without blocking.
	var emitted []string
	for {
		select {
		case e := <-fakeRecorder.Events:
			emitted = append(emitted, e)
		default:
			goto done
		}
	}
done:
	require.NotEmpty(t, emitted, "ZoneAwareReload must emit at least one Warning event on failure (FR-1-B / CG-5)")
	assert.Contains(t, emitted[0], "Warning", "event type must be Warning")
	assert.Contains(t, emitted[0], "PowerStoreConfigReloadFailed", "event reason must be PowerStoreConfigReloadFailed")
	assert.Contains(t, emitted[0], "GroupController array config reload failed", "event message must identify the service")
}

// TestZoneAwareReload_GroupController_NoEventWhenPodNameMissing_FR1_B verifies that
// ZoneAwareReload silently skips event emission when POD_NAME is not set (no pod
// identity available to anchor a namespaced Kubernetes Event).
func TestZoneAwareReload_GroupController_NoEventWhenPodNameMissing_FR1_B(t *testing.T) {
	_ = os.Unsetenv(identifiers.EnvPodName)
	t.Setenv(identifiers.EnvDriverNamespace, "powerstore")

	fakeRecorder := record.NewFakeRecorder(10)
	svc := &Service{
		eventRecorder: fakeRecorder,
	}

	realFS := &fsutil.Fs{Util: &gofsutil.FS{}}
	err := svc.ZoneAwareReload("/nonexistent-groupctrl-config.yaml", realFS)
	require.Error(t, err, "ZoneAwareReload must propagate the reload error")

	select {
	case e := <-fakeRecorder.Events:
		t.Errorf("expected no event when POD_NAME is unset, but got: %s", e)
	default:
		// correct: no event emitted
	}
}
