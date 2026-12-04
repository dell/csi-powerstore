/*
 *
 * Copyright © 2023-2026 Dell Inc. or its subsidiaries. All Rights Reserved.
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

package k8sutils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	log "github.com/dell/csmlog"
	k8score "k8s.io/api/core/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	typedv1core "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"k8s.io/client-go/tools/record"
	metricsv1beta1api "k8s.io/metrics/pkg/apis/metrics/v1beta1"
	metricsv1beta1 "k8s.io/metrics/pkg/client/clientset/versioned/typed/metrics/v1beta1"
)

type K8sClient struct {
	Clientset     kubernetes.Interface
	MetricsClient *metricsv1beta1.MetricsV1beta1Client
}

type leaderElector interface {
	Run(ctx context.Context)
}

// Kube Kubeclient
var Kubeclient *K8sClient

// used for unit testing -
// allows CreateKubeClientSet to be mocked
var InClusterConfigFunc = func() (*rest.Config, error) {
	return rest.InClusterConfig()
}

var NewForConfigFunc = func(config *rest.Config) (kubernetes.Interface, error) {
	return kubernetes.NewForConfig(config)
}

var NewMetricsForConfigFunc = func(config *rest.Config) (*metricsv1beta1.MetricsV1beta1Client, error) {
	return metricsv1beta1.NewForConfig(config)
}

var newLeaderElectorFunc = func(cfg leaderelection.LeaderElectionConfig) (leaderElector, error) {
	return leaderelection.NewLeaderElector(cfg)
}

// CreateKubeClientSet creates kubeclient set if not created already
func CreateKubeClientSet(kubeconfig ...string) (*K8sClient, error) {
	Kubeclient = &K8sClient{}

	config, err := InClusterConfigFunc()
	if err != nil {
		if len(kubeconfig) == 0 {
			return nil, err
		}

		config, err = clientcmd.BuildConfigFromFlags("", kubeconfig[0])
		if err != nil {
			return nil, err
		}
	}

	Kubeclient.Clientset, err = NewForConfigFunc(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create Kubernetes clientset: %s", err.Error())
	}

	// Initialize metrics client
	Kubeclient.MetricsClient, err = NewMetricsForConfigFunc(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create metrics client: %s", err.Error())
	}

	return Kubeclient, nil
}

func (k8s *K8sClient) GetNode(ctx context.Context, kubeNodeName string) (*k8score.Node, error) {
	if k8s.Clientset == nil {
		return nil, fmt.Errorf("unable to get node %q, kubernetes client is uninitialized", kubeNodeName)
	}

	node, err := k8s.Clientset.CoreV1().Nodes().Get(ctx, kubeNodeName, v1.GetOptions{})
	if err != nil {
		return nil, err
	}

	return node, nil
}

// GetNodeLabels retrieves the kubernetes node object and returns its labels
func (k8s *K8sClient) GetNodeLabels(ctx context.Context, kubeNodeName string) (map[string]string, error) {
	if k8s.Clientset == nil {
		return nil, fmt.Errorf("unable to get node labels for node %q, kubernetes client is uninitialized", kubeNodeName)
	}

	node, err := k8s.GetNode(ctx, kubeNodeName)
	if err != nil {
		return nil, err
	}

	return node.Labels, nil
}

// GetNodeLabels retrieves the kubernetes node object and returns its labels
func (k8s *K8sClient) SetNodeLabel(ctx context.Context, kubeNodeName string, labelKey string, labelValue string) error {
	if k8s.Clientset == nil {
		return fmt.Errorf("unable to get node labels for node %q, kubernetes client is uninitialized", kubeNodeName)
	}

	node, err := k8s.GetNode(ctx, kubeNodeName)
	if err != nil {
		return err
	}

	// Update the node with the new labels
	node.Labels[labelKey] = labelValue
	_, err = k8s.Clientset.CoreV1().Nodes().Update(ctx, node, v1.UpdateOptions{})
	if err != nil {
		return fmt.Errorf("failed to update node %s labels: %v", kubeNodeName, err.Error())
	}

	return nil
}

// AddNVMeLabels adds a hostnqn uuid label to the specified Kubernetes node
func (k8s *K8sClient) AddNVMeLabels(ctx context.Context, kubeNodeName string, labelKey string, labelValue []string) error {
	if k8s.Clientset == nil {
		return fmt.Errorf("unable to add NVMe labels to node %q, kubernetes client is uninitialized", kubeNodeName)
	}

	// Get the current node
	node, err := k8s.GetNode(ctx, kubeNodeName)
	if err != nil {
		return fmt.Errorf("failed to get node %s: %v", kubeNodeName, err.Error())
	}

	// Initialize node labels if it is nil
	if node.Labels == nil {
		node.Labels = make(map[string]string)
	}

	// Fetch the uuids from hostnqns
	var uuids []string
	for _, nqn := range labelValue {
		parts := strings.Split(nqn, ":")
		if len(parts) == 3 { // nqn format is nqn.yyyy-mm.nvmexpress:uuid:xxxx-yyyy-zzzz
			uuids = append(uuids, parts[2]) // Extract the UUID
		}
	}

	// Update the node with the new labels
	node.Labels[labelKey] = strings.Join(uuids, ",")
	_, err = k8s.Clientset.CoreV1().Nodes().Update(ctx, node, v1.UpdateOptions{})
	if err != nil {
		return fmt.Errorf("failed to update node %s labels: %v", kubeNodeName, err.Error())
	}
	return nil
}

// GetNVMeUUIDs returns map of hosts with their hostnqn uuids
func (k8s *K8sClient) GetNVMeUUIDs(ctx context.Context) (map[string]string, error) {
	nodeUUIDs := make(map[string]string)
	if k8s.Clientset == nil {
		return nodeUUIDs, errors.New("unable to get NVMe UUIDs, kubernetes client is uninitialized")
	}

	// Retrieve the list of nodes
	nodes, err := k8s.Clientset.CoreV1().Nodes().List(ctx, v1.ListOptions{})
	if err != nil {
		return nodeUUIDs, fmt.Errorf("failed to get node list: %v", err.Error())
	}

	// Iterate over all nodes to check their labels
	for _, node := range nodes.Items {
		labels := node.Labels
		if uuid, exists := labels["hostnqn-uuid"]; exists {
			nodeUUIDs[node.Name] = uuid
		}
	}

	return nodeUUIDs, nil
}

func (k8s *K8sClient) GetNodeByCSINodeID(ctx context.Context, driverKey string, csiNodeID string, keyNodeID string) (*k8score.Node, error) {
	if k8s.Clientset == nil {
		return nil, errors.New("unable to get node, kubernetes client is uninitialized")
	}

	// Retrieve the list of nodes
	nodes, err := k8s.Clientset.CoreV1().Nodes().List(ctx, v1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to get node list: %v", err.Error())
	}

	for _, node := range nodes.Items {
		if annotation, exists := node.Annotations[keyNodeID]; exists {
			var nodeIDMap map[string]string
			if err := json.Unmarshal([]byte(annotation), &nodeIDMap); err != nil {
				continue
			}

			if value, found := nodeIDMap[driverKey]; found && value == csiNodeID {
				return &node, nil
			}
		}
	}

	return nil, fmt.Errorf("failed to find a Node matching csiNodeId %s", csiNodeID)
}

// ListVolumes lists all persistent volumes.
func (k8s *K8sClient) ListPersistentVolumes(ctx context.Context) (*k8score.PersistentVolumeList, error) {
	if k8s.Clientset == nil {
		return nil, errors.New("unable to list volumes, kubernetes client is uninitialized")
	}

	return k8s.Clientset.CoreV1().PersistentVolumes().List(ctx, v1.ListOptions{})
}

// GetEvents gets events for the named resource of the given kind in the given namespace.
// If name is empty, it gets all events for the given kind in the given namespace.
func (k8s *K8sClient) GetEvents(ctx context.Context, kind, name, namespace string) (*k8score.EventList, error) {
	if k8s.Clientset == nil {
		return nil, errors.New("unable to get events, kubernetes client is uninitialized")
	}

	var fieldSelector string
	if name != "" {
		fieldSelector = fmt.Sprintf("involvedObject.name=%s", name)
	}
	if kind != "" {
		fieldSelector = strings.Join([]string{fieldSelector, fmt.Sprintf("involvedObject.kind=%s", kind)}, ",")
	}

	log.Debugf("getting events for %q %q in namespace %q", kind, name, namespace)

	return k8s.Clientset.CoreV1().Events(namespace).List(ctx, v1.ListOptions{
		FieldSelector: fieldSelector,
	})
}

// GetPodMetrics retrieves metrics for the current pod
func (k8s *K8sClient) GetPodMetrics(ctx context.Context, namespace, podName string) (*metricsv1beta1api.PodMetrics, error) {
	if k8s.MetricsClient == nil {
		return nil, errors.New("metrics client is uninitialized")
	}

	return k8s.MetricsClient.PodMetricses(namespace).Get(ctx, podName, v1.GetOptions{})
}

// GetPodRestartCount retrieves the restart count for a specific container in a pod
func (k8s *K8sClient) GetPodRestartCount(ctx context.Context, namespace, podName, containerName string) (int32, error) {
	if k8s.Clientset == nil {
		return 0, errors.New("kubernetes client is uninitialized")
	}

	pod, err := k8s.Clientset.CoreV1().Pods(namespace).Get(ctx, podName, v1.GetOptions{})
	if err != nil {
		return 0, fmt.Errorf("failed to get pod %s in namespace %s: %w", podName, namespace, err)
	}

	// Find the specified container and return its restart count
	for _, containerStatus := range pod.Status.ContainerStatuses {
		if containerStatus.Name == containerName {
			return containerStatus.RestartCount, nil
		}
	}

	return 0, fmt.Errorf("container %s not found in pod %s", containerName, podName)
}

// GetPodRestartCountAuto retrieves the restart count for the CSI driver container by auto-detecting the container name
func (k8s *K8sClient) GetPodRestartCountAuto(ctx context.Context, namespace, podName string) (int32, error) {
	if k8s.Clientset == nil {
		return 0, errors.New("kubernetes client is uninitialized")
	}

	pod, err := k8s.Clientset.CoreV1().Pods(namespace).Get(ctx, podName, v1.GetOptions{})
	if err != nil {
		return 0, fmt.Errorf("failed to get pod %s in namespace %s: %w", podName, namespace, err)
	}

	// Auto-detect the CSI driver container by looking for common CSI driver container names
	// Priority: "csi-powerstore", "driver", or the first container
	containerNames := []string{"csi-powerstore", "driver"}

	// First try known container names
	for _, containerStatus := range pod.Status.ContainerStatuses {
		for _, knownName := range containerNames {
			if containerStatus.Name == knownName {
				return containerStatus.RestartCount, nil
			}
		}
	}

	// Fallback to first container if known names not found
	if len(pod.Status.ContainerStatuses) > 0 {
		return pod.Status.ContainerStatuses[0].RestartCount, nil
	}

	return 0, fmt.Errorf("no containers found in pod %s", podName)
}

var GetNodeByCSINodeID = func(ctx context.Context, driverKey string, csiNodeID string, keyNodeID string) (*k8score.Node, error) {
	return Kubeclient.GetNodeByCSINodeID(ctx, driverKey, csiNodeID, keyNodeID)
}

const (
	// pvLookupTimeout is the maximum time allowed to list PersistentVolumes when resolving zone identity.
	pvLookupTimeout = 5 * time.Second

	// pvLookupPageSize is the page size used when listing PersistentVolumes, so a cluster with many
	// volumes is read in chunks instead of one very large response.
	pvLookupPageSize = 500
)

// GetPVZoneIdentity looks up the PersistentVolume whose CSI volumeHandle matches volumeHandle
// and driverName, then returns the provisioning-time zone and system globalID stored in its
// VolumeAttributes (FR-4-B, FG-21). Returns ("", "", false) on any error or when the PV has
// no zone identity (e.g. it was provisioned before Multi-AZ was enabled).
// This is a package-level function so it can be stubbed in tests.
var GetPVZoneIdentity = func(ctx context.Context, volumeHandle, driverName string) (zone, systemGlobalID string, found bool) {
	if Kubeclient == nil || Kubeclient.Clientset == nil {
		return "", "", false
	}
	lookupCtx, cancel := context.WithTimeout(ctx, pvLookupTimeout)
	defer cancel()

	opts := v1.ListOptions{Limit: pvLookupPageSize}
	for {
		pvList, err := Kubeclient.Clientset.CoreV1().PersistentVolumes().List(lookupCtx, opts)
		if err != nil {
			log.Warnf("GetPVZoneIdentity: failed to list PersistentVolumes for volume handle %q: %v", volumeHandle, err)
			return "", "", false
		}
		for i := range pvList.Items {
			pv := &pvList.Items[i]
			if pv.Spec.CSI == nil {
				continue
			}
			if pv.Spec.CSI.Driver != driverName || pv.Spec.CSI.VolumeHandle != volumeHandle {
				continue
			}
			z := pv.Spec.CSI.VolumeAttributes["csi.dell.com/zone"]
			if z == "" {
				return "", "", false
			}
			sys := pv.Spec.CSI.VolumeAttributes["csi.dell.com/zoneSystemGlobalID"]
			return z, sys, true
		}
		if pvList.Continue == "" {
			return "", "", false
		}
		opts.Continue = pvList.Continue
	}
}

// LeaderElectionForMetrics - Initialize leader election for metrics collection
// This uses the k8s.io/client-go/tools/leaderelection library
func LeaderElectionForMetrics(ctx context.Context, clientset kubernetes.Interface, lockName string, namespace string,
	leaderElectionRenewDeadline, leaderElectionLeaseDuration, leaderElectionRetryPeriod time.Duration, runFunc func(ctx context.Context),
) error {
	// Use pod name as unique identity; fall back to hostname so each replica is distinct
	identity := os.Getenv("POD_NAME")
	if identity == "" {
		var err error
		identity, err = os.Hostname()
		if err != nil {
			identity = lockName
		}
	}

	// Create resource lock for leader election
	rl, err := resourcelock.New(resourcelock.LeasesResourceLock, namespace, lockName, clientset.CoreV1(), clientset.CoordinationV1(), resourcelock.ResourceLockConfig{
		Identity: identity,
	})
	if err != nil {
		return fmt.Errorf("failed to create resource lock: %w", err)
	}

	// Configure leader election
	leConfig := leaderelection.LeaderElectionConfig{
		Lock:            rl,
		LeaseDuration:   leaderElectionLeaseDuration,
		RenewDeadline:   leaderElectionRenewDeadline,
		RetryPeriod:     leaderElectionRetryPeriod,
		ReleaseOnCancel: true,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(ctx context.Context) {
				log.Info("Started leading")
				runFunc(ctx)
			},
			OnStoppedLeading: func() {
				log.Info("Stopped leading")
			},
			OnNewLeader: func(identity string) {
				log.Infof("New leader elected: %s", identity)
			},
		},
	}

	// Start leader election
	le, err := newLeaderElectorFunc(leConfig)
	if err != nil {
		return fmt.Errorf("failed to create leader elector: %w", err)
	}

	log.Infof("Starting leader election for %s in namespace %s with identity %s", lockName, namespace, identity)
	le.Run(ctx)
	return nil
}

// CreateEventRecorder creates a Kubernetes event recorder and broadcaster from a clientset.
// The component name is used as the EventSource.Component in all emitted events.
// The caller must call broadcaster.Shutdown() during service shutdown to stop background goroutines.
// This is a shared factory so node, groupcontroller, and other non-controller services can create
// event recorders without importing the controller package (FR-1-B, CG-5).
func CreateEventRecorder(clientset kubernetes.Interface, component string) (record.EventRecorder, record.EventBroadcaster, error) {
	eventBroadcaster := record.NewBroadcaster()
	eventBroadcaster.StartRecordingToSink(&typedv1core.EventSinkImpl{Interface: clientset.CoreV1().Events("")})

	scheme := runtime.NewScheme()
	if err := k8score.AddToScheme(scheme); err != nil {
		return nil, nil, fmt.Errorf("failed to add corev1 to scheme: %w", err)
	}

	eventRecorder := eventBroadcaster.NewRecorder(scheme, k8score.EventSource{Component: component})
	return eventRecorder, eventBroadcaster, nil
}
