/*
 *
 * Copyright © 2022-2026 Dell Inc. or its subsidiaries. All Rights Reserved.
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
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/dell/csi-powerstore/v2/pkg/array"
	"github.com/dell/csi-powerstore/v2/pkg/identifiers"
	log "github.com/dell/csmlog"
	"github.com/dell/goiscsi"
	"github.com/dell/gonvme"
	"github.com/dell/gopowerstore"
	"github.com/gorilla/mux"
)

// pollingFrequency in seconds
var pollingFrequencyInSeconds int64

// probeStatus map[string]ArrayConnectivityStatus
var probeStatus *sync.Map

// startAPIService reads nodes to array status periodically
func (s *Service) startAPIService(ctx context.Context) {
	if !s.isPodmonEnabled {
		log.WithContext(ctx).Info("podmon is not enabled")
		return
	}
	pollingFrequencyInSeconds = identifiers.SetPollingFrequency(ctx)
	s.startNodeToArrayConnectivityCheck(ctx)
	s.apiRouter(ctx)
}

// podmonAuthMiddleware returns a middleware that validates Bearer token authentication
// for the podmon API endpoints. If the token is empty, authentication is skipped
// for backward compatibility with deployments that have not yet configured a token.
func podmonAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := identifiers.PodmonAPIToken
		if token == "" {
			next.ServeHTTP(w, r)
			return
		}
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			http.Error(w, "missing authorization header", http.StatusUnauthorized)
			return
		}
		const bearerPrefix = "Bearer "
		// RFC 6750: the "Bearer" scheme is case-insensitive
		if !strings.HasPrefix(strings.ToLower(authHeader), strings.ToLower(bearerPrefix)) {
			http.Error(w, "invalid authorization header format", http.StatusUnauthorized)
			return
		}
		provided := strings.TrimSpace(authHeader[len(bearerPrefix):])
		if subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// apiRouter serves http requests
func (s *Service) apiRouter(ctx context.Context) {
	log.WithContext(ctx).Infof("starting http server on port %s", identifiers.APIPort)
	// create a new mux router
	router := mux.NewRouter()
	// route to connectivity status
	// connectivityStatus is the handlers
	router.HandleFunc(identifiers.ArrayStatus, connectivityStatus).Methods("GET")
	router.HandleFunc(identifiers.ArrayStatus+"/"+"{arrayId}", getArrayConnectivityStatus).Methods("GET")
	router.Use(podmonAuthMiddleware)
	// start http server to serve requests
	server := &http.Server{
		Addr:         identifiers.APIPort,
		Handler:      router,
		ReadTimeout:  identifiers.PodmonArrayConnectivityTimeout,
		WriteTimeout: identifiers.PodmonArrayConnectivityTimeout,
	}
	err := server.ListenAndServe()
	if err != nil {
		log.WithContext(ctx).Errorf("unable to start http server to serve status requests due to %s", err)
	}
}

// connectivityStatus handler returns array connectivity status
func connectivityStatus(w http.ResponseWriter, _ *http.Request) {
	log.Infof("connectivityStatus called, status is %v \n", probeStatus)
	// w.Header().Set("Content-Type", "application/json")
	if probeStatus == nil {
		log.Errorf("error probeStatus map in cache is empty")
		w.WriteHeader(http.StatusInternalServerError)
		w.Header().Set("Content-Type", "application/json")
		return
	}

	// convert struct to JSON
	log.Debugf("ProbeStatus fetched from the cache has %+v", probeStatus)

	jsonResponse, err := MarshalSyncMapToJSON(probeStatus)
	if err != nil {
		log.Errorf("error %s during marshaling to json", err)
		w.WriteHeader(http.StatusInternalServerError)
		w.Header().Set("Content-Type", "application/json")
		return
	}
	log.Info("sending connectivityStatus for all arrays ")
	w.Header().Set("Content-Type", "application/json")
	_, err = w.Write(jsonResponse)
	if err != nil {
		log.Errorf("unable to write response %s", err)
	}
}

// MarshalSyncMapToJSON marshal the sync Map to Json
func MarshalSyncMapToJSON(m *sync.Map) ([]byte, error) {
	tmpMap := make(map[string]identifiers.ArrayConnectivityStatus)
	m.Range(func(k, value interface{}) bool {
		// this check is not necessary but just in case is someone in future play around this
		switch value.(type) {
		case identifiers.ArrayConnectivityStatus:
			tmpMap[k.(string)] = value.(identifiers.ArrayConnectivityStatus)
			return true
		default:
			log.Errorf("invalid data is stored in cache")
			return false
		}
	})
	log.Debugf("map value is %+v", tmpMap)
	if len(tmpMap) == 0 {
		return nil, fmt.Errorf("invalid data is stored in cache")
	}
	return json.Marshal(tmpMap)
}

// getArrayConnectivityStatus handler lists status of the requested array
func getArrayConnectivityStatus(w http.ResponseWriter, r *http.Request) {
	arrayID := mux.Vars(r)["arrayId"]
	log.Infof("GetArrayConnectivityStatus called for array %s \n", arrayID)
	status, found := probeStatus.Load(arrayID)
	if !found {
		// specify status code
		w.WriteHeader(http.StatusNotFound)
		w.Header().Set("Content-Type", "application/json")
		// update response writer
		_, _ = fmt.Fprintf(w, "array %s not found \n", html.EscapeString(arrayID))
		return
	}
	// convert status struct to JSON
	jsonResponse, err := json.Marshal(status)
	if err != nil {
		log.Errorf("error %s during marshaling to json", err)
		w.WriteHeader(http.StatusInternalServerError)
		w.Header().Set("Content-Type", "application/json")
		return
	}
	log.Infof("sending response %+v for array %s \n", status, arrayID)
	// update response
	_, err = w.Write(jsonResponse)
	if err != nil {
		log.Errorf("unable to write response %s", err)
	}
}

// connectivityProbe is one running node-to-array probe goroutine.
type connectivityProbe struct {
	arr    *array.PowerStoreArray // the array object this probe uses
	cancel context.CancelFunc
	done   chan struct{} // closed when the probe goroutine has returned
}

// startNodeToArrayConnectivityCheck starts connectivityTest as one goroutine for each array
func (s *Service) startNodeToArrayConnectivityCheck(ctx context.Context) {
	log.WithContext(ctx).Debug("startNodeToArrayConnectivityCheck called")
	probeStatus = new(sync.Map)
	s.probesMu.Lock()
	s.probeCtx = ctx
	s.probes = nil
	s.probesMu.Unlock()
	// in case if we want to store the status of default array, uncomment below line
	// powerStoreArray := s.DefaultArray()
	// start one goroutine for each array, so each array's nodeProbe run concurrently
	// should we really store the status of all array instead of default one, currently podman query only default array?
	s.reconcileConnectivityProbes()
	log.WithContext(ctx).Infof("startNodeToArrayConnectivityCheck is running probes at pollingFrequency %d ", pollingFrequencyInSeconds/2)
}

// reconcileConnectivityProbes brings the running probes in line with the current arrays. It starts a
// probe for every array that has none (arrays added by a hot-reload), restarts the probe of an array
// whose object was replaced by a reload (so it uses the new client, not the old one), and stops the
// probe and clears the status of every array that was removed. It does nothing until
// startNodeToArrayConnectivityCheck has run, for example when podmon is disabled.
func (s *Service) reconcileConnectivityProbes() {
	s.probesMu.Lock()
	defer s.probesMu.Unlock()
	if s.probeCtx == nil {
		return
	}
	if s.probes == nil {
		s.probes = make(map[string]*connectivityProbe)
	}

	run := s.probeRunner
	if run == nil {
		run = func(ctx context.Context, arr *array.PowerStoreArray) {
			s.testConnectivityAndUpdateStatus(ctx, arr, identifiers.PodmonArrayConnectivityTimeout)
		}
	}

	current := s.Arrays()
	for id, p := range s.probes {
		cur, exists := current[id]
		if exists && cur == p.arr {
			continue
		}
		p.cancel()
		delete(s.probes, id)
		if !exists && probeStatus != nil {
			probeStatus.Delete(id)
		}
	}
	for id, arr := range current {
		if _, running := s.probes[id]; running {
			continue
		}
		probeCtx, cancel := context.WithCancel(s.probeCtx)
		probe := &connectivityProbe{arr: arr, cancel: cancel, done: make(chan struct{})}
		s.probes[id] = probe
		go func() {
			defer close(probe.done)
			run(probeCtx, arr)
		}()
	}
}

// testConnectivityAndUpdateStatus runs probe to test connectivity from node to array
// updates probeStatus map[array]ArrayConnectivityStatus
func (s *Service) testConnectivityAndUpdateStatus(ctx context.Context, array *array.PowerStoreArray, timeout time.Duration) {
	defer func() {
		if err := recover(); err != nil {
			log.WithContext(ctx).Errorf("panic occurred in testConnectivityAndUpdateStatus: %s for array having %s", err, array.GlobalID)
			// A panic restarts the probe. A normal return means the probe was cancelled or the
			// service is stopping, and must not start another goroutine.
			if ctx.Err() == nil {
				go s.testConnectivityAndUpdateStatus(ctx, array, timeout)
			}
		}
	}()
	var status identifiers.ArrayConnectivityStatus
	for {
		select {
		case <-ctx.Done():
			log.WithContext(ctx).Infof("Context cancelled, stopping connectivity check for array %s", array.GlobalID)
			return
		default:
		}
		// add timeout to context
		timeOutCtx, cancel := context.WithTimeout(ctx, timeout)
		log.WithContext(ctx).Debugf("Running probe for array %s at time %v \n", array.GlobalID, time.Now())
		if existingStatus, ok := probeStatus.Load(array.GlobalID); !ok {
			log.WithContext(ctx).Debugf("%s not in probeStatus ", array.GlobalID)
		} else {
			if status, ok = existingStatus.(identifiers.ArrayConnectivityStatus); !ok {
				log.WithContext(ctx).Errorf("failed to extract ArrayConnectivityStatus for array '%s'", array.GlobalID)
			}
		}
		// for the first time status will not be there.
		log.WithContext(ctx).Debugf("array %s , status is %+v", array.GlobalID, status)
		// run nodeProbe to test connectivity
		err := s.nodeProbe(timeOutCtx, array)
		if err == nil {
			log.WithContext(ctx).Debugf("Probe successful for %s", array.GlobalID)
			status.LastSuccess = time.Now().Unix()
		} else {
			log.WithContext(ctx).Debugf("Probe failed for array '%s' error:'%s'", array.GlobalID, err)
		}
		status.LastAttempt = time.Now().Unix()
		cancel()
		if ctx.Err() != nil {
			// The probe was stopped (array removed or replaced) while probing: do not write a status
			// that would outlive it.
			log.WithContext(ctx).Infof("Context cancelled, stopping connectivity check for array %s", array.GlobalID)
			return
		}
		log.WithContext(ctx).Debugf("array %s , storing status %+v", array.GlobalID, status)
		probeStatus.Store(array.GlobalID, status)
		// sleep for half the pollingFrequency and run check again
		select {
		case <-ctx.Done():
			log.WithContext(ctx).Infof("Context cancelled, stopping connectivity check for array %s", array.GlobalID)
			return
		case <-time.After(time.Second * time.Duration(pollingFrequencyInSeconds/2)):
		}
	}
}

// nodeProbe function used to store the status of array
func (s *Service) nodeProbe(ctx context.Context, array *array.PowerStoreArray) error {
	// try to get the host
	host, err := array.Client.GetHostByName(context.Background(), s.nodeID)
	// possibly NFS could be there.
	if err != nil {
		if apiError, ok := err.(gopowerstore.APIError); ok && apiError.NotFound() && s.useNFS {
			log.WithContext(ctx).WithFields(log.Fields{
				log.FieldComponent: "node",
				log.FieldOperation: "nodeProbe",
				log.FieldProtocol:  "NFS",
				log.FieldArrayID:   array.GlobalID,
				log.FieldError:     err.Error(),
			}).Debug("host not found but NFS is enabled, this is expected")
			return nil
		}
		// nodeId is not right or it's not NFS and still host is not preset
		log.WithContext(ctx).Infof("Error %s, while probing %s", err.Error(), array.GlobalID)
		return err
	}

	log.WithContext(ctx).Debugf("Successfully got Host on %s", array.GlobalID)
	s.populateTargetsInCache(array)
	// check if nvme sessions are active
	s.protocolMu.RLock()
	probeUseNVME := s.useNVME[array.GlobalID]
	probeUseFC := s.useFC[array.GlobalID]
	s.protocolMu.RUnlock()
	if probeUseNVME {
		log.WithContext(ctx).WithFields(log.Fields{
			log.FieldComponent: "node",
			log.FieldOperation: "nodeProbe",
			log.FieldProtocol:  "NVMe",
			log.FieldArrayID:   array.GlobalID,
		}).Debug("checking if NVMe sessions are active on node")
		sessions, _ := s.nvmeLib.GetSessions()
		s.targetsMu.RLock()
		nvmeTargetsCopy := append([]string(nil), s.nvmeTargets[array.GlobalID]...)
		s.targetsMu.RUnlock()
		for _, target := range nvmeTargetsCopy {
			for _, session := range sessions {
				log.WithContext(ctx).Debugf("matching %v with %v", target, session)
				if session.Target == target && session.NVMESessionState == gonvme.NVMESessionStateLive {
					if s.useNFS {
						s.useNFS = false
					}
					return nil
				}
			}
		}
		if s.useNFS {
			log.WithContext(ctx).WithFields(log.Fields{
				log.FieldComponent: "node",
				log.FieldOperation: "nodeProbe",
				log.FieldProtocol:  "NFS",
				log.FieldArrayID:   array.GlobalID,
			}).Info("host found but NVMe login failed, worker has only NFS")
			return nil
		}
		return fmt.Errorf("no active nvme sessions")
	} else if probeUseFC {
		log.WithContext(ctx).WithFields(log.Fields{
			log.FieldComponent: "node",
			log.FieldOperation: "nodeProbe",
			log.FieldProtocol:  "FC",
			log.FieldArrayID:   array.GlobalID,
		}).Debug("checking if FC sessions are active on node")
		for _, initiator := range host.Initiators {
			if len(initiator.ActiveSessions) > 0 {
				return nil
			}
		}
		return fmt.Errorf("no active fc sessions")
	}
	// check if iscsi sessions are active
	// if !s.useNVME && !s.useFC {
	log.WithContext(ctx).WithFields(log.Fields{
		log.FieldComponent: "node",
		log.FieldOperation: "nodeProbe",
		log.FieldProtocol:  "iSCSI",
		log.FieldArrayID:   array.GlobalID,
	}).Debug("checking if iSCSI sessions are active on node")
	sessions, _ := s.iscsiLib.GetSessions()
	s.targetsMu.RLock()
	iscsiTargetsCopy := append([]string(nil), s.iscsiTargets[array.GlobalID]...)
	s.targetsMu.RUnlock()
	for _, target := range iscsiTargetsCopy {
		for _, session := range sessions {
			log.WithContext(ctx).Debugf("matching %v with %v", target, session)
			if session.Target == target && session.ISCSISessionState == goiscsi.ISCSISessionStateLOGGEDIN {
				if s.useNFS {
					s.useNFS = false
				}
				return nil
			}
		}
	}
	if s.useNFS {
		log.WithContext(ctx).WithFields(log.Fields{
			log.FieldComponent: "node",
			log.FieldOperation: "nodeProbe",
			log.FieldProtocol:  "NFS",
			log.FieldArrayID:   array.GlobalID,
		}).Info("host found but iSCSI login failed, worker has only NFS")
		return nil
	}
	return fmt.Errorf("no active iscsi sessions")
}

// populateTargetsInCache checks if nvmeTargets or iscsiTargets in cache is empty, try to fetch the targets from array and populate the cache
func (s *Service) populateTargetsInCache(array *array.PowerStoreArray) {
	s.protocolMu.RLock()
	cacheUseNVME := s.useNVME[array.GlobalID]
	cacheUseFC := s.useFC[array.GlobalID]
	s.protocolMu.RUnlock()

	// if nvmeTargets in cache is empty
	// this could be empty in 2 cases: Either container is getting restarted or discovery & login has failed in NodeGetInfo
	if cacheUseNVME {
		s.targetsMu.RLock()
		nvmeCacheLen := len(s.nvmeTargets[array.GlobalID])
		s.targetsMu.RUnlock()
		if nvmeCacheLen != 0 {
			return
		}
		// for NVMeFC
		if cacheUseFC {
			nvmefcInfo, err := identifiers.GetNVMEFCTargetInfoFromStorage(array.GetClient(), "")
			if err != nil {
				log.Errorf("couldn't get targets from the array: %s", err.Error())
				return
			}
			for _, info := range nvmefcInfo {
				NVMeFCTargets, err := s.nvmeLib.DiscoverNVMeFCTargets(info.Portal, false)
				if err != nil {
					log.WithFields(log.Fields{
						log.FieldComponent: "node",
						log.FieldOperation: "populateTargetsInCache",
						log.FieldProtocol:  "NVMeFC",
					}).Error("couldn't discover NVMeFC targets")
					continue
				}
				for _, target := range NVMeFCTargets {
					s.targetsMu.Lock()
					otherTargets := s.nvmeTargets[array.GlobalID]
					s.nvmeTargets[array.GlobalID] = append(otherTargets, target.TargetNqn)
					s.targetsMu.Unlock()
				}
				break
			}
		} else {
			// for NVMeTCP
			infoList, err := identifiers.GetNVMETCPTargetsInfoFromStorage(array.GetClient(), "")
			if err != nil {
				log.Errorf("couldn't get targets from array: %s", err.Error())
				return
			}

			networkIDs := map[string]struct{}{}
			for _, address := range infoList {
				// discovering with one portal returns all targets in the network
				// so if we already discovered an address with this network ID, continue
				if _, ok := networkIDs[address.NetworkID]; ok {
					continue
				}

				// FR-6.1-G: use net.SplitHostPort so "[IPv6]:4420" is parsed correctly.
				nvmeIP := address.Portal
				if host, _, err := net.SplitHostPort(address.Portal); err == nil {
					nvmeIP = host
				}
				log.WithFields(log.Fields{
					log.FieldComponent: "node",
					log.FieldOperation: "populateTargetsInCache",
					log.FieldProtocol:  "NVMeTCP",
					"portal":           nvmeIP,
					"network_id":       address.NetworkID,
				}).Info("discovering NVMeTCP targets from portal")
				nvmeTargets, err := s.nvmeLib.DiscoverNVMeTCPTargets(nvmeIP, false)
				if err != nil {
					log.WithFields(log.Fields{
						log.FieldComponent: "node",
						log.FieldOperation: "populateTargetsInCache",
						log.FieldProtocol:  "NVMeTCP",
						"portal":           nvmeIP,
						log.FieldError:     fmt.Sprintf("%v", err),
					}).Error("error discovering portal")
					continue
				}
				for _, target := range nvmeTargets {
					s.targetsMu.Lock()
					otherTargets := s.nvmeTargets[array.GlobalID]
					s.nvmeTargets[array.GlobalID] = append(otherTargets, target.TargetNqn)
					s.targetsMu.Unlock()
				}

				// mark this network ID as discovered so we don't discover another portal in the same network
				// since it will return all the same target information already seen
				networkIDs[address.NetworkID] = struct{}{}
			}
		}
	} else if !cacheUseFC && !s.useNFS {
		// if iscsiTargets in cache is empty
		s.targetsMu.RLock()
		iscsiCacheLen := len(s.iscsiTargets[array.GlobalID])
		s.targetsMu.RUnlock()
		if iscsiCacheLen != 0 {
			return
		}
		infoList, err := identifiers.GetISCSITargetsInfoFromStorage(array.GetClient(), "")
		if err != nil {
			log.Errorf("couldn't get targets from array: %s", err.Error())
			return
		}
		var ipAddress string
		var iscsiTargets []goiscsi.ISCSITarget
		networkIDs := map[string]struct{}{}
		for _, address := range infoList {
			// discovering with one portal returns all targets in the network
			// so if we already discovered an address with this network ID, continue
			if _, ok := networkIDs[address.NetworkID]; ok {
				continue
			}

			// first check if this portal is reachable from this machine or not
			if ReachableEndPoint(address.Portal) {
				ipAddressList := splitIPAddress(address.Portal)
				ipAddress = ipAddressList[0]
				// doesn't matter how many portals are present, discovering from any one will list out all targets
				log.WithFields(log.Fields{
					log.FieldComponent: "node",
					log.FieldOperation: "populateTargetsInCache",
					log.FieldProtocol:  "iSCSI",
					"portal":           ipAddress,
				}).Info("discovering iSCSI target from portal")
				ipInterface, err := s.iscsiLib.GetInterfaceForTargetIP(ipAddress)
				if err != nil {
					log.Errorf("couldn't get interface: %s", err.Error())
					continue
				}
				iscsiTargets, err = s.iscsiLib.DiscoverTargetsWithInterface(address.Portal, ipInterface[ipAddress], false)
				if err != nil {
					log.Error("couldn't discover targets")
					continue
				}
				for _, target := range iscsiTargets {
					s.targetsMu.Lock()
					otherTargets := s.iscsiTargets[array.GlobalID]
					s.iscsiTargets[array.GlobalID] = append(otherTargets, target.Target)
					s.targetsMu.Unlock()
				}

				// mark this network ID as discovered so we don't discover another portal in the same network
				// since it will return all the same target information already seen
				networkIDs[address.NetworkID] = struct{}{}
			}
			log.Debugf("Portal is not rechable from the node")
		}

	}
}
