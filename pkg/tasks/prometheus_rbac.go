// Copyright 2026 The Cluster Monitoring Operator Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tasks

import (
	"context"
	"fmt"

	"github.com/openshift/cluster-monitoring-operator/pkg/client"
	"github.com/openshift/cluster-monitoring-operator/pkg/manifests"
)

// PrometheusRBACTask reconciles the shared prometheus-k8s ClusterRole and
// ClusterRoleBinding before tasks that depend on them run concurrently.
// Both PrometheusTask and MetricsServerTask (whose pods authenticate to
// kubelet as system:serviceaccount:openshift-monitoring:prometheus-k8s;
// see OCPBUGS-32510) rely on these RBAC resources.
type PrometheusRBACTask struct {
	client  *client.Client
	factory *manifests.Factory
}

func NewPrometheusRBACTask(client *client.Client, factory *manifests.Factory) *PrometheusRBACTask {
	return &PrometheusRBACTask{
		client:  client,
		factory: factory,
	}
}

func (t *PrometheusRBACTask) Run(ctx context.Context) error {
	cr, err := t.factory.PrometheusK8sClusterRole()
	if err != nil {
		return fmt.Errorf("initializing Prometheus ClusterRole failed: %w", err)
	}

	err = t.client.CreateOrUpdateClusterRole(ctx, cr)
	if err != nil {
		return fmt.Errorf("reconciling Prometheus ClusterRole failed: %w", err)
	}

	crb, err := t.factory.PrometheusK8sClusterRoleBinding()
	if err != nil {
		return fmt.Errorf("initializing Prometheus ClusterRoleBinding failed: %w", err)
	}

	err = t.client.CreateOrUpdateClusterRoleBinding(ctx, crb)
	if err != nil {
		return fmt.Errorf("reconciling Prometheus ClusterRoleBinding failed: %w", err)
	}

	return nil
}
