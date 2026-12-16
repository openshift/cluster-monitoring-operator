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
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/clock"
	"k8s.io/utils/ptr"

	"github.com/openshift/library-go/pkg/operator/events"

	"github.com/openshift/cluster-monitoring-operator/pkg/client"
	"github.com/openshift/cluster-monitoring-operator/pkg/manifests"
)

func TestMonitoringPluginTaskReconcileAlertsRBAC(t *testing.T) {
	for _, tc := range []struct {
		name            string
		alertManagement bool
		userWorkload    bool
	}{
		{name: "gate disabled and user workload disabled"},
		{name: "gate disabled and user workload enabled", userWorkload: true},
		{name: "gate enabled and user workload disabled", alertManagement: true},
		{name: "gate enabled and user workload enabled", alertManagement: true, userWorkload: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			c, err := manifests.NewConfigFromString("")
			require.NoError(t, err)

			kclient := fake.NewClientset()
			monitoringClient := client.New("", "openshift-monitoring", "openshift-user-workload-monitoring",
				client.KubernetesClient(kclient),
				client.EventRecorder(events.NewInMemoryRecorder("test", clock.RealClock{})),
			)
			factory := manifests.NewFactory("openshift-monitoring", "openshift-user-workload-monitoring",
				c, nil, nil, manifests.NewAssets("../../assets"), nil, nil,
			)
			task := NewMonitoringPluginTask(monitoringClient, factory, c)

			assertPresence := func(err error, enabled bool) {
				t.Helper()
				if enabled {
					require.NoError(t, err)
				} else {
					require.True(t, apierrors.IsNotFound(err), "expected NotFound, got %v", err)
				}
			}

			reconcileAndAssert := func(alertManagement, userWorkload bool) {
				t.Helper()
				c.SetAlertManagementEnabled(alertManagement)
				c.ClusterMonitoringConfiguration.UserWorkloadEnabled = ptr.To(userWorkload)
				require.NoError(t, task.reconcileAlertsRBAC(ctx))

				_, err := kclient.RbacV1().ClusterRoles().Get(ctx, "monitoring-plugin", metav1.GetOptions{})
				assertPresence(err, alertManagement)
				_, err = kclient.RbacV1().ClusterRoleBindings().Get(ctx, "monitoring-plugin", metav1.GetOptions{})
				assertPresence(err, alertManagement)

				for _, role := range []struct {
					namespace string
					name      string
					enabled   bool
				}{
					{namespace: "openshift-monitoring", name: "monitoring-plugin", enabled: alertManagement},
					{namespace: "openshift-monitoring", name: "monitoring-plugin-alerts-management", enabled: alertManagement},
					{namespace: "openshift-user-workload-monitoring", name: "monitoring-plugin", enabled: alertManagement && userWorkload},
				} {
					_, err := kclient.RbacV1().Roles(role.namespace).Get(ctx, role.name, metav1.GetOptions{})
					assertPresence(err, role.enabled)
					_, err = kclient.RbacV1().RoleBindings(role.namespace).Get(ctx, role.name, metav1.GetOptions{})
					assertPresence(err, role.enabled)
				}
			}

			reconcileAndAssert(tc.alertManagement, tc.userWorkload)
			reconcileAndAssert(tc.alertManagement, tc.userWorkload)
			reconcileAndAssert(!tc.alertManagement, tc.userWorkload)
			reconcileAndAssert(!tc.alertManagement, !tc.userWorkload)
		})
	}
}

func TestMonitoringPluginTaskAlertsManagementAPIEnabled(t *testing.T) {
	c, err := manifests.NewConfigFromString("")
	require.NoError(t, err)

	task := NewMonitoringPluginTask(nil, nil, c)
	require.False(t, task.alertsManagementAPIEnabled())

	c.SetAlertManagementEnabled(true)
	require.True(t, task.alertsManagementAPIEnabled())
}

func TestMonitoringPluginTaskUserWorkloadMonitoringEnabled(t *testing.T) {
	for _, tc := range []struct {
		name     string
		config   string
		expected bool
	}{
		{
			name:     "no config",
			config:   "",
			expected: false,
		},
		{
			name: "user workload monitoring disabled",
			config: `enableUserWorkload: false
`,
			expected: false,
		},
		{
			name: "user workload monitoring enabled",
			config: `enableUserWorkload: true
`,
			expected: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := manifests.NewConfigFromString(tc.config)
			require.NoError(t, err)

			task := NewMonitoringPluginTask(nil, nil, c)
			require.Equal(t, tc.expected, task.userWorkloadMonitoringEnabled())
		})
	}
}
