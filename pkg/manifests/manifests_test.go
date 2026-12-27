// Copyright 2018 The Cluster Monitoring Operator Authors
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

package manifests

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	"github.com/openshift/library-go/pkg/crypto"
	monv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
	"k8s.io/utils/ptr"
)

type fakeInfrastructureReader struct {
	highlyAvailableInfrastructure bool
	hostedControlPlane            bool
}

func (f *fakeInfrastructureReader) HighlyAvailableInfrastructure() bool {
	return f.highlyAvailableInfrastructure
}

func (f *fakeInfrastructureReader) HostedControlPlane() bool {
	return f.hostedControlPlane
}

func defaultInfrastructureReader() InfrastructureReader {
	return &fakeInfrastructureReader{highlyAvailableInfrastructure: true, hostedControlPlane: false}
}

type fakeProxyReader struct {
	httpProxy, httpsProxy, noProxy string
}

func (f *fakeProxyReader) HTTPProxy() string { return f.httpProxy }

func (f *fakeProxyReader) HTTPSProxy() string { return f.httpsProxy }

func (f *fakeProxyReader) NoProxy() string { return f.noProxy }

const assetsPath = "../../assets"

func TestHashSecret(t *testing.T) {
	for _, tt := range []struct {
		name            string
		data            []string
		given, expected *v1.Secret
		errExpected     bool
	}{
		{
			name:  "no data",
			given: &v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
			expected: &v1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: "foo-cnskssi2248p5",
					Labels: map[string]string{
						"monitoring.openshift.io/hash": "cnskssi2248p5",
						"monitoring.openshift.io/name": "foo",
					},
				},
				Data: make(map[string][]byte),
			},
		},
		{
			name:  "one entry",
			given: &v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
			data:  []string{"key1", "value1"},
			expected: &v1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: "foo-3dquk0q6eln15",
					Labels: map[string]string{
						"monitoring.openshift.io/hash": "3dquk0q6eln15",
						"monitoring.openshift.io/name": "foo",
					},
				},
				Data: map[string][]byte{
					"key1": []byte("value1"),
				},
			},
		},
		{
			name:  "one valid one invalid entry",
			given: &v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
			data:  []string{"key1", "value1", "key2"},
			expected: &v1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: "foo-3dquk0q6eln15",
					Labels: map[string]string{
						"monitoring.openshift.io/hash": "3dquk0q6eln15",
						"monitoring.openshift.io/name": "foo",
					},
				},
				Data: map[string][]byte{
					"key1": []byte("value1"),
				},
			},
		},
		{
			name:  "two entries",
			given: &v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
			data:  []string{"key1", "value1", "key2", "value2"},
			expected: &v1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: "foo-bfcd7k3kr4396",
					Labels: map[string]string{
						"monitoring.openshift.io/hash": "bfcd7k3kr4396",
						"monitoring.openshift.io/name": "foo",
					},
				},
				Data: map[string][]byte{
					"key1": []byte("value1"),
					"key2": []byte("value2"),
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			s, err := f.HashSecret(tt.given, tt.data...)
			if got := err != nil; got != tt.errExpected {
				t.Errorf("expected error %t, got %t, err %v", tt.errExpected, got, err)
				return
			}

			if !reflect.DeepEqual(s, tt.expected) {
				t.Errorf("expected secret to be equal, but it isn't. got %v, expected %v", s, tt.expected)
			}
		})
	}
}

func TestUnconfiguredManifests(t *testing.T) {
	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	_, err := f.AlertmanagerConfig()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sGrpcTLSSecret()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadGrpcTLSSecret()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosRulerAlertmanagerConfigSecret()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosRulerQueryConfigSecret()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosRulerMonitoringClusterRoleBinding()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosRulerMonitoringClusterRoleBinding()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosRulerPrometheusRule()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosQuerierGrpcTLSSecret()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosQuerierClusterRoleBinding()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosQuerierClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosQuerierDeployment(&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}}, true)
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosQuerierServiceAccount()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosQuerierRBACProxySecret()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosQuerierRBACProxyWebSecret()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosQuerierRoute()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ThanosQuerierService()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.AlertmanagerService()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.AlertmanagerServiceMonitors()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.AlertmanagerMain()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.KubeStateMetricsClusterRoleBinding()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.KubeStateMetricsClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.KubeStateMetricsServiceMonitors()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.KubeStateMetricsDeployment()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.KubeStateMetricsServiceAccount()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.KubeStateMetricsService()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.OpenShiftStateMetricsClusterRoleBinding()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.OpenShiftStateMetricsClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.OpenShiftStateMetricsServiceMonitors()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.OpenShiftStateMetricsDeployment()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.OpenShiftStateMetricsServiceAccount()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.OpenShiftStateMetricsService()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.NodeExporterServiceMonitors()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.NodeExporterDaemonSet()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.NodeExporterService()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sClusterRoleBinding()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sRoleConfig()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sRoleBindingConfig()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sRoleBindingList()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sRoleList()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sPrometheusRule()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sThanosSidecarPrometheusRule()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sServiceAccount()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sTrustedCABundle()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8s(&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sPrometheusServiceMonitors()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sServingCertsCABundle()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorUserWorkloadServiceMonitor()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorUserWorkloadClusterRoleBinding()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorUserWorkloadClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorUserWorkloadServiceAccount()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorUserWorkloadService()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadServingCertsCABundle()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadServiceAccount()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadClusterRoleBinding()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadAlertmanagerUserWorkloadRoleBinding()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadRoleConfig()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadRoleList()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadRoleBindingList()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadRoleBindingConfig()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadService()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkload(
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
	)
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusUserWorkloadPrometheusServiceMonitor()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorClusterRoleBinding()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorServiceAccount()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorDeployment()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusK8sService()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringClusterRoleView()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringClusterRoleAggregatedMetricsReader()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringRulesEditClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringRulesViewClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringEditClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringAlertingEditClusterRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringEditUserWorkloadConfigRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringAlertManagerEditRole()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringEditUserWorkloadAlertmanagerApiReader()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringEditUserWorkloadAlertmanagerApiWriter()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ClusterMonitoringOperatorServiceMonitors()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.ControlPlaneKubeletServiceMonitors()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.TelemeterClientDeployment(nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.TelemeterTrustedCABundle()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.AlertmanagerTrustedCABundle()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorUserWorkloadCRBACProxySecret()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.NodeExporterRBACProxySecret()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.TelemeterClientKubeRbacProxySecret()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.PrometheusOperatorRBACProxySecret()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSharingConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		url  string
	}{
		{
			name: "simple url",
			url:  "http://example.com/",
		},
		{
			name: "assert path component is dropped",
			url:  "http://example.com/some/path",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			u, err := url.Parse("http://example.com/")
			if err != nil {
				t.Fatal(err)
			}

			cm := f.SharingConfig(u, u, u, "alertmanager-main.openshift-monitoring.svc:9094", "alertmanager-main.openshift-monitoring.svc:9092")
			if cm.Namespace == "openshift-monitoring" {
				t.Fatalf("expecting namespace other than %q", "openshift-monitoring")
			}
			for k, v := range cm.Data {
				if !strings.Contains(k, "Public") {
					continue
				}
				publicURL, err := url.Parse(v)
				if err != nil {
					t.Fatal(err)
				}
				if v != fmt.Sprintf("%s://%s", publicURL.Scheme, publicURL.Host) {
					t.Fatalf("expecting public URLs on only contain <scheme>://<host>, got %s", v)
				}
			}
		})
	}
}

func TestPrometheusOperatorConfiguration(t *testing.T) {
	c, err := NewConfigFromString(`prometheusOperator:
  nodeSelector:
    type: master
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  topologySpreadConstraints:
    - maxSkew: 1
      topologyKey: type
      whenUnsatisfiable: DoNotSchedule
      labelSelector:
        matchLabels:
          foo: bar
`)
	require.NoError(t, err)

	c.SetImages(map[string]string{
		"prometheus-operator":        "docker.io/openshift/origin-prometheus-operator:latest",
		"prometheus-config-reloader": "docker.io/openshift/origin-prometheus-config-reloader:latest",
		"kube-rbac-proxy":            "docker.io/openshift/origin-kube-rbac-proxy:latest",
	})

	if err != nil {
		t.Fatal(err)
	}

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	d, err := f.PrometheusOperatorDeployment()
	if err != nil {
		t.Fatal(err)
	}

	if len(d.Spec.Template.Spec.NodeSelector) == 0 {
		t.Fatal("expected node selector to be present, got none")
	}

	if got := d.Spec.Template.Spec.NodeSelector["type"]; got != "master" {
		t.Fatalf("expected node selector to be master, got %q", got)
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("k8s-prometheus-operator topology spread constraints MaxSkew not configured correctly")
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("k8s-prometheus-operator topology spread constraints WhenUnsatisfiable not configured correctly")
	}

	kubeRbacProxyTLSCipherSuitesArg := ""
	kubeRbacProxyMinTLSVersionArg := ""
	for _, container := range d.Spec.Template.Spec.Containers {
		switch container.Name {
		case "prometheus-operator":
			if container.Image != "docker.io/openshift/origin-prometheus-operator:latest" {
				t.Fatalf("%s image incorrectly configured", container.Name)
			}

			if !reflect.DeepEqual(container.Resources, *f.config.ClusterMonitoringConfiguration.PrometheusOperatorConfig.Resources) {
				t.Fatalf("%s resources incorrectly configured", container.Name)
			}

			for _, arg := range []string{
				PrometheusConfigReloaderFlag + "docker.io/openshift/origin-prometheus-config-reloader:latest",
				"--web.listen-address=127.0.0.1:8080",
				"--repair-policy-for-statefulsets=evict",
			} {
				_, found := getArgValue(container, arg)
				require.True(t, found, "%q argument not found", arg)
			}
		case "kube-rbac-proxy":
			if container.Image != "docker.io/openshift/origin-kube-rbac-proxy:latest" {
				t.Fatalf("%s image incorrectly configured", container.Name)
			}
			kubeRbacProxyTLSCipherSuitesArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyTLSCipherSuitesFlag, container.Name)
			kubeRbacProxyMinTLSVersionArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyMinTLSVersionFlag, container.Name)
		}
	}

	expectedKubeRbacProxyTLSCipherSuitesArg := fmt.Sprintf("%s%s",
		KubeRbacProxyTLSCipherSuitesFlag,
		strings.Join(crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), ","))

	if expectedKubeRbacProxyTLSCipherSuitesArg != kubeRbacProxyTLSCipherSuitesArg {
		t.Fatalf("incorrect TLS ciphers, \n got %s, \nwant %s", kubeRbacProxyTLSCipherSuitesArg, expectedKubeRbacProxyTLSCipherSuitesArg)
	}

	expectedKubeRbacProxyMinTLSVersionArg := fmt.Sprintf("%s%s",
		KubeRbacProxyMinTLSVersionFlag, APIServerDefaultMinTLSVersion)
	if expectedKubeRbacProxyMinTLSVersionArg != kubeRbacProxyMinTLSVersionArg {
		t.Fatalf("incorrect TLS version \n got %s, \nwant %s", kubeRbacProxyMinTLSVersionArg, expectedKubeRbacProxyMinTLSVersionArg)
	}

	d2, err := f.PrometheusOperatorDeployment()
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(d, d2) {
		t.Fatal("expected PrometheusOperatorDeployment to be an idempotent function")
	}
}

func TestMonitoringPluginDeploymentFeatures(t *testing.T) {
	defaultFeatures := "alerting,legacy-dashboards,targets,metrics"

	for _, tc := range []struct {
		name            string
		config          string
		alertManagement bool
		expected        string
	}{
		{
			name:     "no config keeps the default features",
			config:   "",
			expected: defaultFeatures,
		},
		{
			name: "custom features are appended to the defaults",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - some-other-feature
`,
			expected: defaultFeatures + ",some-other-feature",
		},
		{
			name: "the api feature is filtered from custom features while the gate is disabled",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - alert-management-api
`,
			expected: defaultFeatures,
		},
		{
			name: "the alert-metrics feature is filtered from custom features while the gate is disabled",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - alert-metrics
`,
			expected: defaultFeatures,
		},
		{
			name: "mixed-case comma-separated alert features are filtered while the gate is disabled",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - " ALERT-METRICS, ALERT-MANAGEMENT-API "
`,
			expected: defaultFeatures,
		},
		{
			name: "an uppercase api feature is filtered from custom features while the gate is disabled",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - ALERT-MANAGEMENT-API
`,
			expected: defaultFeatures,
		},
		{
			name: "a padded api feature is filtered from custom features while the gate is disabled",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - "  alert-management-api  "
`,
			expected: defaultFeatures,
		},
		{
			name: "comma separated custom features are split and the gated part is filtered",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - "some-other-feature,alert-management-api"
`,
			expected: defaultFeatures + ",some-other-feature",
		},
		{
			name:            "the feature gate appends the alert features to the defaults",
			config:          "",
			alertManagement: true,
			expected:        defaultFeatures + ",alert-metrics,alert-management-api",
		},
		{
			name: "the feature gate and custom features are merged",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - some-other-feature
`,
			alertManagement: true,
			expected:        defaultFeatures + ",some-other-feature,alert-metrics,alert-management-api",
		},
		{
			name: "the feature gate and a custom api feature are de-duplicated",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - alert-management-api
`,
			alertManagement: true,
			expected:        defaultFeatures + ",alert-management-api,alert-metrics",
		},
		{
			name: "the feature gate and a custom alert-metrics feature are de-duplicated",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - alert-metrics
`,
			alertManagement: true,
			expected:        defaultFeatures + ",alert-metrics,alert-management-api",
		},
		{
			name: "duplicated features are de-duplicated",
			config: `monitoringPlugin:
  unsupportedFeatures:
    - some-other-feature
    - some-other-feature
    - alerting
`,
			expected: defaultFeatures + ",some-other-feature",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewConfigFromString(tc.config)
			require.NoError(t, err)
			c.SetAlertManagementEnabled(tc.alertManagement)

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			d, err := f.MonitoringPluginDeployment()
			require.NoError(t, err)

			got := getContainerArgValue(d.Spec.Template.Spec.Containers, MonitoringPluginFeaturesFlag, MonitoringPluginDeploymentContainer)
			require.Equal(t, MonitoringPluginFeaturesFlag+tc.expected, got)
		})
	}
}

func TestMonitoringPluginRBAC(t *testing.T) {
	c, err := NewConfigFromString("")
	require.NoError(t, err)
	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

	formatRules := func(rules []rbacv1.PolicyRule) []string {
		formatted := make([]string, 0, len(rules))
		for _, rule := range rules {
			formatted = append(formatted, fmt.Sprintf("%s|%s|%s|%s",
				strings.Join(rule.APIGroups, ","),
				strings.Join(rule.Resources, ","),
				strings.Join(rule.ResourceNames, ","),
				strings.Join(rule.Verbs, ","),
			))
		}
		return formatted
	}

	cr, err := f.MonitoringPluginClusterRole()
	require.NoError(t, err)
	require.Equal(t, "monitoring-plugin", cr.Name)
	require.Empty(t, cr.Namespace)
	require.ElementsMatch(t, []string{
		"monitoring.coreos.com|prometheusrules||get,list,watch",
		"|namespaces||get,list,watch",
	}, formatRules(cr.Rules))

	crb, err := f.MonitoringPluginClusterRoleBinding()
	require.NoError(t, err)
	require.Equal(t, "monitoring-plugin", crb.RoleRef.Name)
	require.Equal(t, "ClusterRole", crb.RoleRef.Kind)
	require.Len(t, crb.Subjects, 1)
	require.Equal(t, rbacv1.ServiceAccountKind, crb.Subjects[0].Kind)
	require.Equal(t, "monitoring-plugin", crb.Subjects[0].Name)
	require.Equal(t, "openshift-monitoring", crb.Subjects[0].Namespace)

	role, err := f.MonitoringPluginRole()
	require.NoError(t, err)
	require.Equal(t, "monitoring-plugin", role.Name)
	require.Equal(t, "openshift-monitoring", role.Namespace)
	require.ElementsMatch(t, []string{
		"monitoring.openshift.io|alertrelabelconfigs||get,list,watch",
		"|configmaps||get,list,watch",
		"|secrets|alert-relabel-configs|get",
		"coordination.k8s.io|leases||create",
		"coordination.k8s.io|leases|monitoring-plugin-metrics|get,update",
		"route.openshift.io|routes|alertmanager-main,prometheus-k8s|get",
	}, formatRules(role.Rules))

	rb, err := f.MonitoringPluginRoleBinding()
	require.NoError(t, err)
	require.Equal(t, "openshift-monitoring", rb.Namespace)
	require.Equal(t, "monitoring-plugin", rb.RoleRef.Name)
	require.Equal(t, "Role", rb.RoleRef.Kind)
	require.Len(t, rb.Subjects, 1)
	require.Equal(t, rbacv1.ServiceAccountKind, rb.Subjects[0].Kind)
	require.Equal(t, "monitoring-plugin", rb.Subjects[0].Name)
	require.Equal(t, "openshift-monitoring", rb.Subjects[0].Namespace)

	amRole, err := f.MonitoringPluginAlertsManagementRole()
	require.NoError(t, err)
	require.Equal(t, "monitoring-plugin-alerts-management", amRole.Name)
	require.Equal(t, "openshift-monitoring", amRole.Namespace)
	require.ElementsMatch(t, []string{
		"monitoring.openshift.io|alertingrules||get",
	}, formatRules(amRole.Rules))

	amRb, err := f.MonitoringPluginAlertsManagementRoleBinding()
	require.NoError(t, err)
	require.Equal(t, "openshift-monitoring", amRb.Namespace)
	require.Equal(t, "monitoring-plugin-alerts-management", amRb.RoleRef.Name)
	require.Equal(t, "Role", amRb.RoleRef.Kind)
	require.Len(t, amRb.Subjects, 1)
	require.Equal(t, rbacv1.ServiceAccountKind, amRb.Subjects[0].Kind)
	require.Equal(t, "monitoring-plugin", amRb.Subjects[0].Name)
	require.Equal(t, "openshift-monitoring", amRb.Subjects[0].Namespace)

	uwmRole, err := f.MonitoringPluginUserWorkloadRole()
	require.NoError(t, err)
	require.Equal(t, "monitoring-plugin", uwmRole.Name)
	require.Equal(t, "openshift-user-workload-monitoring", uwmRole.Namespace)
	require.ElementsMatch(t, []string{
		"route.openshift.io|routes|alertmanager-user-workload|get",
	}, formatRules(uwmRole.Rules))

	uwmRb, err := f.MonitoringPluginUserWorkloadRoleBinding()
	require.NoError(t, err)
	require.Equal(t, "openshift-user-workload-monitoring", uwmRb.Namespace)
	require.Equal(t, "monitoring-plugin", uwmRb.RoleRef.Name)
	require.Equal(t, "Role", uwmRb.RoleRef.Kind)
	require.Len(t, uwmRb.Subjects, 1)
	require.Equal(t, rbacv1.ServiceAccountKind, uwmRb.Subjects[0].Kind)
	require.Equal(t, "monitoring-plugin", uwmRb.Subjects[0].Name)
	require.Equal(t, "openshift-monitoring", uwmRb.Subjects[0].Namespace)
}

func TestPrometheusOperatorAdmissionWebhookConfiguration(t *testing.T) {
	c, err := NewConfigFromString(`prometheusOperator:
  nodeSelector:
    type: master
`)

	c.SetImages(map[string]string{
		"prometheus-operator-admission-webhook": "docker.io/openshift/origin-prometheus-operator-admission-webhook:latest",
	})

	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name                     string
		apiServerConfig          *APIServerConfig
		expectedMinTLSVersionArg string
		expectedTLSCiphersArg    string
	}{
		{
			name:                     "default API server config",
			apiServerConfig:          NewAPIServerConfig(nil),
			expectedMinTLSVersionArg: "--web.tls-min-version=VersionTLS12",
			expectedTLSCiphersArg:    "--web.tls-cipher-suites=TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		},
		{
			name: "API server config with modern TLS profile",
			apiServerConfig: NewAPIServerConfig(&configv1.APIServer{
				Spec: configv1.APIServerSpec{
					TLSSecurityProfile: &configv1.TLSSecurityProfile{
						Type: configv1.TLSProfileModernType,
					},
				},
			}),
			expectedMinTLSVersionArg: "--web.tls-min-version=VersionTLS13",
			expectedTLSCiphersArg:    "--web.tls-cipher-suites=TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256",
		},
		{
			name: "API server config with custom TLS profile",
			apiServerConfig: NewAPIServerConfig(&configv1.APIServer{
				Spec: configv1.APIServerSpec{
					TLSSecurityProfile: &configv1.TLSSecurityProfile{
						Type: configv1.TLSProfileCustomType,
						Custom: &configv1.CustomTLSProfile{
							TLSProfileSpec: configv1.TLSProfileSpec{
								MinTLSVersion: configv1.VersionTLS12,
								Ciphers:       []string{"TLS_AES_128_GCM_SHA256"},
							},
						},
					},
				},
			}),
			expectedMinTLSVersionArg: "--web.tls-min-version=VersionTLS12",
			expectedTLSCiphersArg:    "--web.tls-cipher-suites=TLS_AES_128_GCM_SHA256",
		},
		{
			name: "API server config with custom TLS profile and TLS 1.1",
			apiServerConfig: NewAPIServerConfig(&configv1.APIServer{
				Spec: configv1.APIServerSpec{
					TLSSecurityProfile: &configv1.TLSSecurityProfile{
						Type: configv1.TLSProfileCustomType,
						Custom: &configv1.CustomTLSProfile{
							TLSProfileSpec: configv1.TLSProfileSpec{
								MinTLSVersion: configv1.VersionTLS11,
								Ciphers:       []string{"TLS_AES_128_GCM_SHA256"},
							},
						},
					},
				},
			}),
			// The operator admission webhook doesn't support TLS version < 1.2.
			expectedMinTLSVersionArg: "--web.tls-min-version=VersionTLS12",
			expectedTLSCiphersArg:    "--web.tls-cipher-suites=TLS_AES_128_GCM_SHA256",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), tc.apiServerConfig, &configv1.Console{})
			d, err := f.PrometheusOperatorAdmissionWebhookDeployment()
			if err != nil {
				t.Fatal(err)
			}

			if len(d.Spec.Template.Spec.NodeSelector) == 0 {
				t.Fatal("expected node selector to be present, got none")
			}

			if got := d.Spec.Template.Spec.NodeSelector["type"]; got != "master" {
				t.Fatalf("expected node selector to be master, got %q", got)
			}

			webTLSCipherSuitesArg := ""
			webTLSVersionArg := ""
			for _, container := range d.Spec.Template.Spec.Containers {
				switch container.Name {
				case "prometheus-operator-admission-webhook":
					if container.Image != "docker.io/openshift/origin-prometheus-operator-admission-webhook:latest" {
						t.Fatalf("%s image incorrectly configured", container.Name)
					}

					webTLSCipherSuitesArg = getContainerArgValue(d.Spec.Template.Spec.Containers, PrometheusOperatorWebTLSCipherSuitesFlag, container.Name)
					webTLSVersionArg = getContainerArgValue(d.Spec.Template.Spec.Containers, PrometheusOperatorWebTLSMinTLSVersionFlag, container.Name)
				}
			}

			require.Equal(t, tc.expectedMinTLSVersionArg, webTLSVersionArg)
			require.Equal(t, tc.expectedTLSCiphersArg, webTLSCipherSuitesArg)

			d2, err := f.PrometheusOperatorAdmissionWebhookDeployment()
			if err != nil {
				t.Fatal(err)
			}

			if !reflect.DeepEqual(d, d2) {
				t.Fatal("expected PrometheusOperatorDeployment to be an idempotent function")
			}
		})
	}
}

func TestPrometheusOperatorAdmissionWebhookOwnConfiguration(t *testing.T) {
	c, err := NewConfigFromString(`
prometheusOperatorAdmissionWebhook:
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  topologySpreadConstraints:
    - maxSkew: 1
      topologyKey: type
      whenUnsatisfiable: DoNotSchedule
      labelSelector:
        matchLabels:
          foo: bar
`)
	if err != nil {
		t.Fatal(err)
	}

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	d, err := f.PrometheusOperatorAdmissionWebhookDeployment()
	if err != nil {
		t.Fatal(err)
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("prometheus-operator-admission-webhook topology spread constraints MaxSkew not configured correctly")
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("prometheus-operator-admission-webhook topology spread constraints WhenUnsatisfiable not configured correctly")
	}

	for _, container := range d.Spec.Template.Spec.Containers {
		switch container.Name {
		case "prometheus-operator-admission-webhook":
			if !reflect.DeepEqual(container.Resources, *f.config.ClusterMonitoringConfiguration.PrometheusOperatorAdmissionWebhookConfig.Resources) {
				t.Fatalf("%s resources incorrectly configured", container.Name)
			}
		}
	}
}

func getContainerArgValue(containers []v1.Container, argFlag string, containerName string) string {
	for _, container := range containers {
		if container.Name == containerName {
			arg, ok := getArgValue(container, argFlag)
			if ok {
				return arg.original
			}
		}
	}
	return ""
}

type argValue struct {
	key      string
	value    string
	original string
}

// returns the value of the container arg if found or false
func getArgValue(container v1.Container, flag string) (argValue, bool) {
	for _, arg := range container.Args {
		if strings.HasPrefix(arg, flag) {
			parts := strings.Split(arg, "=")
			return argValue{
				key:      parts[0],
				value:    parts[1],
				original: arg,
			}, true
		}
	}
	return argValue{}, false
}

func argumentPresent(container v1.Container, flag string) bool {
	for _, arg := range container.Args {
		if arg == flag {
			return true
		}
	}
	return false
}

func TestPrometheusK8sRemoteWriteClusterIDRelabel(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		config                            func() *Config
		expectedRemoteWriteRelabelConfigs [][]monv1.RelabelConfig
	}{
		{
			name: "simple remote write",

			config: func() *Config {
				c := mustDefaultConfig()

				c.ClusterMonitoringConfiguration.PrometheusK8sConfig.RemoteWrite = []RemoteWriteSpec{{URL: "http://custom"}}

				return c
			},

			expectedRemoteWriteRelabelConfigs: [][]monv1.RelabelConfig{
				{
					{
						TargetLabel: "__tmp_openshift_cluster_id__",
						Replacement: ptr.To(""),
					},
					{
						Regex:  "__tmp_openshift_cluster_id__",
						Action: "labeldrop",
					},
				},
			},
		},
		{
			name: "simple remote write with relabel config",

			config: func() *Config {
				c := mustDefaultConfig()

				c.ClusterMonitoringConfiguration.PrometheusK8sConfig.RemoteWrite = []RemoteWriteSpec{
					{
						URL: "http://custom",
						WriteRelabelConfigs: []monv1.RelabelConfig{
							{
								SourceLabels: []monv1.LabelName{"__tmp_openshift_cluster_id__"},
								TargetLabel:  "cluster",
							},
						},
					},
				}

				return c
			},

			expectedRemoteWriteRelabelConfigs: [][]monv1.RelabelConfig{
				{
					{
						TargetLabel: "__tmp_openshift_cluster_id__",
						Replacement: ptr.To(""),
					},
					{
						SourceLabels: []monv1.LabelName{"__tmp_openshift_cluster_id__"},
						TargetLabel:  "cluster",
					},
					{
						Regex:  "__tmp_openshift_cluster_id__",
						Action: "labeldrop",
					},
				},
			},
		},
		{
			name: "multiple remote write with relabel config",

			config: func() *Config {
				c := mustDefaultConfig()

				c.ClusterMonitoringConfiguration.PrometheusK8sConfig.RemoteWrite = []RemoteWriteSpec{
					{
						URL: "http://custom",
						WriteRelabelConfigs: []monv1.RelabelConfig{
							{
								SourceLabels: []monv1.LabelName{"__tmp_openshift_cluster_id__"},
								TargetLabel:  "cluster",
							},
						},
					},
					{
						URL: "http://other_custom",
						WriteRelabelConfigs: []monv1.RelabelConfig{
							{
								SourceLabels: []monv1.LabelName{"__tmp_openshift_cluster_id__"},
								TargetLabel:  "some_other_label",
							},
							{
								TargetLabel: "unrelated_to_cluster_id",
								Replacement: ptr.To("some_value"),
							},
						},
					},
				}

				return c
			},

			expectedRemoteWriteRelabelConfigs: [][]monv1.RelabelConfig{
				{
					{
						TargetLabel: "__tmp_openshift_cluster_id__",
						Replacement: ptr.To(""),
					},
					{
						SourceLabels: []monv1.LabelName{"__tmp_openshift_cluster_id__"},
						TargetLabel:  "cluster",
					},
					{
						Regex:  "__tmp_openshift_cluster_id__",
						Action: "labeldrop",
					},
				},
				{
					{
						TargetLabel: "__tmp_openshift_cluster_id__",
						Replacement: ptr.To(""),
					},
					{
						SourceLabels: []monv1.LabelName{"__tmp_openshift_cluster_id__"},
						TargetLabel:  "some_other_label",
					},
					{
						TargetLabel: "unrelated_to_cluster_id",
						Replacement: ptr.To("some_value"),
					},
					{
						Regex:  "__tmp_openshift_cluster_id__",
						Action: "labeldrop",
					},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.config()

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			p, err := f.PrometheusK8s(
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}

			var got [][]monv1.RelabelConfig
			for _, rw := range p.Spec.RemoteWrite {
				got = append(got, rw.WriteRelabelConfigs)
			}

			if !reflect.DeepEqual(got, tc.expectedRemoteWriteRelabelConfigs) {
				t.Errorf("want remote write relabel config %v, got %v", tc.expectedRemoteWriteRelabelConfigs, got)
			}
		})
	}
}

func TestPrometheusK8sRemoteWriteURLs(t *testing.T) {
	telemetrySecret := &v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "telemetry",
			Namespace: "openshift-monitoring",
		},
	}
	for _, tc := range []struct {
		name                    string
		config                  func() *Config
		telemetrySecret         *v1.Secret
		expectedRemoteWriteURLs []string
	}{
		{
			name: "default config",

			config: func() *Config {
				c := mustDefaultConfig()
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.ClusterID = "123"
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.Token = "secret"

				return c
			},

			expectedRemoteWriteURLs: nil,
		},
		{
			name: "legacy telemetry and custom remote write",

			config: func() *Config {
				c := mustDefaultConfig()
				c.ClusterMonitoringConfiguration.PrometheusK8sConfig.RemoteWrite = []RemoteWriteSpec{{URL: "http://custom"}}
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.ClusterID = "123"
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.Token = "secret"

				return c
			},

			expectedRemoteWriteURLs: []string{
				"http://custom",
			},
		},
		{
			name: "remote write telemetry",

			config: func() *Config {
				c := mustDefaultConfig()
				c.SetRemoteWrite(true)
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.ClusterID = "123"
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.Token = "secret"

				return c
			},
			telemetrySecret: telemetrySecret,

			expectedRemoteWriteURLs: []string{
				"https://infogw.api.openshift.com/metrics/v1/receive",
			},
		},
		{
			name: "remote write telemetry and custom remote write",

			config: func() *Config {
				c := mustDefaultConfig()
				c.SetRemoteWrite(true)
				c.ClusterMonitoringConfiguration.PrometheusK8sConfig.RemoteWrite = []RemoteWriteSpec{{URL: "http://custom"}}
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.ClusterID = "123"
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.Token = "secret"

				return c
			},
			telemetrySecret: telemetrySecret,

			expectedRemoteWriteURLs: []string{
				"http://custom",
				"https://infogw.api.openshift.com/metrics/v1/receive",
			},
		},
		{
			name: "remote write telemetry with custom url and custom remote write",

			config: func() *Config {
				c := mustDefaultConfig()
				c.SetRemoteWrite(true)
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.TelemeterServerURL = "http://custom-telemeter"
				c.ClusterMonitoringConfiguration.PrometheusK8sConfig.RemoteWrite = []RemoteWriteSpec{{URL: "http://custom-remote-write"}}
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.ClusterID = "123"
				c.ClusterMonitoringConfiguration.TelemeterClientConfig.Token = "secret"

				return c
			},
			telemetrySecret: telemetrySecret,

			expectedRemoteWriteURLs: []string{
				"http://custom-remote-write",
				"http://custom-telemeter",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.config()

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			p, err := f.PrometheusK8s(
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				tc.telemetrySecret,
			)
			if err != nil {
				t.Fatal(err)
			}

			var got []string
			for _, rw := range p.Spec.RemoteWrite {
				got = append(got, string(rw.URL))
			}
			sort.Strings(got)
			sort.Strings(tc.expectedRemoteWriteURLs)

			if !reflect.DeepEqual(got, tc.expectedRemoteWriteURLs) {
				t.Errorf("want remote write URLs %v, got %v", tc.expectedRemoteWriteURLs, got)
			}
		})
	}
}

func TestPrometheusK8sRemoteWriteOauth2(t *testing.T) {
	expectedOauth2Config := monv1.OAuth2{
		ClientID: monv1.SecretOrConfigMap{
			Secret: &v1.SecretKeySelector{
				LocalObjectReference: v1.LocalObjectReference{
					Name: "oauth2-credentials",
				},
				Key: "id",
			},
		},
		ClientSecret: v1.SecretKeySelector{
			LocalObjectReference: v1.LocalObjectReference{
				Name: "oauth2-credentials",
			},
			Key: "secret",
		},
		TokenURL: "https://example.com/oauth2/token",
		Scopes:   []string{"scope1", "scope2"},
		EndpointParams: map[string]string{
			"param1": "value1",
			"param2": "value2",
		},
	}
	expectedOauth2Config.ProxyFromEnvironment = ptr.To(true)
	c, err := NewConfigFromString(`prometheusK8s:
  remoteWrite:
    - url: https://test.remotewrite.com/api/write
      remoteTimeout: 30s
      oauth2:
        clientId:
          secret:
            name: oauth2-credentials
            key: id
        clientSecret:
          name: oauth2-credentials
          key: secret
        tokenUrl: https://example.com/oauth2/token
        scopes:
          - scope1
          - scope2
        endpointParams:
          param1: value1
          param2: value2
        proxyFromEnvironment: true
`)
	if err != nil {
		t.Fatal(err)
	}

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	p, err := f.PrometheusK8s(
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
		nil,
	)
	require.NoError(t, err)
	require.Equal(t, string(p.Spec.RemoteWrite[0].URL), "https://test.remotewrite.com/api/write")
	require.Equal(t, p.Spec.RemoteWrite[0].OAuth2, &expectedOauth2Config)
}
func TestRemoteWriteAuthorizationConfig(t *testing.T) {
	for _, tc := range []struct {
		name    string
		config  string
		checkFn []func(*testing.T, monv1.RemoteWriteSpec)
	}{
		{
			name: "basic authentication configuration",
			config: `prometheusK8s:
  remoteWrite:
  - url: "https://basicAuth.remotewrite.com/api/write"
    basicAuth:
      username:
        name: remoteWriteAuth
        key: user
      password:
        name: remoteWriteAuth
        key: password
`,
			checkFn: []func(*testing.T, monv1.RemoteWriteSpec){
				func(t *testing.T, target monv1.RemoteWriteSpec) {
					if target.BasicAuth.Username.Name != "remoteWriteAuth" {
						t.Fatalf("Name field not correct in section RemoteWriteSpec.BasicAuth.Username expected 'remoteWriteAuth', got %s", target.BasicAuth.Username.Name)
					}
					if target.BasicAuth.Username.Key != "user" {
						t.Fatalf("Key field not correct in section RemoteWriteSpec.BasicAuth.Username expected 'user', got %s", target.BasicAuth.Username.Key)
					}
					if target.BasicAuth.Password.Name != "remoteWriteAuth" {
						t.Fatalf("Name field not correct in section RemoteWriteSpec.BasicAuth.Password expected 'remoteWriteAuth', got %s", target.BasicAuth.Password.Name)
					}
					if target.BasicAuth.Password.Key != "password" {
						t.Fatalf("Key field not correct in section RemoteWriteSpec.BasicAuth.Password expected 'password', got %s", target.BasicAuth.Password.Key)
					}
				},
			},
		},
		{
			name: "bearerTokenFile authentication configuration",
			config: `prometheusK8s:
  remoteWrite:
  - url: "https://bearerTokenFile.remotewrite.com/api/write"
    bearerTokenFile: "/secret/remoteWriteAuth"
`,
			checkFn: []func(*testing.T, monv1.RemoteWriteSpec){
				func(t *testing.T, target monv1.RemoteWriteSpec) {
					if target.BearerTokenFile != "/secret/remoteWriteAuth" {
						t.Fatalf("BearerTokenFile field not correct in section RemoteWriteSpec expected '/secret/remoteWriteAuth', got %s", target.BearerTokenFile)
					}
				},
			},
		},
		{
			name: "authorization authentication configuration",
			config: `prometheusK8s:
  remoteWrite:
  - url: "https://authorization.remotewrite.com/api/write"
    authorization:
      type: Bearer
      credentials:
        name: remoteWriteAuth
        key: token
`,
			checkFn: []func(*testing.T, monv1.RemoteWriteSpec){
				func(t *testing.T, target monv1.RemoteWriteSpec) {
					if target.Authorization.Type != "Bearer" {
						t.Fatalf("Bearer field not correct in section RemoteWriteSpec expected 'Bearer', got %s", target.Authorization.Type)
					}
					if target.Authorization.Credentials.Name != "remoteWriteAuth" {
						t.Fatalf("Name field not correct in section RemoteWriteSpec.Authorization.Credentials expected 'remoteWriteAuth', got %s", target.Authorization.Credentials.Name)
					}
					if target.Authorization.Credentials.Key != "token" {
						t.Fatalf("Key field not correct in section RemoteWriteSpec.Authorization.Credentials expected 'token', got %s", target.Authorization.Credentials.Key)
					}
				},
			},
		},
		{
			name: "sigv4 authentication configuration",
			config: `prometheusK8s:
  remoteWrite:
  - url: "https://authorization.remotewrite.com/api/write"
    sigv4:
      region: eu
      accessKey:
        name: aws-credentials
        key: access
      secretKey:
        name: aws-credentials
        key: secret
      profile: "SomeProfile"
      roleArn: "SomeRoleArn"
`,
			checkFn: []func(*testing.T, monv1.RemoteWriteSpec){
				func(t *testing.T, target monv1.RemoteWriteSpec) {
					if target.Sigv4.Region != "eu" {
						t.Fatalf("Region field not correct in section RemoteWriteSpec.Sigv4 expected 'eu', got %s", target.Sigv4.Region)
					}
					if target.Sigv4.AccessKey.Name != "aws-credentials" {
						t.Fatalf("Name field not correct in section RemoteWriteSpec.Sigv4.AccessKey expected 'aws-credentials', got %s", target.Sigv4.AccessKey.Name)
					}
					if target.Sigv4.AccessKey.Key != "access" {
						t.Fatalf("Key field not correct in section RemoteWriteSpec.Sigv4.AccessKey expected 'access', got %s", target.Sigv4.AccessKey.Key)
					}
					if target.Sigv4.SecretKey.Name != "aws-credentials" {
						t.Fatalf("Name field not correct in section RemoteWriteSpec.Sigv4.SecretKey expected 'aws-credentials', got %s", target.Sigv4.SecretKey.Name)
					}
					if target.Sigv4.SecretKey.Key != "secret" {
						t.Fatalf("Key field not correct in section RemoteWriteSpec.Sigv4.SecretKey expected 'secret', got %s", target.Sigv4.SecretKey.Key)
					}
					if target.Sigv4.Profile != "SomeProfile" {
						t.Fatalf("Profile field not correct in section RemoteWriteSpec.Sigv4 expected 'SomeProfile', got %s", target.Sigv4.Profile)
					}
					if target.Sigv4.RoleArn != "SomeRoleArn" {
						t.Fatalf("RoleArn field not correct in section RemoteWriteSpec.Sigv4 expected 'SomeRoleArn', got %s", target.Sigv4.RoleArn)
					}
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewConfigFromString(tc.config)
			if err != nil {
				t.Fatal(err)
			}
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			p, err := f.PrometheusK8s(
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Spec.RemoteWrite) != len(tc.checkFn) {
				t.Fatalf("got %d check functions but only %d RemoteWrite targets", len(tc.checkFn), len(p.Spec.RemoteWrite))
			}

			for i, target := range p.Spec.RemoteWrite {
				tc.checkFn[i](t, target)
			}
		})

	}
}

func TestRemoteWriteMessageVersion(t *testing.T) {
	for _, tc := range []struct {
		name            string
		messageVersion  string
		expectedVersion *monv1.RemoteWriteMessageVersion
	}{
		{
			name:           "defaults to V1.0 when not set",
			messageVersion: "",
		},
		{
			name:            "V1.0 is passed through",
			messageVersion:  "V1.0",
			expectedVersion: new(monv1.RemoteWriteMessageVersion1_0),
		},
		{
			name:            "V2.0 is passed through",
			messageVersion:  "V2.0",
			expectedVersion: new(monv1.RemoteWriteMessageVersion2_0),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewConfigFromString("")
			require.NoError(t, err)
			c.ClusterMonitoringConfiguration.PrometheusK8sConfig.RemoteWrite = []RemoteWriteSpec{
				{URL: "http://remote", MessageVersion: tc.messageVersion},
			}
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			p, err := f.PrometheusK8s(
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				nil,
			)
			require.NoError(t, err)
			require.Len(t, p.Spec.RemoteWrite, 1)
			if tc.expectedVersion == nil {
				require.Nil(t, p.Spec.RemoteWrite[0].MessageVersion)
			} else {
				require.NotNil(t, p.Spec.RemoteWrite[0].MessageVersion)
				require.Equal(t, *tc.expectedVersion, *p.Spec.RemoteWrite[0].MessageVersion)
			}
		})
	}
}

func TestPrometheusRemoteWriteProxy(t *testing.T) {
	// This is not required, as the configuration is overridden below, set to maintain consistency.
	config := func() *Config {
		c, err := NewConfigFromString(`
enableUserWorkload: true
`)
		require.NoError(t, err)
		c.ClusterMonitoringConfiguration.PrometheusK8sConfig.RemoteWrite = []RemoteWriteSpec{{URL: "http://custom1"}}
		c.UserWorkloadConfiguration.Prometheus.RemoteWrite = []RemoteWriteSpec{{URL: "http://custom2"}}
		return c
	}

	for _, tc := range []struct {
		name                        string
		proxyReader                 ProxyReader
		expectedRemoteWriteProxyURL *string
		expectedRemoteWriteNoProxy  *string
	}{
		{
			name:        "no proxy",
			proxyReader: &fakeProxyReader{},
		},
		{
			name:                        "HTTP proxy",
			proxyReader:                 &fakeProxyReader{httpProxy: "http://my-proxy"},
			expectedRemoteWriteProxyURL: ptr.To("http://my-proxy"),
		},
		{
			name:                        "HTTP proxy & noProxy",
			proxyReader:                 &fakeProxyReader{httpProxy: "http://my-proxy", noProxy: ".foo.bar,.svc.localhost"},
			expectedRemoteWriteProxyURL: ptr.To("http://my-proxy"),
			expectedRemoteWriteNoProxy:  ptr.To(".foo.bar,.svc.localhost"),
		},
		{
			name:                        "HTTPS proxy",
			proxyReader:                 &fakeProxyReader{httpsProxy: "https://my-secured-proxy"},
			expectedRemoteWriteProxyURL: ptr.To("https://my-secured-proxy"),
		},
		{
			name:                        "HTTPS proxy & noProxy",
			proxyReader:                 &fakeProxyReader{httpsProxy: "https://my-secured-proxy", noProxy: ".us-east-2.compute.internal,10.0.0.0/16"},
			expectedRemoteWriteProxyURL: ptr.To("https://my-secured-proxy"),
			expectedRemoteWriteNoProxy:  ptr.To(".us-east-2.compute.internal,10.0.0.0/16"),
		},
		{
			name:                        "HTTP & HTTPS proxy",
			proxyReader:                 &fakeProxyReader{httpProxy: "http://my-proxy", httpsProxy: "https://my-secured-proxy"},
			expectedRemoteWriteProxyURL: ptr.To("https://my-secured-proxy"),
		},
		{
			name:                        "HTTP & HTTPS proxy & noProxy",
			proxyReader:                 &fakeProxyReader{httpProxy: "http://my-proxy", httpsProxy: "https://my-secured-proxy", noProxy: ".foo.bar,.sv.localhost"},
			expectedRemoteWriteProxyURL: ptr.To("https://my-secured-proxy"),
			expectedRemoteWriteNoProxy:  ptr.To(".foo.bar,.sv.localhost"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", config(), defaultInfrastructureReader(), tc.proxyReader, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			platformProm, err := f.PrometheusK8s(
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				nil,
			)
			require.NoError(t, err)
			require.NoError(t, err)
			require.Len(t, platformProm.Spec.RemoteWrite, 1)
			require.Equal(t, tc.expectedRemoteWriteProxyURL, platformProm.Spec.RemoteWrite[0].ProxyConfig.ProxyURL)
			require.Equal(t, tc.expectedRemoteWriteNoProxy, platformProm.Spec.RemoteWrite[0].ProxyConfig.NoProxy)

			uwmPrometheus, err := f.PrometheusUserWorkload(&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "bar"}})
			require.NoError(t, err)
			require.Len(t, uwmPrometheus.Spec.RemoteWrite, 1)
			require.Equal(t, tc.expectedRemoteWriteProxyURL, uwmPrometheus.Spec.RemoteWrite[0].ProxyConfig.ProxyURL)
			require.Equal(t, tc.expectedRemoteWriteNoProxy, uwmPrometheus.Spec.RemoteWrite[0].ProxyConfig.NoProxy)
		})
	}
}

func TestPrometheusK8sConfiguration(t *testing.T) {
	c, err := NewConfigFromString(`prometheusK8s:
  retention: 25h
  nodeSelector:
    type: master
  tolerations:
  - effect: PreferNoSchedule
    operator: Exists
  volumeClaimTemplate:
    spec:
      resources:
        requests:
          storage: 15Gi
  topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: type
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        foo: bar
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  externalLabels:
    datacenter: eu-west
  remoteWrite:
  - url: "https://test.remotewrite.com/api/write"
  queryLogFile: /tmp/test
`)
	require.NoError(t, err)

	c.SetImages(map[string]string{
		"prometheus":       "docker.io/openshift/origin-prometheus:latest",
		"kube-rbac-proxy":  "docker.io/openshift/origin-kube-rbac-proxy:latest",
		"prom-label-proxy": "docker.io/openshift/origin-prom-label-proxy:latest",
	})

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{Status: configv1.ConsoleStatus{ConsoleURL: "https://console-openshift-console.apps.foo.devcluster.openshift.com"}})
	p, err := f.PrometheusK8s(
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	if p.Spec.Retention != "25h" {
		t.Fatal("Retention is not configured correctly")
	}

	if *p.Spec.Image != "docker.io/openshift/origin-prometheus:latest" {
		t.Fatal("Prometheus image is not configured correctly")
	}

	if p.Spec.EnforcedBodySizeLimit != "" {
		t.Fatal("EnforcedBodySizeLimit is not set to empty by default")
	}

	if !reflect.DeepEqual(p.Spec.Resources, *f.config.ClusterMonitoringConfiguration.PrometheusK8sConfig.Resources) {
		t.Fatal("Resources are not configured correctly")
	}

	kubeRbacProxyTLSCipherSuitesArg := ""
	kubeRbacProxyMinTLSVersionArg := ""

	for _, container := range p.Spec.Containers {
		switch container.Name {
		case "kube-rbac-proxy-web":
			if container.Image != "docker.io/openshift/origin-kube-rbac-proxy:latest" {
				t.Fatalf("image for %s is not configured correctly: %s", container.Name, container.Image)
			}
			kubeRbacProxyTLSCipherSuitesArg = getContainerArgValue(p.Spec.Containers, KubeRbacProxyTLSCipherSuitesFlag, container.Name)
			kubeRbacProxyMinTLSVersionArg = getContainerArgValue(p.Spec.Containers, KubeRbacProxyMinTLSVersionFlag, container.Name)

		case "prometheus":
			volumeName := "prometheus-trusted-ca-bundle"
			if !volumeConfigured(p.Spec.Volumes, volumeName) {
				t.Fatalf("trusted CA bundle volume for %s is not configured correctly", container.Name)
			}
			if !volumeMountsConfigured(container.VolumeMounts, volumeName) {
				t.Fatalf("trusted CA bundle volume mount for %s is not configured correctly", container.Name)
			}
		}
	}

	expectedKubeRbacProxyTLSCipherSuitesArg := fmt.Sprintf("%s%s",
		KubeRbacProxyTLSCipherSuitesFlag,
		strings.Join(crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), ","))

	if expectedKubeRbacProxyTLSCipherSuitesArg != kubeRbacProxyTLSCipherSuitesArg {
		t.Fatalf("incorrect TLS ciphers, \n got %s, \nwant %s", kubeRbacProxyTLSCipherSuitesArg, expectedKubeRbacProxyTLSCipherSuitesArg)
	}

	expectedKubeRbacProxyMinTLSVersionArg := fmt.Sprintf("%s%s",
		KubeRbacProxyMinTLSVersionFlag, APIServerDefaultMinTLSVersion)
	if expectedKubeRbacProxyMinTLSVersionArg != kubeRbacProxyMinTLSVersionArg {
		t.Fatalf("incorrect TLS version \n got %s, \nwant %s", kubeRbacProxyMinTLSVersionArg, expectedKubeRbacProxyMinTLSVersionArg)
	}

	if p.Spec.Tolerations[0].Effect != "PreferNoSchedule" {
		t.Fatal("Prometheus toleration effect not configured correctly")
	}
	if p.Spec.Tolerations[0].Operator != "Exists" {
		t.Fatal("Prometheus toleration effect not configured correctly")
	}

	if p.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("Prometheus topology spread constraints MaxSkew not configured correctly")
	}

	if p.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("Prometheus topology spread constraints WhenUnsatisfiable not configured correctly")
	}

	if p.Spec.ExternalLabels["datacenter"] != "eu-west" {
		t.Fatal("Prometheus external labels are not configured correctly")
	}

	if p.Spec.AdditionalAlertManagerConfigs != nil {
		t.Fatal("additionalAlertmanagerConfigs should not be set")
	}

	storageRequest := p.Spec.Storage.VolumeClaimTemplate.Spec.Resources.Requests[v1.ResourceStorage]
	storageRequestPtr := &storageRequest
	if storageRequestPtr.String() != "15Gi" {
		t.Fatal("Prometheus volumeClaimTemplate not configured correctly, expected 15Gi storage request, but found", storageRequestPtr.String())
	}

	if p.Spec.RemoteWrite[0].URL != "https://test.remotewrite.com/api/write" {
		t.Fatal("Prometheus remote-write is not configured correctly")
	}

	if p.Spec.QueryLogFile != "/tmp/test" {
		t.Fatal("Prometheus query log is not configured correctly")
	}

	expectedExternalURL := "https://console-openshift-console.apps.foo.devcluster.openshift.com/monitoring"
	if p.Spec.ExternalURL != expectedExternalURL {
		t.Fatalf("Prometheus external URL is not configured correctly, expected %s, but got %s", expectedExternalURL, p.Spec.ExternalURL)
	}

	require.Equal(t, "TLS12", string(*p.Spec.Thanos.GRPCServerTLSConfig.SafeTLSConfig.MinVersion))
	require.Equal(t, crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), p.Spec.Thanos.GRPCServerTLSConfig.CipherSuites)
	require.Equal(t, []string{"X25519MLKEM768", "X25519", "CurveP256", "CurveP384"}, p.Spec.Thanos.GRPCServerTLSConfig.Curves)
}

func TestPrometheusThanosSidecarGRPCCipherSuites(t *testing.T) {
	for _, tc := range []struct {
		name        string
		profile     *configv1.TLSSecurityProfile
		expected    []string
		expectedErr bool
	}{
		{
			name:    "old profile excludes insecure ciphers",
			profile: &configv1.TLSSecurityProfile{Type: configv1.TLSProfileOldType},
			expected: []string{
				"TLS_AES_128_GCM_SHA256",
				"TLS_AES_256_GCM_SHA384",
				"TLS_CHACHA20_POLY1305_SHA256",
				"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
				"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
				"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
				"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
				"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
				"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
				"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
				"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
			},
		},
		{
			name: "custom profile preserves supported cipher order",
			profile: &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileCustomType,
				Custom: &configv1.CustomTLSProfile{TLSProfileSpec: configv1.TLSProfileSpec{
					Ciphers: []string{
						"ECDHE-RSA-AES128-SHA",
						"ECDHE-RSA-AES256-GCM-SHA384",
						"AES128-SHA",
						"ECDHE-RSA-AES128-GCM-SHA256",
					},
					MinTLSVersion: configv1.VersionTLS12,
				}},
			},
			expected: []string{
				"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
				"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
				"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			},
		},
		{
			name: "custom profile with no supported ciphers",
			profile: &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileCustomType,
				Custom: &configv1.CustomTLSProfile{TLSProfileSpec: configv1.TLSProfileSpec{
					Ciphers:       []string{"AES128-SHA"},
					MinTLSVersion: configv1.VersionTLS12,
				}},
			},
			expectedErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, prom := range []struct {
				name string
				get  func(*Factory) (*monv1.Prometheus, error)
			}{
				{
					name: "platform monitoring",
					get: func(f *Factory) (*monv1.Prometheus, error) {
						return f.PrometheusK8s(&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "grpc-tls"}}, nil)
					},
				},
				{
					name: "user workload monitoring",
					get: func(f *Factory) (*monv1.Prometheus, error) {
						return f.PrometheusUserWorkload(&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "grpc-tls"}})
					},
				},
			} {
				t.Run(prom.name, func(t *testing.T) {
					f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), newApiserverConfig(tc.profile), &configv1.Console{})
					p, err := prom.get(f)
					if tc.expectedErr {
						require.Error(t, err)
						return
					}
					require.NoError(t, err)
					require.Equal(t, tc.expected, p.Spec.Thanos.GRPCServerTLSConfig.CipherSuites)
				})
			}
		})
	}
}

func TestPrometheusUserWorkloadConfiguration(t *testing.T) {
	c := mustDefaultConfig()

	uwc, err := NewUserConfigFromString(`prometheus:
  scrapeInterval: 15s
  evaluationInterval: 15s
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: type
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        foo: bar
  externalLabels:
    foo: bar
    oof: rab`)

	c.UserWorkloadConfiguration = uwc
	if err != nil {
		t.Fatal(err)
	}
	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	p, err := f.PrometheusUserWorkload(
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
	)
	if err != nil {
		t.Fatal(err)
	}

	if p.Spec.ScrapeInterval != "15s" {
		t.Fatal("Prometheus UWM scrapeInterval not configured correctly")
	}

	if p.Spec.EvaluationInterval != "15s" {
		t.Fatal("Prometheus UWM evaluationInterval not configured correctly")
	}

	if p.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("Prometheus UWM spread constraints MaxSkew not configured correctly")
	}

	if p.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("Prometheus UWM spread constraints WhenUnsatisfiable not configured correctly")
	}

	if !reflect.DeepEqual(*f.config.UserWorkloadConfiguration.Prometheus.Resources, p.Spec.Resources) {
		t.Fatal("Prometheus UWM resources not configured correctly")
	}

	var container *v1.Container
	for i := range p.Spec.Containers {
		if p.Spec.Containers[i].Name == "prometheus" {
			container = &p.Spec.Containers[i]
			break
		}
	}

	if container == nil {
		t.Fatalf("could not find container 'prometheus'")
	}

	var volumeName = "prometheus-user-workload-trusted-ca-bundle"
	if !volumeConfigured(p.Spec.Volumes, volumeName) {
		t.Fatalf("trusted CA bundle volume for %s is not configured correctly", container.Name)
	}

	if !volumeMountsConfigured(container.VolumeMounts, volumeName) {
		t.Fatalf("trusted CA bundle volume mount for %s is not configured correctly", container.Name)
	}

	// The FallbackScrapeProtocol default scrape class is set as expected.
	require.Len(t, p.Spec.ScrapeClasses, 1)
	require.Equal(t, p.Spec.ScrapeClasses[0].Default, ptr.To(true))
	require.Equal(t, p.Spec.ScrapeClasses[0].FallbackScrapeProtocol, ptr.To(monv1.PrometheusText1_0_0))

	require.Equal(t, p.Spec.ExternalLabels, map[string]string{"foo": "bar", "oof": "rab"})

	require.Equal(t, "TLS12", string(*p.Spec.Thanos.GRPCServerTLSConfig.SafeTLSConfig.MinVersion))
	require.Equal(t, crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), p.Spec.Thanos.GRPCServerTLSConfig.CipherSuites)
	require.Equal(t, []string{"X25519MLKEM768", "X25519", "CurveP256", "CurveP384"}, p.Spec.Thanos.GRPCServerTLSConfig.Curves)
}

func TestPrometheusQueryLogFileConfig(t *testing.T) {
	for _, tc := range []struct {
		name             string
		queryLogFilePath string
		expected         string
		errExpected      bool
		volumeExpected   bool
	}{
		{
			name:             "basic config",
			queryLogFilePath: "/tmp/query.log",
			expected:         "/tmp/query.log",
			errExpected:      false,
			volumeExpected:   true,
		},
		{
			name:             "query log file on the TSDB storage volume",
			queryLogFilePath: "/prometheus/query.log",
			expected:         "/prometheus/query.log",
			errExpected:      false,
			volumeExpected:   false,
		},
		{
			name:             "log to stdout",
			queryLogFilePath: "/dev/stdout",
			expected:         "/dev/stdout",
			errExpected:      false,
			volumeExpected:   false,
		},
		{
			name:             "invalid path, query log on root",
			queryLogFilePath: "/query.log",
			expected:         "",
			errExpected:      true,
			volumeExpected:   false,
		},
		{
			name:             "invalid file under dev",
			queryLogFilePath: "/dev/query.log",
			expected:         "",
			errExpected:      true,
			volumeExpected:   false,
		},
		{
			name:             "invalid path, relative path",
			queryLogFilePath: "./dev/query.log",
			expected:         "",
			errExpected:      true,
			volumeExpected:   false,
		},
		{
			name:             "filename only",
			queryLogFilePath: "query.log",
			expected:         "query.log",
			errExpected:      false,
			volumeExpected:   false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewConfigFromString(
				fmt.Sprintf(`prometheusK8s:
    queryLogFile: %s`, tc.queryLogFilePath),
			)

			if tc.errExpected {
				require.Error(t, err)
				require.True(t, errors.Is(err, ErrConfigValidation))
				return
			}
			require.NoError(t, err)

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			p, err := f.PrometheusK8s(
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				nil,
			)
			require.NoError(t, err)

			if p.Spec.QueryLogFile != tc.expected {
				t.Fatal("Prometheus query log is not configured correctly")
			}

			if tc.volumeExpected {
				volumeName := "query-log"
				if !volumeConfigured(p.Spec.Volumes, volumeName) {
					t.Fatal("Query log file volume is not configured correctly")
				}
				if !volumeMountsConfigured(p.Spec.VolumeMounts, volumeName) {
					t.Fatal("Query log file volume mount is not configured correctly")
				}
			} else {
				volumeName := "query-log"
				if volumeConfigured(p.Spec.Volumes, volumeName) {
					t.Fatal("Query log file volume is configured, but it should not as prometheus-operator will take care of it")
				}
				if volumeMountsConfigured(p.Spec.VolumeMounts, volumeName) {
					t.Fatal("Query log file volume is configured, but it should not as prometheus-operator will take care of it")
				}
			}
		})
	}
}
func TestPrometheusCollectionProfile(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		collectionProfile     CollectionProfile
		expectedLabelSelector *metav1.LabelSelector
	}{
		{
			name:              "full_collection_profile",
			collectionProfile: "full",
			expectedLabelSelector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{
						Key:      "monitoring.openshift.io/collection-profile",
						Operator: metav1.LabelSelectorOpNotIn,
						Values:   []string{"minimal"},
					},
				},
			},
		},
		{
			name:              "minimal_collection_profile",
			collectionProfile: "minimal",
			expectedLabelSelector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{
						Key:      "monitoring.openshift.io/collection-profile",
						Operator: metav1.LabelSelectorOpNotIn,
						Values:   []string{"full"},
					},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := mustDefaultConfig()
			c.ClusterMonitoringConfiguration.PrometheusK8sConfig.CollectionProfile = tc.collectionProfile
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			p, err := f.PrometheusK8s(
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
			)
			if err != nil {
				t.Fatalf("Unexpected error but got %v", err)
			}

			if !reflect.DeepEqual(p.Spec.ServiceMonitorSelector, tc.expectedLabelSelector) {
				t.Fatalf("Label selector for service monitor is not configured correctly, got %v, expected %v", p.Spec.ServiceMonitorSelector, tc.expectedLabelSelector)
			}
			if !reflect.DeepEqual(p.Spec.PodMonitorSelector, tc.expectedLabelSelector) {
				t.Fatalf("Label selector for pod monitor is not configured correctly, got %v, expected %v", p.Spec.PodMonitorSelector, tc.expectedLabelSelector)
			}
		})
	}
}

func TestPrometheusRetentionConfigs(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		retention             string
		retentionSize         string
		expectedRetention     string
		expectedRetentionSize string
	}{
		{
			name:                  "both retention and retentionSize defined",
			retention:             "30d",
			retentionSize:         "15GiB",
			expectedRetention:     "30d",
			expectedRetentionSize: "15GiB",
		},
		{
			name:                  "only retention defined",
			retention:             "45d",
			expectedRetention:     "45d",
			expectedRetentionSize: "",
		},
		{
			name:                  "only retentionSize defined",
			retentionSize:         "25GB",
			expectedRetention:     "",
			expectedRetentionSize: "25GB",
		},
		{
			name:                  "both retention and retentionSize empty",
			expectedRetention:     "15d",
			expectedRetentionSize: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := mustDefaultConfig()
			c.ClusterMonitoringConfiguration.PrometheusK8sConfig.Retention = tc.retention
			c.ClusterMonitoringConfiguration.PrometheusK8sConfig.RetentionSize = tc.retentionSize

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

			p, err := f.PrometheusK8s(
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				nil,
			)

			if err != nil {
				t.Fatalf("Unexpected error occured %v", err)
				return
			}

			if tc.retention == "" && tc.retentionSize == "" {
				if p.Spec.Retention != "15d" && p.Spec.RetentionSize != "" {
					t.Fatal("Default Retention is not configured correctly")
				}
				return
			}

			if string(p.Spec.Retention) != tc.expectedRetention {
				t.Fatal("Retention is not configured correctly")
			}

			if string(p.Spec.RetentionSize) != tc.expectedRetentionSize {
				t.Fatal("RetentionSize is not configured correctly")
			}
		})
	}
}

func TestPrometheusK8sConfigurationBodySizeLimit(t *testing.T) {
	pcr := &fakePodCapacity{
		capacity: 1000,
		err:      nil,
	}
	ctx := context.Background()

	c, err := NewConfigFromString(`
prometheusK8s:
    enforcedBodySizeLimit: "10MB"
  `)

	if err != nil {
		t.Fatal(err)
	}

	err = c.LoadEnforcedBodySizeLimit(pcr, ctx)

	if err != nil {
		t.Fatal(err)
	}

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, nil)
	p, err := f.PrometheusK8s(
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	// the body size limit value is not set at configuration parsing time.
	if p.Spec.EnforcedBodySizeLimit != "10MB" {
		t.Fatalf("EnforcedBodySizeLimit is not configured correctly, expected 10MB but got %v", p.Spec.EnforcedBodySizeLimit)
	}

}
func TestPrometheusK8sAdditionalAlertManagerConfigsSecret(t *testing.T) {
	testCases := []struct {
		name           string
		config         string
		expected       string
		mountedSecrets []string
	}{
		{
			name:           "empty config",
			config:         "",
			expected:       "[]\n",
			mountedSecrets: []string{},
		},
		{
			name: "basic config",
			config: `prometheusK8s:
  additionalAlertmanagerConfigs:
  - staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
`,
			expected: `- static_configs:
  - targets:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
  proxy_from_environment: true
`,
			mountedSecrets: []string{},
		},
		{
			name: "version, path and scheme override",
			config: `prometheusK8s:
  additionalAlertmanagerConfigs:
  - apiVersion: v2
    pathPrefix: /path
    scheme: ftp
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
`,
			expected: `- scheme: ftp
  path_prefix: /path
  api_version: v2
  static_configs:
  - targets:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
  proxy_from_environment: true
`,
			mountedSecrets: []string{},
		},
		{
			name: "bearer token",
			config: `prometheusK8s:
  additionalAlertmanagerConfigs:
  - apiVersion: v2
    scheme: https
    bearerToken:
      name: alertmanager1-bearer-token
      key: token
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com`,
			expected: `- scheme: https
  api_version: v2
  authorization:
    credentials_file: /etc/prometheus/secrets/alertmanager1-bearer-token/token
  static_configs:
  - targets:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
  proxy_from_environment: true
`,
			mountedSecrets: []string{"alertmanager1-bearer-token"},
		},
		{
			name: "tls configuration token",
			config: `prometheusK8s:
  additionalAlertmanagerConfigs:
  - apiVersion: v2
    scheme: https
    tlsConfig:
      ca:
        name: alertmanager-tls
        key: tls.ca
      cert:
        name: alertmanager-tls
        key: tls.ca
      key:
        name: alertmanager-tls
        key: tls.ca
      serverName: alertmanager-remote.com
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com`,
			expected: `- scheme: https
  api_version: v2
  tls_config:
    ca_file: /etc/prometheus/secrets/alertmanager-tls/tls.ca
    cert_file: /etc/prometheus/secrets/alertmanager-tls/tls.ca
    key_file: /etc/prometheus/secrets/alertmanager-tls/tls.ca
    server_name: alertmanager-remote.com
  static_configs:
  - targets:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
  proxy_from_environment: true
`,
			mountedSecrets: []string{"alertmanager-tls"},
		},
		{
			name: "tls configuration token",
			config: `prometheusK8s:
  additionalAlertmanagerConfigs:
  - apiVersion: v2
    scheme: https
    tlsConfig:
      ca:
        name: alertmanager-ca-tls
        key: tls.ca
      cert:
        name: alertmanager-cert-tls
        key: tls.ca
      key:
        name: alertmanager-key-tls
        key: tls.ca
      serverName: alertmanager-remote.com
      insecureSkipVerify: true
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com`,
			expected: `- scheme: https
  api_version: v2
  tls_config:
    ca_file: /etc/prometheus/secrets/alertmanager-ca-tls/tls.ca
    cert_file: /etc/prometheus/secrets/alertmanager-cert-tls/tls.ca
    key_file: /etc/prometheus/secrets/alertmanager-key-tls/tls.ca
    server_name: alertmanager-remote.com
    insecure_skip_verify: true
  static_configs:
  - targets:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
  proxy_from_environment: true
`,
			mountedSecrets: []string{"alertmanager-ca-tls", "alertmanager-cert-tls", "alertmanager-key-tls"},
		},
		{
			name: "full configuration",
			config: `prometheusK8s:
  additionalAlertmanagerConfigs:
  - apiVersion: v2
    scheme: https
    bearerToken:
      name: alertmanager-bearer-token
      key: token
    tlsConfig:
      ca:
        name: alertmanager-ca-tls
        key: tls.ca
      cert:
        name: alertmanager-cert-tls
        key: tls.ca
      key:
        name: alertmanager-key-tls
        key: tls.ca
      serverName: alertmanager-remote.com
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com`,
			expected: `- scheme: https
  api_version: v2
  authorization:
    credentials_file: /etc/prometheus/secrets/alertmanager-bearer-token/token
  tls_config:
    ca_file: /etc/prometheus/secrets/alertmanager-ca-tls/tls.ca
    cert_file: /etc/prometheus/secrets/alertmanager-cert-tls/tls.ca
    key_file: /etc/prometheus/secrets/alertmanager-key-tls/tls.ca
    server_name: alertmanager-remote.com
  static_configs:
  - targets:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
  proxy_from_environment: true
`,
			mountedSecrets: []string{"alertmanager-bearer-token", "alertmanager-ca-tls", "alertmanager-cert-tls", "alertmanager-key-tls"},
		},
		{
			name: "proxy from environment",
			config: `prometheusK8s:
  additionalAlertmanagerConfigs:
  - staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
`,
			expected: `- static_configs:
  - targets:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
  proxy_from_environment: true
`,
			mountedSecrets: []string{},
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewConfigFromString(tt.config)
			if err != nil {
				t.Fatal(err)
			}
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

			p, err := f.PrometheusK8s(
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}

			secrets := make(map[string]struct{})
			for _, s := range p.Spec.Secrets {
				secrets[s] = struct{}{}
			}
			for _, exp := range tt.mountedSecrets {
				if _, found := secrets[exp]; found {
					continue
				}
				t.Fatalf("Prometheus secrets are not generated correctly, expected to have %s but got none", exp)
			}

			s, err := f.PrometheusK8sAdditionalAlertManagerConfigsSecret()
			if err != nil {
				t.Fatal(err)
			}

			if s.Name != PrometheusK8sAdditionalAlertmanagerConfigSecretName {
				t.Fatalf("invalid secret name, got %s, want %s", s.Name, PrometheusK8sAdditionalAlertmanagerConfigSecretName)
			}

			if s.Namespace != "openshift-monitoring" {
				t.Fatalf("invalid secret namespace, got %s, want %s", s.Namespace, "openshift-monitoring")
			}

			if !reflect.DeepEqual(string(s.Data[AdditionalAlertmanagerConfigSecretKey]), tt.expected) {
				t.Fatalf("additionalAlertmanagerConfigs is not configured correctly\n\ngot:\n\n%#+v\n\nexpected:\n\n%#+v\n", string(s.Data[AdditionalAlertmanagerConfigSecretKey]), tt.expected)
			}
		})
	}
}

func TestThanosRulerAdditionalAlertManagerConfigsSecret(t *testing.T) {
	testCases := []struct {
		name               string
		config             string
		userWorkloadConfig string

		expected string
	}{
		{
			name: "no config with platform alertmanager disabled",
			config: `alertmanagerMain:
  enabled: false`,
			expected: `alertmanagers: []
`,
		},
		{
			name: "no config with UWM alertmanager disabled",
			expected: `alertmanagers:
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    tls_config:
      ca_file: /etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt
      server_name: alertmanager-main.openshift-monitoring.svc
  static_configs:
  - dnssrv+_web._tcp.alertmanager-operated.openshift-monitoring.svc
`,
		},
		{
			name: "no config with UWM alertmanager enabled",
			userWorkloadConfig: `alertmanager:
    enabled: true
`,
			expected: `alertmanagers:
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    tls_config:
      ca_file: /etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt
      server_name: alertmanager-user-workload.openshift-user-workload-monitoring.svc
  static_configs:
  - dnssrv+_web._tcp.alertmanager-operated.openshift-user-workload-monitoring.svc
`,
		},
		{
			name: "basic config",
			userWorkloadConfig: `thanosRuler:
  additionalAlertmanagerConfigs:
  - staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
`,
			expected: `alertmanagers:
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    tls_config:
      ca_file: /etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt
      server_name: alertmanager-main.openshift-monitoring.svc
  static_configs:
  - dnssrv+_web._tcp.alertmanager-operated.openshift-monitoring.svc
- static_configs:
  - alertmanager1-remote.com
  - alertmanager1-remotex.com
`,
		},
		{
			name: "basic config with platform alertmanager disabled",
			config: `alertmanagerMain:
  enabled: false
`,
			userWorkloadConfig: `thanosRuler:
  additionalAlertmanagerConfigs:
  - staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
`,
			expected: `alertmanagers:
- static_configs:
  - alertmanager1-remote.com
  - alertmanager1-remotex.com
`,
		},
		{
			name: "version, path and scheme override",
			userWorkloadConfig: `thanosRuler:
  additionalAlertmanagerConfigs:
  - apiVersion: v2
    pathPrefix: /path-prefix
    scheme: https
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
`,
			expected: `alertmanagers:
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    tls_config:
      ca_file: /etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt
      server_name: alertmanager-main.openshift-monitoring.svc
  static_configs:
  - dnssrv+_web._tcp.alertmanager-operated.openshift-monitoring.svc
- scheme: https
  path_prefix: /path-prefix
  api_version: v2
  static_configs:
  - alertmanager1-remote.com
  - alertmanager1-remotex.com
  proxy_url: https://example.com:8080/
`,
		},
		{
			name: "bearer token",
			userWorkloadConfig: `thanosRuler:
  additionalAlertmanagerConfigs:
  - bearerToken:
      key: key
      name: bearer-token
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
`,
			expected: `alertmanagers:
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    tls_config:
      ca_file: /etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt
      server_name: alertmanager-main.openshift-monitoring.svc
  static_configs:
  - dnssrv+_web._tcp.alertmanager-operated.openshift-monitoring.svc
- http_config:
    bearer_token_file: /etc/prometheus/secrets/bearer-token/key
  static_configs:
  - alertmanager1-remote.com
  - alertmanager1-remotex.com
`,
		},
		{
			name: "tls configuration token",
			userWorkloadConfig: `thanosRuler:
  additionalAlertmanagerConfigs:
  - tlsConfig:
      ca:
        name: alertmanager-tls
        key: tls.ca
      cert:
        name: alertmanager-tls
        key: tls.ca
      key:
        name: alertmanager-tls
        key: tls.ca
      serverName: alertmanager-remote.com
      insecureSkipVerify: true
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com`,
			expected: `alertmanagers:
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    tls_config:
      ca_file: /etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt
      server_name: alertmanager-main.openshift-monitoring.svc
  static_configs:
  - dnssrv+_web._tcp.alertmanager-operated.openshift-monitoring.svc
- http_config:
    tls_config:
      ca_file: /etc/prometheus/secrets/alertmanager-tls/tls.ca
      cert_file: /etc/prometheus/secrets/alertmanager-tls/tls.ca
      key_file: /etc/prometheus/secrets/alertmanager-tls/tls.ca
      server_name: alertmanager-remote.com
      insecure_skip_verify: true
  static_configs:
  - alertmanager1-remote.com
  - alertmanager1-remotex.com
`,
		},
		{
			name: "tls configuration token",
			userWorkloadConfig: `thanosRuler:
  additionalAlertmanagerConfigs:
  - tlsConfig:
      ca:
        name: alertmanager-ca-tls
        key: tls.ca
      cert:
        name: alertmanager-cert-tls
        key: tls.ca
      key:
        name: alertmanager-key-tls
        key: tls.ca
      serverName: alertmanager-remote.com
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com`,
			expected: `alertmanagers:
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    tls_config:
      ca_file: /etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt
      server_name: alertmanager-main.openshift-monitoring.svc
  static_configs:
  - dnssrv+_web._tcp.alertmanager-operated.openshift-monitoring.svc
- http_config:
    tls_config:
      ca_file: /etc/prometheus/secrets/alertmanager-ca-tls/tls.ca
      cert_file: /etc/prometheus/secrets/alertmanager-cert-tls/tls.ca
      key_file: /etc/prometheus/secrets/alertmanager-key-tls/tls.ca
      server_name: alertmanager-remote.com
  static_configs:
  - alertmanager1-remote.com
  - alertmanager1-remotex.com
`,
		},
		{
			name: "full configuration",
			userWorkloadConfig: `thanosRuler:
  additionalAlertmanagerConfigs:
  - apiVersion: v2
    scheme: https
    bearerToken:
      name: alertmanager-bearer-token
      key: token
    tlsConfig:
      ca:
        name: alertmanager-ca-tls
        key: tls.ca
      cert:
        name: alertmanager-cert-tls
        key: tls.ca
      key:
        name: alertmanager-key-tls
        key: tls.ca
      serverName: alertmanager-remote.com
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com`,
			expected: `alertmanagers:
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    tls_config:
      ca_file: /etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt
      server_name: alertmanager-main.openshift-monitoring.svc
  static_configs:
  - dnssrv+_web._tcp.alertmanager-operated.openshift-monitoring.svc
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /etc/prometheus/secrets/alertmanager-bearer-token/token
    tls_config:
      ca_file: /etc/prometheus/secrets/alertmanager-ca-tls/tls.ca
      cert_file: /etc/prometheus/secrets/alertmanager-cert-tls/tls.ca
      key_file: /etc/prometheus/secrets/alertmanager-key-tls/tls.ca
      server_name: alertmanager-remote.com
  static_configs:
  - alertmanager1-remote.com
  - alertmanager1-remotex.com
  proxy_url: https://example.com:8080/
`,
		},
		{
			name: "proxy env http",
			userWorkloadConfig: `thanosRuler:
  additionalAlertmanagerConfigs:
  - apiVersion: v2
    pathPrefix: /path-prefix
    scheme: http
    staticConfigs:
    - alertmanager1-remote.com
    - alertmanager1-remotex.com
`,
			expected: `alertmanagers:
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    tls_config:
      ca_file: /etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt
      server_name: alertmanager-main.openshift-monitoring.svc
  static_configs:
  - dnssrv+_web._tcp.alertmanager-operated.openshift-monitoring.svc
- scheme: http
  path_prefix: /path-prefix
  api_version: v2
  static_configs:
  - alertmanager1-remote.com
  - alertmanager1-remotex.com
  proxy_url: http://example.com:8080/
`,
		},
		{
			name: "no proxy",
			userWorkloadConfig: `thanosRuler:
  additionalAlertmanagerConfigs:
  - apiVersion: v2
    pathPrefix: /path-prefix
    scheme: http
    staticConfigs:
    - local.example.com
`,
			expected: `alertmanagers:
- scheme: https
  api_version: v2
  http_config:
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    tls_config:
      ca_file: /etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt
      server_name: alertmanager-main.openshift-monitoring.svc
  static_configs:
  - dnssrv+_web._tcp.alertmanager-operated.openshift-monitoring.svc
- scheme: http
  path_prefix: /path-prefix
  api_version: v2
  static_configs:
  - local.example.com
`,
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewConfigFromString(tt.config)
			if err != nil {
				t.Fatal(err)
			}

			uwc, err := NewUserConfigFromString(tt.userWorkloadConfig)
			if err != nil {
				t.Fatal(err)
			}
			c.UserWorkloadConfiguration = uwc

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{
				httpProxy:  "http://example.com:8080/",
				httpsProxy: "https://example.com:8080/",
				noProxy:    "local.example.com",
			}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

			s, err := f.ThanosRulerAlertmanagerConfigSecret()
			if err != nil {
				t.Fatal(err)
			}

			if s.Name != "thanos-ruler-alertmanagers-config" {
				t.Fatalf("invalid secret name, got %s, want %s", s.Name, "thanos-ruler-alertmanagers-config")
			}

			if s.Namespace != "openshift-user-workload-monitoring" {
				t.Fatalf("invalid secret namespace, got %s, want %s", s.Namespace, "openshift-user-workload-monitoring")
			}

			if !reflect.DeepEqual(s.StringData["alertmanagers.yaml"], tt.expected) {
				t.Fatalf("additionalAlertmanagerConfigs is not configured correctly\n\ngot:\n\n%#+v\n\nexpected:\n\n%#+v\n", s.StringData["alertmanagers.yaml"], tt.expected)
			}
		})
	}
}

func assertDeepEqual(t *testing.T, expected, got interface{}, msg string) {
	if !reflect.DeepEqual(expected, got) {
		t.Fatalf(`%s
got:
	%#+v

expected:
	%#+v
	`, msg, got, expected)
	}
}

func TestMetricsServerConfiguration(t *testing.T) {
	config := `
metricsServer:
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  verbosity: 3
  nodeSelector:
    node: linux
  tolerations:
  - effect: PreferNoSchedule
    operator: Exists`

	c, err := NewConfigFromString(config)
	if err != nil {
		t.Fatal(err)
	}

	c.SetImages(map[string]string{
		"kube-metrics-server": "docker.io/openshift/origin-kube-metrics-server:latest",
	})

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	kubeletCABundle := &v1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kubelet-serving-ca-bundle",
			Namespace: "openshift-monitoring",
		},
		Data: map[string]string{
			"ca-bundle.crt": "ca-certificate",
		},
	}
	servingCASecret := &v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "metrics-server-tls",
			Namespace: "openshift-monitoring",
		},
		Data: map[string][]byte{
			"tls.crt": []byte("foo"),
			"tls.key": []byte("bar"),
		},
	}
	metricsClientSecret := &v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "metrics-server-client-certs",
			Namespace: "openshift-monitoring",
		},
		Data: map[string][]byte{
			"tls.crt": []byte("bar"),
			"tls.key": []byte("foo"),
		},
	}
	apiAuthConfigMapData := map[string]string{
		"requestheader-allowed-names":        "",
		"requestheader-extra-headers-prefix": "",
		"requestheader-group-headers":        "",
		"requestheader-username-headers":     "",
	}
	d, err := f.MetricsServerDeployment("foo", kubeletCABundle, servingCASecret, metricsClientSecret, apiAuthConfigMapData)
	if err != nil {
		t.Fatal(err)
	}

	for _, container := range d.Spec.Template.Spec.Containers {
		if container.Name == "metrics-server" {
			if container.Image != "docker.io/openshift/origin-kube-metrics-server:latest" {
				t.Fatal("metrics-server image is not configured correctly")
			}

			if !reflect.DeepEqual(container.Resources, *f.config.ClusterMonitoringConfiguration.MetricsServerConfig.Resources) {
				t.Fatal("metrics-server resources are not configured correctly")
			}

			require.Contains(t, container.Args, "--v=3")
		}
	}

	for _, tc := range []struct {
		name      string
		want, got interface{}
	}{
		{
			name: "node selector",
			want: map[string]string{"node": "linux"},
			got:  d.Spec.Template.Spec.NodeSelector,
		},
		{
			name: "tolerations",
			want: []v1.Toleration{
				{
					Effect:   "PreferNoSchedule",
					Operator: "Exists",
				},
			},
			got: d.Spec.Template.Spec.Tolerations,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !reflect.DeepEqual(tc.got, tc.want) {
				t.Errorf("want %+v, got %+v", tc.want, tc.got)
			}
		})
	}

	podAnnotations := d.Spec.Template.Annotations
	require.Equal(t, "eplue2a9srfkb", podAnnotations["monitoring.openshift.io/kubelet-serving-ca-bundle-hash"])
	require.Equal(t, "arprfan3mk728", podAnnotations["monitoring.openshift.io/metrics-server-client-certs-hash"])
	require.Equal(t, "383c7cmidrae2", podAnnotations["monitoring.openshift.io/serving-ca-secret-hash"])
}

func TestMetricsServerReadinessProbe(t *testing.T) {
	c := mustDefaultConfig()

	c.SetImages(map[string]string{
		"kube-metrics-server": "docker.io/openshift/origin-kube-metrics-server:latest",
	})

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, &fakeInfrastructureReader{}, &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	kubeletCABundle := &v1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kubelet-serving-ca-bundle",
			Namespace: "openshift-monitoring",
		},
		Data: map[string]string{
			"ca-bundle.crt": "ca-certificate",
		},
	}
	servingCASecret := &v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "metrics-server-tls",
			Namespace: "openshift-monitoring",
		},
		Data: map[string][]byte{
			"tls.crt": []byte("foo"),
			"tls.key": []byte("bar"),
		},
	}
	metricsClientSecret := &v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "metrics-client-cert",
			Namespace: "openshift-monitoring",
		},
		Data: map[string][]byte{
			"tls.crt": []byte("bar"),
			"tls.key": []byte("foo"),
		},
	}
	apiAuthConfigMapData := map[string]string{
		"requestheader-allowed-names":        "",
		"requestheader-extra-headers-prefix": "",
		"requestheader-group-headers":        "",
		"requestheader-username-headers":     "",
	}

	d, err := f.MetricsServerDeployment("foo", kubeletCABundle, servingCASecret, metricsClientSecret, apiAuthConfigMapData)
	if err != nil {
		t.Fatal(err)
	}

	for _, container := range d.Spec.Template.Spec.Containers {
		if container.Name == "metrics-server" {
			if container.ReadinessProbe.HTTPGet.Path != "/livez" {
				t.Fatalf("expected readiness probe's path to be '/livez', got %q", container.ReadinessProbe.HTTPGet.Path)
			}

			if container.StartupProbe.HTTPGet.Path != "/readyz" {
				t.Fatalf("expected startup probe's path to be '/readyz', got %q", container.StartupProbe.HTTPGet.Path)
			}

			return
		}
	}

	t.Fatalf("failed to find container %q", "metrics-server")
}

func TestMetricsServerAuditLog(t *testing.T) {
	argsForProfile := func(profile string) []string {
		return []string{
			fmt.Sprintf("--audit-policy-file=/etc/audit/%s-profile.yaml", profile),
			"--audit-log-path=/var/log/metrics-server/audit.log",
			"--audit-log-maxsize=100",
			"--audit-log-maxbackup=5",
			"--audit-log-compress=true",
		}
	}

	tt := []struct {
		scenario string
		config   string
		args     []string
		err      error
	}{{
		scenario: "no config",
		config:   ``,
		args:     argsForProfile("metadata"),
	}, {
		scenario: "no metrics-server config",
		config:   `metricsServer: `,
		args:     argsForProfile("metadata"),
	}, {
		scenario: "no audit config",
		config: `
metricsServer:
  audit: {} `,
		args: argsForProfile("metadata"),
	}, {
		scenario: "Request",
		config: `
metricsServer:
  audit:
    profile: Request
`,
		args: argsForProfile("request"),
	}, {
		scenario: "RequestResponse",
		config: `
metricsServer:
  audit:
    profile: RequestResponse
`,
		args: argsForProfile("requestresponse"),
	}, {
		scenario: "None",
		config: `
  metricsServer:
    audit:
     profile: None
`,
		args: argsForProfile("none"),
	}, {
		scenario: "no audit config",
		config: `
  metricsServer:
    audit:
      profile: Foobar  # should generate an error
`,
		err: ErrConfigValidation,
	}}

	for _, test := range tt {
		t.Run(test.scenario, func(t *testing.T) {
			c, err := NewConfigFromString(test.config)
			if test.err != nil {
				require.True(t, errors.Is(err, ErrConfigValidation))
				return
			}
			// When ConfigMap does not set metricsServer, the operator sets a default before building manifests.
			// Simulate that for tests that expect default audit (metadata profile).
			if c.ClusterMonitoringConfiguration.MetricsServerConfig == nil && test.err == nil {
				c.ClusterMonitoringConfiguration.MetricsServerConfig = &MetricsServerConfig{
					Audit: &Audit{Profile: auditv1.LevelMetadata},
				}
			}

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring",
				c, defaultInfrastructureReader(), &fakeProxyReader{},
				NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

			kubeletCABundle := &v1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "kubelet-serving-ca-bundle",
					Namespace: "openshift-monitoring",
				},
				Data: map[string]string{
					"ca-bundle.crt": "ca-certificate",
				},
			}
			servingCASecret := &v1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "metrics-server-tls",
					Namespace: "openshift-monitoring",
				},
				Data: map[string][]byte{
					"tls.crt": []byte("foo"),
					"tls.key": []byte("bar"),
				},
			}
			metricsClientSecret := &v1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "metrics-client-cert",
					Namespace: "openshift-monitoring",
				},
				Data: map[string][]byte{
					"tls.crt": []byte("bar"),
					"tls.key": []byte("foo"),
				},
			}
			apiAuthConfigMapData := map[string]string{
				"requestheader-allowed-names":        "",
				"requestheader-extra-headers-prefix": "",
				"requestheader-group-headers":        "",
				"requestheader-username-headers":     "",
			}
			d, err := f.MetricsServerDeployment("foo", kubeletCABundle, servingCASecret, metricsClientSecret, apiAuthConfigMapData)
			require.NoError(t, err)

			args := d.Spec.Template.Spec.Containers[0].Args
			auditArgs := []string{}
			for _, arg := range args {
				if strings.HasPrefix(arg, "--audit-") {
					auditArgs = append(auditArgs, arg)
				}
			}
			assertDeepEqual(t, test.args, auditArgs,
				"metrics-server audit is not configured correctly")
		})
	}
}

func TestAlertmanagerMainStartupProbe(t *testing.T) {
	for _, tc := range []struct {
		name                string
		config              string
		infrastructure      InfrastructureReader
		startupProbeDefined bool
	}{
		{
			name:                "without persistent storage",
			config:              `alertmanagerMain: {}`,
			infrastructure:      defaultInfrastructureReader(),
			startupProbeDefined: true,
		},
		{
			name:                "without persistent storage and single node",
			config:              `alertmanagerMain: {}`,
			infrastructure:      &fakeInfrastructureReader{highlyAvailableInfrastructure: false, hostedControlPlane: false},
			startupProbeDefined: false,
		},
		{
			name: "with persistent storage",
			config: `alertmanagerMain:
  volumeClaimTemplate:
    spec:
      resources:
        requests:
          storage: 10Gi
`,
			infrastructure:      defaultInfrastructureReader(),
			startupProbeDefined: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewConfigFromString(tc.config)
			if err != nil {
				t.Fatal(err)
			}
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, tc.infrastructure, &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			a, err := f.AlertmanagerMain()
			if err != nil {
				t.Fatal(err)
			}

			for _, container := range a.Spec.Containers {
				switch container.Name {
				case "alertmanager":
					if container.StartupProbe != nil {
						if !tc.startupProbeDefined {
							t.Fatal("Alertmanager container not configured correctly, expected no startupProbe, but found", container.StartupProbe.String())
						}
						return
					}

					if tc.startupProbeDefined {
						t.Fatal("Alertmanager container not configured correctly, expected startupProbe, but found none")
					}
					return
				}
			}

			if tc.startupProbeDefined {
				t.Fatal("Alertmanager container not found")
			}
		})
	}
}

func TestAlertmanagerMainConfiguration(t *testing.T) {
	c, err := NewConfigFromString(`alertmanagerMain:
  logLevel: debug
  enableUserAlertmanagerConfig: true
  nodeSelector:
    type: worker
  tolerations:
  - effect: PreferNoSchedule
    operator: Exists
  topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: type
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        foo: bar
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  secrets:
  - test-secret
  - slack-api-token
  volumeClaimTemplate:
    spec:
      resources:
        requests:
          storage: 10Gi
`)
	if err != nil {
		t.Fatal(err)
	}
	c.SetImages(map[string]string{
		"alertmanager": "docker.io/openshift/origin-prometheus-alertmanager:latest",
	})

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{Status: configv1.ConsoleStatus{ConsoleURL: "https://console-openshift-console.apps.foo.devcluster.openshift.com"}})
	a, err := f.AlertmanagerMain()
	if err != nil {
		t.Fatal(err)
	}

	if a.Spec.LogLevel != "debug" {
		t.Fatalf("Alertmanager logLevel is not configured correctly, want: 'debug', got: '%s'", a.Spec.LogLevel)
	}

	if *a.Spec.Image != "docker.io/openshift/origin-prometheus-alertmanager:latest" {
		t.Fatal("Alertmanager image is not configured correctly")
	}

	if !reflect.DeepEqual(a.Spec.Resources, *f.config.ClusterMonitoringConfiguration.AlertmanagerMainConfig.Resources) {
		t.Fatal("Alertmanager resources are not configured correctly")
	}

	if !slices.Contains(a.Spec.Secrets, "test-secret") {
		t.Fatal("Alertmanager secret `test-secret` is not configured correctly")
	}

	if !slices.Contains(a.Spec.Secrets, "slack-api-token") {
		t.Fatal("Alertmanager secret `slack-api-token` is not configured correctly")
	}

	if a.Spec.NodeSelector["type"] != "worker" {
		t.Fatal("Alertmanager node selector not configured correctly")
	}

	if a.Spec.Tolerations[0].Effect != "PreferNoSchedule" {
		t.Fatal("Prometheus toleration effect not configured correctly")
	}
	if a.Spec.Tolerations[0].Operator != "Exists" {
		t.Fatal("Prometheus toleration effect not configured correctly")
	}

	if a.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("Alertmanager main topology spread constraints MaxSkew not configured correctly")
	}

	if a.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("Alertmanager main topology spread constraints WhenUnsatisfiable not configured correctly")
	}

	expectedExternalURL := "https://console-openshift-console.apps.foo.devcluster.openshift.com/monitoring"
	if a.Spec.ExternalURL != expectedExternalURL {
		t.Fatalf("Alertmanager external URL is not configured correctly, expected %s, but got %s", expectedExternalURL, a.Spec.ExternalURL)
	}

	storageRequest := a.Spec.Storage.VolumeClaimTemplate.Spec.Resources.Requests[v1.ResourceStorage]
	storageRequestPtr := &storageRequest
	if storageRequestPtr.String() != "10Gi" {
		t.Fatal("Alertmanager volumeClaimTemplate not configured correctly, expected 10Gi storage request, but found", storageRequestPtr.String())
	}

	kubeRbacProxyTLSCipherSuitesArg := ""
	kubeRbacProxyMinTLSVersionArg := ""
	volumeName := "alertmanager-trusted-ca-bundle"
	for _, container := range a.Spec.Containers {
		switch container.Name {
		case "kube-rbac-proxy", "kube-rbac-proxy-metric", "kube-rbac-proxy-web":
			kubeRbacProxyTLSCipherSuitesArg = getContainerArgValue(a.Spec.Containers, KubeRbacProxyTLSCipherSuitesFlag, container.Name)
			kubeRbacProxyMinTLSVersionArg = getContainerArgValue(a.Spec.Containers, KubeRbacProxyMinTLSVersionFlag, container.Name)
		}
	}

	if !volumeConfigured(a.Spec.Volumes, volumeName) {
		t.Fatalf("trusted CA bundle volume is not configured correctly")
	}

	expectedKubeRbacProxyTLSCipherSuitesArg := fmt.Sprintf("%s%s",
		KubeRbacProxyTLSCipherSuitesFlag,
		strings.Join(crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), ","))

	if expectedKubeRbacProxyTLSCipherSuitesArg != kubeRbacProxyTLSCipherSuitesArg {
		t.Fatalf("incorrect TLS ciphers, \n got %s, \nwant %s", kubeRbacProxyTLSCipherSuitesArg, expectedKubeRbacProxyTLSCipherSuitesArg)
	}

	expectedKubeRbacProxyMinTLSVersionArg := fmt.Sprintf("%s%s",
		KubeRbacProxyMinTLSVersionFlag, APIServerDefaultMinTLSVersion)
	if expectedKubeRbacProxyMinTLSVersionArg != kubeRbacProxyMinTLSVersionArg {
		t.Fatalf("incorrect TLS version \n got %s, \nwant %s", kubeRbacProxyMinTLSVersionArg, expectedKubeRbacProxyMinTLSVersionArg)
	}

	{

		if a.Spec.AlertmanagerConfigSelector == nil {
			t.Fatal("expected 'alertmanagerConfigSelector' to configure selector")
		}

		if !reflect.DeepEqual(
			a.Spec.AlertmanagerConfigSelector,
			&metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{
						Key:      userMonitoringLabel,
						Operator: metav1.LabelSelectorOpNotIn,
						Values:   []string{"false"},
					},
				},
			}) {
			t.Fatal("expected match all alertmanagerConfigSelector")
		}

		if a.Spec.AlertmanagerConfigNamespaceSelector == nil {
			t.Fatal("expected 'enableUserAlertmanagerConfig' to configure selector")
		}

		if len(a.Spec.AlertmanagerConfigNamespaceSelector.MatchExpressions) != 2 {
			t.Fatal("expected 'enableUserAlertmanagerConfig' to configure selector match expressions")
		}

		expectPlatformOptIn := metav1.LabelSelectorRequirement{
			Key:      clusterMonitoringLabel,
			Operator: metav1.LabelSelectorOpNotIn,
			Values:   []string{"true"},
		}

		expectUWMOptIn := metav1.LabelSelectorRequirement{
			Key:      userMonitoringLabel,
			Operator: metav1.LabelSelectorOpNotIn,
			Values:   []string{"false"},
		}

		gotPlatformOptIn := a.Spec.AlertmanagerConfigNamespaceSelector.MatchExpressions[0]
		if !reflect.DeepEqual(expectPlatformOptIn, gotPlatformOptIn) {
			t.Fatalf("unexpected result for platform labels. wanted %v but got %v", expectPlatformOptIn, gotPlatformOptIn)
		}
		gotUWMOptIn := a.Spec.AlertmanagerConfigNamespaceSelector.MatchExpressions[1]
		if !reflect.DeepEqual(expectUWMOptIn, gotUWMOptIn) {
			t.Fatalf("unexpected result for UWM labels. wanted %v but got %v", expectUWMOptIn, gotUWMOptIn)
		}
	}

	if !slices.ContainsFunc(a.Spec.Volumes, func(v v1.Volume) bool {
		return v.Name == "alertmanager-trusted-ca-bundle"
	}) {
		t.Fatalf("expected to find volume with name 'alertmanager-trusted-ca-bundle' but got none: %#v", a.Spec.Volumes)
	}

	if !slices.ContainsFunc(a.Spec.VolumeMounts, func(v v1.VolumeMount) bool {
		return v.Name == "alertmanager-trusted-ca-bundle"
	}) {
		t.Fatalf("expected to find volume mount with name 'alertmanager-trusted-ca-bundle' but got none: %#v", a.Spec.VolumeMounts)
	}
}

func TestAlertManagerUserWorkloadConfiguration(t *testing.T) {
	c := mustDefaultConfig()
	uwc, err := NewUserConfigFromString(`alertmanager:
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: type
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        foo: bar
  secrets:
  - test-secret
  - slack-api-token
  `)

	c.UserWorkloadConfiguration = uwc

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{Status: configv1.ConsoleStatus{ConsoleURL: "https://console-openshift-console.apps.foo.devcluster.openshift.com"}})
	a, err := f.AlertmanagerUserWorkload()

	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(a.Spec.Resources, *f.config.UserWorkloadConfiguration.Alertmanager.Resources) {
		t.Fatal("Alertmanager resources are not configured correctly")
	}

	if !slices.Contains(a.Spec.Secrets, "test-secret") {
		t.Fatal("Alertmanager secret `test-secret` is not configured correctly")
	}

	if !slices.Contains(a.Spec.Secrets, "slack-api-token") {
		t.Fatal("Alertmanager secret `slack-api-token` is not configured correctly")
	}

	if a.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("Alertmanager UWM spread constraints MaxSkew not configured correctly")
	}

	if a.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("Alertmanager UWM spread constraints WhenUnsatisfiable not configured correctly")
	}

	expectedExternalURL := "https://console-openshift-console.apps.foo.devcluster.openshift.com/monitoring"
	if a.Spec.ExternalURL != expectedExternalURL {
		t.Fatalf("Alertmanager external URL is not configured correctly, expected %s, but got %s", expectedExternalURL, a.Spec.ExternalURL)
	}

	if !slices.ContainsFunc(a.Spec.Volumes, func(v v1.Volume) bool {
		if v.VolumeSource.ConfigMap == nil {
			return false
		}
		return v.VolumeSource.ConfigMap.Name == "alertmanager-trusted-ca-bundle"
	}) {
		t.Fatal("Alertmanager volumes is not configured correctly")
	}

	if !slices.ContainsFunc(a.Spec.VolumeMounts, func(vm v1.VolumeMount) bool {
		return vm.Name == "alertmanager-trusted-ca-bundle"
	}) {
		t.Fatal("Alertmanager volumeMounts is not configured correctly")
	}
}

func TestNodeExporter(t *testing.T) {
	c, err := NewConfigFromString(``)
	if err != nil {
		t.Fatal(err)
	}
	c.SetImages(map[string]string{
		"node-exporter":   "docker.io/openshift/origin-prometheus-node-exporter:latest",
		"kube-rbac-proxy": "docker.io/openshift/origin-kube-rbac-proxy:latest",
	})

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	f.config.ClusterMonitoringConfiguration.NodeExporterConfig.Resources = &v1.ResourceRequirements{
		Requests: v1.ResourceList{
			v1.ResourceMemory: resource.MustParse("1Gi"),
			v1.ResourceCPU:    resource.MustParse("1"),
		},
		Limits: v1.ResourceList{
			v1.ResourceMemory: resource.MustParse("2Gi"),
			v1.ResourceCPU:    resource.MustParse("2"),
		},
	}

	ds, err := f.NodeExporterDaemonSet()
	if err != nil {
		t.Fatal(err)
	}

	kubeRbacProxyTLSCipherSuitesArg := ""
	kubeRbacProxyMinTLSVersionArg := ""

	for _, container := range ds.Spec.Template.Spec.Containers {
		switch container.Name {
		case "node-exporter":
			if container.Image != "docker.io/openshift/origin-prometheus-node-exporter:latest" {
				t.Fatalf("image for node-exporter daemonset is wrong: %s", container.Name)
			}
			if !reflect.DeepEqual(container.Resources, *f.config.ClusterMonitoringConfiguration.NodeExporterConfig.Resources) {
				t.Fatalf("resources for node-exporter daemonset is wrong: %s", container.Name)
			}
		case "kube-rbac-proxy":
			if container.Image != "docker.io/openshift/origin-kube-rbac-proxy:latest" {
				t.Fatalf("image for kube-rbac-proxy in node-exporter daemonset is wrong: %s", container.Name)
			}
			kubeRbacProxyTLSCipherSuitesArg = getContainerArgValue(ds.Spec.Template.Spec.Containers, KubeRbacProxyTLSCipherSuitesFlag, container.Name)
			kubeRbacProxyMinTLSVersionArg = getContainerArgValue(ds.Spec.Template.Spec.Containers, KubeRbacProxyMinTLSVersionFlag, container.Name)
		}
	}

	expectedKubeRbacProxyTLSCipherSuitesArg := fmt.Sprintf("%s%s",
		KubeRbacProxyTLSCipherSuitesFlag,
		strings.Join(crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), ","))

	if expectedKubeRbacProxyTLSCipherSuitesArg != kubeRbacProxyTLSCipherSuitesArg {
		t.Fatalf("incorrect TLS ciphers, \n got %s, \nwant %s", kubeRbacProxyTLSCipherSuitesArg, expectedKubeRbacProxyTLSCipherSuitesArg)
	}

	expectedKubeRbacProxyMinTLSVersionArg := fmt.Sprintf("%s%s",
		KubeRbacProxyMinTLSVersionFlag, APIServerDefaultMinTLSVersion)
	if expectedKubeRbacProxyMinTLSVersionArg != kubeRbacProxyMinTLSVersionArg {
		t.Fatalf("incorrect TLS version \n got %s, \nwant %s", kubeRbacProxyMinTLSVersionArg, expectedKubeRbacProxyMinTLSVersionArg)
	}

	ds2, err := f.NodeExporterDaemonSet()
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(ds, ds2) {
		t.Fatal("expected NodeExporterDaemonSet to be an idempotent function")
	}
}

func TestNodeExporterCollectorSettings(t *testing.T) {
	const defaultIgnoredNetworkDevices = "^(veth.*|[a-f0-9]{15}|[a-f0-9]{4,13}_[1-9][0-9]*|enP.*|ovn-k8s-mp[0-9]*|br-ex|br-int|br-ext|br[0-9]*|tun[0-9]*|cali[a-f0-9]*|bond.*)$"

	tests := []struct {
		name        string
		config      string
		argsPresent []string
		argsAbsent  []string
	}{
		{
			name:   "default config",
			config: "",
			argsPresent: []string{"--no-collector.cpufreq",
				"--no-collector.tcpstat",
				"--no-collector.ethtool",
				"--no-collector.interrupts",
				"--no-collector.softirqs",
				"--no-collector.zoneinfo",
				"--collector.netdev",
				"--collector.netclass",
				"--collector.netclass.netlink",
				"--no-collector.buddyinfo",
				"--no-collector.ksmd",
				"--no-collector.processes",
				"--collector.netdev.device-exclude=" + defaultIgnoredNetworkDevices,
				"--collector.netclass.ignored-devices=" + defaultIgnoredNetworkDevices,
				"--no-collector.systemd",
				"--collector.dmmultipath",
				"--collector.nvmesubsystem",
			},
			argsAbsent: []string{"--collector.cpufreq",
				"--collector.tcpstat",
				"--collector.ethtool",
				"--collector.interrupts",
				"--collector.softirqs",
				"--collector.zoneinfo",
				"--no-collector.netdev",
				"--no-collector.netclass",
				"--collector.buddyinfo",
				"--collector.ksmd",
				"--collector.processes",
				"--collector.systemd",
				"--no-collector.dmmultipath",
				"--no-collector.nvmesubsystem",
			},
		},
		{
			name: "enable cpufreq collector",
			config: `
nodeExporter:
  collectors:
    cpufreq:
      enabled: true
`,
			argsPresent: []string{"--collector.cpufreq"},
			argsAbsent:  []string{"--no-collector.cpufreq"},
		},
		{
			name: "enable tcpstat collector",
			config: `
nodeExporter:
  collectors:
    tcpstat:
      enabled: true
`,
			argsPresent: []string{"--collector.tcpstat"},
			argsAbsent:  []string{"--no-collector.tcpstat"},
		},
		{
			name: "enable ethtool collector",
			config: `
nodeExporter:
  collectors:
    ethtool:
      enabled: true
`,
			argsPresent: []string{
				"--collector.ethtool",
				"--collector.ethtool.device-exclude=" + defaultIgnoredNetworkDevices,
			},
			argsAbsent: []string{"--no-collector.ethtool"},
		},
		{
			name: "enable ethtool collector with custom ignored devices",
			config: `
nodeExporter:
  ignoredNetworkDevices: ["br-int", "lo"]
  collectors:
    ethtool:
      enabled: true
`,
			argsPresent: []string{"--collector.ethtool", "--collector.ethtool.device-exclude=^(br-int|lo)$"},
			argsAbsent:  []string{"--no-collector.ethtool"},
		},
		{
			name: "enable interrupts collector with include pattern",
			config: `
nodeExporter:
  collectors:
    interrupts:
      include: ["LOC;.*"]
`,
			argsPresent: []string{"--collector.interrupts",
				"--collector.interrupts.name-include=^(LOC;.*)$"},
			argsAbsent: []string{"--no-collector.interrupts"},
		},
		{
			name: "enable interrupts collector with include patterns",
			config: `
nodeExporter:
  collectors:
    interrupts:
      include: ["LOC;.*", "NMI;.*"]
`,
			argsPresent: []string{"--collector.interrupts",
				"--collector.interrupts.name-include=^(LOC;.*|NMI;.*)$"},
			argsAbsent: []string{"--no-collector.interrupts"},
		},
		{
			name: "disable interrupts collector when include is empty",
			config: `
nodeExporter:
  collectors:
    interrupts:
      include: []
`,
			argsPresent: []string{"--no-collector.interrupts"},
			argsAbsent:  []string{"--collector.interrupts"},
		},
		{
			name: "enable softirqs collector",
			config: `
nodeExporter:
  collectors:
    softirqs:
      enabled: true
`,
			argsPresent: []string{"--collector.softirqs"},
			argsAbsent:  []string{"--no-collector.softirqs"},
		},
		{
			name: "enable zoneinfo collector",
			config: `
nodeExporter:
  collectors:
    zoneinfo:
      enabled: true
`,
			argsPresent: []string{"--collector.zoneinfo"},
			argsAbsent:  []string{"--no-collector.zoneinfo"},
		},
		{
			name: "disable dmmultipath collector",
			config: `
nodeExporter:
  collectors:
    dmMultipath:
      enabled: false
`,
			argsPresent: []string{"--no-collector.dmmultipath"},
			argsAbsent:  []string{"--collector.dmmultipath"},
		},
		{
			name: "disable nvmesubsystem collector",
			config: `
nodeExporter:
  collectors:
    nvmeSubsystem:
      enabled: false
`,
			argsPresent: []string{"--no-collector.nvmesubsystem"},
			argsAbsent:  []string{"--collector.nvmesubsystem"},
		},
		{
			name: "disable netdev collector",
			config: `
nodeExporter:
  collectors:
    netdev:
      enabled: false
`,
			argsPresent: []string{"--no-collector.netdev"},
			argsAbsent:  []string{"--collector.netdev"},
		},
		{
			name: "disable netclass collector",
			config: `
nodeExporter:
  collectors:
    netclass:
      enabled: false
`,
			argsPresent: []string{"--no-collector.netclass"},
			argsAbsent:  []string{"--collector.netclass"},
		},
		{
			name: "disable netlink mode in netclass collector",
			config: `
nodeExporter:
  collectors:
    netclass:
      enabled: true
      useNetlink: false
`,
			argsPresent: []string{"--collector.netclass"},
			argsAbsent: []string{"--no-collector.netclass",
				"--collector.netclass.netlink"},
		},
		{
			name: "enable buddyinfo collector",
			config: `
nodeExporter:
  collectors:
    buddyinfo:
      enabled: true
`,
			argsPresent: []string{"--collector.buddyinfo"},
			argsAbsent:  []string{"--no-collector.buddyinfo"},
		},
		{
			name: "enable mountstats collector",
			config: `
nodeExporter:
  collectors:
    mountstats:
      enabled: true
`,
			argsPresent: []string{"--collector.mountstats"},
			argsAbsent:  []string{"--no-collector.mountstats"},
		},
		{
			name: "enable ksmd collector",
			config: `
nodeExporter:
  collectors:
    ksmd:
      enabled: true
`,
			argsPresent: []string{"--collector.ksmd"},
			argsAbsent:  []string{"--no-collector.ksmd"},
		},
		{
			name: "enable processes collector",
			config: `
nodeExporter:
  collectors:
    processes:
      enabled: true
`,
			argsPresent: []string{"--collector.processes"},
			argsAbsent:  []string{"--no-collector.processes"},
		},
		{
			name: "configure network interfaces exclusion",
			config: `
nodeExporter:
  ignoredNetworkDevices: ["br-int", "lo"]
`,
			argsPresent: []string{
				"--collector.netclass",
				"--collector.netclass.ignored-devices=^(br-int|lo)$",
				"--collector.netdev",
				"--collector.netdev.device-exclude=^(br-int|lo)$",
			},
			argsAbsent: []string{"--no-collector.netclass", "--no-collector.netdev"},
		},
		{
			name: "configure empty network interfaces exclusion",
			config: `
nodeExporter:
  ignoredNetworkDevices: []
`,
			argsPresent: []string{
				"--collector.netclass",
				"--collector.netclass.ignored-devices=",
				"--collector.netdev",
				"--collector.netdev.device-exclude=",
			},
			argsAbsent: []string{"--no-collector.netclass", "--no-collector.netdev"},
		},
		{
			name: "enable systemd collector without units",
			config: `
nodeExporter:
  collectors:
    systemd:
      enabled: true
`,
			argsPresent: []string{"--collector.systemd",
				"--collector.systemd.unit-include=^()$"},
			argsAbsent: []string{"--no-collector.systemd"},
		},
		{
			name: "enable systemd collector with units",
			config: `
nodeExporter:
  collectors:
    systemd:
      enabled: true
      units:
      - network.+
      - nss.+
`,
			argsPresent: []string{"--collector.systemd",
				"--collector.systemd.unit-include=^(network.+|nss.+)$"},
			argsAbsent: []string{"--no-collector.systemd"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(st *testing.T) {
			c, err := NewConfigFromString(test.config)
			if err != nil {
				t.Fatal(err)
			}
			c.SetImages(map[string]string{
				"node-exporter":   "docker.io/openshift/origin-prometheus-node-exporter:latest",
				"kube-rbac-proxy": "docker.io/openshift/origin-kube-rbac-proxy:latest",
			})

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			ds, err := f.NodeExporterDaemonSet()
			if err != nil {
				t.Fatal(err)
			}
			for _, container := range ds.Spec.Template.Spec.Containers {
				switch container.Name {
				case "node-exporter":
					for _, arg := range test.argsPresent {
						exist := argumentPresent(container, arg)
						if !exist {
							t.Fatalf("missing %s argument for Node Exporter", arg)
						}
					}

					for _, arg := range test.argsAbsent {
						exist := argumentPresent(container, arg)
						if exist {
							t.Fatalf("unexpected %s argument for Node Exporter", arg)
						}
					}
				}
			}
		})

	}

}

func TestNodeExporterDefaultIgnoredNetworkDevices(t *testing.T) {
	c, err := NewConfigFromString(`
nodeExporter:
  collectors:
    ethtool:
      enabled: true
`)
	require.NoError(t, err)
	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	args, err := f.updateNodeExporterArgs(nil)
	require.NoError(t, err)

	for _, flag := range []string{
		"--collector.netdev.device-exclude=",
		"--collector.netclass.ignored-devices=",
		"--collector.ethtool.device-exclude=",
	} {
		t.Run(flag, func(t *testing.T) {
			var pattern string
			for _, arg := range args {
				if value, ok := strings.CutPrefix(arg, flag); ok {
					pattern = value
					break
				}
			}
			require.NotEmpty(t, pattern, "missing %s", flag)
			excluded := regexp.MustCompile(pattern)
			for _, device := range []string{
				"5ed58438ea69a60", // primary pod interface
				"5ed58438ea69a_3", // secondary pod interface
				"5ed58438ea69_12", // two-digit interface index
				"5ed58438ea6_123", // three-digit interface index
				"5ed58438ea_1234", // four-digit interface index
				"5ed5_2147483647", // maximum Linux interface index
				"veth1234",        // existing default exclusion
			} {
				require.True(t, excluded.MatchString(device), "%s should exclude %s", flag, device)
			}
			for _, device := range []string{
				"ens1f0", "eth0_5", "a0_5", // valid devices, not OVN names
				"5ed58438ea69a_0", // not a valid interface index
				"5ed58438ea69_03", // interface indexes have no leading zeros
				"5ed58438ea69a_", "5ed58438ea69a_3extra",
			} {
				require.False(t, excluded.MatchString(device), "%s should not exclude %s", flag, device)
			}
		})
	}
}

func TestNodeExporterGeneralSettings(t *testing.T) {

	tests := []struct {
		name        string
		config      string
		argsPresent []string
		argsAbsent  []string
	}{
		{
			name:        "default config",
			config:      "",
			argsPresent: []string{"--runtime.gomaxprocs=0"},
			argsAbsent:  []string{},
		},
		{
			name: "gomaxprocs setting",
			config: `
nodeExporter:
  maxProcs: 4
`,
			argsPresent: []string{"--runtime.gomaxprocs=4"},
			argsAbsent:  []string{"--runtime.gomaxprocs=0"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(st *testing.T) {
			c, err := NewConfigFromString(test.config)
			if err != nil {
				t.Fatal(err)
			}
			c.SetImages(map[string]string{
				"node-exporter":   "docker.io/openshift/origin-prometheus-node-exporter:latest",
				"kube-rbac-proxy": "docker.io/openshift/origin-kube-rbac-proxy:latest",
			})

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			ds, err := f.NodeExporterDaemonSet()
			if err != nil {
				t.Fatal(err)
			}
			for _, container := range ds.Spec.Template.Spec.Containers {
				switch container.Name {
				case "node-exporter":
					for _, arg := range test.argsPresent {
						exist := argumentPresent(container, arg)
						if !exist {
							t.Fatalf("missing %s argument for Node Exporter", arg)
						}
					}

					for _, arg := range test.argsAbsent {
						exist := argumentPresent(container, arg)
						if exist {
							t.Fatalf("unexpected %s argument for Node Exporter", arg)
						}
					}
				}
			}
		})

	}

}

func TestKubeStateMetrics(t *testing.T) {
	config := `kubeStateMetrics:
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: type
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        foo: bar`

	c, err := NewConfigFromString(config)
	if err != nil {
		t.Fatal(err)
	}
	c.SetImages(map[string]string{
		"kube-state-metrics": "docker.io/openshift/origin-kube-state-metrics:latest",
		"kube-rbac-proxy":    "docker.io/openshift/origin-kube-rbac-proxy:latest",
	})

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

	d, err := f.KubeStateMetricsDeployment()
	if err != nil {
		t.Fatal(err)
	}

	kubeRbacProxyTLSCipherSuitesArg := ""
	kubeRbacProxyMinTLSVersionArg := ""
	for _, container := range d.Spec.Template.Spec.Containers {
		switch container.Name {
		case "kube-state-metrics":
			if container.Image != "docker.io/openshift/origin-kube-state-metrics:latest" {
				t.Fatal("kube-state-metrics image incorrectly configured")
			}
			if !reflect.DeepEqual(container.Resources, *f.config.ClusterMonitoringConfiguration.KubeStateMetricsConfig.Resources) {
				t.Fatal("kube-state-metrics resources incorrectly configured")
			}

		case "kube-rbac-proxy-self", "kube-rbac-proxy-main":
			if container.Image != "docker.io/openshift/origin-kube-rbac-proxy:latest" {
				t.Fatalf("%s image incorrectly configured", container.Name)
			}

			kubeRbacProxyTLSCipherSuitesArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyTLSCipherSuitesFlag, container.Name)
			kubeRbacProxyMinTLSVersionArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyMinTLSVersionFlag, container.Name)
		}
	}

	expectedKubeRbacProxyTLSCipherSuitesArg := fmt.Sprintf("%s%s",
		KubeRbacProxyTLSCipherSuitesFlag,
		strings.Join(crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), ","))

	if expectedKubeRbacProxyTLSCipherSuitesArg != kubeRbacProxyTLSCipherSuitesArg {
		t.Fatalf("incorrect TLS ciphers, \n got %s, \nwant %s", kubeRbacProxyTLSCipherSuitesArg, expectedKubeRbacProxyTLSCipherSuitesArg)
	}

	expectedKubeRbacProxyMinTLSVersionArg := fmt.Sprintf("%s%s",
		KubeRbacProxyMinTLSVersionFlag, APIServerDefaultMinTLSVersion)
	if expectedKubeRbacProxyMinTLSVersionArg != kubeRbacProxyMinTLSVersionArg {
		t.Fatalf("incorrect TLS version \n got %s, \nwant %s", kubeRbacProxyMinTLSVersionArg, expectedKubeRbacProxyMinTLSVersionArg)
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("kube-state-metrics topology spread constraints MaxSkew not configured correctly")
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("kube-state-metrics topology spread constraints WhenUnsatisfiable not configured correctly")
	}

	d2, err := f.KubeStateMetricsDeployment()
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(d, d2) {
		t.Fatal("expected KubeStateMetricsDeployment to be an idempotent function")
	}
}

func TestKubeStateMetricsAdditionalResourceLabels(t *testing.T) {
	defaultAllowList := "--metric-labels-allowlist=pods=[*],nodes=[*],namespaces=[*],persistentvolumes=[*],persistentvolumeclaims=[*],poddisruptionbudgets=[*]"

	tests := []struct {
		name        string
		config      string
		expectedArg string
	}{
		{
			name:        "no additional resource labels",
			config:      "",
			expectedArg: defaultAllowList,
		},
		{
			name: "single resource with specific labels",
			config: `kubeStateMetrics:
  additionalResourceLabels:
  - resource: jobs
    labels:
    - foo
    - bar`,
			expectedArg: defaultAllowList + ",jobs=[foo,bar]",
		},
		{
			name: "multiple resources",
			config: `kubeStateMetrics:
  additionalResourceLabels:
  - resource: jobs
    labels:
    - foo
  - resource: cronjobs
    labels:
    - bar
    - baz`,
			expectedArg: defaultAllowList + ",jobs=[foo],cronjobs=[bar,baz]",
		},
		{
			name: "wildcard labels",
			config: `kubeStateMetrics:
  additionalResourceLabels:
  - resource: cronjobs
    labels:
    - "*"`,
			expectedArg: defaultAllowList + ",cronjobs=[*]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewConfigFromString(tc.config)
			require.NoError(t, err)
			c.SetImages(map[string]string{
				"kube-state-metrics": "docker.io/openshift/origin-kube-state-metrics:latest",
				"kube-rbac-proxy":    "docker.io/openshift/origin-kube-rbac-proxy:latest",
			})

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

			d, err := f.KubeStateMetricsDeployment()
			require.NoError(t, err)

			found := false
			for _, container := range d.Spec.Template.Spec.Containers {
				if container.Name == "kube-state-metrics" {
					for _, arg := range container.Args {
						if strings.HasPrefix(arg, "--metric-labels-allowlist=") {
							found = true
							require.Equal(t, tc.expectedArg, arg)
						}
					}
				}
			}
			require.True(t, found, "--metric-labels-allowlist arg not found in kube-state-metrics container")
		})
	}
}

func TestOpenShiftStateMetrics(t *testing.T) {
	config := `openshiftStateMetrics:
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: type
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        foo: bar`

	c, err := NewConfigFromString(config)

	if err != nil {
		t.Fatal(err)
	}
	c.SetImages(map[string]string{
		"openshift-state-metrics": "docker.io/openshift/origin-openshift-state-metrics:latest",
		"kube-rbac-proxy":         "docker.io/openshift/origin-kube-rbac-proxy:latest",
	})

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

	d, err := f.OpenShiftStateMetricsDeployment()
	if err != nil {
		t.Fatal(err)
	}

	kubeRbacProxyTLSCipherSuitesArg := ""
	kubeRbacProxyMinTLSVersionArg := ""
	for _, container := range d.Spec.Template.Spec.Containers {
		switch container.Name {
		case "openshift-state-metrics":
			if container.Image != "docker.io/openshift/origin-openshift-state-metrics:latest" {
				t.Fatal("openshift-state-metrics image incorrectly configured")
			}
			if !reflect.DeepEqual(container.Resources, *f.config.ClusterMonitoringConfiguration.OpenShiftMetricsConfig.Resources) {
				t.Fatal("openshift-state-metrics resources incorrectly configured")
			}
		case "kube-rbac-proxy-self", "kube-rbac-proxy-main":
			if container.Image != "docker.io/openshift/origin-kube-rbac-proxy:latest" {
				t.Fatal("kube-rbac-proxy image incorrectly configured")
			}
			kubeRbacProxyTLSCipherSuitesArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyTLSCipherSuitesFlag, container.Name)
			kubeRbacProxyMinTLSVersionArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyMinTLSVersionFlag, container.Name)
		}
	}

	expectedKubeRbacProxyTLSCipherSuitesArg := fmt.Sprintf("%s%s",
		KubeRbacProxyTLSCipherSuitesFlag,
		strings.Join(crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), ","))

	if expectedKubeRbacProxyTLSCipherSuitesArg != kubeRbacProxyTLSCipherSuitesArg {
		t.Fatalf("incorrect TLS ciphers, \n got %s, \nwant %s", kubeRbacProxyTLSCipherSuitesArg, expectedKubeRbacProxyTLSCipherSuitesArg)
	}

	expectedKubeRbacProxyMinTLSVersionArg := fmt.Sprintf("%s%s",
		KubeRbacProxyMinTLSVersionFlag, APIServerDefaultMinTLSVersion)
	if expectedKubeRbacProxyMinTLSVersionArg != kubeRbacProxyMinTLSVersionArg {
		t.Fatalf("incorrect TLS version \n got %s, \nwant %s", kubeRbacProxyMinTLSVersionArg, expectedKubeRbacProxyMinTLSVersionArg)
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("openShiftStateMetrics topology spread constraints MaxSkew not configured correctly")
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("openShiftStateMetrics topology spread constraints WhenUnsatisfiable not configured correctly")
	}

	d2, err := f.OpenShiftStateMetricsDeployment()
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(d, d2) {
		t.Fatal("expected OpenShiftStateMetricsDeployment to be an idempotent function")
	}

}

func TestPrometheusK8sControlPlaneRulesFiltered(t *testing.T) {
	tests := []struct {
		name           string
		infrastructure InfrastructureReader
	}{
		{
			name:           "default config",
			infrastructure: defaultInfrastructureReader(),
		},
		{
			name:           "hosted control plane",
			infrastructure: &fakeInfrastructureReader{highlyAvailableInfrastructure: true, hostedControlPlane: true},
		},
	}

	for _, tc := range tests {
		f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), tc.infrastructure, &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
		r, err := f.ControlPlanePrometheusRule()
		if err != nil {
			t.Fatal(err)
		}

		for _, g := range r.Spec.Groups {
			switch g.Name {
			case "kubernetes-system-apiserver", "kubernetes-system-controller-manager", "kubernetes-system-scheduler":
				t.Fatalf("Kubernetes control plane rule group %s found, none expected", g.Name)
			}
		}
	}
}

func TestThanosQuerierConfiguration(t *testing.T) {
	c, err := NewConfigFromString(`thanosQuerier:
  nodeSelector:
    type: foo
  tolerations:
  - effect: PreferNoSchedule
    operator: Exists
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  logLevel: debug
  enableRequestLogging: true
  enableCORS: true
  topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: type
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        foo: bar`)

	if err != nil {
		t.Fatal(err)
	}

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	d, err := f.ThanosQuerierDeployment(
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
		false,
	)
	if err != nil {
		t.Fatal(err)
	}

	for _, container := range d.Spec.Template.Spec.Containers {
		if container.Name == "thanos-query" {
			if !reflect.DeepEqual(container.Resources, *c.ClusterMonitoringConfiguration.ThanosQuerierConfig.Resources) {
				t.Fatal("thanos-query resources not configured correctly")
			}
		}
	}

	for _, tc := range []struct {
		name      string
		want, got interface{}
	}{
		{
			name: "node selector",
			want: map[string]string{"type": "foo"},
			got:  d.Spec.Template.Spec.NodeSelector,
		},
		{
			name: "tolerations",
			want: []v1.Toleration{
				{
					Effect:   "PreferNoSchedule",
					Operator: "Exists",
				},
			},
			got: d.Spec.Template.Spec.Tolerations,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !reflect.DeepEqual(tc.got, tc.want) {
				t.Errorf("want %+v, got %+v", tc.want, tc.got)
			}
		})
	}

	for _, tc := range []struct {
		name      string
		want, got interface{}
	}{
		{
			name: "Topology",
			want: []v1.TopologySpreadConstraint{
				{
					MaxSkew:           1,
					WhenUnsatisfiable: "DoNotSchedule",
				},
			},
			got: d.Spec.Template.Spec.TopologySpreadConstraints[0],
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if reflect.DeepEqual(tc.got, tc.want) {
				t.Errorf("thanos-querier topology spread constraints WhenUnsatisfiable not configured correctly: want %+v, got %+v", tc.want, tc.got)
			}
		})
	}

	kubeRbacProxyTLSCipherSuitesArg := ""
	kubeRbacProxyMinTLSVersionArg := ""
	for _, c := range d.Spec.Template.Spec.Containers {
		switch c.Name {
		case "thanos-query":

			{
				// test request logging config
				const (
					expectLoggingFlag = "--request.logging-config"
					expectResult      = `http:
  options:
    level: DEBUG
    decision:
      log_start: false
      log_end: true
grpc:
  options:
    level: DEBUG
    decision:
      log_start: false
      log_end: true`
				)

				got, ok := getArgValue(c, expectLoggingFlag)
				if !ok {
					t.Fatalf("expected logging flag to be set for Thanos query")
				}
				if got.value != expectResult {
					t.Fatalf("unexpected flag value for Thanos query, wanted %s but got %s", expectResult, got.value)
				}
			}

			{
				// test log level
				const (
					expectLogLevelFlag = "--log.level"
					expectResult       = "debug"
				)

				got, ok := getArgValue(c, expectLogLevelFlag)
				if !ok {
					t.Fatalf("expected log level flag to be set for Thanos query")
				}
				if got.value != expectResult {
					t.Fatalf("unexpected flag value for Thanos query, wanted %s but got %s", expectResult, got.value)
				}
			}

			{
				// test CORS headers flag
				const (
					disableCORSFlag = "--web.disable-cors"
				)

				_, ok := getArgValue(c, disableCORSFlag)
				if ok {
					// For now this "index out of range" prior to this if the flag is set
					t.Fatalf("CORS headers should be enabled on Thanos query")
				}
			}

		case "kube-rbac-proxy", "kube-rbac-proxy-rules", "kube-rbac-proxy-metrics":
			kubeRbacProxyTLSCipherSuitesArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyTLSCipherSuitesFlag, c.Name)
			kubeRbacProxyMinTLSVersionArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyMinTLSVersionFlag, c.Name)
		}
	}
	expectedKubeRbacProxyTLSCipherSuitesArg := fmt.Sprintf("%s%s",
		KubeRbacProxyTLSCipherSuitesFlag,
		strings.Join(crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), ","))

	if expectedKubeRbacProxyTLSCipherSuitesArg != kubeRbacProxyTLSCipherSuitesArg {
		t.Fatalf("incorrect TLS ciphers, \n got %s, \nwant %s", kubeRbacProxyTLSCipherSuitesArg, expectedKubeRbacProxyTLSCipherSuitesArg)
	}

	expectedKubeRbacProxyMinTLSVersionArg := fmt.Sprintf("%s%s",
		KubeRbacProxyMinTLSVersionFlag, APIServerDefaultMinTLSVersion)
	if expectedKubeRbacProxyMinTLSVersionArg != kubeRbacProxyMinTLSVersionArg {
		t.Fatalf("incorrect TLS version \n got %s, \nwant %s", kubeRbacProxyMinTLSVersionArg, expectedKubeRbacProxyMinTLSVersionArg)
	}
}

func TestTelemeterConfiguration(t *testing.T) {
	config := `telemeterClient:
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: type
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        foo: bar`

	c, err := NewConfigFromString(config)
	if err != nil {
		t.Fatal(err)
	}
	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	d, err := f.TelemeterClientDeployment(&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "foo"}}, &v1.Secret{Data: map[string][]byte{"token": []byte("test")}})
	if err != nil {
		t.Fatal(err)
	}

	kubeRbacProxyTLSCipherSuitesArg := ""
	kubeRbacProxyMinTLSVersionArg := ""
	for _, container := range d.Spec.Template.Spec.Containers {
		switch container.Name {
		case "telemeter-client":
			volumeName := "telemeter-trusted-ca-bundle"
			if !volumeConfigured(d.Spec.Template.Spec.Volumes, volumeName) {
				t.Fatalf("trusted CA bundle volume for %s is not configured correctly", container.Name)
			}
			if !volumeMountsConfigured(container.VolumeMounts, volumeName) {
				t.Fatalf("trusted CA bundle volume mount for %s is not configured correctly", container.Name)
			}
			if !reflect.DeepEqual(container.Resources, *f.config.ClusterMonitoringConfiguration.TelemeterClientConfig.Resources) {
				t.Fatal("telemeter-client resources not configured correctly")
			}
		case "kube-rbac-proxy":
			kubeRbacProxyTLSCipherSuitesArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyTLSCipherSuitesFlag, container.Name)
			kubeRbacProxyMinTLSVersionArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyMinTLSVersionFlag, container.Name)
		}
	}

	expectedTokenHash := "8o29vfqfspfr9"

	if tokenHash, ok := d.Spec.Template.Annotations["telemeter-token-hash"]; !ok {
		t.Fatalf("telemeter-token-hash annotation not set in telemeter-client deployment")
	} else if expectedTokenHash != tokenHash {
		t.Fatalf("incorrect token hash on telemeter-token-hash annotation, \n got %s, \nwant %s", tokenHash, expectedTokenHash)
	}

	expectedKubeRbacProxyTLSCipherSuitesArg := fmt.Sprintf("%s%s",
		KubeRbacProxyTLSCipherSuitesFlag,
		strings.Join(crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), ","))

	if expectedKubeRbacProxyTLSCipherSuitesArg != kubeRbacProxyTLSCipherSuitesArg {
		t.Fatalf("incorrect TLS ciphers, \n got %s, \nwant %s", kubeRbacProxyTLSCipherSuitesArg, expectedKubeRbacProxyTLSCipherSuitesArg)
	}

	expectedKubeRbacProxyMinTLSVersionArg := fmt.Sprintf("%s%s",
		KubeRbacProxyMinTLSVersionFlag, APIServerDefaultMinTLSVersion)
	if expectedKubeRbacProxyMinTLSVersionArg != kubeRbacProxyMinTLSVersionArg {
		t.Fatalf("incorrect TLS version \n got %s, \nwant %s", kubeRbacProxyMinTLSVersionArg, expectedKubeRbacProxyMinTLSVersionArg)
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("Telemeter topology spread constraints MaxSkew not configured correctly")
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("Telemeter topology spread constraints WhenUnsatisfiable not configured correctly")
	}
}

func TestTelemeterClientSecret(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		config               string
		existingData         map[string][]byte
		expectedData         map[string][]byte
		updateToSaltExpected bool
	}{
		{
			name: "No existing secret",
			config: `telemeterClient:
  token: mySecretToken
`,
			existingData: map[string][]byte{},
			expectedData: map[string][]byte{
				"token": []byte("mySecretToken"),
			},
			updateToSaltExpected: true,
		},
		{
			name: "Existing secret, salt gets deleted",
			config: `telemeterClient:
  token: mySecretToken
`,
			existingData: map[string][]byte{
				"token": []byte("mySecretToken"),
			},
			expectedData: map[string][]byte{
				"token": []byte("mySecretToken"),
			},
			updateToSaltExpected: true,
		},
		{
			name: "Existing secret, secret changes",
			config: `telemeterClient:
  token: myNewSecretToken
`,
			existingData: map[string][]byte{
				"token": []byte("mySecretToken"),
				"salt":  []byte("1234456789ABCDEF"),
			},
			expectedData: map[string][]byte{
				"token": []byte("myNewSecretToken"),
			},
			updateToSaltExpected: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewConfigFromString(tc.config)
			if err != nil {
				t.Fatal(err)
			}
			c.UserWorkloadConfiguration = NewDefaultUserWorkloadMonitoringConfig()
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			generatedS, err := f.TelemeterClientSecret()
			if err != nil {
				t.Fatal(err)
			}
			byteT, exists := generatedS.Data["token"]
			newToken := string(byteT)
			if !exists {
				t.Fatalf("generated TelemeterClientSecret does not contain a token")
			}
			byteS, exists := generatedS.Data["salt"]
			newSalt := string(byteS)
			if !exists {
				t.Fatalf("generated TelemeterClientSecret does not contain a salt")
			}
			if string(tc.expectedData["token"]) != newToken {
				t.Fatalf("generated token is different from expected, expected %s, got %s", tc.expectedData["token"], newToken)
			}
			if tc.updateToSaltExpected && string(tc.existingData["salt"]) == newSalt {
				t.Fatalf("generated salt remain the same expected it to be different, got %s", newSalt)
			} else if !tc.updateToSaltExpected && string(tc.expectedData["salt"]) != newSalt {
				t.Fatalf("generated salt is different from expected, expected %s, got %s", tc.expectedData["salt"], newSalt)
			}
		})
	}

}

func TestThanosRulerConfiguration(t *testing.T) {
	c, err := NewConfigFromString(``)
	require.NoError(t, err)
	uwc, err := NewUserConfigFromString(`thanosRuler:
  evaluationInterval: 20s
  resources:
    requests:
      cpu: 100m
      memory: 100Mi
    limits:
      cpu: 200m
      memory: 200Mi
  topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: type
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        foo: bar`)

	c.UserWorkloadConfiguration = uwc
	if err != nil {
		t.Fatal(err)
	}
	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{Status: configv1.ConsoleStatus{ConsoleURL: "https://console-openshift-console.apps.foo.devcluster.openshift.com"}})
	tr, err := f.ThanosRulerCustomResource(
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	if tr.Spec.EvaluationInterval != "20s" {
		t.Fatal("Thanos ruler evaluationInterval is not configured correctly")
	}

	if tr.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("Thanos ruler topology spread constraints MaxSkew not configured correctly")
	}

	if tr.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("Thanos ruler topology spread constraints WhenUnsatisfiable not configured correctly")
	}

	if !reflect.DeepEqual(tr.Spec.Resources, *f.config.UserWorkloadConfiguration.ThanosRuler.Resources) {
		t.Fatal("Thanos ruler resources not configured correctly")
	}

	expectedExternalURL := "https://console-openshift-console.apps.foo.devcluster.openshift.com/monitoring"
	if tr.Spec.AlertQueryURL != expectedExternalURL {
		t.Fatalf("Thanos Ruler alertquery URL is not configured correctly, expected %s, but got %s", expectedExternalURL, tr.Spec.AlertQueryURL)
	}

	require.Equal(t, "TLS12", string(*tr.Spec.GRPCServerTLSConfig.SafeTLSConfig.MinVersion))
	require.Equal(t, crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), tr.Spec.GRPCServerTLSConfig.CipherSuites)
	require.Equal(t, []string{"X25519MLKEM768", "X25519", "CurveP256", "CurveP384"}, tr.Spec.GRPCServerTLSConfig.Curves)

}

func TestThanosRulerGRPCCipherSuites(t *testing.T) {
	for _, tc := range []struct {
		name        string
		ciphers     []string
		expected    []string
		expectedErr bool
	}{
		{
			name:     "unsupported ciphers are filtered",
			ciphers:  []string{"AES128-SHA", "ECDHE-RSA-AES256-GCM-SHA384"},
			expected: []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
		},
		{
			name:        "all ciphers are unsupported",
			ciphers:     []string{"AES128-SHA"},
			expectedErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileCustomType,
				Custom: &configv1.CustomTLSProfile{TLSProfileSpec: configv1.TLSProfileSpec{
					Ciphers:       tc.ciphers,
					MinTLSVersion: configv1.VersionTLS12,
				}},
			}
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), newApiserverConfig(profile), &configv1.Console{})
			tr, err := f.ThanosRulerCustomResource(&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "grpc-tls"}}, nil)
			if tc.expectedErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expected, tr.Spec.GRPCServerTLSConfig.CipherSuites)
		})
	}
}

func TestThanosRulerRetentionConfig(t *testing.T) {
	c := mustDefaultConfig()
	c.UserWorkloadConfiguration.ThanosRuler.Retention = "30d"

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

	tr, err := f.ThanosRulerCustomResource(
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
		nil,
	)

	if err != nil {
		t.Fatalf("Unexpected error occured %v", err)
		return
	}

	if tr.Spec.Retention != "30d" {
		t.Fatal("Retention is not configured correctly")
	}
}

func TestThanosRulerRetentionDefaultsToPrometheusRetention(t *testing.T) {
	// Construct a user-workload configuration the same way the operator does in
	// production, i.e. via NewUserConfigFromString, so that UserWorkloadConfiguration
	// defaulting (including retention alignment) is applied.
	uwc, err := NewUserConfigFromString(`
prometheus:
  retention: 45d
`)
	require.NoError(t, err)

	c := mustDefaultConfig()
	c.UserWorkloadConfiguration = uwc

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

	tr, err := f.ThanosRulerCustomResource(
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
		nil,
	)

	if err != nil {
		t.Fatalf("Unexpected error occured %v", err)
		return
	}

	if tr.Spec.Retention != "45d" {
		t.Fatalf("Retention is not configured correctly, expected %s, got %s", "45d", tr.Spec.Retention)
	}
}

func TestPrometheusGoGCRelatedConfig(t *testing.T) {
	for _, tc := range []struct {
		ir    InfrastructureReader
		promf func(*Factory) (*monv1.Prometheus, error)

		expectedGOGC           string
		autoGOMEMLIMITDisabled bool
	}{
		{
			ir: &fakeInfrastructureReader{highlyAvailableInfrastructure: false},
			promf: func(f *Factory) (*monv1.Prometheus, error) {
				return f.PrometheusK8s(&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}}, nil)
			},

			expectedGOGC:           "100",
			autoGOMEMLIMITDisabled: true,
		},
		{
			ir: &fakeInfrastructureReader{highlyAvailableInfrastructure: true},
			promf: func(f *Factory) (*monv1.Prometheus, error) {
				return f.PrometheusK8s(&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}}, nil)
			},

			expectedGOGC: "",
		},
		{
			ir: &fakeInfrastructureReader{highlyAvailableInfrastructure: false},
			promf: func(f *Factory) (*monv1.Prometheus, error) {
				return f.PrometheusUserWorkload(&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}})
			},

			expectedGOGC:           "100",
			autoGOMEMLIMITDisabled: true,
		},
		{
			ir: &fakeInfrastructureReader{highlyAvailableInfrastructure: true},
			promf: func(f *Factory) (*monv1.Prometheus, error) {
				return f.PrometheusUserWorkload(&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}})
			},

			expectedGOGC: "",
		},
	} {
		t.Run("", func(t *testing.T) {
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), tc.ir, &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

			p, err := tc.promf(f)
			require.NoError(t, err)

			var c *v1.Container
			for i := range p.Spec.Containers {
				if p.Spec.Containers[i].Name == "prometheus" {
					c = &p.Spec.Containers[i]
				}
			}
			require.NotNil(t, c)
			if tc.expectedGOGC == "" {
				for _, env := range c.Env {
					require.NotEqual(t, env.Name, "GOGC")
				}
				return
			}

			require.Contains(t, c.Env, v1.EnvVar{Name: "GOGC", Value: tc.expectedGOGC})
			if tc.autoGOMEMLIMITDisabled {
				require.Contains(t, p.Spec.AdditionalArgs, monv1.Argument{Name: "no-auto-gomemlimit"})
			}
		})
	}
}

func TestNonHighlyAvailableInfrastructure(t *testing.T) {
	type spec struct {
		replicas int32
		affinity *v1.Affinity
	}

	tests := []struct {
		name    string
		getSpec func(f *Factory) (spec, error)
	}{
		{
			name: "Prometheus",
			getSpec: func(f *Factory) (spec, error) {
				p, err := f.PrometheusK8s(
					&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
					nil,
				)
				if err != nil {
					return spec{}, err
				}
				return spec{*p.Spec.Replicas, p.Spec.Affinity}, nil
			},
		},
		{
			name: "Alertmanager",
			getSpec: func(f *Factory) (spec, error) {
				a, err := f.AlertmanagerMain()
				if err != nil {
					return spec{}, err
				}
				return spec{*a.Spec.Replicas, a.Spec.Affinity}, nil
			},
		},
		{
			name: "Thanos querier",
			getSpec: func(f *Factory) (spec, error) {
				q, err := f.ThanosQuerierDeployment(
					&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
					true,
				)
				if err != nil {
					return spec{}, err
				}
				return spec{*q.Spec.Replicas, q.Spec.Template.Spec.Affinity}, nil
			},
		},
		{
			name: "Alertmanager (user-workload)",
			getSpec: func(f *Factory) (spec, error) {
				p, err := f.AlertmanagerUserWorkload()
				if err != nil {
					return spec{}, err
				}
				return spec{*p.Spec.Replicas, p.Spec.Affinity}, nil
			},
		},
		{
			name: "Prometheus (user-workload)",
			getSpec: func(f *Factory) (spec, error) {
				p, err := f.PrometheusUserWorkload(
					&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				)
				if err != nil {
					return spec{}, err
				}
				return spec{*p.Spec.Replicas, p.Spec.Affinity}, nil
			},
		},
		{
			name: "Thanos ruler",
			getSpec: func(f *Factory) (spec, error) {
				t, err := f.ThanosRulerCustomResource(
					&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
					nil,
				)
				if err != nil {
					return spec{}, err
				}
				return spec{*t.Spec.Replicas, t.Spec.Affinity}, nil
			},
		},
	}

	for _, tc := range tests {
		f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), &fakeInfrastructureReader{highlyAvailableInfrastructure: false}, &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
		spec, err := tc.getSpec(f)
		if err != nil {
			t.Error(err)
		}

		if spec.replicas != 1 {
			t.Errorf("expecting 1 replica, got %d", spec.replicas)
		}

		if spec.affinity != nil {
			t.Errorf("expected no affinity constraints with 1 replica, got %v", spec.affinity)
		}
	}
}

func TestNonHighlyAvailableInfrastructureServiceMonitors(t *testing.T) {
	tests := []struct {
		name         string
		getEndpoints func(f *Factory) ([]monv1.Endpoint, error)
	}{
		{
			name: "Alermanager Service Monitor",
			getEndpoints: func(f *Factory) ([]monv1.Endpoint, error) {
				sms, err := f.AlertmanagerServiceMonitors()
				if err != nil {
					return nil, err
				}
				return sms[0].Spec.Endpoints, nil
			},
		},
		{
			name: "CMO Service Monitor",
			getEndpoints: func(f *Factory) ([]monv1.Endpoint, error) {
				sms, err := f.ClusterMonitoringOperatorServiceMonitors()
				if err != nil {
					return nil, err
				}
				return sms[0].Spec.Endpoints, nil
			},
		},
		{
			name: "kubelet Service Monitor",
			getEndpoints: func(f *Factory) ([]monv1.Endpoint, error) {
				sms, err := f.ControlPlaneKubeletServiceMonitors()
				if err != nil {
					return nil, err
				}
				return sms[0].Spec.Endpoints, nil
			},
		},
		{
			name: "Kube State Metrics Service Monitor",
			getEndpoints: func(f *Factory) ([]monv1.Endpoint, error) {
				sms, err := f.KubeStateMetricsServiceMonitors()
				if err != nil {
					return nil, err
				}
				return sms[0].Spec.Endpoints, nil
			},
		},
		{
			name: "Node Exporter Service Monitor",
			getEndpoints: func(f *Factory) ([]monv1.Endpoint, error) {
				sms, err := f.NodeExporterServiceMonitors()
				if err != nil {
					return nil, err
				}
				return sms[0].Spec.Endpoints, nil
			},
		},
		{
			name: "OpenShift State Metrics Service Monitor",
			getEndpoints: func(f *Factory) ([]monv1.Endpoint, error) {
				sms, err := f.OpenShiftStateMetricsServiceMonitors()
				if err != nil {
					return nil, err
				}
				return sms[0].Spec.Endpoints, nil
			},
		},
		{
			name: "Prometheus K8s Service Monitor",
			getEndpoints: func(f *Factory) ([]monv1.Endpoint, error) {
				sms, err := f.PrometheusK8sPrometheusServiceMonitors()
				if err != nil {
					return nil, err
				}
				return sms[0].Spec.Endpoints, nil
			},
		},
		{
			name: "Thanos Sidecar Service Monitor",
			getEndpoints: func(f *Factory) ([]monv1.Endpoint, error) {
				pt, err := f.PrometheusK8sThanosSidecarServiceMonitor()
				if err != nil {
					return nil, err
				}
				return pt.Spec.Endpoints, nil
			},
		},
	}
	for _, tc := range tests {
		nonHAFac := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), &fakeInfrastructureReader{highlyAvailableInfrastructure: false}, &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
		noHAEndpoints, err := tc.getEndpoints(nonHAFac)
		if err != nil {
			t.Error(err)
		}
		HAFac := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), &fakeInfrastructureReader{highlyAvailableInfrastructure: true}, &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
		HAEndpoints, err := tc.getEndpoints(HAFac)
		if err != nil {
			t.Error(err)
		}

		for i := range noHAEndpoints {
			if noHAEndpoints[i].Interval == "" {
				continue
			}
			noHAInt, err := time.ParseDuration(string(noHAEndpoints[i].Interval))
			if err != nil {
				t.Errorf("Unexpected error when parsing %s: %v", noHAEndpoints[i].Interval, err)
			}
			HAInt, err := time.ParseDuration(string(HAEndpoints[i].Interval))
			if err != nil {
				t.Errorf("Unexpected error when parsing %s: %v", HAEndpoints[i].Interval, err)
			}

			if HAInt*2 >= 2*time.Minute {
				if noHAInt != 2*time.Minute {
					t.Errorf("Unexpected value. %d should be max 2 minutes", noHAInt)
				}
			} else if noHAInt != HAInt*2 {
				t.Errorf("Unexpected value. %d should be twice as big as %d", noHAInt, HAInt)
			}
		}
	}

}
func TestPodDisruptionBudget(t *testing.T) {
	tests := []struct {
		name   string
		getPDB func(f *Factory) (*policyv1.PodDisruptionBudget, error)
		ha     bool
	}{
		{
			name: "PrometheusK8s HA",
			getPDB: func(f *Factory) (*policyv1.PodDisruptionBudget, error) {
				return f.PrometheusK8sPodDisruptionBudget()
			},
			ha: true,
		},
		{
			name: "PrometheusK8s non-HA",
			getPDB: func(f *Factory) (*policyv1.PodDisruptionBudget, error) {
				return f.PrometheusK8sPodDisruptionBudget()
			},
			ha: false,
		},
		{
			name: "Alertmanager HA",
			getPDB: func(f *Factory) (*policyv1.PodDisruptionBudget, error) {
				return f.AlertmanagerPodDisruptionBudget()
			},
			ha: true,
		},
		{
			name: "Alertmanager non-HA",
			getPDB: func(f *Factory) (*policyv1.PodDisruptionBudget, error) {
				return f.AlertmanagerPodDisruptionBudget()
			},
			ha: false,
		},
		{
			name: "ThanosQuerier HA",
			getPDB: func(f *Factory) (*policyv1.PodDisruptionBudget, error) {
				return f.ThanosQuerierPodDisruptionBudget()
			},
			ha: true,
		},
		{
			name: "ThanosQuerier non-HA",
			getPDB: func(f *Factory) (*policyv1.PodDisruptionBudget, error) {
				return f.ThanosQuerierPodDisruptionBudget()
			},
			ha: false,
		},
		{
			name: "PrometheusUWM HA",
			getPDB: func(f *Factory) (*policyv1.PodDisruptionBudget, error) {
				return f.PrometheusUserWorkloadPodDisruptionBudget()
			},
			ha: true,
		},
		{
			name: "PrometheusUWM non-HA",
			getPDB: func(f *Factory) (*policyv1.PodDisruptionBudget, error) {
				return f.PrometheusUserWorkloadPodDisruptionBudget()
			},
			ha: false,
		},
		{
			name: "ThanosRuler HA",
			getPDB: func(f *Factory) (*policyv1.PodDisruptionBudget, error) {
				return f.ThanosRulerPodDisruptionBudget()
			},
			ha: true,
		},
		{
			name: "ThanosRuler non-HA",
			getPDB: func(f *Factory) (*policyv1.PodDisruptionBudget, error) {
				return f.ThanosRulerPodDisruptionBudget()
			},
			ha: false,
		},
	}

	for _, tc := range tests {
		f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), &fakeInfrastructureReader{highlyAvailableInfrastructure: tc.ha}, &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
		pdb, err := tc.getPDB(f)
		if err != nil {
			t.Error(err)
		}

		if tc.ha && pdb == nil {
			t.Error("expected PodDisruptionBudget in HA infrastructure")
		} else if !tc.ha && pdb != nil {
			t.Error("unexpected PodDisruptionBudget in non-HA infrastructure")
		}
	}

}

func TestPrometheusOperatorUserWorkloadConfiguration(t *testing.T) {
	c := mustDefaultConfig()
	uwc, err := NewUserConfigFromString(`prometheusOperator:
  topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: type
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        foo: bar
  `)

	c.UserWorkloadConfiguration = uwc

	c.SetImages(map[string]string{
		"prometheus-operator":        "docker.io/openshift/origin-prometheus-operator:latest",
		"prometheus-config-reloader": "docker.io/openshift/origin-prometheus-config-reloader:latest",
		"kube-rbac-proxy":            "docker.io/openshift/origin-kube-rbac-proxy:latest",
	})

	if err != nil {
		t.Fatal(err)
	}

	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	d, err := f.PrometheusOperatorUserWorkloadDeployment()
	if err != nil {
		t.Fatal(err)
	}

	kubeRbacProxyTLSCipherSuitesArg := ""
	kubeRbacProxyMinTLSVersionArg := ""
	for _, container := range d.Spec.Template.Spec.Containers {
		switch container.Name {
		case "prometheus-operator":
			if container.Image != "docker.io/openshift/origin-prometheus-operator:latest" {
				t.Fatalf("%s image incorrectly configured", container.Name)
			}

			for _, arg := range []string{
				PrometheusConfigReloaderFlag + "docker.io/openshift/origin-prometheus-config-reloader:latest",
				"--web.listen-address=127.0.0.1:8080",
				"--repair-policy-for-statefulsets=evict",
			} {
				_, found := getArgValue(container, arg)
				require.True(t, found, "%q argument not found", arg)
			}
		case "kube-rbac-proxy":
			if container.Image != "docker.io/openshift/origin-kube-rbac-proxy:latest" {
				t.Fatal("kube-rbac-proxy image incorrectly configured")
			}
			kubeRbacProxyTLSCipherSuitesArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyTLSCipherSuitesFlag, container.Name)
			kubeRbacProxyMinTLSVersionArg = getContainerArgValue(d.Spec.Template.Spec.Containers, KubeRbacProxyMinTLSVersionFlag, container.Name)
		}
	}

	expectedKubeRbacProxyTLSCipherSuitesArg := fmt.Sprintf("%s%s",
		KubeRbacProxyTLSCipherSuitesFlag,
		strings.Join(crypto.OpenSSLToIANACipherSuites(APIServerDefaultTLSCiphers), ","))

	if expectedKubeRbacProxyTLSCipherSuitesArg != kubeRbacProxyTLSCipherSuitesArg {
		t.Fatalf("incorrect TLS ciphers, \n got %s, \nwant %s", kubeRbacProxyTLSCipherSuitesArg, expectedKubeRbacProxyTLSCipherSuitesArg)
	}

	expectedKubeRbacProxyMinTLSVersionArg := fmt.Sprintf("%s%s",
		KubeRbacProxyMinTLSVersionFlag, APIServerDefaultMinTLSVersion)
	if expectedKubeRbacProxyMinTLSVersionArg != kubeRbacProxyMinTLSVersionArg {
		t.Fatalf("incorrect TLS version \n got %s, \nwant %s", kubeRbacProxyMinTLSVersionArg, expectedKubeRbacProxyMinTLSVersionArg)
	}

	d2, err := f.PrometheusOperatorUserWorkloadDeployment()
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(d, d2) {
		t.Fatal("expected PrometheusOperatorUserWorkloadDeployment to be an idempotent function")
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].MaxSkew != 1 {
		t.Fatal("prometheus-operator UWM spread constraints MaxSkew not configured correctly")
	}

	if d.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != "DoNotSchedule" {
		t.Fatal("prometheus-operator UWM spread constraints WhenUnsatisfiable not configured correctly")
	}
}

func TestPrometheusOperatorNodeSelector(t *testing.T) {
	for _, tc := range []struct {
		name           string
		infrastructure InfrastructureReader
		expectedLabels map[string]string
	}{
		{
			name:           "Test default topology, highly available and control plane in-cluster",
			infrastructure: defaultInfrastructureReader(),
			expectedLabels: map[string]string{
				"kubernetes.io/os": "linux",
				nodeSelectorMaster: "",
			},
		},
		{
			name:           "Test hypershift topology, highly available and control plane external",
			infrastructure: &fakeInfrastructureReader{highlyAvailableInfrastructure: true, hostedControlPlane: true},
			expectedLabels: map[string]string{
				"kubernetes.io/os": "linux",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewConfigFromString(`
enableUserWorkload: true
`)
			if err != nil {
				t.Fatal(err)
			}
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", c, tc.infrastructure, &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			d, err := f.PrometheusOperatorDeployment()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(d.Spec.Template.Spec.NodeSelector, tc.expectedLabels) {
				t.Fatalf("prometheus-operator nodeSelector is not configured correctly\n\ngot:\n\n%#+v\n\nexpected:\n\n%#+v\n", d.Spec.Template.Spec.NodeSelector, tc.expectedLabels)
			}
			uwlDeployment, err := f.PrometheusOperatorUserWorkloadDeployment()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(uwlDeployment.Spec.Template.Spec.NodeSelector, tc.expectedLabels) {
				t.Fatalf("user workload monitoring prometheus-operator nodeSelector is not configured correctly\n\ngot:\n\n%#+v\n\nexpected:\n\n%#+v\n", d.Spec.Template.Spec.NodeSelector, tc.expectedLabels)
			}
		})
	}
}

func TestSetArg(t *testing.T) {
	tests := []struct {
		name         string
		args         []string
		expectedArgs []string
		argName      string
		argValue     string
	}{
		{
			name: "shared prefix",
			args: []string{
				"--collector.netclass",
				"--collector.netclass.ignored-devices=^(veth.*|[a-f0-9]{15}|enP.*|ovn-k8s-mp[0-9]*|br-ex|br-int|br-ext|br[0-9]*|tun[0-9]*|cali[a-f0-9]*)$",
			},
			expectedArgs: []string{
				"--collector.netclass",
				"--collector.netclass.ignored-devices=^(veth.*|[a-f0-9]{15}|enP.*|ovn-k8s-mp[0-9]*|br-ex|br-int|br-ext|br[0-9]*|tun[0-9]*|cali[a-f0-9]*)$",
			},
			argName:  "--collector.netclass",
			argValue: "",
		},
		{
			name: "modify value",
			args: []string{
				"--collector.netclass",
				"--collector.netclass.ignored-devices=^(veth.*|[a-f0-9]{15}|enP.*|ovn-k8s-mp[0-9]*|br-ex|br-int|br-ext|br[0-9]*|tun[0-9]*|cali[a-f0-9]*)$",
			},
			expectedArgs: []string{
				"--collector.netclass",
				"--collector.netclass.ignored-devices=^(veth.*|[a-f0-9]{15})$",
			},
			argName:  "--collector.netclass.ignored-devices=",
			argValue: "^(veth.*|[a-f0-9]{15})$",
		},
		{
			name: "append flag",
			args: []string{
				"--collector.netclass",
				"--collector.netclass.ignored-devices=^(veth.*|[a-f0-9]{15}|enP.*|ovn-k8s-mp[0-9]*|br-ex|br-int|br-ext|br[0-9]*|tun[0-9]*|cali[a-f0-9]*)$",
			},
			expectedArgs: []string{
				"--collector.netclass",
				"--collector.netclass.ignored-devices=^(veth.*|[a-f0-9]{15}|enP.*|ovn-k8s-mp[0-9]*|br-ex|br-int|br-ext|br[0-9]*|tun[0-9]*|cali[a-f0-9]*)$",
				"--collector.netdev",
			},
			argName:  "--collector.netdev",
			argValue: "",
		},
		{
			name: "append argument with value",
			args: []string{
				"--collector.netclass",
			},
			expectedArgs: []string{
				"--collector.netclass",
				"--collector.netclass.ignored-devices=^(veth.*|[a-f0-9]{15}|enP.*|ovn-k8s-mp[0-9]*|br-ex|br-int|br-ext|br[0-9]*|tun[0-9]*|cali[a-f0-9]*)$",
			},
			argName:  "--collector.netclass.ignored-devices=",
			argValue: "^(veth.*|[a-f0-9]{15}|enP.*|ovn-k8s-mp[0-9]*|br-ex|br-int|br-ext|br[0-9]*|tun[0-9]*|cali[a-f0-9]*)$",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			newArgs := setArg(test.args, test.argName, test.argValue)
			if !reflect.DeepEqual(test.expectedArgs, newArgs) {
				t.Fatalf("expecting: %v get: %v ", test.expectedArgs, newArgs)
			}
		})
	}

}

func volumeConfigured(volumes []v1.Volume, volumeName string) bool {
	for _, volume := range volumes {
		if volume.Name == volumeName {
			return true
		}
	}
	return false
}

func volumeMountsConfigured(volumeMounts []v1.VolumeMount, volumeName string) bool {
	for _, volumeMount := range volumeMounts {
		if volumeMount.Name == volumeName {
			return true
		}
	}
	return false
}

func TestHashByteMapData(t *testing.T) {
	s := v1.Secret{
		Data: map[string][]byte{
			"key1": []byte("value1"),
			"key2": []byte("value2"),
			"key3": []byte("value3"),
		},
	}

	h := hashByteMap(s.Data)
	for i := 0; i < 100; i++ {
		require.Equal(t, h, hashByteMap(s.Data), "hashing not stable")
	}
}

func TestHashStringMapData(t *testing.T) {
	cm := v1.ConfigMap{
		Data: map[string]string{
			"key1": "value1",
			"key2": "value2",
			"key3": "value3",
		},
	}

	h := hashStringMap(cm.Data)
	for i := 0; i < 100; i++ {
		require.Equal(t, h, hashStringMap(cm.Data), "hashing not stable")
	}
}

func TestAlertmanagerProxy(t *testing.T) {
	for _, tc := range []struct {
		proxyReader ProxyReader
		assertFn    func(*testing.T, *v1.Container)
	}{
		{
			proxyReader: &fakeProxyReader{},
			assertFn: func(t *testing.T, c *v1.Container) {
				t.Helper()

				require.Len(t, c.Env, 3)
				require.Equal(t, c.Env[0].Value, "")
				require.Equal(t, c.Env[1].Value, "")
				require.Equal(t, c.Env[2].Value, "")
			},
		},
		{
			proxyReader: &fakeProxyReader{
				httpProxy:  "http://example.com:8080/",
				httpsProxy: "https://example.com:8080/",
				noProxy:    "local.example.com",
			},
			assertFn: func(t *testing.T, c *v1.Container) {
				t.Helper()

				require.Len(t, c.Env, 3)
				require.Equal(t, c.Env[0].Name, "HTTP_PROXY")
				require.Equal(t, c.Env[0].Value, "http://example.com:8080/")
				require.Equal(t, c.Env[1].Name, "HTTPS_PROXY")
				require.Equal(t, c.Env[1].Value, "https://example.com:8080/")
				require.Equal(t, c.Env[2].Name, "NO_PROXY")
				require.Equal(t, c.Env[2].Value, "local.example.com")
			},
		},
	} {
		t.Run("", func(t *testing.T) {
			findContainer := func(am *monv1.Alertmanager) *v1.Container {
				for _, c := range am.Spec.Containers {
					if c.Name == "alertmanager" {
						return &c
					}
				}

				return nil
			}

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), tc.proxyReader, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

			t.Run("main", func(t *testing.T) {
				am, err := f.AlertmanagerMain()
				require.NoError(t, err)

				amc := findContainer(am)
				require.NotNil(t, amc)
				tc.assertFn(t, amc)
			})

			t.Run("user", func(t *testing.T) {
				am, err := f.AlertmanagerUserWorkload()
				require.NoError(t, err)

				amc := findContainer(am)
				require.NotNil(t, amc)
				tc.assertFn(t, amc)
			})
		})
	}
}

func TestPrometheusProxy(t *testing.T) {
	for _, tc := range []struct {
		proxyReader ProxyReader
		assertFn    func(*testing.T, *v1.Container)
	}{
		{
			proxyReader: &fakeProxyReader{},
			assertFn: func(t *testing.T, c *v1.Container) {
				t.Helper()

				require.Len(t, c.Env, 3)
				require.Equal(t, c.Env[0].Value, "")
				require.Equal(t, c.Env[1].Value, "")
				require.Equal(t, c.Env[2].Value, "")
			},
		},
		{
			proxyReader: &fakeProxyReader{
				httpProxy:  "http://example.com:8080/",
				httpsProxy: "https://example.com:8080/",
				noProxy:    "local.example.com",
			},
			assertFn: func(t *testing.T, c *v1.Container) {
				t.Helper()

				require.Len(t, c.Env, 3)
				require.Equal(t, c.Env[0].Name, "HTTP_PROXY")
				require.Equal(t, c.Env[0].Value, "http://example.com:8080/")
				require.Equal(t, c.Env[1].Name, "HTTPS_PROXY")
				require.Equal(t, c.Env[1].Value, "https://example.com:8080/")
				require.Equal(t, c.Env[2].Name, "NO_PROXY")
				require.Equal(t, c.Env[2].Value, "local.example.com")
			},
		},
	} {
		t.Run("", func(t *testing.T) {
			findContainer := func(am *monv1.Prometheus) *v1.Container {
				for _, c := range am.Spec.Containers {
					if c.Name == "prometheus" {
						return &c
					}
				}

				return nil
			}

			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), tc.proxyReader, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

			t.Run("main", func(t *testing.T) {
				p, err := f.PrometheusK8s(
					&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
					nil,
				)
				require.NoError(t, err)

				amc := findContainer(p)
				require.NotNil(t, amc)
				tc.assertFn(t, amc)
			})

			t.Run("user", func(t *testing.T) {
				p, err := f.PrometheusUserWorkload(
					&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "foo"}},
				)
				require.NoError(t, err)

				pc := findContainer(p)
				require.NotNil(t, pc)
				tc.assertFn(t, pc)
			})
		})
	}
}

func TestDescriptionWithoutPlaceholder(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name: "With placeholder",
			input: `Expose blabla
* Port 0000 blabla foo
xx_omitted_before_deploy__test_file_name:foo.yaml
* Port 1111 blabla bar
xx_omitted_before_deploy__test_file_name:foo.yaml`,
			expected: `Expose blabla
* Port 0000 blabla foo
* Port 1111 blabla bar`,
		},
		{
			name: "Without placeholder",
			input: `Expose blabla
* Port 2222 blabla foo
* Port 3333 blabla bar`,
			expected: `Expose blabla
* Port 2222 blabla foo
* Port 3333 blabla bar`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.expected, descriptionWithoutPlaceholder(tt.input))
		})
	}
}

func TestSetTLSSecurityConfiguration(t *testing.T) {
	tests := []struct {
		name               string
		apiServerConfig    *APIServerConfig
		initialArgs        []string
		tlsCipherSuitesArg string
		tlsMinVersionArg   string
		finalArgs          []string
	}{
		{
			name:               "Empty APIServerConfig",
			apiServerConfig:    &APIServerConfig{},
			initialArgs:        []string{"--foo=bar"},
			tlsCipherSuitesArg: "--tls-cipher-suites=",
			tlsMinVersionArg:   "--tls-min-version=",
			finalArgs: []string{
				"--foo=bar",
				"--tls-cipher-suites=TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
				"--tls-min-version=VersionTLS12",
			},
		},
		{
			name:               "Empty APIServerConfig args to override",
			apiServerConfig:    &APIServerConfig{},
			initialArgs:        []string{"--foo=bar", "--tls-cipher-suites=toOverride", "--tls-min-version=toOverride"},
			tlsCipherSuitesArg: "--tls-cipher-suites=",
			tlsMinVersionArg:   "--tls-min-version=",
			finalArgs: []string{
				"--foo=bar",
				"--tls-cipher-suites=TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
				"--tls-min-version=VersionTLS12",
			},
		},
		{
			name: "Custom TLSSecurityProfile",
			apiServerConfig: NewAPIServerConfig(&configv1.APIServer{
				Spec: configv1.APIServerSpec{
					TLSSecurityProfile: &configv1.TLSSecurityProfile{
						Type: configv1.TLSProfileCustomType,
						Custom: &configv1.CustomTLSProfile{
							TLSProfileSpec: configv1.TLSProfileSpec{
								Ciphers: []string{
									"ECDHE-RSA-AES128-GCM-SHA256",
									"ECDHE-ECDSA-AES256-GCM-SHA384",
								},
								MinTLSVersion: "VersionTLS10",
							},
						},
					},
				},
			}),
			initialArgs:        []string{"--foo=bar", "--tls-cipher-suites=toOverride", "--tls-min-version=toOverride"},
			tlsCipherSuitesArg: "--tls-cipher-suites=",
			tlsMinVersionArg:   "--tls-min-version=",
			finalArgs: []string{
				"--foo=bar",
				"--tls-cipher-suites=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
				"--tls-min-version=VersionTLS10",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := NewFactory(
				"openshift-monitoring",
				"openshift-user-workload-monitoring",
				mustDefaultConfig(),
				defaultInfrastructureReader(),
				&fakeProxyReader{},
				NewAssets(assetsPath),
				tt.apiServerConfig,
				&configv1.Console{},
			)
			require.Equal(t, tt.finalArgs, f.setTLSSecurityConfiguration(tt.initialArgs, tt.tlsCipherSuitesArg, tt.tlsMinVersionArg))
		})
	}
}

func TestPromConfigurationExternalLabels(t *testing.T) {
	for _, p := range []struct {
		promFieldName string
		parser        func(string) error
	}{
		// platform and UWM
		{promFieldName: "prometheusK8s", parser: func(s string) error {
			_, err := NewConfigFromString(s)
			return err
		}},
		{promFieldName: "prometheus", parser: func(s string) error {
			_, err := NewUserConfigFromString(s)
			return err
		}},
	} {
		t.Run(p.promFieldName, func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				template   string
				shouldFail bool
			}{
				{
					name: "all reserved labels",
					template: `%s:
  externalLabels:
    prometheus: foo
    prometheus_replica: bar
`,
					shouldFail: true,
				},
				{
					name: "no reserved",
					template: `%s:
  externalLabels:
    foo: bar
    bar: foo
`,
				},
				{
					name: "one reserved",
					template: `%s:
  externalLabels:
    cluster: bar
    bar: foo
`,
					shouldFail: true,
				},
				{
					name: "one rempty reserved",
					template: `%s:
  externalLabels:
    cluster:
    bar: foo
`,
					shouldFail: true,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					config := fmt.Sprintf(tc.template, p.promFieldName)
					err := p.parser(config)
					if tc.shouldFail {
						require.Error(t, err)
						// Ensure we’re testing what we intend.
						require.ErrorContains(t, err, "cannot be set in externalLabels")
						return
					}
					require.NoError(t, err)
				})
			}
		})
	}
}

func mustDefaultConfig() *Config {
	cfg, err := NewConfigFromString("{}")
	if err != nil {
		panic(err)
	}

	return cfg
}
