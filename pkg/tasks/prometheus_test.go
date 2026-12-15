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
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	openshiftconfigclientset "github.com/openshift/client-go/config/clientset/versioned"
	configv1client "github.com/openshift/client-go/config/clientset/versioned/typed/config/v1"
	"github.com/openshift/library-go/pkg/operator/events"
	monv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	monfake "github.com/prometheus-operator/prometheus-operator/pkg/client/versioned/fake"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	apiregistrationv1 "k8s.io/kube-aggregator/pkg/apis/apiregistration/v1"
	aggregatorclient "k8s.io/kube-aggregator/pkg/client/clientset_generated/clientset"
	apiregistrationv1client "k8s.io/kube-aggregator/pkg/client/clientset_generated/clientset/typed/apiregistration/v1"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/openshift/cluster-monitoring-operator/pkg/client"
	"github.com/openshift/cluster-monitoring-operator/pkg/manifests"
)

type fakeInfrastructureReader struct{}

func (f *fakeInfrastructureReader) HighlyAvailableInfrastructure() bool { return true }
func (f *fakeInfrastructureReader) HostedControlPlane() bool            { return false }

type fakeProxyReader struct{}

func (f *fakeProxyReader) HTTPProxy() string  { return "" }
func (f *fakeProxyReader) HTTPSProxy() string { return "" }
func (f *fakeProxyReader) NoProxy() string    { return "" }

type fakeConfigClient struct {
	openshiftconfigclientset.Interface
}

func (f *fakeConfigClient) ConfigV1() configv1client.ConfigV1Interface {
	return &fakeConfigV1Client{}
}

type fakeConfigV1Client struct {
	configv1client.ConfigV1Interface
}

func (f *fakeConfigV1Client) ClusterOperators() configv1client.ClusterOperatorInterface {
	return &fakeClusterOperatorsClient{}
}

type fakeClusterOperatorsClient struct {
	configv1client.ClusterOperatorInterface
}

func (f *fakeClusterOperatorsClient) Get(_ context.Context, name string, _ metav1.GetOptions) (*configv1.ClusterOperator, error) {
	return nil, apierrors.NewNotFound(schema.GroupResource{Group: "config.openshift.io", Resource: "clusteroperators"}, name)
}

type fakeAggregatorClient struct {
	aggregatorclient.Interface
	mu          sync.Mutex
	apiServices map[string]*apiregistrationv1.APIService
}

func newFakeAggregatorClient() *fakeAggregatorClient {
	return &fakeAggregatorClient{
		apiServices: make(map[string]*apiregistrationv1.APIService),
	}
}

func (f *fakeAggregatorClient) ApiregistrationV1() apiregistrationv1client.ApiregistrationV1Interface {
	return &fakeApiregistrationV1Client{parent: f}
}

type fakeApiregistrationV1Client struct {
	apiregistrationv1client.ApiregistrationV1Interface
	parent *fakeAggregatorClient
}

func (f *fakeApiregistrationV1Client) APIServices() apiregistrationv1client.APIServiceInterface {
	return &fakeAPIServicesClient{parent: f.parent}
}

type fakeAPIServicesClient struct {
	apiregistrationv1client.APIServiceInterface
	parent *fakeAggregatorClient
}

func (f *fakeAPIServicesClient) Get(_ context.Context, name string, _ metav1.GetOptions) (*apiregistrationv1.APIService, error) {
	f.parent.mu.Lock()
	defer f.parent.mu.Unlock()
	obj, ok := f.parent.apiServices[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: "apiregistration.k8s.io", Resource: "apiservices"}, name)
	}
	return obj.DeepCopy(), nil
}

func (f *fakeAPIServicesClient) Create(_ context.Context, obj *apiregistrationv1.APIService, _ metav1.CreateOptions) (*apiregistrationv1.APIService, error) {
	f.parent.mu.Lock()
	defer f.parent.mu.Unlock()
	if _, exists := f.parent.apiServices[obj.Name]; exists {
		return nil, apierrors.NewAlreadyExists(schema.GroupResource{Group: "apiregistration.k8s.io", Resource: "apiservices"}, obj.Name)
	}
	cp := obj.DeepCopy()
	f.parent.apiServices[obj.Name] = cp
	return cp.DeepCopy(), nil
}

func (f *fakeAPIServicesClient) Update(_ context.Context, obj *apiregistrationv1.APIService, _ metav1.UpdateOptions) (*apiregistrationv1.APIService, error) {
	f.parent.mu.Lock()
	defer f.parent.mu.Unlock()
	cp := obj.DeepCopy()
	f.parent.apiServices[obj.Name] = cp
	return cp.DeepCopy(), nil
}

type taskFunc func(context.Context) error

func (f taskFunc) Run(ctx context.Context) error {
	return f(ctx)
}

func newTestFactoryAndConfig(t *testing.T) (*manifests.Factory, *manifests.Config) {
	t.Helper()
	cfg, err := manifests.NewConfigFromString("{}")
	require.NoError(t, err)

	factory := manifests.NewFactory(
		"openshift-monitoring",
		"openshift-user-workload-monitoring",
		cfg,
		&fakeInfrastructureReader{},
		&fakeProxyReader{},
		manifests.NewAssets("../../assets"),
		&manifests.APIServerConfig{},
		&configv1.Console{},
	)
	return factory, cfg
}

func newTestPrerequisites(t *testing.T, factory *manifests.Factory) []runtime.Object {
	t.Helper()

	metricsCerts, err := factory.MetricsClientCerts()
	require.NoError(t, err)
	metricsCerts.Data = map[string][]byte{"tls.crt": []byte("cert"), "tls.key": []byte("key")}

	federateCerts, err := factory.FederateClientCerts()
	require.NoError(t, err)
	federateCerts.Data = map[string][]byte{"tls.crt": []byte("cert"), "tls.key": []byte("key")}

	grpcSecret, err := factory.GRPCSecret()
	require.NoError(t, err)
	grpcSecret.Data = map[string][]byte{
		"ca.crt":                []byte("ca"),
		"prometheus-server.crt": []byte("cert"),
		"prometheus-server.key": []byte("key"),
	}

	metricsServerClientCerts, err := factory.MetricsServerClientCerts()
	require.NoError(t, err)
	metricsServerClientCerts.Data = map[string][]byte{"tls.crt": []byte("cert"), "tls.key": []byte("key")}

	return []runtime.Object{
		&v1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "openshift-config-managed",
				Name:      "kubelet-serving-ca",
			},
			Data: map[string]string{"ca-bundle.crt": "kubelet-ca"},
		},
		&v1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kube-system",
				Name:      "extension-apiserver-authentication",
			},
			Data: map[string]string{
				"client-ca-file":                     "client-ca",
				"requestheader-client-ca-file":       "req-ca",
				"requestheader-allowed-names":        `["aggregator"]`,
				"requestheader-extra-headers-prefix": `["X-Remote-Extra-"]`,
				"requestheader-group-headers":        `["X-Remote-Group"]`,
				"requestheader-username-headers":     `["X-Remote-User"]`,
			},
		},
		&v1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "openshift-monitoring",
				Name:      "metrics-server-tls",
			},
			Data: map[string][]byte{"tls.crt": []byte("cert"), "tls.key": []byte("key")},
		},
		metricsCerts,
		federateCerts,
		grpcSecret,
		metricsServerClientCerts,
	}
}

func newTestClient(kclient *fake.Clientset, mclient *monfake.Clientset) *client.Client {
	return client.New(
		"v0.0.0",
		"openshift-monitoring",
		"openshift-user-workload-monitoring",
		client.KubernetesClient(kclient),
		client.MonitoringClient(mclient),
		client.OpenshiftConfigClient(&fakeConfigClient{}),
		client.AggregatorClient(newFakeAggregatorClient()),
		client.EventRecorder(events.NewInMemoryRecorder("test", clocktesting.NewFakePassiveClock(time.Now()))),
	)
}

func TestPrometheusRBACFirstInstallNoConcurrentWrites(t *testing.T) {
	factory, cfg := newTestFactoryAndConfig(t)
	kclient := fake.NewSimpleClientset(newTestPrerequisites(t, factory)...)
	mclient := monfake.NewSimpleClientset()
	cl := newTestClient(kclient, mclient)

	var (
		inGroup2              atomic.Bool
		crCreates, crbCreates atomic.Int32
		group2PromRBACWrites  atomic.Int32
		metricsServerSawRBAC  atomic.Bool
	)

	kclient.PrependReactor("create", "clusterroles", func(action k8stesting.Action) (bool, runtime.Object, error) {
		obj := action.(k8stesting.CreateAction).GetObject().(metav1.Object)
		if obj.GetName() == "prometheus-k8s" {
			crCreates.Add(1)
			if inGroup2.Load() {
				group2PromRBACWrites.Add(1)
			}
		}
		return false, nil, nil
	})
	kclient.PrependReactor("update", "clusterroles", func(action k8stesting.Action) (bool, runtime.Object, error) {
		obj := action.(k8stesting.UpdateAction).GetObject().(metav1.Object)
		if obj.GetName() == "prometheus-k8s" && inGroup2.Load() {
			group2PromRBACWrites.Add(1)
		}
		return false, nil, nil
	})
	kclient.PrependReactor("create", "clusterrolebindings", func(action k8stesting.Action) (bool, runtime.Object, error) {
		obj := action.(k8stesting.CreateAction).GetObject().(metav1.Object)
		if obj.GetName() == "prometheus-k8s" {
			crbCreates.Add(1)
			if inGroup2.Load() {
				group2PromRBACWrites.Add(1)
			}
		}
		return false, nil, nil
	})
	kclient.PrependReactor("update", "clusterrolebindings", func(action k8stesting.Action) (bool, runtime.Object, error) {
		obj := action.(k8stesting.UpdateAction).GetObject().(metav1.Object)
		if obj.GetName() == "prometheus-k8s" && inGroup2.Load() {
			group2PromRBACWrites.Add(1)
		}
		return false, nil, nil
	})

	promTask := NewPrometheusTask(cl, factory, cfg)
	// Bypass the 10s poll interval in ValidatePrometheus after verifying Prometheus/k8s creation.
	promTask.validation = taskFunc(func(ctx context.Context) error {
		_, err := cl.GetPrometheus(ctx, "openshift-monitoring", "k8s")
		return err
	})

	metricsTask := NewMetricsServerTask("openshift-monitoring", cl, factory, cfg)
	metricsWrapper := taskFunc(func(ctx context.Context) error {
		inGroup2.Store(true)
		// Confirm prometheus-k8s RBAC already exists before MetricsServer starts.
		_, crErr := kclient.RbacV1().ClusterRoles().Get(ctx, "prometheus-k8s", metav1.GetOptions{})
		_, crbErr := kclient.RbacV1().ClusterRoleBindings().Get(ctx, "prometheus-k8s", metav1.GetOptions{})
		if crErr == nil && crbErr == nil {
			metricsServerSawRBAC.Store(true)
		}
		return metricsTask.Run(ctx)
	})

	promWrapper := taskFunc(func(ctx context.Context) error {
		inGroup2.Store(true)
		return promTask.Run(ctx)
	})

	runner := NewTaskRunner(
		cl,
		NewTaskGroup([]*TaskSpec{
			NewTaskSpec("UpdatingPrometheusRBAC", NewPrometheusRBACTask(cl, factory)),
		}),
		NewTaskGroup([]*TaskSpec{
			NewTaskSpec("UpdatingPrometheus", promWrapper),
			NewTaskSpec("UpdatingMetricsServer", metricsWrapper),
		}),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	errs := runner.RunAll(ctx)
	require.Empty(t, errs)
	require.Equal(t, int32(1), crCreates.Load(), "ClusterRole/prometheus-k8s should be created exactly once")
	require.Equal(t, int32(1), crbCreates.Load(), "ClusterRoleBinding/prometheus-k8s should be created exactly once")
	require.Zero(t, group2PromRBACWrites.Load(), "Group 2 tasks should not write prometheus-k8s RBAC")
	require.True(t, metricsServerSawRBAC.Load(), "MetricsServer should see prometheus-k8s RBAC already reconciled before starting")

	_, err := mclient.MonitoringV1().Prometheuses("openshift-monitoring").Get(ctx, "k8s", metav1.GetOptions{})
	require.NoError(t, err, "Prometheus/k8s should be created on first install")
}

func TestPrometheusRBACTaskExistingResources(t *testing.T) {
	factory, _ := newTestFactoryAndConfig(t)

	expectedCR, err := factory.PrometheusK8sClusterRole()
	require.NoError(t, err)
	expectedCRB, err := factory.PrometheusK8sClusterRoleBinding()
	require.NoError(t, err)

	driftedCR := expectedCR.DeepCopy()
	driftedCR.Rules = nil
	driftedCRB := expectedCRB.DeepCopy()
	driftedCRB.Subjects = nil

	kclient := fake.NewSimpleClientset(driftedCR, driftedCRB)
	cl := newTestClient(kclient, monfake.NewSimpleClientset())

	task := NewPrometheusRBACTask(cl, factory)
	require.NoError(t, task.Run(context.Background()))

	gotCR, err := kclient.RbacV1().ClusterRoles().Get(context.Background(), expectedCR.Name, metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, expectedCR.Rules, gotCR.Rules)

	gotCRB, err := kclient.RbacV1().ClusterRoleBindings().Get(context.Background(), expectedCRB.Name, metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, expectedCRB.Subjects, gotCRB.Subjects)
	require.Equal(t, expectedCRB.RoleRef, gotCRB.RoleRef)

	// Re-running when already reconciled should not issue redundant updates.
	var updates atomic.Int32
	kclient.PrependReactor("update", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		updates.Add(1)
		return false, nil, nil
	})
	require.NoError(t, task.Run(context.Background()))
	require.Zero(t, updates.Load())
}

func TestPrometheusRBACTaskErrors(t *testing.T) {
	t.Run("permission denial surfaces error", func(t *testing.T) {
		factory, _ := newTestFactoryAndConfig(t)
		kclient := fake.NewSimpleClientset()
		kclient.PrependReactor("create", "clusterrolebindings", func(action k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(
				schema.GroupResource{Group: rbacv1.GroupName, Resource: "clusterrolebindings"},
				"prometheus-k8s",
				errors.New("permission denied"),
			)
		})

		cl := newTestClient(kclient, monfake.NewSimpleClientset())
		err := NewPrometheusRBACTask(cl, factory).Run(context.Background())
		require.Error(t, err)
		require.True(t, apierrors.IsForbidden(err), "expected Forbidden error, got: %v", err)
	})

	t.Run("conflicting ownership / immutable roleRef surfaces error", func(t *testing.T) {
		factory, _ := newTestFactoryAndConfig(t)
		expectedCRB, err := factory.PrometheusK8sClusterRoleBinding()
		require.NoError(t, err)

		conflictingCRB := expectedCRB.DeepCopy()
		conflictingCRB.RoleRef.Name = "some-other-role"
		conflictingCRB.OwnerReferences = []metav1.OwnerReference{
			{
				APIVersion: "v1",
				Kind:       "ConfigMap",
				Name:       "external-owner",
				UID:        "external-uid",
			},
		}

		kclient := fake.NewSimpleClientset(conflictingCRB)
		kclient.PrependReactor("update", "clusterrolebindings", func(action k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewInvalid(
				schema.GroupKind{Group: rbacv1.GroupName, Kind: "ClusterRoleBinding"},
				"prometheus-k8s",
				field.ErrorList{field.Invalid(field.NewPath("roleRef"), conflictingCRB.RoleRef, "cannot change roleRef")},
			)
		})

		cl := newTestClient(kclient, monfake.NewSimpleClientset())
		err = NewPrometheusRBACTask(cl, factory).Run(context.Background())
		require.Error(t, err)
		require.True(t, apierrors.IsInvalid(err), "expected Invalid error for conflicting RoleRef, got: %v", err)
	})
}

func TestPrometheusTaskCreateFailureMissingPrometheusFastFails(t *testing.T) {
	factory, cfg := newTestFactoryAndConfig(t)
	// Omit openshift-config-managed/kubelet-serving-ca so PrometheusTask.create fails
	// before CreateOrUpdatePrometheus is ever reached.
	kclient := fake.NewSimpleClientset()
	mclient := monfake.NewSimpleClientset()

	var promGets atomic.Int32
	mclient.PrependReactor("get", "prometheuses", func(action k8stesting.Action) (bool, runtime.Object, error) {
		promGets.Add(1)
		return false, nil, nil
	})

	cl := newTestClient(kclient, mclient)
	task := NewPrometheusTask(cl, factory, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	start := time.Now()
	err := task.Run(ctx)
	elapsed := time.Since(start)

	require.Error(t, err)
	require.Contains(t, err.Error(), "openshift-config-managed/kubelet-serving-ca")
	require.Less(t, elapsed, 500*time.Millisecond, "expected immediate fast-fail instead of polling validation on absent Prometheus")
	require.Equal(t, int32(1), promGets.Load(), "expected exactly one direct Get to confirm Prometheus absence")
}

func TestPrometheusTaskCreateFailureExistingPrometheusRunsValidation(t *testing.T) {
	existingProm := &monv1.Prometheus{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "openshift-monitoring",
			Name:      "k8s",
		},
		Status: monv1.PrometheusStatus{
			Conditions: []monv1.Condition{
				{
					Type:    monv1.Available,
					Status:  monv1.ConditionFalse,
					Reason:  "NoPodReady",
					Message: "no pods ready",
				},
			},
		},
	}

	t.Run("enters real validation when Prometheus already exists", func(t *testing.T) {
		factory, cfg := newTestFactoryAndConfig(t)
		// Missing kubelet-serving-ca forces create to fail while existingProm is present.
		kclient := fake.NewSimpleClientset()
		mclient := monfake.NewSimpleClientset(existingProm.DeepCopy())
		cl := newTestClient(kclient, mclient)

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		start := time.Now()
		err := NewPrometheusTask(cl, factory, cfg).Run(ctx)
		elapsed := time.Since(start)

		require.Error(t, err)
		require.Contains(t, err.Error(), "openshift-config-managed/kubelet-serving-ca")
		require.GreaterOrEqual(t, elapsed, 180*time.Millisecond, "expected validation to run (not fast-fail) when Prometheus exists")
	})

	t.Run("aggregates validation errors with create error on degraded upgrade", func(t *testing.T) {
		factory, cfg := newTestFactoryAndConfig(t)
		kclient := fake.NewSimpleClientset()
		mclient := monfake.NewSimpleClientset(existingProm.DeepCopy())
		cl := newTestClient(kclient, mclient)

		validationErr := client.NewDegradedError(`Prometheus "openshift-monitoring/k8s": NoPodReady: no pods ready`)
		var validationCalled bool

		task := NewPrometheusTask(cl, factory, cfg)
		task.validation = taskFunc(func(context.Context) error {
			validationCalled = true
			return validationErr
		})

		err := task.Run(context.Background())
		require.True(t, validationCalled, "expected validation to run for existing Prometheus")
		require.Error(t, err)
		require.Contains(t, err.Error(), "openshift-config-managed/kubelet-serving-ca")
		require.Contains(t, err.Error(), validationErr.Error())
	})

	t.Run("runs validation and returns create error when existing deployment is healthy", func(t *testing.T) {
		factory, cfg := newTestFactoryAndConfig(t)
		kclient := fake.NewSimpleClientset()
		healthyProm := existingProm.DeepCopy()
		healthyProm.Status.Conditions = []monv1.Condition{
			{Type: monv1.Available, Status: monv1.ConditionTrue},
			{Type: monv1.Reconciled, Status: monv1.ConditionTrue},
		}
		mclient := monfake.NewSimpleClientset(healthyProm)
		cl := newTestClient(kclient, mclient)

		var validationCalled bool
		task := NewPrometheusTask(cl, factory, cfg)
		task.validation = taskFunc(func(context.Context) error {
			validationCalled = true
			return nil
		})

		err := task.Run(context.Background())
		require.True(t, validationCalled, "expected validation to run for existing healthy Prometheus")
		require.Error(t, err)
		require.Contains(t, err.Error(), "openshift-config-managed/kubelet-serving-ca")
	})
}
