local metrics = import 'github.com/openshift/telemeter/jsonnet/telemeter/metrics.jsonnet';

local generateCertInjection = import '../utils/generate-certificate-injection.libsonnet';
local generateSecret = import '../utils/generate-secret.libsonnet';
local generateServiceMonitor = import '../utils/generate-service-monitors.libsonnet';
local prometheus = import 'github.com/prometheus-operator/kube-prometheus/jsonnet/kube-prometheus/components/prometheus.libsonnet';
local withDescription = (import '../utils/add-annotations.libsonnet').withDescription;
local requiredClusterRoles = (import '../utils/add-annotations.libsonnet').requiredClusterRoles;
local testFilePlaceholder = (import '../utils/add-annotations.libsonnet').testFilePlaceholder;

function(params)
  local cfg = params;
  local prometheusTLSSecret = 'prometheus-k8s-tls';
  local thanosSidecarTLSSecret = 'prometheus-k8s-thanos-sidecar-tls';

  prometheus(cfg) + {
    trustedCaBundle: generateCertInjection.trustedCNOCaBundleCM(cfg.namespace, 'prometheus-trusted-ca-bundle'),

    grpcTlsSecret: {
      apiVersion: 'v1',
      kind: 'Secret',
      metadata: {
        name: 'prometheus-k8s-grpc-tls',
        namespace: cfg.namespace,
        labels: { 'app.kubernetes.io/name': 'prometheus-k8s' },
      },
      type: 'Opaque',
      data: {},
    },

    // OpenShift route to access to the Prometheus api.
    apiRoute: {
      apiVersion: 'v1',
      kind: 'Route',
      metadata: {
        name: 'prometheus-k8s',
        namespace: cfg.namespace,
        annotations: withDescription(
          'Expose the `/api` endpoints of the `prometheus-k8s` service via a router.',
        ),
      },
      spec: {
        to: {
          kind: 'Service',
          name: 'prometheus-k8s',
        },
        path: '/api',
        port: {
          targetPort: 'web',
        },
        tls: {
          termination: 'Reencrypt',
          insecureEdgeTerminationPolicy: 'Redirect',
        },
      },
    },

    // OpenShift route to access to the Prometheus federate endpoint.
    federateRoute: {
      apiVersion: 'v1',
      kind: 'Route',
      metadata: {
        name: 'prometheus-k8s-federate',
        namespace: cfg.namespace,
        annotations: withDescription(
          'Expose the `/federate` endpoint of the `prometheus-k8s` service via a router.',
        ),
      },
      spec: {
        to: {
          kind: 'Service',
          name: 'prometheus-k8s',
        },
        path: '/federate',
        port: {
          targetPort: 'web',
        },
        tls: {
          termination: 'Reencrypt',
          insecureEdgeTerminationPolicy: 'Redirect',
        },
      },
    },

    serviceAccount+: {
      // service account token is managed by the operator.
      automountServiceAccountToken: false,
    },

    // Adding the serving certs annotation causes the serving certs controller
    // to generate a valid and signed serving certificate and put it in the
    // specified secret.
    //
    // The ClusterIP is explicitly set, as it signifies the
    // cluster-monitoring-operator, that when reconciling this service the
    // cluster IP needs to be retained.
    //
    // The ports are overridden, as due to the port binding of the kube-rbac-proxy
    // the serving port is 9091 instead of the 9090 default.
    service+: {
      metadata+: {
        annotations: {
          'service.beta.openshift.io/serving-cert-secret-name': prometheusTLSSecret,
        } + withDescription(
          |||
            Expose the Prometheus web server within the cluster on the following ports:
            * Port %d provides access to all the Prometheus endpoints. %s
            %s
            * Port %d provides access to the `/metrics` and `/federate` endpoints only. This port is for internal use, and no other usage is guaranteed.
          ||| % [
            $.service.spec.ports[0].port,
            requiredClusterRoles(['cluster-monitoring-view', 'cluster-monitoring-metrics-api'], false, 'openshift-monitoring'),
            testFilePlaceholder('openshift-monitoring', 'prometheus-k8s', $.service.spec.ports[0].port),
            $.service.spec.ports[1].port,
          ],
        ),
      },
      spec+: {
        ports: [
          {
            name: 'web',
            port: 9091,
            targetPort: 'web',
          },
          {
            name: 'metrics',
            port: 9092,
            targetPort: 'metrics',
          },
        ],
        type: 'ClusterIP',
      },
    },

    servingCertsCaBundle+: generateCertInjection.SCOCaBundleCM(cfg.namespace, 'serving-certs-ca-bundle'),

    // Even though this bundle will be frequently rotated by the CSR
    // controller, there is no need to add a ConfigMap reloader to
    // the Prometheus Pods because Prometheus automatically reloads
    // its cert pool every 5 seconds.
    // TODO(paulfantom): Should this be moved to control-plane?
    kubeletServingCaBundle+: {
      apiVersion: 'v1',
      kind: 'ConfigMap',
      metadata+: {
        name: 'kubelet-serving-ca-bundle',
        namespace: cfg.namespace,
        annotations: {
          'openshift.io/owning-component': 'Monitoring',
        },
      },
      data: {},
    },

    // As Prometheus and Thanos are protected by the kube-rbac-proxy,
    // it requires the ability to create TokenReview and SubjectAccessReview requests.
    // The subresource prometheuses/api is used by the Thanos querier and Prometheus to
    // check a user's privilege to query the Prometheus API.
    // Additionally in order to authenticate with the Alertmanager it
    // requires `get` method on all `namespaces`, which is the
    // SubjectAccessReview required by the Alertmanager instances.
    clusterRole+: {
      rules+: [
        {
          apiGroups: ['authentication.k8s.io'],
          resources: ['tokenreviews'],
          verbs: ['create'],
        },
        {
          apiGroups: ['authorization.k8s.io'],
          resources: ['subjectaccessreviews'],
          verbs: ['create'],
        },
        {
          apiGroups: [''],
          resources: ['namespaces'],
          verbs: ['get'],
        },
        // This is required for the "prometheus-k8s" service account to be able to query the node metadata
        {
          apiGroups: [''],
          resources: ['nodes'],
          verbs: ['get', 'list', 'watch'],
        },
        {
          // By default authenticated service accounts are assigned to the `restricted` SCC which implies MustRunAsRange.
          // This is problematic with statefulsets as UIDs (and file permissions) can change if SCCs are elevated.
          // Instead, this sets the `nonroot` SCC in conjunction with a static fsGroup and runAsUser security context below
          // to be immune against UID changes.
          apiGroups: ['security.openshift.io'],
          resources: ['securitycontextconstraints'],
          resourceNames: ['nonroot'],
          verbs: ['use'],
        },
        {
          // Access to the Prometheus / Thanos HTTP API through kube-rbac-proxy.
          // openshift/origin test using the service account "prometheus-k8s" to execute prometheus API calls.
          // This is required for the "prometheus-k8s" service account to be able to query the web port of
          // the thanos-querier service web port.
          apiGroups: ['monitoring.coreos.com'],
          resources: ['prometheuses/api'],
          resourceNames: ['k8s'],
          verbs: ['get', 'create', 'update'],
        },
      ],
    },

    // Grant permissions to list/watch endpointslice resources on specific namespaces.
    roleSpecificNamespaces+: {
      items: [x { rules+: [
        {
          apiGroups: ['discovery.k8s.io'],
          resources: ['endpointslices'],
          verbs: ['get', 'list', 'watch'],
        },
      ] } for x in super.items],
    },

    alertmanagerRoleBinding: {
      apiVersion: 'rbac.authorization.k8s.io/v1',
      kind: 'RoleBinding',
      metadata: {
        name: 'alertmanager-prometheus' + cfg.name,
        labels: cfg.commonLabels,
        namespace: 'openshift-monitoring',
      },
      roleRef: {
        apiGroup: 'rbac.authorization.k8s.io',
        kind: 'Role',
        name: 'monitoring-alertmanager-edit',
      },
      subjects: [{
        kind: 'ServiceAccount',
        name: 'prometheus-' + cfg.name,
        namespace: cfg.namespace,
      }],
    },

    // Eventually this container could be merged with the 'kube-rbac-proxy-web'
    // container once https://github.com/brancz/kube-rbac-proxy/issues/146 is
    // implemented.
    kubeRbacProxySecret: generateSecret.staticAuthSecret(
      cfg.namespace,
      cfg.commonLabels,
      'kube-rbac-proxy',
      {
        authorization+: {
          static+: [
            {
              user: {
                name: 'system:serviceaccount:openshift-monitoring:prometheus-k8s',
              },
              verb: 'get',
              path: '/federate',
              resourceRequest: false,
            },
            {
              user: {
                name: 'system:serviceaccount:openshift-monitoring:telemeter-client',
              },
              verb: 'get',
              path: '/federate',
              resourceRequest: false,
            },
          ],
        },
      },
    ),

    kubeRbacProxyWebSecret: generateSecret.kubeRBACSecretForMonitoringAPI(
      'prometheus-k8s-kube-rbac-proxy-web',
      cfg.commonLabels,
    ),

    // Secret holding the token to authenticate against the Telemetry server when using native remote-write.
    telemetrySecret: {
      apiVersion: 'v1',
      kind: 'Secret',
      metadata: {
        name: 'telemetry-server',
        namespace: cfg.namespace,
        labels: { 'app.kubernetes.io/name': 'prometheus-k8s' },
      },
      type: 'Opaque',
      data: {},
    },

    serviceMonitor+: {
      metadata+: {
        labels+: {
          'monitoring.openshift.io/collection-profile': 'full',
        },
      },
      spec+: {
        endpoints: [
          {
            port: 'metrics',
            interval: '30s',
            scheme: 'https',
          },
        ],
      },
    },
    minimalServiceMonitor: generateServiceMonitor.serviceMonitorForMinimalProfile(self.serviceMonitor),

    serviceThanosSidecar+: {
      metadata+: {
        annotations+: {
          'service.beta.openshift.io/serving-cert-secret-name': thanosSidecarTLSSecret,
        },
      },
      spec+: {
        ports: [{
          name: 'thanos-proxy',
          port: 10902,
          targetPort: 'thanos-proxy',
        }],
      },
    },

    serviceMonitorThanosSidecar+: {
      spec+: {
        jobLabel:: null,
        endpoints: [
          {
            port: 'thanos-proxy',
            interval: '30s',
            scheme: 'https',
            tlsConfig: {
              caFile: '/etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt',
              certFile: '/etc/prometheus/secrets/metrics-client-certs/tls.crt',
              keyFile: '/etc/prometheus/secrets/metrics-client-certs/tls.key',
            },
          },
        ],
      },
    },

    // These patches inject the kube-rbac-proxy as a sidecar and configures it with
    // TLS. Additionally as the Alertmanager is protected with TLS, authN and
    // authZ it requires some additonal configuration.
    prometheus+: {
      metadata+: {
        annotations+: {
          'operator.prometheus.io/controller-id': 'openshift-monitoring/prometheus-operator',
        },
      },
      spec+: {
        // Enable some experimental features.
        // More at https://prometheus.io/docs/prometheus/latest/feature_flags/
        enableFeatures+: ['delayed-compaction', 'use-uncached-io'],
        resources: {
          requests: {
            memory: '1Gi',
            cpu: '70m',
          },
        },
        web: {
          httpConfig: {
            headers: {
              contentSecurityPolicy: "frame-ancestors 'none'",
            },
          },
        },
        rules+: {
          alert+: {
            // Set the resend delay explicitly to match with the Alertmanager's
            // min ready seconds value of 90s. It ensures that Prometheus has
            // sent all active alerts to a newly rolled-out Alertmanager pod
            // before Kubernetes updates the next one.
            resendDelay: '60s',
          },
        },
        podMetadata+: {
          annotations+: {
            'openshift.io/required-scc': 'nonroot',
          },
        },
        securityContext: {
          fsGroup: 65534,
          runAsNonRoot: true,
          runAsUser: 65534,
        },
        secrets+: [
          prometheusTLSSecret,
          thanosSidecarTLSSecret,
          $.kubeRbacProxySecret.metadata.name,
          $.kubeRbacProxyWebSecret.metadata.name,
          'metrics-client-certs',
        ],
        externalURL: 'https://prometheus-k8s.openshift-monitoring.svc:9091',
        configMaps: ['serving-certs-ca-bundle', 'kubelet-serving-ca-bundle', 'metrics-client-ca'],
        probeNamespaceSelector: cfg.namespaceSelector,
        podMonitorNamespaceSelector: cfg.namespaceSelector,
        serviceMonitorSelector: {},
        serviceMonitorNamespaceSelector: cfg.namespaceSelector,
        ruleSelector: {},
        ruleNamespaceSelector: cfg.namespaceSelector,
        scrapeConfigSelector: null,
        scrapeConfigNamespaceSelector: null,
        listenLocal: true,
        priorityClassName: 'system-cluster-critical',
        additionalAlertRelabelConfigs: cfg.additionalRelabelConfigs,
        additionalArgs: [
          // This aligns any scrape timestamps <= 15ms to the a multiple of
          // the scrape interval. This optmizes tsdb compression.
          // 15ms was chosen for being a conservative value given our default
          // scrape interval of 30s. Even for half the default value we only
          // move scrape interval timestamps by <= .1% of their absolute
          // length.
          {
            name: 'scrape.timestamp-tolerance',
            value: '15ms',
          },
        ],
        // Explicitly set the shards value to 1 to support VPA use cases.
        shards: 1,
        containers: [
          {
            name: 'kube-rbac-proxy-web',
            image: cfg.kubeRbacProxyImage,
            resources: {
              requests: {
                memory: '15Mi',
                cpu: '1m',
              },
            },
            ports: [
              {
                containerPort: 9091,
                name: 'web',
              },
            ],
            args: [
              '--secure-listen-address=0.0.0.0:9091',
              '--upstream=http://127.0.0.1:9090',
              '--config-file=/etc/kube-rbac-proxy/config.yaml',
              '--tls-cert-file=/etc/tls/private/tls.crt',
              '--tls-private-key-file=/etc/tls/private/tls.key',
              '--tls-cipher-suites=' + cfg.tlsCipherSuites,
              // Liveness and readiness endpoints are always allowed.
              '--ignore-paths=' + std.join(',', ['/-/healthy', '/-/ready']),
            ],
            volumeMounts: [
              {
                mountPath: '/etc/tls/private',
                name: 'secret-' + prometheusTLSSecret,
              },
              {
                mountPath: '/etc/kube-rbac-proxy',
                name: 'secret-' + $.kubeRbacProxyWebSecret.metadata.name,
              },
            ],
            securityContext: {
              allowPrivilegeEscalation: false,
              capabilities: {
                drop: ['ALL'],
              },
            },
          },
          {
            name: 'kube-rbac-proxy',
            image: cfg.kubeRbacProxyImage,
            resources: {
              requests: {
                memory: '15Mi',
                cpu: '1m',
              },
            },
            ports: [
              {
                containerPort: 9092,
                name: 'metrics',
              },
            ],
            args: [
              '--secure-listen-address=0.0.0.0:9092',
              '--upstream=http://127.0.0.1:9090',
              '--allow-paths=/metrics,/federate',
              '--config-file=/etc/kube-rbac-proxy/config.yaml',
              '--tls-cert-file=/etc/tls/private/tls.crt',
              '--tls-private-key-file=/etc/tls/private/tls.key',
              '--client-ca-file=/etc/tls/client/client-ca.crt',
              '--tls-cipher-suites=' + cfg.tlsCipherSuites,
            ],
            volumeMounts: [
              {
                mountPath: '/etc/tls/private',
                name: 'secret-prometheus-k8s-tls',
              },
              {
                mountPath: '/etc/tls/client',
                name: 'configmap-metrics-client-ca',
                readOnly: true,
              },
              {
                mountPath: '/etc/kube-rbac-proxy',
                name: 'secret-' + $.kubeRbacProxySecret.metadata.name,
              },
            ],
          },
          {
            name: 'kube-rbac-proxy-thanos',
            image: cfg.kubeRbacProxyImage,
            resources: {
              requests: {
                memory: '10Mi',
                cpu: '1m',
              },
            },
            env: [{
              name: 'POD_IP',
              valueFrom: {
                fieldRef: {
                  fieldPath: 'status.podIP',
                },
              },
            }],
            ports: [
              {
                containerPort: 10903,
                name: 'thanos-proxy',
              },
            ],
            args: [
              '--secure-listen-address=[$(POD_IP)]:10903',
              '--upstream=http://127.0.0.1:10902',
              '--tls-cert-file=/etc/tls/private/tls.crt',
              '--tls-private-key-file=/etc/tls/private/tls.key',
              '--client-ca-file=/etc/tls/client/client-ca.crt',
              '--config-file=/etc/kube-rbac-proxy/config.yaml',
              '--tls-cipher-suites=' + cfg.tlsCipherSuites,
              '--allow-paths=/metrics',
            ],
            volumeMounts: [
              {
                mountPath: '/etc/tls/private',
                name: 'secret-' + thanosSidecarTLSSecret,
                readOnly: true,
              },
              {
                mountPath: '/etc/kube-rbac-proxy',
                name: 'secret-' + $.kubeRbacProxySecret.metadata.name,
                readOnly: true,
              },
              {
                mountPath: '/etc/tls/client',
                name: 'configmap-metrics-client-ca',
                readOnly: true,
              },
            ],
          },
          {
            name: 'thanos-sidecar',
            volumeMounts: [
              {
                mountPath: '/etc/tls/grpc',
                name: 'secret-grpc-tls',
              },
            ],
          },
          {
            name: 'prometheus',
            env: [{
              name: 'HTTP_PROXY',
              value: '',
            }, {
              name: 'HTTPS_PROXY',
              value: '',
            }, {
              name: 'NO_PROXY',
              value: '',
            }],
            volumeMounts+: [
              {
                name: $.trustedCaBundle.metadata.name,
                mountPath: '/etc/pki/ca-trust/extracted/pem/',
              },
            ],
          },
        ],
        scrapeClasses: [
          // bearer-token-authenetication uses the Prometheus service account
          // token to authenticate to the scrape target. It also configures the
          // service-ca Certificate Authority.
          {
            name: 'bearer-token-authentication',
            authorization: {
              credentialsFile: '/var/run/secrets/kubernetes.io/serviceaccount/token',
            },
            tlsConfig: {
              caFile: '/etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt',
            },
          },
          // tls-client-certificate-auth uses client TLS authentication to authenticate to the scrape target.
          // It also configures the service-ca Certificate Authority and enforces TLS server verification.
          {
            name: 'tls-client-certificate-auth',
            tlsConfig: {
              caFile: '/etc/prometheus/configmaps/serving-certs-ca-bundle/service-ca.crt',
              certFile: '/etc/prometheus/secrets/metrics-client-certs/tls.crt',
              keyFile: '/etc/prometheus/secrets/metrics-client-certs/tls.key',
              insecureSkipVerify: false,
            },
          },
        ],
        thanos+: {
          httpListenLocal: true,
          grpcServerTlsConfig: {
            caFile: '/etc/tls/grpc/ca.crt',
            certFile: '/etc/tls/grpc/server.crt',
            keyFile: '/etc/tls/grpc/server.key',
          },
          resources: {
            requests: {
              cpu: '1m',
              memory: '25Mi',
            },
          },
        },
        volumes+: [
          {
            name: $.trustedCaBundle.metadata.name,
            configMap: {
              name: $.trustedCaBundle.metadata.name,
              items: [{
                key: 'ca-bundle.crt',
                path: 'tls-ca-bundle.pem',
              }],
            },
          },
        ],
      },
    },
    networkPolicyDownstream: {
      apiVersion: 'networking.k8s.io/v1',
      kind: 'NetworkPolicy',
      metadata: {
        name: 'prometheus',
        namespace: cfg.namespace,
      },
      spec: {
        podSelector: {
          matchLabels: {
            'app.kubernetes.io/name': 'prometheus',
            'app.kubernetes.io/part-of': 'openshift-monitoring',
          },
        },
        policyTypes: [
          'Ingress',
          'Egress',
        ],
        ingress: [
          {
            ports: [
              {
                // Allow to query the Prometheus API and UI.
                port: 9091,
                protocol: 'TCP',
              },
              {
                // Allow platform Prometheus to scrape this Prometheus instance's own
                // /metrics endpoint.
                port: 9092,
                protocol: 'TCP',
              },
              {
                // Allow Prometheus to scrape the Thanos sidecar's own metrics.
                port: 10903,
                protocol: 'TCP',
              },
            ],
          },
          {
            from: [{
              namespaceSelector: {
                matchLabels: {
                  'kubernetes.io/metadata.name': 'openshift-monitoring',
                },
              },
              podSelector: {
                matchLabels: {
                  'app.kubernetes.io/name': 'thanos-query',
                  'app.kubernetes.io/instance': 'thanos-querier',
                  'app.kubernetes.io/part-of': 'openshift-monitoring',
                },
              },
            }],
            ports: [
              {
                // Allow Thanos Querier to reach the Thanos sidecar gRPC endpoint
                // for StoreAPI queries.
                port: 10901,
                protocol: 'TCP',
              },
            ],
          },
        ],
        egress: [
          {},
        ],
      },
    },
  }
