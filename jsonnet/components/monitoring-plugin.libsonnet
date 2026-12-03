local withDescription = (import '../utils/add-annotations.libsonnet').withDescription;

function(params)
  local cfg = params;

  local pluginName = 'monitoring-plugin';
  local pluginLabels = {
    'app.kubernetes.io/name': pluginName,
    'app.kubernetes.io/component': pluginName,
    'app.kubernetes.io/managed-by': 'cluster-monitoring-operator',
  } + cfg.commonLabels;

  local monitoringPluginPort = 9443;
  local monitoringPluginPortName = 'https';

  local tlsSecret = 'monitoring-plugin-cert';
  local tlsVolumeName = 'monitoring-plugin-cert';

  local tlsMountPath = '/var/cert';
  local tlsCertPath = tlsMountPath + '/tls.crt';
  local tlsKeyPath = tlsMountPath + '/tls.key';

  {
    _config+:: {
      name: pluginName,
      namespace: 'openshift-monitoring',

      // NOTE: using pluginLabels ensures that both common and plugin labels
      // are merged and allows all resources to just use $._config.labels
      labels+:: pluginLabels,

      image: 'IMAGE NOT SPECIFIED',
    } + cfg,

    // utility functions

    metadata(noName=false, noNamespace=false)::
      local name = if noName then {} else { name: $._config.name };
      local ns = if noNamespace then {} else { namespace: $._config.namespace };
      { labels: $._config.labels } + name + ns,

    configmapVolume(volName, cmName):: {
      name: volName,
      configMap: {
        name: cmName,
        defaultMode: 420,
      },
    },

    volumeMount(name, path, subPath=''):: {
      name: name,
      mountPath: path,
      readOnly: true,
    } + if subPath == '' then {}
    else { subPath: subPath },  // add sub-path if specified

    configMapVolume(name, cmName):: {
      name: name,
      configMap: {
        defaultMode: 420,
        name: cmName,
      },
    },

    secretVolume(name, secretName):: {
      name: name,
      secret: {
        defaultMode: 420,
        secretName: secretName,
      },
    },

    consolePlugin: {
      apiVersion: 'console.openshift.io/v1',
      kind: 'ConsolePlugin',
      metadata: $.metadata(noNamespace=true),
      spec: {
        displayName: $._config.name,
        backend: {
          type: 'Service',
          service: {
            basePath: '/',
            name: $._config.name,
            namespace: $._config.namespace,
            port: monitoringPluginPort,
          },
        },
        i18n: {
          loadType: 'Preload',
        },
        proxy: [{
          // Creates a proxy which allows for non-GET requests to the backend. The `.spec.backend` created proxy was designed for serving
          // the plugins static webpages and so only allows GET requests through
          alias: 'backend',
          authorization: 'UserToken',
          endpoint: {
            type: 'Service',
            service: {
              name: $._config.name,
              namespace: $._config.namespace,
              port: monitoringPluginPort,
            },
          },
        }],
      },
    },


    podDisruptionBudget: {
      apiVersion: 'policy/v1',
      kind: 'PodDisruptionBudget',
      metadata: $.metadata(),
      spec: {
        minAvailable: 1,
        selector: {
          matchLabels: $._config.labels,
        },

      },
    },

    serviceAccount: {
      apiVersion: 'v1',
      kind: 'ServiceAccount',
      metadata: $.metadata(),
    },

    // Read-only access required by the alerts management API. The plugin
    // serves the API with its service account but performs all mutations
    // with the requesting user's token.
    clusterRole: {
      apiVersion: 'rbac.authorization.k8s.io/v1',
      kind: 'ClusterRole',
      metadata: $.metadata(noNamespace=true),
      rules: [
        {
          apiGroups: ['monitoring.coreos.com'],
          resources: ['prometheusrules'],
          verbs: ['get', 'list', 'watch'],
        },
        {
          apiGroups: [''],
          resources: ['namespaces'],
          verbs: ['get', 'list', 'watch'],
        },
      ],
    },

    clusterRoleBinding: {
      apiVersion: 'rbac.authorization.k8s.io/v1',
      kind: 'ClusterRoleBinding',
      metadata: $.metadata(noNamespace=true),
      roleRef: {
        apiGroup: 'rbac.authorization.k8s.io',
        kind: 'ClusterRole',
        name: $._config.name,
      },
      subjects: [
        {
          kind: 'ServiceAccount',
          name: $._config.name,
          namespace: $._config.namespace,
        },
      ],
    },

    role: {
      apiVersion: 'rbac.authorization.k8s.io/v1',
      kind: 'Role',
      metadata: $.metadata(),
      rules: [
        {
          apiGroups: ['monitoring.openshift.io'],
          resources: ['alertingrules', 'alertrelabelconfigs'],
          verbs: ['get', 'list', 'watch'],
        },
        {
          apiGroups: [''],
          resources: ['configmaps'],
          verbs: ['get', 'list', 'watch'],
        },
        {
          // Restricting list/watch by resourceName requires clients to send
          // a matching metadata.name field selector; the plugin's secret
          // informer already does.
          apiGroups: [''],
          resources: ['secrets'],
          resourceNames: ['alert-relabel-configs'],
          verbs: ['get', 'list', 'watch'],
        },
        {
          apiGroups: ['coordination.k8s.io'],
          resources: ['leases'],
          verbs: ['create'],
        },
        {
          apiGroups: ['coordination.k8s.io'],
          resources: ['leases'],
          resourceNames: ['monitoring-plugin-metrics'],
          verbs: ['get', 'update'],
        },
        {
          apiGroups: ['route.openshift.io'],
          resources: ['routes'],
          resourceNames: ['alertmanager-main', 'prometheus-k8s'],
          verbs: ['get'],
        },
      ],
    },

    roleBinding: {
      apiVersion: 'rbac.authorization.k8s.io/v1',
      kind: 'RoleBinding',
      metadata: $.metadata(),
      roleRef: {
        apiGroup: 'rbac.authorization.k8s.io',
        kind: 'Role',
        name: $._config.name,
      },
      subjects: [
        {
          kind: 'ServiceAccount',
          name: $._config.name,
          namespace: $._config.namespace,
        },
      ],
    },

    // Read-only access to the user workload monitoring alertmanager route
    // required by the alerts management API.
    userWorkloadRole: {
      apiVersion: 'rbac.authorization.k8s.io/v1',
      kind: 'Role',
      metadata: $.metadata() + {
        namespace: cfg.namespaceUserWorkload,
      },
      rules: [
        {
          apiGroups: ['route.openshift.io'],
          resources: ['routes'],
          resourceNames: ['alertmanager-user-workload'],
          verbs: ['get'],
        },
      ],
    },

    userWorkloadRoleBinding: {
      apiVersion: 'rbac.authorization.k8s.io/v1',
      kind: 'RoleBinding',
      metadata: $.metadata() + {
        namespace: cfg.namespaceUserWorkload,
      },
      roleRef: {
        apiGroup: 'rbac.authorization.k8s.io',
        kind: 'Role',
        name: $._config.name,
      },
      subjects: [
        {
          kind: 'ServiceAccount',
          name: $._config.name,
          namespace: $._config.namespace,
        },
      ],
    },

    servicePort(name, port, targetPort):: {
      name: name,
      port: port,
      targetPort: targetPort,
    },

    service: {
      apiVersion: 'v1',
      kind: 'Service',
      metadata: $.metadata() + {
        annotations: {
          'service.beta.openshift.io/serving-cert-secret-name': tlsSecret,
        } + withDescription('Expose the monitoring plugin service on port %d. This port is for internal use, and no other usage is guaranteed.' % $.service.spec.ports[0].port),
      },
      spec: {
        ports: [$.servicePort('https', 9443, 'https')],
        selector: $._config.labels,
        sessionAffinity: 'None',
      },
    },

    deployment: {
      apiVersion: 'apps/v1',
      kind: 'Deployment',
      metadata: $.metadata(),
      spec: {
        replicas: 2,
        selector: {
          matchLabels: $._config.labels,

        },
        strategy: {
          rollingUpdate: { maxUnavailable: 1 },
          type: 'RollingUpdate',
        },
        template: {

          metadata: $.metadata(noName=true, noNamespace=true) + {
            annotations: {
              'target.workload.openshift.io/management': '{"effect": "PreferredDuringScheduling"}',
              'openshift.io/required-scc': 'restricted-v2',
            },
          },
          spec: {
            affinity: {
              podAntiAffinity: {

                requiredDuringSchedulingIgnoredDuringExecution: [{

                  labelSelector: { matchLabels: $._config.labels },

                  namespaces: [$._config.namespace],
                  topologyKey: 'kubernetes.io/hostname',
                }],  // requiredDuringSchedulingIgnoredDuringExecution

              },  // podAntiAffinity
            },  // affinity
            automountServiceAccountToken: true,
            containers: [
              {  // monitoring-plugin container
                name: $._config.name,
                image: $._config.image,
                imagePullPolicy: 'IfNotPresent',
                ports: [
                  { containerPort: monitoringPluginPort, name: monitoringPluginPortName },
                ],
                readinessProbe: {
                  httpGet: {
                    path: '/health',
                    port: 'https',
                    scheme: 'HTTPS',
                  },
                },
                resources: {
                  requests: { cpu: '10m', memory: '50Mi' },
                },
                securityContext: {
                  allowPrivilegeEscalation: false,
                  capabilities: {
                    drop: ['ALL'],
                  },
                },
                volumeMounts: [
                  $.volumeMount(tlsVolumeName, tlsMountPath),
                ],
                args: [
                  '--config-path=/opt/app-root/config',
                  '--static-path=/opt/app-root/web/dist',
                  '--cert=' + tlsCertPath,
                  '--key=' + tlsKeyPath,
                  '--tls-cipher-suites=' + cfg.tlsCipherSuites,
                  '--features=alerting,legacy-dashboards,targets,metrics',
                ],
                command: [
                  '/opt/app-root/plugin-backend',
                ],
              },  // monitoring-plugin container
            ],  // containers

            dnsPolicy: 'ClusterFirst',
            nodeSelector: { 'kubernetes.io/os': 'linux' },
            priorityClassName: 'system-cluster-critical',
            restartPolicy: 'Always',
            serviceAccountName: 'monitoring-plugin',
            securityContext: {
              runAsNonRoot: true,
              seccompProfile: { type: 'RuntimeDefault' },
            },
            volumes: [
              $.secretVolume(tlsVolumeName, tlsSecret),
            ],
          },  // spec
        },  // template
      },  // spec
    },  // deployment
    networkPolicyDownstream: {
      apiVersion: 'networking.k8s.io/v1',
      kind: 'NetworkPolicy',
      metadata: {
        name: 'monitoring-plugin',
        namespace: cfg.namespace,
      },
      spec: {
        podSelector: {
          matchLabels: {
            'app.kubernetes.io/name': 'monitoring-plugin',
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
                // Allow the console to load the monitoring dynamic
                // plugin (serves plugin-manifest.json and assets).
                port: 9443,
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
