// Copyright 2019 The Cluster Monitoring Operator Authors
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
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	configv1alpha1 "github.com/openshift/api/config/v1alpha1"
	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/pki"
	v1 "k8s.io/api/core/v1"
)

func TestNeedsNewCert(t *testing.T) {
	for _, tt := range []struct {
		name                     string
		notBefore, notAfter, now string
		needsRotation            bool
	}{
		{
			name:          "now before notBefore",
			notBefore:     "2000-01-01T00:00:00+00:00",
			notAfter:      "2005-01-01T00:00:00+00:00",
			now:           "1999-01-01T00:00:00+00:00",
			needsRotation: false,
		},
		{
			name:          "now at notBefore",
			notBefore:     "2000-01-01T00:00:00+00:00",
			notAfter:      "2005-01-01T00:00:00+00:00",
			now:           "2000-01-01T00:00:00+00:00",
			needsRotation: false,
		},
		{
			name:          "now in the middle between notBefore-notAfter",
			notBefore:     "2000-01-01T00:00:00+00:00",
			notAfter:      "2005-01-01T00:00:00+00:00",
			now:           "2002-01-01T00:00:00+00:00",
			needsRotation: false,
		},
		{
			name:          "now at 4/5 between notBefore-notAfter",
			notBefore:     "2000-01-01T00:00:00+00:00",
			notAfter:      "2005-01-01T00:00:00+00:00",
			now:           "2004-01-02T00:00:00+00:00",
			needsRotation: true,
		},
		{
			name:          "now at notAfter",
			notBefore:     "2000-01-01T00:00:00+00:00",
			notAfter:      "2005-01-01T00:00:00+00:00",
			now:           "2005-01-01T00:00:00+00:00",
			needsRotation: true,
		},
		{
			name:          "now after notAfter",
			notBefore:     "2000-01-01T00:00:00+00:00",
			notAfter:      "2005-01-01T00:00:00+00:00",
			now:           "2010-01-01T00:00:00+00:00",
			needsRotation: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var err error
			notAfter, err := time.Parse(time.RFC3339, tt.notAfter)
			notBefore, err := time.Parse(time.RFC3339, tt.notBefore)
			now, err := time.Parse(time.RFC3339, tt.now)
			if err != nil {
				t.Fatal("error parsing test data", err)
			}
			got := needsNewCert(notBefore, notAfter, func() time.Time { return now })
			if got != tt.needsRotation {
				t.Errorf("expected needsRotation %t, got %t", tt.needsRotation, got)
			}
		})
	}
}

func TestRotateGrpcTLSSecret(t *testing.T) {
	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

	for _, tc := range []struct {
		name  string
		setup func(*v1.Secret)
		test  func(spre, spost *v1.Secret) error
	}{
		{
			name: "no rotation without modification",
			test: func(spre, spost *v1.Secret) error {
				if !reflect.DeepEqual(spre.Data, spost.Data) {
					return fmt.Errorf("expected certificate data to be equal, but it isn't, pre-rotation key material %v, post-rotation key material %v", spre, spost)
				}
				return nil
			},
		},
		{
			name: "force rotation",
			setup: func(s *v1.Secret) {
				s.Annotations["monitoring.openshift.io/grpc-tls-forced-rotate"] = "true"
				// Introduce a delay to make sure that the initial and rotated
				// certificates aren't created within the same second.
				time.Sleep(1 * time.Second)
			},
			test: func(spre, spost *v1.Secret) error {
				if bytes.Equal(spre.Data["ca.crt"], spost.Data["ca.crt"]) {
					return fmt.Errorf("expected ca certificate data not to be equal, but it is")
				}
				if bytes.Equal(spre.Data["prometheus-server.crt"], spost.Data["prometheus-server.crt"]) {
					return fmt.Errorf("expected server certificate data not to be equal, but it is")
				}
				if bytes.Equal(spre.Data["thanos-querier-client.crt"], spost.Data["thanos-querier-client.crt"]) {
					return fmt.Errorf("expected client certificate data not to be equal, but it is")
				}

				preCA, err := crypto.GetCAFromBytes(spre.Data["ca.crt"], spre.Data["ca.key"])
				if err != nil {
					return err
				}

				postCA, err := crypto.GetCAFromBytes(spost.Data["ca.crt"], spost.Data["ca.key"])
				if err != nil {
					return err
				}

				preCert, postCert := preCA.Config.Certs[0], postCA.Config.Certs[0]

				if postCert.NotAfter.Before(preCert.NotAfter) || postCert.NotAfter.Equal(preCert.NotAfter) {
					return fmt.Errorf("expected renewed certificate to expire after old certificate but %s is before or equal to %s",
						postCert.NotAfter, preCert.NotAfter)
				}

				if postCert.NotAfter.Sub(postCert.NotBefore) > certificateLifetime+time.Second {
					return fmt.Errorf("expected certificate lifetime to be less than %s but it is valid between %s and %s",
						certificateLifetime+time.Second, postCert.NotBefore, postCert.NotAfter)
				}
				return nil
			},
		},
		{
			name: "no rotation on irrelevant annotation",
			setup: func(s *v1.Secret) {
				s.Annotations["foo/bar"] = "true"
			},
			test: func(spre, spost *v1.Secret) error {
				if !bytes.Equal(spre.Data["ca.crt"], spost.Data["ca.crt"]) {
					return fmt.Errorf("expected certificate data to be equal, but they aren't")
				}
				return nil
			},
		},
		{
			name: "broken certificate",
			setup: func(s *v1.Secret) {
				s.Data["ca.crt"] = []byte("broken certificate")
			},
			test: func(spre, spost *v1.Secret) error {
				if string(spost.Data["ca.crt"]) == "broken certificate" {
					return errors.New("expected certificate data to have rotated, but it wasn't")
				}

				if bytes.Equal(spre.Data["ca.crt"], spost.Data["ca.crt"]) {
					return errors.New("expected certificate data not to be equal, but they are")
				}

				return nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spre, err := f.GRPCSecret()
			if err != nil {
				t.Fatal(err)
			}

			err = RotateGRPCSecret(spre, nil)
			if err != nil {
				t.Fatal(err)
			}

			spost := spre.DeepCopy()
			if tc.setup != nil {
				tc.setup(spost)
			}

			err = RotateGRPCSecret(spost, nil)
			if err != nil {
				t.Fatal(err)
			}

			if err := tc.test(spre, spost); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestUnconfiguredGRPCManifests(t *testing.T) {
	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
	_, err := f.AlertmanagerConfig()
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.GRPCSecret()
	if err != nil {
		t.Fatal(err)
	}
}

func TestCrossSigningAfterRotation(t *testing.T) {
	f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})

	for _, tc := range []struct {
		name string
		test func(spre, spost *v1.Secret) error
	}{
		{
			name: "validate old server cert with new ca",
			test: func(spre, spost *v1.Secret) error {
				newCaCertPem := spost.Data["ca.crt"]
				oldCertPem := spre.Data["prometheus-server.crt"]
				if err := assertCertValidityWithCa(oldCertPem, newCaCertPem); err != nil {
					return err
				}
				return nil
			},
		},
		{
			name: "validate new server cert with old ca",
			test: func(spre, spost *v1.Secret) error {
				oldCaCertPem := spre.Data["ca.crt"]
				newCertPem := spost.Data["prometheus-server.crt"]
				if err := assertCertValidityWithCa(newCertPem, oldCaCertPem); err != nil {
					return err
				}
				return nil
			},
		},
		{
			name: "validate old client cert with new ca",
			test: func(spre, spost *v1.Secret) error {
				newCaCertPem := spost.Data["ca.crt"]
				oldCertPem := spre.Data["thanos-querier-client.crt"]
				if err := assertCertValidityWithCa(oldCertPem, newCaCertPem); err != nil {
					return err
				}
				return nil
			},
		},
		{
			name: "validate new client cert with old ca",
			test: func(spre, spost *v1.Secret) error {
				oldCaCertPem := spre.Data["ca.crt"]
				newCertPem := spost.Data["thanos-querier-client.crt"]
				if err := assertCertValidityWithCa(newCertPem, oldCaCertPem); err != nil {
					return err
				}
				return nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spre, err := f.GRPCSecret()
			if err != nil {
				t.Fatal(err)
			}

			err = RotateGRPCSecret(spre, nil)
			if err != nil {
				t.Fatal(err)
			}

			spost := spre.DeepCopy()
			spost.Annotations["monitoring.openshift.io/grpc-tls-forced-rotate"] = "true"

			err = RotateGRPCSecret(spost, nil)
			if err != nil {
				t.Fatal(err)
			}

			if err := tc.test(spre, spost); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestRotateGRPCSecretKeyAlgorithm(t *testing.T) {
	for _, tc := range []struct {
		name        string
		pkiProvider pki.ConfigProvider
		wantCAKey   string
		wantLeafKey string
		wantErr     bool
	}{
		{
			name:        "nil provider uses RSA-2048",
			pkiProvider: nil,
			wantCAKey:   "RSA-2048",
			wantLeafKey: "RSA-2048",
		},
		{
			// Mirrors library-go's default policy: ECDSA P-256 for all
			// certificates, with CA certificates overridden to ECDSA P-384.
			name: "default PKI policy uses ECDSA",
			pkiProvider: staticPolicyProvider(configv1alpha1.PKICertificatePolicy{
				Defaults: configv1alpha1.PKIDefaultCertificateConfig{
					Key: configv1alpha1.PKIKeyConfig{
						Algorithm: configv1alpha1.PKIKeyAlgorithmECDSA,
						ECDSA:     configv1alpha1.PKIECDSAKeyConfig{Curve: configv1alpha1.PKIECDSACurveP256},
					},
				},
				CACertificates: configv1alpha1.PKICertificateConfig{
					Key: configv1alpha1.PKIKeyConfig{
						Algorithm: configv1alpha1.PKIKeyAlgorithmECDSA,
						ECDSA:     configv1alpha1.PKIECDSAKeyConfig{Curve: configv1alpha1.PKIECDSACurveP384},
					},
				},
			}),
			wantCAKey:   "ECDSA-P-384",
			wantLeafKey: "ECDSA-P-256",
		},
		{
			name: "custom RSA-4096 policy",
			pkiProvider: staticPolicyProvider(configv1alpha1.PKICertificatePolicy{
				Defaults: configv1alpha1.PKIDefaultCertificateConfig{
					Key: configv1alpha1.PKIKeyConfig{
						Algorithm: configv1alpha1.PKIKeyAlgorithmRSA,
						RSA:       configv1alpha1.PKIRSAKeyConfig{KeySize: 4096},
					},
				},
			}),
			wantCAKey:   "RSA-4096",
			wantLeafKey: "RSA-4096",
		},
		{
			name:        "empty PKI spec fails closed",
			pkiProvider: pki.NewStaticConfigProvider(configv1alpha1.PKISpec{}),
			wantErr:     true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := NewFactory("openshift-monitoring", "openshift-user-workload-monitoring", mustDefaultConfig(), defaultInfrastructureReader(), &fakeProxyReader{}, NewAssets(assetsPath), &APIServerConfig{}, &configv1.Console{})
			s, err := f.GRPCSecret()
			if err != nil {
				t.Fatal(err)
			}

			err = RotateGRPCSecret(s, tc.pkiProvider)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected RotateGRPCSecret to fail, got nil")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}

			caKeyAlg := keyAlgorithm(t, s.Data["ca.key"])
			if caKeyAlg != tc.wantCAKey {
				t.Errorf("CA key: got %s, want %s", caKeyAlg, tc.wantCAKey)
			}

			clientKeyAlg := keyAlgorithm(t, s.Data["thanos-querier-client.key"])
			if clientKeyAlg != tc.wantLeafKey {
				t.Errorf("client key: got %s, want %s", clientKeyAlg, tc.wantLeafKey)
			}

			serverKeyAlg := keyAlgorithm(t, s.Data["prometheus-server.key"])
			if serverKeyAlg != tc.wantLeafKey {
				t.Errorf("server key: got %s, want %s", serverKeyAlg, tc.wantLeafKey)
			}
		})
	}
}

// keyAlgorithm parses a PEM-encoded private key and returns its algorithm and
// parameters, e.g. "RSA-2048" or "ECDSA-P256", so that assertions also catch
// wrong key sizes or curves.
func keyAlgorithm(t *testing.T, pemBytes []byte) string {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("failed to decode PEM block")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Fall back to type-specific parsers.
		if rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return fmt.Sprintf("RSA-%d", rsaKey.N.BitLen())
		}
		if ecKey, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return fmt.Sprintf("ECDSA-%s", ecKey.Curve.Params().Name)
		}
		t.Fatalf("failed to parse private key: %v", err)
	}

	switch key := key.(type) {
	case *rsa.PrivateKey:
		return fmt.Sprintf("RSA-%d", key.N.BitLen())
	case *ecdsa.PrivateKey:
		return fmt.Sprintf("ECDSA-%s", key.Curve.Params().Name)
	default:
		t.Fatalf("unexpected key type: %T", key)
	}
	return ""
}

func assertCertValidityWithCa(cert []byte, ca []byte) error {
	certBlock, _ := pem.Decode(cert)
	if certBlock == nil {
		return errors.New("Failed to decode certificate")
	}
	x509Cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return err
	}
	root := x509.NewCertPool()
	root.AppendCertsFromPEM(ca)
	_, err = x509Cert.Verify(x509.VerifyOptions{
		Roots: root,
		KeyUsages: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
			x509.ExtKeyUsageServerAuth,
		},
	})
	if err != nil {
		return err
	}
	return nil
}
