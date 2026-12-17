package hst

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"
)

type TlsCrlTestArtifacts struct {
	ServerCert string
	ServerKey  string
	CaCert     string
	Crl        string
}

func (s *HstSuite) CreateTlsCrlTestArtifacts(name, serverIP string, containers ...*Container) TlsCrlTestArtifacts {
	return s.CreateTlsTestArtifacts(name, serverIP, []net.IP{net.ParseIP(serverIP)}, []string{serverIP}, containers...)
}

func (s *HstSuite) CreateTlsTestArtifacts(name, commonName string, ipAddresses []net.IP, dnsNames []string,
	containers ...*Container) TlsCrlTestArtifacts {
	return s.createTlsTestArtifacts(name, commonName, ipAddresses, dnsNames, x509.ExtKeyUsageServerAuth, containers...)
}

func (s *HstSuite) CreateTlsClientTestArtifacts(name string, containers ...*Container) (cert, key, ca string) {
	a := s.createTlsTestArtifacts(name, name, nil, nil, x509.ExtKeyUsageClientAuth, containers...)
	return a.ServerCert, a.ServerKey, a.CaCert
}

func (s *HstSuite) createTlsTestArtifacts(name, commonName string, ipAddresses []net.IP, dnsNames []string,
	usage x509.ExtKeyUsage, containers ...*Container) TlsCrlTestArtifacts {
	now := time.Now()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	AssertNil(err)

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hst-crl-root"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	AssertNil(err)
	caCert, err := x509.ParseCertificate(caDer)
	AssertNil(err)

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	AssertNil(err)
	serverTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  ipAddresses,
		DNSNames:     dnsNames,
	}
	serverDer, err := x509.CreateCertificate(rand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
	AssertNil(err)

	crlDer, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		SignatureAlgorithm: x509.SHA256WithRSA,
		Number:             big.NewInt(1),
		ThisUpdate:         now.Add(-1 * time.Minute),
		NextUpdate:         now.Add(1 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{
				SerialNumber:   serverTmpl.SerialNumber,
				RevocationTime: now.Add(-1 * time.Minute),
			},
		},
	}, caCert, caKey)
	AssertNil(err)

	serverKeyDer, err := x509.MarshalPKCS8PrivateKey(serverKey)
	AssertNil(err)

	serverCertPem := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDer}))
	serverKeyPem := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKeyDer}))
	caCertPem := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer}))
	crlPem := string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDer}))

	baseDir := fmt.Sprintf("/tmp/hst-tls-crl-%s-%s", s.GetTestId(), name)
	a := TlsCrlTestArtifacts{
		ServerCert: baseDir + "/server.crt",
		ServerKey:  baseDir + "/server.key",
		CaCert:     baseDir + "/ca.crt",
		Crl:        baseDir + "/ca.crl",
	}

	for _, c := range containers {
		tlsCrlWriteFile(c, a.ServerCert, serverCertPem)
		tlsCrlWriteFile(c, a.ServerKey, serverKeyPem)
		tlsCrlWriteFile(c, a.CaCert, caCertPem)
		tlsCrlWriteFile(c, a.Crl, crlPem)
	}

	return a
}

type TlsChainTestArtifacts struct {
	ServerCert    string // leaf followed by the intermediate CA that issued it
	ServerKey     string
	CaCert        string // root CA only
	MismatchedKey string // ECDSA key that doesn't match the server certificate
}

func tlsCreateCert(tmpl, parent *x509.Certificate, pub any, parentKey any) (*x509.Certificate, string) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	AssertNil(err)
	cert, err := x509.ParseCertificate(der)
	AssertNil(err)
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func tlsKeyPem(key any) string {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	AssertNil(err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// CreateTlsChainTestArtifacts issues the server certificate from an intermediate CA
func (s *HstSuite) CreateTlsChainTestArtifacts(name, serverIP string, containers ...*Container) TlsChainTestArtifacts {
	now := time.Now()
	caTmpl := func(serial int64, commonName string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: commonName},
			NotBefore:             now.Add(-1 * time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
	}

	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	AssertNil(err)
	rootTmpl := caTmpl(1, "hst-chain-root")
	root, rootPem := tlsCreateCert(rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)

	interKey, err := rsa.GenerateKey(rand.Reader, 2048)
	AssertNil(err)
	inter, interPem := tlsCreateCert(caTmpl(2, "hst-chain-intermediate"), root, &interKey.PublicKey, rootKey)

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	AssertNil(err)
	_, serverPem := tlsCreateCert(&x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: serverIP},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP(serverIP)},
	}, inter, &serverKey.PublicKey, interKey)

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	AssertNil(err)

	baseDir := fmt.Sprintf("/tmp/hst-tls-chain-%s-%s", s.GetTestId(), name)
	a := TlsChainTestArtifacts{
		ServerCert:    baseDir + "/server.crt",
		ServerKey:     baseDir + "/server.key",
		CaCert:        baseDir + "/ca.crt",
		MismatchedKey: baseDir + "/other.key",
	}
	for _, c := range containers {
		tlsCrlWriteFile(c, a.ServerCert, serverPem+interPem)
		tlsCrlWriteFile(c, a.ServerKey, tlsKeyPem(serverKey))
		tlsCrlWriteFile(c, a.CaCert, rootPem)
		tlsCrlWriteFile(c, a.MismatchedKey, tlsKeyPem(otherKey))
	}

	return a
}
