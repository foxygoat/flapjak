package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"testing"
	"time"

	"foxygo.at/flapjak/ldap"
	goldap "github.com/go-ldap/ldap/v3"
	"github.com/matryer/is"
)

var (
	oidCN  = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidDC  = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	oidUID = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}
)

// rdn returns a single-valued RDN for a certificate subject.
func rdn(oid asn1.ObjectIdentifier, value any) pkix.RelativeDistinguishedNameSET {
	return pkix.RelativeDistinguishedNameSET{{Type: oid, Value: value}}
}

func rawSubject(t *testing.T, subject pkix.RDNSequence) []byte {
	t.Helper()
	raw, err := asn1.Marshal(subject)
	if err != nil {
		t.Fatalf("marshal subject: %v", err)
	}
	return raw
}

// clientCert returns a client certificate for subject, signed by the key pair
// in the given files.
func clientCert(t *testing.T, caCertFile, caKeyFile string, subject pkix.RDNSequence) tls.Certificate {
	t.Helper()
	is := is.New(t)

	ca, err := tls.LoadX509KeyPair(caCertFile, caKeyFile)
	is.NoErr(err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	is.NoErr(err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		RawSubject:   rawSubject(t, subject),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Leaf, &key.PublicKey, ca.PrivateKey)
	is.NoErr(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestCertDN(t *testing.T) {
	tests := map[string]struct {
		subject pkix.RDNSequence
		want    string // empty if the subject is refused
	}{
		"directory style": {
			pkix.RDNSequence{rdn(oidDC, "com"), rdn(oidDC, "example"), rdn(oidUID, "alice")},
			"uid=alice,dc=example,dc=com",
		},
		"unknown attribute": {pkix.RDNSequence{rdn(asn1.ObjectIdentifier{1, 2, 3}, "x")}, "1.2.3=x"},
		"equals in value":   {pkix.RDNSequence{rdn(oidCN, "a=b")}, "cn=a=b"},
		"empty":             {pkix.RDNSequence{}, ""},
		"comma in value":    {pkix.RDNSequence{rdn(oidCN, "alice,dc=example")}, ""},
		"space around value": {
			pkix.RDNSequence{rdn(oidCN, " alice")}, "",
		},
		"non-string value": {pkix.RDNSequence{rdn(oidCN, 1)}, ""},
		"multi-valued RDN": {
			pkix.RDNSequence{{{Type: oidCN, Value: "alice"}, {Type: oidUID, Value: "alice"}}}, "",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			is := is.New(t)
			dn, err := certDN(&x509.Certificate{RawSubject: rawSubject(t, tt.subject)})
			is.Equal(errors.Is(err, errUnsupportedCertDN), tt.want == "")
			is.Equal(dn.String(), tt.want)
		})
	}
}

func TestBindExternal(t *testing.T) {
	alice := &x509.Certificate{RawSubject: rawSubject(t, pkix.RDNSequence{rdn(oidDC, "com"), rdn(oidUID, "alice")})}
	comma := &x509.Certificate{RawSubject: rawSubject(t, pkix.RDNSequence{rdn(oidCN, "alice,dc=com")})}
	verified := func(cert *x509.Certificate) *tls.ConnectionState {
		return &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
			VerifiedChains:   [][]*x509.Certificate{{cert}},
		}
	}

	tests := map[string]struct {
		state   *tls.ConnectionState
		authzID string
		code    ldap.Code
	}{
		"verified":           {verified(alice), "", ldap.Success},
		"own identity":       {verified(alice), "dn:UID=alice, dc=com", ldap.Success},
		"other identity":     {verified(alice), "dn:uid=bob,dc=com", ldap.InvalidCredentials},
		"malformed identity": {verified(alice), "dn:alice", ldap.InvalidCredentials},
		"user identity":      {verified(alice), "u:alice", ldap.InvalidCredentials},
		"unusable subject":   {verified(comma), "", ldap.InvalidCredentials},
		"no TLS":             {nil, "", ldap.InappropriateAuthentication},
		"no certificate":     {&tls.ConnectionState{}, "", ldap.InappropriateAuthentication},
		"unverified": {
			&tls.ConnectionState{PeerCertificates: []*x509.Certificate{alice}}, "", ldap.InappropriateAuthentication,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			is := is.New(t)
			req := &ldap.BindRequest{Mechanism: mechanismExternal, Credentials: []byte(tt.authzID)}
			req.Conn.TLS = tt.state
			err := (&Handler{db: NewDB()}).Bind(t.Context(), req)
			if tt.code == ldap.Success {
				is.NoErr(err)
				is.Equal(req.Name, "uid=alice,dc=com")
				return
			}
			lerr, ok := errors.AsType[*ldap.Error](err)
			is.True(ok)
			is.Equal(lerr.Code, tt.code)
			is.Equal(req.Name, "")
		})
	}
}

// TestRunServesMutualTLS checks client certificates end to end, over both LDAPS
// and StartTLS, with the certificate optional and required.
func TestRunServesMutualTLS(t *testing.T) {
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() { slog.SetDefault(logger) })

	certFile, keyFile := writeKeyPair(t)
	caCert, caKey := writeKeyPair(t)
	otherCert, otherKey := writeKeyPair(t)
	subject := pkix.RDNSequence{rdn(oidDC, "com"), rdn(oidUID, "alice")}

	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	clientConfig := func(certs ...tls.Certificate) *tls.Config {
		return &tls.Config{
			RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12,
			// Unlike Certificates, this sends a certificate even if
			// the server does not name its CA as acceptable.
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if len(certs) == 0 {
					return &tls.Certificate{}, nil
				}
				return &certs[0], nil
			},
		}
	}
	trusted := clientConfig(clientCert(t, caCert, caKey, subject))
	untrusted := clientConfig(clientCert(t, otherCert, otherKey, subject))
	none := clientConfig()

	for name, required := range map[string]bool{"optional": false, "required": true} {
		t.Run(name, func(t *testing.T) {
			is := is.New(t)

			cfg := ServerConfig{
				Listen: freeAddr(t), ListenTLS: freeAddr(t),
				TLSCert: certFile, TLSKey: keyFile,
				TLSClientCA: []string{caCert}, TLSRequireClientCert: required,
			}
			server, err := NewServer(NewDB(), cfg)
			is.NoErr(err)
			ctx, cancel := context.WithCancel(t.Context())
			runErr := make(chan error, 1)
			go func() { runErr <- server.Run(ctx) }()
			t.Cleanup(func() {
				cancel()
				is.NoErr(<-runErr)
			})

			ldaps := dialLDAP(t, "ldaps://"+cfg.ListenTLS, goldap.DialWithTLSConfig(trusted))
			plain := dialLDAP(t, "ldap://"+cfg.Listen)
			is.NoErr(plain.StartTLS(trusted))
			for _, conn := range []*goldap.Conn{ldaps, plain} {
				// The certificate alone does not bind the connection.
				who, err := conn.WhoAmI(nil)
				is.NoErr(err)
				is.Equal(who.AuthzID, "")

				is.NoErr(conn.ExternalBind())
				who, err = conn.WhoAmI(nil)
				is.NoErr(err)
				is.Equal(who.AuthzID, "dn:uid=alice,dc=com")
			}

			// A TLS 1.3 client finishes its handshake before the server
			// has checked its certificate, so a refusal may only show
			// on first use.
			whoAmI := func(config *tls.Config) error {
				conn, err := goldap.DialURL("ldaps://"+cfg.ListenTLS, goldap.DialWithTLSConfig(config))
				if err != nil {
					return err
				}
				defer func() { _ = conn.Close() }()
				_, err = conn.WhoAmI(nil)
				return err
			}
			is.True(whoAmI(untrusted) != nil)
			is.Equal(whoAmI(none) != nil, required)
		})
	}
}
