package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"

	"foxygo.at/flapjak/ldap"
)

const mechanismExternal = "EXTERNAL"

var (
	errNoClientCert      = errors.New("no verified client certificate")
	errUnsupportedCertDN = errors.New("certificate subject cannot be used as a DN")
	errAuthzIDMismatch   = errors.New("authorization identity is not the certificate subject")
)

// bindExternal binds the connection as the subject of its client certificate.
// The subject need not name an entry in the directory: the client CA vouches
// for the identity, not an entry's password.
func bindExternal(r *ldap.BindRequest) error {
	// VerifiedChains, unlike PeerCertificates, is empty for a certificate
	// that was not checked against a CA.
	if r.Conn.TLS == nil || len(r.Conn.TLS.VerifiedChains) == 0 {
		// The result code is from RFC 4513 section 5.2.3.
		return &ldap.Error{
			Code:       ldap.InappropriateAuthentication,
			Diagnostic: errNoClientCert.Error(),
		}
	}

	dn, err := certDN(r.Conn.TLS.VerifiedChains[0][0])
	if err != nil {
		return fmt.Errorf("%w: %w", &ldap.Error{Code: ldap.InvalidCredentials}, err)
	}

	// A client may name the identity it wants, but only its own is allowed.
	if authzID := string(r.Credentials); authzID != "" && !isAuthzID(authzID, dn) {
		return fmt.Errorf("%w: %w: %q",
			&ldap.Error{Code: ldap.InvalidCredentials}, errAuthzIDMismatch, authzID)
	}

	r.Name = dn.String()
	return nil
}

// isAuthzID reports whether authzID is the "dn:" form of dn.
func isAuthzID(authzID string, dn DN) bool {
	name, ok := strings.CutPrefix(authzID, "dn:")
	if !ok {
		return false
	}
	authzDN, err := NewDN(name)
	return err == nil && authzDN.Equal(dn)
}

// rdnNames maps the OIDs of attributes used in certificate subjects to their
// LDAP names. Any other attribute is named by its OID.
var rdnNames = map[string]string{
	"2.5.4.3":                    "cn",
	"2.5.4.5":                    "serialNumber",
	"2.5.4.6":                    "c",
	"2.5.4.7":                    "l",
	"2.5.4.8":                    "st",
	"2.5.4.9":                    "street",
	"2.5.4.10":                   "o",
	"2.5.4.11":                   "ou",
	"0.9.2342.19200300.100.1.1":  "uid",
	"0.9.2342.19200300.100.1.25": "dc",
	"1.2.840.113549.1.9.1":       "emailAddress",
}

// certDN returns the subject of cert as a DN. It decodes the raw subject, as
// [pkix.Name] does not preserve the order of the RDNs.
func certDN(cert *x509.Certificate) (DN, error) {
	var subject pkix.RDNSequence
	if _, err := asn1.Unmarshal(cert.RawSubject, &subject); err != nil {
		return nil, fmt.Errorf("%w: %w", errUnsupportedCertDN, err)
	}
	if len(subject) == 0 {
		return nil, fmt.Errorf("%w: empty", errUnsupportedCertDN)
	}

	dn := make(DN, 0, len(subject))
	for _, attrs := range subject {
		if len(attrs) != 1 {
			return nil, fmt.Errorf("%w: multi-valued RDN in %q", errUnsupportedCertDN, subject)
		}
		value, ok := attrs[0].Value.(string)
		if !ok {
			return nil, fmt.Errorf("%w: non-string value in %q", errUnsupportedCertDN, subject)
		}
		name := attrs[0].Type.String()
		if known, ok := rdnNames[name]; ok {
			name = known
		}
		dn = append(dn, RDN{Name: name, Value: value})
	}

	// DN does not escape special characters, so a comma in a value would
	// make the string form name a different identity.
	parsed, err := NewDN(dn.String())
	if err != nil || !parsed.Equal(dn) {
		return nil, fmt.Errorf("%w: special characters in %q", errUnsupportedCertDN, subject)
	}
	return dn, nil
}
