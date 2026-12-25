package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"os"
	"slices"
	"time"

	"foxygo.at/flapjak/ldap"
)

// shutdownGrace is how long open connections are given to finish once a
// shutdown signal arrives. It is a variable so that a test need not wait it
// out.
var shutdownGrace = 5 * time.Second

// Server serves a DB over LDAP.
type Server struct {
	config ServerConfig
	ldap   *ldap.Server
}

type ServerConfig struct {
	Listen               string        `default:":10389" help:"LDAP listen address, empty to disable"`
	ListenTLS            string        `name:"listen-tls" help:"LDAPS listen address, empty to disable"`
	TLSCert              string        `name:"tls-cert" type:"existingfile" help:"TLS certificate file, also enables StartTLS"`
	TLSKey               string        `name:"tls-key" type:"existingfile" help:"TLS private key file"`
	TLSClientCA          []string      `name:"tls-client-ca" type:"existingfile" placeholder:"FILE" help:"CA certificate files for verifying client certificates"`
	TLSRequireClientCert bool          `name:"tls-require-client-cert" help:"Refuse TLS connections without a client certificate"`
	IdleTimeout          time.Duration `default:"15m" help:"Idle timeout (0 to disable)"`
	WriteTimeout         time.Duration `default:"30s" help:"Write timeout (0 to disable)"`
}

// AfterApply reports an unusable combination of flags before the entries are
// loaded. NewServer checks again for a config kong did not fill in.
func (c ServerConfig) AfterApply() error { return c.validate() }

func (c ServerConfig) validate() error {
	switch {
	case c.Listen == "" && c.ListenTLS == "":
		return errors.New("no address to listen on: set --listen or --listen-tls")
	case c.TLSRequireClientCert && len(c.TLSClientCA) == 0:
		return errors.New("--tls-require-client-cert needs --tls-client-ca")
	case len(c.TLSClientCA) > 0 && c.TLSCert == "":
		return errors.New("--tls-client-ca needs --tls-cert and --tls-key")
	case c.TLSCert == "" && c.TLSKey == "":
		if c.ListenTLS != "" {
			return errors.New("--listen-tls needs --tls-cert and --tls-key")
		}
	case c.TLSCert == "" || c.TLSKey == "":
		return errors.New("--tls-cert and --tls-key must be given together")
	}
	return nil
}

// tlsConfig loads the key pair shared by LDAPS and StartTLS. It returns nil if
// none is configured, which leaves both unavailable.
func (c ServerConfig) tlsConfig() (*tls.Config, error) {
	if c.TLSCert == "" {
		return nil, nil //nolint:nilnil // no TLS is not an error
	}
	cert, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("could not load TLS key pair: %w", err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if len(c.TLSClientCA) == 0 {
		return config, nil
	}

	config.ClientCAs, err = loadCertPool(c.TLSClientCA)
	if err != nil {
		return nil, fmt.Errorf("could not load client CA: %w", err)
	}
	config.ClientAuth = tls.VerifyClientCertIfGiven
	if c.TLSRequireClientCert {
		config.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return config, nil
}

func loadCertPool(filenames []string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, filename := range filenames {
		pemCerts, err := os.ReadFile(filename)
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(pemCerts) {
			return nil, fmt.Errorf("no certificates in %s", filename)
		}
	}
	return pool, nil
}

// NewServer returns a Server serving db.
func NewServer(db *DB, config ServerConfig) (*Server, error) {
	if err := config.validate(); err != nil {
		return nil, err
	}
	tlsConfig, err := config.tlsConfig()
	if err != nil {
		return nil, err
	}
	return &Server{
		config: config,
		ldap: &ldap.Server{
			Handler:      &Handler{db: db},
			TLSConfig:    tlsConfig,
			IdleTimeout:  config.IdleTimeout,
			WriteTimeout: config.WriteTimeout,
		},
	}, nil
}

// Run serves LDAP on s.config.Listen and LDAPS on s.config.ListenTLS until ctx
// is cancelled, or until a listener fails on its own. On cancellation, open
// connections are given shutdownGrace to finish what they are doing before
// they are dropped.
func (s *Server) Run(ctx context.Context) error {
	// The listeners take no context: a server is stopped by Shutdown or
	// Close, which distinguish a graceful stop from an immediate one where
	// a cancelled context could not.
	var listeners []func() error
	if s.config.Listen != "" {
		listeners = append(listeners, func() error { return s.ldap.ListenAndServe(s.config.Listen) }) //nolint:contextcheck // see above
	}
	if s.config.ListenTLS != "" {
		listeners = append(listeners, func() error { return s.ldap.ListenAndServeTLS(s.config.ListenTLS) }) //nolint:contextcheck // see above
	}

	served := make(chan error, len(listeners))
	for _, listen := range listeners {
		go func() { served <- listen() }()
	}

	var err error
	pending := len(listeners)
	select {
	case <-ctx.Done():
	case err = <-served:
		// Stopping by itself is always a failure; a deliberate stop
		// only comes from the Shutdown below. The other listener is
		// shut down too rather than serving only some of the addresses.
		pending--
	}
	slog.Info("Shutting down", "grace", shutdownGrace)

	// Not derived from ctx, which the shutdown signal has already
	// cancelled: inheriting it would give the grace period a deadline that
	// has already passed.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()

	if serr := s.ldap.Shutdown(shutdownCtx); serr != nil { //nolint:contextcheck // see above
		// Either the grace period expired with operations still
		// running or a listener would not close. Close drops whatever
		// Shutdown could not, and both are reported: a shutdown that
		// killed live operations is worth a non-zero exit rather than
		// only a log line. The wrap is deliberately neutral, since the
		// cause is usually a bare context.DeadlineExceeded.
		slog.Warn("Shutdown incomplete, closing connections", "error", serr)
		err = errors.Join(err, fmt.Errorf("graceful shutdown: %w", serr), s.ldap.Close())
	}
	for range pending {
		if lerr := <-served; !errors.Is(lerr, ldap.ErrServerClosed) {
			err = errors.Join(err, lerr)
		}
	}
	return err
}

// errNoSuchEntry is the cause recorded when a bind names a DN the directory
// does not hold. It never reaches the client, which cannot be told an unknown
// DN from a bad password.
var errNoSuchEntry = errors.New("no such entry")

// Handler serves flapjak's static directory. It implements [ldap.Handler],
// embedding ldap.Unsupported so that only the read-only operations flapjak
// implements need to be defined here: everything else is declined with
// unwillingToPerform.
type Handler struct {
	ldap.Unsupported
	db *DB
}

// Bind authenticates against the password held in the entry named by the bind
// DN, or for a SASL EXTERNAL bind, against the client's TLS certificate. An
// empty name and password is an anonymous bind, which is allowed.
func (h *Handler) Bind(_ context.Context, r *ldap.BindRequest) error {
	switch {
	case r.SASL():
		// This case must come first: a SASL bind also has an empty Name
		// and Password, and would otherwise be mistaken for an anonymous
		// one and succeed.
		if r.Mechanism == mechanismExternal {
			return bindExternal(r)
		}
		return &ldap.Error{
			Code:       ldap.AuthMethodNotSupported,
			Diagnostic: r.Mechanism + " is not supported",
		}
	case r.Name == "" && r.Password == "":
		return nil // anonymous
	case r.Name == "":
		return &ldap.Error{Code: ldap.InvalidCredentials, Diagnostic: "missing username"}
	case r.Password == "":
		return &ldap.Error{Code: ldap.InvalidCredentials, Diagnostic: "missing password"}
	}

	bindDN, err := NewDN(r.Name)
	if err != nil {
		return fmt.Errorf("%w: %w",
			&ldap.Error{Code: ldap.InvalidDNSyntax, Diagnostic: "malformed bind DN"}, err)
	}

	node := h.db.DIT.Find(bindDN)
	if node == nil {
		// Do not distinguish an unknown DN from a bad password. The
		// cause rides behind the result so that the log can, since the
		// client is told only the result code.
		return fmt.Errorf("%w: %w", &ldap.Error{Code: ldap.InvalidCredentials}, errNoSuchEntry)
	}
	if err := node.Entry.Authenticate(r.Password); err != nil {
		return fmt.Errorf("%w: %w", &ldap.Error{Code: ldap.InvalidCredentials}, err)
	}
	return nil
}

// Search walks the directory information tree from the request's base DN and
// writes every entry matching the filter.
func (h *Handler) Search(ctx context.Context, r *ldap.SearchRequest, w *ldap.SearchResponse) error {
	baseDN, err := NewDN(r.BaseDN)
	if err != nil {
		return &ldap.Error{Code: ldap.InvalidDNSyntax, Diagnostic: "malformed base DN"}
	}

	base := h.db.DIT.Find(baseDN)
	if base == nil || (baseDN.IsEmpty() && r.Scope != ldap.BaseObject) {
		return &ldap.Error{Code: ldap.NoSuchObject, Diagnostic: "no such base object"}
	}

	// Refused rather than matched: see [HasExtensibleMatch].
	if HasExtensibleMatch(r.Filter) {
		return &ldap.Error{
			Code:       ldap.InappropriateMatching,
			Diagnostic: "extensible match requires a schema",
		}
	}

	var nodes iter.Seq[*DITNode]
	switch r.Scope {
	case ldap.BaseObject:
		nodes = base.Self()
	case ldap.SingleLevel:
		nodes = base.Children()
	case ldap.WholeSubtree:
		nodes = base.All()
	default:
		return &ldap.Error{Code: ldap.ProtocolError, Diagnostic: "unsupported search scope"}
	}

	// Each entry is a separate search response.
	// https://ldap.com/ldapv3-wire-protocol-reference-search/
	for node := range nodes {
		// Stop promptly if the search has been abandoned.
		if err := ctx.Err(); err != nil {
			return err
		}
		e := node.Entry
		view := e.View(r.Conn.BindDN)
		if !Match(r.Filter, view) {
			continue
		}

		if err := w.Entry(e.DN.String(), selectAttrs(view, r.Attributes)); err != nil {
			return err
		}
	}
	return nil
}

// WhoAmI reports the authorization identity of the connection, which for
// flapjak is simply the DN that was bound, if any.
func (h *Handler) WhoAmI(_ context.Context, r *ldap.WhoAmIRequest) (string, error) {
	if r.Conn.BindDN == "" {
		return "", nil // anonymous
	}
	return "dn:" + r.Conn.BindDN, nil
}

// selectAttrs returns the attributes of view that the request asked for. An
// empty request, or one asking for "*", returns every attribute the view
// allows; it withholds the sensitive ones.
//
// Values are returned with the types they hold; the ldap package encodes them.
// There is no need to handle the request's TypesOnly flag here, as the package
// strips values when it is set.
func selectAttrs(view EntryView, requested []string) map[string][]any {
	names := view.Names()
	if len(requested) > 0 && requested[0] != "*" {
		names = slices.Values(requested)
	}

	attrs := map[string][]any{}
	for name := range names {
		if a, ok := view.GetAttr(name); ok {
			attrs[a.Name] = a.Vals
		}
	}
	return attrs
}
