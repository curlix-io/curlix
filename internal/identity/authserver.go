package identity

// AuthServer mounts SAML login and SCIM provisioning on one listener
// (YAML agent.auth). SAML groups and SCIM-provisioned groups union for
// RBAC; a SCIM-deactivated user is denied even with a valid assertion.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// AuthConfig is the agent.auth shape (JSON via CURLIX_AGENT_AUTH).
type AuthConfig struct {
	Listen string      `json:"listen"`
	SAML   *SAMLConfig `json:"saml,omitempty"`
	SCIM   *SCIMConfig `json:"scim,omitempty"`
}

// Validate checks listen address and each configured protocol.
func (c AuthConfig) Validate() error {
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("auth listen %q is not host:port", c.Listen)
	}
	if c.SAML == nil && c.SCIM == nil {
		return errors.New("auth: configure at least one of saml / scim")
	}
	if c.SAML != nil {
		if err := c.SAML.Validate(); err != nil {
			return err
		}
	}
	if c.SCIM != nil {
		if err := c.SCIM.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// ParseAuthConfig decodes CURLIX_AGENT_AUTH JSON; empty disables auth.
func ParseAuthConfig(raw string) (*AuthConfig, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var cfg AuthConfig
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("auth config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// AuthServer serves SAML + SCIM for one AuthConfig.
type AuthServer struct {
	cfg   AuthConfig
	saml  *SAMLProvider
	store *SCIMStore
	audit AuditFunc
	now   func() time.Time
}

// NewAuthServer builds a server. audit/now may be nil.
func NewAuthServer(cfg AuthConfig, audit AuditFunc, now func() time.Time) (*AuthServer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	s := &AuthServer{cfg: cfg, store: NewSCIMStore(now), audit: audit, now: now}
	if s.now == nil {
		s.now = time.Now
	}
	if cfg.SAML != nil {
		s.saml, _ = NewSAMLProvider(*cfg.SAML, now) // cfg validated above
	}
	return s, nil
}

// Store exposes the SCIM store (provisioned-group lookups, tests).
func (s *AuthServer) Store() *SCIMStore { return s.store }

// Handler returns the HTTP routes: /saml/metadata, /saml/login,
// /saml/acs, /scim/v2/*, /healthz. Unconfigured protocols 404.
func (s *AuthServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	})
	if s.saml != nil {
		mux.HandleFunc("/saml/metadata", s.metadata)
		mux.HandleFunc("/saml/login", s.login)
		mux.HandleFunc("/saml/acs", s.acs)
	}
	if s.cfg.SCIM != nil {
		mux.Handle("/scim/v2/", SCIMHandler(*s.cfg.SCIM, s.store, s.audit))
	}
	return mux
}

func (s *AuthServer) metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(s.saml.Metadata())
}

func (s *AuthServer) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	url, _, err := s.saml.LoginURL(r.URL.Query().Get("RelayState"))
	if err != nil {
		http.Error(w, "login unavailable", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, url, http.StatusFound)
}

// acs validates the IdP POST. Success returns the verified identity as
// JSON (subject + groups + expiry; no other attributes). The request
// binding (InResponseTo) is enforced when the caller supplies the
// request ID from LoginURL as ?requestId= on the ACS URL registered
// with the IdP; replay and signature checks always apply.
func (s *AuthServer) acs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		samlHTTPError(w)
		return
	}
	session, err := s.saml.validateResponse(r.PostFormValue("SAMLResponse"), r.URL.Query().Get("requestId"), true)
	if err != nil {
		s.audit.emit(AuditEvent{Kind: "saml.login", Result: "denied"})
		samlHTTPError(w)
		return
	}
	groups, provisioned, active := s.store.ProvisionedGroups(session.Identity.Subject)
	if provisioned && !active {
		s.audit.emit(AuditEvent{Kind: "saml.login", SubjectID: session.Identity.Subject, Result: "denied"})
		samlHTTPError(w)
		return
	}
	merged := map[string]bool{}
	for _, g := range append(session.Identity.Groups, groups...) {
		merged[g] = true
	}
	all := make([]string, 0, len(merged))
	for g := range merged {
		all = append(all, g)
	}
	sort.Strings(all)
	if !(Identity{Groups: all}).HasAnyGroup(s.cfg.SAML.Groups) {
		s.audit.emit(AuditEvent{Kind: "saml.login", SubjectID: session.Identity.Subject, Result: "denied"})
		samlHTTPError(w)
		return
	}
	s.audit.emit(AuditEvent{Kind: "saml.login", SubjectID: session.Identity.Subject, Result: "ok"})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"subject":   session.Identity.Subject,
		"issuer":    session.Identity.Issuer,
		"groups":    all,
		"expiresAt": session.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

// RunAuthServer serves until ctx is cancelled. Audit events go to
// logger as structured records with identity IDs only.
func RunAuthServer(ctx context.Context, cfg AuthConfig, logger *slog.Logger) error {
	audit := func(e AuditEvent) {
		logger.Info("identity audit", "kind", e.Kind, "subject_id", e.SubjectID, "group_id", e.GroupID, "result", e.Result)
	}
	server, err := NewAuthServer(cfg, audit, nil)
	if err != nil {
		return err
	}
	return serveAuth(ctx, cfg.Listen, server.Handler(), logger)
}

var netListen = net.Listen

func serveAuth(ctx context.Context, listen string, handler http.Handler, logger *slog.Logger) error {
	ln, err := netListen("tcp", listen)
	if err != nil {
		return fmt.Errorf("auth listen %s: %w", listen, err)
	}
	httpServer := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	logger.Info("identity auth listener", "listen", ln.Addr().String())
	go func() {
		<-ctx.Done()
		_ = httpServer.Close()
	}()
	if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
