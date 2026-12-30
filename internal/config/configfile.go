package config

// Config-file formats beyond plain YAML: a JSON file with the same
// schema (curlix.json), x- extension keys (allowed and ignored at any
// schema mapping, in YAML and JSON alike), and the trust / telemetry /
// reload blocks. Everything here fails closed: an unknown field, a
// duplicate key, a bad CA file, or a bad telemetry endpoint is a
// startup (or reload) error, never a silent ignore — the only ignored
// keys are the documented x- extensions.

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// MaxConfigFileBytes caps a config file before parsing (DoS bound).
const MaxConfigFileBytes = 4 << 20

const maxConfigDepth = 64

// yamlMarshal is a test seam: marshaling a parsed node tree cannot
// fail in practice, but the error stays fail-closed.
var yamlMarshal = yaml.Marshal

// trustYAML is the simple-schema trust block: extra CA roots for
// upstream TLS verification (native DB, HTTP/MCP/SQL/gRPC listeners,
// and the telemetry exporter). Public certificates only; a private
// key in the file is an error.
type trustYAML struct {
	CAFile string `yaml:"ca_file"`
	CADir  string `yaml:"ca_dir"`
}

// telemetryYAML is the opt-in OTLP exporter block. Absent or
// enabled:false means no exporter and no outbound telemetry traffic.
// Header values are secret references only.
type telemetryYAML struct {
	Enabled     *bool                 `yaml:"enabled"`
	Endpoint    string                `yaml:"endpoint"`
	ServiceName string                `yaml:"service_name"`
	SampleRatio *float64              `yaml:"sample_ratio"`
	Headers     map[string]*secretRef `yaml:"headers"`
}

// reloadYAML controls hot reload of the config file. Absent means
// enabled with the default poll interval.
type reloadYAML struct {
	Enabled     *bool `yaml:"enabled"`
	PollSeconds *int  `yaml:"poll_seconds"`
}

// normalizeConfigRaw converts a config file (YAML, or JSON when the
// path ends in .json or the content is a JSON object) into canonical
// YAML bytes with x- extension keys removed. Duplicate mapping keys
// and non-mapping top levels are rejected in both formats.
func normalizeConfigRaw(raw []byte, path string) ([]byte, error) {
	if len(raw) > MaxConfigFileBytes {
		return nil, fmt.Errorf("config file is %d bytes, over the %d-byte cap", len(raw), MaxConfigFileBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	isJSON := strings.HasSuffix(strings.ToLower(path), ".json") || trimmed[0] == '{'
	var root *yaml.Node
	var err error
	if isJSON {
		root, err = jsonToYAMLNode(trimmed)
		if err != nil {
			return nil, fmt.Errorf("config JSON: %w", err)
		}
	} else {
		var doc yaml.Node
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		if len(doc.Content) == 0 {
			return nil, nil
		}
		root = doc.Content[0]
	}
	if root.Tag == "!!null" {
		return nil, nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("config must be a mapping/object at the top level")
	}
	if err := stripExtensions(root, nil, 0); err != nil {
		return nil, err
	}
	out, err := yamlMarshal(root)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// stripExtensions removes x- keys from schema mappings and rejects
// duplicate keys and excessive nesting. Free-form maps keep their
// keys: env: names and telemetry header names are data (an
// x-custom header is a real header), so their immediate children are
// never stripped.
func stripExtensions(node *yaml.Node, path []string, depth int) error {
	if depth > maxConfigDepth {
		return fmt.Errorf("config nesting exceeds %d levels", maxConfigDepth)
	}
	switch node.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		kept := node.Content[:0]
		for i := 0; i+1 < len(node.Content); i += 2 {
			k, v := node.Content[i], node.Content[i+1]
			key := k.Value
			if seen[key] {
				return fmt.Errorf("duplicate config key %q", key)
			}
			seen[key] = true
			freeForm := (len(path) == 0 && key == "env") ||
				(len(path) == 1 && path[0] == "telemetry" && key == "headers")
			if strings.HasPrefix(key, "x-") && !freeForm && !isFreeFormPath(path) {
				continue // documented extension key: allowed, ignored
			}
			childPath := append(append([]string{}, path...), key)
			if freeForm {
				childPath = append(childPath, "\x00free")
			}
			if err := stripExtensions(v, childPath, depth+1); err != nil {
				return err
			}
			kept = append(kept, k, v)
		}
		node.Content = kept
	case yaml.SequenceNode:
		for _, item := range node.Content {
			if err := stripExtensions(item, path, depth+1); err != nil {
				return err
			}
		}
	case yaml.AliasNode:
		if node.Alias != nil {
			return stripExtensions(node.Alias, path, depth+1)
		}
	}
	return nil
}

// isFreeFormPath reports whether path is inside a free-form map whose
// immediate keys are data, not schema fields.
func isFreeFormPath(path []string) bool {
	return len(path) > 0 && path[len(path)-1] == "\x00free"
}

// jsonToYAMLNode parses JSON with duplicate-key rejection into a YAML
// node tree so JSON and YAML share one strict schema decode.
func jsonToYAMLNode(raw []byte) (*yaml.Node, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	node, err := readJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data after JSON object")
	}
	return node, nil
}

func readJSONValue(dec *json.Decoder, depth int) (*yaml.Node, error) {
	if depth > maxConfigDepth {
		return nil, fmt.Errorf("config nesting exceeds %d levels", maxConfigDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		// Token returns '{' or '[' for a value; a closing
		// delimiter in value position is a syntax error.
		if t == '{' {
			node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				// encoding/json guarantees object keys are strings.
				key := kt.(string)
				if seen[key] {
					return nil, fmt.Errorf("duplicate config key %q", key)
				}
				seen[key] = true
				val, err := readJSONValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				node.Content = append(node.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, val)
			}
			if _, err := dec.Token(); err != nil { // closing }
				return nil, err
			}
			return node, nil
		}
		node := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for dec.More() {
			val, err := readJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			node.Content = append(node.Content, val)
		}
		if _, err := dec.Token(); err != nil { // closing ]
			return nil, err
		}
		return node, nil
	case string:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: t}, nil
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(t)}, nil
	case json.Number:
		tag := "!!float"
		if _, err := t.Int64(); err == nil {
			tag = "!!int"
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: t.String()}, nil
	default:
		// nil: with UseNumber the decoder's token types are
		// exhaustive (Delim, string, bool, Number, nil).
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}, nil
	}
}

// --- trust ---------------------------------------------------------------

// loadTrustPEM reads and validates trust.ca_file / trust.ca_dir and
// returns the combined PEM bundle. Every block must be a parseable,
// currently-valid CA certificate; anything else (missing file, empty
// dir, private key, expired/not-yet-valid, non-CA) fails closed.
func loadTrustPEM(t *trustYAML) (string, error) {
	if t == nil {
		return "", nil
	}
	if t.CAFile == "" && t.CADir == "" {
		return "", fmt.Errorf("trust: set ca_file and/or ca_dir, or remove the trust block")
	}
	var bundle strings.Builder
	if t.CAFile != "" {
		pemText, err := readCAFilePEM(t.CAFile, "trust.ca_file")
		if err != nil {
			return "", err
		}
		bundle.WriteString(pemText)
	}
	if t.CADir != "" {
		entries, err := os.ReadDir(t.CADir)
		if err != nil {
			return "", fmt.Errorf("trust.ca_dir: %w", err)
		}
		names := []string{}
		for _, e := range entries {
			if e.IsDir() {
				return "", fmt.Errorf("trust.ca_dir %s: subdirectory %q is not read; keep CA files flat", t.CADir, e.Name())
			}
			names = append(names, e.Name())
		}
		if len(names) == 0 {
			return "", fmt.Errorf("trust.ca_dir %s is empty; add CA PEM files or remove ca_dir", t.CADir)
		}
		sort.Strings(names)
		for _, name := range names {
			pemText, err := readCAFilePEM(filepath.Join(t.CADir, name), "trust.ca_dir/"+name)
			if err != nil {
				return "", err
			}
			bundle.WriteString(pemText)
		}
	}
	return bundle.String(), nil
}

const maxCAFileBytes = 1 << 20

func readCAFilePEM(path, source string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", source, err)
	}
	if info.Size() > maxCAFileBytes {
		return "", fmt.Errorf("%s %s is over the %d-byte cap", source, path, maxCAFileBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", source, err)
	}
	if err := validateCAPEM(raw, source+" "+path); err != nil {
		return "", err
	}
	text := string(raw)
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text, nil
}

// validateCAPEM checks every PEM block is a valid CA certificate.
func validateCAPEM(raw []byte, source string) error {
	now := time.Now()
	rest := raw
	count := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("%s: PEM block %q is not a CERTIFICATE; trust files hold public CA certificates only", source, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("%s: unparseable certificate: %w", source, err)
		}
		if !cert.IsCA {
			return fmt.Errorf("%s: certificate %q is not a CA certificate (basicConstraints CA:TRUE required)", source, cert.Subject.CommonName)
		}
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return fmt.Errorf("%s: CA certificate %q is not currently valid (notBefore %s, notAfter %s)",
				source, cert.Subject.CommonName, cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
		}
		count++
	}
	if count == 0 {
		return fmt.Errorf("%s: no PEM CERTIFICATE found", source)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return fmt.Errorf("%s: trailing non-PEM data after certificates", source)
	}
	return nil
}

// TrustCAPool builds the root pool from the resolved trust bundle
// (CURLIX_AGENT_TRUST_CA_PEM), or (nil, nil) when trust is unset.
// The bundle was validated at config load; a parse failure here is
// still an error, never a fallback to system roots.
func TrustCAPool() (*x509.CertPool, error) {
	raw := LookupEnv("CURLIX_AGENT_TRUST_CA_PEM")
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if err := validateCAPEM([]byte(raw), "trust"); err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	// validateCAPEM above proved every block is a CA certificate,
	// so the bundle always parses; an empty pool would fail TLS
	// verification closed regardless.
	pool.AppendCertsFromPEM([]byte(raw))
	return pool, nil
}

// injectTrustIntoListeners adds upstreamCaPem to every HTTP/MCP/SQL/
// gRPC listener JSON entry so trust roots apply to those upstream
// TLS verifications too, not only the native DB hop. A listener that
// already carries a different upstreamCaPem/upstreamCaFile is a
// conflict (one place per field), never a silent override.
func injectTrustIntoListeners(values map[string]sourcedValue, trustPEM string) error {
	if trustPEM == "" {
		return nil
	}
	for _, key := range []string{
		"CURLIX_AGENT_HTTP_LISTENERS", "CURLIX_AGENT_MCP_LISTENERS",
		"CURLIX_AGENT_SQL_LISTENERS", "CURLIX_AGENT_GRPC_LISTENERS",
	} {
		sv, ok := values[key]
		if !ok || strings.TrimSpace(sv.value) == "" {
			continue
		}
		var entries []map[string]json.RawMessage
		if err := json.Unmarshal([]byte(sv.value), &entries); err != nil {
			return fmt.Errorf("trust: %s is not a listener list: %w", key, err)
		}
		for i, e := range entries {
			if raw, dup := e["upstreamCaPem"]; dup {
				var existing string
				_ = json.Unmarshal(raw, &existing)
				if existing != trustPEM {
					return fmt.Errorf("trust and %s[%d].upstreamCaPem both set; keep one", key, i)
				}
				continue
			}
			if raw, dup := e["upstreamCaFile"]; dup {
				var existing string
				_ = json.Unmarshal(raw, &existing)
				if existing != "" {
					return fmt.Errorf("trust and %s[%d].upstreamCaFile both set; keep one", key, i)
				}
			}
			encoded, _ := json.Marshal(trustPEM)
			e["upstreamCaPem"] = encoded
			entries[i] = e
		}
		out, _ := json.Marshal(entries)
		values[key] = sourcedValue{value: string(out), source: sv.source + " + trust"}
	}
	return nil
}

// --- telemetry + reload translation --------------------------------------

// TelemetrySettings is the resolved telemetry exporter configuration.
type TelemetrySettings struct {
	Enabled     bool
	Endpoint    string
	ServiceName string
	SampleRatio float64
	Headers     map[string]string // resolved secret values; never log
}

// LoadTelemetrySettings reads the resolved telemetry values. A
// malformed headers/sample value (only reachable via env: escape
// hatch) is an error, fail closed.
func LoadTelemetrySettings() (TelemetrySettings, error) {
	endpoint := LookupEnv("CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT")
	if endpoint == "" {
		return TelemetrySettings{}, nil
	}
	s := TelemetrySettings{Enabled: true, Endpoint: endpoint, SampleRatio: 1,
		ServiceName: LookupEnv("CURLIX_AGENT_TELEMETRY_SERVICE_NAME")}
	if s.ServiceName == "" {
		s.ServiceName = "curlix"
	}
	if raw := LookupEnv("CURLIX_AGENT_TELEMETRY_SAMPLE_RATIO"); raw != "" {
		ratio, err := strconv.ParseFloat(raw, 64)
		if err != nil || ratio < 0 || ratio > 1 {
			return TelemetrySettings{}, fmt.Errorf("CURLIX_AGENT_TELEMETRY_SAMPLE_RATIO %q must be between 0 and 1", raw)
		}
		s.SampleRatio = ratio
	}
	if raw := LookupEnv("CURLIX_AGENT_TELEMETRY_OTLP_HEADERS"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &s.Headers); err != nil {
			return TelemetrySettings{}, fmt.Errorf("CURLIX_AGENT_TELEMETRY_OTLP_HEADERS is not a JSON object of header values")
		}
	}
	if err := ValidateOTLPEndpoint(endpoint); err != nil {
		return TelemetrySettings{}, err
	}
	return s, nil
}

// ValidateOTLPEndpoint enforces the outbound telemetry target rules:
// https (http only on loopback, for a local collector), a host, no
// embedded credentials/query/fragment, and never a cloud-metadata
// address. Private/in-cluster collector addresses are the operator's
// explicit choice and are allowed.
func ValidateOTLPEndpoint(endpoint string) error {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Host == "" {
		return fmt.Errorf("telemetry.endpoint %q must be an http(s) URL with a host", endpoint)
	}
	host := strings.ToLower(u.Hostname())
	loopback := host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
	switch u.Scheme {
	case "https":
	case "http":
		if !loopback {
			return fmt.Errorf("telemetry.endpoint must use https (http is loopback-only for a local collector)")
		}
	default:
		return fmt.Errorf("telemetry.endpoint %q must be an http(s) URL with a host", endpoint)
	}
	if u.User != nil {
		return fmt.Errorf("telemetry.endpoint must not embed credentials; use telemetry.headers secret references")
	}
	if u.Fragment != "" || u.RawQuery != "" {
		return fmt.Errorf("telemetry.endpoint must not contain a query or fragment")
	}
	if host == "metadata.google.internal" || host == "169.254.169.254" || host == "fd00:ec2::254" {
		return fmt.Errorf("telemetry.endpoint must not point at a cloud-metadata address")
	}
	return nil
}

var validHeaderName = func(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", r)
		if !ok {
			return false
		}
	}
	return true
}

// translateTrustTelemetryReload validates trust/telemetry/reload and
// installs their resolved values. Called from parseNestedYAML after
// listeners are marshaled so trust can be injected into them.
func translateTrustTelemetryReload(cfg nestedConfig, values map[string]sourcedValue,
	set func(string, string, string) error) error {
	trustPEM, err := loadTrustPEM(cfg.Trust)
	if err != nil {
		return err
	}
	if trustPEM != "" {
		if cfg.TLS.UpstreamCAFile != "" {
			return fmt.Errorf("trust and tls.upstreamCaFile both set; keep one")
		}
		if err := set("CURLIX_AGENT_TRUST_CA_PEM", trustPEM, "trust"); err != nil {
			return err
		}
		// Native DB upstream TLS reads the same bundle.
		if err := set("CURLIX_AGENT_UPSTREAM_TLS_CA_PEM", trustPEM, "trust"); err != nil {
			return err
		}
		if err := injectTrustIntoListeners(values, trustPEM); err != nil {
			return err
		}
	}
	if cfg.Reload != nil {
		if cfg.Reload.Enabled != nil {
			if err := set("CURLIX_AGENT_CONFIG_RELOAD_ENABLED", strconv.FormatBool(*cfg.Reload.Enabled), "reload.enabled"); err != nil {
				return err
			}
		}
		if cfg.Reload.PollSeconds != nil {
			if *cfg.Reload.PollSeconds < 1 || *cfg.Reload.PollSeconds > 60 {
				return fmt.Errorf("reload.poll_seconds %d must be between 1 and 60", *cfg.Reload.PollSeconds)
			}
			if err := set("CURLIX_AGENT_CONFIG_RELOAD_POLL_SECONDS", strconv.Itoa(*cfg.Reload.PollSeconds), "reload.poll_seconds"); err != nil {
				return err
			}
		}
	}
	t := cfg.Telemetry
	if t == nil || (t.Enabled != nil && !*t.Enabled) {
		return nil
	}
	endpoint := strings.TrimSpace(t.Endpoint)
	if endpoint == "" {
		return fmt.Errorf("telemetry.endpoint is required when telemetry is set (point it at your OTLP/HTTP collector base URL, or remove telemetry)")
	}
	if err := ValidateOTLPEndpoint(endpoint); err != nil {
		return err
	}
	if err := set("CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT", endpoint, "telemetry.endpoint"); err != nil {
		return err
	}
	service := strings.TrimSpace(t.ServiceName)
	if service != "" {
		for _, r := range service {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
				return fmt.Errorf("telemetry.service_name %q may contain letters, digits, '-', '_' and '.' only", service)
			}
		}
		if err := set("CURLIX_AGENT_TELEMETRY_SERVICE_NAME", service, "telemetry.service_name"); err != nil {
			return err
		}
	}
	if t.SampleRatio != nil {
		if *t.SampleRatio < 0 || *t.SampleRatio > 1 {
			return fmt.Errorf("telemetry.sample_ratio %v must be between 0 and 1", *t.SampleRatio)
		}
		if err := set("CURLIX_AGENT_TELEMETRY_SAMPLE_RATIO",
			strconv.FormatFloat(*t.SampleRatio, 'f', -1, 64), "telemetry.sample_ratio"); err != nil {
			return err
		}
	}
	if len(t.Headers) > 0 {
		names := make([]string, 0, len(t.Headers))
		for name := range t.Headers {
			names = append(names, name)
		}
		sort.Strings(names)
		headers := map[string]string{}
		for _, name := range names {
			if !validHeaderName(name) {
				return fmt.Errorf("telemetry.headers: %q is not a valid HTTP header name", name)
			}
			ref := t.Headers[name]
			if ref == nil {
				return fmt.Errorf("telemetry.headers.%s must be a secret reference ({env: NAME} or {file: /path})", name)
			}
			v, err := ref.resolve()
			if err != nil {
				return fmt.Errorf("telemetry.headers.%s: %w", name, err)
			}
			if strings.ContainsAny(v, "\r\n") {
				return fmt.Errorf("telemetry.headers.%s value must not contain CR/LF", name)
			}
			headers[name] = v
		}
		encoded, _ := json.Marshal(headers)
		if err := set("CURLIX_AGENT_TELEMETRY_OTLP_HEADERS", string(encoded), "telemetry.headers (secret refs)"); err != nil {
			return err
		}
	}
	return nil
}

// ConfigPath returns the loaded config file path, if any.
func ConfigPath() string {
	resolveMu.Lock()
	defer resolveMu.Unlock()
	return yamlPath
}
