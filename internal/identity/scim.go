package identity

// SCIM 2.0 user/group provisioning (RFC 7643/7644 subset), standard
// library only. An identity provider creates, updates, and deactivates
// users and groups with a bearer token; deactivated users fail SAML
// login and lose their provisioned groups. State is in-memory: the
// provider re-syncs on restart, which is the provisioning contract.
// Audit events carry identity IDs only, never names or addresses.

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AuditEvent is one identity decision. SubjectID/GroupID are opaque IDs
// (SAML NameID, SCIM resource ID); no names, emails, or tokens.
type AuditEvent struct {
	Kind      string // saml.login | scim.user.create | scim.user.update | scim.user.deactivate | scim.group.create | scim.group.update | scim.group.delete
	SubjectID string
	GroupID   string
	Result    string // ok | denied
}

// AuditFunc receives audit events; nil discards them.
type AuditFunc func(AuditEvent)

func (f AuditFunc) emit(e AuditEvent) {
	if f != nil {
		f(e)
	}
}

// SCIMConfig guards the provisioning endpoints. Token comes from an
// {env:}/{file:} secret reference in YAML, never inline.
type SCIMConfig struct {
	Token string `json:"token"`
}

// Validate fails closed: no token, no provisioning endpoints.
func (c SCIMConfig) Validate() error {
	if len(strings.TrimSpace(c.Token)) < 16 {
		return errors.New("scim token must be at least 16 characters (set via {env:} or {file:})")
	}
	return nil
}

const (
	scimUserSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimPatchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimErrorSchema = "urn:ietf:params:scim:api:messages:2.0:Error"
)

// SCIMUser is one provisioned user.
type SCIMUser struct {
	ID          string
	UserName    string
	ExternalID  string
	DisplayName string
	Active      bool
	seq         int
	created     time.Time
	modified    time.Time
}

// SCIMGroup is one provisioned group; Members holds user IDs.
type SCIMGroup struct {
	ID          string
	DisplayName string
	ExternalID  string
	Members     map[string]bool
	seq         int
	created     time.Time
	modified    time.Time
}

// SCIMStore is the in-memory provisioning state, safe for concurrent use.
type SCIMStore struct {
	mu     sync.Mutex
	users  map[string]*SCIMUser
	groups map[string]*SCIMGroup
	seq    int
	now    func() time.Time
}

// NewSCIMStore builds an empty store. now may be nil (time.Now).
func NewSCIMStore(now func() time.Time) *SCIMStore {
	if now == nil {
		now = time.Now
	}
	return &SCIMStore{users: map[string]*SCIMUser{}, groups: map[string]*SCIMGroup{}, now: now}
}

func (s *SCIMStore) nextID(prefix string) (string, error) {
	var buf [8]byte
	if _, err := randRead(buf[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf[:]), nil
}

// ProvisionedGroups returns the display names of groups the subject
// belongs to, and whether the subject is provisioned-and-active.
// Subjects match on userName or externalId. A provisioned but
// deactivated user reports active=false so login can fail closed;
// an unknown subject reports provisioned=false.
func (s *SCIMStore) ProvisionedGroups(subject string) (groups []string, provisioned, active bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var user *SCIMUser
	for _, u := range s.users {
		if strings.EqualFold(u.UserName, subject) || (u.ExternalID != "" && u.ExternalID == subject) {
			user = u
			break
		}
	}
	if user == nil {
		return nil, false, false
	}
	if !user.Active {
		return nil, true, false
	}
	for _, g := range s.groups {
		if g.Members[user.ID] {
			groups = append(groups, g.DisplayName)
		}
	}
	sort.Strings(groups)
	return groups, true, true
}

// --- HTTP handler -----------------------------------------------------------

type scimHandler struct {
	cfg   SCIMConfig
	store *SCIMStore
	audit AuditFunc
}

// SCIMHandler serves /scim/v2/Users and /scim/v2/Groups.
func SCIMHandler(cfg SCIMConfig, store *SCIMStore, audit AuditFunc) http.Handler {
	h := &scimHandler{cfg: cfg, store: store, audit: audit}
	mux := http.NewServeMux()
	mux.HandleFunc("/scim/v2/Users", h.users)
	mux.HandleFunc("/scim/v2/Users/", h.userByID)
	mux.HandleFunc("/scim/v2/Groups", h.groups)
	mux.HandleFunc("/scim/v2/Groups/", h.groupByID)
	mux.HandleFunc("/scim/v2/ServiceProviderConfig", h.serviceProviderConfig)
	return mux
}

func (h *scimHandler) authorized(w http.ResponseWriter, r *http.Request) bool {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(token), []byte(h.cfg.Token)) != 1 {
		scimError(w, http.StatusUnauthorized, "bearer token required")
		return false
	}
	return true
}

func scimWrite(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func scimError(w http.ResponseWriter, status int, detail string) {
	scimWrite(w, status, map[string]any{
		"schemas": []string{scimErrorSchema},
		"status":  strconv.Itoa(status),
		"detail":  detail,
	})
}

func decodeSCIM(w http.ResponseWriter, r *http.Request, out any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || json.Unmarshal(body, out) != nil {
		scimError(w, http.StatusBadRequest, "request body is not valid JSON")
		return false
	}
	return true
}

type scimUserBody struct {
	UserName    string `json:"userName"`
	ExternalID  string `json:"externalId"`
	DisplayName string `json:"displayName"`
	Active      *bool  `json:"active"`
}

func userResource(u *SCIMUser) map[string]any {
	return map[string]any{
		"schemas":     []string{scimUserSchema},
		"id":          u.ID,
		"userName":    u.UserName,
		"externalId":  u.ExternalID,
		"displayName": u.DisplayName,
		"active":      u.Active,
		"meta": map[string]any{
			"resourceType": "User",
			"created":      u.created.UTC().Format(time.RFC3339),
			"lastModified": u.modified.UTC().Format(time.RFC3339),
			"location":     "/scim/v2/Users/" + u.ID,
		},
	}
}

func (h *scimHandler) users(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(w, r) {
		return
	}
	switch r.Method {
	case http.MethodPost:
		var body scimUserBody
		if !decodeSCIM(w, r, &body) {
			return
		}
		if strings.TrimSpace(body.UserName) == "" {
			scimError(w, http.StatusBadRequest, "userName is required")
			return
		}
		h.store.mu.Lock()
		for _, u := range h.store.users {
			if strings.EqualFold(u.UserName, body.UserName) {
				h.store.mu.Unlock()
				scimError(w, http.StatusConflict, "userName already exists")
				return
			}
		}
		id, err := h.store.nextID("usr_")
		if err != nil {
			h.store.mu.Unlock()
			scimError(w, http.StatusInternalServerError, "id generation failed")
			return
		}
		h.store.seq++
		now := h.store.now()
		active := true
		if body.Active != nil {
			active = *body.Active
		}
		u := &SCIMUser{ID: id, UserName: body.UserName, ExternalID: body.ExternalID,
			DisplayName: body.DisplayName, Active: active, seq: h.store.seq, created: now, modified: now}
		h.store.users[id] = u
		h.store.mu.Unlock()
		h.audit.emit(AuditEvent{Kind: "scim.user.create", SubjectID: id, Result: "ok"})
		scimWrite(w, http.StatusCreated, userResource(u))
	case http.MethodGet:
		filterField, filterValue, err := parseSCIMFilter(r.URL.Query().Get("filter"))
		if err != nil {
			scimError(w, http.StatusBadRequest, err.Error())
			return
		}
		h.store.mu.Lock()
		var matched []*SCIMUser
		for _, u := range h.store.users {
			if filterField == "" || scimFieldMatches(filterField, filterValue, u.UserName, u.ExternalID, u.DisplayName) {
				matched = append(matched, u)
			}
		}
		h.store.mu.Unlock()
		sort.Slice(matched, func(i, j int) bool { return matched[i].seq < matched[j].seq })
		page, total := paginate(r, len(matched))
		resources := []any{}
		for _, u := range matched[page[0]:page[1]] {
			resources = append(resources, userResource(u))
		}
		scimWrite(w, http.StatusOK, listResponse(resources, total, r))
	default:
		scimError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// parseSCIMFilter supports `field eq "value"` for the fields providers
// use to reconcile (userName, externalId, displayName).
func parseSCIMFilter(filter string) (field, value string, err error) {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return "", "", nil
	}
	parts := strings.SplitN(filter, " eq ", 2)
	if len(parts) != 2 {
		return "", "", errors.New(`only 'field eq "value"' filters are supported`)
	}
	field = strings.TrimSpace(parts[0])
	switch field {
	case "userName", "externalId", "displayName":
	default:
		return "", "", fmt.Errorf("filter field %q is not supported", field)
	}
	value, err = strconv.Unquote(strings.TrimSpace(parts[1]))
	if err != nil {
		return "", "", errors.New("filter value must be a quoted string")
	}
	return field, value, nil
}

func scimFieldMatches(field, want, userName, externalID, displayName string) bool {
	switch field {
	case "userName":
		return strings.EqualFold(userName, want)
	case "externalId":
		return externalID == want
	default: // displayName
		return strings.EqualFold(displayName, want)
	}
}

// paginate returns [start,end) for startIndex/count query params.
func paginate(r *http.Request, total int) ([2]int, int) {
	start := 1
	if v, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && v > 1 {
		start = v
	}
	count := total
	if v, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil && v >= 0 {
		count = v
	}
	lo := start - 1
	if lo > total {
		lo = total
	}
	hi := lo + count
	if hi > total {
		hi = total
	}
	return [2]int{lo, hi}, total
}

func listResponse(resources []any, total int, r *http.Request) map[string]any {
	start := 1
	if v, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && v > 1 {
		start = v
	}
	return map[string]any{
		"schemas":      []string{scimListSchema},
		"totalResults": total,
		"startIndex":   start,
		"itemsPerPage": len(resources),
		"Resources":    resources,
	}
}

type scimPatchBody struct {
	Schemas    []string `json:"schemas"`
	Operations []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	} `json:"Operations"`
}

func (h *scimHandler) userByID(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Users/")
	h.store.mu.Lock()
	u, ok := h.store.users[id]
	h.store.mu.Unlock()
	if !ok || id == "" || strings.Contains(id, "/") {
		scimError(w, http.StatusNotFound, "user not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		scimWrite(w, http.StatusOK, userResource(u))
	case http.MethodPut:
		var body scimUserBody
		if !decodeSCIM(w, r, &body) {
			return
		}
		if strings.TrimSpace(body.UserName) == "" {
			scimError(w, http.StatusBadRequest, "userName is required")
			return
		}
		h.store.mu.Lock()
		for _, other := range h.store.users {
			if other.ID != id && strings.EqualFold(other.UserName, body.UserName) {
				h.store.mu.Unlock()
				scimError(w, http.StatusConflict, "userName already exists")
				return
			}
		}
		wasActive := u.Active
		u.UserName, u.ExternalID, u.DisplayName = body.UserName, body.ExternalID, body.DisplayName
		if body.Active != nil {
			u.Active = *body.Active
		}
		u.modified = h.store.now()
		h.store.mu.Unlock()
		kind := "scim.user.update"
		if wasActive && !u.Active {
			kind = "scim.user.deactivate"
		}
		h.audit.emit(AuditEvent{Kind: kind, SubjectID: id, Result: "ok"})
		scimWrite(w, http.StatusOK, userResource(u))
	case http.MethodPatch:
		var body scimPatchBody
		if !decodeSCIM(w, r, &body) {
			return
		}
		h.store.mu.Lock()
		wasActive := u.Active
		err := applyUserPatch(u, body)
		if err == nil {
			u.modified = h.store.now()
		}
		h.store.mu.Unlock()
		if err != nil {
			scimError(w, http.StatusBadRequest, err.Error())
			return
		}
		kind := "scim.user.update"
		if wasActive && !u.Active {
			kind = "scim.user.deactivate"
		}
		h.audit.emit(AuditEvent{Kind: kind, SubjectID: id, Result: "ok"})
		scimWrite(w, http.StatusOK, userResource(u))
	case http.MethodDelete:
		// Deactivate rather than erase: the record stays so a later
		// login fails closed and re-provisioning reconciles by ID.
		h.store.mu.Lock()
		u.Active = false
		u.modified = h.store.now()
		h.store.mu.Unlock()
		h.audit.emit(AuditEvent{Kind: "scim.user.deactivate", SubjectID: id, Result: "ok"})
		w.WriteHeader(http.StatusNoContent)
	default:
		scimError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func applyUserPatch(u *SCIMUser, body scimPatchBody) error {
	if len(body.Operations) == 0 {
		return errors.New("PatchOp requires Operations")
	}
	for _, op := range body.Operations {
		if !strings.EqualFold(op.Op, "replace") && !strings.EqualFold(op.Op, "add") {
			return fmt.Errorf("unsupported patch op %q", op.Op)
		}
		// Pathless replace carries an attribute object.
		if op.Path == "" {
			var attrs scimUserBody
			if json.Unmarshal(op.Value, &attrs) != nil {
				return errors.New("patch value is not an attribute object")
			}
			if attrs.UserName != "" {
				u.UserName = attrs.UserName
			}
			if attrs.ExternalID != "" {
				u.ExternalID = attrs.ExternalID
			}
			if attrs.DisplayName != "" {
				u.DisplayName = attrs.DisplayName
			}
			if attrs.Active != nil {
				u.Active = *attrs.Active
			}
			continue
		}
		switch strings.ToLower(op.Path) {
		case "active":
			var active bool
			if json.Unmarshal(op.Value, &active) != nil {
				// Some providers send "false" as a string.
				var s string
				if json.Unmarshal(op.Value, &s) != nil || (s != "true" && s != "false") {
					return errors.New("active must be a boolean")
				}
				active = s == "true"
			}
			u.Active = active
		case "username":
			var v string
			if json.Unmarshal(op.Value, &v) != nil || strings.TrimSpace(v) == "" {
				return errors.New("userName must be a non-empty string")
			}
			u.UserName = v
		case "externalid":
			var v string
			if json.Unmarshal(op.Value, &v) != nil {
				return errors.New("externalId must be a string")
			}
			u.ExternalID = v
		case "displayname":
			var v string
			if json.Unmarshal(op.Value, &v) != nil {
				return errors.New("displayName must be a string")
			}
			u.DisplayName = v
		default:
			return fmt.Errorf("patch path %q is not supported", op.Path)
		}
	}
	return nil
}

type scimGroupBody struct {
	DisplayName string `json:"displayName"`
	ExternalID  string `json:"externalId"`
	Members     []struct {
		Value string `json:"value"`
	} `json:"members"`
}

func (h *scimHandler) groupResource(g *SCIMGroup) map[string]any {
	h.store.mu.Lock()
	members := []any{}
	for userID := range g.Members {
		members = append(members, map[string]any{"value": userID, "$ref": "/scim/v2/Users/" + userID})
	}
	h.store.mu.Unlock()
	sort.Slice(members, func(i, j int) bool {
		return members[i].(map[string]any)["value"].(string) < members[j].(map[string]any)["value"].(string)
	})
	return map[string]any{
		"schemas":     []string{scimGroupSchema},
		"id":          g.ID,
		"displayName": g.DisplayName,
		"externalId":  g.ExternalID,
		"members":     members,
		"meta": map[string]any{
			"resourceType": "Group",
			"created":      g.created.UTC().Format(time.RFC3339),
			"lastModified": g.modified.UTC().Format(time.RFC3339),
			"location":     "/scim/v2/Groups/" + g.ID,
		},
	}
}

// memberSet validates member user IDs exist (fail closed on typos that
// would silently grant nothing or, worse, the wrong subject).
func (h *scimHandler) memberSet(body scimGroupBody) (map[string]bool, error) {
	members := map[string]bool{}
	for _, m := range body.Members {
		if _, ok := h.store.users[m.Value]; !ok {
			return nil, fmt.Errorf("member %q is not a provisioned user", m.Value)
		}
		members[m.Value] = true
	}
	return members, nil
}

func (h *scimHandler) groups(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(w, r) {
		return
	}
	switch r.Method {
	case http.MethodPost:
		var body scimGroupBody
		if !decodeSCIM(w, r, &body) {
			return
		}
		if strings.TrimSpace(body.DisplayName) == "" {
			scimError(w, http.StatusBadRequest, "displayName is required")
			return
		}
		h.store.mu.Lock()
		for _, g := range h.store.groups {
			if strings.EqualFold(g.DisplayName, body.DisplayName) {
				h.store.mu.Unlock()
				scimError(w, http.StatusConflict, "displayName already exists")
				return
			}
		}
		members, err := h.memberSet(body)
		if err != nil {
			h.store.mu.Unlock()
			scimError(w, http.StatusBadRequest, err.Error())
			return
		}
		id, err := h.store.nextID("grp_")
		if err != nil {
			h.store.mu.Unlock()
			scimError(w, http.StatusInternalServerError, "id generation failed")
			return
		}
		h.store.seq++
		now := h.store.now()
		g := &SCIMGroup{ID: id, DisplayName: body.DisplayName, ExternalID: body.ExternalID,
			Members: members, seq: h.store.seq, created: now, modified: now}
		h.store.groups[id] = g
		h.store.mu.Unlock()
		h.audit.emit(AuditEvent{Kind: "scim.group.create", GroupID: id, Result: "ok"})
		scimWrite(w, http.StatusCreated, h.groupResource(g))
	case http.MethodGet:
		filterField, filterValue, err := parseSCIMFilter(r.URL.Query().Get("filter"))
		if err != nil {
			scimError(w, http.StatusBadRequest, err.Error())
			return
		}
		if filterField == "userName" {
			scimError(w, http.StatusBadRequest, `filter field "userName" is not supported for Groups`)
			return
		}
		h.store.mu.Lock()
		var matched []*SCIMGroup
		for _, g := range h.store.groups {
			if filterField == "" || scimFieldMatches(filterField, filterValue, "", g.ExternalID, g.DisplayName) {
				matched = append(matched, g)
			}
		}
		h.store.mu.Unlock()
		sort.Slice(matched, func(i, j int) bool { return matched[i].seq < matched[j].seq })
		page, total := paginate(r, len(matched))
		resources := []any{}
		for _, g := range matched[page[0]:page[1]] {
			resources = append(resources, h.groupResource(g))
		}
		scimWrite(w, http.StatusOK, listResponse(resources, total, r))
	default:
		scimError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *scimHandler) groupByID(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Groups/")
	h.store.mu.Lock()
	g, ok := h.store.groups[id]
	h.store.mu.Unlock()
	if !ok || id == "" || strings.Contains(id, "/") {
		scimError(w, http.StatusNotFound, "group not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		scimWrite(w, http.StatusOK, h.groupResource(g))
	case http.MethodPut:
		var body scimGroupBody
		if !decodeSCIM(w, r, &body) {
			return
		}
		if strings.TrimSpace(body.DisplayName) == "" {
			scimError(w, http.StatusBadRequest, "displayName is required")
			return
		}
		h.store.mu.Lock()
		for _, other := range h.store.groups {
			if other.ID != id && strings.EqualFold(other.DisplayName, body.DisplayName) {
				h.store.mu.Unlock()
				scimError(w, http.StatusConflict, "displayName already exists")
				return
			}
		}
		members, err := h.memberSet(body)
		if err != nil {
			h.store.mu.Unlock()
			scimError(w, http.StatusBadRequest, err.Error())
			return
		}
		g.DisplayName, g.ExternalID, g.Members = body.DisplayName, body.ExternalID, members
		g.modified = h.store.now()
		h.store.mu.Unlock()
		h.audit.emit(AuditEvent{Kind: "scim.group.update", GroupID: id, Result: "ok"})
		scimWrite(w, http.StatusOK, h.groupResource(g))
	case http.MethodPatch:
		var body scimPatchBody
		if !decodeSCIM(w, r, &body) {
			return
		}
		h.store.mu.Lock()
		err := h.applyGroupPatch(g, body)
		if err == nil {
			g.modified = h.store.now()
		}
		h.store.mu.Unlock()
		if err != nil {
			scimError(w, http.StatusBadRequest, err.Error())
			return
		}
		h.audit.emit(AuditEvent{Kind: "scim.group.update", GroupID: id, Result: "ok"})
		scimWrite(w, http.StatusOK, h.groupResource(g))
	case http.MethodDelete:
		h.store.mu.Lock()
		delete(h.store.groups, id)
		h.store.mu.Unlock()
		h.audit.emit(AuditEvent{Kind: "scim.group.delete", GroupID: id, Result: "ok"})
		w.WriteHeader(http.StatusNoContent)
	default:
		scimError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *scimHandler) applyGroupPatch(g *SCIMGroup, body scimPatchBody) error {
	if len(body.Operations) == 0 {
		return errors.New("PatchOp requires Operations")
	}
	for _, op := range body.Operations {
		switch {
		case strings.EqualFold(op.Path, "members"):
			var members []struct {
				Value string `json:"value"`
			}
			if json.Unmarshal(op.Value, &members) != nil {
				return errors.New("members must be an array of {value}")
			}
			switch strings.ToLower(op.Op) {
			case "add":
				for _, m := range members {
					if _, ok := h.store.users[m.Value]; !ok {
						return fmt.Errorf("member %q is not a provisioned user", m.Value)
					}
					g.Members[m.Value] = true
				}
			case "remove":
				for _, m := range members {
					delete(g.Members, m.Value)
				}
			case "replace":
				replacement := map[string]bool{}
				for _, m := range members {
					if _, ok := h.store.users[m.Value]; !ok {
						return fmt.Errorf("member %q is not a provisioned user", m.Value)
					}
					replacement[m.Value] = true
				}
				g.Members = replacement
			default:
				return fmt.Errorf("unsupported patch op %q", op.Op)
			}
		case strings.HasPrefix(strings.ToLower(op.Path), `members[value eq "`):
			// members[value eq "<userId>"] with op remove.
			rest := op.Path[len(`members[value eq "`):]
			userID, found := strings.CutSuffix(rest, `"]`)
			if !found || !strings.EqualFold(op.Op, "remove") {
				return fmt.Errorf("unsupported patch path %q", op.Path)
			}
			delete(g.Members, userID)
		case strings.EqualFold(op.Path, "displayName") && (strings.EqualFold(op.Op, "replace") || strings.EqualFold(op.Op, "add")):
			var v string
			if json.Unmarshal(op.Value, &v) != nil || strings.TrimSpace(v) == "" {
				return errors.New("displayName must be a non-empty string")
			}
			g.DisplayName = v
		case strings.EqualFold(op.Path, "externalId") && (strings.EqualFold(op.Op, "replace") || strings.EqualFold(op.Op, "add")):
			var v string
			if json.Unmarshal(op.Value, &v) != nil {
				return errors.New("externalId must be a string")
			}
			g.ExternalID = v
		case op.Path == "" && (strings.EqualFold(op.Op, "replace") || strings.EqualFold(op.Op, "add")):
			var attrs scimGroupBody
			if json.Unmarshal(op.Value, &attrs) != nil {
				return errors.New("patch value is not an attribute object")
			}
			if attrs.DisplayName != "" {
				g.DisplayName = attrs.DisplayName
			}
			if attrs.ExternalID != "" {
				g.ExternalID = attrs.ExternalID
			}
			if attrs.Members != nil {
				members, err := h.memberSet(attrs)
				if err != nil {
					return err
				}
				g.Members = members
			}
		default:
			return fmt.Errorf("unsupported patch op %q path %q", op.Op, op.Path)
		}
	}
	return nil
}

func (h *scimHandler) serviceProviderConfig(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		scimError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	scimWrite(w, http.StatusOK, map[string]any{
		"schemas":        []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":          map[string]any{"supported": true},
		"bulk":           map[string]any{"supported": false},
		"filter":         map[string]any{"supported": true, "maxResults": 200},
		"changePassword": map[string]any{"supported": false},
		"sort":           map[string]any{"supported": false},
		"etag":           map[string]any{"supported": false},
		"authenticationSchemes": []any{map[string]any{
			"type": "oauthbearertoken", "name": "Bearer token",
			"description": "Static provisioning token from an env/file secret reference",
		}},
	})
}
