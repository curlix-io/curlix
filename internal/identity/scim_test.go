package identity

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const scimToken = "test-provisioning-token-123"

func scimReq(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+scimToken)
	req.Header.Set("Content-Type", "application/scim+json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	out := map[string]any{}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: bad JSON %q", method, path, rec.Body.String())
		}
	}
	return rec.Code, out
}

func TestSCIMUserLifecycle(t *testing.T) {
	var events []AuditEvent
	store := NewSCIMStore(nil)
	h := SCIMHandler(SCIMConfig{Token: scimToken}, store, func(e AuditEvent) { events = append(events, e) })

	// Unauthenticated and wrong-token requests are refused.
	for _, auth := range []string{"", "Bearer wrong-token-value-123"} {
		req := httptest.NewRequest(http.MethodGet, "/scim/v2/Users", nil)
		req.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth %q: code %d", auth, rec.Code)
		}
	}
	if err := (SCIMConfig{Token: "short"}).Validate(); err == nil {
		t.Fatal("expected short-token rejection")
	}
	if err := (SCIMConfig{Token: scimToken}).Validate(); err != nil {
		t.Fatal(err)
	}

	code, created := scimReq(t, h, http.MethodPost, "/scim/v2/Users",
		`{"userName":"user-123","externalId":"ext-1","displayName":"Person One","active":true}`)
	if code != http.StatusCreated || created["id"] == "" || created["active"] != true {
		t.Fatalf("create = %d %+v", code, created)
	}
	id := created["id"].(string)
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Users", `{"userName":"USER-123"}`); code != http.StatusConflict {
		t.Fatalf("duplicate code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Users", `{"displayName":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("missing userName code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Users", `{bad json`); code != http.StatusBadRequest {
		t.Fatalf("bad json code = %d", code)
	}
	if code, got := scimReq(t, h, http.MethodGet, "/scim/v2/Users/"+id, ""); code != 200 || got["userName"] != "user-123" {
		t.Fatalf("get = %d %+v", code, got)
	}
	if code, _ := scimReq(t, h, http.MethodGet, "/scim/v2/Users/nope", ""); code != http.StatusNotFound {
		t.Fatalf("missing code = %d", code)
	}
	// List + filters + pagination.
	scimReq(t, h, http.MethodPost, "/scim/v2/Users", `{"userName":"user-456","displayName":"Person Two","active":false}`)
	code, list := scimReq(t, h, http.MethodGet, "/scim/v2/Users", "")
	if code != 200 || list["totalResults"] != float64(2) {
		t.Fatalf("list = %d %+v", code, list)
	}
	_, list = scimReq(t, h, http.MethodGet, `/scim/v2/Users?filter=userName%20eq%20%22user-123%22`, "")
	if list["totalResults"] != float64(1) {
		t.Fatalf("filtered list = %+v", list)
	}
	_, list = scimReq(t, h, http.MethodGet, `/scim/v2/Users?filter=externalId%20eq%20%22ext-1%22&startIndex=2&count=1`, "")
	if list["totalResults"] != float64(1) || list["itemsPerPage"] != float64(0) {
		t.Fatalf("paged list = %+v", list)
	}
	for _, badFilter := range []string{"userName%20co%20%22x%22", "emails%20eq%20%22x%22", "userName%20eq%20x"} {
		if code, _ := scimReq(t, h, http.MethodGet, "/scim/v2/Users?filter="+badFilter, ""); code != http.StatusBadRequest {
			t.Fatalf("filter %s code = %d", badFilter, code)
		}
	}
	// PUT update, then PATCH deactivate (string form some providers send).
	code, updated := scimReq(t, h, http.MethodPut, "/scim/v2/Users/"+id,
		`{"userName":"user-123","externalId":"ext-1","displayName":"Renamed","active":true}`)
	if code != 200 || updated["displayName"] != "Renamed" {
		t.Fatalf("put = %d %+v", code, updated)
	}
	if code, _ := scimReq(t, h, http.MethodPut, "/scim/v2/Users/"+id, `{"userName":"user-456"}`); code != http.StatusConflict {
		t.Fatalf("put conflict code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodPut, "/scim/v2/Users/"+id, `{}`); code != http.StatusBadRequest {
		t.Fatalf("put empty code = %d", code)
	}
	code, patched := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+id,
		`{"schemas":["`+scimPatchSchema+`"],"Operations":[{"op":"replace","path":"active","value":"false"}]}`)
	if code != 200 || patched["active"] != false {
		t.Fatalf("patch deactivate = %d %+v", code, patched)
	}
	if _, provisioned, active := store.ProvisionedGroups("user-123"); !provisioned || active {
		t.Fatal("deactivated user must report provisioned/inactive")
	}
	// Pathless patch reactivates and renames fields.
	code, patched = scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+id,
		`{"Operations":[{"op":"replace","value":{"active":true,"displayName":"Back","externalId":"ext-9","userName":"user-123"}}]}`)
	if code != 200 || patched["active"] != true || patched["externalId"] != "ext-9" {
		t.Fatalf("pathless patch = %d %+v", code, patched)
	}
	for _, badPatch := range []string{
		`{"Operations":[]}`,
		`{"Operations":[{"op":"remove","path":"active","value":false}]}`,
		`{"Operations":[{"op":"replace","path":"active","value":"yes"}]}`,
		`{"Operations":[{"op":"replace","path":"userName","value":""}]}`,
		`{"Operations":[{"op":"replace","path":"externalId","value":3}]}`,
		`{"Operations":[{"op":"replace","path":"displayName","value":3}]}`,
		`{"Operations":[{"op":"replace","path":"emails","value":"x"}]}`,
		`{"Operations":[{"op":"replace","value":"nope"}]}`,
	} {
		if code, _ := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+id, badPatch); code != http.StatusBadRequest {
			t.Fatalf("patch %s code = %d", badPatch, code)
		}
	}
	// Field patches for the remaining attributes.
	for _, patch := range []string{
		`{"Operations":[{"op":"add","path":"userName","value":"user-123"}]}`,
		`{"Operations":[{"op":"replace","path":"externalId","value":"ext-1"}]}`,
		`{"Operations":[{"op":"replace","path":"displayName","value":"Person One"}]}`,
		`{"Operations":[{"op":"replace","path":"active","value":true}]}`,
	} {
		if code, _ := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+id, patch); code != 200 {
			t.Fatalf("patch %s code = %d", patch, code)
		}
	}
	// DELETE deactivates (record retained).
	if code, _ := scimReq(t, h, http.MethodDelete, "/scim/v2/Users/"+id, ""); code != http.StatusNoContent {
		t.Fatalf("delete code = %d", code)
	}
	if _, got := scimReq(t, h, http.MethodGet, "/scim/v2/Users/"+id, ""); got["active"] != false {
		t.Fatalf("after delete = %+v", got)
	}
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Users/"+id, `{}`); code != http.StatusMethodNotAllowed {
		t.Fatalf("method code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodDelete, "/scim/v2/Users", ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("collection method code = %d", code)
	}
	// Audit carries IDs only.
	for _, e := range events {
		if strings.Contains(e.SubjectID+e.GroupID, "Person") || strings.Contains(e.SubjectID, "@") {
			t.Fatalf("audit event leaks PII: %+v", e)
		}
	}
	kinds := map[string]bool{}
	for _, e := range events {
		kinds[e.Kind] = true
	}
	for _, want := range []string{"scim.user.create", "scim.user.update", "scim.user.deactivate"} {
		if !kinds[want] {
			t.Fatalf("missing audit kind %s in %v", want, events)
		}
	}
}

func TestSCIMGroupLifecycle(t *testing.T) {
	store := NewSCIMStore(func() time.Time { return samlNow })
	h := SCIMHandler(SCIMConfig{Token: scimToken}, store, nil)
	_, u1 := scimReq(t, h, http.MethodPost, "/scim/v2/Users", `{"userName":"user-123","active":true}`)
	_, u2 := scimReq(t, h, http.MethodPost, "/scim/v2/Users", `{"userName":"user-456","active":true}`)
	id1, id2 := u1["id"].(string), u2["id"].(string)

	code, group := scimReq(t, h, http.MethodPost, "/scim/v2/Groups",
		`{"displayName":"admins","externalId":"g-1","members":[{"value":"`+id1+`"}]}`)
	if code != http.StatusCreated {
		t.Fatalf("create group = %d %+v", code, group)
	}
	gid := group["id"].(string)
	if groups, provisioned, active := store.ProvisionedGroups("user-123"); !provisioned || !active || len(groups) != 1 || groups[0] != "admins" {
		t.Fatalf("provisioned groups = %v %v %v", groups, provisioned, active)
	}
	if _, provisioned, _ := store.ProvisionedGroups("nobody"); provisioned {
		t.Fatal("unknown subject must not be provisioned")
	}
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", `{"displayName":"ADMINS"}`); code != http.StatusConflict {
		t.Fatalf("duplicate group code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", `{}`); code != http.StatusBadRequest {
		t.Fatalf("empty group code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", `{"displayName":"x","members":[{"value":"usr_nope"}]}`); code != http.StatusBadRequest {
		t.Fatalf("bad member code = %d", code)
	}
	_, list := scimReq(t, h, http.MethodGet, `/scim/v2/Groups?filter=displayName%20eq%20%22admins%22`, "")
	if list["totalResults"] != float64(1) {
		t.Fatalf("group list = %+v", list)
	}
	if code, _ := scimReq(t, h, http.MethodGet, `/scim/v2/Groups?filter=userName%20eq%20%22x%22`, ""); code != http.StatusBadRequest {
		t.Fatalf("group userName filter code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodGet, `/scim/v2/Groups?filter=bad`, ""); code != http.StatusBadRequest {
		t.Fatalf("group bad filter code = %d", code)
	}
	if code, got := scimReq(t, h, http.MethodGet, "/scim/v2/Groups/"+gid, ""); code != 200 || got["displayName"] != "admins" {
		t.Fatalf("get group = %d %+v", code, got)
	}
	if code, _ := scimReq(t, h, http.MethodGet, "/scim/v2/Groups/nope", ""); code != http.StatusNotFound {
		t.Fatalf("missing group code = %d", code)
	}
	// PATCH members add/remove/replace + filtered remove + rename.
	patches := []string{
		`{"Operations":[{"op":"add","path":"members","value":[{"value":"` + id2 + `"}]}]}`,
		`{"Operations":[{"op":"remove","path":"members","value":[{"value":"` + id2 + `"}]}]}`,
		`{"Operations":[{"op":"add","path":"members","value":[{"value":"` + id2 + `"}]}]}`,
		`{"Operations":[{"op":"remove","path":"members[value eq \"` + id2 + `\"]"}]}`,
		`{"Operations":[{"op":"replace","path":"members","value":[{"value":"` + id1 + `"},{"value":"` + id2 + `"}]}]}`,
		`{"Operations":[{"op":"replace","path":"displayName","value":"admins"}]}`,
		`{"Operations":[{"op":"replace","path":"externalId","value":"g-2"}]}`,
		`{"Operations":[{"op":"replace","value":{"displayName":"admins","externalId":"g-3","members":[{"value":"` + id1 + `"}]}}]}`,
	}
	for _, patch := range patches {
		if code, body := scimReq(t, h, http.MethodPatch, "/scim/v2/Groups/"+gid, patch); code != 200 {
			t.Fatalf("patch %s = %d %+v", patch, code, body)
		}
	}
	for _, badPatch := range []string{
		`{"Operations":[]}`,
		`{"Operations":[{"op":"add","path":"members","value":"nope"}]}`,
		`{"Operations":[{"op":"add","path":"members","value":[{"value":"usr_nope"}]}]}`,
		`{"Operations":[{"op":"replace","path":"members","value":[{"value":"usr_nope"}]}]}`,
		`{"Operations":[{"op":"frobnicate","path":"members","value":[]}]}`,
		`{"Operations":[{"op":"add","path":"members[value eq \"` + id1 + `\"]"}]}`,
		`{"Operations":[{"op":"replace","path":"displayName","value":""}]}`,
		`{"Operations":[{"op":"replace","path":"externalId","value":3}]}`,
		`{"Operations":[{"op":"replace","value":"nope"}]}`,
		`{"Operations":[{"op":"replace","value":{"members":[{"value":"usr_nope"}]}}]}`,
		`{"Operations":[{"op":"remove","path":"displayName"}]}`,
	} {
		if code, _ := scimReq(t, h, http.MethodPatch, "/scim/v2/Groups/"+gid, badPatch); code != http.StatusBadRequest {
			t.Fatalf("bad patch %s code = %d", badPatch, code)
		}
	}
	// PUT replace + conflicts.
	code, replaced := scimReq(t, h, http.MethodPut, "/scim/v2/Groups/"+gid,
		`{"displayName":"operators","members":[{"value":"`+id2+`"}]}`)
	if code != 200 || replaced["displayName"] != "operators" {
		t.Fatalf("put group = %d %+v", code, replaced)
	}
	scimReq(t, h, http.MethodPost, "/scim/v2/Groups", `{"displayName":"admins"}`)
	if code, _ := scimReq(t, h, http.MethodPut, "/scim/v2/Groups/"+gid, `{"displayName":"admins"}`); code != http.StatusConflict {
		t.Fatalf("put conflict code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodPut, "/scim/v2/Groups/"+gid, `{}`); code != http.StatusBadRequest {
		t.Fatalf("put empty code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodPut, "/scim/v2/Groups/"+gid, `{"displayName":"x","members":[{"value":"usr_nope"}]}`); code != http.StatusBadRequest {
		t.Fatalf("put bad member code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodDelete, "/scim/v2/Groups/"+gid, ""); code != http.StatusNoContent {
		t.Fatalf("delete group code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodGet, "/scim/v2/Groups/"+gid, ""); code != http.StatusNotFound {
		t.Fatalf("deleted group code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Groups/"+gid, `{}`); code != http.StatusNotFound {
		t.Fatalf("method on missing group code = %d", code)
	}
	_, admins := scimReq(t, h, http.MethodGet, `/scim/v2/Groups?filter=displayName%20eq%20%22admins%22`, "")
	adminsID := admins["Resources"].([]any)[0].(map[string]any)["id"].(string)
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Groups/"+adminsID, `{}`); code != http.StatusMethodNotAllowed {
		t.Fatalf("group method code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodDelete, "/scim/v2/Groups", ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("groups method code = %d", code)
	}
	// ServiceProviderConfig.
	code, spc := scimReq(t, h, http.MethodGet, "/scim/v2/ServiceProviderConfig", "")
	if code != 200 || spc["patch"].(map[string]any)["supported"] != true {
		t.Fatalf("spc = %d %+v", code, spc)
	}
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/ServiceProviderConfig", `{}`); code != http.StatusMethodNotAllowed {
		t.Fatalf("spc method code = %d", code)
	}
}

func TestSCIMIDGenerationFailure(t *testing.T) {
	old := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	defer func() { randRead = old }()
	h := SCIMHandler(SCIMConfig{Token: scimToken}, NewSCIMStore(nil), nil)
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Users", `{"userName":"u"}`); code != http.StatusInternalServerError {
		t.Fatalf("user id failure code = %d", code)
	}
	if code, _ := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", `{"displayName":"g"}`); code != http.StatusInternalServerError {
		t.Fatalf("group id failure code = %d", code)
	}
}
