package mask

import (
	"context"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

type policyTestDetector struct {
	seen []string
}

func (d *policyTestDetector) MaskRow(_ context.Context, cols []Column, row [][]byte) ([][]byte, error) {
	for i := range row {
		if i >= len(cols) || row[i] == nil || !cols[i].Text || !cols[i].FreeText {
			continue
		}
		d.seen = append(d.seen, string(row[i]))
		if strings.Contains(string(row[i]), "@") {
			row[i] = []byte("[detected]")
		}
	}
	return row, nil
}

func putPolicyLabel(t *testing.T, profile string, source label.Source) *label.MemStore {
	t.Helper()
	store := label.NewMemStore()
	if err := store.Put(context.Background(), label.Label{
		ObjectID: "org:postgres:users", FieldPath: "email", MatchMode: label.MatchPath,
		Category: "email_fields", Profile: profile, Source: source,
	}); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestPolicyResolverConfirmedProfilesPrecedeDetector(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		want    string
	}{
		{name: "do_not_mask preserves original", profile: "do_not_mask", want: "jane@example.com"},
		{name: "full_redact", profile: "full_redact", want: "[redacted]"},
		{name: "partial_mask", profile: "partial_mask", want: "************.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := putPolicyLabel(t, tc.profile, label.SourceManual)
			detector := &policyTestDetector{}
			chain := NewChain(NewPolicyResolver(nil, NewPathOverlay(store)), detector)
			cols := []Column{{Name: "email", Path: "email", ObjectID: "org:postgres:users", Text: true, FreeText: true}}
			row, err := chain.MaskRow(context.Background(), cols, [][]byte{[]byte("jane@example.com")})
			if err != nil {
				t.Fatal(err)
			}
			if got := string(row[0]); got != tc.want {
				t.Fatalf("result = %q, want %q", got, tc.want)
			}
			if len(detector.seen) != 0 {
				t.Fatalf("confirmed field decision must bypass content detector; detector saw %q", detector.seen)
			}
			if !cols[0].FreeText {
				t.Fatal("Chain must not mutate the caller's column metadata")
			}
		})
	}
}

func TestPolicyResolverProposedLabelRemainsInert(t *testing.T) {
	store := putPolicyLabel(t, "full_redact", label.SourceProposed)
	detector := &policyTestDetector{}
	chain := NewChain(NewPolicyResolver(nil, NewPathOverlay(store)), detector)
	cols := []Column{{Name: "email", Path: "email", ObjectID: "org:postgres:users", Text: true, FreeText: true}}
	row, err := chain.MaskRow(context.Background(), cols, [][]byte{[]byte("jane@example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(row[0]); got != "[detected]" {
		t.Fatalf("proposed labels must not enforce; detector result = %q", got)
	}
	if len(detector.seen) != 1 || detector.seen[0] != "jane@example.com" {
		t.Fatalf("expected detector to receive original value, saw %v", detector.seen)
	}
}

func TestPolicyResolverUnlabelledFieldsKeepDetectorBehavior(t *testing.T) {
	store := label.NewMemStore()
	detector := &policyTestDetector{}
	chain := NewChain(NewPolicyResolver(nil, NewPathOverlay(store)), detector)
	cols := []Column{{Name: "email", Path: "email", ObjectID: "org:postgres:users", Text: true, FreeText: true}}
	row, err := chain.MaskRow(context.Background(), cols, [][]byte{[]byte("jane@example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(row[0]); got != "[detected]" {
		t.Fatalf("unlabelled field should retain detector behavior, got %q", got)
	}
	if len(detector.seen) != 1 {
		t.Fatalf("expected one detector input, got %v", detector.seen)
	}
}

func TestPolicyResolverMandatoryOrganizationRuleBeatsDoNotMaskAndRoleOverride(t *testing.T) {
	store := putPolicyLabel(t, "do_not_mask", label.SourceManual)
	mandatory := NewOverlay(map[string]string{"email": "[mandatory]"})
	roles := NewRoleOverlay(nil)
	roles.ReplaceRoleOverlays(map[string]map[string]string{"role-1": {"email": "[role]"}})
	detector := &policyTestDetector{}
	ctx := WithResourceRoleID(context.Background(), "role-1")
	chain := NewChain(NewPolicyResolver(mandatory, NewPathOverlay(store)), detector, roles)
	cols := []Column{{Name: "email", Path: "email", ObjectID: "org:postgres:users", Text: true, FreeText: true}}
	row, err := chain.MaskRow(ctx, cols, [][]byte{[]byte("jane@example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(row[0]); got != "[mandatory]" {
		t.Fatalf("mandatory organization policy must win, got %q", got)
	}
	if len(detector.seen) != 0 {
		t.Fatalf("mandatory field must not reach detector, saw %v", detector.seen)
	}
}

func TestPolicyResolverConfirmedDoNotMaskBeatsRoleOverride(t *testing.T) {
	store := putPolicyLabel(t, "do_not_mask", label.SourceManual)
	roles := NewRoleOverlay(nil)
	roles.ReplaceRoleOverlays(map[string]map[string]string{"role-1": {"email": "[role]"}})
	detector := &policyTestDetector{}
	ctx := WithResourceRoleID(context.Background(), "role-1")
	chain := NewChain(NewPolicyResolver(nil, NewPathOverlay(store)), detector, roles)
	cols := []Column{{Name: "email", Path: "email", ObjectID: "org:postgres:users", Text: true, FreeText: true}}
	row, err := chain.MaskRow(ctx, cols, [][]byte{[]byte("jane@example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(row[0]); got != "jane@example.com" {
		t.Fatalf("confirmed do_not_mask must preserve bytes ahead of role overlay, got %q", got)
	}
	if len(detector.seen) != 0 {
		t.Fatalf("confirmed do_not_mask must bypass detector, saw %v", detector.seen)
	}
}

func TestPolicyResolverRoleOverrideStillAppliesWithoutConfirmedFieldDecision(t *testing.T) {
	roles := NewRoleOverlay(nil)
	roles.ReplaceRoleOverlays(map[string]map[string]string{"role-1": {"email": "[role]"}})
	detector := &policyTestDetector{}
	ctx := WithResourceRoleID(context.Background(), "role-1")
	chain := NewChain(NewPolicyResolver(nil, NewPathOverlay(label.NewMemStore())), detector, roles)
	cols := []Column{{Name: "email", Path: "email", ObjectID: "org:postgres:users", Text: true, FreeText: true}}
	row, err := chain.MaskRow(ctx, cols, [][]byte{[]byte("jane@example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(row[0]); got != "[role]" {
		t.Fatalf("existing role override behavior should remain, got %q", got)
	}
	if len(detector.seen) != 1 {
		t.Fatalf("unlabelled field should still be detected before role overlay, saw %v", detector.seen)
	}
}

func TestPolicyResolverTypedFieldsUseTypeValidReplacementOrPreserve(t *testing.T) {
	for _, tc := range []struct {
		name, profile, want string
	}{
		{name: "typed do_not_mask", profile: "do_not_mask", want: "1990-05-14"},
		{name: "typed full_redact", profile: "full_redact", want: "0001-01-01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := label.NewMemStore()
			if err := store.Put(context.Background(), label.Label{
				ObjectID: "org:postgres:users", FieldPath: "date_of_birth", MatchMode: label.MatchPath,
				Category: "date_fields", Profile: tc.profile, Source: label.SourceManual,
			}); err != nil {
				t.Fatal(err)
			}
			detector := &policyTestDetector{}
			chain := NewChain(NewPolicyResolver(nil, NewPathOverlay(store)), detector)
			cols := []Column{{Name: "date_of_birth", Path: "date_of_birth", ObjectID: "org:postgres:users", Text: true, FreeText: false, TypeKind: TypeKindDate}}
			row, err := chain.MaskRow(context.Background(), cols, [][]byte{[]byte("1990-05-14")})
			if err != nil {
				t.Fatal(err)
			}
			if got := string(row[0]); got != tc.want {
				t.Fatalf("typed result = %q, want %q", got, tc.want)
			}
			if len(detector.seen) != 0 {
				t.Fatalf("typed value must not be sent to content detector, saw %v", detector.seen)
			}
		})
	}
}

func TestPolicyResolverMandatoryTypedFieldUsesTypeValidPlaceholder(t *testing.T) {
	mandatory := NewOverlay(map[string]string{"date_of_birth": "[redacted]"})
	policy := NewPolicyResolver(mandatory, nil)
	chain := NewChain(policy)
	cols := []Column{{Name: "date_of_birth", Text: true, FreeText: false, TypeKind: TypeKindDate}}
	row, err := chain.MaskRow(context.Background(), cols, [][]byte{[]byte("1990-05-14")})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(row[0]); got != "0001-01-01" {
		t.Fatalf("mandatory typed field must use a valid date placeholder, got %q", got)
	}
}

func TestPolicyResolverMandatoryUnknownTypedShapeBlocksFieldExceptionAndRole(t *testing.T) {
	store := putPolicyLabel(t, "do_not_mask", label.SourceManual)
	mandatory := NewOverlay(map[string]string{"email": "[mandatory]"})
	roles := NewRoleOverlay(nil)
	roles.ReplaceRoleOverlays(map[string]map[string]string{"role-1": {"email": "[role]"}})
	detector := &policyTestDetector{}
	ctx := WithResourceRoleID(context.Background(), "role-1")
	chain := NewChain(NewPolicyResolver(mandatory, NewPathOverlay(store)), detector, roles)
	cols := []Column{{Name: "email", Path: "email", ObjectID: "org:postgres:users", Text: true, FreeText: false, TypeKind: TypeKind(999)}}
	original := "raw-typed-value"
	row, err := chain.MaskRow(ctx, cols, [][]byte{[]byte(original)})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(row[0]); got != original {
		t.Fatalf("unknown typed shape must remain byte-for-byte intact, got %q", got)
	}
	if len(detector.seen) != 0 {
		t.Fatalf("typed value must not reach content detector, saw %v", detector.seen)
	}
}
