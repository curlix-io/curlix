package listeneropts

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

func poolCfg(strategy string) PoolConfig {
	return PoolConfig{Strategy: strategy, Cooldown: "30s", Credentials: []PoolCredential{
		{Name: "a", Token: "token-a"}, {Name: "b", Token: "token-b"}, {Name: "c", Username: "u", Password: "p"},
	}}
}

func TestPoolRoundRobinHealthSkip(t *testing.T) {
	now := time.Now()
	pool, err := NewPool(poolCfg(""), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for i := 0; i < 4; i++ {
		cred, err := pool.Next()
		if err != nil {
			t.Fatal(err)
		}
		order = append(order, cred.Name)
	}
	if fmt.Sprint(order) != "[a b c a]" {
		t.Fatalf("order %v", order)
	}
	pool.MarkFailure("b")
	cred, _ := pool.Next() // cursor at b, skipped to c
	if cred.Name != "c" {
		t.Fatalf("health skip picked %q", cred.Name)
	}
	pool.MarkFailure("a")
	pool.MarkFailure("c")
	if _, err := pool.Next(); err == nil {
		t.Fatal("all cooling down must fail closed")
	}
	now = now.Add(31 * time.Second)
	cred, err = pool.Next()
	if err != nil || cred.Name == "" {
		t.Fatalf("after cooldown: %v %v", cred, err)
	}
	pool.MarkFailure(cred.Name)
	pool.MarkSuccess(cred.Name)
	stats := pool.Stats()
	if stats["a"][1] != 2 || stats["b"][0] != 1 {
		t.Fatalf("stats %v", stats)
	}
}

func TestPoolLeastUsedAndConcurrency(t *testing.T) {
	pool, err := NewPool(poolCfg(PoolLeastUsed), nil)
	if err != nil {
		t.Fatal(err)
	}
	pool.MarkFailure("a")
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cred, err := pool.Next()
			if err != nil || cred.Name == "a" {
				t.Errorf("least-used picked %+v %v", cred, err)
			}
		}()
	}
	wg.Wait()
	stats := pool.Stats()
	if stats["b"][0]+stats["c"][0] != 30 {
		t.Fatalf("stats %v", stats)
	}
	if diff := stats["b"][0] - stats["c"][0]; diff < -1 || diff > 1 {
		t.Fatalf("least-used unbalanced %v", stats)
	}
}

func TestPoolValidation(t *testing.T) {
	for i, cfg := range []PoolConfig{
		{Strategy: "random", Credentials: poolCfg("").Credentials},
		{Cooldown: "0s", Credentials: poolCfg("").Credentials},
		{Cooldown: "2h", Credentials: poolCfg("").Credentials},
		{Cooldown: "soon", Credentials: poolCfg("").Credentials},
		{Credentials: poolCfg("").Credentials[:1]},
		{Credentials: []PoolCredential{{Token: "x"}, {Name: "b", Token: "y"}}},
		{Credentials: []PoolCredential{{Name: "a", Token: "x"}, {Name: "a", Token: "y"}}},
		{Credentials: []PoolCredential{{Name: "a"}, {Name: "b", Token: "y"}}},
	} {
		if err := cfg.Validate(); err == nil {
			t.Errorf("bad %d", i)
		}
		if _, err := NewPool(cfg, nil); err == nil {
			t.Errorf("bad %d NewPool", i)
		}
	}
}

func TestLabelsContextAndValidation(t *testing.T) {
	opts := Options{Labels: map[string]string{"env": "prod", "team": "payments"}}
	if err := opts.Validate("127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	md := opts.ContextMetadata(map[string]string{"protocol": "http", "env": "spoofed"})
	if md["env"] != "spoofed" || md["team"] != "payments" || md["protocol"] != "http" {
		t.Fatalf("metadata %v", md)
	}
	// Caller-supplied metadata is merged by listeners after labels
	// only for reserved keys; label keys cannot be reserved at all.
	for i, labels := range []map[string]string{
		{"Env": "prod"}, {"protocol": "ssh"}, {"caller": "x"},
		{"env": ""}, {"env": " prod"}, {"env": "a\nb"},
	} {
		if err := (Options{Labels: labels}).Validate("127.0.0.1:1"); err == nil {
			t.Errorf("bad labels %d", i)
		}
	}
	many := map[string]string{}
	for i := 0; i < 33; i++ {
		many[fmt.Sprintf("k%d", i)] = "v"
	}
	if err := (Options{Labels: many}).Validate("127.0.0.1:1"); err == nil {
		t.Fatal("too many labels")
	}
}

func TestOverridesValidationAndMerge(t *testing.T) {
	off := false
	for i, opts := range []Options{
		{MaskOverride: &MaskOverride{Enabled: &off}},
		{MaskOverride: &MaskOverride{Entities: []string{" "}}},
		{MaskOverride: &MaskOverride{Fields: []string{""}}},
		{PolicyOverride: &safetyrules.Policy{Rules: []safetyrules.Rule{{Name: "x", Type: "nope"}}}},
		{GoogleIdentity: &identity.GoogleConfig{}},
		{CredentialPool: &PoolConfig{}},
	} {
		if err := opts.Validate("127.0.0.1:1"); err == nil {
			t.Errorf("bad override %d", i)
		}
	}
	opts := Options{MaskOverride: &MaskOverride{
		Entities: []string{"credit_card", "EMAIL_ADDRESS"}, Fields: []string{"SSN", "email"},
	}}
	entities, fields := opts.MergeMaskOverride([]string{"EMAIL_ADDRESS"}, []string{"password"})
	if fmt.Sprint(entities) != "[CREDIT_CARD EMAIL_ADDRESS]" || fmt.Sprint(fields) != "[email password ssn]" {
		t.Fatalf("merge %v %v", entities, fields)
	}
	star := Options{MaskOverride: &MaskOverride{Entities: []string{"*"}}}
	entities, _ = star.MergeMaskOverride([]string{"EMAIL_ADDRESS"}, nil)
	if fmt.Sprint(entities) != "[*]" {
		t.Fatalf("star %v", entities)
	}
	e, f := (Options{}).MergeMaskOverride([]string{"A"}, []string{"b"})
	if fmt.Sprint(e) != "[A]" || fmt.Sprint(f) != "[b]" {
		t.Fatal("no override passthrough")
	}
	if err := CheckMaskTighten([]string{"EMAIL_ADDRESS", "US_SSN"}, []string{"EMAIL_ADDRESS"}); err == nil {
		t.Fatal("dropping global entity must error")
	}
	if err := CheckMaskTighten([]string{"EMAIL_ADDRESS"}, []string{"email_address", "US_SSN"}); err != nil {
		t.Fatal(err)
	}
	if err := CheckMaskTighten(nil, []string{"X"}); err != nil {
		t.Fatal(err)
	}
	if err := CheckMaskTighten([]string{"*"}, []string{"X"}); err != nil {
		t.Fatal(err)
	}
	if err := CheckMaskTighten([]string{"EMAIL_ADDRESS"}, []string{"*"}); err != nil {
		t.Fatal(err)
	}
	global := safetyrules.Policy{Rules: []safetyrules.Rule{{Name: "g", Type: safetyrules.TypeTable, Table: "t"}}}
	eff, err := (Options{}).EffectivePolicy(global)
	if err != nil || len(eff.Rules) != 1 {
		t.Fatalf("effective passthrough %+v %v", eff, err)
	}
	withOverride := Options{PolicyOverride: &safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "o", Type: safetyrules.TypeMCPTool, Tool: "x"}}}}
	eff, err = withOverride.EffectivePolicy(global)
	if err != nil || len(eff.Rules) != 2 {
		t.Fatalf("effective merged %+v %v", eff, err)
	}
	if _, err := withOverride.EffectivePolicy(safetyrules.Policy{Mode: "bad"}); err == nil {
		t.Fatal("bad global must error")
	}
}

func TestPoolDefaultCooldown(t *testing.T) {
	p, err := NewPool(PoolConfig{Credentials: []PoolCredential{
		{Name: "a", Token: "x"}, {Name: "b", Token: "y"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.cfg.cooldown(); got.String() != "30s" {
		t.Fatalf("default cooldown %s", got)
	}
}
