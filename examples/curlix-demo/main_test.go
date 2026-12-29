package main

import (
	"strings"
	"testing"
)

// The HTTP section runs the product listener (agent.httpListeners);
// its mask/block/hold behavior is pinned by internal/httplistener tests
// and asserted end to end by the demo runner.
func TestSeedCustomersAreDummyData(t *testing.T) {
	for _, c := range seedCustomers {
		if !strings.HasSuffix(c.Email, "@example.com") {
			t.Errorf("seed email must be example.com dummy data: %s", c.Email)
		}
		if !strings.HasPrefix(c.Phone, "555-01") {
			t.Errorf("seed phone must be 555-01xx dummy data: %s", c.Phone)
		}
		if c.FullName == "" || strings.Contains(c.FullName, "@") {
			t.Errorf("seed needs a proper dummy name: %+v", c)
		}
	}
}
