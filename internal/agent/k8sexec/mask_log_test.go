package k8sexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kubectl logs/describe plain-text output is pattern-redacted, so a
// dummy-logger line carrying api_key=/password= leaked through the agent.
func TestKubectlExecRedactsLogAndDescribeText(t *testing.T) {
	const dummy = "dummy-sentinel-12345"
	dir := t.TempDir()
	path := filepath.Join(dir, "kubectl")
	script := "#!/bin/sh\n" +
		"echo 'dummy-log user=dummy@example.com api_key=" + dummy + " password=" + dummy + " order=900001'\n" +
		"echo 'Environment:'\n" +
		"echo '  DUMMY_API_KEY:  " + dummy + "'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake kubectl: %v", err)
	}
	for _, command := range []string{
		"kubectl logs deploy/dummy-logger -n demo",
		"kubectl describe pod -l app=dummy-logger -n demo",
	} {
		res := runKubectl(t, Options{KubectlBin: path}, command)
		out, _ := res["output"].(string)
		if strings.Contains(out, dummy) || strings.Contains(out, "dummy@example.com") {
			t.Fatalf("%s leaked: %q", command, out)
		}
		if !strings.Contains(out, "order=900001") {
			t.Fatalf("%s ordinary text should survive: %q", command, out)
		}
	}
}
