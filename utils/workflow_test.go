package utils

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkflowGetConf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workflow.yaml")
	content := "domains:\n  - example.com\nipaddrs: [192.0.2.1]\nnetworks:\n  - 192.0.2.0/24\nregex: '^mail\\.'\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	w := (&Workflow{}).GetConf(path)
	if len(w.Domains) != 1 || w.Domains[0] != "example.com" || len(w.Ipaddrs) != 1 || w.Ipaddrs[0] != "192.0.2.1" || len(w.Networks) != 1 || w.Networks[0] != "192.0.2.0/24" || w.Regex != "^mail\\." {
		t.Fatalf("workflow = %#v", w)
	}
}
