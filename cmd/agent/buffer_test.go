package main

import (
	"path/filepath"
	"testing"
)

// TestBufferKeysAreRejected checks that the agent, which accepts no clients,
// has no buffer settings, at startup and on reload.
func TestBufferKeysAreRejected(t *testing.T) {
	dir := t.TempDir()
	path, logFile := filepath.Join(dir, "config.json"), filepath.Join(dir, "agent.log")
	writeAgentConfig(t, path, logFile, "")
	s, err := newService(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.log.Close()
	for _, key := range []string{"pending_buffer", "stream_buffer", "connection_buffer"} {
		for advancedObject, want := range map[string]string{
			`,"advanced":{"listeners":{"` + key + `":128}}`:  `advanced: unknown field "listeners"`,
			`,"advanced":{"agent_link":{"` + key + `":128}}`: `advanced.agent_link: unknown field "` + key + `"`,
		} {
			writeAgentConfig(t, path, logFile, advancedObject)
			want = "config " + path + ": " + want
			if _, err := loadConfig(path); err == nil || err.Error() != want {
				t.Errorf("%s: load error = %v, want %q", advancedObject, err, want)
			}
			if err := s.Reload(); err == nil || err.Error() != want {
				t.Errorf("%s: reload error = %v, want %q", advancedObject, err, want)
			}
		}
	}
}
