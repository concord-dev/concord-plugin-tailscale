package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

func TestCapabilities_AdvertisesEveryHandler(t *testing.T) {
	caps := plugin.NewSimpleAdapter(tsCollector{}).Capabilities()
	assert.Equal(t, "tailscale", caps.Source)
	for _, want := range []string{typeDevices, typeACL, typeKeys} {
		assert.Contains(t, caps.SupportedTypes, want)
	}
}

func TestClassifyDevice_FlagsExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	soon := now.Add(2 * 24 * time.Hour).Format(time.RFC3339)
	stale := now.Add(-1 * time.Hour).Format(time.RFC3339)
	fresh := now.Add(60 * 24 * time.Hour).Format(time.RFC3339)

	c, _ := classifyDevice(device{Authorized: true, Expires: fresh}, now, 14*24*time.Hour)
	assert.True(t, c)

	c, r := classifyDevice(device{Authorized: true, Expires: soon}, now, 14*24*time.Hour)
	assert.False(t, c)
	assert.Contains(t, r, "expires in")

	c, r = classifyDevice(device{Authorized: true, Expires: stale}, now, 14*24*time.Hour)
	assert.False(t, c)
	assert.Contains(t, r, "expired")

	c, _ = classifyDevice(device{Authorized: false}, now, 14*24*time.Hour)
	assert.False(t, c)

	c, _ = classifyDevice(device{Authorized: true, KeyExpiryDisabled: true}, now, 14*24*time.Hour)
	assert.False(t, c)
}

func TestClassifyACL_FlagsWildcardAndEmpty(t *testing.T) {
	c, _ := classifyACL(aclDoc{})
	assert.False(t, c)

	c, _ = classifyACL(aclDoc{ACLs: []aclRule{{Action: "accept", Src: []string{"*"}, Dst: []string{"*"}}}})
	assert.False(t, c)

	c, _ = classifyACL(aclDoc{ACLs: []aclRule{{Action: "accept", Src: []string{"group:eng"}, Dst: []string{"tag:prod:22"}}}})
	assert.True(t, c)
}

func TestClassifyAuthKey_FlagsAgeAndMissingExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	old := now.Add(-200 * 24 * time.Hour).Format(time.RFC3339)
	recent := now.Add(-1 * 24 * time.Hour).Format(time.RFC3339)
	exp := now.Add(30 * 24 * time.Hour).Format(time.RFC3339)

	c, _ := classifyAuthKey(authKey{Created: recent, Expires: exp}, now, 90*24*time.Hour)
	assert.True(t, c)

	c, r := classifyAuthKey(authKey{Created: old, Expires: exp}, now, 90*24*time.Hour)
	assert.False(t, c)
	assert.Contains(t, r, "old")

	c, r = classifyAuthKey(authKey{Created: recent}, now, 90*24*time.Hour)
	assert.False(t, c)
	assert.Contains(t, r, "no expiry")

	c, _ = classifyAuthKey(authKey{Created: recent, Expires: exp, Revoked: now.Format(time.RFC3339)}, now, 90*24*time.Hour)
	assert.True(t, c)
}

func TestHandleDevices_AgainstFakeServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "/api/v2/tailnet/example.com/devices", r.URL.Path)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"devices": []map[string]any{
				{"id": "1", "hostname": "laptop-1", "authorized": true, "expires": time.Now().Add(60 * 24 * time.Hour).UTC().Format(time.RFC3339)},
				{"id": "2", "hostname": "laptop-2", "authorized": false},
			},
		})
	}))
	defer srv.Close()
	t.Setenv("TAILSCALE_API_BASE", srv.URL)
	t.Setenv(envAPIKey, "test-token")
	t.Setenv(envTailnet, "example.com")

	out, err := (tsCollector{}).Handlers()[0].Handle(context.Background(), plugin.EvidenceRef{Type: typeDevices})
	require.NoError(t, err)
	m := out.(map[string]any)
	assert.Equal(t, "example.com", m["tailnet"])
	items := m["resources"].([]item)
	assert.Len(t, items, 2)
	assert.True(t, items[0].Compliant)
	assert.False(t, items[1].Compliant)
}

func TestProbe_PassesWithFixtureDir(t *testing.T) {
	t.Setenv(envFixture, t.TempDir())
	require.NoError(t, (tsCollector{}).Probe(context.Background()))
}

func TestLoadFixture_FailsOnMalformedJSON(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tailscale_devices.json"), []byte("{not json"), 0o644))
	t.Setenv(envFixture, dir)
	t.Setenv(envTailnet, "example.com")
	_, err := (tsCollector{}).Handlers()[0].Handle(context.Background(), plugin.EvidenceRef{Type: typeDevices})
	require.Error(t, err)
}
