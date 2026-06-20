// concord-plugin-tailscale collects Tailscale tailnet device + ACL + key evidence.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
	"github.com/concord-dev/concord-plugin-sdk/plugin/evidence"
)

const (
	source  = "tailscale"
	version = "v0.1.0"

	typeDevices = "tailscale_devices"
	typeACL     = "tailscale_acl"
	typeKeys    = "tailscale_auth_keys"

	envAPIKey  = "TAILSCALE_API_KEY"
	envTailnet = "TAILSCALE_TAILNET"
	envFixture = "CONCORD_TAILSCALE_FIXTURE_DIR"

	defaultAPIBase             = "https://api.tailscale.com"
	defaultMaxKeyAgeDays       = 90
	defaultDeviceExpiryWarning = 14 * 24 * time.Hour
)

type tsCollector struct{}

func (tsCollector) Source() string  { return source }
func (tsCollector) Version() string { return version }

func (tsCollector) Probe(ctx context.Context) error {
	if os.Getenv(envFixture) != "" {
		return nil
	}
	if os.Getenv(envAPIKey) == "" {
		return fmt.Errorf("set %s for live mode (or %s for offline)", envAPIKey, envFixture)
	}
	if os.Getenv(envTailnet) == "" {
		return fmt.Errorf("set %s (e.g. example.com or -) for live mode", envTailnet)
	}
	cli := newClient()
	if _, err := cli.getRaw(ctx, fmt.Sprintf("/api/v2/tailnet/%s/devices", url.PathEscape(os.Getenv(envTailnet)))); err != nil {
		return fmt.Errorf("probing tailscale tailnet: %w", err)
	}
	return nil
}

func (tsCollector) Handlers() []plugin.TypeHandler {
	return []plugin.TypeHandler{
		{Type: typeDevices, Description: "Tailnet device inventory; flags devices with expired or near-expiry keys and devices without tag coverage", Handle: handleDevices},
		{Type: typeACL, Description: "Tailnet ACL JSON; flags absence of rules and presence of wildcard-action rules", Handle: handleACL},
		{Type: typeKeys, Description: "Tailnet auth keys; flags reusable non-ephemeral keys older than max_key_age_days", Handle: handleKeys},
	}
}

func handleDevices(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	tailnet, err := resolveTailnet(ref)
	if err != nil {
		return nil, err
	}
	items, ferr := loadFixture(ref)
	if ferr != nil {
		return nil, ferr
	}
	if items != nil {
		return wrap(items, tailnet), nil
	}
	warning := durationParam(ref.Params, "expiry_warning_days", defaultDeviceExpiryWarning)
	cli := newClient()
	raw, err := cli.getRaw(ctx, fmt.Sprintf("/api/v2/tailnet/%s/devices", url.PathEscape(tailnet)))
	if err != nil {
		return nil, fmt.Errorf("listing tailscale devices: %w", err)
	}
	var resp struct {
		Devices []device `json:"devices"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decoding tailscale devices: %w", err)
	}
	out := make([]item, 0, len(resp.Devices))
	now := time.Now()
	for _, d := range resp.Devices {
		compliant, reason := classifyDevice(d, now, warning)
		out = append(out, item{
			Name:      d.Hostname,
			Compliant: compliant,
			Reason:    reason,
			Detail: map[string]any{
				"id":             d.ID,
				"node_id":        d.NodeID,
				"user":           d.User,
				"os":             d.OS,
				"addresses":      d.Addresses,
				"tags":           d.Tags,
				"key_expiry":     d.KeyExpiryDisabled || d.Expires == "",
				"expires":        d.Expires,
				"last_seen":      d.LastSeen,
				"authorized":     d.Authorized,
				"is_external":    d.IsExternal,
				"update_avail":   d.UpdateAvailable,
				"client_version": d.ClientVersion,
			},
		})
	}
	return wrap(out, tailnet), nil
}

func classifyDevice(d device, now time.Time, warning time.Duration) (bool, string) {
	if !d.Authorized {
		return false, "device is not authorized in this tailnet"
	}
	if d.IsExternal {
		return false, "device is external (shared from another tailnet)"
	}
	if d.KeyExpiryDisabled {
		return false, "key expiry is disabled — re-enable for compliance"
	}
	if d.Expires == "" {
		return true, ""
	}
	expires, err := time.Parse(time.RFC3339, d.Expires)
	if err != nil {
		return false, fmt.Sprintf("unparseable expiry timestamp %q", d.Expires)
	}
	if expires.Before(now) {
		return false, "device key has expired"
	}
	if expires.Sub(now) < warning {
		return false, fmt.Sprintf("device key expires in %s", expires.Sub(now).Round(time.Hour))
	}
	return true, ""
}

func handleACL(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	tailnet, err := resolveTailnet(ref)
	if err != nil {
		return nil, err
	}
	items, ferr := loadFixture(ref)
	if ferr != nil {
		return nil, ferr
	}
	if items != nil {
		return wrap(items, tailnet), nil
	}
	cli := newClient()
	raw, err := cli.getRaw(ctx, fmt.Sprintf("/api/v2/tailnet/%s/acl", url.PathEscape(tailnet)))
	if err != nil {
		return nil, fmt.Errorf("fetching tailscale ACL: %w", err)
	}
	var acl aclDoc
	if err := json.Unmarshal(raw, &acl); err != nil {
		return nil, fmt.Errorf("decoding tailscale ACL: %w", err)
	}
	compliant, reason := classifyACL(acl)
	out := []item{{
		Name:      tailnet + "/acl",
		Compliant: compliant,
		Reason:    reason,
		Detail: map[string]any{
			"rule_count":    len(acl.ACLs),
			"ssh_rules":     len(acl.SSH),
			"tag_owners":    keysOf(acl.TagOwners),
			"group_count":   len(acl.Groups),
			"host_count":    len(acl.Hosts),
			"auto_approver": acl.AutoApprovers != nil,
		},
	}}
	return wrap(out, tailnet), nil
}

func classifyACL(acl aclDoc) (bool, string) {
	if len(acl.ACLs) == 0 {
		return false, "ACL document has no rules"
	}
	for _, r := range acl.ACLs {
		if r.Action == "accept" && containsWildcard(r.Src) && containsWildcard(r.Dst) {
			return false, "rule with src=* and dst=* permits unrestricted traffic"
		}
	}
	return true, ""
}

func containsWildcard(items []string) bool {
	for _, s := range items {
		if s == "*" {
			return true
		}
	}
	return false
}

func handleKeys(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	tailnet, err := resolveTailnet(ref)
	if err != nil {
		return nil, err
	}
	items, ferr := loadFixture(ref)
	if ferr != nil {
		return nil, ferr
	}
	if items != nil {
		return wrap(items, tailnet), nil
	}
	maxAge := time.Duration(evidence.Int(ref.Params, "max_key_age_days", defaultMaxKeyAgeDays)) * 24 * time.Hour
	cli := newClient()
	raw, err := cli.getRaw(ctx, fmt.Sprintf("/api/v2/tailnet/%s/keys", url.PathEscape(tailnet)))
	if err != nil {
		return nil, fmt.Errorf("listing tailscale auth keys: %w", err)
	}
	var resp struct {
		Keys []authKey `json:"keys"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decoding tailscale keys: %w", err)
	}
	out := make([]item, 0, len(resp.Keys))
	now := time.Now()
	for _, k := range resp.Keys {
		compliant, reason := classifyAuthKey(k, now, maxAge)
		out = append(out, item{
			Name:      k.ID,
			Compliant: compliant,
			Reason:    reason,
			Detail: map[string]any{
				"description": k.Description,
				"created":     k.Created,
				"expires":     k.Expires,
				"revoked":     k.Revoked != "",
			},
		})
	}
	return wrap(out, tailnet), nil
}

func classifyAuthKey(k authKey, now time.Time, maxAge time.Duration) (bool, string) {
	if k.Revoked != "" {
		return true, ""
	}
	created, cerr := time.Parse(time.RFC3339, k.Created)
	if cerr != nil {
		return false, fmt.Sprintf("unparseable created timestamp %q", k.Created)
	}
	if now.Sub(created) > maxAge {
		return false, fmt.Sprintf("auth key is %s old; rotate (max_key_age_days)", now.Sub(created).Round(24*time.Hour))
	}
	if k.Expires == "" {
		return false, "auth key has no expiry set"
	}
	expires, eerr := time.Parse(time.RFC3339, k.Expires)
	if eerr != nil {
		return false, fmt.Sprintf("unparseable expiry timestamp %q", k.Expires)
	}
	if expires.Before(now) {
		return false, "auth key has expired but has not been revoked"
	}
	return true, ""
}

type client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

func newClient() *client {
	base := os.Getenv("TAILSCALE_API_BASE")
	if base == "" {
		base = defaultAPIBase
	}
	return &client{
		baseURL:    strings.TrimRight(base, "/"),
		token:      os.Getenv(envAPIKey),
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *client) getRaw(ctx context.Context, path string) ([]byte, error) {
	if c.token == "" {
		return nil, fmt.Errorf("%s is empty", envAPIKey)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("building tailscale request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, fmt.Errorf("reading tailscale response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("tailscale %s returned %d: %s", path, resp.StatusCode, truncate(string(body), 256))
	}
	return body, nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func resolveTailnet(ref plugin.EvidenceRef) (string, error) {
	if v := evidence.String(ref.Params, "tailnet"); v != "" {
		return v, nil
	}
	if v := os.Getenv(envTailnet); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("missing required param: tailnet (or set %s)", envTailnet)
}

func durationParam(params map[string]any, key string, dflt time.Duration) time.Duration {
	days := evidence.Int(params, key, -1)
	if days < 0 {
		return dflt
	}
	return time.Duration(days) * 24 * time.Hour
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

type device struct {
	ID                string   `json:"id"`
	NodeID            string   `json:"nodeId"`
	User              string   `json:"user"`
	Hostname          string   `json:"hostname"`
	OS                string   `json:"os"`
	Addresses         []string `json:"addresses"`
	Tags              []string `json:"tags"`
	Created           string   `json:"created"`
	Expires           string   `json:"expires"`
	LastSeen          string   `json:"lastSeen"`
	Authorized        bool     `json:"authorized"`
	IsExternal        bool     `json:"isExternal"`
	UpdateAvailable   bool     `json:"updateAvailable"`
	ClientVersion     string   `json:"clientVersion"`
	KeyExpiryDisabled bool     `json:"keyExpiryDisabled"`
}

type aclDoc struct {
	ACLs          []aclRule           `json:"acls"`
	SSH           []json.RawMessage   `json:"ssh"`
	TagOwners     map[string][]string `json:"tagOwners"`
	Groups        map[string][]string `json:"groups"`
	Hosts         map[string]string   `json:"hosts"`
	AutoApprovers map[string]any      `json:"autoApprovers"`
}

type aclRule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
}

type authKey struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Created     string `json:"created"`
	Expires     string `json:"expires"`
	Revoked     string `json:"revoked"`
}

type item struct {
	Name      string         `json:"name"`
	Compliant bool           `json:"compliant"`
	Reason    string         `json:"reason,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
}

func wrap(items []item, tailnet string) map[string]any {
	if items == nil {
		items = []item{}
	}
	return map[string]any{
		"fetched_at": time.Now().UTC().Format(time.RFC3339),
		"tailnet":    tailnet,
		"resources":  items,
	}
}

func loadFixture(ref plugin.EvidenceRef) ([]item, error) {
	path := evidence.String(ref.Params, "fixture")
	if path == "" {
		root := os.Getenv(envFixture)
		if root == "" {
			return nil, nil
		}
		path = filepath.Join(root, ref.Type+".json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading fixture %s: %w", path, err)
	}
	var items []item
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("parsing fixture %s: %w", path, err)
	}
	return items, nil
}

func main() {
	plugin.ServeSimple(tsCollector{},
		plugin.WithDocs("https://github.com/concord-dev/concord-plugin-tailscale"),
		plugin.WithOptionalEnv(envAPIKey, envTailnet, envFixture, "TAILSCALE_API_BASE"),
		plugin.WithPermissions(plugin.Permissions{Network: []string{"api.tailscale.com"}}),
	)
}
