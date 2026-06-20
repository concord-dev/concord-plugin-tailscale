// Command concord-plugin-tailscale collects Tailscale tailnet device + ACL + key evidence.
package main

import (
	"github.com/concord-dev/concord-plugin-tailscale/internal/tailscale"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

func main() {
	plugin.ServeSimple(tailscale.New(),
		plugin.WithDocs("https://github.com/concord-dev/concord-plugin-tailscale"),
		plugin.WithOptionalEnv("TAILSCALE_API_KEY", "TAILSCALE_TAILNET", "CONCORD_TAILSCALE_FIXTURE_DIR", "TAILSCALE_API_BASE"),
		plugin.WithPermissions(plugin.Permissions{Network: []string{"api.tailscale.com"}}),
	)
}
