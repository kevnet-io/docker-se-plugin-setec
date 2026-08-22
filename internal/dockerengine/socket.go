package dockerengine

import (
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/docker/secrets-engine/plugin"
	"github.com/kevnet-io/docker-se-plugin-setec/internal/config"
)

// --- engine socket ----------------------------------------------------------

// launchOptions returns the manual-launch options for the plugin stub.
//
// The SDK's default manual-launch path dials api.DaemonSocketPath(), which is
// the *standalone* engine (daemon.sock). Docker Desktop listens on engine.sock
// instead, so dial it ourselves and hand the connection over.
//
// When the engine launches us it passes its own connection via the environment
// and ignores these options entirely — so don't open a stray socket in that case.
func LaunchOptions() ([]plugin.ManualLaunchOption, error) {
	opts := []plugin.ManualLaunchOption{plugin.WithPluginName(config.PluginName)}

	if os.Getenv("DOCKER_SECRETS_ENGINE_PLUGIN_LAUNCH_CFG") != "" {
		return opts, nil // engine-launched; it supplies the connection
	}

	path := os.Getenv("SECRETS_ENGINE_SOCKET")
	if path == "" {
		// Docker Desktop: ~/Library/Caches/docker-secrets-engine/engine.sock
		// TODO: Currently just for MacOS
		dir, err := os.UserCacheDir()
		if err != nil {
			return nil, fmt.Errorf("resolving user cache dir: %w", err)
		}
		path = filepath.Join(dir, "docker-secrets-engine", "engine.sock")
	}

	conn, err := net.Dial("unix", path)
	if err != nil {
		return nil, fmt.Errorf("dialing secrets engine at %s: %w", path, err)
	}
	return append(opts, plugin.WithConnection(conn)), nil
}
