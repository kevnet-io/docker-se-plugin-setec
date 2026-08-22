// Command docker-se-plugin-setec is a minimal Docker Secrets Engine plugin
// that resolves `se://setec/...` references against a Tailscale setec server.
//
// It assumes the host is already on the tailnet, so it talks to the setec
// server's MagicDNS name directly with no tsnet and no auth key: WireGuard is
// the transport security and setec's own ACLs are the authorization boundary.
//
//	SETEC_SERVER=https://setec.your-tailnet.ts.net ./docker-se-plugin-setec
//	docker run --rm -e TOKEN=se://setec/prod/api-token busybox sh -c 'echo "$TOKEN"'
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/docker/secrets-engine/plugin"
	"github.com/kevnet-io/docker-se-plugin-setec/internal/config"
	"github.com/kevnet-io/docker-se-plugin-setec/internal/dockerengine"
	"github.com/kevnet-io/docker-se-plugin-setec/internal/logging"
	"github.com/kevnet-io/docker-se-plugin-setec/internal/provider"
	"github.com/tailscale/setec/client/setec"
)

// setecRequestTimeout caps a single setec HTTP request. setec.Client otherwise
// falls back to http.DefaultClient, which has no timeout at all; context
// cancellation bounds us by the engine's request timeout, but an explicit
// ceiling keeps one wedged request from holding a fetch slot for that long.
const setecRequestTimeout = 30 * time.Second

func main() {
	server, err := setecServerURL(os.Getenv("SETEC_SERVER"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "SETEC_SERVER %v\n", err)
		os.Exit(2)
	}

	launchOpts, err := dockerengine.LaunchOptions()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	logger := logging.New()

	// http.DefaultTransport keeps only DefaultMaxIdleConnsPerHost (2) idle
	// connections per host, so a glob fanning out to MaxConcurrentFetches would
	// tear down and re-handshake most of them on every request. Pool one idle
	// connection per concurrent fetch instead.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = provider.MaxConcurrentFetches

	httpClient := &http.Client{Timeout: setecRequestTimeout, Transport: transport}
	setecProvider := provider.New(setec.Client{
		Server: server,
		DoHTTP: httpClient.Do,
	}, logger)

	dsePlugin, err := plugin.NewSecretsProvider(setecProvider, plugin.Config{
		Version: plugin.MustNewVersion(config.PluginVersion),
		Logger:  logger,
		SecretsProviderConfig: &plugin.SecretsProviderConfig{
			Pattern: plugin.MustParsePattern(config.RealmGlob),
		},
	}, launchOpts...)

	if err != nil {
		fmt.Fprintf(os.Stderr, "creating plugin: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := dsePlugin.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "plugin exited: %v\n", err)
		os.Exit(1)
	}
}

// setecServerURL validates SETEC_SERVER at startup rather than letting a
// malformed value fail every resolution at request time. Under launchd's
// KeepAlive a plugin that registers successfully but can never resolve
// anything looks healthy, so a typo here is worth catching loudly and early.
func setecServerURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("is required (e.g. https://setec.your-tailnet.ts.net)")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("is not a valid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("must be an http or https URL, got scheme %q in %q", u.Scheme, raw)
	}
	if u.Host == "" {
		return "", fmt.Errorf("is missing a host: %q", raw)
	}
	// setec's client trims a trailing slash off Server itself before joining
	// paths onto it, so this is belt and braces rather than load-bearing: it
	// keeps a stray slash from mattering if that ever stops being true.
	return strings.TrimSuffix(raw, "/"), nil
}
