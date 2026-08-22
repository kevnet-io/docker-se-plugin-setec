// Package provider implements the Docker Secrets Engine resolver backed by a
// Tailscale setec server.
package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/docker/secrets-engine/plugin"
	"github.com/kevnet-io/docker-se-plugin-setec/internal/config"
	"github.com/tailscale/setec/client/setec"
	"github.com/tailscale/setec/types/api"
)

// MaxConcurrentFetches bounds the fan-out when resolving a glob. A broad
// pattern is otherwise N+1 sequential round trips, which can outrun the
// engine's request timeout on a large setec store.
//
// Exported because the caller sizes the HTTP connection pool to match it: a
// transport that keeps fewer idle connections than we fan out to would
// re-handshake most of them on every glob.
const MaxConcurrentFetches = 8

// Provider resolves `setec/...` IDs against a setec server.
//
// It holds no cached secret material: every resolution is a fresh fetch, and
// nothing is written to disk. That costs a round trip per container start but
// means a compromised host has no local copy of anything to steal, and a
// secret rotated in setec takes effect immediately.
type Provider struct {
	client setec.Client
	logger plugin.Logger
}

var _ plugin.SecretsProvider = (*Provider)(nil)

// New returns a Provider that resolves secrets using the given setec client.
//
// The client is injected rather than constructed here so callers can supply an
// HTTP client with a timeout (see main) and so tests can point it at a stub
// server via setec.Client.Server.
func New(client setec.Client, logger plugin.Logger) *Provider {
	return &Provider{client: client, logger: logger}
}

// GetSecrets implements plugin.SecretsProvider (i.e. secrets.Resolver).
//
// Two paths:
//   - exact ID (no glob): single setec /api/get. Only needs "get" access.
//   - glob pattern: /api/list to enumerate names, filter locally, then get
//     each match concurrently. Needs "info" access on the listed secrets too.
//
// The glob path is all-or-nothing. A secret that is absent or not readable is
// skipped, since that is a definite answer; any other fetch failure fails the
// whole request rather than returning the successes as if they were complete.
//
// Note that a caller asking for `setec/**` will pull every secret this node
// can read. That is inherent to the Secrets Engine's pattern model, but it is
// worth knowing that the blast radius of one broad reference is the whole
// store — see the README's note on the authorization model.
func (p *Provider) GetSecrets(ctx context.Context, pattern plugin.Pattern) ([]plugin.Envelope, error) {
	if name, ok := exactName(pattern); ok {
		id, err := plugin.ParseID(config.Realm + "/" + name)
		if err != nil {
			// Defensive: pattern runes are a subset of ID runes, so a
			// wildcard-free pattern should always parse. Report it the same
			// way as a miss rather than distinguishing it to the caller.
			return nil, plugin.ErrNotFound
		}
		env, err := p.fetch(ctx, id, name)
		if err != nil {
			return nil, err
		}
		return []plugin.Envelope{*env}, nil
	}

	return p.findAll(ctx, pattern)
}

// candidate is a listed setec secret that survived filtering and is worth a
// Get: its name is representable as a Docker ID and matches the request.
type candidate struct {
	name string
	id   plugin.ID
}

func (p *Provider) findAll(ctx context.Context, pattern plugin.Pattern) ([]plugin.Envelope, error) {
	infos, err := p.client.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing setec secrets: %w", err)
	}

	// Filter before fetching, so we only spend a round trip on secrets that
	// could actually be returned. List reports everything we have "info"
	// access to, so this is the real filter, not a redundant check.
	var candidates []candidate
	for _, info := range infos {
		id, err := plugin.ParseID(config.Realm + "/" + info.Name)
		if err != nil {
			// setec names are free-form; Docker IDs are not. Skip the ones
			// that can't be represented rather than failing the whole query.
			p.logger.Warnf("skipping unrepresentable setec name %q: %s", info.Name, err)
			continue
		}
		if !pattern.Match(id) {
			continue
		}
		candidates = append(candidates, candidate{name: info.Name, id: id})
	}

	// Fetch concurrently, preserving list order in the results so the response
	// is deterministic.
	var (
		wg    sync.WaitGroup
		sem   = make(chan struct{}, MaxConcurrentFetches)
		found = make([]*plugin.Envelope, len(candidates))

		errMu    sync.Mutex
		firstErr error
	)
	fail := func(err error) {
		errMu.Lock()
		defer errMu.Unlock()
		if firstErr == nil {
			firstErr = err
		}
	}
	failed := func() bool {
		errMu.Lock()
		defer errMu.Unlock()
		return firstErr != nil
	}

	for i, c := range candidates {
		// Once anything has failed the whole call fails, so don't queue work
		// whose result we would discard. A cancelled context would otherwise
		// spawn one doomed fetch per remaining candidate.
		if failed() {
			break
		}

		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			env, err := p.fetch(ctx, c.id, c.name)
			switch {
			case errors.Is(err, plugin.ErrNotFound):
				// Listed but not readable, or deleted since List. That is a
				// real answer from the server, so skip it and carry on.
			case err != nil:
				// Anything else means we don't know whether this secret would
				// have resolved. Returning the rest as though they were the
				// whole answer hands the container a silently incomplete set,
				// so fail the request instead.
				//
				// Only the first error is kept: a cancelled context fails every
				// outstanding fetch the same way, and joining N copies of it
				// says nothing the first one didn't. Other failures are logged
				// so an operator still sees the full picture — except context
				// errors, which would be N log lines describing one event.
				if !isContextErr(err) {
					p.logger.Errorf("fetching %q: %s", c.name, err)
				}
				fail(fmt.Errorf("fetching %q: %w", c.name, err))
			default:
				found[i] = env
			}
		}()
	}
	wg.Wait()

	// Safe to read unsynchronised: Wait happens-after every goroutine's write.
	if firstErr != nil {
		return nil, firstErr
	}

	// An empty result is returned as-is: the SDK's resolver service maps zero
	// envelopes to a not-found response for us, so there's no need to
	// construct plugin.ErrNotFound here.
	out := make([]plugin.Envelope, 0, len(candidates))
	for _, env := range found {
		if env != nil {
			out = append(out, *env)
		}
	}
	return out, nil
}

func (p *Provider) fetch(ctx context.Context, id plugin.ID, name string) (*plugin.Envelope, error) {
	val, err := p.client.Get(ctx, name)
	switch {
	case errors.Is(err, api.ErrNotFound), errors.Is(err, api.ErrAccessDenied):
		// Don't leak the difference between "absent" and "not yours".
		return nil, plugin.ErrNotFound
	case err != nil:
		return nil, err
	}
	return p.envelope(id, val), nil
}

func (p *Provider) envelope(id plugin.ID, setecSecret *api.SecretValue) *plugin.Envelope {
	return &plugin.Envelope{
		ID:       id,
		Value:    setecSecret.Value,
		Provider: config.PluginName,
		// The SDK doesn't document whether Envelope.Version means the secret's
		// version or the provider's. The rest of the envelope (CreatedAt,
		// ExpiresAt, Metadata) describes the resolved secret, so we read it
		// the same way: this is setec's version counter, which is what a
		// consumer would actually want to pin or log against.
		Version:    setecSecret.Version.String(),
		ResolvedAt: time.Now(),
		// CreatedAt and ExpiresAt are deliberately left zero: setec exposes
		// neither. api.SecretValue is {Value, Version} and api.SecretInfo is
		// {Name, Versions, ActiveVersion} — there is no creation timestamp or
		// TTL to report.
		Metadata: map[string]string{
			"setec.envelope_schema": config.EnvelopeSchemaVersion,
		},
	}
}

func isContextErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// exactName reports the setec secret name for a wildcard-free pattern inside
// our realm, e.g. `setec/prod/api-token` -> `prod/api-token`.
func exactName(pattern plugin.Pattern) (string, bool) {
	s := pattern.String()
	if strings.Contains(s, "*") {
		return "", false
	}
	rest, ok := strings.CutPrefix(s, config.Realm+"/")
	if !ok || rest == "" {
		return "", false
	}
	return rest, true
}
