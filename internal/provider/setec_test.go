package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/docker/secrets-engine/plugin"
	"github.com/tailscale/setec/client/setec"
	"github.com/tailscale/setec/types/api"
)

// fakeSetec is a stand-in for a setec server. It speaks the real wire format
// (the handler encodes the same api types the client decodes), so these tests
// exercise the actual client round trip rather than a hand-rolled interface.
type fakeSetec struct {
	secrets map[string][]byte // name -> value, as returned by /api/get
	denied  map[string]bool   // names that exist but 403 on /api/get
	broken  map[string]bool   // names whose /api/get returns a 500
	listed  []string          // names /api/list reports; nil means all secrets
	listErr bool              // if set, /api/list returns a 500
	onGet   func(name string) // called at the top of /api/get, if set

	mu   sync.Mutex
	gets []string // names actually fetched, in call order
}

func (f *fakeSetec) client(t *testing.T) setec.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(srv.Close)
	return setec.Client{Server: srv.URL}
}

func (f *fakeSetec) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/list":
		if f.listErr {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		names := f.listed
		if names == nil {
			for name := range f.secrets {
				names = append(names, name)
			}
			for name := range f.denied {
				names = append(names, name)
			}
			for name := range f.broken {
				names = append(names, name)
			}
			slices.Sort(names)
		}
		infos := make([]*api.SecretInfo, 0, len(names))
		for _, name := range names {
			infos = append(infos, &api.SecretInfo{
				Name:          name,
				Versions:      []api.SecretVersion{1},
				ActiveVersion: 1,
			})
		}
		_ = json.NewEncoder(w).Encode(infos)

	case "/api/get":
		var req api.GetRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.gets = append(f.gets, req.Name)
		f.mu.Unlock()

		if f.onGet != nil {
			f.onGet(req.Name)
		}
		if f.denied[req.Name] {
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}
		if f.broken[req.Name] {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		val, ok := f.secrets[req.Name]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(api.SecretValue{Value: val, Version: 7})

	default:
		http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
	}
}

func (f *fakeSetec) fetched() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	got := slices.Clone(f.gets)
	slices.Sort(got)
	return got
}

// testLogger captures log output so tests can assert on skip/warn behaviour
// without writing to stdout.
type testLogger struct {
	mu                  sync.Mutex
	prints, warns, errs []string
}

var _ plugin.Logger = (*testLogger)(nil)

func (l *testLogger) record(dst *[]string, f string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	*dst = append(*dst, fmt.Sprintf(f, v...))
}

func (l *testLogger) Printf(f string, v ...any) { l.record(&l.prints, f, v...) }
func (l *testLogger) Warnf(f string, v ...any)  { l.record(&l.warns, f, v...) }
func (l *testLogger) Errorf(f string, v ...any) { l.record(&l.errs, f, v...) }

func newProvider(t *testing.T, f *fakeSetec) (*Provider, *testLogger) {
	t.Helper()
	log := &testLogger{}
	return New(f.client(t), log), log
}

func ids(envs []plugin.Envelope) []string {
	out := make([]string, 0, len(envs))
	for _, e := range envs {
		out = append(out, e.ID.String())
	}
	slices.Sort(out)
	return out
}

func TestGetSecretsExactHit(t *testing.T) {
	f := &fakeSetec{secrets: map[string][]byte{"prod/api-token": []byte("s3cret")}}
	p, _ := newProvider(t, f)

	envs, err := p.GetSecrets(t.Context(), plugin.MustParsePattern("setec/prod/api-token"))
	if err != nil {
		t.Fatalf("GetSecrets: %v", err)
	}
	if len(envs) != 1 {
		t.Fatalf("got %d envelopes, want 1", len(envs))
	}

	got := envs[0]
	if got.ID.String() != "setec/prod/api-token" {
		t.Errorf("ID = %q, want setec/prod/api-token", got.ID)
	}
	if string(got.Value) != "s3cret" {
		t.Errorf("Value = %q, want s3cret", got.Value)
	}
	if got.Version != "7" {
		t.Errorf("Version = %q, want the setec secret version 7", got.Version)
	}
	if got.Provider != "setec" {
		t.Errorf("Provider = %q, want setec", got.Provider)
	}
	if got.ResolvedAt.IsZero() {
		t.Error("ResolvedAt is zero, want the fetch time")
	}
	// setec exposes neither, so both must stay zero rather than being invented.
	if !got.CreatedAt.IsZero() {
		t.Errorf("CreatedAt = %v, want zero (setec reports no creation time)", got.CreatedAt)
	}
	if !got.ExpiresAt.IsZero() {
		t.Errorf("ExpiresAt = %v, want zero (setec reports no expiry)", got.ExpiresAt)
	}
	if got.Metadata["setec.envelope_schema"] == "" {
		t.Error("Metadata is missing setec.envelope_schema")
	}

	// The exact path must not enumerate the store.
	if want := []string{"prod/api-token"}; !slices.Equal(f.fetched(), want) {
		t.Errorf("fetched %v, want %v", f.fetched(), want)
	}
}

// A missing secret and one we're not allowed to read must be indistinguishable,
// so that probing for names can't be used to map the store.
func TestGetSecretsExactMissAndDeniedAreIdentical(t *testing.T) {
	f := &fakeSetec{
		secrets: map[string][]byte{"prod/real": []byte("v")},
		denied:  map[string]bool{"prod/forbidden": true},
	}
	p, _ := newProvider(t, f)

	for _, name := range []string{"setec/prod/absent", "setec/prod/forbidden"} {
		t.Run(name, func(t *testing.T) {
			envs, err := p.GetSecrets(t.Context(), plugin.MustParsePattern(name))
			if !errors.Is(err, plugin.ErrNotFound) {
				t.Fatalf("err = %v, want plugin.ErrNotFound", err)
			}
			if envs != nil {
				t.Errorf("envelopes = %v, want nil", envs)
			}
		})
	}
}

func TestGetSecretsGlobFiltersAndFetchesOnlyMatches(t *testing.T) {
	f := &fakeSetec{secrets: map[string][]byte{
		"prod/api-token": []byte("a"),
		"prod/db-pass":   []byte("b"),
		"staging/token":  []byte("c"),
	}}
	p, _ := newProvider(t, f)

	envs, err := p.GetSecrets(t.Context(), plugin.MustParsePattern("setec/prod/*"))
	if err != nil {
		t.Fatalf("GetSecrets: %v", err)
	}

	want := []string{"setec/prod/api-token", "setec/prod/db-pass"}
	if !slices.Equal(ids(envs), want) {
		t.Errorf("ids = %v, want %v", ids(envs), want)
	}
	// Filtering happens before fetching: staging/token is never pulled.
	wantFetched := []string{"prod/api-token", "prod/db-pass"}
	if !slices.Equal(f.fetched(), wantFetched) {
		t.Errorf("fetched %v, want %v", f.fetched(), wantFetched)
	}
}

func TestGetSecretsGlobSkipsUnrepresentableNames(t *testing.T) {
	f := &fakeSetec{
		secrets: map[string][]byte{"prod/ok": []byte("v")},
		// Neither of these can be turned into a valid Docker ID.
		listed: []string{"prod/ok", "prod/has space", "prod/héllo"},
	}
	p, log := newProvider(t, f)

	envs, err := p.GetSecrets(t.Context(), plugin.MustParsePattern("setec/**"))
	if err != nil {
		t.Fatalf("GetSecrets: %v", err)
	}
	if want := []string{"setec/prod/ok"}; !slices.Equal(ids(envs), want) {
		t.Errorf("ids = %v, want %v", ids(envs), want)
	}
	if want := []string{"prod/ok"}; !slices.Equal(f.fetched(), want) {
		t.Errorf("fetched %v, want %v — unrepresentable names must not be fetched", f.fetched(), want)
	}
	if len(log.warns) != 2 {
		t.Errorf("got %d warnings, want 2 (one per skipped name): %v", len(log.warns), log.warns)
	}
}

func TestGetSecretsGlobSkipsUnreadableSecrets(t *testing.T) {
	f := &fakeSetec{
		secrets: map[string][]byte{"prod/readable": []byte("v")},
		denied:  map[string]bool{"prod/forbidden": true},
	}
	p, log := newProvider(t, f)

	envs, err := p.GetSecrets(t.Context(), plugin.MustParsePattern("setec/**"))
	if err != nil {
		t.Fatalf("GetSecrets: %v", err)
	}
	if want := []string{"setec/prod/readable"}; !slices.Equal(ids(envs), want) {
		t.Errorf("ids = %v, want %v", ids(envs), want)
	}
	// A denied secret is a normal skip, not an error worth logging loudly.
	if len(log.errs) != 0 {
		t.Errorf("unexpected errors logged: %v", log.errs)
	}
}

// Zero matches is an empty result, not an error: the SDK's resolver service
// maps an empty envelope list to not-found on our behalf.
func TestGetSecretsGlobNoMatchesReturnsEmpty(t *testing.T) {
	f := &fakeSetec{secrets: map[string][]byte{"prod/api-token": []byte("v")}}
	p, _ := newProvider(t, f)

	envs, err := p.GetSecrets(t.Context(), plugin.MustParsePattern("setec/nothing/*"))
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if len(envs) != 0 {
		t.Fatalf("got %d envelopes, want 0", len(envs))
	}
}

func TestGetSecretsGlobListFailurePropagates(t *testing.T) {
	f := &fakeSetec{listErr: true}
	p, _ := newProvider(t, f)

	if _, err := p.GetSecrets(t.Context(), plugin.MustParsePattern("setec/**")); err == nil {
		t.Fatal("err = nil, want the /api/list failure to propagate")
	}
}

// A secret that fails to fetch for any reason other than "absent or denied"
// leaves us not knowing whether it would have resolved. Returning the ones that
// did succeed would hand the caller a silently incomplete set, so the whole
// request has to fail.
func TestGetSecretsGlobHardFetchErrorFailsRequest(t *testing.T) {
	f := &fakeSetec{
		secrets: map[string][]byte{"prod/fine": []byte("v")},
		broken:  map[string]bool{"prod/flaky": true},
	}
	p, log := newProvider(t, f)

	envs, err := p.GetSecrets(t.Context(), plugin.MustParsePattern("setec/**"))
	if err == nil {
		t.Fatalf("err = nil (got %d envelopes), want the fetch failure to propagate", len(envs))
	}
	if envs != nil {
		t.Errorf("envelopes = %v, want nil rather than a partial result", envs)
	}
	if !strings.Contains(err.Error(), "prod/flaky") {
		t.Errorf("err = %v, want it to name the secret that failed", err)
	}
	// Unlike a cancellation, a one-off failure is worth a log line.
	if len(log.errs) != 1 {
		t.Errorf("got %d errors logged, want 1: %v", len(log.errs), log.errs)
	}
}

// A cancelled context fails every outstanding fetch identically, so it must not
// produce one log line per candidate.
func TestGetSecretsGlobCancellationIsNotLoggedPerFetch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	f := &fakeSetec{secrets: map[string][]byte{
		"prod/a": []byte("a"), "prod/b": []byte("b"), "prod/c": []byte("c"),
		"prod/d": []byte("d"), "prod/e": []byte("e"), "prod/f": []byte("f"),
	}}
	var once sync.Once
	f.onGet = func(string) { once.Do(cancel) }

	p, log := newProvider(t, f)

	if _, err := p.GetSecrets(ctx, plugin.MustParsePattern("setec/**")); err == nil {
		t.Fatal("err = nil, want a context error")
	}
	if len(log.errs) != 0 {
		t.Errorf("cancellation logged %d errors, want 0: %v", len(log.errs), log.errs)
	}
}

// A context cancelled partway through the fan-out must not look like "these
// are all the secrets there are". Cancelling from inside the first Get means
// List has already succeeded, so this exercises the fetch path rather than
// failing early at List.
func TestGetSecretsGlobCancellationPropagates(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	f := &fakeSetec{secrets: map[string][]byte{
		"prod/a": []byte("a"), "prod/b": []byte("b"), "prod/c": []byte("c"),
		"prod/d": []byte("d"), "prod/e": []byte("e"), "prod/f": []byte("f"),
	}}
	var once sync.Once
	f.onGet = func(string) { once.Do(cancel) }

	p, _ := newProvider(t, f)

	envs, err := p.GetSecrets(ctx, plugin.MustParsePattern("setec/**"))
	if err == nil {
		t.Fatalf("err = nil (got %d envelopes), want a context error", len(envs))
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want it to wrap context.Canceled", err)
	}
	if envs != nil {
		t.Errorf("envelopes = %v, want nil on cancellation", envs)
	}
}

// Cancelling before the call starts fails at List instead, which is a
// different path but must be just as loud.
func TestGetSecretsGlobCancelledBeforeListFails(t *testing.T) {
	f := &fakeSetec{secrets: map[string][]byte{"prod/a": []byte("a")}}
	p, _ := newProvider(t, f)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := p.GetSecrets(ctx, plugin.MustParsePattern("setec/**")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want it to wrap context.Canceled", err)
	}
}

func TestGetSecretsGlobIsDeterministic(t *testing.T) {
	f := &fakeSetec{secrets: map[string][]byte{
		"prod/a": []byte("a"), "prod/b": []byte("b"), "prod/c": []byte("c"),
		"prod/d": []byte("d"), "prod/e": []byte("e"), "prod/f": []byte("f"),
		"prod/g": []byte("g"), "prod/h": []byte("h"), "prod/i": []byte("i"),
		"prod/j": []byte("j"), "prod/k": []byte("k"), "prod/l": []byte("l"),
	}}
	p, _ := newProvider(t, f)

	// More secrets than maxConcurrentFetches, so this also covers the
	// semaphore path.
	var first []string
	for range 5 {
		envs, err := p.GetSecrets(t.Context(), plugin.MustParsePattern("setec/**"))
		if err != nil {
			t.Fatalf("GetSecrets: %v", err)
		}
		got := make([]string, 0, len(envs))
		for _, e := range envs {
			got = append(got, e.ID.String())
		}
		if first == nil {
			first = got
			continue
		}
		if !slices.Equal(got, first) {
			t.Fatalf("result order varies between calls: %v then %v", first, got)
		}
	}
	if len(first) != 12 {
		t.Errorf("got %d envelopes, want 12", len(first))
	}
}

func TestExactName(t *testing.T) {
	tests := []struct {
		pattern  string
		wantName string
		wantOK   bool
	}{
		{"setec/prod/api-token", "prod/api-token", true},
		{"setec/flat", "flat", true},
		{"setec/a/b/c/d", "a/b/c/d", true},

		// Globs are not exact names.
		{"setec/**", "", false},
		{"setec/prod/*", "", false},
		{"setec/*/token", "", false},
		{"**", "", false},

		// Outside our realm, or the bare realm with nothing after it.
		{"setec", "", false},
		{"other/prod/token", "", false},
		{"setecish/token", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			name, ok := exactName(plugin.MustParsePattern(tt.pattern))
			if ok != tt.wantOK || name != tt.wantName {
				t.Errorf("exactName(%q) = (%q, %v), want (%q, %v)",
					tt.pattern, name, ok, tt.wantName, tt.wantOK)
			}
		})
	}
}
