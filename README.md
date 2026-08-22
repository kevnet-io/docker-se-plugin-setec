# docker-se-plugin-setec

This is a small [Docker Secrets Engine](https://github.com/docker/secrets-engine)
plugin that lets Docker pull secrets straight out of a
[Tailscale `setec`](https://github.com/tailscale/setec) server. Instead of
copying a token into a `.env` file or pasting it into a `docker run` command,
you point at it:

```bash
docker run --rm -e TOKEN=se://setec/prod/api-token busybox sh -c 'echo "$TOKEN"'
```

Docker sees the `se://setec/prod/api-token` reference, asks this plugin to
resolve it, and the plugin fetches `prod/api-token` from setec and hands the
value back. The `setec` part is just the realm — it's how the Secrets Engine
knows to route the rest of the ID to this plugin:

```
se://setec/prod/api-token
└┬┘  └─┬─┘ └─────┬──────┘
 │   realm  secret name (setec)
 └ docker-secrets-engine protocol
```

## How it works

When you ask for one exact secret (`setec/prod/api-token`), the plugin does
a single setec `/api/get` call — it only needs `get` access on that one
secret. When you ask for a pattern instead (`setec/prod/*`), it lists
everything in setec (`/api/list`, which also needs `info` access), filters
the names down to whatever matches, and fetches each survivor concurrently.

It assumes the machine it's running on is already joined to the tailnet, so
it talks to the setec server's MagicDNS name directly — no `tsnet`, no auth
key baked in anywhere, and no credentials of its own. WireGuard is the
transport security and setec's own ACLs are what actually decide whether a
given fetch is allowed.

Nothing is cached. Every resolution is a fresh fetch and no secret material
is ever written to disk, which costs a round trip per container start but
means there's no local copy to steal and a secret rotated in setec takes
effect immediately.

## Before you start

You'll need:

- Go 1.27+ to build it
- [Docker Desktop](https://docs.docker.com/desktop/) with Secrets Engine
  enabled (or a standalone `secrets-engine`)
- A `setec` server reachable on your tailnet, with the machine running this
  plugin also on that tailnet

Right now it's only been built and tested on macOS — the default socket
path it falls back to (in `internal/dockerengine`) is macOS-specific.

## Building it

```bash
make build
```

That drops the binary at `dist/docker-se-plugin-setec` (kept out of the repo
root, and gitignored). Three more targets cover the checks CI runs on every
push and pull request, so you can reproduce a red build locally:

```bash
make lint   # go vet, plus a gofmt check
make test   # the test suite under the race detector
make vuln   # govulncheck against the Go vulnerability database
```

`make vuln` fetches [`govulncheck`](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)
on demand, so unlike the other two it needs network access. It separates
vulnerabilities in code paths you actually call from advisories against modules
you merely require, and only the former fail the build. A clean run here isn't
silent: `golang.org/x/crypto` arrives transitively with an advisory against its
unmaintained `openpgp` package, which nothing in this repo imports, so it is
reported and exits 0.

<details>
<summary><code>make vuln</code> fails with an <code>OSStatus</code> TLS error on macOS</summary>

You're most likely behind a TLS-inspecting proxy. Go 1.27 honours
`SSL_CERT_FILE` on Darwin, but that behaviour is gated on the `go` directive of
the module being built — and `golang.org/x/vuln` still declares `go 1.25`, so
govulncheck ignores the variable and consults the system keychain instead.
Either add your proxy's CA to the login keychain, or force the newer behaviour
for that one run:

```bash
GODEBUG=x509sslcertoverrideplatform=1 make vuln
```

The setting is Go 1.27's own default and is [due for removal in Go
1.31](https://go.dev/doc/godebug), by which point this workaround stops being
necessary.

</details>

## Setting it up

The only thing it actually needs from you is where setec lives:

```bash
export SETEC_SERVER=https://setec.your-tailnet.ts.net
```

It's validated at startup — a value that isn't an `http`/`https` URL with a
host is rejected before the plugin registers, rather than failing every
resolution later.

Two other environment variables exist, but you'll rarely touch them:

| Variable | What it's for |
|---|---|
| `SECRETS_ENGINE_SOCKET` | Points at a different Secrets Engine socket than the default (`~/Library/Caches/docker-secrets-engine/engine.sock`, Docker Desktop's socket). Only useful if you're not on the standard setup. |
| `DOCKER_SECRETS_ENGINE_PLUGIN_LAUNCH_CFG` | Set by the Secrets Engine itself when *it* launches the plugin, rather than you launching it by hand. Leave this alone — its presence just tells the plugin to reuse the connection it was handed instead of dialing a socket itself. |

## Running it

The simplest way is just to run the binary with `SETEC_SERVER` set:

```bash
export SETEC_SERVER=https://setec.your-tailnet.ts.net
./dist/docker-se-plugin-setec
```

It dials Docker Desktop's engine socket and registers itself as the `setec`
plugin. Keep it running in the foreground, or hand it off to a process
supervisor.

On macOS, `templates/io.kevnet.docker-se-plugin-setec.plist` does that for
you as a LaunchAgent, and restarts the plugin if it exits — which happens
naturally if it starts before Docker Desktop does. It's a template, not
something to install as-is: it has no real `SETEC_SERVER` baked in, and the
absolute paths are placeholders. Export the server like you would for a
manual run, then let the `Makefile` handle the rest:

```bash
export SETEC_SERVER=https://setec.your-tailnet.ts.net
make setup
```

That builds the binary, installs it to
`~/Library/Application Support/io.kevnet.docker-se-plugin-setec/`, renders
the plist with your `SETEC_SERVER` filled in to `~/Library/LaunchAgents/`,
and bootstraps + starts the agent. (You can also pass it inline instead of
exporting: `make setup SETEC_SERVER=https://...`.) A few other targets are
there for iterating on it:

| Target | What it does |
|---|---|
| `make plist` | Renders the plist to `dist/` without installing it, so you can see exactly what `install` would write |
| `make stop` | Unloads the agent (safe even if it isn't loaded) |
| `make uninstall` | Stops the agent and removes everything `install` put on disk |
| `make clean` | Removes the locally built binary and the rendered plist |

The rendering itself lives in `scripts/render-plist` rather than in the
Makefile. It fills in the installed binary path, the two log paths, and
`SETEC_SERVER`, because launchd expands neither `~` nor `$HOME` in a plist.
The values are written with `PlistBuddy`, so the plist is edited as a data
structure and characters that are markup in XML — an `&` in a URL query
string, say — need no escaping.

PlistBuddy has one sharp edge worth knowing about if you touch that script:
it parses its whole `-c` command with its own quoting rules and gives you no
way to pass a value as a separate argument, so a value containing a quote or
a backslash can be mangled or silently dropped. The script reads every value
back after writing it and fails loudly if it didn't survive, keeps the
template's `__PLACEHOLDER__` tokens as sentinels so a silent no-op is
detectable, and renders into a temp file that's only moved into place once
every check passes.

Run `make setup` again any time you change the code or the plist — it stops
the running agent first, so it's safe to re-run while the old one is still
active.

It logs to `~/Library/Logs/docker-se-plugin-setec.log`, per the plist. Normal
logging goes to stdout and stderr is reserved for fatal startup errors, so
anything that shows up in the matching `.err` file is a real failure worth
looking at.

## Checking it's actually working

You can talk to the Secrets Engine directly over its socket to see whether
the plugin registered and is resolving things:

```bash
curl --unix-socket ~/Library/Caches/docker-secrets-engine/engine.sock \
    -X POST http://localhost/resolver.v1.ResolverService/GetSecrets \
    -H "Content-Type: application/json" \
    -d '{"pattern": "setec/prod/*"}'
```

Be aware that `"setec/**"` there would pull back every secret you can read,
in plaintext, into your terminal and shell history — prefer a narrow pattern
unless you specifically want that.

Or skip straight to the real thing:

```bash
docker run --rm -e TOKEN=se://setec/prod/api-token busybox sh -c 'echo "$TOKEN"'
```

## A couple of things worth knowing

**There is no per-container authorization.** Any container you run can
resolve any secret the host's tailnet identity is allowed to read — the
plugin doesn't know or care which container is asking. setec's ACLs are the
entire boundary, so scope the tailnet node's grants to what this machine
genuinely needs. The Secrets Engine does support a separate access control
module for finer-grained policy; this plugin deliberately doesn't implement
one, and relies on setec instead.

**A broad pattern has a broad blast radius.** `se://setec/**` resolves to
every secret the node can read, all fetched and handed to the container at
once. That's inherent to how Secrets Engine patterns work rather than
specific to this plugin, but it's worth knowing that one careless reference
in a compose file isn't scoped the way a single secret reference is.

**Missing and forbidden look identical.** If a secret doesn't exist in setec,
or it exists but you're not allowed to read it, the plugin reports both cases
the same way — as "not found." That's deliberate: it means someone probing for
secret names can't use this plugin to figure out which ones exist versus which
ones they just can't see.

**Some setec names can't be represented.** setec secret names are pretty
free-form; Docker Secrets Engine IDs are restricted to
`A-Za-z0-9._:-` separated by `/`. If a listed secret's name can't be turned
into a valid ID, the plugin skips it (logging a warning) instead of failing
the whole request. There's also a narrow gap where a name containing `:` is
a valid ID but not a valid *pattern*, so such a secret can be picked up by a
glob but never referenced directly by name.

**No creation or expiry timestamps.** The envelopes the plugin returns leave
`CreatedAt` and `ExpiresAt` zero, because setec's API exposes neither — a
secret value is just a value and a version counter. The version is reported
as the envelope's `Version`.
