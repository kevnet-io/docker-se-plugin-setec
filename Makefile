BINARY := docker-se-plugin-setec
DIST := dist
BINARY_PATH := $(DIST)/$(BINARY)
LABEL := io.kevnet.docker-se-plugin-setec
LAUNCH_AGENTS := $(HOME)/Library/LaunchAgents
APP_SUPPORT := $(HOME)/Library/Application Support/$(LABEL)
LOG_DIR := $(HOME)/Library/Logs
GUI_DOMAIN := gui/$(shell id -u)

# The plist lives at three distinct paths: the template we render from, the
# rendered artifact in $(DIST), and where launchd expects it installed.
PLIST_NAME := $(LABEL).plist
PLIST_TEMPLATE := templates/$(PLIST_NAME)
RENDERED_PLIST := $(DIST)/$(PLIST_NAME)
INSTALLED_PLIST := $(LAUNCH_AGENTS)/$(PLIST_NAME)

INSTALLED_BINARY := $(APP_SUPPORT)/$(BINARY)
RENDER_PLIST := scripts/render-plist

.PHONY: all build test lint vuln plist install bootstrap start setup stop uninstall clean

# `install` depends on `stop` running before the copy, and make gives no
# ordering guarantee among prerequisites under -j. Nothing here is slow enough
# to be worth parallelising anyway.
.NOTPARALLEL:

all: build

build:
	mkdir -p $(DIST)
	go build -o $(BINARY_PATH) .

test:
	go test -race ./...

lint:
	go vet ./...
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }

# Checks this module and everything it pulls in against the Go vulnerability
# database. Needs network access, which is why it isn't folded into `lint`.
#
# `go run pkg@latest` resolves govulncheck independently of this module, so
# fetching the tool can't perturb our own go.mod/go.sum the way adding it as a
# tool dependency would.
#
# Only vulnerabilities in code we actually call are a failure; an advisory
# against a module we require but never reach is reported and exits 0.
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# Renders the plist into $(DIST) as a build artifact, so you can inspect what
# would be installed without touching ~/Library/LaunchAgents or stopping the
# running agent. Phony rather than a file target: the output depends on the
# value of SETEC_SERVER, which make has no timestamp for, so a real file
# target would silently go stale whenever you changed it.
#
# SETEC_SERVER is picked up from your environment (the same var the binary
# itself reads) unless overridden, e.g. `make plist SETEC_SERVER=https://...`.
plist:
	@test -n "$(SETEC_SERVER)" || { echo "SETEC_SERVER is not set (e.g. export SETEC_SERVER=https://setec.your-tailnet.ts.net, or pass make plist SETEC_SERVER=...)" >&2; exit 1; }
	INSTALLED_BINARY="$(INSTALLED_BINARY)" \
	LOG_DIR="$(LOG_DIR)" \
	SETEC_SERVER="$(SETEC_SERVER)" \
		$(RENDER_PLIST) $(PLIST_TEMPLATE) $(RENDERED_PLIST)

# stop first: the agent holds the installed binary open while it runs, which
# makes plain cp fail (or silently no-op) when overwriting it in place.
install: build plist stop
	mkdir -p "$(APP_SUPPORT)" "$(LAUNCH_AGENTS)" "$(LOG_DIR)"
	rm -f "$(INSTALLED_BINARY)"
	cp $(BINARY_PATH) "$(INSTALLED_BINARY)"
	cp $(RENDERED_PLIST) "$(INSTALLED_PLIST)"

bootstrap: install
	launchctl bootstrap $(GUI_DOMAIN) "$(INSTALLED_PLIST)"

start:
	launchctl kickstart -p $(GUI_DOMAIN)/$(LABEL)

setup: bootstrap start

# Unloads the agent, if loaded. Checks first rather than discarding every
# bootout error, so a genuine failure to stop still surfaces.
stop:
	@if launchctl print $(GUI_DOMAIN)/$(LABEL) >/dev/null 2>&1; then \
		launchctl bootout $(GUI_DOMAIN)/$(LABEL); \
	else \
		echo "$(LABEL) is not loaded; nothing to stop"; \
	fi

# Full teardown: stop the agent and remove everything install/bootstrap put
# on disk, so you can `make setup` again from a clean slate. Logs are left
# alone; remove $(LOG_DIR)/$(BINARY).{log,err} by hand if you want them gone.
uninstall: stop
	rm -f "$(INSTALLED_PLIST)"
	rm -rf "$(APP_SUPPORT)"

clean:
	rm -rf $(DIST)
