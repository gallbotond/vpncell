GO      ?= go
BIN     := bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
export CGO_ENABLED=0

.PHONY: build test itest lint clean extension spike-ikev2
build:
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN)/ ./cmd/...
	$(GO) build -o $(BIN)/vpncell-lab ./test/labcmd

# Unsigned .xpi (DECISIONS.md: signing is done by the user with
# packaging/amo-sign.sh).
extension:
	cd extension && (test -d node_modules || npm ci --no-audit --no-fund) && npm run -s build
	mkdir -p $(BIN)
	python3 -c 'import zipfile,os,sys; z=zipfile.ZipFile("$(BIN)/vpncell.xpi","w",zipfile.ZIP_DEFLATED); [z.write(os.path.join("extension/dist",f),f) for f in sorted(os.listdir("extension/dist"))]; z.close()'

test:
	cd extension && (test -d node_modules || npm ci --no-audit --no-fund) && npm test --silent
	$(GO) vet ./...
	$(GO) vet -tags integration ./test/ikspike/
	$(GO) test ./internal/... ./cmd/...

# Root integration tests (DESIGN.md §15.4). RUN=regexp selects tests.
itest: build extension
	$(GO) test -c -tags integration -o $(BIN)/itest ./test/integration
	cd test/integration && sudo $(ITEST_ENV) ../../$(BIN)/itest -test.v -test.timeout 90m $(if $(RUN),-test.run '$(RUN)')

# IK0 spike (#91, DESIGN.md §4.6.1): an XFRM interface moved into a
# namespace, IKEv2 with strongSwan's charon. Root; test namespaces only; no
# daemon, profiles or test VM. Needs charon-systemd and the strongSwan
# plugins (see docs/progress/linux.md before installing them). A timeout
# or a signal skips the test's cleanups; the next run removes what is left.
spike-ikev2:
	$(GO) test -c -tags integration -o $(BIN)/ikspike ./test/ikspike
	sudo $(BIN)/ikspike -test.v -test.timeout 20m

clean:
	rm -rf $(BIN)
