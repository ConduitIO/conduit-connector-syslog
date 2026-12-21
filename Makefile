VERSION=$(shell git describe --tags --dirty --always)
FUZZTIME ?= 30s

.PHONY: build
build:
	go build -ldflags "-X 'github.com/conduitio/conduit-connector-syslog.version=${VERSION}'" -o conduit-connector-syslog cmd/connector/main.go

.PHONY: test
test:
	go test $(GOTEST_FLAGS) -race ./...

.PHONY: test-integration
test-integration:
	# TestRELPIntegration starts and removes its own compose project (syslog-relp-it)
	go test $(GOTEST_FLAGS) -v -race -tags integration -run '^TestRELPIntegration$$' .

.PHONY: fuzz
# scripts/fuzz.sh fails on any crasher, panic or hang, and tolerates only the
# Go fuzzing engine's shutdown error at the end of -fuzztime (#17).
fuzz:
	scripts/fuzz_test.sh
	scripts/fuzz.sh ./syslogparse FuzzParseRFC5424 $(FUZZTIME)
	scripts/fuzz.sh ./syslogparse FuzzParseRFC3164 $(FUZZTIME)
	scripts/fuzz.sh ./internal/framing FuzzOctetCounting $(FUZZTIME)
	scripts/fuzz.sh ./internal/framing FuzzNonTransparent $(FUZZTIME)
	scripts/fuzz.sh ./internal/relp FuzzReadFrame $(FUZZTIME)

# Guard mutation gate (tools/guardmut, from conduit-connector-http): removes
# each `// guard:` marker and requires the named tests to fail.
.PHONY: guardmut
guardmut:
	cd tools && go run ./guardmut -root $(CURDIR) -dirs . \
		-baseline ../.github/guardmut-baseline.txt -guards ../.github/guardmut-guards.txt -timeout 10m $(GUARDMUT_FLAGS)

.PHONY: generate
generate:
	go generate ./...
	conn-sdk-cli readmegen -w

.PHONY: install-tools
install-tools:
	@echo Installing tools from tools/go.mod
	@go list -modfile=tools/go.mod tool | xargs -I % go list -modfile=tools/go.mod -f "%@{{.Module.Version}}" % | xargs -tI % go install %
	@go mod tidy

.PHONY: fmt
fmt:
	gofumpt -l -w .

.PHONY: lint
lint:
	golangci-lint run
