# IdPify: shortcuts for the commands in CLAUDE.md and the README. Everything
# here is plain Go tooling; make is optional.

# The version comes from git: the tag on this commit (v1.2.3 gives 1.2.3),
# else git describe (1.2.3-4-gabc1234, -dirty with uncommitted changes),
# else nothing, and Go's build information names the commit. Give
# VERSION=... to override. TAG defaults to the tag on this commit.
VERSION ?= $(patsubst v%,%,$(shell git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null))
TAG ?= $(shell git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null)
OUT ?= dist

# The release build's flags (tools/release): static, no local paths, stripped.
LDFLAGS := -s -w $(if $(VERSION),-X main.version=$(VERSION))

.PHONY: build version test check crosscheck examples release image images clean

## build: the idpify binary, with the version from git (or VERSION=1.0.0)
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o idpify .

## version: the version build would stamp (empty: Go names the commit)
version:
	@echo $(VERSION)

## test: the tests, with the race detector
test:
	go test -race -count=1 ./...
	go test -count=1 ./tools/release

## check: every check a change must pass, except crosscheck and examples
check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "gofmt: the files above need formatting"; exit 1; }
	go vet ./...
	$(MAKE) test
	@test -z "$$(sh tools/spectrace.sh --main)" || { sh tools/spectrace.sh --main; exit 1; }
	openspec validate --all --strict

## crosscheck: independent verification (needs python3 with lxml, cryptography, opencv-python)
crosscheck:
	sh tools/crosscheck/run.sh

## examples: run the usage examples
examples:
	sh tools/examples.sh

## release: the release archives and SHA256SUMS for this commit's tag, or TAG=v1.0.0
release:
	@test -n "$(TAG)" || { echo "usage: make release TAG=v1.2.3 (or run it on a tagged commit)"; exit 1; }
	go run ./tools/release build -tag $(TAG) -out $(OUT)

## image: the container image for this platform, with the version from git (or VERSION=1.0.0)
image:
	docker build --build-arg VERSION=$(or $(VERSION),dev) -t idpify:$(or $(VERSION),dev) .

## images: the image for every published platform, built but not loaded or pushed, as CI
## checks it (the other platform needs emulation: built into Docker Desktop, QEMU on Linux)
images:
	docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=$(or $(VERSION),dev) .

## clean: remove the binary and the release output
clean:
	rm -f idpify idpify.exe
	rm -rf $(OUT)
