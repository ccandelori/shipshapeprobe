.DEFAULT_GOAL := help

BIN       := shipshapesec
PKG       := ./cmd/$(BIN)
DIST_DIR  := dist
GOFLAGS   ?=

.PHONY: help build run test vet lint tidy clean release-snapshot

help:
	@echo "make build              build the local binary at ./$(BIN)"
	@echo "make run ARGS=...       build and run with args (default: --help)"
	@echo "make test               go test ./..."
	@echo "make vet                go vet ./..."
	@echo "make lint               golangci-lint run (must be installed)"
	@echo "make tidy               go mod tidy"
	@echo "make clean              remove $(BIN) and $(DIST_DIR)/"
	@echo "make release-snapshot   goreleaser local cross-build (no upload)"

build:
	go build $(GOFLAGS) -o $(BIN) $(PKG)

run: build
	./$(BIN) $(ARGS)

test:
	go test ./...

vet:
	go vet ./...

lint:
	golangci-lint run

tidy:
	go mod tidy

clean:
	rm -f $(BIN)
	rm -rf $(DIST_DIR)

release-snapshot:
	goreleaser release --snapshot --clean
