BIN := bin

.PHONY: all build build-ui build-idp build-gw test test-install test-install-client vet fmt check dev-up dev-down migrate run clean

all: fmt vet test build

build:
	mkdir -p $(BIN)
	go build -o $(BIN)/bastiod ./cmd/bastiod
	go build -o $(BIN)/bastio ./cmd/bastio
	go build -o $(BIN)/bastiogw ./cmd/bastiogw

# Admin UI is a separate web asset build. web/admin/dist is committed, so
# neither `build` nor `all` needs npm; run this only when changing the UI.
build-ui:
	npm --prefix web/admin ci && npm --prefix web/admin run build

build-idp:
	mkdir -p $(BIN)
	go build -o $(BIN)/fakeidp ./cmd/fakeidp

build-gw:
	mkdir -p $(BIN)
	go build -o $(BIN)/bastiogw ./cmd/bastiogw

test:
	go test -race ./...

test-install:
	sh scripts/test-install.sh

test-install-client:
	sh scripts/test-install-client.sh

vet:
	go vet ./...

fmt:
	gofmt -w .

check:
	go run ./cmd/bastiod -check

dev-up:
	docker compose -f deploy/docker-compose.yml up -d

dev-down:
	docker compose -f deploy/docker-compose.yml down

migrate:
	go run ./cmd/bastiod -migrate

run:
	go run ./cmd/bastiod

clean:
	rm -rf $(BIN)
