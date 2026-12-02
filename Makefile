SHELL := /bin/bash
BIN   := lab-oauth2
BUN   := bun

.PHONY: run docker-build docker-up docker-down docker-logs linux windows mac mac-intel all-bin test clean

run:
	$(BUN) run src/index.ts

docker-build:
	docker build -t $(BIN):local .

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f --tail=50

linux:
	mkdir -p dist
	$(BUN) build --compile --target=bun-linux-x64 --outfile dist/$(BIN)-linux src/index.ts

windows:
	mkdir -p dist
	$(BUN) build --compile --target=bun-windows-x64 --outfile dist/$(BIN)-windows.exe src/index.ts

mac:
	mkdir -p dist
	$(BUN) build --compile --target=bun-darwin-arm64 --outfile dist/$(BIN)-mac-arm64 src/index.ts

mac-intel:
	mkdir -p dist
	$(BUN) build --compile --target=bun-darwin-x64 --outfile dist/$(BIN)-mac-x64 src/index.ts

all-bin: linux windows mac mac-intel

test:
	./scripts/verificar.sh http://localhost:3000 http://localhost:3002

clean:
	rm -rf dist
