SHELL := /bin/bash
BIN   := lab-oauth2
BUN   := bun

.PHONY: help run docker-build docker-up docker-down docker-logs linux windows mac mac-intel all-bin test clean

help:
	@echo "Laboratorio OAuth2/OIDC - alvos disponiveis"
	@echo ""
	@echo "  make run          roda direto com Bun (VULN_MODE=false)"
	@echo "  make docker-build constroi a imagem Docker"
	@echo "  make docker-up    sobe os modos seguro (3000) e vulneravel (3010)"
	@echo "  make docker-down  derruba os containers"
	@echo "  make docker-logs  acompanha os logs"
	@echo "  make linux        binario Linux x64 em dist/"
	@echo "  make windows      binario Windows x64 em dist/"
	@echo "  make mac          binario macOS Apple silicon em dist/"
	@echo "  make mac-intel    binario macOS Intel em dist/"
	@echo "  make all-bin      os quatro binarios"
	@echo "  make test         verifica o modo seguro com os scripts"
	@echo "  make clean        remove dist/"
	@echo ""
	@echo "Alvos de binario usam cross-compile do Bun: na primeira vez ele baixa"
	@echo "o runtime do alvo (~45 MB por plataforma) e guarda em cache."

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
