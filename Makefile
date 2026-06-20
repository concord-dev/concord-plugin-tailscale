BIN := bin/concord-plugin-tailscale
VERSION ?= v0.1.0
INSTALL_DIR := $(HOME)/.concord/plugins/tailscale/$(VERSION)

.PHONY: build install clean test

build:
	go build -o $(BIN) ./cmd/concord-plugin-tailscale

install: build
	mkdir -p $(INSTALL_DIR)
	cp $(BIN) $(INSTALL_DIR)/concord-plugin-tailscale

test:
	go test ./...

clean:
	rm -rf bin
