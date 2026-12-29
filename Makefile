VERSION ?= dev
GO ?= go
GOFMT ?= gofmt
LDFLAGS = -s -w -X main.version=$(VERSION)
RELEASE_SUPPORT_FILES = install.sh gateway.sh update-core.sh naive-supervisor.sh uninstall.sh \
	armwall.service armwall-sing-box.service armwall-naive.service armwall-gateway.service \
	armwall-subscription-update.service armwall-subscription-update.timer \
	armwall-rule-update.service armwall-rule-update.timer armwall.logrotate rules

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o armwall .

test:
	test -z "$$($(GOFMT) -l *.go)"
	$(GO) vet ./...
	$(GO) test ./...
	for script in web/js/*.js; do node --check "$$script" || exit 1; done
	for script in gateway.sh install.sh one-click-install.sh update-core.sh naive-supervisor.sh uninstall.sh; do sh -n "$$script" || exit 1; done
	sh tests/one-click-install-test.sh
	sh tests/update-core-metadata-test.sh
	sh tests/gateway-test.sh
	node tests/frontend-behavior-test.mjs
	sh tests/naive-supervisor-test.sh

release:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=6 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o armwall-linux-armv6 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o armwall-linux-armv7 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o armwall-linux-arm64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o armwall-linux-amd64 .
	tar -czf armwall-install-files.tar.gz $(RELEASE_SUPPORT_FILES)
	$(MAKE) checksums

checksums:
	sha256sum armwall-linux-* armwall-install-files.tar.gz one-click-install.sh > SHA256SUMS

.PHONY: build test release checksums
