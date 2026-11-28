PROJECT_NAME := "passkey"
PKG := "github.com/egregors/$(PROJECT_NAME)/v2"
PKG_LIST := $(shell go list ${PKG}/... | grep -v /vendor/)
GO_FILES := $(shell find . -name '*.go' | grep -v /vendor/ | grep -v _test.go)
GOLANGCI_LINT_VERSION := $(shell tr -d '[:space:]' < .golangci-lint-version)
GOLANGCI_LINT_VERSION_NUMBER := $(patsubst v%,%,$(GOLANGCI_LINT_VERSION))

## Common tasks

.PHONY: lint
lint: ## Lint the files
	@command -v golangci-lint >/dev/null || { echo "golangci-lint is not installed; run 'make install-lint'"; exit 1; }
	@test "$$(golangci-lint version --short)" = "$(GOLANGCI_LINT_VERSION_NUMBER)" || { \
		echo "golangci-lint $(GOLANGCI_LINT_VERSION_NUMBER) is required; run 'make install-lint'"; \
		exit 1; \
	}
	golangci-lint run ./... --timeout 1m -c .golangci.yml

.PHONY: install-lint
install-lint: ## Install the pinned golangci-lint version
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

.PHONY: test
test: ## Run unittests
	@go test -short ${PKG_LIST} -count=1
	@go -C _example test -short ./... -count=1

.PHONY: run
run:  ## Run example project
	@go -C _example run .

.PHONY: up
up:  ## Run example project with local SSL (self-signed certificate)
	@if [ ! -d "./_example/certs" ]; then \
		echo ">> Generating self-signed certificate"; \
		mkdir -p ./_example/certs; \
		openssl req -x509 -newkey rsa:4096 -nodes -keyout traefik.localhost.key -out traefik.localhost.crt -days 365 -subj "/CN=localhost"; \
		mv traefik.localhost.key traefik.localhost.crt ./_example/certs; \
	fi
	@echo ">> Running example";
	@docker-compose -f ./_example/docker-compose.yml up --build

.PHONY: gen
gen:  ## Generate mocks
	@mockery

.PHONY: update-go-deps
update-go-deps:  ## Updating Go dependencies
	@echo ">> updating Go dependencies"
	@for m in $$(go list -mod=readonly -m -f '{{ if and (not .Indirect) (not .Main)}}{{.Path}}{{end}}' all); do \
		go get $$m; \
	done
	go mod tidy
ifneq (,$(wildcard vendor))
	go work vendor
endif

## Help

.PHONY: help
help:  ## Show help message
	@IFS=$$'\n' ; \
	help_lines=(`fgrep -h "##" $(MAKEFILE_LIST) | fgrep -v fgrep | sed -e 's/\\$$//' | sed -e 's/##/:/'`); \
	printf "%s\n\n" "Usage: make [task]"; \
	printf "%-20s %s\n" "task" "help" ; \
	printf "%-20s %s\n" "------" "----" ; \
	for help_line in $${help_lines[@]}; do \
		IFS=$$':' ; \
		help_split=($$help_line) ; \
		help_command=`echo $${help_split[0]} | sed -e 's/^ *//' -e 's/ *$$//'` ; \
		help_info=`echo $${help_split[2]} | sed -e 's/^ *//' -e 's/ *$$//'` ; \
		printf '\033[36m'; \
		printf "%-20s %s" $$help_command ; \
		printf '\033[0m'; \
		printf "%s\n" $$help_info; \
	done
