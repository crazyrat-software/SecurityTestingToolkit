# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
SHELL := /bin/bash
REPO   ?= .

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | \
	 awk -F':.*?## ' '{printf "  \033[1m%-12s\033[0m %s\n", $$1, $$2}'

.PHONY: setup
setup: ## Pull upstream images and build the local ones
	./bin/sastkit update

.PHONY: build
build: ## Build only the locally-built images
	./bin/sastkit build

.PHONY: doctor
doctor: ## Check host prerequisites and image availability
	./bin/sastkit doctor

.PHONY: scan
scan: ## Scan REPO=<path> (defaults to the current directory)
	./bin/sastkit scan $(REPO)

.PHONY: ci
ci: ## Scan REPO with the gate CI should use
	./bin/sastkit scan $(REPO) --fail-on high --min-confidence 40

.PHONY: demo
demo: ## Scan the bundled vulnerable sample app
	./bin/sastkit scan examples/vuln-app

.PHONY: selftest
selftest: ## Assert every tool and category still contributes findings
	./bin/sastkit selftest

# `open` on macOS, `xdg-open` on Linux.
OPEN ?= $(shell command -v open 2>/dev/null || command -v xdg-open 2>/dev/null)

.PHONY: open
open: ## Open the last report for REPO
	@test -n "$(OPEN)" || { echo "no open/xdg-open found; the report is at $$(./bin/sastkit path $(REPO))/report.html"; exit 1; }
	$(OPEN) "$$(./bin/sastkit path $(REPO))/report.html"

.PHONY: pin
pin: ## Pin every image to a digest, for reproducible scans
	./bin/sastkit pin

.PHONY: unpin
unpin: ## Drop the pins and float back to config/sastkit.conf
	./bin/sastkit unpin

.PHONY: clean
clean: ## Remove cache volumes and REPO's results
	./bin/sastkit clean $(REPO)

.PHONY: test
test: ## Run every test that does not need Docker (seconds)
	tests/run.sh

.PHONY: check
check: lint test ## Lint and test — what CI runs on every push

.PHONY: lint
lint: ## Syntax-check every source file in the toolkit
	@for f in bin/sastkit lib/*.sh tools/*.sh tests/run.sh tests/shell/*.sh; do \
	   bash -n "$$f" || exit 1; done
	@python3 -m py_compile aggregator/aggregate.py
	@command -v shellcheck >/dev/null && \
	 shellcheck -S warning bin/sastkit lib/*.sh tools/*.sh tests/run.sh tests/shell/*.sh || \
	 echo "  (shellcheck not installed — skipped)"
	@echo "  syntax ok"
