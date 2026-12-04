# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
SHELL := /bin/bash
TARGET ?=
SCAN   ?=

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | \
	 awk -F':.*?## ' '{printf "  \033[1m%-12s\033[0m %s\n", $$1, $$2}'

.PHONY: init
init: ## Build the local images, pull the public ones and verify every tool
	./bin/dastkit init

.PHONY: doctor
doctor: ## Check the host, the images and the tool registry
	./bin/dastkit doctor

.PHONY: tools
tools: ## List every tool in the registry and how it is planned
	./bin/dastkit tools

.PHONY: scan
scan: ## Scan TARGET=<ip|domain> (interactive)
	@test -n "$(TARGET)" || { echo "usage: make scan TARGET=example.com"; exit 1; }
	./bin/dastkit scan $(TARGET)

.PHONY: report
report: ## Re-render SCAN=<target> (the latest scan by default)
	./bin/dastkit report $(SCAN)

.PHONY: triage
triage: ## Claude triage of SCAN=<target> (reads report-full.html only)
	./bin/dastkit triage $(SCAN)

.PHONY: review
review: ## Claude review of SCAN=<target>'s captured tool output
	./bin/dastkit review $(SCAN)

.PHONY: selftest
selftest: ## Scan the bundled weak target and assert every web tool contributes
	./bin/dastkit selftest

.PHONY: pin
pin: ## Pin the pulled images to digests, for reproducible scans
	./bin/dastkit pin

.PHONY: unpin
unpin: ## Drop the pins and float back to the tags
	./bin/dastkit unpin

.PHONY: clean
clean: ## Remove leftover dastkit containers
	./bin/dastkit clean

# `open` on macOS, `xdg-open` on Linux.
OPEN ?= $(shell command -v open 2>/dev/null || command -v xdg-open 2>/dev/null)

.PHONY: open
open: ## Open the report for SCAN=<target>
	@test -n "$(SCAN)" || { echo "usage: make open SCAN=<target>  (see: ./bin/dastkit list)"; exit 1; }
	@test -n "$(OPEN)" || { echo "no open/xdg-open found; the report is at reports/$(SCAN)/latest/report.html"; exit 1; }
	$(OPEN) "reports/$(SCAN)/latest/report.html"

.PHONY: test
test: ## Run every test that does not need docker (seconds)
	tests/run.sh

.PHONY: check
check: lint test ## Lint and test — what CI runs on every push

.PHONY: lint
lint: ## Syntax-check every source file in the toolkit
	@for f in bin/dastkit tools/*.sh tests/run.sh tests/shell/*.sh; do \
	   bash -n "$$f" || exit 1; done
	@python3 -m py_compile report/aggregate.py triage/triage.py
	@command -v shellcheck >/dev/null && \
	 shellcheck -S warning bin/dastkit tools/*.sh tests/run.sh tests/shell/*.sh || \
	 echo "  (shellcheck not installed — skipped)"
	@echo "  syntax ok"
