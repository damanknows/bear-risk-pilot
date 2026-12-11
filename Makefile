PYTHON := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.PHONY: replay audit test verify verify-portable benchmark recover guac-queries

.DEFAULT_GOAL := replay

replay:
	$(PYTHON) scripts/run_ablation.py

audit:
	$(PYTHON) -m bear_audit.audit_pipeline

test:
	$(PYTHON) -m unittest discover -s tests -v

verify: replay audit test
	$(PYTHON) -m bear_audit.audit_pipeline --verify-only

verify-portable: replay test
	$(PYTHON) -m bear_audit.audit_pipeline --portable
	$(PYTHON) -m bear_audit.audit_pipeline --verify-only --portable

benchmark:
	$(PYTHON) scripts/run_benchmark.py

recover:
	$(PYTHON) scripts/recover_graphs.py

guac-queries:
	fish guac/run_queries.fish
