PYTHON := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.PHONY: replay benchmark recover guac-queries

.DEFAULT_GOAL := replay

replay:
	$(PYTHON) scripts/run_ablation.py

benchmark:
	$(PYTHON) scripts/run_benchmark.py

recover:
	$(PYTHON) scripts/recover_graphs.py

guac-queries:
	fish guac/run_queries.fish
