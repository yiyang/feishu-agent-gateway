.PHONY: help install lint format typecheck test test-cov contract chaos bench loadtest serve docker-build docker-up docker-down k8s-render clean

PYTHON ?= python3
PIP ?= pip3
PORT ?= 8000

help:
	@echo "im-gateway engineering targets:"
	@echo "  make install       Install package with dev + postgres extras"
	@echo "  make lint          Run ruff lint"
	@echo "  make test          Run full pytest suite"
	@echo "  make test-cov      Run pytest with coverage gate (>=70%)"
	@echo "  make contract      Run channel adapter + agent profile contracts"
	@echo "  make chaos         Run persistent queue chaos recovery scenarios"
	@echo "  make bench         Run micro-benchmarks (real code paths)"
	@echo "  make loadtest      Loadtest local server /healthz (override URL=...)"
	@echo "  make docker-build  Build production Docker image"
	@echo "  make docker-up     Start docker compose stack"
	@echo "  make docker-down   Stop docker compose stack"

install:
	$(PIP) install -e ".[dev,postgres]"

lint:
	$(PYTHON) -m ruff check src tests

typecheck:
	$(PYTHON) -m mypy src/im_gateway

test:
	PYTHONPATH=src $(PYTHON) -m pytest -q -p no:pylama

test-cov:
	PYTHONPATH=src $(PYTHON) -m pytest -p no:pylama --cov=src/im_gateway --cov-report=term-missing --cov-fail-under=70

contract:
	$(PYTHON) -m im_gateway.cli contract-test

chaos:
	$(PYTHON) -m im_gateway.cli chaos-test

bench:
	$(PYTHON) -m im_gateway.cli benchmark

loadtest:
	PYTHONPATH=src $(PYTHON) -m im_gateway.cli loadtest --url $${URL:-http://127.0.0.1:$(PORT)} --path /healthz --method GET --requests 500 --concurrency 25

serve:
	PYTHONPATH=src $(PYTHON) -m im_gateway.cli serve

docker-build:
	docker build -f deploy/Dockerfile -t im-gateway:1.0.0 .

docker-up:
	docker compose up -d --build gateway

docker-down:
	docker compose down

k8s-render:
	kubectl kustomize deploy/k8s

clean:
	rm -rf build dist *.egg-info src/*.egg-info .pytest_cache .ruff_cache .mypy_cache htmlcov .coverage
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
