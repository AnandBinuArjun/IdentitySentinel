.PHONY: help test test-unit test-integration test-security test-e2e api worker web compose-up compose-down migrate seed

help:
	@echo "IdentitySentinel Developer Commands:"
	@echo "  make test              - Run full pytest verification matrix"
	@echo "  make test-unit         - Run unit tests"
	@echo "  make test-integration  - Run tenant RLS & connector integration tests"
	@echo "  make test-security     - Run IDOR, SSRF, SoD, RBAC & audit tamper security tests"
	@echo "  make test-e2e          - Run end-to-end workflow tests"
	@echo "  make api               - Start FastAPI backend on port 8000"
	@echo "  make web               - Start Next.js frontend console on port 3000"
	@echo "  make compose-up        - Start local Docker Compose stack"
	@echo "  make compose-down      - Stop local Docker Compose stack"

test:
	python -m pytest -v

test-unit:
	python -m pytest tests/unit -v

test-integration:
	python -m pytest tests/integration -v

test-security:
	python -m pytest tests/security -v

test-e2e:
	python -m pytest tests/e2e -v

api:
	python -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000 --reload

worker:
	python -m apps.worker.tasks

web:
	cd apps/web && npm.cmd run dev

compose-up:
	docker compose -f compose.yaml up -d --build

compose-down:
	docker compose -f compose.yaml down -v
