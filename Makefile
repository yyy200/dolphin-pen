.PHONY: install test test-integration lint scan

install:
	pip install -e ".[dev]"

test:
	pytest tests/unit -v

test-integration:
	LOCALSCAN_RUN_INTEGRATION=1 pytest tests/integration -v

lint:
	ruff check localscan/
	mypy --strict localscan/

scan:
	localscan scan --target localhost:$(PORT)
