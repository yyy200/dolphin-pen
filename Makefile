.PHONY: install test test-integration lint scan

install:
	pip install -e ".[dev]"

test:
	pytest tests/unit -v

test-integration:
	DOLPHIN_PEN_RUN_INTEGRATION=1 pytest tests/integration -v

lint:
	ruff check dolphin_pen/
	mypy --strict dolphin_pen/

scan:
	dolphin-pen scan --target localhost:$(PORT)
