PYTHON ?= python3
VENV ?= .venv
RUN := $(VENV)/bin/python

.PHONY: setup test demo run lint

setup:
	$(PYTHON) -m venv $(VENV)
	$(RUN) -m pip install -e '.[dev]'

test:
	$(RUN) -m pytest
	$(RUN) -m ruff check .

lint:
	$(RUN) -m ruff check .

demo:
	$(RUN) -m tde run --demo

run:
	$(RUN) -m tde run
