VENV ?= .venv
CONFIG ?= config.yaml
SERVICE_SCOPE ?= user
ifeq ($(OS),Windows_NT)
PYTHON ?= python
RUN := $(VENV)/Scripts/python.exe
else
PYTHON ?= python3
RUN := $(VENV)/bin/python
endif

.PHONY: setup test demo run lint install-service uninstall-service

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

install-service:
	$(RUN) -m tde --config "$(CONFIG)" service install --scope "$(SERVICE_SCOPE)"

uninstall-service:
	$(RUN) -m tde --config "$(CONFIG)" service uninstall --scope "$(SERVICE_SCOPE)"
