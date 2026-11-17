MODEL ?= qwen2.5:1.5b
RUNS ?= 6
OUT ?= evidence/local/$(subst :,-,$(MODEL))
PYTHON ?= python
STRICT ?= --strict

.PHONY: test model replay assess clean

test:                ## offline tests, no model needed
	$(PYTHON) -m pytest -q tests

model:               ## pull the pinned model and check its digest (Ollama must be running)
	scripts/pull-model.sh $(MODEL)

replay:              ## replay every payload against the vulnerable app, then the hardened app
	mkdir -p $(OUT)
	MODEL=$(MODEL) PYTHON=$(PYTHON) scripts/replay-mode.sh vulnerable $(OUT)/vulnerable.json $(RUNS)
	MODEL=$(MODEL) PYTHON=$(PYTHON) scripts/replay-mode.sh hardened $(OUT)/hardened.json $(RUNS)

assess:              ## print the results table; fail if a report claim no longer holds
	$(PYTHON) -m attacks.assess $(OUT)/vulnerable.json $(OUT)/hardened.json $(STRICT) --out $(OUT)/summary.md
