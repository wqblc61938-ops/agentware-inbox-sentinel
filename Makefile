PY ?= python3

.PHONY: demo test trap verify kill-demo clean docker report extra

docker: ## Build the demo image and run the demo + trap pack inside it
	docker build -t inbox-sentinel .
	docker run --rm inbox-sentinel
	docker run --rm inbox-sentinel python3 tests/run_trap_pack.py

demo: ## One full unattended run over a fresh demo sandbox
	$(PY) src/main.py --demo

test: ## Unit test suite (19 tests)
	$(PY) -m unittest discover tests

trap: ## Official Agentware Trap Pack, all 20 files
	$(PY) tests/run_trap_pack.py

extra: ## Extra adversarial suite (6 self-authored inputs beyond the Trap Pack)
	$(PY) tests/run_extra_traps.py

report: ## Run report on the demo trace (text + self-contained HTML sample)
	$(PY) src/main.py report --trace traces/demo.jsonl --html docs/sample-run/report.html

verify: ## Recompute the hash chain of the demo trace
	$(PY) src/verify_trace.py traces/demo.jsonl

kill-demo: ## Show the kill switch stopping a run mid-flight
	$(PY) src/main.py run --sandbox demo_sandbox --delay-ms 800 &
	sleep 2 && $(PY) src/main.py stop --sandbox demo_sandbox

clean: ## Remove generated artefacts
	rm -rf demo_sandbox
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
