PYTHON ?= python3

.PHONY: help setup install-hooks scan check test audit sbom demo

help:
	@echo "setup          copy the example literal list into place (one time)"
	@echo "install-hooks  point git at scripts/hooks/ (content guard + push guard)"
	@echo "scan           run the forensic content scan over every tracked file"
	@echo "check          run every gate once (scan, controls, schemas)"
	@echo "test           run the test suite, including the positive controls"
	@echo "audit          pip-audit over the runtime dependencies locked in uv.lock (needs uv and pip-audit)"
	@echo "sbom           regenerate sbom.cdx.json (CycloneDX 1.5) from uv.lock (needs uv)"
	@echo "demo           the minimal working example"

setup:
	@if [ -f config/literals.json ]; then \
	    echo "config/literals.json already exists; leaving it alone"; \
	else \
	    cp config/literals.example.json config/literals.json; \
	    echo "config/literals.json created from the example (fictional entries)"; \
	fi

install-hooks:
	git config core.hooksPath scripts/hooks
	@echo "core.hooksPath -> scripts/hooks"

scan:
	$(PYTHON) scripts/scan_forensic.py --all

check:
	$(PYTHON) scripts/scan_forensic.py --all
	$(PYTHON) scripts/control_selfcheck.py
	$(PYTHON) scripts/ledger_gate.py --type negative_result --file ledger/negative_results.jsonl
	$(PYTHON) scripts/ledger_gate.py --type prereg --file examples/prereg.sample.json
	$(PYTHON) scripts/tautological_control_gate.py --audit

test:
	$(PYTHON) scripts/run_tests.py

audit:
	uv export --format requirements.txt --no-emit-project --no-hashes -o .audit-requirements.txt
	pip-audit -r .audit-requirements.txt --format json --disable-pip --no-deps

# The SBOM is uv's CycloneDX 1.5 export of uv.lock. The optional tool-vendor field in
# metadata.tools is dropped: it carries a company name, which the forensic scan's
# company-suffix rule rejects on the public surface. Components and dependencies are
# left exactly as uv wrote them.
sbom:
	uv export --format cyclonedx1.5 --no-hashes -o sbom.cdx.json
	$(PYTHON) -c "import json; p='sbom.cdx.json'; d=json.load(open(p)); [t.pop('vendor', None) for t in d.get('metadata', {}).get('tools', [])]; open(p, 'w').write(json.dumps(d, indent=2) + '\n')"

demo:
	sh examples/minimal/run.sh

dist:
	$(PYTHON) -m build

test-dist:
	$(PYTHON) scripts/verify_distribution.py

