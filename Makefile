PYTHON ?= python3

.PHONY: ci verify lab

ci:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .
	$(PYTHON) -m mypy
	$(PYTHON) -m pytest
	$(PYTHON) -m gha_permission_audit --fail-on high .github/workflows examples

verify: ci
	$(PYTHON) scripts/scan_public_corpus.py --check
	$(MAKE) lab

lab:
	sudo docker compose -f lab/compose.yaml up -d --build --remove-orphans
	sh lab/allow-icc.sh
	sudo docker compose -f lab/compose.yaml exec -T viveka-lab \
		gha-permission-audit /home/viveka/planted/web/changed-files-tag.yml --fail-on high; \
		test $$? -eq 1
	sudo docker compose -f lab/compose.yaml exec -T viveka-lab \
		python -c "import urllib.request; urllib.request.urlretrieve('http://viveka-web:8080/changed-files-tag.yml', '/tmp/from-web.yml')"
	sudo docker compose -f lab/compose.yaml exec -T viveka-lab \
		gha-permission-audit /tmp/from-web.yml --fail-on high; \
		test $$? -eq 1
	sudo docker compose -f lab/compose.yaml exec -T viveka-cl1 \
		python -c "import urllib.request; urllib.request.urlretrieve('http://viveka-web:8080/changed-files-tag.yml', '/tmp/from-web.yml')"
	sudo docker compose -f lab/compose.yaml exec -T viveka-cl1 \
		gha-permission-audit /tmp/from-web.yml --fail-on high; \
		test $$? -eq 1
