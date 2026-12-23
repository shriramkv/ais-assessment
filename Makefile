PY ?= python3
.PHONY: run test serve score clean
run:    ; $(PY) run.py
test:   ; $(PY) run.py test
serve:  ; $(PY) run.py serve
score:  ; $(PY) run.py score
clean:  ; rm -rf .venv .pytest_cache; find . -name __pycache__ -type d -prune -exec rm -rf {} +
