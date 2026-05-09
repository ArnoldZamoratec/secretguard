.PHONY: scan test install clean

scan:
	secretguard scan . --format plain

test:
	pytest

install:
	pip install -e .

clean:
	rm -rf .pytest_cache __pycache__
	rm -rf src/**/__pycache__ tests/__pycache__
	find . -name "*.pyc" -delete
