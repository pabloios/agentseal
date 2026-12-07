.PHONY: install test test-snapshot typecheck build ci clean

install:
	pnpm install --frozen-lockfile

test:
	pnpm test

test-snapshot:
	python3 -m unittest discover -s engine -p 'test_*.py' -v

typecheck:
	pnpm typecheck

build:
	pnpm build

ci: typecheck test test-snapshot build

clean:
	rm -rf packages/*/dist coverage
