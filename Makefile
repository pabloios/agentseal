.PHONY: install test typecheck build ci clean

install:
	pnpm install --frozen-lockfile

test:
	pnpm test

typecheck:
	pnpm typecheck

build:
	pnpm build

ci: typecheck test build

clean:
	rm -rf packages/*/dist coverage
