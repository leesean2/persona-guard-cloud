# Thin wrappers around scripts/dev.sh (Docker-based, identical on every OS and to CI).
.PHONY: fmt fmt-fix lint test db-test check

fmt:
	./scripts/dev.sh fmt

fmt-fix:
	./scripts/dev.sh fmt-fix

lint:
	./scripts/dev.sh lint

test:
	./scripts/dev.sh test

db-test:
	./scripts/dev.sh db-test

check:
	./scripts/dev.sh check
