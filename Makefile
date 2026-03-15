.PHONY: help clean clean-build clean-results clean-docker clean-all

help:
	@echo "Available targets:"
	@echo "  make clean         - remove lightweight local junk"
	@echo "  make clean-build   - remove Rust build cache"
	@echo "  make clean-results - remove generated test result bundles"
	@echo "  make clean-docker  - remove project Docker leftovers"
	@echo "  make clean-all     - remove build cache, results, and Docker leftovers"

clean:
	@./scripts/cleanup.sh

clean-build:
	@./scripts/cleanup.sh --build

clean-results:
	@./scripts/cleanup.sh --results

clean-docker:
	@./scripts/cleanup.sh --docker

clean-all:
	@./scripts/cleanup.sh --all
