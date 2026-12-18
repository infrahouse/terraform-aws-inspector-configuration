.DEFAULT_GOAL := help

TEST_REGION="us-east-1"
TEST_ROLE="arn:aws:iam::784892938768:role/inspector-configuration-tester"
# In this order: the unit tests, which need no AWS, the module's test, then the finding-shape test. Under -x a
# failure in the unit tests builds nothing in AWS, and one in the module's test builds nothing for the
# finding-shape test.
UNIT_TESTS=tests/test_check_finding_shape.py tests/test_module_source.py tests/test_architecture_diagram.py \
	tests/test_examples.py tests/test_install_hooks.py
TESTS=${UNIT_TESTS} tests/test_module.py tests/test_finding_shape.py
# The Region of `make test-evidence` and `make test-evidence-destroy`. Its kept run leaves Inspector on for up to
# a day and a half, so it doesn't run in TEST_REGION, where CI's runs would fail on it.
EVIDENCE_REGION ?= us-east-2
# Where `make test-evidence` writes the evidence. Empty: a new temporary directory, whose path it logs.
EVIDENCE_DIR ?=
# How many minutes `make test-evidence` waits for the image's finding to show the image in use, failing at the limit.
# 0, the default: it records the in-use data and keeps what it made, and the check with --require-in-use, repeated
# for up to 36 hours, is the wait (docs/testing.md, "The in-use evidence run").
IN_USE_WAIT ?= 0

define PRINT_HELP_PYSCRIPT
import re, sys

for line in sys.stdin:
    match = re.match(r'^([a-zA-Z_-]+):.*?## (.*)$$', line)
    if match:
        target, help = match.groups()
        print("%-40s %s" % (target, help))
endef
export PRINT_HELP_PYSCRIPT

help: install-hooks
	@python -c "$$PRINT_HELP_PYSCRIPT" < Makefile

# Each hook is removed first: where .git/hooks/pre-commit is a symlink to hooks/pre-commit, as the coding
# standard's example makes it, printf would write through it.
.PHONY: install-hooks
install-hooks:  ## Install repo hooks
	@echo "Checking and installing hooks"
	@test -d .git/hooks || (echo "Looks like you are not in a Git repo" ; exit 1)
	@test -f hooks/pre-commit && \
		rm -f .git/hooks/pre-commit && \
		printf '#!/bin/sh\nexec bash hooks/pre-commit\n' > .git/hooks/pre-commit && \
		chmod +x .git/hooks/pre-commit || true
	@test -f hooks/commit-msg && \
		rm -f .git/hooks/commit-msg && \
		printf '#!/bin/sh\nexec bash hooks/commit-msg "$$@"\n' > .git/hooks/commit-msg && \
		chmod +x .git/hooks/commit-msg || true


.PHONY: test
test: test-clean  ## Run the tests and destroy their resources (CI runs this)

.PHONY: test-keep
test-keep:  ## Run the tests and keep resources
	pytest -xvvs \
		--aws-region=${TEST_REGION} \
		--test-role-arn=${TEST_ROLE} \
		--keep-after \
		${TESTS}

.PHONY: test-clean
test-clean:  ## Run the tests and destroy resources
	pytest -xvvs \
		--aws-region=${TEST_REGION} \
		--test-role-arn=${TEST_ROLE} \
		${TESTS}

# Run it in a clone and a virtualenv of its own: a second run there would read the kept run's Terraform state.
.PHONY: test-evidence
test-evidence:  ## Run the finding-shape test in EVIDENCE_REGION and keep what it made, for the in-use data
	pytest -xvvs \
		--aws-region=${EVIDENCE_REGION} \
		--test-role-arn=${TEST_ROLE} \
		--keep-after \
		--in-use-wait=${IN_USE_WAIT} \
		$(if ${EVIDENCE_DIR},--evidence-dir=${EVIDENCE_DIR}) \
		tests/test_check_finding_shape.py tests/test_finding_shape.py

.PHONY: test-evidence-destroy
test-evidence-destroy:  ## Destroy what make test-evidence kept, and check that EVIDENCE_REGION is empty
	python -m tests.destroy_kept_run \
		--aws-region=${EVIDENCE_REGION} \
		--test-role-arn=${TEST_ROLE}

.PHONY: bootstrap
bootstrap: install-hooks ## bootstrap the development environment
	pip install -U "pip ~= 25.2"
	pip install -U "setuptools ~= 80.9"
	pip install -r requirements.txt

.PHONY: clean
clean: ## clean the repo from cruft
	rm -rf .pytest_cache
	find . -name '.terraform' -exec rm -fr {} +

.PHONY: fmt
fmt: format

.PHONY: format
format:  ## Use terraform fmt to format all files in the repo
	@echo "Formatting terraform files"
	terraform fmt -recursive
	black tests scripts docs/assets

.PHONY: docs
docs: ## Build the documentation site into site/, failing on any warning
	mkdocs build --strict

.PHONY: lint
lint:  ## Lint the module
	@echo "Check code style"
	black --check tests scripts docs/assets
	terraform fmt -check -recursive
	python docs/assets/architecture.py --check

# Internal function to handle version release
# Args: $(1) = major|minor|patch
define do_release
	@echo "Checking if git-cliff is installed..."
	@command -v git-cliff >/dev/null 2>&1 || { \
		echo ""; \
		echo "Error: git-cliff is not installed."; \
		echo ""; \
		echo "Please install it using one of the following methods:"; \
		echo ""; \
		echo "  Cargo (Rust):"; \
		echo "    cargo install git-cliff"; \
		echo ""; \
		echo "  Arch Linux:"; \
		echo "    pacman -S git-cliff"; \
		echo ""; \
		echo "  Homebrew (macOS/Linux):"; \
		echo "    brew install git-cliff"; \
		echo ""; \
		echo "  From binary (Linux/macOS/Windows):"; \
		echo "    https://github.com/orhun/git-cliff/releases"; \
		echo ""; \
		echo "For more installation options, see: https://git-cliff.org/docs/installation"; \
		echo ""; \
		exit 1; \
	}
	@echo "Checking if bumpversion is installed..."
	@command -v bumpversion >/dev/null 2>&1 || { \
		echo ""; \
		echo "Error: bumpversion is not installed."; \
		echo ""; \
		echo "Please install it using:"; \
		echo "  make bootstrap"; \
		echo ""; \
		exit 1; \
	}
	@BRANCH=$$(git rev-parse --abbrev-ref HEAD); \
	if [ "$$BRANCH" != "main" ]; then \
		echo "Error: You must be on the 'main' branch to release."; \
		echo "Current branch: $$BRANCH"; \
		exit 1; \
	fi; \
	CURRENT=$$(grep ^current_version .bumpversion.cfg | head -1 | cut -d= -f2 | tr -d ' '); \
	echo "Current version: $$CURRENT"; \
	MAJOR=$$(echo $$CURRENT | cut -d. -f1); \
	MINOR=$$(echo $$CURRENT | cut -d. -f2); \
	PATCH=$$(echo $$CURRENT | cut -d. -f3); \
	if [ "$(1)" = "major" ]; then \
		NEW_VERSION=$$((MAJOR + 1)).0.0; \
	elif [ "$(1)" = "minor" ]; then \
		NEW_VERSION=$$MAJOR.$$((MINOR + 1)).0; \
	elif [ "$(1)" = "patch" ]; then \
		NEW_VERSION=$$MAJOR.$$MINOR.$$((PATCH + 1)); \
	fi; \
	echo "New version will be: $$NEW_VERSION"; \
	printf "Continue? (y/n) "; \
	read -r REPLY; \
	case "$$REPLY" in \
		[Yy]|[Yy][Ee][Ss]) \
			echo "Updating CHANGELOG.md with git-cliff..."; \
			git cliff --unreleased --tag $$NEW_VERSION --prepend CHANGELOG.md; \
			git add CHANGELOG.md; \
			git commit -m "chore: update CHANGELOG for $$NEW_VERSION"; \
			echo "Bumping version with bumpversion..."; \
			bumpversion --new-version $$NEW_VERSION \
				--message "chore: bump version to {new_version}" patch; \
			echo ""; \
			echo "Released version $$NEW_VERSION"; \
			echo ""; \
			echo "Next steps:"; \
			echo "  git push && git push --tags"; \
			;; \
		*) \
			echo "Release cancelled"; \
			;; \
	esac
endef

.PHONY: release-patch
release-patch: ## Release a patch version (x.x.PATCH)
	$(call do_release,patch)

.PHONY: release-minor
release-minor: ## Release a minor version (x.MINOR.0)
	$(call do_release,minor)

.PHONY: release-major
release-major: ## Release a major version (MAJOR.0.0)
	$(call do_release,major)
