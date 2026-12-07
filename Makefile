# Convenience targets. Run `make help` for the list.
PY        ?= python3
ENV       ?= dev
TF        := terraform -chdir=terraform
TFVARS    := environments/$(ENV).tfvars

.PHONY: help install test lint fmt package tf-init tf-plan tf-apply tf-destroy ansible-deploy replay clean

help:  ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-16s %s\n", $$1, $$2}'

install:  ## Install Python development dependencies
	$(PY) -m pip install -r requirements-dev.txt

test:  ## Run unit tests
	$(PY) -m pytest -q

lint:  ## Lint Python and check Terraform formatting
	$(PY) -m ruff check src tests scripts
	$(TF) fmt -check -recursive

fmt:  ## Auto-format Terraform and fix Python lint issues
	$(TF) fmt -recursive
	$(PY) -m ruff check --fix src tests scripts

package:  ## Build the Lambda bundle locally (Terraform also does this on plan)
	mkdir -p terraform/.build
	cd src && zip -qr ../terraform/.build/csr-platform-local.zip . -x '*__pycache__*'

tf-init:  ## terraform init
	$(TF) init

tf-plan:  ## terraform plan for ENV (default dev)
	$(TF) plan -var-file=$(TFVARS) -out=tfplan

tf-apply:  ## terraform apply the saved plan
	$(TF) apply tfplan

tf-destroy:  ## Destroy the stack for ENV (dev only, requires protect_data=false)
	$(TF) destroy -var-file=$(TFVARS)

ansible-deploy:  ## Run the post-deploy playbook for ENV
	ansible-playbook ansible/playbooks/post_deploy.yml -e environment=$(ENV)

replay:  ## Replay a sample event into the deployed ingest function
	$(PY) scripts/replay_sample.py samples/cloudtrail_create_access_key.json \
		--function $$($(TF) output -raw ingest_function_name)

clean:  ## Remove build and cache artefacts
	rm -rf terraform/.build .pytest_cache .ruff_cache
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
