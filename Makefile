.PHONY: fmt fmt-ci check generate-plan default test test-plan test-plan-ci update-plan-expected

PLAN_EXPECTED := ./test_inputs/expected_results.txt
# Sorted FAIL/WARN findings for the plan fixture. conftest's exit code is checked
# (it only fails on errors with --no-fail) so a broken run can't look like an
# empty result, and LC_ALL=C keeps the order independent of the locale.
PLAN_RESULTS = results=$$(conftest test ./test_inputs/test.json -p ./aws_terraform --no-color --no-fail) \
	|| { echo "❌ conftest failed" >&2; exit 1; }; \
	printf '%s\n' "$$results" | grep -E '^(FAIL|WARN) ' | LC_ALL=C sort

default:
	@echo "fmt    -- auto format all rego files"
	@echo "fmt-ci -- list files that aren't formatted"
	@echo "check  -- compile all rego files in strict mode"
	@echo "generate-plan -- generate a plan for the changes"
	@echo "test   -- run opa tests"
	@echo "test-plan -- run opa tests with the plan"
	@echo "test-plan-ci -- compare plan results with $(PLAN_EXPECTED)"
	@echo "update-plan-expected -- regenerate $(PLAN_EXPECTED)"

fmt:
	@echo 📝 formatting rego files
	@opa fmt . -w

fmt-ci:
	@opa fmt . --list

check:
	@opa check --strict ./aws_terraform

generate-plan:
	cd ./test_inputs && \
	terraform init && \
	terraform plan -no-color -out plan.out && \
	terraform show -json plan.out > test.json

test:
	@opa test -v ./aws_terraform

test-plan:
	conftest test ./test_inputs/test.json -p ./aws_terraform

# test.json intentionally contains bad resources, so compare the exact set of
# FAIL/WARN findings against the committed expected results instead of the exit code.
test-plan-ci:
	@$(PLAN_RESULTS) | diff -u $(PLAN_EXPECTED) - \
		&& echo "✅ plan results match $(PLAN_EXPECTED)" \
		|| (echo "❌ plan results differ from $(PLAN_EXPECTED); run 'make update-plan-expected' if the change is intended" && exit 1)

update-plan-expected:
	@results=$$($(PLAN_RESULTS)) && [ -n "$$results" ] \
		&& printf '%s\n' "$$results" > $(PLAN_EXPECTED) \
		|| (echo "❌ no plan results; $(PLAN_EXPECTED) not updated" && exit 1)
