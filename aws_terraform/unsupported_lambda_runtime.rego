package main

import rego.v1

# Runtimes listed as supported (not deprecated) at
# https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
valid_runtimes := {
	"dotnet10",
	"java8.al2",
	"java8.al2023",
	"java11",
	"java11.al2023",
	"java17",
	"java17.al2023",
	"java21",
	"java25",
	"nodejs22.x",
	"nodejs24.x",
	"nodejs26.x",
	"provided.al2023",
	"python3.11",
	"python3.12",
	"python3.13",
	"python3.14",
	"python3.15",
	"ruby3.3",
	"ruby3.4",
	"ruby4.0",
}

# Existing functions that are not being changed (no-op, read or delete) are not
# checked, so a runtime deprecation does not fail every plan.
lambda_runtime_checked_actions := {"create", "update"}

lambdas_with_invalid_runtimes[r] := resources if {
	changes := input.resource_changes[r]
	resources := [resource |
		resource := changes.address
		changes.type == "aws_lambda_function"
		lambda_runtime_checked_actions[changes.change.actions[_]]
		changes.change.after.package_type == "Zip"
		not valid_runtimes[changes.change.after.runtime]
	]
}

deny_invalid_runtime contains msg if {
	resources := lambdas_with_invalid_runtimes[_]
	resources != []
	msg := sprintf("Lambda function has invalid runtime: %v", [resources])
}
