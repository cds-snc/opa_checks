package main

import rego.v1

# A Lambda function created (or replaced) in this plan without `publish = true`
# only has $LATEST, so an alias pointing at a numbered version will fail to apply.
lambda_function_without_published_versions(change) if {
	change.type == "aws_lambda_function"
	"create" in change.change.actions
	not change.change.after_unknown.publish == true
	not change.change.after.publish == true
}

lambda_alias_functions(alias) := lambda_alias_functions_by_name(alias) | lambda_alias_functions_by_reference(alias)

lambda_alias_functions_by_name(alias) := {function |
	some function in input.resource_changes
	function.type == "aws_lambda_function"
	function.change.after.function_name == alias.change.after.function_name
} if {
	is_string(alias.change.after.function_name)
} else := set()

# The alias' function_name is unknown when it references the ARN of a function
# created in the same plan, so fall back to the configuration reference.
lambda_alias_functions_by_reference(alias) := {function |
	[prefix, config] := config_resources[config_address(alias.address)]
	some ref in config.expressions.function_name.references
	regex.match(`^aws_lambda_function\.[^.]+$`, ref)
	some function in input.resource_changes
	config_address(function.address) == concat("", [prefix, ref])
} if {
	not is_string(object.get(alias.change.after, "function_name", null))
} else := set()

lambda_alias_missing_version contains alias.address if {
	some alias in input.resource_changes
	alias.type == "aws_lambda_alias"
	version := alias.change.after.function_version
	is_string(version)
	version != "$LATEST"
	some function in lambda_alias_functions(alias)
	lambda_function_without_published_versions(function)
}

deny_lambda_alias_missing_version contains msg if {
	some address in lambda_alias_missing_version
	msg := sprintf("Lambda alias points to a function version that will not exist: %v", [[address]])
}
