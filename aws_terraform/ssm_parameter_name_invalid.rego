package main

import rego.v1

import input as tfplan

# Violation message
deny_ssm_name_that_starts_with_aws_or_ssm contains msg if {
	resource := tfplan.resource_changes[_]
	resource.type == "aws_ssm_parameter"
	name := resource.change.after.name
	lower_name := lower(name)
	startswith(lower_name, ["aws", "ssm"][_])
	msg = sprintf("SSM parameter name '%s' should not start with 'aws' or 'ssm' (case-insensitive)", [name])
}
