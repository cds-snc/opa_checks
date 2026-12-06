package main

import input as tfplan

# Violation message
deny_ssm_name_that_starts_with_aws_or_ssm[msg] {
	resource := tfplan.resource_changes[_]
	resource.type == "aws_ssm_parameter"
	name := resource.change.after.name
	lower_name := lower(name)
	any([startswith(lower_name, "aws"), startswith(lower_name, "ssm")])
	msg = sprintf("SSM parameter name '%s' should not start with 'aws' or 'ssm' (case-insensitive)", [name])
}
