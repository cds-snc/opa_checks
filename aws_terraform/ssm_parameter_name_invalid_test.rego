package tests

import rego.v1

import data.main as main

# Test cases for SSM parameter names not starting with 'aws' or 'ssm'

test_ssm_name_starts_with_aws if {
	# Expected to produce a violation message
	r := main.deny_ssm_name_that_starts_with_aws_or_ssm with input as {"resource_changes": [{
		"type": "aws_ssm_parameter",
		"change": {"after": {"name": "aws_param_name"}},
	}]}

	count(r) == 1
	r[_] == "SSM parameter name 'aws_param_name' should not start with 'aws' or 'ssm' (case-insensitive)"
}

test_ssm_name_starts_with_ssm if {
	# Expected to produce a violation message
	r := main.deny_ssm_name_that_starts_with_aws_or_ssm with input as {"resource_changes": [{
		"type": "aws_ssm_parameter",
		"change": {"after": {"name": "ssm_param_name"}},
	}]}

	count(r) == 1
	r[_] == "SSM parameter name 'ssm_param_name' should not start with 'aws' or 'ssm' (case-insensitive)"
}

test_ssm_name_starts_with_aws_caps if {
	# Expected to produce a violation message
	r := main.deny_ssm_name_that_starts_with_aws_or_ssm with input as {"resource_changes": [{
		"type": "aws_ssm_parameter",
		"change": {"after": {"name": "AWS_param_name"}},
	}]}

	count(r) == 1
	r[_] == "SSM parameter name 'AWS_param_name' should not start with 'aws' or 'ssm' (case-insensitive)"
}

test_ssm_name_starts_with_ssm_caps if {
	# Expected to produce a violation message
	r := main.deny_ssm_name_that_starts_with_aws_or_ssm with input as {"resource_changes": [{
		"type": "aws_ssm_parameter",
		"change": {"after": {"name": "SSM_param_name"}},
	}]}

	count(r) == 1
	r[_] == "SSM parameter name 'SSM_param_name' should not start with 'aws' or 'ssm' (case-insensitive)"
}

test_ssm_name_does_not_start_with_aws_or_ssm if {
	# Expected not to produce a violation message
	r := main.deny_ssm_name_that_starts_with_aws_or_ssm with input as {"resource_changes": [{
		"type": "aws_ssm_parameter",
		"change": {"after": {"name": "param_name"}},
	}]}

	count(r) == 0
}

test_ssm_name_starts_with_other if {
	# Expected not to produce a violation message
	r := main.deny_ssm_name_that_starts_with_aws_or_ssm with input as {"resource_changes": [{
		"type": "aws_ssm_parameter",
		"change": {"after": {"name": "other_param_name"}},
	}]}

	count(r) == 0
}

test_ssm_name_is_empty if {
	# Expected not to produce a violation message
	r := main.deny_ssm_name_that_starts_with_aws_or_ssm with input as {"resource_changes": [{
		"type": "aws_ssm_parameter",
		"change": {"after": {"name": ""}},
	}]}

	count(r) == 0
}

test_broken_plan if {
	# Expected not to produce a violation message
	r := main.deny_ssm_name_that_starts_with_aws_or_ssm with input as {"resource_changes": [
		{
			"type": "aws_ssm_parameter",
			"change": {"after": {"name": "ENVIRONMENT_VARIABLES"}},
		},
		{
			"type": "aws_kinesis_firehose_delivery_stream",
			"change": {"after": {"name": "aws-waf-logs-scan-files"}},
		},
	]}

	count(r) == 0
}

test_ssm_name_starts_with_mixed_case if {
	r := main.deny_ssm_name_that_starts_with_aws_or_ssm with input as {"resource_changes": [
		{
			"type": "aws_ssm_parameter",
			"change": {"after": {"name": "Aws_param_name"}},
		},
		{
			"type": "aws_ssm_parameter",
			"change": {"after": {"name": "sSm_param_name"}},
		},
	]}

	count(r) == 2
	r["SSM parameter name 'Aws_param_name' should not start with 'aws' or 'ssm' (case-insensitive)"]
	r["SSM parameter name 'sSm_param_name' should not start with 'aws' or 'ssm' (case-insensitive)"]
}
