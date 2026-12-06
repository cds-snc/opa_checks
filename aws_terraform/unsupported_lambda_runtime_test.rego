package tests

import rego.v1

import data.main as main

test_valid_runtime if {
	r := main.deny_invalid_runtime with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_lambda_function",
		"change": {"after": {"package_type": "Zip", "runtime": "python3.11"}},
	}]}

	count(r) == 0
}

test_invalid_runtime if {
	r := main.deny_invalid_runtime with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_lambda_function",
		"change": {"after": {"package_type": "Zip", "runtime": "python2.7"}},
	}]}

	r[_] == "Lambda function has invalid runtime: [\"foo\"]"
	count(r) == 1
}

test_container_runtime if {
	r := main.deny_invalid_runtime with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_lambda_function",
		"change": {"after": {"package_type": "Image", "runtime": ""}},
	}]}

	count(r) == 0
}

test_newly_supported_runtimes if {
	r := main.deny_invalid_runtime with input as {"resource_changes": [
		{
			"address": "ruby",
			"type": "aws_lambda_function",
			"change": {"after": {"package_type": "Zip", "runtime": "ruby3.4"}},
		},
		{
			"address": "java",
			"type": "aws_lambda_function",
			"change": {"after": {"package_type": "Zip", "runtime": "java11"}},
		},
	]}

	count(r) == 0
}

test_deprecated_runtimes if {
	r := main.deny_invalid_runtime with input as {"resource_changes": [
		{
			"address": "go",
			"type": "aws_lambda_function",
			"change": {"after": {"package_type": "Zip", "runtime": "go1.x"}},
		},
		{
			"address": "node",
			"type": "aws_lambda_function",
			"change": {"after": {"package_type": "Zip", "runtime": "nodejs18.x"}},
		},
	]}

	r["Lambda function has invalid runtime: [\"go\"]"]
	r["Lambda function has invalid runtime: [\"node\"]"]
	count(r) == 2
}

test_invalid_runtime_mixed_resources if {
	r := main.deny_invalid_runtime with input as {"resource_changes": [
		{
			"address": "not_function",
			"type": "aws_lambda_layer_version",
			"change": {"after": {"package_type": "Zip", "runtime": "nodejs12.x"}},
		},
		{
			"address": "image",
			"type": "aws_lambda_function",
			"change": {"after": {"package_type": "Image", "runtime": null}},
		},
		{
			"address": "good",
			"type": "aws_lambda_function",
			"change": {"after": {"package_type": "Zip", "runtime": "python3.13"}},
		},
		{
			"address": "bad",
			"type": "aws_lambda_function",
			"change": {"after": {"package_type": "Zip", "runtime": "nodejs12.x"}},
		},
	]}

	r == {"Lambda function has invalid runtime: [\"bad\"]"}
}
