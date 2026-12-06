package tests

import rego.v1

import data.main as main

alias_test_function(actions, after) := {
	"address": "aws_lambda_function.api",
	"type": "aws_lambda_function",
	"change": {
		"actions": actions,
		"after": object.union({"function_name": "api", "publish": false}, after),
		"after_unknown": {"version": true},
	},
}

alias_test_alias(after) := {
	"address": "aws_lambda_alias.live",
	"type": "aws_lambda_alias",
	"change": {
		"actions": ["create"],
		"after": object.union({"function_name": "api", "function_version": "1", "name": "live"}, after),
		"after_unknown": {},
	},
}

test_alias_to_version_of_new_unpublished_function if {
	r := main.deny_lambda_alias_missing_version with input as {"resource_changes": [
		{"address": "aws_s3_bucket.foo", "type": "aws_s3_bucket", "change": {"actions": ["create"], "after": {"function_version": "1"}}},
		alias_test_function(["create"], {}),
		alias_test_alias({}),
	]}

	r == {"Lambda alias points to a function version that will not exist: [\"aws_lambda_alias.live\"]"}
}

test_alias_to_version_of_replaced_function_without_publish_attribute if {
	function := json.remove(alias_test_function(["delete", "create"], {}), ["change/after/publish"])
	r := main.deny_lambda_alias_missing_version with input as {"resource_changes": [function, alias_test_alias({})]}

	count(r) == 1
}

test_alias_to_version_of_new_published_function if {
	r := main.deny_lambda_alias_missing_version with input as {"resource_changes": [
		alias_test_function(["create"], {"publish": true}),
		alias_test_alias({}),
	]}

	count(r) == 0
}

test_alias_to_latest_of_new_unpublished_function if {
	r := main.deny_lambda_alias_missing_version with input as {"resource_changes": [
		alias_test_function(["create"], {}),
		alias_test_alias({"function_version": "$LATEST"}),
	]}

	count(r) == 0
}

test_alias_to_existing_function if {
	r := main.deny_lambda_alias_missing_version with input as {"resource_changes": [
		alias_test_function(["update"], {}),
		alias_test_alias({}),
	]}

	count(r) == 0
}

test_alias_with_unknown_version if {
	alias := json.patch(alias_test_alias({}), [
		{"op": "remove", "path": "/change/after/function_version"},
		{"op": "add", "path": "/change/after_unknown/function_version", "value": true},
	])
	r := main.deny_lambda_alias_missing_version with input as {"resource_changes": [alias_test_function(["create"], {}), alias]}

	count(r) == 0
}

test_alias_with_unknown_publish if {
	function := json.patch(alias_test_function(["create"], {}), [
		{"op": "remove", "path": "/change/after/publish"},
		{"op": "add", "path": "/change/after_unknown/publish", "value": true},
	])
	r := main.deny_lambda_alias_missing_version with input as {"resource_changes": [function, alias_test_alias({})]}

	count(r) == 0
}

test_alias_to_other_function if {
	r := main.deny_lambda_alias_missing_version with input as {"resource_changes": [
		alias_test_function(["create"], {}),
		alias_test_alias({"function_name": "other"}),
	]}

	count(r) == 0
}

alias_test_module_input(function_publish) := {
	"resource_changes": [
		{
			"address": "module.api[0].aws_lambda_function.api",
			"type": "aws_lambda_function",
			"change": {
				"actions": ["create"],
				"after": {"function_name": "api", "publish": function_publish},
				"after_unknown": {"arn": true},
			},
		},
		{
			"address": "module.api[0].aws_lambda_alias.live",
			"type": "aws_lambda_alias",
			"change": {
				"actions": ["create"],
				"after": {"function_version": "1", "name": "live"},
				"after_unknown": {"function_name": true},
			},
		},
	],
	"configuration": {"root_module": {"module_calls": {"api": {"module": {"resources": [
		{"address": "aws_lambda_function.api", "type": "aws_lambda_function", "expressions": {}},
		{
			"address": "aws_lambda_alias.live",
			"type": "aws_lambda_alias",
			"expressions": {
				"function_name": {"references": ["aws_lambda_function.api.arn", "aws_lambda_function.api"]},
				"function_version": {"constant_value": "1"},
			},
		},
	]}}}}},
}

test_alias_with_unknown_function_name_in_module if {
	r := main.deny_lambda_alias_missing_version with input as alias_test_module_input(false)

	r == {"Lambda alias points to a function version that will not exist: [\"module.api[0].aws_lambda_alias.live\"]"}
}

test_alias_with_unknown_function_name_in_module_published if {
	r := main.deny_lambda_alias_missing_version with input as alias_test_module_input(true)

	count(r) == 0
}
