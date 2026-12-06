package tests

import rego.v1

import data.main as main

test_valid_effect_deny if {
	r := main.deny_invalid_effect with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_iam_policy_document",
		"change": {"after": {"statement": [{"effect": "Deny"}]}},
	}]}

	count(r) == 0
}

test_valid_effect_allow if {
	r := main.deny_invalid_effect with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_iam_policy_document",
		"change": {"after": {"statement": [{"effect": "Allow"}]}},
	}]}

	count(r) == 0
}

test_invalid_effect if {
	r := main.deny_invalid_effect with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_iam_policy_document",
		"change": {"after": {"statement": [{"effect": "bar"}]}},
	}]}

	r[_] == "Policy document has invalid effect: [\"foo\"]"
	count(r) == 1
}

test_invalid_effect_in_later_statement if {
	r := main.deny_invalid_effect with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_iam_policy_document",
		"change": {"after": {"statement": [{"effect": "Allow"}, {"effect": "bar"}]}},
	}]}

	r[_] == "Policy document has invalid effect: [\"foo\"]"
	count(r) == 1
}

test_invalid_effect_resource_not_first if {
	r := main.deny_invalid_effect with input as {"resource_changes": [
		{
			"address": "bucket",
			"type": "aws_s3_bucket",
			"change": {"after": {}},
		},
		{
			"address": "foo",
			"type": "aws_iam_policy_document",
			"change": {"after": {"statement": [{"effect": "bar"}]}},
		},
	]}

	r[_] == "Policy document has invalid effect: [\"foo\"]"
	count(r) == 1
}

test_null_effect_is_ignored if {
	r := main.deny_invalid_effect with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_iam_policy_document",
		"change": {"after": {"statement": [{"effect": null}, {"effect": "Allow"}]}},
	}]}

	count(r) == 0
}
