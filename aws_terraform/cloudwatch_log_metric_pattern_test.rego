package tests

import rego.v1

import data.main as main

test_unbalanced_quotes if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {"pattern": "\" foo"}},
	}]}

	count(r) == 1
	r[_] == "Cloudwatch log metric pattern is invalid: [\"foo\"]"
}

test_dissallowed_characters_outside_quotes if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {"pattern": "! \" foo \""}},
	}]}

	count(r) == 1
	r[_] == "Cloudwatch log metric pattern is invalid: [\"foo\"]"
}

test_consecutive_quotes if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {"pattern": "foo \"\" bar"}},
	}]}

	count(r) == 1
	r[_] == "Cloudwatch log metric pattern is invalid: [\"foo\"]"
}

test_original_case if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {"pattern": "/\"levelname\": \"ERROR\"/"}},
	}]}

	count(r) == 1
	r[_] == "Cloudwatch log metric pattern is invalid: [\"foo\"]"
}

test_dissallowed_characters_inside_quotes if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {"pattern": "\" !foo \""}},
	}]}

	count(r) == 0
}

test_no_dissallowed_characters if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {"pattern": "hello this has no disallowed characters even _"}},
	}]}

	count(r) == 0
}

test_no_pattern if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {}},
	}]}

	count(r) == 0
}

test_curly_braces if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {"pattern": "{ $.delivery.providerResponse = \"Blocked as spam by phone carrier\" }"}},
	}]}

	count(r) == 0
}

test_brackets if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {"pattern": "[ foo ]"}},
	}]}

	count(r) == 0
}

test_escaped_quotes_still_checked if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {"pattern": "! foo \\\"bar\\\""}},
	}]}

	count(r) == 1
	r[_] == "Cloudwatch log metric pattern is invalid: [\"foo\"]"
}

test_escaped_quotes_inside_quotes_valid if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_cloudwatch_log_metric_filter",
		"change": {"after": {"pattern": "\"foo \\\"bar\\\" baz\""}},
	}]}

	count(r) == 0
}

test_pattern_mixed_resources if {
	r := main.warn_cloudwatch_log_metric_pattern with input as {"resource_changes": [
		{
			"address": "not_metric_filter",
			"type": "aws_cloudwatch_log_subscription_filter",
			"change": {"after": {"pattern": "\"foo"}},
		},
		{
			"address": "good",
			"type": "aws_cloudwatch_log_metric_filter",
			"change": {"after": {"pattern": "\"ERROR: foo\""}},
		},
		{
			"address": "bad",
			"type": "aws_cloudwatch_log_metric_filter",
			"change": {"after": {"pattern": "\"foo"}},
		},
	]}

	r == {"Cloudwatch log metric pattern is invalid: [\"bad\"]"}
}
