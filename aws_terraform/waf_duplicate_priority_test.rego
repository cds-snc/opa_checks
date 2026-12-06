package tests

import rego.v1

import data.main as main

test_waf_no_duplicate_priorities if {
	r := main.deny_waf_duplicate_priority with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_wafv2_web_acl",
		"change": {"after": {"rule": [{"priority": 1}, {"priority": 2}]}},
	}]}

	count(r) == 0
}

test_waf_duplicate_priorities if {
	r := main.deny_waf_duplicate_priority with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_wafv2_web_acl",
		"change": {"after": {"rule": [{"priority": 1}, {"priority": 1}]}},
	}]}

	count(r) == 1
	r[_] == "WAF rules have duplicate priorities: [\"foo\"]"
}

test_waf_duplicate_priorities_longer if {
	r := main.deny_waf_duplicate_priority with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_wafv2_web_acl",
		"change": {"after": {"rule": [{"priority": 1}, {"priority": 1}, {"priority": 2}, {"priority": 3}]}},
	}]}

	count(r) == 1
	r[_] == "WAF rules have duplicate priorities: [\"foo\"]"
}

test_waf_no_rules if {
	r := main.deny_waf_duplicate_priority with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_wafv2_web_acl",
		"change": {"after": {"rule": []}},
	}]}

	count(r) == 0
}

test_waf_duplicate_priorities_mixed_resources if {
	r := main.deny_waf_duplicate_priority with input as {"resource_changes": [
		{
			"address": "not_waf",
			"type": "aws_lb_listener_rule",
			"change": {"after": {"rule": [{"priority": 1}, {"priority": 1}]}},
		},
		{
			"address": "good",
			"type": "aws_wafv2_web_acl",
			"change": {"after": {"rule": [{"priority": 1}, {"priority": 2}]}},
		},
		{
			"address": "bad",
			"type": "aws_wafv2_web_acl",
			"change": {"after": {"rule": [{"priority": 3}, {"priority": 3}]}},
		},
	]}

	r == {"WAF rules have duplicate priorities: [\"bad\"]"}
}
