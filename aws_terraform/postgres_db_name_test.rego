package tests

import rego.v1

import data.main as main

test_database_uses_reserved_name if {
	r := main.deny_postgres_name with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_rds_cluster",
		"change": {"after": {"database_name": "verbose"}},
	}]}

	r[_] == "Postgresql Database cannot use a reserved word as a name: [\"foo\"]"
	count(r) == 1
}

test_database_has_valid_name if {
	r := main.deny_postgres_name with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_rds_cluster",
		"change": {"after": {"database_name": "valid"}},
	}]}

	count(r) == 0
}

test_passes_with_no_database if {
	r := main.deny_postgres_name with input as {}
	count(r) == 0
}
