package tests

import rego.v1

import data.main as main

test_has_common_tags if {
	r := main.warn_tags with input as {"resource_changes": [{
		"address": "foo",
		"change": {"after": {"tags": {
			"CostCentre": "test",
			"Terraform": "true",
		}}},
	}]}

	count(r) == 0
}

test_missing_common_tags if {
	r := main.warn_tags with input as {"resource_changes": [{
		"address": "foo",
		"change": {"after": {"tags": null}},
	}]}

	count(r) == 1
	r[_] == "Missing Common Tags: [\"foo\"]"
}

test_missing_CostCentre_tag if {
	r := main.warn_tags with input as {"resource_changes": [{
		"address": "foo",
		"change": {"after": {"tags": {"Terraform": "true"}}},
	}]}

	count(r) == 1
	r[_] == "Missing Common Tags: [\"foo\"]"
}

test_missing_Terraform_tag if {
	r := main.warn_tags with input as {"resource_changes": [{
		"address": "foo",
		"change": {"after": {"tags": {"CostCentre": "foo"}}},
	}]}

	count(r) == 1
	r[_] == "Missing Common Tags: [\"foo\"]"
}

test_default_tags_in_tags_all if {
	r := main.warn_tags with input as {"resource_changes": [{
		"address": "foo",
		"change": {"after": {
			"tags": {"Name": "foo"},
			"tags_all": {"CostCentre": "test", "Name": "foo", "Terraform": "true"},
		}},
	}]}

	count(r) == 0
}

test_missing_tag_in_tags_all if {
	r := main.warn_tags with input as {"resource_changes": [{
		"address": "foo",
		"change": {"after": {
			"tags": {"CostCentre": "test", "Terraform": "true"},
			"tags_all": {"CostCentre": "test"},
		}},
	}]}

	r == {"Missing Common Tags: [\"foo\"]"}
}

test_unknown_tags_all_falls_back_to_tags if {
	r := main.warn_tags with input as {"resource_changes": [
		{
			"address": "good",
			"change": {
				"after": {"tags": {"CostCentre": "test", "Terraform": "true"}},
				"after_unknown": {"tags_all": true},
			},
		},
		{
			"address": "bad",
			"change": {
				"after": {"tags": {"Terraform": "true"}},
				"after_unknown": {"tags_all": true},
			},
		},
	]}

	r == {"Missing Common Tags: [\"bad\"]"}
}

test_tags_mixed_resources if {
	r := main.warn_tags with input as {"resource_changes": [
		{"address": "untaggable", "change": {"after": {"name": "foo"}}},
		{"address": "good", "change": {"after": {"tags_all": {"CostCentre": "test", "Terraform": "true"}}}},
		{"address": "bad", "change": {"after": {"tags": null, "tags_all": {}}}},
	]}

	r == {"Missing Common Tags: [\"bad\"]"}
}
