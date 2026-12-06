package main

import rego.v1

minimum_tags := {
	"CostCentre",
	"Terraform",
}

tags_contain_proper_keys(tags) if {
	keys := {key | tags[key]}
	leftover := minimum_tags - keys
	leftover == set()
}

tags_contain_minimum_set[i] := resources if {
	tags := input.resource_changes[i].change.after.tags
	resources := [resource |
		resource := input.resource_changes[i].address
		not tags_contain_proper_keys(tags)
	]
}

warn_tags contains msg if {
	resources := tags_contain_minimum_set[_]
	resources != []
	msg := sprintf("Missing Common Tags: %v", [resources])
}
