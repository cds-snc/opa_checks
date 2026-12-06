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

# tags_all includes the provider's default_tags. It is unknown at plan time when
# any tag value is unknown, so fall back to the resource's own tags.
resource_tags(after) := after.tags_all if {
	after.tags_all != null
} else := after.tags

tags_contain_minimum_set[i] := resources if {
	tags := resource_tags(input.resource_changes[i].change.after)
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
