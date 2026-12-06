package main

import rego.v1

valid_effects := {
	"Allow",
	"Deny",
}

policy_documents_with_invalid_names[r] := resources if {
	changes := input.resource_changes[r]
	resources := [resource |
		resource := changes.address
		changes.type == "aws_iam_policy_document"
		invalid := [i |
			effect := changes.change.after.statement[i].effect
			is_string(effect)
			not valid_effects[effect]
		]

		count(invalid) > 0
	]
}

deny_invalid_effect contains msg if {
	resources := policy_documents_with_invalid_names[_]
	resources != []
	msg := sprintf("Policy document has invalid effect: %v", [resources])
}
