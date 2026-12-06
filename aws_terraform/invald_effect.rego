package main

valid_effects = {
	"Allow",
	"Deny",
}

policy_documents_with_invalid_names[r] = resources {
	changes := input.resource_changes[r]
	resources := [resource |
		resource := changes.address
		changes.type == "aws_iam_policy_document"
		invalid := [i |
			effect := changes.change.after.statement[i].effect
			not valid_effects[effect]
		]

		count(invalid) > 0
	]
}

deny_invalid_effect[msg] {
	resources := policy_documents_with_invalid_names[_]
	resources != []
	msg := sprintf("Policy document has invalid effect: %v", [resources])
}
