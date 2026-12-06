package main

sg_rule_has_invalid_ports(rule) {
	rule.protocol == "-1"
	rule.from_port != 0
}

sg_rule_has_invalid_ports(rule) {
	rule.protocol == "-1"
	rule.to_port != 0
}

sg_has_invalid_rule(after) {
	sg_rule_has_invalid_ports(after.ingress[_])
}

sg_has_invalid_rule(after) {
	sg_rule_has_invalid_ports(after.egress[_])
}

sg_has_invalid_ports[r] = resources {
	changes := input.resource_changes[r]
	resources := [resource |
		changes.type == "aws_security_group"
		resource := changes.address
		sg_has_invalid_rule(changes.change.after)
	]
}

deny_sg_has_invalid_ports[msg] {
	address := sg_has_invalid_ports[_]
	address != []
	msg := sprintf("Security group has invalid ports for protocol: %v", [address])
}
