package main

import rego.v1

invalid_pattern(parts) if {
	# Unbalanced quotes
	count(parts) % 2 == 0
}

invalid_pattern(parts) if {
	# Invalid characters outside of quotes
	indexes := [idx |
		x := parts[i]
		i % 2 == 0
		idx := i
		regex.match(`[^[:alnum:],_,\s]`, x)
	]

	count(indexes) > 0
}

invalid_pattern(parts) if {
	# Double quotes
	pattern := concat("\"", parts)
	regex.match(`\"\"`, pattern)
}

cloudwatch_log_metric_pattern[r] := resources if {
	changes := input.resource_changes[r]
	resources := [resource |
		resource := changes.address
		changes.type == "aws_cloudwatch_log_metric_filter"

		pattern := changes.change.after.pattern
		normalized := replace(pattern, "\\\"", "＂")

		regex.match(`[^[:alnum:],_,\s]`, normalized)
		not regex.match(`(^{.+}$|^\[.+\]$)`, normalized)
		parts := split(normalized, "\"")
		invalid_pattern(parts)
	]
}

warn_cloudwatch_log_metric_pattern contains msg if {
	resources := cloudwatch_log_metric_pattern[_]
	resources != []
	msg := sprintf("Cloudwatch log metric pattern is invalid: %v", [resources])
}
