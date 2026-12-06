package main

import rego.v1

aws_types := {
	"AWS",
	"AWS_PROXY",
}

http_types := {
	"HTTP",
	"HTTP_PROXY",
}

# The uri is omitted from `after` and flagged in `after_unknown` when it is only
# known after apply (e.g. a Lambda invoke_arn created in the same plan).
api_gateway_integration_uri_known(change) if {
	_ = change.after.uri
	not change.after_unknown.uri == true
}

api_gateway_integration_uri_with_aws_type[r] := resources if {
	changes := input.resource_changes[r]
	resources := [resource |
		resource := changes.address
		changes.type == "aws_api_gateway_integration"
		aws_types[changes.change.after.type]
		api_gateway_integration_uri_known(changes.change)
		not regex.match(`^arn:aws:apigateway:[[:alnum:],-]+:[[:alnum:],-]+:[[:alnum:],-]+/.+$`, changes.change.after.uri)
	]
}

api_gateway_integration_uri_with_http_type[r] := resources if {
	changes := input.resource_changes[r]
	resources := [resource |
		resource := changes.address
		changes.type == "aws_api_gateway_integration"
		http_types[changes.change.after.type]
		api_gateway_integration_uri_known(changes.change)
		not regex.match(`^(http|https)://.+$`, changes.change.after.uri)
	]
}

deny_api_gateway_integration_uri contains msg if {
	resources := array.concat(api_gateway_integration_uri_with_aws_type[_], api_gateway_integration_uri_with_http_type[_])
	resources != []
	msg := sprintf("API gateway integration has invalid uri: %v", [resources])
}
