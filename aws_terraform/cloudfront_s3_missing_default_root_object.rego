package main

import rego.v1

import input as tfplan

# An origin is served by an S3 bucket when it has a non-empty s3_origin_config.
cloudfront_origin_is_s3(origin) if {
	count(origin.s3_origin_config) > 0
}

# Origin Access Control without a custom_origin_config is an S3 origin (other OAC
# origin types such as Lambda function URLs require a custom_origin_config).
cloudfront_origin_is_s3(origin) if {
	is_string(origin.origin_access_control_id)
	origin.origin_access_control_id != ""
	not cloudfront_origin_has_custom_config(origin)
}

# Origin domain is an S3 REST endpoint. S3 website endpoints serve index documents
# themselves and do not need a default_root_object.
cloudfront_origin_is_s3(origin) if {
	domain := lower(origin.domain_name)
	regex.match(`\.s3[.-]([a-z0-9.-]+\.)?amazonaws\.com(\.cn)?$`, domain)
	not contains(domain, "s3-website")
}

cloudfront_origin_has_custom_config(origin) if {
	count(origin.custom_origin_config) > 0
}

# Deny CloudFront distributions backed by an S3 bucket that do not set a default_root_object.
deny_cloudfront_s3_missing_default_root_object contains msg if {
	resource := tfplan.resource_changes[_]
	resource.type == "aws_cloudfront_distribution"

	cloudfront_origin_is_s3(resource.change.after.origin[_])

	# default_root_object is missing or empty
	root_object := object.get(resource.change.after, "default_root_object", "")
	root_object == ""

	msg = sprintf("CloudFront distribution '%s' is served by an S3 bucket and must set a default_root_object to avoid exposing the contents of the distribution.", [resource.address])
}
