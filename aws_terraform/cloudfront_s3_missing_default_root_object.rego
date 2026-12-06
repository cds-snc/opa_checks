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

# Origins that serve the distribution root through the default cache behaviour:
# the target origin, or the members of the target origin group.
cloudfront_default_origins(distribution) := {origin |
	target := distribution.default_cache_behavior[0].target_origin_id
	some origin in distribution.origin
	cloudfront_origin_targeted(distribution, origin.origin_id, target)
}

cloudfront_origin_targeted(_, origin_id, target) if origin_id == target

cloudfront_origin_targeted(distribution, origin_id, target) if {
	some group in distribution.origin_group
	group.origin_id == target
	some member in group.member
	member.origin_id == origin_id
}

# If the target origin can't be resolved, a distribution with a single origin
# can only be serving that origin.
cloudfront_root_origins(distribution) := origins if {
	origins := cloudfront_default_origins(distribution)
	count(origins) > 0
} else := origins if {
	count(distribution.origin) == 1
	origins := {origin | some origin in distribution.origin}
} else := set()

# Deny CloudFront distributions whose default cache behaviour is served by an S3
# bucket and that do not set a default_root_object.
deny_cloudfront_s3_missing_default_root_object contains msg if {
	resource := tfplan.resource_changes[_]
	resource.type == "aws_cloudfront_distribution"

	some origin in cloudfront_root_origins(resource.change.after)
	cloudfront_origin_is_s3(origin)

	# default_root_object is missing or empty
	root_object := object.get(resource.change.after, "default_root_object", "")
	root_object == ""

	msg = sprintf("CloudFront distribution '%s' is served by an S3 bucket and must set a default_root_object to avoid exposing the contents of the distribution.", [resource.address])
}
