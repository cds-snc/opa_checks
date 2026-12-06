package tests

import rego.v1

import data.main as main

# S3-backed distribution with a default_root_object set -> no violation
test_s3_origin_with_default_root_object if {
	r := main.deny_cloudfront_s3_missing_default_root_object with input as {"resource_changes": [{
		"type": "aws_cloudfront_distribution",
		"address": "aws_cloudfront_distribution.example",
		"change": {"after": {
			"default_root_object": "index.html",
			"origin": [{"s3_origin_config": [{"origin_access_identity": "origin-access-identity/cloudfront/EXAMPLE"}]}],
		}},
	}]}

	count(r) == 0
}

# S3-backed distribution missing default_root_object -> violation
test_s3_origin_missing_default_root_object if {
	r := main.deny_cloudfront_s3_missing_default_root_object with input as {"resource_changes": [{
		"type": "aws_cloudfront_distribution",
		"address": "aws_cloudfront_distribution.example",
		"change": {"after": {"origin": [{"s3_origin_config": [{"origin_access_identity": "origin-access-identity/cloudfront/EXAMPLE"}]}]}},
	}]}

	count(r) == 1
	r[_] == "CloudFront distribution 'aws_cloudfront_distribution.example' is served by an S3 bucket and must set a default_root_object to avoid exposing the contents of the distribution."
}

# S3-backed distribution with an empty default_root_object -> violation
test_s3_origin_empty_default_root_object if {
	r := main.deny_cloudfront_s3_missing_default_root_object with input as {"resource_changes": [{
		"type": "aws_cloudfront_distribution",
		"address": "aws_cloudfront_distribution.example",
		"change": {"after": {
			"default_root_object": "",
			"origin": [{"s3_origin_config": [{"origin_access_identity": "origin-access-identity/cloudfront/EXAMPLE"}]}],
		}},
	}]}

	count(r) == 1
}

# Distribution served by a custom origin (e.g. load balancer) missing default_root_object -> no violation
test_custom_origin_missing_default_root_object if {
	r := main.deny_cloudfront_s3_missing_default_root_object with input as {"resource_changes": [{
		"type": "aws_cloudfront_distribution",
		"address": "aws_cloudfront_distribution.example",
		"change": {"after": {"origin": [{"custom_origin_config": [{"origin_protocol_policy": "https-only"}]}]}},
	}]}

	count(r) == 0
}

# Distribution fronting a Lambda function URL (custom origin) missing default_root_object -> no violation
test_lambda_origin_missing_default_root_object if {
	r := main.deny_cloudfront_s3_missing_default_root_object with input as {"resource_changes": [{
		"type": "aws_cloudfront_distribution",
		"address": "aws_cloudfront_distribution.example",
		"change": {"after": {"origin": [{
			"domain_name": "example.lambda-url.us-east-1.on.aws",
			"custom_origin_config": [{"origin_protocol_policy": "https-only"}],
			"s3_origin_config": [],
		}]}},
	}]}

	count(r) == 0
}

# S3 origin using Origin Access Control (no s3_origin_config) missing default_root_object -> violation
test_s3_oac_origin_missing_default_root_object if {
	r := main.deny_cloudfront_s3_missing_default_root_object with input as {"resource_changes": [{
		"type": "aws_cloudfront_distribution",
		"address": "aws_cloudfront_distribution.example",
		"change": {"after": {"origin": [{
			"origin_access_control_id": "E2QWRUHAPOMQZL",
			"custom_origin_config": [],
			"s3_origin_config": [],
		}]}},
	}]}

	count(r) == 1
}

# Lambda function URL origin using Origin Access Control -> no violation
test_lambda_oac_origin_missing_default_root_object if {
	r := main.deny_cloudfront_s3_missing_default_root_object with input as {"resource_changes": [{
		"type": "aws_cloudfront_distribution",
		"address": "aws_cloudfront_distribution.example",
		"change": {"after": {"origin": [{
			"domain_name": "example.lambda-url.us-east-1.on.aws",
			"origin_access_control_id": "E2QWRUHAPOMQZL",
			"custom_origin_config": [{"origin_protocol_policy": "https-only"}],
			"s3_origin_config": [],
		}]}},
	}]}

	count(r) == 0
}

# Origin domain is an S3 REST endpoint missing default_root_object -> violation
test_s3_domain_origin_missing_default_root_object if {
	r := main.deny_cloudfront_s3_missing_default_root_object with input as {"resource_changes": [{
		"type": "aws_cloudfront_distribution",
		"address": "aws_cloudfront_distribution.example",
		"change": {"after": {"origin": [
			{
				"domain_name": "example.lambda-url.us-east-1.on.aws",
				"custom_origin_config": [{"origin_protocol_policy": "https-only"}],
			},
			{
				"domain_name": "my-bucket.s3.ca-central-1.amazonaws.com",
				"origin_access_control_id": "",
				"s3_origin_config": [],
			},
		]}},
	}]}

	count(r) == 1
}

# Origin domain is an S3 website endpoint missing default_root_object -> no violation
test_s3_website_origin_missing_default_root_object if {
	r := main.deny_cloudfront_s3_missing_default_root_object with input as {"resource_changes": [{
		"type": "aws_cloudfront_distribution",
		"address": "aws_cloudfront_distribution.example",
		"change": {"after": {"origin": [{
			"domain_name": "my-bucket.s3-website.ca-central-1.amazonaws.com",
			"custom_origin_config": [{"origin_protocol_policy": "http-only"}],
			"s3_origin_config": [],
		}]}},
	}]}

	count(r) == 0
}

test_s3_origin_missing_default_root_object_mixed_resources if {
	r := main.deny_cloudfront_s3_missing_default_root_object with input as {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"address": "aws_s3_bucket.example",
			"change": {"after": {"origin": [{"s3_origin_config": [{"origin_access_identity": "foo"}]}]}},
		},
		{
			"type": "aws_cloudfront_distribution",
			"address": "aws_cloudfront_distribution.good",
			"change": {"after": {"default_root_object": "index.html", "origin": [{"s3_origin_config": [{"origin_access_identity": "foo"}]}]}},
		},
		{
			"type": "aws_cloudfront_distribution",
			"address": "aws_cloudfront_distribution.bad",
			"change": {"after": {"origin": [{"s3_origin_config": [{"origin_access_identity": "foo"}]}]}},
		},
	]}

	r == {"CloudFront distribution 'aws_cloudfront_distribution.bad' is served by an S3 bucket and must set a default_root_object to avoid exposing the contents of the distribution."}
}
