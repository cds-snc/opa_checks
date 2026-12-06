package tests

import rego.v1

import data.main as main

test_lambda_with_no_vpc if {
	r := main.deny_vpc_lambdas_missing_eni_policy with input as {"configuration": {"root_module": {"resources": [{
		"address": "foo",
		"type": "aws_lambda_function",
		"expressions": {"role": {"references": [
			"aws_iam_role.iam_for_lambda_with_eni.arn",
			"aws_iam_role.iam_for_lambda_with_eni",
		]}},
	}]}}}

	count(r) == 0
}

test_lambda_with_vpc_and_eni_policy if {
	r := main.deny_vpc_lambdas_missing_eni_policy with input as {"configuration": {"root_module": {"resources": [
		{
			"address": "bar",
			"type": "aws_iam_role_policy_attachment",
			"expressions": {
				"policy_arn": {"constant_value": "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"},
				"role": {"references": [
					"aws_iam_role.iam_for_lambda_with_eni.name",
					"aws_iam_role.iam_for_lambda_with_eni",
				]},
			},
		},
		{
			"address": "foo",
			"type": "aws_lambda_function",
			"expressions": {
				"role": {"references": [
					"aws_iam_role.iam_for_lambda_with_eni.arn",
					"aws_iam_role.iam_for_lambda_with_eni",
				]},
				"vpc_config": [{
					"security_group_ids": {"constant_value": []},
					"subnet_ids": {"constant_value": ["subnet-123"]},
				}],
			},
		},
	]}}}

	count(r) == 0
}

test_lambda_with_vpc_and_missing_eni_policy if {
	r := main.deny_vpc_lambdas_missing_eni_policy with input as {"configuration": {"root_module": {"resources": [{
		"address": "foo",
		"type": "aws_lambda_function",
		"expressions": {
			"role": {"references": [
				"aws_iam_role.iam_for_lambda_with_eni.arn",
				"aws_iam_role.iam_for_lambda_with_eni",
			]},
			"vpc_config": [{
				"security_group_ids": {"constant_value": []},
				"subnet_ids": {"constant_value": ["subnet-123"]},
			}],
		},
	}]}}}

	r[_] == "Lambda attached to VPC is missing ENI policy: [\"foo\"]"
	count(r) == 1
}

eni_test_lambda := {
	"address": "aws_lambda_function.foo",
	"type": "aws_lambda_function",
	"expressions": {
		"role": {"references": ["aws_iam_role.lambda.arn", "aws_iam_role.lambda"]},
		"vpc_config": [{"subnet_ids": {"constant_value": ["subnet-123"]}}],
	},
}

eni_test_role := {
	"address": "aws_iam_role.lambda",
	"type": "aws_iam_role",
	"expressions": {"name": {"constant_value": "lambda"}},
}

eni_test_attachment(arn) := {
	"address": sprintf("aws_iam_role_policy_attachment.%s", [substring(arn, count(arn) - 6, 6)]),
	"type": "aws_iam_role_policy_attachment",
	"expressions": {
		"policy_arn": {"constant_value": arn},
		"role": {"references": ["aws_iam_role.lambda.name", "aws_iam_role.lambda"]},
	},
}

eni_test_role_policy(policy) := {
	"address": "aws_iam_role_policy.lambda",
	"type": "aws_iam_role_policy",
	"expressions": {
		"policy": policy,
		"role": {"references": ["aws_iam_role.lambda.id", "aws_iam_role.lambda"]},
	},
}

eni_test_deny(resources) := r if {
	r := main.deny_vpc_lambdas_missing_eni_policy with input as {"configuration": {"root_module": {"resources": resources}}}
}

test_lambda_missing_eni_policy_mixed_resources if {
	r := eni_test_deny([
		{"address": "aws_s3_bucket.foo", "type": "aws_s3_bucket", "expressions": {}},
		eni_test_role,
		eni_test_attachment("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"),
		eni_test_lambda,
	])

	r == {"Lambda attached to VPC is missing ENI policy: [\"aws_lambda_function.foo\"]"}
}

test_lambda_eni_management_access_policy if {
	r := eni_test_deny([
		eni_test_lambda,
		eni_test_attachment("arn:aws:iam::aws:policy/service-role/AWSLambdaENIManagementAccess"),
	])

	count(r) == 0
}

test_lambda_with_both_eni_policies if {
	r := eni_test_deny([
		eni_test_lambda,
		eni_test_attachment("arn:aws:iam::aws:policy/service-role/AWSLambdaENIManagementAccess"),
		eni_test_attachment("arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"),
		eni_test_attachment("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"),
	])

	count(r) == 0
}

test_lambda_eni_policy_on_other_role if {
	other := json.patch(
		eni_test_attachment("arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"),
		[{"op": "replace", "path": "/expressions/role/references", "value": ["aws_iam_role.other.name", "aws_iam_role.other"]}],
	)
	r := eni_test_deny([eni_test_lambda, other])

	count(r) == 1
}

test_lambda_eni_managed_policy_arns_on_role if {
	role := json.patch(eni_test_role, [{"op": "add", "path": "/expressions/managed_policy_arns", "value": {"constant_value": ["arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"]}}])
	r := eni_test_deny([eni_test_lambda, role])

	count(r) == 0
}

test_lambda_in_child_module_missing_eni_policy if {
	r := main.deny_vpc_lambdas_missing_eni_policy with input as {"configuration": {"root_module": {
		"resources": [{"address": "aws_s3_bucket.foo", "type": "aws_s3_bucket", "expressions": {}}],
		"module_calls": {"api": {"module": {"module_calls": {"worker": {"module": {"resources": [eni_test_role, eni_test_lambda]}}}}}},
	}}}

	r == {"Lambda attached to VPC is missing ENI policy: [\"module.api.module.worker.aws_lambda_function.foo\"]"}
}

test_lambda_in_child_module_with_eni_policy if {
	r := main.deny_vpc_lambdas_missing_eni_policy with input as {"configuration": {"root_module": {"module_calls": {"api": {"module": {"resources": [
		eni_test_lambda,
		eni_test_attachment("arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"),
	]}}}}}}

	count(r) == 0
}

test_lambda_child_module_policy_does_not_cover_root_lambda if {
	r := main.deny_vpc_lambdas_missing_eni_policy with input as {"configuration": {"root_module": {
		"resources": [eni_test_lambda],
		"module_calls": {"api": {"module": {"resources": [eni_test_attachment("arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole")]}}},
	}}}

	r == {"Lambda attached to VPC is missing ENI policy: [\"aws_lambda_function.foo\"]"}
}

test_lambda_inline_role_policy_with_eni_actions if {
	policy := {"constant_value": json.marshal({"Statement": [{
		"Effect": "Allow",
		"Action": ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DeleteNetworkInterface"],
		"Resource": "*",
	}]})}
	r := eni_test_deny([eni_test_lambda, eni_test_role_policy(policy)])

	count(r) == 0
}

test_lambda_inline_role_policy_with_wildcard_eni_actions if {
	policy := {"constant_value": json.marshal({"Statement": {"Effect": "Allow", "Action": "ec2:*NetworkInterface*", "Resource": "*"}})}
	r := eni_test_deny([eni_test_lambda, eni_test_role_policy(policy)])

	count(r) == 0
}

test_lambda_inline_role_policy_without_eni_actions if {
	policy := {"constant_value": json.marshal({"Statement": [
		{"Effect": "Allow", "Action": ["ec2:CreateNetworkInterface", "logs:*"], "Resource": "*"},
		{"Effect": "Deny", "Action": "ec2:*", "Resource": "*"},
	]})}
	r := eni_test_deny([eni_test_lambda, eni_test_role_policy(policy)])

	count(r) == 1
}

test_lambda_role_inline_policy_block_with_eni_actions if {
	role := json.patch(eni_test_role, [{"op": "add", "path": "/expressions/inline_policy", "value": [{"policy": {"constant_value": json.marshal({"Statement": [{"Effect": "Allow", "Action": "ec2:*", "Resource": "*"}]})}}]}])
	r := eni_test_deny([eni_test_lambda, role])

	count(r) == 0
}

test_lambda_custom_policy_document_with_eni_actions if {
	r := eni_test_deny([
		eni_test_lambda,
		{
			"address": "data.aws_iam_policy_document.eni",
			"type": "aws_iam_policy_document",
			"expressions": {"statement": [{"actions": {"constant_value": ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DeleteNetworkInterface"]}}]},
		},
		{
			"address": "aws_iam_policy.eni",
			"type": "aws_iam_policy",
			"expressions": {"policy": {"references": ["data.aws_iam_policy_document.eni.json", "data.aws_iam_policy_document.eni"]}},
		},
		{
			"address": "aws_iam_role_policy_attachment.eni",
			"type": "aws_iam_role_policy_attachment",
			"expressions": {
				"policy_arn": {"references": ["aws_iam_policy.eni.arn", "aws_iam_policy.eni"]},
				"role": {"references": ["aws_iam_role.lambda.name", "aws_iam_role.lambda"]},
			},
		},
	])

	count(r) == 0
}

test_lambda_custom_policy_document_without_eni_actions if {
	r := eni_test_deny([
		eni_test_lambda,
		{
			"address": "data.aws_iam_policy_document.logs",
			"type": "aws_iam_policy_document",
			"expressions": {"statement": [{"actions": {"constant_value": ["logs:*"]}}]},
		},
		eni_test_role_policy({"references": ["data.aws_iam_policy_document.logs.json", "data.aws_iam_policy_document.logs"]}),
	])

	count(r) == 1
}

test_lambda_unresolvable_role_policy_is_not_denied if {
	r := eni_test_deny([eni_test_lambda, eni_test_role_policy({"references": ["var.policy_json"]})])

	count(r) == 0
}

test_lambda_unresolvable_policy_attachment_is_not_denied if {
	attachment := json.patch(
		eni_test_attachment("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"),
		[{"op": "replace", "path": "/expressions/policy_arn", "value": {"references": ["var.policy_arn"]}}],
	)
	r := eni_test_deny([eni_test_lambda, attachment])

	count(r) == 0
}

test_lambda_role_from_variable_is_not_denied if {
	lambda := json.patch(eni_test_lambda, [{"op": "replace", "path": "/expressions/role/references", "value": ["var.role_arn"]}])
	r := eni_test_deny([lambda])

	count(r) == 0
}

eni_test_lambda_role_refs(refs) := json.patch(eni_test_lambda, [{"op": "replace", "path": "/expressions/role/references", "value": refs}])

eni_test_attachment_role_refs(refs) := json.patch(
	eni_test_attachment("arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"),
	[{"op": "replace", "path": "/expressions/role/references", "value": refs}],
)

test_lambda_indexed_role_missing_eni_policy if {
	r := eni_test_deny([eni_test_role, eni_test_lambda_role_refs(["aws_iam_role.lambda[0].arn", "aws_iam_role.lambda[0]", "aws_iam_role.lambda"])])

	r == {"Lambda attached to VPC is missing ENI policy: [\"aws_lambda_function.foo\"]"}
}

test_lambda_indexed_role_with_eni_policy if {
	r := eni_test_deny([
		eni_test_role,
		eni_test_lambda_role_refs(["aws_iam_role.lambda[0].arn", "aws_iam_role.lambda[0]", "aws_iam_role.lambda"]),
		eni_test_attachment_role_refs(["aws_iam_role.lambda[0].name", "aws_iam_role.lambda[0]"]),
	])

	count(r) == 0
}

test_lambda_for_each_role_missing_eni_policy if {
	r := eni_test_deny([eni_test_role, eni_test_lambda_role_refs(["aws_iam_role.lambda[\"a.b\"].arn", "aws_iam_role.lambda[\"a.b\"]", "aws_iam_role.lambda"])])

	r == {"Lambda attached to VPC is missing ENI policy: [\"aws_lambda_function.foo\"]"}
}

test_lambda_for_each_role_with_eni_policy if {
	r := eni_test_deny([
		eni_test_role,
		eni_test_lambda_role_refs(["aws_iam_role.lambda[each.key].arn", "aws_iam_role.lambda", "each.key"]),
		eni_test_attachment_role_refs(["aws_iam_role.lambda[\"a\"].name", "aws_iam_role.lambda[\"a\"]", "aws_iam_role.lambda"]),
	])

	count(r) == 0
}

eni_test_conditional_lambda := eni_test_lambda_role_refs(["var.x", "aws_iam_role.a.arn", "aws_iam_role.a", "aws_iam_role.b.arn", "aws_iam_role.b"])

test_lambda_conditional_roles_missing_eni_policy if {
	r := eni_test_deny([eni_test_conditional_lambda])

	r == {"Lambda attached to VPC is missing ENI policy: [\"aws_lambda_function.foo\"]"}
}

test_lambda_conditional_roles_one_with_eni_policy if {
	r := eni_test_deny([eni_test_conditional_lambda, eni_test_attachment_role_refs(["aws_iam_role.b.name", "aws_iam_role.b"])])

	count(r) == 0
}

eni_test_document(name, actions) := {
	"address": sprintf("data.aws_iam_policy_document.%s", [name]),
	"type": "aws_iam_policy_document",
	"expressions": {"statement": [{"actions": {"constant_value": actions}}]},
}

eni_test_two_document_policy := eni_test_role_policy({"references": [
	"var.x",
	"data.aws_iam_policy_document.a.json",
	"data.aws_iam_policy_document.a",
	"data.aws_iam_policy_document.b.json",
	"data.aws_iam_policy_document.b",
]})

test_lambda_multiple_policy_documents_one_with_eni_actions if {
	r := eni_test_deny([
		eni_test_lambda,
		eni_test_document("a", ["logs:*"]),
		eni_test_document("b", ["ec2:*NetworkInterface*"]),
		eni_test_two_document_policy,
	])

	count(r) == 0
}

test_lambda_multiple_policy_documents_without_eni_actions if {
	r := eni_test_deny([
		eni_test_lambda,
		eni_test_document("a", ["logs:*"]),
		eni_test_document("b", ["s3:GetObject"]),
		eni_test_two_document_policy,
	])

	count(r) == 1
}

test_lambda_policy_document_without_static_statements_is_not_denied if {
	r := eni_test_deny([
		eni_test_lambda,
		{"address": "data.aws_iam_policy_document.a", "type": "aws_iam_policy_document", "expressions": {}},
		eni_test_role_policy({"references": ["data.aws_iam_policy_document.a.json", "data.aws_iam_policy_document.a"]}),
	])

	count(r) == 0
}

test_lambda_policy_document_with_source_documents_is_not_denied if {
	document := json.patch(eni_test_document("a", ["logs:*"]), [{"op": "add", "path": "/expressions/source_policy_documents", "value": {"references": ["data.aws_iam_policy_document.b.json"]}}])
	r := eni_test_deny([
		eni_test_lambda,
		document,
		eni_test_role_policy({"references": ["data.aws_iam_policy_document.a.json", "data.aws_iam_policy_document.a"]}),
	])

	count(r) == 0
}

test_lambda_with_empty_subnets_is_not_in_vpc if {
	lambda := json.patch(eni_test_lambda, [{"op": "replace", "path": "/expressions/vpc_config/0/subnet_ids", "value": {"constant_value": []}}])
	r := eni_test_deny([eni_test_role, lambda])

	count(r) == 0
}

eni_test_planned_deny(after, after_unknown) := r if {
	lambda := json.patch(eni_test_lambda, [{"op": "replace", "path": "/expressions/vpc_config/0/subnet_ids", "value": {"references": ["var.subnet_ids"]}}])
	r := main.deny_vpc_lambdas_missing_eni_policy with input as {
		"configuration": {"root_module": {"resources": [eni_test_role, lambda]}},
		"resource_changes": [
			{"address": "aws_s3_bucket.foo", "type": "aws_s3_bucket", "change": {"actions": ["create"], "after": {}}},
			{
				"address": "aws_lambda_function.foo",
				"type": "aws_lambda_function",
				"change": {"actions": ["create"], "after": after, "after_unknown": after_unknown},
			},
		],
	}
}

test_lambda_with_planned_empty_subnets_is_not_in_vpc if {
	r := eni_test_planned_deny({"vpc_config": [{"subnet_ids": []}]}, {"vpc_config": [{"subnet_ids": []}]})

	count(r) == 0
}

test_lambda_with_planned_subnets_is_in_vpc if {
	r := eni_test_planned_deny({"vpc_config": [{"subnet_ids": ["subnet-123"]}]}, {"vpc_config": [{"subnet_ids": [false]}]})

	count(r) == 1
}

test_lambda_with_unknown_planned_subnets_is_in_vpc if {
	r := eni_test_planned_deny({"vpc_config": [{}]}, {"vpc_config": [{"subnet_ids": true}]})

	count(r) == 1
}
