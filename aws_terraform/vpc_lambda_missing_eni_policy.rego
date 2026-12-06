package main

import rego.v1

# Lambda functions attached to a VPC need permission to manage ENIs. Each module
# in the configuration (see config_modules) is checked on its own.

eni_managed_policy_arn_pattern := `^arn:aws[a-z-]*:iam::aws:policy/service-role/(AWSLambdaVPCAccessExecutionRole|AWSLambdaENIManagementAccess)$`

eni_aws_managed_policy_arn_pattern := `^arn:aws[a-z-]*:iam::aws:policy/`

eni_required_actions := {
	"ec2:createnetworkinterface",
	"ec2:describenetworkinterfaces",
	"ec2:deletenetworkinterface",
}

eni_module_resource(module, address) := resource if {
	some resource in module.resources
	resource.address == address
}

# Roles passed in from variables, data sources or other modules can't be
# evaluated, so only roles managed in the same module as the function are checked.
eni_lambda_role(lambda) := role_ref if {
	some role_ref in lambda.expressions.role.references
	regex.match(`^aws_iam_role\.[^.]+$`, role_ref)
}

vpc_lambdas_missing_eni_policy contains address if {
	some [prefix, module] in config_modules
	some lambda in module.resources
	lambda.type == "aws_lambda_function"
	lambda.expressions.vpc_config
	role_ref := eni_lambda_role(lambda)
	not eni_role_has_access(module, role_ref)
	address := concat("", [prefix, lambda.address])
}

eni_role_has_access(module, role_ref) if {
	some attachment in module.resources
	attachment.type == "aws_iam_role_policy_attachment"
	role_ref in attachment.expressions.role.references
	regex.match(eni_managed_policy_arn_pattern, attachment.expressions.policy_arn.constant_value)
}

eni_role_has_access(module, role_ref) if {
	role := eni_module_resource(module, role_ref)
	some arn in role.expressions.managed_policy_arns.constant_value
	regex.match(eni_managed_policy_arn_pattern, arn)
}

# Be lenient when an attached policy can't be evaluated statically.
eni_role_has_access(module, role_ref) if {
	some attachment in module.resources
	attachment.type == "aws_iam_role_policy_attachment"
	role_ref in attachment.expressions.role.references
	not eni_attachment_resolvable(module, attachment)
}

eni_role_has_access(module, role_ref) if {
	some policy in eni_role_policies(module, role_ref)
	not eni_policy_allowed_actions(module, policy)
}

eni_role_has_access(module, role_ref) if {
	allowed := {action |
		some policy in eni_role_policies(module, role_ref)
		some action in eni_policy_allowed_actions(module, policy)
	}
	every required in eni_required_actions {
		some action in allowed
		glob.match(action, [], required)
	}
}

eni_attachment_resolvable(_, attachment) if {
	regex.match(eni_aws_managed_policy_arn_pattern, attachment.expressions.policy_arn.constant_value)
}

eni_attachment_resolvable(module, attachment) if {
	some ref in attachment.expressions.policy_arn.references
	eni_module_resource(module, ref).type == "aws_iam_policy"
}

# Policy document expressions for inline and custom policies attached to the role.
eni_role_policies(module, role_ref) := (eni_role_inline_policies(module, role_ref) | eni_role_policy_resources(module, role_ref)) | eni_role_custom_policies(module, role_ref)

eni_role_inline_policies(module, role_ref) := {policy |
	role := eni_module_resource(module, role_ref)
	policy := role.expressions.inline_policy[_].policy
}

eni_role_policy_resources(module, role_ref) := {policy |
	some resource in module.resources
	resource.type == "aws_iam_role_policy"
	role_ref in resource.expressions.role.references
	policy := resource.expressions.policy
}

eni_role_custom_policies(module, role_ref) := {policy |
	some attachment in module.resources
	attachment.type == "aws_iam_role_policy_attachment"
	role_ref in attachment.expressions.role.references
	some ref in attachment.expressions.policy_arn.references
	custom_policy := eni_module_resource(module, ref)
	custom_policy.type == "aws_iam_policy"
	policy := custom_policy.expressions.policy
}

# Lowercased Allow actions of a policy given as a constant JSON string.
eni_policy_allowed_actions(_, policy) := {lower(action) |
	some statement in policy_statements(json.unmarshal(policy.constant_value))
	statement.Effect == "Allow"
	some action in statement_actions(statement)
} if {
	is_string(policy.constant_value)
}

# Lowercased Allow actions of an aws_iam_policy_document data source in the same
# module. Undefined if any statement's actions or effect aren't constant.
eni_policy_allowed_actions(module, policy) := {lower(action) |
	some statement in eni_policy_document(module, policy).expressions.statement
	object.get(statement, ["effect", "constant_value"], "Allow") == "Allow"
	some action in statement.actions.constant_value
} if {
	document := eni_policy_document(module, policy)
	every statement in document.expressions.statement {
		eni_policy_document_statement_resolvable(statement)
	}
}

eni_policy_document(module, policy) := document if {
	some ref in policy.references
	document := eni_module_resource(module, ref)
	document.type == "aws_iam_policy_document"
}

eni_policy_document_statement_resolvable(statement) if {
	not statement.effect.references
	not statement.actions.references
}

deny_vpc_lambdas_missing_eni_policy contains msg if {
	some address in vpc_lambdas_missing_eni_policy
	msg := sprintf("Lambda attached to VPC is missing ENI policy: %v", [[address]])
}
