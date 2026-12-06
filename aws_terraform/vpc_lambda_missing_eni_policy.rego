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

# Configuration addresses referenced by an expression, with instance keys removed
# (e.g. aws_iam_role.x[0].arn becomes aws_iam_role.x.arn).
eni_references(expression) := {config_address(ref) | some ref in expression.references}

# Roles passed in from variables, data sources or other modules can't be
# evaluated, so only roles managed in the same module as the function are checked.
# Conditional expressions can reference more than one role.
eni_lambda_roles(lambda) := {ref |
	some ref in eni_references(lambda.expressions.role)
	regex.match(`^aws_iam_role\.[^.]+$`, ref)
}

vpc_lambdas_missing_eni_policy contains address if {
	some [prefix, module] in config_modules
	some lambda in module.resources
	lambda.type == "aws_lambda_function"
	address := concat("", [prefix, lambda.address])
	eni_lambda_in_vpc(address, lambda)
	roles := eni_lambda_roles(lambda)
	count(roles) > 0
	not eni_any_role_has_access(module, roles)
}

eni_any_role_has_access(module, roles) if {
	some role_ref in roles
	eni_role_has_access(module, role_ref)
}

# A function is attached to a VPC when its planned subnet_ids are non-empty or
# unknown. Without a planned change, fall back to the configuration.
eni_lambda_changes(address) := [change |
	some change in input.resource_changes
	change.type == "aws_lambda_function"
	config_address(change.address) == address
]

eni_lambda_in_vpc(address, _) if {
	some change in eni_lambda_changes(address)
	eni_change_in_vpc(change)
}

eni_lambda_in_vpc(address, lambda) if {
	count(eni_lambda_changes(address)) == 0
	some vpc_config in lambda.expressions.vpc_config
	not eni_config_subnets_empty(vpc_config)
}

eni_change_in_vpc(change) if {
	subnet_ids := change.change.after.vpc_config[0].subnet_ids
	is_array(subnet_ids)
	count(subnet_ids) > 0
}

eni_change_in_vpc(change) if {
	change.change.after_unknown.vpc_config == true
}

eni_change_in_vpc(change) if {
	change.change.after_unknown.vpc_config[0] == true
}

eni_change_in_vpc(change) if {
	change.change.after_unknown.vpc_config[0].subnet_ids == true
}

eni_change_in_vpc(change) if {
	true in change.change.after_unknown.vpc_config[0].subnet_ids
}

eni_config_subnets_empty(vpc_config) if {
	vpc_config.subnet_ids.constant_value == []
}

eni_config_subnets_empty(vpc_config) if {
	not vpc_config.subnet_ids
}

eni_role_has_access(module, role_ref) if {
	some attachment in module.resources
	attachment.type == "aws_iam_role_policy_attachment"
	role_ref in eni_references(attachment.expressions.role)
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
	role_ref in eni_references(attachment.expressions.role)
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
	some ref in eni_references(attachment.expressions.policy_arn)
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
	role_ref in eni_references(resource.expressions.role)
	policy := resource.expressions.policy
}

eni_role_custom_policies(module, role_ref) := {policy |
	some attachment in module.resources
	attachment.type == "aws_iam_role_policy_attachment"
	role_ref in eni_references(attachment.expressions.role)
	some ref in eni_references(attachment.expressions.policy_arn)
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

# Lowercased Allow actions of the aws_iam_policy_document data sources in the same
# module that the policy references. A conditional expression can reference more
# than one document, so their actions are combined. Undefined if any document
# can't be evaluated statically.
eni_policy_allowed_actions(module, policy) := {lower(action) |
	some document in eni_policy_documents(module, policy)
	some statement in document.expressions.statement
	object.get(statement, ["effect", "constant_value"], "Allow") == "Allow"
	some action in statement.actions.constant_value
} if {
	documents := eni_policy_documents(module, policy)
	count(documents) > 0
	every document in documents {
		eni_policy_document_resolvable(document)
	}
}

eni_policy_documents(module, policy) := {document |
	some ref in eni_references(policy)
	document := eni_module_resource(module, ref)
	document.type == "aws_iam_policy_document"
}

# Statements from dynamic blocks or merged source/override documents don't appear
# in the configuration, so documents using them can't be evaluated.
eni_policy_document_resolvable(document) if {
	is_array(document.expressions.statement)
	not document.expressions.source_policy_documents
	not document.expressions.override_policy_documents
	not document.expressions.source_json
	not document.expressions.override_json
	every statement in document.expressions.statement {
		eni_policy_document_statement_resolvable(statement)
	}
}

eni_policy_document_statement_resolvable(statement) if {
	not statement.effect.references
	not statement.actions.references
	not statement.not_actions
}

deny_vpc_lambdas_missing_eni_policy contains msg if {
	some address in vpc_lambdas_missing_eni_policy
	msg := sprintf("Lambda attached to VPC is missing ENI policy: %v", [[address]])
}
