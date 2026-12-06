package main

import rego.v1

# Resource types (and the attribute holding their JSON policy) whose policies can
# grant access to a `Principal`, i.e. trust and resource-based policies.
# aws_lambda_permission is covered separately and aws_iam_policy is kept for
# backwards compatibility.
service_principal_policy_attributes := {
	"aws_cloudwatch_log_resource_policy": "policy_document",
	"aws_ecr_repository_policy": "policy",
	"aws_iam_policy": "policy",
	"aws_iam_role": "assume_role_policy",
	"aws_kms_key": "policy",
	"aws_s3_bucket_policy": "policy",
	"aws_secretsmanager_secret_policy": "policy",
	"aws_sns_topic": "policy",
	"aws_sns_topic_policy": "policy",
	"aws_sqs_queue": "policy",
	"aws_sqs_queue_policy": "policy",
}

# Condition keys (compared case-insensitively) that scope a service principal to
# the calling account or organization.
service_principal_account_condition_keys := {
	"aws:sourceaccount",
	"aws:sourcearn",
	"aws:sourceorgid",
	"aws:sourceorgpaths",
	"aws:sourceowner",
}

# sts:AssumeRole is exempt, alone or with the session actions that trust policies
# such as EKS Pod Identity grant alongside it.
service_principal_exempt_actions := {"sts:assumerole"}

service_principal_companion_actions := {"sts:tagsession", "sts:setsourceidentity"}

policy_statements(policy) := statements if {
	is_array(policy.Statement)
	statements := policy.Statement
}

policy_statements(policy) := statements if {
	is_object(policy.Statement)
	statements := [policy.Statement]
}

statement_actions(statement) := actions if {
	is_string(statement.Action)
	actions := [statement.Action]
}

statement_actions(statement) := actions if {
	is_array(statement.Action)
	actions := statement.Action
}

statement_only_exempt_actions(statement) if {
	actions := {lower(action) | some action in statement_actions(statement)}
	count(actions & service_principal_exempt_actions) > 0
	count(actions - (service_principal_exempt_actions | service_principal_companion_actions)) == 0
}

# Negated operators (StringNotEquals, ArnNotLike, ...) and Null match requests
# from other accounts, so they don't scope the principal.
statement_scoped_to_account(statement) if {
	some operator, conditions in statement.Condition
	not condition_operator_not_scoping(operator)
	some key, _ in conditions
	service_principal_account_condition_keys[lower(key)]
}

condition_operator_not_scoping(operator) if {
	base := regex.replace(lower(operator), `^for(any|all)values?:`, "")
	contains(base, "not")
}

condition_operator_not_scoping(operator) if {
	base := regex.replace(lower(operator), `^for(any|all)values?:`, "")
	base == "null"
}

unscoped_service_principal_statement(statement) if {
	statement.Principal.Service
	not lower(statement.Effect) == "deny"
	not statement_only_exempt_actions(statement)
	not statement_scoped_to_account(statement)
}

policy_has_unscoped_service_principal(policy) if {
	unscoped_service_principal_statement(policy_statements(policy)[_])
}

policy_documents_with_service_principals_and_no_account_conditions[r] := resources if {
	changes := input.resource_changes[r]
	resources := [resource |
		attribute := service_principal_policy_attributes[changes.type]
		resource := changes.address
		policy := json.unmarshal(changes.change.after[attribute])
		policy_has_unscoped_service_principal(policy)
	]
}

warn_policy_documents_with_service_principals_and_no_account_conditions contains msg if {
	resources := policy_documents_with_service_principals_and_no_account_conditions[_]
	resources != []
	msg := sprintf("IAM policies with service principals and no account condition: %v", [resources])
}
