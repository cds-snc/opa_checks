package tests

import rego.v1

import data.main as main

test_scoped_service_principals if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_iam_policy",
		"change": {"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"\",\"Effect\":\"Allow\",\"Action\":\"kms:*\",\"Principal\":{\"Service\":\"s3.amazonaws.com\"},\"Condition\":{\"StringLike\":{\"AWS:SourceAccount\":\"account\"}}}]}"}},
	}]}

	count(r) == 0
}

test_unscoped_service_principals if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_iam_policy",
		"change": {"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"\",\"Effect\":\"Allow\",\"Action\":\"kms:*\",\"Principal\":{\"Service\":\"s3.amazonaws.com\"}}]}"}},
	}]}

	count(r) == 1
	r[_] == "IAM policies with service principals and no account condition: [\"foo\"]"
}

test_unscoped_service_principals_sts_type if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [{
		"address": "foo",
		"type": "aws_iam_policy",
		"change": {"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"\",\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Principal\":{\"Service\":\"s3.amazonaws.com\"}}]}"}},
	}]}

	count(r) == 0
}

test_unscoped_service_principal_role_trust_policy if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [
		{
			"address": "bucket",
			"type": "aws_s3_bucket",
			"change": {"after": {}},
		},
		{
			"address": "foo",
			"type": "aws_iam_role",
			"change": {"after": {"assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":{\"Effect\":\"Allow\",\"Action\":[\"sts:AssumeRole\",\"lambda:InvokeFunction\"],\"Principal\":{\"Service\":\"lambda.amazonaws.com\"}}}"}},
		},
	]}

	count(r) == 1
	r[_] == "IAM policies with service principals and no account condition: [\"foo\"]"
}

test_assume_role_array_exempt if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [
		{
			"address": "bucket",
			"type": "aws_s3_bucket",
			"change": {"after": {}},
		},
		{
			"address": "foo",
			"type": "aws_iam_role",
			"change": {"after": {"assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:AssumeRole\"],\"Principal\":{\"Service\":\"lambda.amazonaws.com\"}}]}"}},
		},
	]}

	count(r) == 0
}

test_unscoped_service_principal_bucket_policy if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [
		{
			"address": "bucket",
			"type": "aws_s3_bucket",
			"change": {"after": {}},
		},
		{
			"address": "foo",
			"type": "aws_s3_bucket_policy",
			"change": {"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":{\"Effect\":\"Allow\",\"Action\":[\"s3:PutObject\"],\"Principal\":{\"Service\":\"logging.s3.amazonaws.com\"},\"Resource\":\"*\"}}"}},
		},
	]}

	count(r) == 1
	r[_] == "IAM policies with service principals and no account condition: [\"foo\"]"
}

test_scoped_service_principal_bucket_policy_source_arn if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [
		{
			"address": "bucket",
			"type": "aws_s3_bucket",
			"change": {"after": {}},
		},
		{
			"address": "foo",
			"type": "aws_s3_bucket_policy",
			"change": {"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:PutObject\",\"Principal\":{\"Service\":\"logging.s3.amazonaws.com\"},\"Resource\":\"*\",\"Condition\":{\"ArnLike\":{\"aws:SourceArn\":\"arn:aws:s3:::bucket\"}}}]}"}},
		},
	]}

	count(r) == 0
}

test_scoped_service_principal_sns_string_equals if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [
		{
			"address": "bucket",
			"type": "aws_s3_bucket",
			"change": {"after": {}},
		},
		{
			"address": "foo",
			"type": "aws_sns_topic_policy",
			"change": {"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sns:Publish\",\"Principal\":{\"Service\":\"events.amazonaws.com\"},\"Resource\":\"*\",\"Condition\":{\"StringEquals\":{\"aws:sourceaccount\":\"123456789012\"}}}]}"}},
		},
	]}

	count(r) == 0
}

test_scoped_service_principal_kms_org_id if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [
		{
			"address": "bucket",
			"type": "aws_s3_bucket",
			"change": {"after": {}},
		},
		{
			"address": "foo",
			"type": "aws_kms_key",
			"change": {"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"kms:Decrypt\",\"Principal\":{\"Service\":\"logs.amazonaws.com\"},\"Resource\":\"*\",\"Condition\":{\"StringEquals\":{\"aws:SourceOrgID\":\"o-abc\"}}}]}"}},
		},
	]}

	count(r) == 0
}

test_unscoped_service_principal_unrelated_condition if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [
		{
			"address": "bucket",
			"type": "aws_s3_bucket",
			"change": {"after": {}},
		},
		{
			"address": "foo",
			"type": "aws_kms_key",
			"change": {"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"kms:Decrypt\",\"Principal\":{\"Service\":\"logs.amazonaws.com\"},\"Resource\":\"*\",\"Condition\":{\"StringEquals\":{\"kms:ViaService\":\"s3.amazonaws.com\"}}}]}"}},
		},
	]}

	count(r) == 1
	r[_] == "IAM policies with service principals and no account condition: [\"foo\"]"
}

test_service_principal_deny_statement if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [
		{
			"address": "bucket",
			"type": "aws_s3_bucket",
			"change": {"after": {}},
		},
		{
			"address": "foo",
			"type": "aws_s3_bucket_policy",
			"change": {"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"s3:*\",\"Principal\":{\"Service\":\"logging.s3.amazonaws.com\"},\"Resource\":\"*\"}]}"}},
		},
	]}

	count(r) == 0
}

service_principal_test_warn(statement) := r if {
	r := main.warn_policy_documents_with_service_principals_and_no_account_conditions with input as {"resource_changes": [
		{"address": "aws_s3_bucket.other", "type": "aws_s3_bucket", "change": {"after": {}}},
		{
			"address": "aws_iam_role.foo",
			"type": "aws_iam_role",
			"change": {"after": {"assume_role_policy": json.marshal({"Version": "2012-10-17", "Statement": [statement]})}},
		},
	]}
}

test_eks_pod_identity_trust_policy_exempt if {
	r := service_principal_test_warn({
		"Effect": "Allow",
		"Principal": {"Service": "pods.eks.amazonaws.com"},
		"Action": ["sts:AssumeRole", "sts:TagSession"],
	})

	count(r) == 0
}

test_assume_role_with_set_source_identity_exempt if {
	r := service_principal_test_warn({
		"Effect": "Allow",
		"Principal": {"Service": "lambda.amazonaws.com"},
		"Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
	})

	count(r) == 0
}

test_tag_session_without_assume_role_not_exempt if {
	r := service_principal_test_warn({
		"Effect": "Allow",
		"Principal": {"Service": "pods.eks.amazonaws.com"},
		"Action": "sts:TagSession",
	})

	r == {"IAM policies with service principals and no account condition: [\"aws_iam_role.foo\"]"}
}

test_assume_role_with_other_actions_not_exempt if {
	r := service_principal_test_warn({
		"Effect": "Allow",
		"Principal": {"Service": "pods.eks.amazonaws.com"},
		"Action": ["sts:AssumeRole", "sts:TagSession", "s3:GetObject"],
	})

	count(r) == 1
}

test_negated_and_null_conditions_do_not_scope if {
	every condition in [
		{"StringNotEquals": {"aws:SourceAccount": "123456789012"}},
		{"StringNotLike": {"aws:SourceAccount": "1234*"}},
		{"ArnNotEquals": {"aws:SourceArn": "arn:aws:s3:::bucket"}},
		{"ArnNotLike": {"aws:SourceArn": "arn:aws:s3:::bucket"}},
		{"ForAnyValue:StringNotEqualsIgnoreCase": {"aws:SourceOrgPaths": "o-abc/*"}},
		{"Null": {"aws:SourceArn": "false"}},
	] {
		count(service_principal_test_warn({
			"Effect": "Allow",
			"Principal": {"Service": "events.amazonaws.com"},
			"Action": "sns:Publish",
			"Condition": condition,
		})) == 1
	}
}

test_scoping_condition_alongside_null_condition if {
	r := service_principal_test_warn({
		"Effect": "Allow",
		"Principal": {"Service": "events.amazonaws.com"},
		"Action": "sns:Publish",
		"Condition": {
			"Null": {"aws:SourceArn": "false"},
			"ArnEquals": {"aws:SourceArn": "arn:aws:events:ca-central-1:123456789012:rule/foo"},
		},
	})

	count(r) == 0
}
