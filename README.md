# OPA Policy

## Tools installed

- [conftest](https://github.com/open-policy-agent/conftest)
- [terraform](https://www.terraform.io/)
- [Open Policy Agent (opa) cli](https://www.openpolicyagent.org/docs/latest/#running-opa)

## Things we are testing for

| Name | Description | Severity |
| ---- | ----------- | -------- | 
| API gateway integration URI | Checks if the URI is in the correct format if the API gateway integration has a type of: `AWS`, `AWS_PROXY`, `HTTP`, or `HTTP_PROXY` | DENY |
| CloudFront custom error response path | Checks that a CloudFront custom error response's `response_page_path` starts with a `/` | DENY |
| CloudFront S3 default root object | Checks that a CloudFront distribution whose default cache behaviour targets an S3 origin (or an origin group with an S3 member) sets a `default_root_object` | DENY |
| Cloudwatch log metric pattern | Checks if the Cloudwatch log metric pattern is valid | WARN |
| Container name spaces | Checks if ECS container definitions have a name with spaces in it | DENY |
| Container definition trailing commas | Checks if ECS container definitions have trailing commas in it | DENY |
| Invalid effect | IAM Policy `Effect` is only `Allow` or `Deny` | DENY |
| Lambda alias version | A Lambda alias that points to a numbered `function_version` must not target a function created in the same plan without `publish = true` (only `$LATEST` would exist) | DENY |
| Lambda permission public principal | Lambda permissions cannot use a public `*` principal | DENY |
| Lambda VPC ENI permission | A lambda attached to a VPC (non-empty or unknown `subnet_ids`, in the root or a child module) has a role from the same module without permission to manage ENIs: the `AWSLambdaVPCAccessExecutionRole` or `AWSLambdaENIManagementAccess` managed policy, or an inline/custom policy allowing `ec2:CreateNetworkInterface`, `ec2:DescribeNetworkInterfaces` and `ec2:DeleteNetworkInterface`. Policies that can't be evaluated at plan time are assumed to be valid | DENY |
| Postgres DB password | Postgres DB password is:<ul><li>greater than 8 characters</li><li>does not contain `/`, `"` or `@`</li><li>is not on the reserved list</li></ul> | DENY |
| Postgres DB username | Postgres DB username:<ul><li>starts with a letter</li><li>is no longer than 63 characters</li><li>is not on the reserved list</li></ul> | DENY |
| Postgres DB name | Postgres DB name is:<ul><li>is not on the reserved list</li></ul> | DENY |
| Security group invalid ports | Deny if protocol is set to `-1` but the port range is not set to `0` | DENY |
| SNS topic encryption | SNS topics must set `kms_master_key_id` to a customer managed or AWS managed KMS key | DENY |
| SSM parameter name | Checks that an SSM parameter name does not start with `aws` or `ssm` (case-insensitive) | DENY |
| Tagging | All resources that allow tags have a `CostCentre` and `Terraform` tag, including tags inherited from the provider's `default_tags` (`tags_all`) | WARN |
| Unscoped IAM Service Roles | IAM role trust policies and resource policies (S3, SNS, SQS, KMS, Secrets Manager, ECR, CloudWatch Logs) that allow a service `Principal` should have an `aws:SourceAccount`, `aws:SourceArn`, `aws:SourceOrgID`, `aws:SourceOrgPaths` or `aws:SourceOwner` condition (not a negated or `Null` operator) limiting access to the account. (`sts:AssumeRole` actions, alone or with `sts:TagSession`/`sts:SetSourceIdentity`, are excepted) | WARN |
| Unsupported Lambda runtime | Checks if a lambda function being created or updated uses an unsupported runtime | DENY |
| WAF duplicate priorities | Checks if the WAF rule has duplicate priorities | DENY |

## How to run tests

Run the following command to run opa tests:

```bash
  make test
```

Run the following command to generate tf.plan to run against the test environment:

```bash
  make generate-plan
```

Run the following command to run conftest against an example tf.plan:

```bash
  make test-plan
```

`test_inputs/test.json` intentionally contains resources that fail the checks, so `make test-plan` exits with an error. CI instead runs the following command, which compares the `FAIL`/`WARN` results against `test_inputs/expected_results.txt`:

```bash
  make test-plan-ci
```

If a policy change intentionally changes these results, regenerate the expected results with `make update-plan-expected` and review the diff.

Run the following command to compile the policies in strict mode:

```bash
  make check
```
