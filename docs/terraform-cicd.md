# Terraform CI/CD for AWS

`terraform-cicd.yml` is a reusable workflow that plans and applies a Terraform root
module in an AWS account.

- **On a pull request** it checks formatting, validates and plans. It posts the plan
  as a comment on the PR.
- **When the PR is reviewed and merged** to the default branch, it plans again on the
  merged code and applies that plan.

The caller only says which folder to run. Where it deploys comes from the code: the
region and account in the root's AWS provider. The state location is worked out from that
account and region and the repository, so nobody chooses it. There are no stored AWS
keys: the workflow signs in with GitHub's OIDC token and an IAM role in that account.

- [How it runs](#how-it-runs)
- [Where it deploys](#where-it-deploys)
- [Before you start: the account's backend](#before-you-start-the-accounts-backend)
- [Set up your repo](#set-up-your-repo)
- [Usage examples](#usage-examples)
- [Inputs, secrets and outputs](#inputs-secrets-and-outputs)
- [Troubleshooting](#troubleshooting)
- [Limits](#limits)

## How it runs

```
 Pull request opened / updated                 Merge to main (or "Run workflow" on main)
 ─────────────────────────────                 ─────────────────────────────────────────
 plan job                                      plan job
   checkout                                      checkout
   read account + region from the code           read account + region from the code
   sign in to AWS (OIDC)                         sign in to AWS (OIDC)
   check the state bucket exists                 check the state bucket exists
   GitHub App token for private modules          GitHub App token for private modules
   terraform fmt -check                          terraform fmt -check
   terraform init  (S3 backend)                  terraform init  (S3 backend)
   terraform validate                            terraform validate
   terraform plan                                terraform plan -out=tfplan
   comment the plan on the PR                    upload tfplan + .terraform.lock.hcl
                                                        │  only if the plan has changes
                                                        ▼
                                               apply job
                                                 waits for approval, if `environment` is set
                                                 checkout, download tfplan
                                                 sign in to AWS (OIDC), GitHub App token
                                                 terraform init
                                                 terraform apply tfplan
```

### Which event does what

| Event | Plan | PR comment | Apply |
|---|---|---|---|
| `pull_request` | yes | yes | no |
| `push` to the default branch | yes | no | if the plan has changes |
| `workflow_dispatch` on the default branch | yes | no | if the plan has changes |
| `push` or `workflow_dispatch` on any other branch | yes | no | no |

The apply job applies the plan file the plan job saved, not a new plan. What gets
applied is exactly what the plan job showed in its run.

### AWS sign-in

Both jobs assume `arn:aws:iam::<account>:role/github-terraform-deployment`, a role in the
root's account that trusts GitHub's OIDC provider in the same account. AWS exchanges the
job's GitHub token for one-hour credentials. If the credentials turn out to belong to any
other account, the run stops.

### Terraform state

The workflow works out where state goes, from the account, the region and the repository:

```
bucket  nx1-terraform-backend-<account>-<region>
key     <github org>/<github repo>/<region>/terraform.tfstate
```

For example, `nexuscognitive/data-platform-infra` deploying to `ca-central-1` in account
`491085388067` keeps its state at:

```
s3://nx1-terraform-backend-491085388067-ca-central-1/nexuscognitive/data-platform-infra/ca-central-1/terraform.tfstate
```

The same repository, account and region always resolve to the same state. Callers can't
override it.

Locking uses S3's native lock file, a `.tflock` object next to the state, so no DynamoDB
table is needed. This needs Terraform 1.10 or later.

Before `init`, the workflow checks that the bucket exists. If it doesn't, the run stops
with an error that names the bucket and the account.

### Private modules

When `GH_APP_CLIENT_ID` and `GH_APP_PRIVATE_KEY` are passed, each job creates a GitHub App
token that can read the caller's organisation's repositories. Git then uses it for every
module source under `github.com/<org>/`, whether written as `https://github.com/<org>/...`,
`ssh://git@github.com/<org>/...` or `git@github.com:<org>/...`. The token expires after an
hour. Without these secrets, only public module sources can be fetched.

### The PR comment

Each root module and region gets one comment, which is updated on every push to the PR
rather than repeated. The comment shows:

- a pass or fail mark for each step: fmt, init, validate, plan
- the plan's summary line, for example `Plan: 1 to add, 0 to change, 0 to destroy.`
- the full plan, folded. Plans over 60,000 characters are cut; the whole plan is always
  in the run log.
- the account, the state key, the commit and a link to the run

If `init`, `validate` or `plan` fails, the comment shows the error, and the job fails.

### When the job fails

- The state bucket doesn't exist, or the role can't read it.
- `terraform fmt -check` finds unformatted files. The plan still runs and is posted, so
  reviewers can read it, but the job is marked failed and nothing is applied.
- `init`, `validate` or `plan` fails.
- On apply, the state changed after the plan was made. Terraform refuses a stale saved
  plan. Re-run the workflow to plan again.

## Where it deploys

The workflow reads the target from the root module's default AWS provider, the
`provider "aws"` block without `alias`. It must set both values as literals:

```hcl
provider "aws" {
  region              = "ca-central-1"
  allowed_account_ids = ["491085388067"]
}
```

- `region` is where the root deploys and which regional state bucket it uses.
- `allowed_account_ids`, with exactly one ID, is which account the workflow signs in to.
  Terraform also refuses to run against any other account.

They have to be literals because the workflow reads them before `terraform init`, to pick
the state bucket. A variable, a local or an interpolation stops the run with an error that
names the file. Aliased providers, for resources in other regions, can be set however you
like. Their resources live in the default provider's state.

**Changing `region` moves the root.** The new region has its own, empty state, so the plan
shows everything as new, while the old region's resources keep running, tracked in the old
bucket. Treat it as a migration, not a one-line change.

## Before you start: the account's backend

The workflow runs only in an account that already has three things:

| Resource | How many |
|---|---|
| GitHub's OIDC provider | one per account |
| IAM role `github-terraform-deployment` that trusts your repository | one per account |
| State bucket `nx1-terraform-backend-<account_id>-<region>` | one per region you deploy to |

The workflow never creates them, and has no fallback when they're missing.

- **NexusOne accounts** are set up in
  [nx1-terraform-backend-buckets](https://github.com/nexuscognitive/nx1-terraform-backend-buckets),
  one folder per account. There the role trusts every `nexuscognitive` repository, so a new
  repository needs no change. To deploy to a region that has no bucket yet, open a PR that
  adds it there.
- **Customer accounts** each get a dedicated backend repository, bootstrapped once with
  disposable credentials from the customer. Their role trusts only the repositories that
  deploy for that customer.

Both build the role with the
[github-oidc](https://github.com/nexuscognitive/nx1-terraform-aws-modules/tree/main/github-oidc)
module and the buckets with the
[s3](https://github.com/nexuscognitive/nx1-terraform-aws-modules/tree/main/s3) module. The
backend repository's README covers bootstrapping a new account.

The role trusts three kinds of run:

| Run | OIDC `sub` |
|---|---|
| Plan on a PR | `repo:<owner>/<repo>:pull_request` |
| Apply on `main`, no environment | `repo:<owner>/<repo>:ref:refs/heads/main` |
| Apply in a GitHub environment | `repo:<owner>/<repo>:environment:<name>` |

Any other run gets no credentials, for example a push to a feature branch.

`nexuscognitive` uses immutable IDs in this claim, so `<owner>/<repo>` is sent as
`nexuscognitive@175153719/<repo>@<repo_id>`. The role is built with `github_org_id` to
match. An organisation without immutable IDs sends plain `<org>/<repo>`.

## Set up your repo

### 1. The Terraform code

Your root module needs an empty S3 backend and a default AWS provider with a literal
region and account:

```hcl
terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }

  backend "s3" {}
}

provider "aws" {
  region              = "ca-central-1"
  allowed_account_ids = ["491085388067"]
}
```

To use the region or account elsewhere in the code, read them from
`data "aws_region"` and `data "aws_caller_identity"` instead of repeating them.

### 2. The caller workflow

Add `.github/workflows/terraform.yml` to your repo:

```yaml
name: Terraform

on:
  pull_request:
    branches: [main]
    paths: ["infra/**", ".github/workflows/terraform.yml"]
  push:
    branches: [main]
    paths: ["infra/**", ".github/workflows/terraform.yml"]
  workflow_dispatch:

# One run per branch or PR at a time. A new push to a PR cancels its older plan.
# Runs on main wait in line, so an apply is never cut off halfway.
concurrency:
  group: terraform-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

permissions:
  id-token: write       # OIDC token for AWS
  contents: read
  pull-requests: write  # plan comment

jobs:
  terraform:
    uses: nexuscognitive/global_ci_template/.github/workflows/terraform-cicd.yml@main
    with:
      working_directory: infra
    secrets:
      GH_APP_CLIENT_ID: ${{ vars.RELEASE_BOT_CLIENT_ID }}
      GH_APP_PRIVATE_KEY: ${{ secrets.RELEASE_BOT_PRIVATE_KEY }}
```

- **The `permissions` block is required.** A reusable workflow can't have more permissions
  than its caller, and without `id-token: write` the AWS sign-in fails.
- **The `secrets` block is only needed for private modules,** such as
  `nx1-terraform-aws-modules`. The release bot GitHub App's ID and key are organisation-wide.
  The app has to be installed on the module repositories.

### 3. Require review before apply

The apply runs when a PR merges, so the merge has to be the review. In **Settings →
Branches** (or Rules), protect `main`:

- Require a pull request with at least one approval.
- Require the plan check to pass. With the caller above, it is named
  `terraform / Plan (infra)`.

## Usage examples

### Hold every apply for a manual approval

Create a GitHub environment, for example `production`, with required reviewers, and pass
its name. After a merge, the plan runs, then the apply waits in the Actions tab until a
reviewer approves it.

```yaml
jobs:
  terraform:
    uses: nexuscognitive/global_ci_template/.github/workflows/terraform-cicd.yml@main
    with:
      working_directory: infra
      environment: production
    secrets:
      GH_APP_CLIENT_ID: ${{ vars.RELEASE_BOT_CLIENT_ID }}
      GH_APP_PRIVATE_KEY: ${{ secrets.RELEASE_BOT_PRIVATE_KEY }}
```

### Several accounts or regions

Give each account, or each region, its own root folder with its own provider, and one job
per folder. Each folder gets its own state and its own PR comment. Every account and region
needs a state bucket in the account's backend repository.

```
terraform/
├── dev/          provider "aws" { region = "ca-central-1", allowed_account_ids = ["111111111111"] }
└── production/   provider "aws" { region = "ca-central-1", allowed_account_ids = ["222222222222"] }
```

```yaml
jobs:
  dev:
    uses: nexuscognitive/global_ci_template/.github/workflows/terraform-cicd.yml@main
    with:
      working_directory: terraform/dev
    secrets: { GH_APP_CLIENT_ID: "${{ vars.RELEASE_BOT_CLIENT_ID }}", GH_APP_PRIVATE_KEY: "${{ secrets.RELEASE_BOT_PRIVATE_KEY }}" }

  production:
    needs: dev                         # apply to production only after dev
    uses: nexuscognitive/global_ci_template/.github/workflows/terraform-cicd.yml@main
    with:
      working_directory: terraform/production
      environment: production
    secrets: { GH_APP_CLIENT_ID: "${{ vars.RELEASE_BOT_CLIENT_ID }}", GH_APP_PRIVATE_KEY: "${{ secrets.RELEASE_BOT_PRIVATE_KEY }}" }
```

A root that needs resources in a second region can also add an aliased provider for it,
`provider "aws" { alias = "use1", region = "us-east-1" }`, and keep one state.

### Use the plan result in a later job

```yaml
jobs:
  terraform:
    uses: nexuscognitive/global_ci_template/.github/workflows/terraform-cicd.yml@main
    with: { working_directory: infra }

  notify:
    needs: terraform
    if: needs.terraform.outputs.has_changes == 'true'
    runs-on: ubuntu-latest
    steps:
      - run: echo "infrastructure changed"
```

## Inputs, secrets and outputs

| Input | Required | Default | Description |
|---|---|---|---|
| `working_directory` | no | `.` | Directory of the root module. Its default AWS provider sets the region and account. |
| `aws_role_name` | no | `github-terraform-deployment` | Role, in the root's account, that trusts GitHub OIDC. |
| `var_file` | no | | `.tfvars` file, relative to `working_directory`. |
| `terraform_version` | no | `1.17.3` | Terraform version to install. |
| `environment` | no | | GitHub environment for the apply job. Use it to require approval. |

| Secret | Required | Description |
|---|---|---|
| `GH_APP_CLIENT_ID` | for private modules | Client ID of a GitHub App with read access to the module repositories. |
| `GH_APP_PRIVATE_KEY` | for private modules | That app's private key. |

| Output | Description |
|---|---|
| `has_changes` | `'true'` when the plan has changes. |

Permissions the caller must grant: `id-token: write`, `contents: read` and
`pull-requests: write`.

The workflow sets these variables for Terraform: `TF_IN_AUTOMATION=1`, `TF_INPUT=0`, plus
`AWS_REGION` and the session credentials from the sign-in.

## Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `Can't read where to deploy: ...` | The root has no default `provider "aws"`, has more than one, or sets `region` or `allowed_account_ids` from a variable | Give the root one `provider "aws"` without `alias`, with a literal `region` and one literal account in `allowed_account_ids`. |
| `No Terraform backend: State bucket ... is missing or not readable` | The account isn't bootstrapped, or the region has no bucket yet | Add the region's bucket in the account's backend repository. |
| `Not authorized to perform sts:AssumeRoleWithWebIdentity` | The token's `sub` isn't trusted by the role. The denied `sub` is in CloudTrail (`AssumeRoleWithWebIdentity` events). | Compare with the table under [Before you start](#before-you-start-the-accounts-backend). A customer account trusts only its listed repositories. A feature-branch push is refused on purpose. |
| `Credentials could not be loaded` / no OIDC token | The caller lacks `id-token: write`, or the PR comes from a fork | Add the permission. Fork PRs can't get a token. |
| `Could not download module` / `Authentication failed` for `github.com/<org>/...` | The GitHub App secrets weren't passed, or the app isn't installed on the module repository | Pass both secrets, and install the app on the repository with Contents: read. |
| `Saved plan is stale` | Another apply changed the state after this plan was made | Re-run the workflow. |
| `Error acquiring the state lock` | Another run holds the lock, or a cancelled run left it behind | Wait (runs wait up to 10 minutes). If the lock was left over, run `terraform force-unlock <id>`. |
| `Resource not accessible by integration` when commenting | The caller lacks `pull-requests: write` | Add it. |

## Limits

- **One state per repository, account and region.** Two root folders in one repository
  whose providers name the same account and region would share a state key. Keep one root
  per account and region.
- **Fork PRs** can't plan, because GitHub gives them no OIDC token.
- **Plans are visible on the PR.** Mark secret values `sensitive = true`, so the plan shows
  `(sensitive value)`. Saved plan files are kept as run artifacts for 3 days.
- **This repository must stay public**, or be shared with the caller's organisation, so
  other repositories can use its workflows.
