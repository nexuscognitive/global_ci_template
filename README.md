# global_ci_template

Shared GitHub Actions workflows for NexusOne repositories. Each workflow here is written
once and reused: a repository calls it from its own workflow with
`uses: nexuscognitive/global_ci_template/.github/workflows/<file>@main`, passes its inputs
and secrets, and gets the same build, scan, release or deployment steps as every other
repository. A fix or improvement made here reaches every caller.

A few workflows are run by hand in this repository instead (`workflow_dispatch`), for jobs
that aren't tied to one repository, such as mirroring public images.

## Workflows

| Workflow | How it's used | What it does | Docs |
|---|---|---|---|
| [terraform-cicd.yml](.github/workflows/terraform-cicd.yml) | called | Terraform on AWS: plan on pull requests with the plan posted as a PR comment, apply on merge. Region and account come from the root's AWS provider; OIDC sign-in; derived S3 state location. | [docs/terraform-cicd.md](docs/terraform-cicd.md) |
| [build-push-acr.yml](.github/workflows/build-push-acr.yml) | called | Builds, squashes and pushes images to Azure Container Registry on a tag, scans them with Trivy and uploads the results to Trino. | |
| [build-with-trivy.yml](.github/workflows/build-with-trivy.yml) | called | Builds and pushes images to ACR on a tag and scans them with Trivy (no squash, no Trino upload). | |
| [image_scan.yml](.github/workflows/image_scan.yml) | called or by hand | Scans one image with Trivy and uploads the results to Trino. | |
| [release-images.yml](.github/workflows/release-images.yml) | called | Records every container image a release deploys, with the tag that wins, in the run summary and in Trino. | [docs/release-images.md](docs/release-images.md) |
| [app_deployer.yml](.github/workflows/app_deployer.yml) | called | Packages and deploys an NX1 app (DAGs and artifacts) with the NX1 SDK. | |
| [mirror-public-images-acr.yml](.github/workflows/mirror-public-images-acr.yml) | by hand | Copies public images into ACR under their `name:tag`, scans them with Trivy and uploads the results to Trino. | |
| [custom_images_push_acr.yml](.github/workflows/custom_images_push_acr.yml) | by hand | Builds utility images from folders in other repositories, pushes them to ACR, scans them and uploads the results to Trino. | |
| [release-images-test.yml](.github/workflows/release-images-test.yml) | on PRs here | Tests the release-images collector script. | |

Scripts used by the workflows are in [.github/scripts/](.github/scripts/).

## Using a workflow

Reference it from a job in your repository's workflow, pinned to `@main` or to a branch
while testing a change:

```yaml
jobs:
  build:
    uses: nexuscognitive/global_ci_template/.github/workflows/build-push-acr.yml@main
    with:
      images: '[{"name": "my-app", "dockerfile": "Dockerfile", "context": "."}]'
    secrets:
      ACR_REGISTRY: ${{ secrets.ACR_REGISTRY }}
      ACR_USERNAME: ${{ secrets.ACR_USERNAME }}
      ACR_PASSWORD: ${{ secrets.ACR_PASSWORD }}
```

- A called workflow gets only the secrets the caller passes, explicitly or with
  `secrets: inherit`.
- It can't have more permissions than the caller's `permissions` block grants.

This repository has to stay public, or be shared with the callers' organisation, for other
repositories to use its workflows.

## Contributing

- Test a change from a caller by pointing its `uses:` at your branch, `@<branch>`, before
  merging to `main`. Every caller on `@main` picks up a change as soon as it merges.
- Add new inputs as optional, with defaults that keep today's behaviour, so existing
  callers don't break.
- A workflow with more than a few inputs gets a page in [docs/](docs/), linked from the
  table above.
