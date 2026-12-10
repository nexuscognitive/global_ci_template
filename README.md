# global_ci_template
## release-images.yml

Lists every container image a tag deploys, with the tag that actually wins, for repos
that deploy with Terraform and local Helm charts: the root `variables.tf` default, else
what the module call passes, else the module's default, else the values file, the
chart's `values.yaml` or its `appVersion`. Images that only a setting turns on are
listed with `enabled_by_default=false`, as are those another value of a root variable
validated by `contains([...], var.x)` deploys (`only_with`, e.g. `spark_version=4`).
A chart component no setting turns on (a test pod, a disabled sidecar) isn't listed,
so the list is what the release deploys with everything enabled. The table goes to the
run summary and to Trino.

```yaml
  images:
    needs: release
    uses: nexuscognitive/global_ci_template/.github/workflows/release-images.yml@main
    with:
      terraform_roots: |
        core=terraform/core
        tenant=terraform/tenant
      charts: |                   # optional: charts installed outside Terraform
        operator=helm/operator
      built_images: my-deployer   # optional: images this pipeline builds
    secrets:
      TRINO_HOST: ${{ secrets.TRINO_HOST }}
      TRINO_USER: ${{ secrets.TRINO_USER }}
      TRINO_PASSWORD: ${{ secrets.TRINO_PASSWORD }}
      TRINO_CATALOG: ${{ secrets.TRINO_CATALOG }}
      TRINO_SCHEMA: ${{ secrets.TRINO_SCHEMA }}
```

The Trino table (`release_table`, default `release_images`, next to the Trivy table in
`TRINO_CATALOG`.`TRINO_SCHEMA`) has one row per image per release, `release_tag |
image_name | image_tag`, named as in the Trivy scan table so the two join. `image_name` has no
registry (`nx1-tenant-api`, `grafana/alloy`). Where each tag is set and whether the
image is on by default are in the run summary.

```sql
-- Vulnerabilities in the images release 1.19.0 deploys
SELECT r.image_name, r.image_tag, t.vulnerability_id, t.severity, t.pkg_name, t.fixed_version
FROM release_images r
JOIN trivy_results t ON t.image_name = r.image_name AND t.image_tag = r.image_tag
WHERE r.release_tag = '1.19.0';

-- Tags that changed between two releases
SELECT image_name, a.image_tag AS previous_tag, b.image_tag AS new_tag
FROM (SELECT * FROM release_images WHERE release_tag = '1.18.0') a
FULL JOIN (SELECT * FROM release_images WHERE release_tag = '1.19.0') b USING (image_name)
WHERE a.image_tag IS DISTINCT FROM b.image_tag;
```

Only `release` and `dev` tags are uploaded by default (`upload_channels`). A re-run or
a moved tag replaces the tag's earlier rows; if the Trino connector can't `DELETE`,
the rows are added again, so use `SELECT DISTINCT`. Rows are keyed by the release tag
alone, so a second repo needs its own `release_table`. A collector error is a warning,
never a failed release run.

The script is `.github/scripts/release-images.py`; the workflow checks it out at its
own commit, with the caller's token, so this repo has to stay public. Its tests
(`release-images-test.py`) run on pull requests here (`release-images-test.yml`). To
try it locally:

```bash
pip install python-hcl2==8.2.0 PyYAML==6.0.4
python3 .github/scripts/release-images.py collect --repo ../my-repo \
  --root tenant=terraform/tenant --release-tag 1.2.3 --out images.json
```
