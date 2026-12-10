#!/usr/bin/env python3
"""Tests for release-images.py, on a small Terraform tree with one local chart.

  python3 .github/scripts/release-images-test.py   # needs python-hcl2, PyYAML, helm

Runs in the release-images workflow before it reads the caller's repo.
"""

import importlib.util
import sys
import tempfile
import textwrap
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("release_images", HERE / "release-images.py")
ri = importlib.util.module_from_spec(spec)
sys.modules["release_images"] = ri
spec.loader.exec_module(ri)


def write(root: Path, files: dict):
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text).lstrip())


CHART = {
    "Chart.yaml": """
        apiVersion: v2
        name: app
        version: 0.1.0
        appVersion: "9.9"
    """,
    "values.yaml": """
        image:
          repository: example/app
          tag: ""
        helper:
          image: example/helper:0.1
        sidecar:
          enabled: false
          image:
            repository: docker.io/example/sidecar
            tag: "5"
    """,
    "templates/deploy.yaml": """
        apiVersion: apps/v1
        kind: Deployment
        metadata:
          name: {{ .Release.Name }}
        spec:
          template:
            spec:
              containers:
                - name: app
                  image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"
                - name: helper
                  image: {{ .Values.helper.image }}
                {{- if .Values.sidecar.enabled }}
                - name: sidecar
                  image: "{{ .Values.sidecar.image.repository }}:{{ .Values.sidecar.image.tag }}"
                {{- end }}
    """,
}

APP_MODULE = {
    "variables.tf": """
        variable "image_repo" {}
        variable "tag" {
          default = "1.0"
        }
    """,
    "main.tf": """
        resource "helm_release" "app" {
          name  = "app"
          chart = "${path.module}/chart"
          values = [
            templatefile("${path.module}/values.yaml", {
              repo = var.image_repo
              tag  = var.tag
            })
          ]
        }

        resource "kubernetes_job_v1" "db" {
          spec {
            template {
              spec {
                container {
                  name  = "psql"
                  image = "${var.image_repo}/postgres:17.12"
                }
              }
            }
          }
        }
    """,
    # Quoted: unquoted, "2.0" would be a YAML float and helm would deploy app:2 (as it
    # would for real).
    "values.yaml": """
        image:
          repository: ${repo}/app
          tag: "${tag}"
        helper:
          image: ${repo}/helper:3.1
    """,
    **{f"chart/{k}": v for k, v in CHART.items()},
}


def collect(root_dir: Path):
    c = ri.Collector(None, roots=[("t", root_dir)], charts=[]).run()
    return {r["image_full"]: r for r in ri.rows(c)}


class Hierarchy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        write(self.root, {f"modules/app/{k}": v for k, v in APP_MODULE.items()})
        write(self.root, {
            "variables.tf": """
                variable "image_repo" {
                  default = "reg.example.io"
                }
                variable "app_tag" {
                  default = "2.0"
                }
            """,
            "main.tf": """
                module "pinned" {
                  source     = "./modules/app"
                  image_repo = var.image_repo
                  tag        = var.app_tag
                }

                module "defaulted" {
                  source     = "./modules/app"
                  image_repo = var.image_repo
                }
            """,
        })
        self.rows = collect(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_root_variable_beats_module_default(self):
        r = self.rows["reg.example.io/app:2.0"]
        self.assertEqual(r["tag_source"], "root variable default")
        self.assertTrue(r["tag_defined_in"].endswith("variables.tf:5"), r["tag_defined_in"])

    def test_module_default_when_the_call_passes_nothing(self):
        r = self.rows["reg.example.io/app:1.0"]
        self.assertEqual(r["tag_source"], "module variable default")
        self.assertTrue(r["tag_defined_in"].endswith("modules/app/variables.tf:3"), r["tag_defined_in"])

    def test_one_row_per_image_named_as_trivy_names_it(self):
        r = self.rows["reg.example.io/helper:3.1"]  # used by both module calls
        self.assertEqual((r["registry"], r["image_name"], r["image_tag"]), ("reg.example.io", "helper", "3.1"))
        self.assertEqual(r["used_by"].count("module."), 2, r["used_by"])

    def test_values_file_beats_chart_values(self):
        r = self.rows["reg.example.io/helper:3.1"]
        self.assertEqual(r["tag_source"], "module values file")
        self.assertTrue(r["enabled_by_default"])

    def test_chart_component_no_setting_renders_is_left_out(self):
        self.assertNotIn("docker.io/example/sidecar:5", self.rows)

    def test_image_set_in_terraform(self):
        r = self.rows["reg.example.io/postgres:17.12"]
        self.assertEqual(r["tag_source"], "module code")
        self.assertTrue(r["nexusone_built"])


class ChartAppVersion(unittest.TestCase):
    def test_empty_tag_falls_back_to_app_version(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            write(root, {f"chart/{k}": v for k, v in CHART.items()})
            write(root, {"main.tf": """
                resource "helm_release" "app" {
                  name  = "app"
                  chart = "${path.module}/chart"
                }
            """})
            rows = collect(root)
            r = rows["example/app:9.9"]
            self.assertEqual(r["tag_source"], "chart appVersion")


class TemplatedSource(unittest.TestCase):
    def test_every_module_a_const_variable_can_pick(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            job = """
                variable "image_repo" {}
                resource "kubernetes_job_v1" "j" {
                  spec {
                    template {
                      spec {
                        container {
                          image = "${var.image_repo}/%s:1"
                        }
                      }
                    }
                  }
                }
            """
            write(root, {
                "embedded/main.tf": job % "grafana",
                "none/main.tf": job % "noop",
                "main.tf": """
                    variable "image_repo" {
                      default = "reg.example.io"
                    }
                    variable "monitoring_type" {
                      default = "none"
                    }
                    module "active" {
                      source     = "./${var.monitoring_type}"
                      image_repo = var.image_repo
                    }
                """,
            })
            rows = collect(root)
            self.assertIs(rows["reg.example.io/noop:1"]["enabled_by_default"], True)
            self.assertIs(rows["reg.example.io/grafana:1"]["enabled_by_default"], False)
            self.assertIn("module.active<embedded>", rows["reg.example.io/grafana:1"]["used_by"])


class AllowedValues(unittest.TestCase):
    def test_each_value_a_validation_allows_is_walked(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            write(root, {"main.tf": """
                variable "spark_version" {
                  type    = string
                  default = "3"
                  validation {
                    condition     = contains(["3", "4"], var.spark_version)
                    error_message = "3 or 4"
                  }
                }
            """ + JOB % ("spark", '"reg.example.io/spark${var.spark_version}:1"')
                + JOB % ("base", '"reg.example.io/base:1"')})
            rows = collect(root)
            self.assertEqual((rows["reg.example.io/spark3:1"]["enabled_by_default"],
                              rows["reg.example.io/spark3:1"]["only_with"]), (True, ""))
            self.assertEqual((rows["reg.example.io/spark4:1"]["enabled_by_default"],
                              rows["reg.example.io/spark4:1"]["only_with"]), (False, "spark_version=4"))
            self.assertEqual(rows["reg.example.io/base:1"]["only_with"], "")


class Cli(unittest.TestCase):
    def test_reads_the_repo_given_and_records_built_images(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            write(repo / "infra/modules/app", APP_MODULE)
            write(repo / "infra", {
                "variables.tf": """
                    variable "image_repo" {
                      default = "reg.example.io"
                    }
                """,
                "main.tf": """
                    module "app" {
                      source     = "./modules/app"
                      image_repo = var.image_repo
                    }
                """,
            })
            out = repo / "images.json"
            summary = repo / "summary.md"
            ri.main(["collect", "--repo", str(repo), "--root", "infra=infra", "--built-image", "deployer",
                     "--release-tag", "v2.1.0", "--out", str(out), "--summary", str(summary)])
            data = __import__("json").loads(out.read_text())
            self.assertEqual(data["channel"], "release")
            images = {r["image_full"]: r for r in data["images"]}
            self.assertEqual(images["reg.example.io/deployer:v2.1.0"]["tag_source"], "built by this pipeline")
            self.assertEqual(images["reg.example.io/app:1.0"]["tag_defined_in"], "infra/modules/app/variables.tf:3")
            self.assertIn("| `app` | `1.0` |", summary.read_text())

    def test_root_must_be_a_directory(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(SystemExit):
            ri.main(["collect", "--repo", d, "--root", "x=missing"])


JOB = """
    resource "kubernetes_job_v1" "%s" {
      spec {
        template {
          spec {
            container {
              image = %s
            }
          }
        }
      }
    }
"""


class Robustness(unittest.TestCase):
    def collect(self, files, roots=("t",), **kw):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        write(root, files)
        c = ri.Collector(None, roots=[(t, root / t) for t in roots], **kw).run()
        return c, {r["image_full"]: r for r in ri.rows(c)}

    def test_try_does_not_make_a_shared_local_strict(self):
        # local.tag is null (an optional attribute left out). Reached first through
        # try(), it used to fail strictly and stay unknown for every later reference.
        _, rows = self.collect({"t/main.tf": """
            variable "cfg" {
              default = { app = { repo = "reg.example.io/app" } }
            }
            locals {
              tag   = var.cfg.app.tag
              img   = "${var.cfg.app.repo}:${local.tag == null ? "1.2" : local.tag}"
              probe = try(local.img, "x")
            }
        """ + JOB % ("a", "local.probe") + JOB % ("b", "local.img")})
        self.assertIn("reg.example.io/app:1.2", rows)

    def test_registry_from_a_later_root_applies_to_earlier_ones(self):
        _, rows = self.collect({
            "a/main.tf": """
                resource "kubernetes_config_map_v1" "conf" {
                  data = { "spark.conf" = "spark.kubernetes.container.image=reg.example.io/spark:3.5" }
                }
            """,
            "b/variables.tf": 'variable "image_repo" {\n  default = "reg.example.io"\n}\n',
        }, roots=("a", "b"))
        self.assertTrue(rows["reg.example.io/spark:3.5"]["nexusone_built"])

    def test_an_unparsable_file_is_skipped_with_a_warning(self):
        c, rows = self.collect({
            "t/broken.tf": 'resource "x" "y" {\n  a = \n',
            "t/main.tf": JOB % ("ok", '"reg.example.io/ok:1"'),
        })
        self.assertIn("reg.example.io/ok:1", rows)
        self.assertTrue(any("broken.tf" in w for w in c.ev.warnings), c.ev.warnings)

    def test_for_each_cap_is_reported(self):
        c, _ = self.collect({"t/main.tf": """
            resource "kubernetes_job_v1" "many" {
              for_each = toset([for i in range(60) : tostring(i)])
              spec {
                template {
                  spec {
                    container {
                      image = "reg.example.io/w:${each.key}"
                    }
                  }
                }
              }
            }
        """})
        self.assertTrue(any("60 for_each keys" in w for w in c.ev.warnings), c.ev.warnings)

    def test_explicit_registry_with_a_path(self):
        _, rows = self.collect({"t/main.tf": JOB % ("j", '"acr.example.io/nx1/app:1"')},
                               built=["deployer"], registries=["acr.example.io/nx1/"])
        self.assertTrue(rows["acr.example.io/nx1/app:1"]["nexusone_built"])
        self.assertNotIn("acr.example.io/nx1/deployer:None", rows)  # no release tag, nothing built


class Upload(unittest.TestCase):
    def setUp(self):
        self.sql, self.fail_delete = [], False
        test = self

        class Cur:
            def execute(self, q):
                if q.startswith("DELETE") and test.fail_delete:
                    raise RuntimeError("DELETE not supported")
                test.sql.append(q)

            def fetchall(self):
                return []

        dbapi = type(sys)("trino.dbapi")
        dbapi.connect = lambda **_: type("Conn", (), {"cursor": lambda self: Cur()})()
        auth = type(sys)("trino.auth")
        auth.BasicAuthentication = lambda *_: None
        for name, mod in {"trino": type(sys)("trino"), "trino.dbapi": dbapi, "trino.auth": auth}.items():
            self.addCleanup(sys.modules.pop, name, None)
            sys.modules[name] = mod
        env = {"TRINO_HOST": "t:8443", "TRINO_USER": "u", "TRINO_PASSWORD": "p", "TRINO_CATALOG": "c",
               "TRINO_SCHEMA": "s", "TRINO_RELEASE_TABLE": "images", "GITHUB_REPOSITORY": "org/repo"}
        patcher = unittest.mock.patch.dict("os.environ", env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_upload(self, channel, channels=()):
        p = Path(self.tmp.name) / "images.json"
        p.write_text(__import__("json").dumps({
            "release_tag": "1.2.3", "channel": channel, "collected_at": "2026-01-01T00:00:00+00:00",
            "images": [{"image_full": "reg/app:1", "registry": "reg", "image_name": "app", "image_tag": "1"}],
        }))
        return ri.upload(p, channels)

    def test_inserts_release_image_name_and_tag_only(self):
        self.run_upload("release")
        self.assertIn("release_tag VARCHAR, image_name VARCHAR, image_tag VARCHAR)", self.sql[0])
        self.assertEqual(self.sql[2], 'INSERT INTO "c"."s"."images" (release_tag, image_name, image_tag) '
                                      "VALUES ('1.2.3', 'app', '1')")

    def test_replaces_the_tags_earlier_rows(self):
        self.run_upload("release")
        self.assertEqual(self.sql[1], 'DELETE FROM "c"."s"."images" WHERE release_tag = \'1.2.3\'')
        self.assertTrue(self.sql[2].startswith("INSERT"))

    def test_inserts_when_the_connector_cannot_delete(self):
        self.fail_delete = True
        self.run_upload("release")
        self.assertTrue(self.sql[-1].startswith("INSERT"))

    def test_skips_channels_not_asked_for(self):
        self.run_upload("skip", ["release", "dev"])
        self.assertEqual(self.sql, [])


class Channel(unittest.TestCase):
    def test_same_rules_as_chart_publishing(self):
        cases = {
            "1.19.0": "release", "v1.19.0": "release", "1.19.0-rc.1": "release",
            "1.19.0-dev.3": "dev", "1.17": "error", "1.10.41.14": "error", "latest-test": "skip",
        }
        for tag, channel in cases.items():
            self.assertEqual(ri.classify(tag), channel, tag)


class Templates(unittest.TestCase):
    def render(self, text, **names):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "t.yaml"
            p.write_text(text)
            return ri.Evaluator().templatefile(str(p), names)

    def test_strip_marker_keeps_the_next_lines_indentation(self):
        text = "a:\n%{ if on ~}\n  b: 1\n%{ else ~}\n  b: 0\n%{ endif ~}\n  c: ${v}\n"
        self.assertEqual(self.render(text, on=True, v="x"), "a:\n  b: 1\n  c: x\n")
        self.assertEqual(self.render(text, on=False, v="x"), "a:\n  b: 0\n  c: x\n")

    def test_for_and_escapes(self):
        text = "%{ for k, v in m ~}\n${k}=${v}\n%{ endfor ~}\n$${literal}\n"
        self.assertEqual(self.render(text, m={"x": "1", "y": "2"}), "x=1\ny=2\n${literal}\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
