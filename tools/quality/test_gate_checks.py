"""Regression cases for image, executable path, test evidence, licenses, OpenAPI template, and release anchor gates."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest


QUALITY = Path(__file__).resolve().parent
ROOT = QUALITY.parents[1]
IMAGE_PATHS = (
    "deploy/lab/edge/run.sh",
    "internal/adapters/buildkit/buildkit.go",
    "test/integration/kubernetes/profile.sh",
    "test/integration/kubernetes/run.sh",
    "test/integration/roles/uid_boundaries.py",
)


def run_gate(name, directory, *args):
    return subprocess.run(
        [sys.executable, "-I", str(QUALITY / name), *args],
        cwd=directory, capture_output=True, text=True,
    )


class TestImagePins(unittest.TestCase):
    def test_image_pin_mutations(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["git", "init", "-q", directory], check=True)
            for filename in ("tools/versions.lock", *IMAGE_PATHS):
                target = Path(directory, filename)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / filename).read_bytes())
            healthy = run_gate("image-pins.py", directory)
            self.assertEqual(healthy.returncode, 0, healthy.stderr)
            for filename in IMAGE_PATHS:
                path = Path(directory, filename)
                original = path.read_text()
                actions = ("replace",) if filename.endswith("kubernetes/run.sh") else ("remove", "replace")
                for action in actions:
                    with self.subTest(path=filename, action=action):
                        pattern = r"(@?)sha256:[a-f0-9]{64}"
                        replacement = "" if action == "remove" else r"\g<1>sha256:" + "0" * 64
                        path.write_text(re.sub(pattern, replacement, original, count=1))
                        result = run_gate("image-pins.py", directory)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertIn(filename, result.stderr)
                        path.write_text(original)


class TestExecutablePaths(unittest.TestCase):
    def test_combined_ancestor_hint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / name for name in ("perm space", "perm space/a", "perm space/a/b", "perm space/a/b/c")]
            for path in paths:
                path.mkdir()
                path.chmod(0o775)
            other = root / "other"
            other.mkdir()
            other.chmod(0o775)
            result = run_gate("executable-paths.py", directory, str(paths[-1]), str(paths[-2]), str(other))
            self.assertEqual(result.returncode, 2, result.stderr)
            hints = [line for line in result.stderr.splitlines() if line.startswith("권한 수정 명령 ")]
            self.assertEqual(len(hints), 1, result.stderr)
            command = shlex.split(hints[0].removeprefix("권한 수정 명령 "))
            self.assertEqual(command[:3], ["chmod", "go-w", "--"])
            self.assertCountEqual(command[3:], [str(path) for path in [*paths, other]])
            self.assertEqual(result.stderr.count("권한 0775"), 5)
            for path in [*paths, other]:
                os.chmod(path, 0o755)
            self.assertEqual(run_gate("executable-paths.py", directory, str(paths[-1]), str(other)).returncode, 0)


class TestDependencies(unittest.TestCase):
    def test_locked_module_rows_follow_go_mod(self):
        with tempfile.TemporaryDirectory() as directory:
            for filename in ("go.mod", "DEPENDENCIES.md", "tools/versions.lock"):
                target = Path(directory, filename)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / filename).read_bytes())
            healthy = run_gate("dependencies.py", directory)
            self.assertEqual(healthy.returncode, 0, healthy.stderr)
            lock = Path(directory, "tools/versions.lock")
            original = lock.read_text()
            row = re.search(r"^module\|([^|]+)\|([^|\n]+)$", original, re.MULTILINE)
            self.assertIsNotNone(row)
            lock.write_text(original.replace(row[0], f"module|{row[1]}|v0.0.1"))
            failed = run_gate("dependencies.py", directory)
            self.assertEqual(failed.returncode, 1, failed.stderr)
            self.assertIn(f"{row[1]}: go.mod={row[2]}, tools/versions.lock=v0.0.1", failed.stderr)


class TestReleaseAnchors(unittest.TestCase):
    def test_experimental_anchors_stay_in_the_journey(self):
        lab = "codename-lab" + ".test"
        public = "internal/platform/update/testdata/sigstore/trusted_root.json"
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["git", "init", "-q", directory], check=True)
            for filename in ("deploy/systemd/README.md", public):
                target = Path(directory, filename)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / filename).read_bytes())
            journey = Path(directory, "test/integration/agentupgrade/journey_test.go")
            journey.parent.mkdir(parents=True)
            journey.write_text(f'const issuer = "https://oidc.{lab}"\n')
            Path(directory, "deploy/release").mkdir()
            shipped_root = Path(directory, "deploy/release/sigstore-trusted-root.json")
            shipped_root.write_bytes((ROOT / public).read_bytes())
            healthy = run_gate("release-anchors.py", directory)
            self.assertEqual(healthy.returncode, 0, healthy.stderr)
            readme = Path(directory, "deploy/systemd/README.md")
            original = readme.read_text()
            canonical = "https://github.com/codename-dev/codename/.github/workflows/release.yml@refs/heads/main\","
            self.assertIn(canonical, original)
            identities = {
                "identity": f"https://ci.{lab}/agent/.github/workflows/release.yml@refs/heads/release",
                "test name": "https://github.com/release.example.test/agent/.github/workflows/release.yml@refs/heads/main",
                "other organization": "https://github.com/evil/codename/.github/workflows/release.yml@refs/heads/main",
                "other repository": "https://github.com/codename-dev/fork/.github/workflows/release.yml@refs/heads/main",
                "other workflow": "https://github.com/codename-dev/codename/.github/workflows/nightly.yml@refs/heads/main",
                "other branch": "https://github.com/codename-dev/codename/.github/workflows/release.yml@refs/heads/feature-x",
                "tag ref": "https://github.com/codename-dev/codename/.github/workflows/release.yml@refs/tags/v0.1.0",
                "placeholder": "https://evil.example/<owner>/.github/workflows/release.yml@refs/heads/main",
                "template": "https://github.com/<조직>/<저장소>/.github/workflows/release.yml@refs/heads/<보호 릴리스 브랜치>",
                "suffix": "https://github.com/codename-dev/codename/.github/workflows/release.yml@refs/heads/main2",
            }
            mutations = {
                "issuer": original.replace('"issuer": "https://token.actions.githubusercontent.com"',
                                           f'"issuer": "https://oidc.{lab}"'),
                "issuer suffix": original.replace('"issuer": "https://token.actions.githubusercontent.com"',
                                                  '"issuer": "https://token.actions.githubusercontent.com/"'),
                **{name: original.replace(canonical, identity + '",') for name, identity in identities.items()},
            }
            # Encodings of the same block that the agent's and the server's loaders (encoding/json) read as a different
            # identity or issuer: the last of duplicate keys wins, keys match fields case-insensitively with Unicode
            # folding and escapes in keys are decoded.
            entry = f'"identity": "{canonical[:-2]}",'
            evil = "https://github.com/evil/codename/.github/workflows/release.yml@refs/heads/main"
            self.assertIn(entry, original)
            self.assertIn('"keyless": {', original)
            loader = {
                "duplicate identity": original.replace(entry, f'{entry}\n      "identity": "{evil}",'),
                "case variant identity": original.replace(entry, f'{entry}\n      "Identity": "{evil}",'),
                "escaped identity": original.replace(entry, f'{entry}\n      "identit\\u0079": "{evil}",'),
                "escaped keyless": original.replace('"keyless": {', '"keyle\\u0073s": {').replace(canonical[:-2], evil),
                "case variant keyless": original.replace('"keyless": {', '"Keyless": {').replace(canonical[:-2], evil),
                "Kelvin sign keyless": original.replace('"keyless": {', '"\\u212Aeyless": {').replace(canonical[:-2], evil),
                "keyless outside release": original.replace('"installedVersion": "v0.1.0",',
                                                            '"keyless": {"identity": "' + evil + '"},\n  "installedVersion": "v0.1.0",'),
                "unread key under keyless": original.replace(entry, f'{entry}\n      "identityRegexp": ".*",'),
                "undecodable block": original.replace('"auto": false', '"auto": false,'),
            }
            mutations.update(loader)
            for name, mutated in mutations.items():
                with self.subTest(mutation=name):
                    self.assertNotEqual(mutated, original)
                    readme.write_text(mutated)
                    failed = run_gate("release-anchors.py", directory)
                    self.assertEqual(failed.returncode, 1, failed.stderr)
                    self.assertIn("deploy/systemd/README.md", failed.stderr)
                    readme.write_text(original)
            with self.subTest(mutation="duplicate identity in a shipped JSON file"):
                block = original.split("```json\n", 1)[1].split("```", 1)[0]
                config = Path(directory, "deploy/systemd/agent-upgrade.json")
                config.write_text(block)
                healthy = run_gate("release-anchors.py", directory)
                self.assertEqual(healthy.returncode, 0, healthy.stderr)
                config.write_text(block.replace(entry, f'{entry}\n      "identity": "{evil}",'))
                failed = run_gate("release-anchors.py", directory)
                self.assertEqual(failed.returncode, 1, failed.stderr)
                self.assertIn("deploy/systemd/agent-upgrade.json", failed.stderr)
                config.unlink()
            with self.subTest(mutation="experimental trusted root"):
                document = json.loads(shipped_root.read_text())
                document["tlogs"][0]["baseUrl"] = f"https://rekor.{lab}"
                shipped_root.write_text(json.dumps(document))
                failed = run_gate("release-anchors.py", directory)
                self.assertEqual(failed.returncode, 1, failed.stderr)
                self.assertIn("deploy/release/sigstore-trusted-root.json", failed.stderr)
                shipped_root.write_bytes((ROOT / public).read_bytes())
            with self.subTest(mutation="marker outside the journey"):
                product = Path(directory, "internal/platform/update/anchors.go")
                product.write_text(f'const issuer = "https://oidc.{lab}"\n')
                failed = run_gate("release-anchors.py", directory)
                self.assertEqual(failed.returncode, 1, failed.stderr)
                self.assertIn("internal/platform/update/anchors.go", failed.stderr)


class TestTestCounts(unittest.TestCase):
    def test_package_with_no_passed_tests(self):
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory, "baseline.json")
            events = Path(directory, "unit.test.jsonl")
            baseline.write_text('{"example.test/probe": 1}')
            package = {"Package": "example.test/probe"}
            package_pass = {**package, "Action": "pass"}

            def check(*cases):
                events.write_text("\n".join(map(json.dumps, (*cases, package_pass))) + "\n")
                return run_gate("check-test-counts.py", directory, str(baseline), str(events))

            passed = check({**package_pass, "Test": "TestProbe"})
            self.assertEqual(passed.returncode, 0, passed.stderr)
            for cases in ((), ({**package, "Action": "skip", "Test": "TestProbe"},)):
                failed = check(*cases)
                self.assertEqual(failed.returncode, 1, failed.stderr)
                self.assertIn("시험 0개", failed.stderr)


class TestRequiredTests(unittest.TestCase):
    def test_required_tests_bind_to_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory, "repo")
            git = ["git", "-C", str(checkout), "-c", "user.name=gate", "-c", "user.email=gate@example.test",
                   "-c", "commit.gpgsign=false"]
            subprocess.run(["git", "init", "-q", checkout], check=True)
            subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "probe"], check=True)
            commit = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
            events, report = Path(directory, "probe.test.jsonl"), Path(directory, "probe.json")
            package = {"Package": "example.test/probe"}
            parent, child = {**package, "Test": "TestProbe"}, {**package, "Test": "TestProbe/Case"}

            def check(*cases, result="pass"):
                begin = run_gate("required-tests.py", checkout, "--begin", str(events))
                self.assertEqual(begin.returncode, 0, begin.stderr)
                with events.open("a") as stream:
                    stream.write("\n".join(map(json.dumps, (*cases, {**package, "Action": result}))) + "\n")
                return judge(checkout)

            def judge(repo):
                return run_gate("required-tests.py", repo, str(events), str(report), "example.test/probe",
                                "TestProbe", "TestProbe/Case")

            passed = check({**child, "Action": "pass"}, {**parent, "Action": "pass"})
            self.assertEqual(passed.returncode, 0, passed.stderr)
            evidence = json.loads(report.read_text())
            self.assertEqual((evidence["status"], evidence["commit"]), ("passed", commit))
            passed_log = events.read_bytes()
            for name, cases, result in (
                ("missing subtest", ({**parent, "Action": "pass"},), "pass"),
                ("skipped subtest", ({**child, "Action": "skip"}, {**parent, "Action": "pass"}), "pass"),
                ("failed subtest", ({**child, "Action": "fail"}, {**parent, "Action": "fail"}), "fail"),
                ("build failure", ({"ImportPath": "example.test/probe", "Action": "build-fail"},), "fail"),
                ("package result missing", ({**child, "Action": "pass"}, {**parent, "Action": "pass"}), "start"),
            ):
                with self.subTest(name):
                    failed = check(*cases, result=result)
                    self.assertEqual(failed.returncode, 1, failed.stderr)
                    self.assertEqual(json.loads(report.read_text())["status"], "failed")

            events.write_bytes(passed_log)
            dirty = checkout / "untracked"
            dirty.touch()
            failed = judge(checkout)
            self.assertEqual(failed.returncode, 1, failed.stderr)
            self.assertTrue(json.loads(report.read_text())["dirty"])
            begin = run_gate("required-tests.py", checkout, "--begin", str(events))
            self.assertEqual(begin.returncode, 1, begin.stderr)
            dirty_binding = events.read_text()
            dirty.unlink()
            events.write_text(dirty_binding + passed_log.decode().partition("\n")[2])
            self.assertEqual(judge(checkout).returncode, 1)
            self.assertTrue(json.loads(report.read_text())["startDirty"])

            # R6ABV-004: Git hides ignored files from `git status`, and a restored edit leaves no diff.
            (checkout / ".gitignore").write_text("coverage*\n")
            source = checkout / "pkg" / "probe.go"
            source.parent.mkdir()
            source.write_text("package pkg\n")
            subprocess.run([*git, "add", "."], check=True)
            subprocess.run([*git, "commit", "-q", "-m", "tracked source"], check=True)
            self.assertEqual(check({**child, "Action": "pass"}, {**parent, "Action": "pass"}).returncode, 0)
            tracked_log = events.read_bytes()
            for ignored in ("pkg/coverage_probe.go", "db/coverage.sql", "api/coverage.yaml"):
                with self.subTest(ignored=ignored):
                    hidden = checkout / ignored
                    hidden.parent.mkdir(exist_ok=True)
                    hidden.write_text("")
                    status = subprocess.check_output([*git, "status", "--porcelain", "--untracked-files=all"], text=True)
                    self.assertEqual(status, "")
                    self.assertEqual(run_gate("required-tests.py", checkout, "--begin", str(events)).returncode, 1)
                    events.write_bytes(tracked_log)
                    self.assertEqual(judge(checkout).returncode, 1)
                    self.assertTrue(json.loads(report.read_text())["dirty"])
                    hidden.unlink()
            (checkout / "coverage.out").write_text("")
            self.assertEqual(judge(checkout).returncode, 0)
            for path, ignored in (("coverage.out", 0), ("internal/domain/plans/coverage_probe.go", 1)):
                listed = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "-q", "--no-index", path])
                self.assertEqual(listed.returncode, ignored, path)

            with self.subTest("source edited and restored during the run"):
                original = source.read_text()
                source.write_text("package pkg\n\nvar probe = 1\n")
                source.write_text(original)
                failed = judge(checkout)
                self.assertEqual(failed.returncode, 1, failed.stderr)
                evidence = json.loads(report.read_text())
                self.assertEqual((evidence["dirty"], evidence["changedDuringRun"]), (False, ["pkg/probe.go"]))
                self.assertEqual(check({**child, "Action": "pass"}, {**parent, "Action": "pass"}).returncode, 0)

            foreign = Path(directory, "foreign")
            subprocess.run(["git", "init", "-q", foreign], check=True)
            git[2] = str(foreign)
            subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "other HEAD"], check=True)
            events.write_bytes(passed_log)
            failed = judge(foreign)
            self.assertEqual(failed.returncode, 1, failed.stderr)
            evidence = json.loads(report.read_text())
            self.assertEqual(evidence["startCommit"], commit)
            self.assertNotEqual(evidence["commit"], commit)


class TestParityRequirements(unittest.TestCase):
    def test_every_parity_subtest_is_required(self):
        # R6ABV-003: a subtest that the gate does not name can be removed or renamed without failing it.
        postgres_tests = ROOT / "test/integration/postgres"
        parity = (postgres_tests / "api_surface_parity_test.go").read_text()
        mcp_write = (postgres_tests / "api_surface_mcp_write_test.go").read_text()

        def body(source, signature, terminator="\n}\n"):
            _, marker, tail = source.partition(signature)
            self.assertTrue(marker, signature)
            return tail.partition(terminator)[0]

        def children(source, prefix, indent=None):
            tabs = r"\t+" if indent is None else "\t" * indent
            names = re.findall("^" + tabs + r't\.Run\("([^"]+)"', source, re.MULTILINE)
            return {prefix + "/" + name for name in names}

        base = "TestSurfaceParity"
        mcp = base + "/MCPWriteTools"
        provider = mcp + "/ProviderAccountConnect"
        provider_body = body(mcp_write, "func (s *surfaces) mcpProviderPlan(")
        original = body(provider_body, 't.Run("OriginalToolset", func(t *testing.T) {', "\n\t})")
        declared = ({base}
                    | children(body(parity, "func TestSurfaceParity("), base)
                    | children(body(mcp_write, "func (s *surfaces) mcpWriteTools("), mcp, 1)
                    | children(provider_body, provider, 1)
                    | children(original, provider + "/OriginalToolset", 2))
        required = re.search(r"^parity_tests=\(([^)]*)\)", (ROOT / "scripts/ci/check").read_text(), re.MULTILINE)
        self.assertIsNotNone(required)
        self.assertCountEqual(required.group(1).split(), declared)


class TestGosecEvidence(unittest.TestCase):
    def test_report_checks_issues_and_scan_status(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory, "gosec-full.json")
            clean = {"Golang errors": {}, "Stats": {"files": 1, "lines": 1, "found": 0}, "Issues": None}
            findings = clean | {"Stats": clean["Stats"] | {"found": 1}, "Issues": [
                {"severity": "MEDIUM"},
                {"suppressions": [{"kind": "inSource", "justification": "검증한 argv"}]},
            ]}
            cases = [
                (None, 1, False),
                (clean, 0, True),
                (findings, 1, True),
                (findings, 0, False),
                (findings, 2, False),
                (clean | {"Golang errors": {"example.go": ["analysis error"]}}, 1, False),
                (clean | {"Issues": {}}, 0, False),
                (clean | {"Stats": clean["Stats"] | {"files": 0}}, 0, False),
            ]
            for index, (result, status, expected) in enumerate(cases):
                with self.subTest(case=index):
                    if result is not None:
                        report.write_text(json.dumps(result))
                    outcome = run_gate("check-gosec-report.py", directory, str(report), str(status))
                    self.assertEqual(outcome.returncode == 0, expected, outcome.stderr)


class TestLicenseEvidence(unittest.TestCase):
    def test_all_identified_licenses_must_be_allowed(self):
        module = "example.test/library"
        base = f"file://$GOPATH/pkg/mod/{module}@v1.0.0/"
        allowed = [{"value": "Apache-2.0"}, {"value": "BSD-3-Clause"}]
        notice = {
            "value": "sha256:d4290ed64c2edd0fce1d84e3f9dfb2881240fe534def76b8cd29ed6af683e287",
            "urls": [base + "NOTICE"],
        }
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory, "sbom.json")

            def check(licenses):
                report.write_text(json.dumps({"artifacts": [
                    {"type": "go-module", "name": "github.com/codename-dev/codename"},
                    {"type": "go-module", "name": module, "version": "v1.0.0", "licenses": licenses},
                ]}))
                return run_gate("licenses.py", directory, str(report))

            for evidence in (allowed, [*allowed, notice]):
                result = check(evidence)
                self.assertEqual(result.returncode, 0, result.stderr)

            for evidence in (
                [notice],
                [*allowed, {"value": "GPL-2.0-only"}],
                [*allowed, {**notice, "value": "sha256:" + "0" * 64}],
                [*allowed, {**notice, "urls": [*notice["urls"], base + "COPYING"]}],
            ):
                result = check(evidence)
                self.assertEqual(result.returncode, 1, result.stderr)


class TestOpenAPITemplate(unittest.TestCase):
    def test_pinned_template_mutations(self):
        pin = next(line.split("|") for line in (ROOT / "tools/versions.lock").read_text().splitlines()
                   if line.startswith("tool|oapi-codegen|"))
        module = f"{pin[2].removesuffix('/cmd/oapi-codegen')}@{pin[3]}"
        download = subprocess.run(["go", "mod", "download", "-json", module], cwd=ROOT, capture_output=True, text=True, check=True)
        pinned = Path(json.loads(download.stdout)["Dir"], "pkg/codegen/templates/inline.tmpl").read_text()
        variants = {
            "declaration": ("var rawSpec = decodeSpecCached()", "var rawSpec  = decodeSpecCached()"),
            "cache comment": ("// a naive cache of the decoded OpenAPI spec", "// a cache of the decoded OpenAPI spec"),
            "cache closing line": ("\t}\n}\n\n// Constructs", "\t}\n} // cache\n\n// Constructs"),
            "init wording": ("cached at package init time", "cached when the package initializes"),
            "remaining cache call": ("\nfunc GetSwagger(", "\nfunc cachedSpec() func() ([]byte, error) { return decodeSpecCached() }\n\nfunc GetSwagger("),
        }
        with tempfile.TemporaryDirectory() as directory:
            source, target = Path(directory, "inline.tmpl"), Path(directory, "patched.tmpl")
            source.write_text(pinned)
            result = run_gate("openapi-template.py", directory, str(source), str(target))
            self.assertEqual(result.returncode, 0, result.stderr)
            patched = target.read_text()
            self.assertIn("\nvar rawSpec = sync.OnceValues(decodeSpec)\n", patched)
            self.assertIn("\nfunc PathToRawSpec(", patched)
            self.assertNotIn("decodeSpecCached", patched)
            for name, (old, new) in variants.items():
                with self.subTest(variant=name):
                    self.assertEqual(pinned.count(old), 1)
                    source.write_text(pinned.replace(old, new))
                    target.unlink(missing_ok=True)
                    result = run_gate("openapi-template.py", directory, str(source), str(target))
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
