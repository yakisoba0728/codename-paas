"""Exercise narrowly scoped Syft evidence and fail-closed cases."""

from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from licenses import LICENSE_FILES, MODULE, REVIEWED_FILES, UNMODIFIED_MPL, check, libc_test_license


class LicenseTests(unittest.TestCase):
    def result(self, name, version, path, digest, license_id, include_license=True, license_paths=("LICENSE",)):
        base = f"file://$GOPATH/pkg/mod/{name}@{version}/"
        entries = [{"urls": [base + path], "value": digest, "spdxExpression": ""}]
        if include_license:
            urls = [base + license_path for license_path in license_paths]
            entries.append({"urls": urls, "value": license_id, "spdxExpression": license_id})
        artifacts = [
            {"name": MODULE, "type": "go-module"},
            {"type": "go-module", "name": name, "version": version, "licenses": entries},
        ]
        with TemporaryDirectory() as directory:
            file = Path(directory) / "sbom.json"
            file.write_text(json.dumps({"artifacts": artifacts}))
            with redirect_stderr(io.StringIO()):
                return check(file)

    def test_reviewed_files_require_exact_evidence(self):
        for (name, version, path, digest), license_id in REVIEWED_FILES.items():
            with self.subTest(module=name):
                canonical = LICENSE_FILES.get((name, version), "LICENSE")
                args = name, version, path, digest, license_id
                self.assertFalse(self.result(*args, license_paths=(canonical,)))
                self.assertFalse(self.result(*args, license_paths=("sub/LICENSE", canonical)))
                self.assertTrue(self.result(*args, include_license=False))
                self.assertTrue(self.result(*args, license_paths=("sub/LICENSE",)))
                self.assertTrue(self.result(name, version, path, "sha256:" + "0" * 64, license_id,
                                            license_paths=(canonical,)))
                self.assertTrue(self.result(name, "v999.0.0", path, digest, license_id, license_paths=(canonical,)))
                self.assertTrue(self.result(name, version, "another-file", digest, license_id,
                                            license_paths=(canonical,)))
                self.assertTrue(self.result(name, version, path, digest, "GPL-3.0-only", license_paths=(canonical,)))

    def test_classified_documentation_license_is_file_scoped(self):
        name, version = "github.com/opencontainers/go-digest", "v1.0.0"
        base = f"file://$GOPATH/pkg/mod/{name}@{version}/"

        def run(module, path):
            entries = [
                {"urls": [base + "LICENSE"], "value": "Apache-2.0", "spdxExpression": "Apache-2.0"},
                {"urls": [base + path], "value": "CC-BY-SA-4.0", "spdxExpression": "CC-BY-SA-4.0"},
            ]
            artifacts = [
                {"name": MODULE, "type": "go-module"},
                {"type": "go-module", "name": module, "version": version, "licenses": entries},
            ]
            with TemporaryDirectory() as directory:
                file = Path(directory) / "sbom.json"
                file.write_text(json.dumps({"artifacts": artifacts}))
                with redirect_stderr(io.StringIO()):
                    return check(file)

        self.assertFalse(run(name, "LICENSE.docs"))
        self.assertTrue(run(name, "doc/LICENSE"))
        self.assertTrue(run("example.com/other", "LICENSE.docs"))

    def test_mpl_requires_pinned_unmodified_module(self):
        def run(name, version, digest):
            item = {
                "type": "go-module", "name": name, "version": version, "metadata": {"h1Digest": digest},
                "licenses": [{"urls": [], "value": "MPL-2.0", "spdxExpression": "MPL-2.0"}],
            }
            with TemporaryDirectory() as directory:
                file = Path(directory) / "sbom.json"
                file.write_text(json.dumps({"artifacts": [{"name": MODULE, "type": "go-module"}, item]}))
                with redirect_stderr(io.StringIO()):
                    return check(file)

        for (name, version), digest in UNMODIFIED_MPL.items():
            with self.subTest(module=name):
                self.assertFalse(run(name, version, digest))
                self.assertTrue(run(name, version, "h1:" + "A" * 43 + "="))
                self.assertTrue(run(name, "v0.52.0", digest))
        self.assertTrue(run("example.com/other", "v1.0.0", "h1:x"))

    def test_libc_test_fixture_requires_exact_module_file_and_hash(self):
        base = "file://$GOPATH/pkg/mod/modernc.org/libc@v1.80.1/"
        relative = "testdata/nsz.repo.hu/libc-test/src/math/crlibm/COPYING"
        entry = {"urls": [base + relative], "value": "GPL-2.0", "spdxExpression": "GPL-2.0-only"}
        item = {
            "type": "go-module", "name": "modernc.org/libc", "version": "v1.80.1",
            "metadata": {"h1Digest": "h1:ejn7HtTV3GknNKbklqWQ1nvUrfX8mTxs1D+xp/JQwy4="},
            "licenses": [{"spdxExpression": "BSD-3-Clause", "urls": [base + "LICENSE"]}, entry],
        }
        with patch.dict(os.environ, {"SYFT_GOLANG_LOCAL_MOD_CACHE_DIR": "/fixture/cache"}), (
            patch.object(Path, "read_bytes", return_value=b"fixture")
        ), patch("licenses.hashlib.sha256") as hasher:
            hasher.return_value.hexdigest.return_value = "dcc100d4161cc0b7177545ab6e47216f84857cda3843847c792a25289852dcaa"
            self.assertTrue(libc_test_license(item, entry))
            self.assertFalse(libc_test_license(item, {**entry, "urls": [base + "COPYING"]}))
            self.assertFalse(libc_test_license({**item, "metadata": {"h1Digest": "h1:other"}}, entry))
            hasher.return_value.hexdigest.return_value = "modified"
            self.assertFalse(libc_test_license(item, entry))
