# Copyright 2026 HCL Technologies Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Run credential-free smoke tests against the executable CLI JAR."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET


COMMANDS = (
    "getapplications",
    "getpresenceids",
    "invokedynamicscan",
    "invokesastscan",
    "invokescascan",
)
SCAN_COMMANDS = COMMANDS[2:]
JAVA_OPTION_VARIABLES = {"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"}


class CliSmokeTests(unittest.TestCase):
    jar: Path
    java: Path
    version: str

    @classmethod
    def setUpClass(cls):
        workdir = tempfile.TemporaryDirectory(prefix="appscan CLI smoke ")
        cls.addClassCleanup(workdir.cleanup)
        cls.workdir = workdir.name
        cls.env = {
            name: value
            for name, value in os.environ.items()
            if not name.upper().startswith("APPSCAN_")
            and name.upper() not in JAVA_OPTION_VARIABLES
        }

    def run_cli(self, args, exit_code=0, stdout=(), stderr=(), extra_env=None):
        command = [str(self.java), "-Dfile.encoding=UTF-8", "-Dpicocli.ansi=false",
                   "-jar", str(self.jar), *args]
        env = self.env.copy()
        env.update(extra_env or {})
        try:
            result = subprocess.run(
                command, cwd=self.workdir, env=env, capture_output=True,
                encoding="utf-8", errors="replace", timeout=20,
            )
        except subprocess.TimeoutExpired:
            self.fail(f"CLI timed out after 20 seconds for arguments {args!r}")

        details = f"Arguments: {args!r}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        self.assertEqual(result.returncode, exit_code, details)
        for fragment in stdout:
            self.assertIn(fragment, result.stdout, details)
        if stderr:
            for fragment in stderr:
                self.assertIn(fragment, result.stderr, details)
        else:
            self.assertEqual(result.stderr, "", details)
        return result

    def test_help_lists_commands_and_options(self):
        self.run_cli(("--help",), stdout=("Usage:", "--version", *COMMANDS))
        for command in COMMANDS:
            with self.subTest(command=command):
                self.run_cli((command, "--help"), stdout=("Usage:", command, "--help", "--version"))

    def test_version_matches_packaged_release(self):
        for command in (None, *COMMANDS):
            with self.subTest(command=command or "root"):
                args = (command, "--version") if command else ("--version",)
                result = self.run_cli(args)
                self.assertIn(f"AppScan CLI v{self.version}", result.stdout.splitlines())

    def test_unknown_command_and_option(self):
        self.run_cli(("smoke-unknown-command",), exit_code=2, stderr=("smoke-unknown-command",))
        self.run_cli(("getapplications", "--smoke-unknown-option"), exit_code=2,
                     stderr=("--smoke-unknown-option",))

    def test_scan_requires_application_name_and_target(self):
        for command in SCAN_COMMANDS:
            with self.subTest(command=command):
                self.run_cli((command,), exit_code=2, stderr=("--appId", "--scanName", "--target"))

    def test_application_and_presence_commands_reject_missing_credentials(self):
        for command in ("getapplications", "getpresenceids"):
            with self.subTest(command=command):
                self.run_cli((command,), exit_code=2, stderr=("APPSCAN_API_KEY", "APPSCAN_API_SECRET"))

    def test_rejects_incomplete_credential_pairs(self):
        self.run_cli(("getapplications", "--key=smoke-key"), exit_code=2, stderr=("--secret",))
        self.run_cli(("getapplications", "--secret=smoke-secret"), exit_code=2, stderr=("--key",))
        self.run_cli(("getapplications",), exit_code=2, stderr=("APPSCAN_API_KEY", "APPSCAN_API_SECRET"),
                     extra_env={"APPSCAN_API_KEY": "smoke-key"})

    def test_missing_source_path_with_spaces_is_reported_intact(self):
        target = "missing fixture path"
        for command in ("invokesastscan", "invokescascan"):
            with self.subTest(command=command):
                self.run_cli((command, "--appId=smoke-app", "--scanName=smoke test", f"--target={target}"),
                             exit_code=2, stderr=(target, "does not exist or is not accessible"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", type=Path, help="executable JAR (default: Maven package in target/)")
    parser.add_argument("--expected-version", help="version expected from the CLI (default: version in pom.xml)")
    parser.add_argument("--java", default="java", help="Java executable (default: java on PATH)")
    args = parser.parse_args()

    repo = Path(__file__).resolve().parents[3]
    pom = ET.parse(repo / "pom.xml").getroot()
    maven = {"m": "http://maven.apache.org/POM/4.0.0"}
    version = args.expected_version or pom.findtext("m:version", namespaces=maven)
    artifact_id = pom.findtext("m:artifactId", namespaces=maven)
    jar = (args.jar or repo / "target" / f"{artifact_id}-{version}.jar").resolve()
    if not jar.is_file():
        parser.error(f"JAR not found: {jar}. Run 'mvn clean package' or pass --jar.")
    java = shutil.which(args.java)
    if java is None:
        parser.error(f"Java executable not found: {args.java}. Install Java or pass --java.")

    CliSmokeTests.jar = jar
    CliSmokeTests.java = Path(java).resolve()
    CliSmokeTests.version = version
    print(f"Testing {jar} with {CliSmokeTests.java}", flush=True)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CliSmokeTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
