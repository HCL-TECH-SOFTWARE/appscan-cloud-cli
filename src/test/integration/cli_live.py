# Copyright 2026 HCL Technologies Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Verify the packaged CLI against an AppScan QA environment and a local DAST fixture."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import zipfile


REPO = Path(__file__).resolve().parents[3]
FIXTURE = Path(__file__).resolve().with_name("fixture")
SCAN_OPTIONS = {
    "sast": ("invokesastscan", "--scanMethod=uploadDirect", "--staticAnalysisOnly=true"),
    "sca": ("invokescascan",),
}
SUITES = {"auth": (), "sast": ("sast",), "sca": ("sca",), "all": ("sast", "sca"), "dast": ()}


class CheckFailed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def sanitized(text, credentials):
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    text = re.sub(r"(?m)^.*Picked up (?:_JAVA_OPTIONS|JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS):.*$", "", text)
    text = re.sub(r"(?i)\bBearer[ \t]+[^\s,\"']+", "Bearer [redacted]", text)
    for value in sorted(credentials, key=len, reverse=True):
        text = text.replace(value, "[redacted]")
    return text


class LiveChecks:
    def __init__(self, java, jar, workdir, key, secret, service_url):
        self.command = [str(java), "-Dfile.encoding=UTF-8", "-Dpicocli.ansi=false", "-jar", str(jar)]
        self.workdir = workdir
        self.credentials = (key, secret)
        self.service_options = [f"--serviceUrl={service_url}"] if service_url else []

    def run_cli(self, name, args, timeout):
        directory = self.workdir / name
        directory.mkdir()
        log = directory / "cli.log"
        status = None
        try:
            result = subprocess.run(
                self.command + list(args) + self.service_options, cwd=directory,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                encoding="utf-8", errors="replace", timeout=timeout,
            )
            output = result.stdout
            status = result.returncode
        except subprocess.TimeoutExpired as error:
            output = error.stdout or b""

        # Successful discovery can include the full tenant inventory.
        if status != 0 or name in SCAN_OPTIONS:
            log.write_text(sanitized(output, self.credentials), encoding="utf-8")
        if status is None:
            raise CheckFailed(f"CLI timed out after {timeout}s. See {name}/cli.log.")
        require(status == 0, f"CLI exited {status}. See {name}/cli.log.")
        return output

    def discover(self, command, heading, expected_id):
        output = self.run_cli(command, (command,), timeout=120)
        require(re.search(rf"(?m)^{heading} ID[ \t]+{heading} Name[ \t]*$", output),
                f"The CLI did not print its {heading.lower()} listing.")
        if expected_id:
            ids = {line.partition("\t-\t")[0].strip() for line in output.splitlines() if "\t-\t" in line}
            require(expected_id in ids, f"The configured QA {heading.lower()} ID was absent from the listing.")

    def scan(self, name, app_id, timeout, evidence):
        # Use an isolated source copy for each upload in case a client writes sidecar files.
        fixture = self.workdir / f"{name}-source"
        shutil.copytree(FIXTURE, fixture)
        scan_name = f"cli-qa-{name}-{self.workdir.name}"
        evidence["scan_name"] = scan_name
        evidence["log"] = f"{name}/cli.log"
        output = self.run_cli(name, (
            *SCAN_OPTIONS[name], f"--appId={app_id}", f"--scanName={scan_name}",
            f"--target={fixture}", "--waitForResults=true", "--reportFormat=html",
        ), timeout)

        scan_ids = re.findall(r"(?m)^[ \t]*Scan ID[ \t]*:[ \t]*(\S+)[ \t]*$", output)
        require(len(scan_ids) == 1 and scan_ids[0].lower() not in ("null", "none"),
                "The CLI did not print one completed scan ID.")
        evidence["scan_id"] = scan_ids[0]
        require(re.search(r"(?m)Finished with status:[ \t]+Ready[ \t]*$", output),
                "The CLI did not report a Ready scan.")
        require(re.search(rf"(?m)^[ \t]*Application ID[ \t]*:[ \t]*{re.escape(app_id)}[ \t]*$", output),
                "The completed scan did not identify the QA application.")
        require("Report downloaded successfully." in output, "The CLI did not confirm the report download.")

        directory = self.workdir / name / "AppscanReports"
        reports = list(directory.glob("*.html"))
        require(len(reports) == 1 and scan_name in reports[0].name,
                "Expected one HTML report named for this scan.")
        report = reports[0]
        with report.open("rb") as stream:
            require(re.search(rb"<html(?:\s|>)", stream.read(65536), re.IGNORECASE),
                    "The downloaded report does not contain an HTML document.")
        evidence["report"] = report.relative_to(self.workdir).as_posix()

        archives = list(directory.glob("ScanLog_*.zip"))
        require("Unable to download the scan log:" not in output, "The CLI reported a scan log download error.")
        if archives:
            require(len(archives) == 1, "Expected one scan log archive.")
            with zipfile.ZipFile(archives[0]) as archive:
                require(any(not entry.is_dir() for entry in archive.infolist()) and archive.testzip() is None,
                        "The scan log archive is empty or corrupt.")
            evidence["scan_log"] = archives[0].relative_to(self.workdir).as_posix()
        else:
            require("ScanLog File is not available for this Scan" in output,
                    "The CLI did not produce a scan log or report that it was unavailable.")
            evidence["scan_log"] = "unavailable"


def check_dast(java, jar, workdir, evidence):
    directory = workdir / "dast"
    directory.mkdir()
    log = directory / "fixture.log"
    evidence["log"] = log.relative_to(workdir).as_posix()
    fixture = Path(__file__).resolve().with_name("DastIntegration.java")
    env = {
        name: value for name, value in os.environ.items()
        if not name.upper().startswith("APPSCAN_")
        and name.upper() not in {"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"}
    }
    command = [str(java)]
    if os.name == "nt":
        # The Windows JDK may use a local socket to wake up its HTTP server selector.
        command.append(f"-Djdk.net.unixdomain.tmpdir={workdir}")
    command.extend((str(fixture), str(jar), str(directory)))
    with log.open("wb") as stream:
        try:
            result = subprocess.run(command, env=env, stdout=stream, stderr=subprocess.STDOUT, timeout=210)
        except subprocess.TimeoutExpired as error:
            raise CheckFailed("DAST fixture timed out. See dast/fixture.log.") from error
    require(result.returncode == 0, f"DAST fixture exited {result.returncode}. See dast/fixture.log.")


def record(results, name, check):
    evidence = {}
    try:
        check(evidence)
    except (CheckFailed, OSError, zipfile.BadZipFile) as error:
        results[name] = {"status": "failed", "reason": str(error), **evidence}
        print(f"FAIL {name} - {error}", flush=True)
        return False
    results[name] = {"status": "passed", **evidence}
    print(f"PASS {name}", flush=True)
    return True


def default_jar():
    pom = ET.parse(REPO / "pom.xml").getroot()
    namespace = {"m": "http://maven.apache.org/POM/4.0.0"}
    artifact = pom.findtext("m:artifactId", namespaces=namespace)
    version = pom.findtext("m:version", namespaces=namespace)
    return REPO / "target" / f"{artifact}-{version}.jar"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=SUITES, default="all")
    parser.add_argument("--jar", type=Path, help="packaged JAR (default: Maven package in target/)")
    parser.add_argument("--java", default="java", help="Java executable (default: java on PATH)")
    parser.add_argument("--timeout", type=int, default=1800, help="timeout per scan in seconds (default: 1800)")
    parser.add_argument("--output-dir", type=Path, default=REPO / "target" / "live-integration")
    args = parser.parse_args()

    key = os.environ.get("APPSCAN_API_KEY", "")
    secret = os.environ.get("APPSCAN_API_SECRET", "")
    app_id = os.environ.get("APPSCAN_QA_APP_ID", "").strip()
    presence_id = os.environ.get("APPSCAN_QA_PRESENCE_ID", "").strip()
    service_url = os.environ.get("APPSCAN_QA_SERVICE_URL", "").strip()
    live = args.suite != "dast"
    if live and (not key.strip() or not secret.strip()):
        parser.error("Set APPSCAN_API_KEY and APPSCAN_API_SECRET for the QA environment.")
    if SUITES[args.suite] and not app_id:
        parser.error("Set APPSCAN_QA_APP_ID to the dedicated QA application before running scans.")
    if live and key.startswith("local_") != bool(service_url):
        parser.error("Set APPSCAN_QA_SERVICE_URL for a local_ AppScan 360 key, or omit it for Cloud.")
    if live and service_url:
        try:
            endpoint = urlsplit(service_url)
            valid = endpoint.scheme == "https" and endpoint.hostname and "@" not in endpoint.netloc
        except ValueError:
            valid = False
        if not valid or "?" in service_url or "#" in service_url:
            parser.error("APPSCAN_QA_SERVICE_URL must be an HTTPS deployment URL without credentials, a query or a fragment.")
    if args.timeout < 1:
        parser.error("--timeout must be a positive number of seconds.")
    jar = (args.jar or default_jar()).resolve()
    if not jar.is_file():
        parser.error(f"JAR not found: {jar}. Run 'mvn clean package' or pass --jar.")
    java = shutil.which(args.java)
    if java is None:
        parser.error("Java executable not found. Install Java or pass --java.")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="run-", dir=args.output_dir.resolve()))
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    print(f"JAR SHA-256 {digest}\nRun evidence {workdir}", flush=True)
    java = Path(java).resolve()
    results = {}
    if args.suite in ("all", "dast"):
        record(results, "dast", lambda evidence: check_dast(java, jar, workdir, evidence))
    if live:
        checks = LiveChecks(java, jar, workdir, key, secret, service_url)
        app_found = record(results, "getapplications", lambda _: checks.discover("getapplications", "Application", app_id))
        record(results, "getpresenceids", lambda _: checks.discover("getpresenceids", "Presence", presence_id))
        for scan in SUITES[args.suite]:
            if app_found:
                record(results, scan, lambda evidence: checks.scan(scan, app_id, args.timeout, evidence))
            else:
                results[scan] = {"status": "blocked", "reason": "QA application discovery failed."}
                print(f"BLOCKED {scan} - QA application discovery failed.", flush=True)
    summary = {"jar_sha256": digest, "suite": args.suite, "checks": results}
    (workdir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0 if all(check["status"] == "passed" for check in results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
