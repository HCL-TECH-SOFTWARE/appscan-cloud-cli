# HCL AppScan Cloud CLI 📝  

  The HCL AppScan command line utility (CLI) is designed to streamline security testing with AppScan on Cloud or AppScan 360°. This tool can be integrated into any CI/CD platform or used independently.  

  
## Prerequisites 🚀  

- HCL AppScan on Cloud [account](https://help.hcl-software.com/appscan/ASoC/HCL_ID_Signup.html) or HCL AppScan 360° [account](https://help.hcl-software.com/appscan/360/1.4.0/home.html).
- API Key and secret for AppScan on Cloud or AppScan 360° authentication. To generate an API key and secret for AppScan on Cloud, see [Generating API Keys](https://help.hcl-software.com/appscan/ASoC/appseccloud_generate_api_key_cm.html?hl=secret). To generate an API key and secret for AppScan 360°, see [Generating API Keys](https://help.hcl-software.com/appscan/360/1.4.0/appseccloud_generate_api_key_cm.html).
- An AppScan on Cloud [application](https://help.hcl-software.com/appscan/ASoC/ent_create_app_inventory_cm.html) or an AppScan 360° [application](https://help.hcl-software.com/appscan/360/1.4.0/ent_create_application.html).
- A target URL for dynamic scanning.
- Access to appscan-cloud-cli hosted on [Maven Central](https://central.sonatype.com/artifact/com.hcl/appscan-cloud-cli).
- Java 11 or later.

## Credentials

All five commands read `APPSCAN_API_KEY` and `APPSCAN_API_SECRET` from the environment when both credential flags are omitted. In CI, have your secret store inject these variables into the CLI process and run the commands below with the credential flags omitted.

Existing scripts can continue to pass `--key` and `--secret` together. A complete flag pair takes precedence over the environment pair. Supply both values from the same source. An incomplete or blank pair is rejected.

For automatic DAST login, set `APPSCAN_DAST_LOGIN_PASSWORD` and pass `--loginType=Automatic` and `--loginUser`. An explicit `--loginPassword` takes precedence over the environment variable.

```bash
java -jar appscan-cloud-cli-1.3.0.jar invokedynamicscan \
  --appId="<your_app_id>" --scanName=authenticated_scan --target="https://<your_target_host>" \
  --loginType=Automatic --loginUser="<target_username>"
```

## CLI Commands

Check the CLI version with `java -jar appscan-cloud-cli-1.3.0.jar --version`.

### getapplications

Lists application IDs and names from AppScan on Cloud or AppScan 360°.

~~~bash  
Usage:  getapplications [-hV] [--key=<key> --secret=<secret>]
                        [--serviceUrl=<serviceUrl>] [--acceptssl=BOOLEAN] [COMMAND]

  -h, --help              Show this help message and exit.
  -V, --version           Print version information and exit.
      --key=<key>         AppScan API key. Supply with --secret or use the environment pair.
      --secret=<secret>   AppScan API secret. Supply with --key or use the environment pair.
      --serviceUrl=<serviceUrl> [Optional] AppScan Service URL
      --acceptssl=BOOLEAN   [Optional] Ignore untrusted certificates when connecting to AppScan 360°. Only intended for testing purposes. Not applicable to AppScan on Cloud.
                              Default: false
Commands:
  help : Display help information about the specified command

Examples:
For AppScan on Cloud:
java -jar appscan-cloud-cli-1.3.0.jar getapplications

For AppScan 360°:
java -jar appscan-cloud-cli-1.3.0.jar getapplications --serviceUrl="<AppScan 360° URL>" --acceptssl=false

~~~

### invokedynamicscan

Runs a dynamic analysis (DAST) scan on AppScan on Cloud or AppScan 360°. By default, the CLI waits for results and downloads the report and any available scan-log ZIP to `AppscanReports` in the current working directory. Set `--waitForResults=false` to exit after submitting the scan.

The downloaded report applies the application's policies. The `failbuildif` subcommand counts all findings, including policy-compliant findings, so its counts can exceed those in the report. To fail a build, enable `--waitForResults=true` and choose either `failbuildif` with one or more thresholds or `--failBuildNonCompliance=true`.
 
~~~bash  
Usage:  invokedynamicscan [-hV] [--allowIntervention=<true|false>]
                                 [--failBuildNonCompliance=<true|false>] [--waitForResults=<true|false>]
                                 --appId=<appId> [--key=<key> --secret=<secret>]
                                 [--loginPassword=<loginPassword>]
                                 [--loginType=<loginType>]
                                 [--loginUser=<loginUser>]
                                 [--optimization=<optimization>]
                                 [--presenceId=<presenceId>]
                                 [--reportFormat=<reportFormat>]
                                 [--scanFile=<scanFile>] --scanName=<scanName>
                                 [--scanType=<scanType>]
                                 [--serviceUrl=<serviceUrl>]
                                 [--acceptssl=BOOLEAN]
                                 --target=<target>
                                 [--loginSequenceFile=<file.config>] [COMMAND]

Options:
  -h, --help                Show this help message and exit.
  -V, --version             Print version information and exit.
      --key=<key>           AppScan API key. Supply with --secret or use the environment pair.
      --secret=<secret>     AppScan API secret. Supply with --key or use the environment pair.
      --appId=<appId>       [Required] ID of the AppScan on Cloud or AppScan 360°
                              application to associate with the scan.
      --scanName=<scanName> [Required] Specify a name to use for the scan. This
                              value is used to distinguish this scan and its
                              results from others.
      --target=<target>     [Required] Enter the URL from where you want the
                              scan to start exploring the site.
      --scanType=<scanType> [Optional] Mention whether your site is a Staging
                              site (under development) or a Production site
                              (live and in use). Valid values : Production,
                              Staging
                              Default: Production
      --optimization=<optimization>
                            [Optional] You can reduce scan time by choosing a
                              balance between speed and issue coverage. Valid
                              values : Fast, Faster, Fastest, NoOptimization
                              Default: fast
      --reportFormat=<reportFormat>
                            [Optional] Specify format for the scan result
                              report. Valid values : html, pdf, csv, xml.
                              Default: html
      --allowIntervention=<true|false>
                            [Optional] When set to true, our scan enablement
                              team will step in if the scan fails, or if no
                              issues are found, and try to fix the
                              configuration. This may delay the scan result. 
                              This option is valid only for AppScan on Cloud
                              scans.
                              Default: false
      --presenceId=<presenceId>
                            [Optional] For sites not available on the internet,
                              provide the ID of the AppScan Presence that can
                              be used for the scan. AppScan on Cloud only.
      --waitForResults=<true|false>
                            [Optional] Suspend the job until the security
                              analysis results are available.
                              Default: true
      --failBuildNonCompliance=<true|false>
                            [Optional] Fail the job if one or more issues are
                              found which are non compliant with respect to the
                              selected application's policies.
                              Default: false
      --scanFile=<scanFile> [Optional] The path to a scan template file (.scan
                              or .scant).
                              Default: null
      --loginType=<loginType>
                            [Optional] Which Login method do you want to use?
                              Type None if login not required. Type Automatic
                              if you want to provide loginUser and password.
                              Type Manual if you want to specify Login Sequence
                              File. Valid values : None, Automatic, Manual
                              Default: None
      --loginUser=<loginUser>
                            [Optional] If your app requires login, enter valid
                              user credentials so that Application Security on
                              Cloud can log in to the site.
      --loginPassword=<loginPassword>
                            Password for automatic login. Defaults to APPSCAN_DAST_LOGIN_PASSWORD.
      --loginSequenceFile=<file.config>
                            Required for --loginType=Manual. Supply an existing
                              AppScan Activity Recorder .config file.
                              --trafficFile is a deprecated alias.
      --serviceUrl=<serviceUrl>
                            [Optional] AppScan Service URL
      --acceptssl=BOOLEAN   [Optional] Ignore untrusted certificates when
                              connecting to AppScan 360°. Only intended for
                              testing purposes. Not applicable to AppScan on
                              Cloud.
                              Default: false
Examples:
For AppScan on Cloud:

java -jar appscan-cloud-cli-1.3.0.jar invokedynamicscan \
  --appId="<your_asoc_app_id>" --scanName=test_scan --target=https://demo.testfire.net

For AppScan 360°:

java -jar appscan-cloud-cli-1.3.0.jar invokedynamicscan \
  --appId="<your_appscan360_app_id>" --scanName=test_scan --target=https://demo.testfire.net \
  --serviceUrl="<AppScan 360° URL>" --acceptssl=false

Commands:
  help         Display help information about the specified command.
  failbuildif  [Optional] A list of conditions that will fail the build. These
                 conditions are logically "OR"'d together, so if one of the
                 conditions is met, the build will fail.

 Usage:  invokedynamicscan failbuildif [-ci=<arg4>] [-hi=<arg1>] [-li=<arg3>] [-mi=<arg2>] [-ti=<arg0>] 

 Options 

        -ci, --criticalissuesgt=<arg4> 
            Fail build if critical sev issues greater than 

        -hi, --highissuesgt=<arg1> 

          Fail build if high sev issues greater than 

        -li, --lowissuesgt=<arg3> 

          Fail build if low sev issues greater than 

        -mi, --medissuesgt=<arg2> 

          Fail build if medium sev issues greater than 

        -ti, --totalissuesgt=<arg0> 

          Fail build if total issues are greater than 
          
Examples:
For AppScan on Cloud:

java -jar appscan-cloud-cli-1.3.0.jar invokedynamicscan \
  --appId="<your_asoc_app_id>" --scanName=test_scan --target=https://demo.testfire.net \
  failbuildif --highissuesgt 5 --criticalissuesgt 0 --medissuesgt 10 --lowissuesgt 10

For AppScan 360°:

java -jar appscan-cloud-cli-1.3.0.jar invokedynamicscan \
  --appId="<your_appscan360_app_id>" --scanName=test_scan --target=https://demo.testfire.net \
  --serviceUrl="<AppScan 360° URL>" --acceptssl=false \
  failbuildif --highissuesgt 5 --criticalissuesgt 0 --medissuesgt 10 --lowissuesgt 10
~~~

### invokesastscan

Runs Static Application Security Testing (SAST) on AppScan on Cloud or AppScan 360°. By default, it also runs Software Composition Analysis (SCA) if your account has SCA entitlement. Use `--staticAnalysisOnly=true` for SAST alone or `--openSourceOnly=true` for SCA alone.

```text
invokesastscan [-hV] --appId=<appId> --scanName=<scanName> --target=<path>
               [--key=<key> --secret=<secret>] [--scanMethod=<method>]
               [--staticAnalysisOnly] [--openSourceOnly] [--sourceCodeOnly]
               [--sastScanId=<id>] [--scaScanId=<id>]
               [--reportFormat=<format>] [--waitForResults=<boolean>]
               [--failBuildNonCompliance=<boolean>] [--serviceUrl=<url>]
               [--acceptssl=<boolean>] [COMMAND]
```

| Option | Description |
| --- | --- |
| `--appId` | Required. ID of the AppScan application to associate with the scan. |
| `--scanName` | Required. Name for the scan. |
| `--target` | Required. Supply a source directory or an existing `.irx` file for `createIRX`. For a source ZIP, select `--scanMethod=uploadDirect`. Use a source directory for `--openSourceOnly`. |
| `--key`, `--secret` | AppScan API credentials. Supply both flags or use the environment variables described under [Credentials](#credentials). |
| `--scanMethod` | `createIRX` (default) uses an existing `.irx` file directly or runs the AppScan Static Analyzer Client (SAClient) on a source directory. If given a ZIP in this mode, SAClient processes the ZIP's parent directory. `uploadDirect` uploads an existing source ZIP or packages a source directory for upload. |
| `--staticAnalysisOnly`, `--openSourceOnly` | Select SAST only or SCA only, respectively. Both default to `false`. Use at most one. SCA-only mode requires SCA entitlement. |
| `--sourceCodeOnly` | Limits local IRX generation to source code. Defaults to `true` with `createIRX`. With `uploadDirect`, omit this flag or set it to `false`. |
| `--sastScanId`, `--scaScanId` | IDs of existing SAST and SCA scans to rerun. In single-analysis mode, supply the ID for the selected analysis. In combined mode, supplying one ID reruns that scan and starts a new scan for the other analysis when it is enabled. |
| `--waitForResults` | Defaults to `false`, so the CLI submits the scan and exits. Set to `true` to wait for results and download reports and available scan logs to `AppscanReports`. |
| `--reportFormat` | Report format. Use `html` (default), `pdf`, `csv`, or `xml`. |
| `--failBuildNonCompliance` | Fails the build if findings violate the application's policies. Defaults to `false` and requires `--waitForResults=true` when enabled. |
| `--serviceUrl` | AppScan 360° deployment URL. Pair it with your AppScan 360° credentials and application ID. Omit it for AppScan on Cloud. |
| `--acceptssl` | Allows untrusted certificates for AppScan 360° connections during testing. Defaults to `false`. |
| `-h`, `--help` | Shows command help. |
| `-V`, `--version` | Prints the CLI version. |

Use the [`failbuildif` subcommand](#sast-and-sca-build-thresholds) to fail a build based on issue counts.

#### AppScan on Cloud example

Upload source directly, run SAST only, and wait for the report.

```bash
java -jar appscan-cloud-cli-1.3.0.jar invokesastscan \
  --appId="<your_app_id>" --scanName=sast_scan --target="<source_directory>" \
  --scanMethod=uploadDirect --staticAnalysisOnly=true --waitForResults=true
```

#### AppScan 360° example

Rerun an existing SAST scan with the current source.

```bash
java -jar appscan-cloud-cli-1.3.0.jar invokesastscan \
  --appId="<your_360_app_id>" --scanName=sast_rescan --target="<source_directory>" \
  --serviceUrl="https://<your_360_host>" \
  --staticAnalysisOnly=true --sastScanId="<existing_sast_scan_id>" --waitForResults=true
```

### invokescascan

Runs Software Composition Analysis (SCA) on a source directory to find known vulnerabilities in open source and third-party components. The command requires SCA entitlement and waits for results by default.

```text
invokescascan [-hV] --appId=<appId> --scanName=<scanName> --target=<directory>
              [--key=<key> --secret=<secret>] [--rescan] [--scanId=<id>]
              [--reportFormat=<format>] [--waitForResults=<boolean>]
              [--failBuildNonCompliance=<boolean>] [--serviceUrl=<url>]
              [--acceptssl=<boolean>] [COMMAND]
```

| Option | Description |
| --- | --- |
| `--appId` | Required. ID of the AppScan application to associate with the scan. |
| `--scanName` | Required. Name for the scan. |
| `--target` | Required. Path to the source directory, including when rerunning a scan. |
| `--key`, `--secret` | AppScan API credentials. Supply both flags or use the environment variables described under [Credentials](#credentials). |
| `--rescan` | Set to `true` to rerun the scan specified by `--scanId`. Defaults to `false`. |
| `--scanId` | ID of the existing SCA scan. Required with `--rescan=true`. |
| `--waitForResults` | Defaults to `true`. The CLI waits for results and downloads reports and available scan logs to `AppscanReports`. Set to `false` to submit the scan and exit. |
| `--reportFormat` | Report format. Use `html` (default), `pdf`, `csv`, or `xml`. |
| `--failBuildNonCompliance` | Fails the build if findings violate the application's policies. Defaults to `false` and requires `--waitForResults=true` when enabled. |
| `--serviceUrl` | AppScan 360° deployment URL. Pair it with your AppScan 360° credentials and application ID. Omit it for AppScan on Cloud. |
| `--acceptssl` | Allows untrusted certificates for AppScan 360° connections during testing. Defaults to `false`. |
| `-h`, `--help` | Shows command help. |
| `-V`, `--version` | Prints the CLI version. |

Use the [`failbuildif` subcommand](#sast-and-sca-build-thresholds) to fail a build based on issue counts.

#### AppScan on Cloud example

Start a new SCA scan and wait for the report.

```bash
java -jar appscan-cloud-cli-1.3.0.jar invokescascan \
  --appId="<your_app_id>" --scanName=sca_scan --target="<source_directory>"
```

#### AppScan 360° example

Rerun an existing SCA scan with the current source.

```bash
java -jar appscan-cloud-cli-1.3.0.jar invokescascan \
  --appId="<your_360_app_id>" --scanName=sca_rescan --target="<source_directory>" \
  --serviceUrl="https://<your_360_host>" --rescan=true --scanId="<existing_sca_scan_id>"
```

### SAST and SCA build thresholds

Add `failbuildif` after the options for `invokesastscan` or `invokescascan`, followed by at least one nonnegative threshold. The build fails if any issue count exceeds its threshold. For a combined SAST and SCA scan, `invokesastscan` adds the counts from both analyses.

| Threshold | Issue count |
| --- | --- |
| `--criticalissuesgt` (`-ci`) | Critical |
| `--highissuesgt` (`-hi`) | High |
| `--medissuesgt` (`-mi`) | Medium |
| `--lowissuesgt` (`-li`) | Low |
| `--totalissuesgt` (`-ti`) | Total |

`failbuildif` requires `--waitForResults=true`. Set it explicitly for `invokesastscan`. It is already the default for `invokescascan`. Use either issue thresholds or `--failBuildNonCompliance=true` in a single invocation.

These AppScan on Cloud examples fail the build when a scan finds any critical issues or more than five high-severity issues.

```bash
java -jar appscan-cloud-cli-1.3.0.jar invokesastscan \
  --appId="<your_app_id>" --scanName=sast_scan --target="<source_directory>" \
  --staticAnalysisOnly=true --waitForResults=true \
  failbuildif --criticalissuesgt=0 --highissuesgt=5

java -jar appscan-cloud-cli-1.3.0.jar invokescascan \
  --appId="<your_app_id>" --scanName=sca_scan --target="<source_directory>" \
  failbuildif --criticalissuesgt=0 --highissuesgt=5
```

### getpresenceids

Returns Presence IDs from AppScan on Cloud or AppScan 360°. With a Cloud key, omit `--serviceUrl` so the CLI can select the Cloud endpoint from the key. With an AppScan 360° `local_` key, supply your deployment's HTTPS URL. Its certificate must be trusted by Java.

~~~bash
# AppScan on Cloud
java -jar appscan-cloud-cli-1.3.0.jar getpresenceids

# AppScan 360°
java -jar appscan-cloud-cli-1.3.0.jar getpresenceids \
  --serviceUrl="https://<your_appscan_360_host>"
~~~

### help

Display help information about the specified command.

### Note
- If a scanName contains special characters, enclose scanName in double quotes. For example, use `--scanName="Test Rel"` or `--scanName="Test>Rel"`.

- Starting the 1.2.1 release, the email notification setting for scans is obsolete. To learn more, see [Email notifications](https://help.hcl-software.com/appscan/ASoC/r_email_notifications.html).
Existing pipelines that pass --emailNotification=true or --emailNotification=false will continue to create scans; however the supplied value is ignored.

## Exit codes for CI

The DAST, SAST, and SCA scan commands return these process exit codes to the pipeline.

| Code | Meaning |
| --- | --- |
| `0` | The command succeeded. With `--waitForResults=false`, this confirms submission only. With waiting enabled, the scan completed and passed any configured build checks. |
| `2` | Invalid input or configuration, such as a missing option value, missing credentials, or incompatible build checks. Read the CLI error for the option involved. |
| `10` | A `failbuildif` threshold was exceeded, or an error occurred while running the scan or processing its results. Check the CLI output to distinguish the cause. |
| `12` | With `--failBuildNonCompliance=true`, the scan found issues that violate the application's policies. |

## License

All files in this project are licensed under [Apache License 2.0](LICENSE).
