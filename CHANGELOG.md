Release Summary
=========
1.3.0 (December, 2026)
------
* Added SAST and SCA scanning to AppScan on Cloud and AppScan 360°, with combined or standalone scans, rescans, and severity thresholds.
* Added environment variable support to keep API credentials and DAST login passwords off the command line in automated builds.
* Added Presence ID lookup for AppScan 360°.
* Removed sensitive URL details from DAST scan names and summaries.
* Improved scan status tracking, compliance reporting, and download reliability.
* Moved publishing to the Sonatype Central Portal so releases can continue reaching Maven Central after [OSSRH shut down](https://central.sonatype.org/pages/ossrh-eol/).
* Security fixes.
* Bug fixes.

1.2.1 (September, 2026)
------
* Email notifications are now managed centrally through ASoC Account Settings. The per-scan email notification option has been removed.

1.2.0 (December, 2024)
------
* Support for executing DAST Scans via HCL AppScan 360° v1.3 and above.
* Bug fixes

1.1.0 (March, 2024)
------
* Migration to version 4 of ASoC REST APIs
* Added support for downloading scan log file
* Bug fixes

1.0.0 (September, 2023)
------
* Initial release.
