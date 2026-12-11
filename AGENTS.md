# AppScan Cloud CLI - Build & Supply Chain Security Guide

## Build Commands

```bash
# Standard build (compile, test, package)
mvn clean package

# Build with documentation generation
mvn clean package -P generate-docs

# Prepare the release tag and next development version with matching lockfiles
mvn -P release release:prepare

# Release build and GPG signing (requires a non-SNAPSHOT version and a configured GPG signing key)
mvn clean verify -P release

# Validate lockfile integrity only
mvn io.github.chains-project:maven-lockfile:5.2.0:validate

# Regenerate lockfile after dependency changes
mvn io.github.chains-project:maven-lockfile:5.2.0:generate

# Run tests only
mvn test
```

## Supply Chain Security Controls (SCAL Compliance)

This project implements the following HCLSoftware SCAL controls:

### SCVS-4.18: Package manager does not execute component code

**Status**: Compliant

- Maven does not execute dependency code during resolution or installation (unlike npm install scripts)
- The `generate-docs` profile uses `exec-maven-plugin` for picocli man page generation. The `release` profile uses it to stage the regenerated lockfile with Git.
- The `asciidoctor-maven-plugin` (doc rendering) is also isolated in the `generate-docs` profile
- A standard `mvn clean package` does **not** execute any third-party component code beyond compilation
- To generate documentation: `mvn clean package -P generate-docs`

### SCAL-PKGDEP-2: Deterministic, absolute, stable, immutable package specifications

**Status**: Compliant

Implemented controls:
1. **All direct dependency versions** are pinned via `<properties>` (no version ranges, no `LATEST`/`RELEASE` meta-versions)
2. **All transitive dependency versions** are pinned in `<dependencyManagement>` section
3. **`maven-enforcer-plugin`** with `banDynamicVersions` rule fails the build if any version range, `LATEST`, `RELEASE`, or SNAPSHOT dependency is introduced
4. **`maven-enforcer-plugin`** with `dependencyConvergence` rule ensures consistent transitive versions
5. **`maven-enforcer-plugin`** with `requireReleaseDeps` rule blocks SNAPSHOT dependencies (active for release builds via `onlyWhenRelease`)
6. **`maven-enforcer-plugin`** with `requireReleaseVersion` rule (in release profile) blocks SNAPSHOT project versions during releases
7. **`maven-lockfile` plugin** generates and validates `lockfile.json` with SHA-256 checksums for all direct and transitive dependencies
8. **Maven wrapper** (`mvnw`/`mvnw.cmd`) pins the Maven version to 3.9.6 for reproducible builds

### SCAL-PKGDEP-3: 7-day minimum publication age for third-party dependencies

**Status**: Policy documented; automated enforcement to be configured in CI/CD

Policy requirements:
- No third-party dependency, build tool, or plugin may be consumed if it was published to its upstream registry fewer than **7 days** ago
- All dependency version bumps in PRs must include evidence that the new version was published >= 7 days ago
- Configure dependency update tooling (Renovate/Dependabot) with `minimumReleaseAge: 7 days`
- Recommended: Set up a repository proxy (Nexus/Artifactory) with a 7-day quarantine staging policy

## Key Files

| File | Purpose |
|------|---------|
| `pom.xml` | Build configuration with pinned dependency versions and enforcer rules |
| `lockfile.json` | Maven lockfile with SHA-256 checksums for all dependencies (commit to VCS) |
| `.mvn/wrapper/maven-wrapper.properties` | Pinned Maven version (3.9.6) |
| `mvnw` / `mvnw.cmd` | Maven wrapper scripts |
| `target/bom.xml` / `target/bom.json` | CycloneDX SBOM (generated during `package` phase) |

## Dependency Update Policy

1. **Before updating any dependency version**, verify that the new version was published to Maven Central at least 7 days ago
2. After updating versions in `pom.xml`, regenerate the lockfile:
   ```bash
   mvn io.github.chains-project:maven-lockfile:5.2.0:generate
   ```
3. Commit the updated `lockfile.json` alongside the POM changes
4. The build will automatically validate the lockfile during the `validate` phase
5. Never use version ranges (`[1.0,2.0)`), `LATEST`, or `RELEASE` meta-versions - the enforcer plugin will reject them

`release:prepare` regenerates and stages `lockfile.json` for both the tagged release and the next development version. For a manual project version change or after `release:rollback`, regenerate the lockfile with the command above and commit it for the restored or updated version.

## Maven Profiles

| Profile | Purpose | Activation |
|---------|---------|------------|
| (default) | Standard build with enforcer rules, lockfile validation, SBOM generation | Always active |
| `generate-docs` | Man page generation (exec-maven-plugin) and PDF/HTML docs (asciidoctor) | `-P generate-docs` |
| `release` | Source JARs, Javadoc, GPG signing, release version enforcement | `-P release` |
