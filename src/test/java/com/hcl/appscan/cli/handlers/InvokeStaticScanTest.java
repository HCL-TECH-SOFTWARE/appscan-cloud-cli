/*
 * Copyright HCL Technologies Ltd. 2026
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.hcl.appscan.cli.handlers;

import com.hcl.appscan.cli.auth.CloudAuthenticationHandler;
import com.hcl.appscan.cli.exception.AbortException;
import com.hcl.appscan.cli.results.ScanProgress;
import com.hcl.appscan.cli.results.ScanResults;
import com.hcl.appscan.cli.scanners.StaticAnalyzer;
import com.hcl.appscan.sdk.CoreConstants;
import com.hcl.appscan.sdk.results.IResultsProvider;
import com.hcl.appscan.sdk.scan.IScan;
import com.hcl.appscan.sdk.scan.IScanServiceProvider;
import com.hcl.appscan.sdk.scanners.sast.SAST_SCA_Scan;
import com.hcl.appscan.sdk.scanners.sast.SASTScan;
import org.apache.wink.json4j.JSONArray;
import org.apache.wink.json4j.JSONException;
import org.apache.wink.json4j.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InvokeStaticScanTest {
    private static final String SAST_SCAN_ID = "sast-scan";
    private static final String SCA_SCAN_ID = "sca-scan";

    @TempDir
    Path temporaryDirectory;

    @Test
    void combinedScanMustIncludeScaFindingsInThresholdDecision() throws Exception {
        List<ScanResults> results = submitScan(true, CoreConstants.READY);

        Method exceedsThresholds = InvokeStaticScan.class.getDeclaredMethod(
                "exceedsThresholds", List.class, int.class, int.class,
                int.class, int.class, int.class);
        exceedsThresholds.setAccessible(true);
        boolean thresholdExceeded = (boolean) exceedsThresholds.invoke(new InvokeStaticScan(), results,
                Integer.MAX_VALUE, Integer.MAX_VALUE, 0, Integer.MAX_VALUE, Integer.MAX_VALUE);

        assertAll(
                () -> assertEquals(2, results.size(), "Both submitted scans must have results"),
                () -> assertEquals(1, results.stream().mapToInt(ScanResults::getHighCount).sum(),
                        "CLI results must include the high finding from the SCA scan"),
                () -> assertTrue(results.stream().anyMatch(result ->
                                CoreConstants.SOFTWARE_COMPOSITION_ANALYZER.equals(result.getScanType())
                                        && result.getScanServerUrl().endsWith("/scans/" + SCA_SCAN_ID)),
                        "The SCA result must retain its own technology and scan URL"),
                () -> assertTrue(thresholdExceeded,
                        "0 SAST highs + 1 SCA high must exceed --highissuesgt 0"));
    }

    @Test
    void combinedScanMustFailWhenScaFails() {
        InvocationTargetException failure = assertThrows(InvocationTargetException.class,
                () -> submitScan(true, CoreConstants.FAILED));

        assertInstanceOf(AbortException.class, failure.getCause());
        assertTrue(failure.getCause().getMessage().contains(SCA_SCAN_ID),
                "The failure must identify the SCA scan even when SAST succeeded");
    }

    @Test
    void staticOnlyScanMustReturnOnlyItsOwnResults() throws Exception {
        List<ScanResults> results = submitScan(false, CoreConstants.READY);

        assertEquals(1, results.size());
        assertEquals(0, results.get(0).getHighCount());
        assertTrue(results.get(0).getScanServerUrl().endsWith("/scans/" + SAST_SCAN_ID));
    }

    @SuppressWarnings("unchecked")
    private List<ScanResults> submitScan(boolean combined, String scaStatus) throws Exception {
        // An existing IRX bypasses SAClient; the fake service never uploads it.
        Path target = Files.createFile(temporaryDirectory.resolve("source.irx"));
        File report = Files.createFile(temporaryDirectory.resolve("report.html")).toFile();
        InvokeStaticScan command = new InvokeStaticScan() {
            @Override
            public File getReport(IResultsProvider provider, ScanResults results) {
                // Report generation is unrelated to the threshold decision.
                return report;
            }
        };
        new CommandLine(command).parseArgs(
                "--key=dummy", "--secret=dummy", "--appId=test-app",
                "--scanName=combined-regression", "--target=" + target,
                "--waitForResults=true");

        CloudAuthenticationHandler authentication = new CloudAuthenticationHandler(
                "https://example.invalid", false) {
            @Override
            public boolean isTokenExpired() {
                // Skip the SDK's optional scan-log HTTP download.
                return true;
            }
        };
        StaticAnalyzer scanner = new StaticAnalyzer(target.toString());
        scanner.setIncludeSoftwareCompositionAnalysis(combined);
        Map<String, String> properties = scanner.getProperties();
        properties.put(CoreConstants.APP_ID, "test-app");
        properties.put(CoreConstants.SCAN_NAME, "combined-regression");
        IScanServiceProvider service = fakeService(authentication, scaStatus);
        IScan scan = combined
                ? new SAST_SCA_Scan(properties, new ScanProgress(), service)
                : new SASTScan(properties, new ScanProgress(), service);

        // Invoke the CLI's submission/result path without its live authentication
        // and entitlement checks.
        Method submit = InvokeStaticScan.class.getDeclaredMethod(
                "runSubmittedScan", IScan.class, CloudAuthenticationHandler.class);
        submit.setAccessible(true);
        List<ScanResults> results = (List<ScanResults>) submit.invoke(command, scan, authentication);

        if (combined) {
            SAST_SCA_Scan combinedScan = (SAST_SCA_Scan) scan;
            assertEquals(SAST_SCAN_ID, combinedScan.getSastScanId());
            assertEquals(SCA_SCAN_ID, combinedScan.getScaScanId());
            assertEquals(1, scan.getResultsProvider(true).getHighCount(),
                    "The fake combined scan must actually contain one SCA high finding");
        }
        return results;
    }

    private static IScanServiceProvider fakeService(CloudAuthenticationHandler authentication, String scaStatus) {
        return (IScanServiceProvider) Proxy.newProxyInstance(
                IScanServiceProvider.class.getClassLoader(),
                new Class<?>[]{IScanServiceProvider.class},
                (proxy, method, arguments) -> {
                    switch (method.getName()) {
                        case "submitFile":
                            return "fake-upload-id";
                        case "createAndExecuteScan":
                            return CoreConstants.SCA.equals(arguments[0]) ? SCA_SCAN_ID : SAST_SCAN_ID;
                        case "getScanDetails":
                            return scanDetails((String) arguments[0], scaStatus);
                        case "getNonCompliantIssues":
                        case "getNonCompliantIssuesUsingExecutionId":
                            JSONArray findings = new JSONArray();
                            if (((String) arguments[0]).startsWith(SCA_SCAN_ID)) {
                                JSONObject finding = new JSONObject();
                                finding.put("Severity", "High");
                                finding.put("N", 1);
                                findings.add(finding);
                            }
                            return findings;
                        case "getAuthenticationProvider":
                            return authentication;
                        default:
                            throw new AssertionError("Unexpected service call: " + method.getName());
                    }
                });
    }

    private static JSONObject scanDetails(String scanId, String scaStatus) throws JSONException {
        JSONObject execution = new JSONObject();
        execution.put("Id", scanId + "-execution");
        execution.put("Status", SCA_SCAN_ID.equals(scanId) ? scaStatus : CoreConstants.READY);
        execution.put(CoreConstants.TOTAL_ISSUES, SCA_SCAN_ID.equals(scanId) ? 1 : 0);
        execution.put(CoreConstants.CRITICAL_ISSUES, 0);
        execution.put(CoreConstants.HIGH_ISSUES, SCA_SCAN_ID.equals(scanId) ? 1 : 0);
        execution.put(CoreConstants.MEDIUM_ISSUES, 0);
        execution.put(CoreConstants.LOW_ISSUES, 0);
        execution.put(CoreConstants.INFO_ISSUES, 0);
        JSONObject createdBy = new JSONObject();
        createdBy.put("UserName", "test-user");
        createdBy.put("FirstName", "Test");
        createdBy.put("LastName", "User");
        createdBy.put("Email", "test@example.invalid");
        JSONObject details = new JSONObject();
        details.put("LatestExecution", execution);
        details.put("CreatedBy", createdBy);
        details.put("AppName", "test-app");
        details.put("CreatedAt", "2026-12-03T00:00:00Z");
        return details;
    }
}
