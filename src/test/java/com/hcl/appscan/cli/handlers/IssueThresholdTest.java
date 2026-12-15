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
import com.hcl.appscan.cli.results.ScanProgress;
import com.hcl.appscan.cli.results.ScanResults;
import com.hcl.appscan.cli.scanners.StaticAnalyzer;
import com.hcl.appscan.sdk.CoreConstants;
import com.hcl.appscan.sdk.results.IResultsProvider;
import com.hcl.appscan.sdk.scan.IScan;
import com.hcl.appscan.sdk.scan.IScanServiceProvider;
import com.hcl.appscan.sdk.scanners.sast.SASTScan;
import org.apache.wink.json4j.JSONArray;
import org.apache.wink.json4j.JSONException;
import org.apache.wink.json4j.JSONObject;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import picocli.CommandLine;

import java.io.File;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IssueThresholdTest {
    private static final String SCAN_ID = "policy-compliant-high-scan";

    @TempDir
    Path temporaryDirectory;

    @ParameterizedTest(name = "failbuildif {0} 0 must count a policy-compliant high finding")
    @ValueSource(strings = {"--highissuesgt", "--totalissuesgt"})
    void issueThresholdsMustIncludePolicyCompliantFindings(String thresholdOption) throws Exception {
        List<ScanResults> results = readCliResults(0, "failbuildif", thresholdOption, "0");
        Method exceedsThresholds = InvokeStaticScan.class.getDeclaredMethod(
                "exceedsThresholds", List.class, int.class, int.class,
                int.class, int.class, int.class);
        exceedsThresholds.setAccessible(true);
        int totalThreshold = "--totalissuesgt".equals(thresholdOption) ? 0 : Integer.MAX_VALUE;
        int highThreshold = "--highissuesgt".equals(thresholdOption) ? 0 : Integer.MAX_VALUE;
        boolean exceeded = (boolean) exceedsThresholds.invoke(new InvokeStaticScan(), results,
                totalThreshold, Integer.MAX_VALUE, highThreshold, Integer.MAX_VALUE, Integer.MAX_VALUE);

        assertAll(
                () -> assertEquals(1, results.stream().mapToInt(ScanResults::getTotalFindings).sum(),
                        "The completed scan has one finding even though it violates no policy"),
                () -> assertEquals(1, results.stream().mapToInt(ScanResults::getHighCount).sum(),
                        "The policy-compliant high finding must remain visible to failbuildif"),
                () -> assertTrue(exceeded,
                        "One finding must exceed " + thresholdOption + " 0 regardless of application policy"));
    }

    @ParameterizedTest(name = "policy mode must count {0} policy violations out of one high finding")
    @ValueSource(ints = {0, 1})
    void policyComplianceModeMustContinueToCountOnlyPolicyViolations(int policyViolations) throws Exception {
        List<ScanResults> results = readCliResults(policyViolations, "--failBuildNonCompliance=true");

        assertEquals(1, results.size());
        assertEquals(policyViolations, results.get(0).getTotalFindings(),
                "Policy mode must count violations, excluding findings permitted by policy");
        assertEquals(policyViolations, results.get(0).getHighCount());
    }

    @SuppressWarnings("unchecked")
    private List<ScanResults> readCliResults(int policyViolations, String... gateArguments) throws Exception {
        Path target = Files.createFile(temporaryDirectory.resolve("source.irx"));
        File report = Files.createFile(temporaryDirectory.resolve("report.html")).toFile();
        InvokeStaticScan command = new InvokeStaticScan() {
            @Override
            public File getReport(IResultsProvider provider, ScanResults results) {
                return report;
            }
        };
        List<String> arguments = new ArrayList<>(Arrays.asList(
                "--key=dummy", "--secret=dummy", "--appId=test-app", "--scanName=issue-threshold-regression",
                "--target=" + target, "--waitForResults=true", "--staticAnalysisOnly=true"));
        arguments.addAll(Arrays.asList(gateArguments));
        new CommandLine(command).parseArgs(arguments.toArray(new String[0]));

        CloudAuthenticationHandler authentication = new CloudAuthenticationHandler("https://example.invalid", false) {
            @Override
            public boolean isTokenExpired() {
                // Suppress the SDK's optional scan-log HTTP download.
                return true;
            }
        };
        StaticAnalyzer scanner = new StaticAnalyzer(target.toString());
        scanner.setIncludeSoftwareCompositionAnalysis(false);
        Map<String, String> properties = scanner.getProperties();
        properties.put(CoreConstants.APP_ID, "test-app");
        properties.put(CoreConstants.SCAN_NAME, "issue-threshold-regression");
        IScan scan = new SASTScan(properties, new ScanProgress(), fakeService(authentication, policyViolations));

        // Exercise the real CLI provider selection and SDK scan submission path,
        // bypassing only live authentication, entitlement checks and downloads.
        Method submit = InvokeStaticScan.class.getDeclaredMethod(
                "runSubmittedScan", IScan.class, CloudAuthenticationHandler.class);
        submit.setAccessible(true);
        List<ScanResults> results = (List<ScanResults>) submit.invoke(command, scan, authentication);

        // Prove that an all-findings provider sees the finding in this fixture.
        IResultsProvider allFindings = scan.getResultsProvider();
        assertEquals(1, allFindings.getFindingsCount());
        assertEquals(1, allFindings.getHighCount());
        return results;
    }

    private static IScanServiceProvider fakeService(CloudAuthenticationHandler authentication, int policyViolations) {
        return (IScanServiceProvider) Proxy.newProxyInstance(IScanServiceProvider.class.getClassLoader(),
                new Class<?>[]{IScanServiceProvider.class}, (proxy, method, arguments) -> {
                    switch (method.getName()) {
                        case "submitFile":
                            return "fake-upload-id";
                        case "createAndExecuteScan":
                            return SCAN_ID;
                        case "getScanDetails":
                            return scanDetails();
                        case "getNonCompliantIssues":
                        case "getNonCompliantIssuesUsingExecutionId":
                            JSONArray findings = new JSONArray();
                            if (policyViolations > 0) {
                                JSONObject finding = new JSONObject();
                                finding.put("Severity", "High");
                                finding.put("N", policyViolations);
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

    private static JSONObject scanDetails() throws JSONException {
        JSONObject execution = new JSONObject();
        execution.put("Id", SCAN_ID + "-execution");
        execution.put("Status", CoreConstants.READY);
        execution.put(CoreConstants.TOTAL_ISSUES, 1);
        execution.put(CoreConstants.CRITICAL_ISSUES, 0);
        execution.put(CoreConstants.HIGH_ISSUES, 1);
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
