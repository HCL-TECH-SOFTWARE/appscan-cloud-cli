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

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.hcl.appscan.cli.auth.CloudAuthenticationHandler;
import com.hcl.appscan.cli.results.ScanResults;
import com.hcl.appscan.cli.scanners.Scanner;
import com.hcl.appscan.sdk.CoreConstants;
import com.hcl.appscan.sdk.scan.IScan;
import com.hcl.appscan.sdk.scan.IScanServiceProvider;
import com.hcl.appscan.sdk.scanners.dynamic.DASTScan;
import org.apache.wink.json4j.JSONObject;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.slf4j.LoggerFactory;
import picocli.CommandLine;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DastScanSummaryTest {
    @ParameterizedTest
    @CsvSource({
            "https://fixture-user:fixture-password@target.example.invalid:8443/private-path?token=query-secret#fragment-secret, https://target.example.invalid:8443",
            "https://target.example.invalid/ordinary-path, https://target.example.invalid",
            "http://[2001:db8::1]:8080/ipv6-path, http://[2001:db8::1]:8080",
            "https://target.example.invalid/private path, [redacted]"
    })
    void logsOnlyTheTargetOriginAndSubmitsTheOriginalUrl(String target, String expectedOrigin) throws Exception {
        InvokeDynamicScan command = new InvokeDynamicScan();
        new CommandLine(command).setCaseInsensitiveEnumValuesAllowed(true)
                .parseArgs("--appId=test-app", "--scanName=", "--target=" + target);

        Map<String, String> properties = scanProperties(command);
        assertEquals(target, properties.get(CoreConstants.TARGET));
        String name = properties.get(CoreConstants.SCAN_NAME);
        assertTrue(name.endsWith("_" + expectedOrigin), "The generated scan name must use the same redaction");

        IScan scan = new DASTScan(properties, fakeService()) {
            @Override
            public String getScanId() {
                return "scan-id";
            }
        };
        ScanResults results = new ScanResults(null, scan.getName(), CoreConstants.READY,
                0, 0, 0, 0, 0, 0, "https://appscan.example.invalid/main/myapps/test-app/scans/scan-id");

        String summary = captureSummary(command, scan, results);
        assertTrue(summary.lines().map(String::trim)
                .anyMatch(line -> line.equals("Scan Target URL : " + expectedOrigin)), summary);
        assertFalse(summary.contains(target), "The original target must not appear in the summary");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> scanProperties(InvokeDynamicScan command) throws Exception {
        Method getAnalyzer = InvokeDynamicScan.class.getDeclaredMethod("getDynamicAnalyzer");
        getAnalyzer.setAccessible(true);
        Method getProperties = InvokeDynamicScan.class.getDeclaredMethod(
                "getScanProperties", Scanner.class, CloudAuthenticationHandler.class);
        getProperties.setAccessible(true);
        return (Map<String, String>) getProperties.invoke(command, getAnalyzer.invoke(command),
                new CloudAuthenticationHandler("https://appscan.example.invalid", false));
    }

    private static String captureSummary(InvokeDynamicScan command, IScan scan, ScanResults results) throws Exception {
        Method logSummary = InvokeDynamicScan.class.getDeclaredMethod("logScanResults", IScan.class, ScanResults.class);
        logSummary.setAccessible(true);

        Logger logger = (Logger) LoggerFactory.getLogger(InvokeDynamicScan.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            logSummary.invoke(command, scan, results);
            assertEquals(1, appender.list.size());
            return appender.list.get(0).getFormattedMessage();
        } finally {
            logger.detachAppender(appender);
            appender.stop();
        }
    }

    private static IScanServiceProvider fakeService() throws Exception {
        JSONObject createdBy = new JSONObject();
        createdBy.put("UserName", "test-user");
        createdBy.put("FirstName", "Test");
        createdBy.put("LastName", "User");
        createdBy.put("Email", "test@example.invalid");
        JSONObject details = new JSONObject();
        details.put("AppName", "test-app");
        details.put("CreatedAt", "2026-12-04T00:00:00Z");
        details.put("CreatedBy", createdBy);
        details.put("TestOptimizationLevel", "Fast");

        return (IScanServiceProvider) Proxy.newProxyInstance(IScanServiceProvider.class.getClassLoader(),
                new Class<?>[]{IScanServiceProvider.class}, (proxy, method, args) -> {
                    if (method.getName().equals("getScanDetails")) {
                        return details;
                    }
                    throw new AssertionError("Unexpected service call: " + method.getName());
                });
    }
}
