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
import com.hcl.appscan.sdk.CoreConstants;
import com.hcl.appscan.sdk.logging.IProgress;
import com.hcl.appscan.sdk.results.IResultsProvider;
import com.hcl.appscan.sdk.results.NonCompliantIssuesResultProvider;
import com.hcl.appscan.sdk.scan.IScan;
import com.hcl.appscan.sdk.scan.IScanServiceProvider;
import org.apache.wink.json4j.JSONArray;
import org.apache.wink.json4j.JSONObject;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.Arguments;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Optional;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ASoC's live v4 Swagger schema was checked on 2026-12-03:
 * https://cloud.appscan.com/swagger/v4/swagger.json
 *
 * DastScanExecutionModel, SastScanExecutionModel and ScaScanExecutionModel
 * define Status as Running, Stopping, Pausing, InQueue, Paused, Ready, Failed.
 * ExecutionProgress is a different property with a separate enum.
 * These tests exercise the CLI with the actual SDK results provider, offline.
 */
class ScanStatusTest {
    private static final String SCAN_ID = "status-regression-scan";

    static Stream<Class<?>> scanCommands() {
        return Stream.of(InvokeDynamicScan.class, InvokeStaticScan.class, InvokeSCAScan.class);
    }

    @ParameterizedTest(name = "{0}: Stopping must not become a completed result")
    @MethodSource("scanCommands")
    void stoppingMustNotProduceCompletedResults(Class<?> commandType) throws Exception {
        assertFalse(readResults(commandType, "Stopping", true).isPresent(),
                "ASoC Status=Stopping is not Ready; it must not yield completed scan results");
    }

    @ParameterizedTest(name = "{0}: Ready may produce completed results")
    @MethodSource("scanCommands")
    void readyProducesResults(Class<?> commandType) throws Exception {
        assertTrue(readResults(commandType, CoreConstants.READY, false).isPresent());
    }

    @ParameterizedTest(name = "{0}: Failed must not become a completed result")
    @MethodSource("scanCommands")
    void failedDoesNotProduceCompletedResults(Class<?> commandType) throws Exception {
        assertFalse(readResults(commandType, CoreConstants.FAILED, false).isPresent());
    }

    static Stream<Arguments> unsupportedStates() {
        return scanCommands().flatMap(commandType -> Stream.of(null, "", "Unknown", "Completed", "FutureState")
                .map(status -> Arguments.of(commandType, status)));
    }

    @ParameterizedTest(name = "{0}: unsupported Status={1} must not complete successfully")
    @MethodSource("unsupportedStates")
    void unsupportedStatusDoesNotProduceCompletedResults(Class<?> commandType, String status) throws Exception {
        assertFalse(readResults(commandType, status, false).isPresent());
    }

    @SuppressWarnings("unchecked")
    private static Optional<ScanResults> readResults(Class<?> commandType, String status,
                                                    boolean cancelWaiting) throws Exception {
        Object command = commandType.getDeclaredConstructor().newInstance();
        IScanServiceProvider service = fakeService(status);
        IScan scan = (IScan) Proxy.newProxyInstance(IScan.class.getClassLoader(),
                new Class<?>[]{IScan.class}, (proxy, method, arguments) -> {
                    switch (method.getName()) {
                        case "getScanId":
                            return SCAN_ID;
                        case "getName":
                            return "status-regression";
                        case "getType":
                            return "test-scan";
                        case "getServiceProvider":
                            return service;
                        default:
                            throw new AssertionError("Unexpected scan call: " + method.getName());
                    }
                });
        ScanProgress progress = new ScanProgress();
        IResultsProvider provider = new NonCompliantIssuesResultProvider(
                SCAN_ID, scan.getType(), service, progress);
        // The fake service handles every status request locally.
        CloudAuthenticationHandler authentication = new CloudAuthenticationHandler("offline://asoc", false);
        Method getResults;
        Object[] arguments;
        if (commandType == InvokeStaticScan.class) {
            getResults = commandType.getDeclaredMethod("getScanResults", IScan.class,
                    String.class, String.class, CloudAuthenticationHandler.class, IResultsProvider.class);
            arguments = new Object[]{scan, SCAN_ID, scan.getName(), authentication, provider};
        } else {
            getResults = commandType.getDeclaredMethod("getScanResults", IScan.class,
                    IProgress.class, CloudAuthenticationHandler.class, IResultsProvider.class);
            arguments = new Object[]{scan, progress, authentication, provider};
        }
        getResults.setAccessible(true);

        // A corrected implementation may wait for Stopping to finish rather
        // than reject it immediately. Cancellation lets that wait abort promptly;
        // either outcome must avoid returning completed results while Stopping.
        boolean alreadyInterrupted = Thread.currentThread().isInterrupted();
        try {
            if (cancelWaiting) {
                Thread.currentThread().interrupt();
            }
            try {
                return (Optional<ScanResults>) getResults.invoke(command, arguments);
            } catch (InvocationTargetException failure) {
                if (failure.getCause() instanceof AbortException) {
                    return Optional.empty();
                }
                throw failure;
            }
        } finally {
            if (cancelWaiting && !alreadyInterrupted) {
                Thread.interrupted();
            }
        }
    }

    private static IScanServiceProvider fakeService(String status) {
        return (IScanServiceProvider) Proxy.newProxyInstance(IScanServiceProvider.class.getClassLoader(),
                new Class<?>[]{IScanServiceProvider.class}, (proxy, method, arguments) -> {
                    switch (method.getName()) {
                        case "getScanDetails":
                            JSONObject execution = new JSONObject();
                            execution.put("Id", "status-regression-execution");
                            execution.put("Status", status);
                            JSONObject details = new JSONObject();
                            details.put("LatestExecution", execution);
                            return details;
                        case "getNonCompliantIssues":
                        case "getNonCompliantIssuesUsingExecutionId":
                            return new JSONArray();
                        default:
                            throw new AssertionError("Unexpected service call: " + method.getName());
                    }
                });
    }
}
