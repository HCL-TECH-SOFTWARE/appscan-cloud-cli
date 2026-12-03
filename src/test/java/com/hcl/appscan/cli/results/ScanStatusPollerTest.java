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
package com.hcl.appscan.cli.results;

import com.hcl.appscan.cli.exception.AbortException;
import com.hcl.appscan.sdk.scan.IScanServiceProvider;
import org.apache.wink.json4j.JSONException;
import org.apache.wink.json4j.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanStatusPollerTest {
    private static final String SCAN_ID = "polling-regression-scan";

    @ParameterizedTest
    @ValueSource(strings = {"InQueue", "Running", "Pausing", "Paused", "Stopping"})
    void pendingStatesAreRefreshedUntilReady(String pendingStatus) throws Exception {
        AtomicInteger reads = new AtomicInteger();
        IScanServiceProvider service = respondingWith(reads, summary(pendingStatus), summary("Ready"));

        assertEquals("Ready", ScanStatusPoller.awaitCompletion(service, SCAN_ID, 0));
        assertEquals(2, reads.get(), "Pending status must be refreshed from the execution API");
    }

    @Test
    void stoppingCanEndInFailure() throws Exception {
        IScanServiceProvider service = respondingWith(new AtomicInteger(),
                summary("Stopping"), summary("Failed"));

        assertEquals("Failed", ScanStatusPoller.awaitCompletion(service, SCAN_ID, 0));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"Completed", "Unknown", "FutureState", "Starting", "WaitingToRun", "Canceling", "Suspended"})
    void missingOrUnsupportedStatusCannotCompleteSuccessfully(String status) throws Exception {
        IScanServiceProvider service = respondingWith(new AtomicInteger(), summary(status));

        assertThrows(AbortException.class, () -> ScanStatusPoller.awaitCompletion(service, SCAN_ID, 0));
    }

    @Test
    void malformedExecutionCannotCompleteSuccessfully() {
        IScanServiceProvider service = respondingWith(new AtomicInteger(), new JSONObject());

        assertThrows(AbortException.class, () -> ScanStatusPoller.awaitCompletion(service, SCAN_ID, 0));
    }

    @Test
    void transientReadFailuresCanRecover() throws Exception {
        AtomicInteger reads = new AtomicInteger();
        IScanServiceProvider service = respondingWith(reads, new IOException("offline"), null, summary("Ready"));

        assertEquals("Ready", ScanStatusPoller.awaitCompletion(service, SCAN_ID, 0));
        assertEquals(3, reads.get());
    }

    @Test
    void unavailableServiceHasABoundedRetryCount() {
        AtomicInteger reads = new AtomicInteger();
        IScanServiceProvider service = respondingWith(reads, new Object[10]);

        assertThrows(AbortException.class, () -> ScanStatusPoller.awaitCompletion(service, SCAN_ID, 0));
        assertEquals(10, reads.get());
    }

    @Test
    void interruptionAbortsWaitingAndPreservesTheInterruptFlag() {
        boolean alreadyInterrupted = Thread.currentThread().isInterrupted();
        IScanServiceProvider service = respondingWith(new AtomicInteger());
        try {
            Thread.currentThread().interrupt();
            assertThrows(AbortException.class, () -> ScanStatusPoller.awaitCompletion(service, SCAN_ID, 0));
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            if (!alreadyInterrupted) {
                Thread.interrupted();
            }
        }
    }

    private static JSONObject summary(String status) throws JSONException {
        JSONObject execution = new JSONObject();
        execution.put("Status", status);
        JSONObject summary = new JSONObject();
        summary.put("LatestExecution", execution);
        return summary;
    }

    private static IScanServiceProvider respondingWith(AtomicInteger reads, Object... responses) {
        return (IScanServiceProvider) Proxy.newProxyInstance(IScanServiceProvider.class.getClassLoader(),
                new Class<?>[]{IScanServiceProvider.class}, (proxy, method, arguments) -> {
                    if (!"getScanDetails".equals(method.getName())) {
                        throw new AssertionError("Polling must not load findings: " + method.getName());
                    }
                    assertEquals(SCAN_ID, arguments[0]);
                    int index = reads.getAndIncrement();
                    if (index >= responses.length) {
                        throw new AssertionError("Unexpected additional status read");
                    }
                    Object response = responses[index];
                    if (response instanceof IOException) {
                        throw (IOException) response;
                    }
                    return response;
                });
    }
}
