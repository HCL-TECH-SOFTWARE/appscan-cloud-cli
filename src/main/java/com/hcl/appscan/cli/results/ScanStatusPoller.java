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
import com.hcl.appscan.sdk.CoreConstants;
import com.hcl.appscan.sdk.scan.IScanServiceProvider;
import org.apache.wink.json4j.JSONException;
import org.apache.wink.json4j.JSONObject;

import java.io.IOException;
import java.util.ResourceBundle;

/** Polls ASoC execution Status, independently of the SDK's cached findings. */
public final class ScanStatusPoller {
    private static final int MAX_UNAVAILABLE_ATTEMPTS = 10;
    private static final long POLL_INTERVAL_MILLIS = 30_000;
    private static final ResourceBundle MESSAGES = ResourceBundle.getBundle("messages");

    private ScanStatusPoller() {
    }

    public static String awaitCompletion(IScanServiceProvider service, String scanId) throws AbortException {
        return awaitCompletion(service, scanId, POLL_INTERVAL_MILLIS);
    }

    static String awaitCompletion(IScanServiceProvider service, String scanId, long pollIntervalMillis) throws AbortException {
        int unavailableAttempts = 0;
        try {
            while (true) {
                if (Thread.currentThread().isInterrupted()) {
                    throw new InterruptedException();
                }
                JSONObject summary;
                try {
                    summary = service.getScanDetails(scanId);
                } catch (IOException e) {
                    summary = null;
                }
                if (summary == null) {
                    if (++unavailableAttempts >= MAX_UNAVAILABLE_ATTEMPTS) {
                        throw new AbortException(MESSAGES.getString("error.unexpected"));
                    }
                    System.out.print("\rScan Status : Unknown [ Duration : - , Requests Sent : - ]");
                } else {
                    unavailableAttempts = 0;
                    JSONObject execution = summary.getJSONObject("LatestExecution");
                    if (execution == null) {
                        throw invalidStatus(null, scanId);
                    }
                    String status = execution.getString("Status");
                    if (CoreConstants.READY.equalsIgnoreCase(status)
                            || CoreConstants.FAILED.equalsIgnoreCase(status)) {
                        System.out.println();
                        return status;
                    }
                    // Confirmed ASoC v4 execution Status values. Completed is
                    // an ExecutionProgress value, not a successful Status.
                    if (!CoreConstants.INQUEUE.equalsIgnoreCase(status)
                            && !CoreConstants.RUNNING.equalsIgnoreCase(status)
                            && !CoreConstants.PAUSING.equalsIgnoreCase(status)
                            && !CoreConstants.PAUSED.equalsIgnoreCase(status)
                            && !"Stopping".equalsIgnoreCase(status)) {
                        throw invalidStatus(status, scanId);
                    }
                    printProgress(execution, status);
                }
                Thread.sleep(pollIntervalMillis);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AbortException(String.format(MESSAGES.getString("error.scan.wait.interrupted"), scanId));
        } catch (JSONException e) {
            throw new AbortException(MESSAGES.getString("error.invalid.scanresult"));
        }
    }

    private static AbortException invalidStatus(String status, String scanId) {
        return new AbortException(String.format(MESSAGES.getString("error.invalid.scanstatus"), status, scanId));
    }

    private static void printProgress(JSONObject execution, String status) {
        try {
            if (execution.has("ExecutionDurationSec") && execution.has("Progress")) {
                int duration = execution.getInt("ExecutionDurationSec");
                System.out.printf("\rScan Status : %s [ Duration : %02dm %02ds , Requests Sent : %s ]",
                        status, duration / 60, duration % 60, execution.getString("Progress"));
                return;
            }
        } catch (JSONException e) {
            // Optional progress fields do not determine the execution status.
        }
        System.out.printf("\rScan Status : %s", status);
    }
}
