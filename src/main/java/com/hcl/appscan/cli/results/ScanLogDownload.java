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

import com.hcl.appscan.sdk.results.CloudResultsProvider;
import org.slf4j.Logger;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;

public final class ScanLogDownload {
    private ScanLogDownload() {
    }

    public static void download(Path directory, String fileName, CloudResultsProvider provider, String scanId, Logger logger) {
        logger.info("Downloading Scan Logs. Please wait...");
        try {
            File log = ReportDownload.await(() -> ReportDownload.save(directory, fileName, "scan log", false,
                    file -> provider.getScanLogFile(file, scanId)), "scan log");
            if (log == null) {
                logger.info("ScanLog File is not available for this Scan");
            } else {
                logger.info("ScanLog File downloaded successfully. Download location - {}", log.getAbsolutePath());
            }
        } catch (IOException e) {
            logger.error("Unable to download the scan log: {}", e.getMessage());
        }
    }
}
