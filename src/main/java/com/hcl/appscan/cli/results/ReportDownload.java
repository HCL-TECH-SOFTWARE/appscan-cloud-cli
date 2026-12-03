/*
 * Copyright HCL Technologies Ltd. 2026
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.hcl.appscan.cli.results;

import com.hcl.appscan.sdk.results.IResultsProvider;

import java.io.File;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

public final class ReportDownload {
    private ReportDownload() {
    }

    public static File save(Path directory, String fileName, IResultsProvider provider) throws IOException {
        Path report = directory.resolve(fileName);
        if (!directory.equals(report.getParent())) {
            throw new IOException("Invalid report filename: " + fileName);
        }
        Files.createDirectories(directory);
        if (!Files.isDirectory(directory, NOFOLLOW_LINKS)) {
            throw new IOException("Invalid report directory: " + directory);
        }
        if (Files.exists(report, NOFOLLOW_LINKS)) {
            throw new FileAlreadyExistsException(report.toString(), null, "Report already exists");
        }

        Path temporaryDirectory = Files.createTempDirectory(directory, ".report-");
        Path temporaryReport = temporaryDirectory.resolve(fileName);
        try {
            // The SDK expects a nonexistent destination and can return silently on failure.
            provider.getResultsFile(temporaryReport.toFile(), null);
            if (!Files.isRegularFile(temporaryReport, NOFOLLOW_LINKS) || Files.size(temporaryReport) == 0) {
                throw new IOException("AppScan did not write a nonempty report: " + report);
            }
            if (Thread.currentThread().isInterrupted()) {
                throw new IOException("Report download interrupted: " + report);
            }
            return Files.move(temporaryReport, report).toFile();
        } finally {
            Files.deleteIfExists(temporaryReport);
            Files.deleteIfExists(temporaryDirectory);
        }
    }

    public static File await(Callable<File> download) throws IOException {
        ExecutorService executor = Executors.newSingleThreadExecutor(task -> {
            Thread thread = new Thread(task, "appscan-report-download");
            thread.setDaemon(true);
            return thread;
        });
        try {
            return executor.submit(download).get(90, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            throw new IOException("Report download timed out after 90 seconds", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while waiting for the report download", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException) {
                throw (IOException) cause;
            }
            throw new IOException("Report download failed: " + cause, cause);
        } finally {
            executor.shutdownNow();
        }
    }
}
