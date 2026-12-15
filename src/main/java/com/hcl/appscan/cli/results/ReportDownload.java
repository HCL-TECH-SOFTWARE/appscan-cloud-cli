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
import java.nio.file.attribute.BasicFileAttributes;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

public final class ReportDownload {
    private ReportDownload() {
    }

    public static File save(Path directory, String fileName, IResultsProvider provider) throws IOException {
        return save(directory, fileName, "report", true, file -> provider.getResultsFile(file, null));
    }

    static File save(Path directory, String fileName, String artifact, boolean required, Consumer<File> download)
            throws IOException {
        Path destination = directory.resolve(fileName);
        if (!directory.equals(destination.getParent())) {
            throw new IOException("Invalid " + artifact + " filename: " + fileName);
        }
        Files.createDirectories(directory);
        BasicFileAttributes attributes = Files.readAttributes(directory, BasicFileAttributes.class, NOFOLLOW_LINKS);
        // Windows junctions can be reported as directories even with NOFOLLOW_LINKS.
        if (!attributes.isDirectory() || attributes.isOther()) {
            throw new IOException("Invalid " + artifact + " directory: " + directory);
        }
        if (Files.exists(destination, NOFOLLOW_LINKS)) {
            throw new FileAlreadyExistsException(destination.toString(), null, "Download destination already exists");
        }

        Path temporaryDirectory = Files.createTempDirectory(directory, ".appscan-download-");
        Path temporaryFile = temporaryDirectory.resolve(destination.getFileName());
        try {
            // The SDK expects a nonexistent destination and can return silently on failure.
            download.accept(temporaryFile.toFile());
            if (!required && Files.notExists(temporaryFile, NOFOLLOW_LINKS)) {
                return null;
            }
            if (!Files.isRegularFile(temporaryFile, NOFOLLOW_LINKS) || Files.size(temporaryFile) == 0) {
                throw new IOException("AppScan did not write a nonempty " + artifact + ": " + destination);
            }
            if (Thread.currentThread().isInterrupted()) {
                throw new IOException("Download interrupted: " + destination);
            }
            return Files.move(temporaryFile, destination).toFile();
        } finally {
            Files.deleteIfExists(temporaryFile);
            Files.deleteIfExists(temporaryDirectory);
        }
    }

    public static File await(Callable<File> download) throws IOException {
        return await(download, "report", 300);
    }

    static File await(Callable<File> download, String artifact) throws IOException {
        return await(download, artifact, 90);
    }

    private static File await(Callable<File> download, String artifact, int timeoutSeconds) throws IOException {
        ExecutorService executor = Executors.newSingleThreadExecutor(task -> {
            Thread thread = new Thread(task, "appscan-artifact-download");
            thread.setDaemon(true);
            return thread;
        });
        try {
            return executor.submit(download).get(timeoutSeconds, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            throw new IOException("Timed out after " + timeoutSeconds + " seconds while downloading the " + artifact, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while waiting for the " + artifact + " download", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException) {
                throw (IOException) cause;
            }
            throw new IOException("Unable to download the " + artifact + ": " + cause, cause);
        } finally {
            executor.shutdownNow();
        }
    }
}
