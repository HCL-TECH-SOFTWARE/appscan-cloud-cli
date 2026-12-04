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

import com.hcl.appscan.cli.results.ScanLogDownload;
import com.hcl.appscan.sdk.results.CloudResultsProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.ListResourceBundle;
import java.util.ResourceBundle;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class ScanLogDownloadTest {
    enum ScanCommand { DAST, SAST, SCA }

    private static final String TEST_SCAN_ID = "test-scan";
    private static final String LOG_NAME = "ScanLog_test.zip";

    @TempDir
    Path temporaryDirectory;

    @ParameterizedTest
    @EnumSource(ScanCommand.class)
    void publishesTheLogFromAStagingDirectory(ScanCommand command) throws Exception {
        Path directory = temporaryDirectory.resolve("AppscanReports");
        AtomicReference<Path> stagedFile = new AtomicReference<>();
        downloadLog(command, directory, provider(file -> {
            stagedFile.set(file);
            assertEquals(directory, file.getParent().getParent());
            assertFalse(Files.exists(file, NOFOLLOW_LINKS));
            writeLog(file, "scan log");
        }));

        assertNotNull(stagedFile.get());
        Path publishedFile = directory.resolve(stagedFile.get().getFileName());
        assertEquals(List.of(publishedFile), entries(directory));
        assertEquals("scan log", Files.readString(publishedFile));
        assertTrue(Files.notExists(stagedFile.get().getParent(), NOFOLLOW_LINKS));
    }

    @ParameterizedTest
    @EnumSource(ScanCommand.class)
    void rejectsALinkedOutputDirectoryBeforeDownload(ScanCommand command) throws Exception {
        Path directory = temporaryDirectory.resolve("AppscanReports");
        Path linkedDirectory = Files.createDirectory(temporaryDirectory.resolve("linked-directory"));
        AtomicBoolean downloadAttempted = new AtomicBoolean();
        createDirectoryLink(directory, linkedDirectory);
        try {
            downloadLog(command, directory, provider(file -> downloadAttempted.set(true)));
            assertFalse(downloadAttempted.get(), "The SDK must not receive a linked destination");
            assertEquals(List.of(), entries(linkedDirectory));
        } finally {
            Files.delete(directory);
        }
    }

    @ParameterizedTest
    @EnumSource(ScanCommand.class)
    void removesStagingWhenTheServiceHasNoLog(ScanCommand command) throws Exception {
        Path directory = temporaryDirectory.resolve("AppscanReports");
        AtomicBoolean downloadAttempted = new AtomicBoolean();
        downloadLog(command, directory, provider(file -> downloadAttempted.set(true)));

        assertTrue(downloadAttempted.get());
        assertEquals(List.of(), entries(directory));
    }

    @Test
    void preservesAnExistingLogFile() throws IOException {
        Path existing = Files.writeString(temporaryDirectory.resolve(LOG_NAME), "existing log");
        AtomicBoolean downloadAttempted = new AtomicBoolean();
        ScanLogDownload.download(temporaryDirectory, LOG_NAME, provider(file -> downloadAttempted.set(true)),
                TEST_SCAN_ID, LoggerFactory.getLogger(ScanLogDownloadTest.class));

        assertFalse(downloadAttempted.get(), "The SDK must not receive an existing destination");
        assertEquals("existing log", Files.readString(existing));
        assertEquals(List.of(existing), entries(temporaryDirectory));
    }

    @Test
    void rejectsALinkedDirectoryAtTheFinalLogPath() throws Exception {
        Path linkedDirectory = Files.createDirectory(temporaryDirectory.resolve("linked-directory"));
        Path destination = temporaryDirectory.resolve(LOG_NAME);
        createDirectoryLink(destination, linkedDirectory);
        try {
            assertNoDownloadTo(destination);
            assertEquals(List.of(), entries(linkedDirectory));
        } finally {
            Files.delete(destination);
        }
    }

    @Test
    void rejectsADanglingFileSymlinkAtTheFinalLogPath() throws IOException {
        Path linkedFile = temporaryDirectory.resolve("missing-file");
        Path destination = temporaryDirectory.resolve(LOG_NAME);
        try {
            Files.createSymbolicLink(destination, linkedFile);
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            assumeTrue(false, "File symlinks are unavailable: " + e.getMessage());
        }
        try {
            assertNoDownloadTo(destination);
            assertTrue(Files.isSymbolicLink(destination));
            assertTrue(Files.notExists(linkedFile, NOFOLLOW_LINKS));
        } finally {
            Files.delete(destination);
        }
    }

    private static void assertNoDownloadTo(Path destination) {
        AtomicBoolean downloadAttempted = new AtomicBoolean();
        ScanLogDownload.download(destination.getParent(), destination.getFileName().toString(),
                provider(file -> downloadAttempted.set(true)), TEST_SCAN_ID, LoggerFactory.getLogger(ScanLogDownloadTest.class));
        assertFalse(downloadAttempted.get(), "The SDK must not receive a linked file destination");
    }

    private static void createDirectoryLink(Path link, Path target) throws Exception {
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            assumeTrue(File.separatorChar == '\\', "Directory symlinks are unavailable: " + e.getMessage());
            // Junctions can be created on Windows without the symlink privilege.
            ProcessBuilder builder = new ProcessBuilder("powershell.exe", "-NoProfile", "-NonInteractive",
                    "-Command", "New-Item -ItemType Junction -Path $env:APPSCAN_TEST_LINK "
                            + "-Target $env:APPSCAN_TEST_LINK_TARGET -ErrorAction Stop | Out-Null")
                    .redirectErrorStream(true);
            builder.environment().put("APPSCAN_TEST_LINK", link.toString());
            builder.environment().put("APPSCAN_TEST_LINK_TARGET", target.toString());
            Process process = builder.start();
            if (!process.waitFor(15, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                fail("Timed out creating the test junction");
            }
            assertEquals(0, process.exitValue(), new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    private static void downloadLog(ScanCommand command, Path directory, CloudResultsProvider provider) throws Exception {
        ResourceBundle messages = new ListResourceBundle() {
            @Override
            protected Object[][] getContents() {
                return new Object[][]{{"report.download.location", directory.toString()}};
            }
        };
        Object handler;
        switch (command) {
            case DAST:
                InvokeDynamicScan dast = new InvokeDynamicScan();
                dast.messageBundle = messages;
                handler = dast;
                break;
            case SAST:
                InvokeStaticScan sast = new InvokeStaticScan();
                sast.messageBundle = messages;
                handler = sast;
                break;
            case SCA:
                InvokeSCAScan sca = new InvokeSCAScan();
                sca.messageBundle = messages;
                handler = sca;
                break;
            default:
                throw new AssertionError(command);
        }
        Method download = handler.getClass().getDeclaredMethod("getScanLogs", String.class, CloudResultsProvider.class);
        download.setAccessible(true);
        download.invoke(handler, TEST_SCAN_ID, provider);
    }

    private static CloudResultsProvider provider(Consumer<Path> write) {
        return new CloudResultsProvider(TEST_SCAN_ID, "Test", null, null) {
            @Override
            public void getScanLogFile(File destination, String scanId) {
                write.accept(destination.toPath());
                assertEquals(TEST_SCAN_ID, scanId);
            }
        };
    }

    private static void writeLog(Path file, String content) {
        try {
            Files.writeString(file, content);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static List<Path> entries(Path directory) throws IOException {
        try (Stream<Path> entries = Files.list(directory)) {
            return entries.collect(Collectors.toList());
        }
    }
}
