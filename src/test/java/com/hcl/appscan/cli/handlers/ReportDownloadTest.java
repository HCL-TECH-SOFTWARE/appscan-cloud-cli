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
package com.hcl.appscan.cli.handlers;

import com.hcl.appscan.cli.results.ScanResults;
import com.hcl.appscan.sdk.CoreConstants;
import com.hcl.appscan.sdk.results.CloudResultsProvider;
import com.hcl.appscan.sdk.results.IResultsProvider;
import org.junit.jupiter.api.extension.AnnotatedElementContext;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.io.TempDirFactory;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ListResourceBundle;
import java.util.ResourceBundle;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportDownloadTest {
    enum ScanCommand { DAST, SAST, SCA }

    @TempDir(factory = WorkingDirectoryTempFactory.class)
    Path reportDirectory;

    @ParameterizedTest
    @EnumSource(ScanCommand.class)
    void aProviderThatWritesNothingMustReportAnIoFailure(ScanCommand command) throws IOException {
        ReportDownload download = reportDownload(command);
        IResultsProvider provider = resultsProvider(null);

        assertThrows(IOException.class, () -> download.getReport(provider, resultFor(provider)),
                "A provider that returns without writing a report must not look successful");
        assertReportDirectoryIsEmpty();
    }

    @ParameterizedTest
    @EnumSource(ScanCommand.class)
    void anEmptyReportIsRejectedAndCleanedUp(ScanCommand command) throws IOException {
        ReportDownload download = reportDownload(command);
        IResultsProvider provider = resultsProvider("");

        assertThrows(IOException.class, () -> download.getReport(provider, resultFor(provider)));
        assertReportDirectoryIsEmpty();
    }

    @ParameterizedTest
    @EnumSource(ScanCommand.class)
    void aDownloadedReportReturnsAnExistingFile(ScanCommand command) throws IOException {
        File report = downloadReport(command, "downloaded report");

        assertEquals("downloaded report", Files.readString(report.toPath()));
    }

    @ParameterizedTest
    @EnumSource(ScanCommand.class)
    void anExistingReportIsPreservedAndTheCollisionIsHandled(ScanCommand command) throws IOException {
        File original = downloadReport(command, "previous report");

        try {
            File next = downloadReport(command, "new report");
            assertNotEquals(original.getCanonicalFile(), next.getCanonicalFile(),
                    "A second download must not replace the existing report");
            assertEquals("new report", Files.readString(next.toPath()));
        } catch (IOException collision) {
            assertTrue(collision.getMessage() != null && !collision.getMessage().isBlank(),
                    "A rejected collision must explain the failure");
        }
        assertEquals("previous report", Files.readString(original.toPath()));
    }

    private File downloadReport(ScanCommand command, String contents) throws IOException {
        IResultsProvider provider = resultsProvider(contents);
        File report = reportDownload(command).getReport(provider, resultFor(provider));
        assertNotNull(report, "Return a downloaded file or throw an IOException with the cause");
        assertTrue(report.isFile(), "A successful download must return an existing file");
        return report;
    }

    private void assertReportDirectoryIsEmpty() throws IOException {
        try (Stream<Path> entries = Files.list(reportDirectory)) {
            assertEquals(0, entries.count(), "A failed download must leave no report or temporary files");
        }
    }

    private ReportDownload reportDownload(ScanCommand command) {
        ResourceBundle messages = new ListResourceBundle() {
            {
                setParent(ResourceBundle.getBundle("messages"));
            }

            @Override
            protected Object[][] getContents() {
                return new Object[][]{{"report.download.location", reportDirectory.getFileName().toString()}};
            }
        };
        switch (command) {
            case DAST:
                InvokeDynamicScan dast = new InvokeDynamicScan();
                dast.messageBundle = messages;
                return dast::getReport;
            case SAST:
                InvokeStaticScan sast = new InvokeStaticScan();
                sast.messageBundle = messages;
                return sast::getReport;
            case SCA:
                InvokeSCAScan sca = new InvokeSCAScan();
                sca.messageBundle = messages;
                return sca::getReport;
            default:
                throw new AssertionError(command);
        }
    }

    private static IResultsProvider resultsProvider(String contents) {
        return new CloudResultsProvider("test-id", "Test", null, null) {
            @Override
            public void getResultsFile(File destination, String format) {
                if (contents != null) {
                    try {
                        Files.writeString(destination.toPath(), contents);
                    } catch (IOException e) {
                        throw new UncheckedIOException(e);
                    }
                }
            }
        };
    }

    private static ScanResults resultFor(IResultsProvider provider) {
        return new ScanResults(provider, "Report", CoreConstants.READY, 0, 0, 0, 0, 0, 0, "");
    }

    @FunctionalInterface
    private interface ReportDownload {
        File getReport(IResultsProvider provider, ScanResults results) throws IOException;
    }

    public static class WorkingDirectoryTempFactory implements TempDirFactory {
        @Override
        public Path createTempDirectory(AnnotatedElementContext element, ExtensionContext context) throws IOException {
            // The CLI resolves report folders relative to the working directory.
            return Files.createTempDirectory(Path.of("").toAbsolutePath(), ".report-download-test-");
        }
    }
}
