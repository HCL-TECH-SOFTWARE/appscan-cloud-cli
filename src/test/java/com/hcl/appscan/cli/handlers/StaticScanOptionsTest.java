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

import com.hcl.appscan.cli.scanners.StaticAnalyzer;
import com.hcl.appscan.sdk.CoreConstants;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import picocli.CommandLine;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class StaticScanOptionsTest {
    @TempDir
    Path target;

    @ParameterizedTest(name = "scanMethod={0}, sourceCodeOnly={1}")
    @CsvSource({
            "uploadDirect, , true, false",
            "uploadDirect, false, true, false",
            ", , false, true",
            "createIRX, true, false, true",
            "createIRX, false, false, false"
    })
    void validOptionsProduceTheExpectedScanProperties(String method, String sourceCodeOnly,
                                                      boolean directUpload, boolean sourceOnly) throws Exception {
        InvokeStaticScan command = parseOptions(method, sourceCodeOnly);

        assertDoesNotThrow(() -> validate(command));
        Method getAnalyzer = InvokeStaticScan.class.getDeclaredMethod("getStaticAnalyzer", boolean.class);
        getAnalyzer.setAccessible(true);
        StaticAnalyzer analyzer = (StaticAnalyzer) getAnalyzer.invoke(command, false);
        Map<String, String> properties = analyzer.getProperties();

        assertEquals(directUpload ? "true" : null, properties.get(CoreConstants.UPLOAD_DIRECT));
        assertEquals(sourceOnly ? "true" : null, properties.get(CoreConstants.SOURCE_CODE_ONLY));
    }

    @Test
    void directUploadRejectsExplicitSourceOnlyAnalysis() {
        InvokeStaticScan command = parseOptions("uploadDirect", "true");

        CommandLine.ParameterException error = assertThrows(CommandLine.ParameterException.class,
                () -> validate(command));
        assertEquals(command.messageBundle.getString("error.sourceCodeOnly.uploadDirect"), error.getMessage());
    }

    @Test
    void newSastScanRequiresScanName() {
        InvokeStaticScan command = new InvokeStaticScan();
        new CommandLine(command).parseArgs("--appId=test-app", "--target=" + target);

        CommandLine.ParameterException error = assertThrows(CommandLine.ParameterException.class,
                () -> validate(command));
        assertEquals(command.messageBundle.getString("error.scanName.required"), error.getMessage());
    }

    @Test
    void sastRescanAllowsAnOmittedScanName() {
        InvokeStaticScan command = new InvokeStaticScan();
        new CommandLine(command).parseArgs("--appId=test-app", "--target=" + target,
                "--staticAnalysisOnly=true", "--sastScanId=existing-sast");

        assertDoesNotThrow(() -> validate(command));
    }

    private InvokeStaticScan parseOptions(String method, String sourceCodeOnly) {
        InvokeStaticScan command = new InvokeStaticScan();
        List<String> arguments = new ArrayList<>(List.of("--key=local_dummy", "--secret=dummy",
                "--appId=test-app", "--scanName=static-options-regression", "--target=" + target));
        if (method != null) {
            arguments.add("--scanMethod=" + method);
        }
        if (sourceCodeOnly != null) {
            arguments.add("--sourceCodeOnly=" + sourceCodeOnly);
        }
        new CommandLine(command).parseArgs(arguments.toArray(new String[0]));
        return command;
    }

    // Exercise the preflight validation without entering authentication or scan submission.
    private static void validate(InvokeStaticScan command) throws Exception {
        Method validation = InvokeStaticScan.class.getDeclaredMethod("validateScanOptions");
        validation.setAccessible(true);
        try {
            validation.invoke(command);
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof CommandLine.ParameterException) {
                throw (CommandLine.ParameterException) e.getCause();
            }
            throw e;
        }
    }
}
