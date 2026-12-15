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
import com.hcl.appscan.cli.auth.Credentials;
import com.hcl.appscan.cli.constants.ScannerConstants;
import com.hcl.appscan.cli.exception.ShortErrorMessageHandler;
import com.hcl.appscan.cli.scanners.DynamicAnalyzer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import picocli.CommandLine;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ApiCredentialsTest {
    private static final String API_KEY_ENV = "APPSCAN_API_KEY";
    private static final String API_SECRET_ENV = "APPSCAN_API_SECRET";
    private static final String DAST_PASSWORD_ENV = "APPSCAN_DAST_LOGIN_PASSWORD";
    private static final String ENV_KEY = "local_env_test";
    private static final String ENV_SECRET = "env-api-secret-fixture";
    private static final String ENV_PASSWORD = "env-dast-password-fixture";
    private static final String FLAG_KEY = "local_flag_test";
    private static final String FLAG_SECRET = "flag-api-secret-fixture";

    @TempDir
    Path temporaryDirectory;

    @Test
    void environmentCredentialsAndFlagPrecedence() throws Exception {
        runWithEnvironment("complete", Map.of(
                API_KEY_ENV, ENV_KEY, API_SECRET_ENV, ENV_SECRET, DAST_PASSWORD_ENV, ENV_PASSWORD));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", API_KEY_ENV, API_SECRET_ENV})
    void missingOrIncompleteEnvironmentCredentialsAreRejected(String suppliedVariable) throws Exception {
        Map<String, String> environment = suppliedVariable.isEmpty() ? Map.of() : Map.of(suppliedVariable, ENV_KEY);
        runWithEnvironment("incomplete", environment);
    }

    private void runWithEnvironment(String scenario, Map<String, String> environment) throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classpath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
        Path output = temporaryDirectory.resolve("credential-probe.log");
        ProcessBuilder processBuilder = new ProcessBuilder(java, "-cp", classpath, Probe.class.getName(), scenario)
                .redirectErrorStream(true)
                .redirectOutput(output.toFile());
        // A child process keeps the fixture variables isolated from the parent and other tests.
        Map<String, String> childEnvironment = processBuilder.environment();
        List.of(API_KEY_ENV, API_SECRET_ENV, DAST_PASSWORD_ENV).forEach(childEnvironment::remove);
        childEnvironment.putAll(environment);
        Process process = processBuilder.start();
        if (!process.waitFor(30, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("Credential probe timed out");
        }
        assertEquals(0, process.exitValue(), Files.readString(output));
    }

    public static class Probe {
        private static final List<String> COMMANDS = List.of(
                "getapplications", "getpresenceids", "invokedynamicscan", "invokesastscan", "invokescascan");
        private static final ResourceBundle MESSAGES = ResourceBundle.getBundle("messages");

        public static void main(String[] args) throws Exception {
            if ("complete".equals(args[0])) {
                verifyEnvironmentCredentials();
                verifyDastPassword();
            } else {
                verifyMissingCredentials();
            }
        }

        private static void verifyEnvironmentCredentials() {
            for (String command : COMMANDS) {
                String guard = command.equals("getpresenceids")
                        ? "error.serviceurl.required.withlocalkey" : "error.acceptssl.without.serviceurl";
                List<String> args = commandArgs(command);
                if (!command.equals("getpresenceids")) {
                    args.add("--acceptssl=true");
                }
                // Local-key validation confirms the resolved key is used before any network request.
                assertRejected(args, MESSAGES.getString(guard));
                assertRejected(commandArgs(command, "--key=" + FLAG_KEY), "Missing required argument");
                assertRejected(commandArgs(command, "--secret=" + FLAG_SECRET), "Missing required argument");
            }
            assertResolvedPair(ENV_KEY, ENV_SECRET);
            assertResolvedPair(FLAG_KEY, FLAG_SECRET, "--key=" + FLAG_KEY, "--secret=" + FLAG_SECRET);
            assertRejected(commandArgs("getpresenceids", "--key=" + FLAG_KEY, "--secret="),
                    MESSAGES.getString("error.api.credentials.required"));
        }

        private static void verifyMissingCredentials() {
            String expected = MESSAGES.getString("error.api.credentials.required");
            for (String command : COMMANDS) {
                assertRejected(commandArgs(command), expected);
                if (command.startsWith("invoke")) {
                    assertRejected(commandArgs(command, "--waitForResults=true", "failbuildif", "--highissuesgt=0"),
                            expected);
                }
            }
            assertResolvedPair(FLAG_KEY, FLAG_SECRET, "--key=" + FLAG_KEY, "--secret=" + FLAG_SECRET);
        }

        private static void assertResolvedPair(String expectedKey, String expectedSecret, String... flags) {
            AtomicReference<Credentials> captured = new AtomicReference<>();
            CommandLine cli = new CommandLine(new GetPresenceIds() {
                @Override
                Map<String, String> getPresenceMap(CloudAuthenticationHandler authHandler, Credentials credentials) {
                    captured.set(credentials);
                    return Map.of();
                }
            });
            List<String> args = new ArrayList<>(List.of(flags));
            args.add("--serviceUrl=https://appscan.example.invalid");
            assertEquals(0, cli.execute(args.toArray(String[]::new)));
            assertNotNull(captured.get());
            assertEquals(expectedKey, captured.get().getKey());
            assertEquals(expectedSecret, captured.get().getSecret());
        }

        private static void verifyDastPassword() throws Exception {
            assertEquals(ENV_PASSWORD, dastProperties("--loginType=Automatic", "--loginUser=test-user")
                    .get(ScannerConstants.LOGIN_PASSWORD));
            String flagPassword = "flag-dast-password-fixture";
            assertEquals(flagPassword, dastProperties("--loginType=Automatic", "--loginUser=test-user",
                    "--loginPassword=" + flagPassword).get(ScannerConstants.LOGIN_PASSWORD));
            assertFalse(dastProperties().containsKey(ScannerConstants.LOGIN_PASSWORD));
        }

        private static Map<String, String> dastProperties(String... options) throws Exception {
            CommandLine cli = newCli();
            cli.parseArgs(commandArgs("invokedynamicscan", options).toArray(String[]::new));
            InvokeDynamicScan command = cli.getSubcommands().get("invokedynamicscan").getCommand();
            Method getAnalyzer = InvokeDynamicScan.class.getDeclaredMethod("getDynamicAnalyzer");
            getAnalyzer.setAccessible(true);
            return ((DynamicAnalyzer) getAnalyzer.invoke(command)).getProperties();
        }

        private static void assertRejected(List<String> args, String expected) {
            StringWriter errors = new StringWriter();
            CommandLine cli = newCli().setErr(new PrintWriter(errors, true));
            assertEquals(2, cli.execute(args.toArray(String[]::new)), errors::toString);
            assertTrue(errors.toString().contains(expected), errors::toString);
            assertFalse(errors.toString().contains(ENV_SECRET));
            assertFalse(errors.toString().contains(FLAG_SECRET));
        }

        private static CommandLine newCli() {
            return new CommandLine(new AppscanCLIApp())
                    .setCaseInsensitiveEnumValuesAllowed(true)
                    .setParameterExceptionHandler(new ShortErrorMessageHandler());
        }

        private static List<String> commandArgs(String command, String... options) {
            List<String> args = new ArrayList<>(List.of(command));
            if (command.startsWith("invoke")) {
                String target = command.equals("invokedynamicscan") ? "https://example.invalid" : ".";
                args.addAll(List.of("--appId=test-app", "--scanName=credentials-test", "--target=" + target));
            }
            args.addAll(List.of(options));
            return args;
        }
    }
}
