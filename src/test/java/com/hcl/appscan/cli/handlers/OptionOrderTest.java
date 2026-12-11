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

import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import picocli.CommandLine;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.ResourceBundle;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OptionOrderTest {
    private static final String KEY = "--key=local_dummy";
    private static final String SERVICE_URL = "--serviceUrl=https://example.invalid";
    private static final String ACCEPT_SSL = "--acceptssl=true";
    private static final String CLOUD_KEY = "--key=cloud_dummy";
    private static final String PRESENCE_ID = "--presenceId=11111111-1111-1111-1111-111111111111";

    @TempDir
    Path temporaryDirectory;

    static Stream<Arguments> sslOptionOrders() {
        return Stream.of("getapplications", "invokedynamicscan", "invokesastscan", "invokescascan")
                .flatMap(command -> Stream.of(
                        new String[]{KEY, SERVICE_URL, ACCEPT_SSL},
                        new String[]{KEY, ACCEPT_SSL, SERVICE_URL},
                        new String[]{SERVICE_URL, KEY, ACCEPT_SSL},
                        new String[]{SERVICE_URL, ACCEPT_SSL, KEY},
                        new String[]{ACCEPT_SSL, KEY, SERVICE_URL},
                        new String[]{ACCEPT_SSL, SERVICE_URL, KEY})
                        .map(order -> Arguments.of(command, Arrays.asList(order))));
    }

    @ParameterizedTest(name = "{0}: {1}")
    @MethodSource("sslOptionOrders")
    void validSslOptionsMustBeAcceptedAndRetainedInEveryOrder(String commandName, List<String> optionOrder)
            throws Exception {
        Object command = parseValidCommand(commandName, optionOrder);

        assertEquals(Boolean.TRUE, optionValue(command, "acceptssl"),
                "--acceptssl=true must be retained even when it precedes --key or --serviceUrl");
    }

    static Stream<Arguments> presenceOptionOrders() {
        return Stream.of(
                Arguments.of(Arrays.asList(CLOUD_KEY, PRESENCE_ID)),
                Arguments.of(Arrays.asList(PRESENCE_ID, CLOUD_KEY)));
    }

    @ParameterizedTest(name = "invokedynamicscan: {0}")
    @MethodSource("presenceOptionOrders")
    void cloudPresenceMustBeAcceptedBeforeOrAfterKey(List<String> optionOrder) throws Exception {
        Object command = parseValidCommand("invokedynamicscan", optionOrder);

        assertEquals("11111111-1111-1111-1111-111111111111", optionValue(command, "presenceId"));
    }

    static Stream<Arguments> invalidSslOptions() {
        return Stream.of("getapplications", "invokedynamicscan", "invokesastscan", "invokescascan")
                .flatMap(command -> Stream.of(
                        Arguments.of(command, Arrays.asList(KEY, ACCEPT_SSL), "error.acceptssl.without.serviceurl"),
                        Arguments.of(command, Arrays.asList(ACCEPT_SSL, KEY), "error.acceptssl.without.serviceurl"),
                        Arguments.of(command, Arrays.asList(KEY, SERVICE_URL, "--acceptssl=invalid"), "error.invalid.acceptssl"),
                        Arguments.of(command, Arrays.asList("--acceptssl=invalid", SERVICE_URL, KEY), "error.invalid.acceptssl")));
    }

    @ParameterizedTest(name = "{0}: invalid SSL combination {1}")
    @MethodSource("invalidSslOptions")
    void invalidSslOptionsAreRejectedInEitherOrder(String commandName, List<String> options, String messageKey) {
        assertRejected(commandName, options, messageKey, "invalid");
    }

    static Stream<Arguments> invalidDynamicOptions() {
        return Stream.of(
                Arguments.of(Arrays.asList(KEY, PRESENCE_ID), "error.invalid.presenceId.withlocalkey"),
                Arguments.of(Arrays.asList(PRESENCE_ID, KEY), "error.invalid.presenceId.withlocalkey"),
                Arguments.of(Arrays.asList(KEY, "--allowIntervention=true"), "error.invalid.allowIntervention.withlocalkey"),
                Arguments.of(Arrays.asList("--allowIntervention=true", KEY), "error.invalid.allowIntervention.withlocalkey"));
    }

    @ParameterizedTest(name = "invokedynamicscan: invalid 360 options {0}")
    @MethodSource("invalidDynamicOptions")
    void cloudOnlyOptionsAreRejectedFor360InEitherOrder(List<String> options, String messageKey) {
        assertRejected("invokedynamicscan", options, messageKey);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void missingManualLoginFileIsRejectedBeforeOrAfterLoginType(boolean fileFirst) {
        String path = temporaryDirectory.resolve("missing.config").toString();
        String fileOption = "--loginSequenceFile=" + path;
        List<String> options = fileFirst
                ? Arrays.asList(CLOUD_KEY, fileOption, "--loginType=Manual")
                : Arrays.asList(CLOUD_KEY, "--loginType=Manual", fileOption);

        assertRejected("invokedynamicscan", options, "error.invalid.filepath", path);
    }

    private void assertRejected(String commandName, List<String> options, String messageKey, Object... messageArguments) {
        StringWriter output = new StringWriter();
        CommandLine parser = newParser();
        parser.setOut(new PrintWriter(output, true));
        parser.setErr(new PrintWriter(output, true));

        // Each invalid combination must be rejected before any authentication,
        // connectivity check, or scan submission can take place.
        assertEquals(2, parser.execute(argumentsFor(commandName, options)), output::toString);
        String expected = String.format(ResourceBundle.getBundle("messages").getString(messageKey), messageArguments);
        assertTrue(output.toString().contains(expected), output::toString);
    }

    private Object parseValidCommand(String commandName, List<String> optionOrder) {
        // Use a fresh root parser with the same enum handling as main(). Parsing
        // alone cannot authenticate, create a scan or make network requests.
        CommandLine parser = newParser();
        assertDoesNotThrow(() -> parser.parseArgs(argumentsFor(commandName, optionOrder)),
                "A valid command must parse regardless of option order: " + optionOrder);
        return parser.getSubcommands().get(commandName).getCommand();
    }

    private static CommandLine newParser() {
        return new CommandLine(new AppscanCLIApp()).setCaseInsensitiveEnumValuesAllowed(true);
    }

    private String[] argumentsFor(String commandName, List<String> optionOrder) {
        List<String> arguments = new ArrayList<>(Arrays.asList(commandName, "--secret=dummy"));
        if (!"getapplications".equals(commandName)) {
            arguments.add("--appId=test-app");
            arguments.add("--scanName=option-order-regression");
            arguments.add("--target=" + ("invokedynamicscan".equals(commandName)
                    ? "https://example.invalid" : temporaryDirectory.toString()));
        }
        arguments.addAll(optionOrder);
        return arguments.toArray(new String[0]);
    }

    private static Object optionValue(Object command, String name) throws Exception {
        Field field = command.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(command);
    }
}
