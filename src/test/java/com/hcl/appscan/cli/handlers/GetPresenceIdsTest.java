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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import picocli.CommandLine;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Map;
import java.util.ResourceBundle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GetPresenceIdsTest {
    private static final String CLOUD_KEY = "eu_dummy";
    private static final String LOCAL_KEY = "local_dummy";
    private static final String DEPLOYMENT_URL = "https://appscan.example.invalid:8443/deployment";
    private static final String SECRET = "dummy";

    private final StringWriter errors = new StringWriter();
    private CloudAuthenticationHandler presenceAuthHandler;
    private final CommandLine cli = new CommandLine(new GetPresenceIds() {
        @Override
        Map<String, String> getPresenceMap(CloudAuthenticationHandler authHandler, Credentials credentials) {
            presenceAuthHandler = authHandler;
            return Map.of();
        }
    }).setErr(new PrintWriter(errors, true));

    @ParameterizedTest
    @ValueSource(strings = {DEPLOYMENT_URL, ""})
    void cloudKeyRejectsServiceUrlBeforeAuthentication(String url) {
        assertRejected("error.serviceurl.with.cloudkey",
                "--serviceUrl=" + url, "--key=" + CLOUD_KEY, "--secret=" + SECRET);
    }

    @Test
    void cloudKeyWithoutServiceUrlAllowsPresenceLookup() {
        assertEquals(0, cli.execute("--key=" + CLOUD_KEY, "--secret=" + SECRET), errors::toString);
        assertFalse(presenceAuthHandler.getacceptInvalidCerts());
    }

    @Test
    void localKeySelectsHttpsDeploymentWithCertificateValidation() {
        assertEquals(0, cli.execute("--key=" + LOCAL_KEY, "--secret=" + SECRET,
                "--serviceUrl=" + DEPLOYMENT_URL + "/"), errors::toString);
        assertEquals(DEPLOYMENT_URL, presenceAuthHandler.getServer());
        assertFalse(presenceAuthHandler.getacceptInvalidCerts());
    }

    @Test
    void localKeyRequiresServiceUrl() {
        assertRejected("error.serviceurl.required.withlocalkey", "--key=" + LOCAL_KEY, "--secret=" + SECRET);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://appscan.example.invalid",
            "https:/deployment",
            "https://user@appscan.example.invalid",
            "https://appscan.example.invalid?mode=presence",
            "https://appscan.example.invalid#presence",
            "https://appscan example.invalid"
    })
    void localKeyRejectsInvalidDeploymentUrlBeforeAuthentication(String url) {
        assertRejected("error.invalid.https.serviceurl",
                "--serviceUrl=" + url, "--key=" + LOCAL_KEY, "--secret=" + SECRET);
    }

    private void assertRejected(String messageKey, String... arguments) {
        assertEquals(2, cli.execute(arguments), errors::toString);
        String expected = ResourceBundle.getBundle("messages").getString(messageKey);
        assertTrue(errors.toString().contains(expected), errors::toString);
        assertNull(presenceAuthHandler, "Invalid options must be rejected before Presence lookup");
    }
}
