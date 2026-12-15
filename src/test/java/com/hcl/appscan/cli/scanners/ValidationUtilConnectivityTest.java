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
package com.hcl.appscan.cli.scanners;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLHandshakeException;
import java.io.IOException;
import java.io.StringReader;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.cert.Certificate;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ValidationUtilConnectivityTest {
    private static final Properties OBSERVED = new Properties();

    @BeforeAll
    static void runIsolatedProbe() throws Exception {
        // URL's handler factory is JVM-global and cannot be restored normally.
        // Install the fake only in a child process, leaving other tests intact.
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classpath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
        Process process = new ProcessBuilder(java, "-cp", classpath, Probe.class.getName())
                .redirectErrorStream(true)
                .start();
        boolean finished = process.waitFor(20, TimeUnit.SECONDS);
        if (!finished) {
            process.destroyForcibly();
            process.waitFor(5, TimeUnit.SECONDS);
        }
        assertTrue(finished, "The isolated connectivity probe must finish within 20 seconds");
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, process.exitValue(), output);
        OBSERVED.load(new StringReader(output));
    }

    @ParameterizedTest(name = "HTTP {0}: allow the subsequent authenticated API request = {1}")
    @CsvSource({"200, true", "401, true", "403, true", "405, true", "503, false"})
    void unauthenticatedHeadResponseMustNotBeConfusedWithNetworkFailure(int status, boolean expected) {
        // True here permits authentication to determine whether AppScan is
        // usable; it does not establish API health or grant authorization.
        assertEquals(Boolean.toString(expected), OBSERVED.getProperty("http." + status),
                "HTTP " + status + " must be classified independently of network reachability");
    }

    @Test
    void networkFailureMustNotBeReportedAsReachable() {
        assertEquals("false", OBSERVED.getProperty("networkFailure"));
    }

    @Test
    void connectivityRequestMustHaveFiniteConnectionAndReadTimeouts() {
        int connectTimeout = Integer.parseInt(OBSERVED.getProperty("connectTimeout"));
        int readTimeout = Integer.parseInt(OBSERVED.getProperty("readTimeout"));

        assertAll(
                () -> assertTrue(connectTimeout > 0,
                        "A zero connect timeout leaves the connection attempt unbounded"),
                () -> assertTrue(readTimeout > 0,
                        "A zero read timeout can wait indefinitely for response headers"));
    }

    @Test
    void connectivityRequestMustReleaseItsConnection() {
        assertEquals("true", OBSERVED.getProperty("disconnectedAfterResponse"),
                "The connection must be disconnected after a response");
        assertEquals("true", OBSERVED.getProperty("disconnected"),
                "The connection must be disconnected after the check, including failure paths");
    }

    @ParameterizedTest
    @CsvSource({"false, false", "true, true"})
    void untrustedCertificateRequiresExplicitOptIn(boolean acceptSsl, boolean expected) {
        assertEquals(Boolean.toString(expected), OBSERVED.getProperty("untrusted." + acceptSsl));
    }

    /** Executed only in the isolated process; no DNS, sockets, or TLS are used. */
    public static final class Probe {
        private static int responseCode;
        private static boolean networkFailure;
        private static boolean untrustedCertificate;
        private static FakeHttpsConnection connection;

        public static void main(String[] arguments) throws Exception {
            URL.setURLStreamHandlerFactory(protocol -> "https".equals(protocol) ? new URLStreamHandler() {
                @Override
                protected URLConnection openConnection(URL url) {
                    connection = new FakeHttpsConnection(url);
                    return connection;
                }
            } : null);

            Properties observed = new Properties();
            for (int status : new int[]{200, 401, 403, 405, 503}) {
                responseCode = status;
                observed.setProperty("http." + status,
                        Boolean.toString(ValidationUtil.checkASoCConnectivity("https://example.invalid", false)));
            }
            observed.setProperty("disconnectedAfterResponse", Boolean.toString(connection.disconnected));
            networkFailure = true;
            observed.setProperty("networkFailure",
                    Boolean.toString(ValidationUtil.checkASoCConnectivity("https://example.invalid", false)));
            observed.setProperty("connectTimeout", Integer.toString(connection.getConnectTimeout()));
            observed.setProperty("readTimeout", Integer.toString(connection.getReadTimeout()));
            observed.setProperty("disconnected", Boolean.toString(connection.disconnected));

            networkFailure = false;
            responseCode = 200;
            untrustedCertificate = true;
            for (boolean acceptSsl : new boolean[]{false, true}) {
                observed.setProperty("untrusted." + acceptSsl,
                        Boolean.toString(ValidationUtil.checkASoCConnectivity("https://example.invalid", acceptSsl)));
            }
            observed.store(System.out, "Observed connectivity-helper behavior");
        }

        private static final class FakeHttpsConnection extends HttpsURLConnection {
            private boolean disconnected;

            private FakeHttpsConnection(URL url) {
                super(url);
            }

            @Override
            public int getResponseCode() throws IOException {
                if (networkFailure) {
                    throw new IOException("Simulated connection failure");
                }
                if (untrustedCertificate && (getSSLSocketFactory() == getDefaultSSLSocketFactory()
                        || !getHostnameVerifier().verify(getURL().getHost(), null))) {
                    throw new SSLHandshakeException("Simulated untrusted certificate and hostname mismatch");
                }
                return Probe.responseCode;
            }

            @Override
            public void disconnect() {
                disconnected = true;
            }

            @Override
            public boolean usingProxy() {
                return false;
            }

            @Override
            public void connect() {
            }

            @Override
            public String getCipherSuite() {
                return "test-cipher";
            }

            @Override
            public Certificate[] getLocalCertificates() {
                return new Certificate[0];
            }

            @Override
            public Certificate[] getServerCertificates() {
                return new Certificate[0];
            }
        }
    }
}
