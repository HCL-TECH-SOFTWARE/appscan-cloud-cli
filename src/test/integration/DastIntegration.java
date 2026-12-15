// Copyright 2026 HCL Technologies Ltd.
// SPDX-License-Identifier: Apache-2.0

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Runs the executable JAR against a loopback AppScan fixture with canned results. */
public class DastIntegration {
    private static final String API = "/api/v4";
    private static final String APP_ID = "dast-fixture-app";
    private static final String SCAN_ID = "dast-fixture-scan";
    private static final String REPORT_ID = "dc233bbd-d543-4ba6-80d3-a4f19b649cce";
    private static final String TOKEN = "dast-fixture-token";
    private static final String API_KEY = "local_dast-fixture-key";
    private static final String API_SECRET = "dast-fixture-api-secret";
    private static final String LOGIN_USER = "dast-fixture-user";
    private static final String ENV_PASSWORD = "dast-fixture-environment-password";
    private static final String FLAG_PASSWORD = "dast-fixture-explicit-password";
    private static final String TARGET = "https://dast-fixture.invalid/qa";
    private static final String HTML = "<html><body>DAST fixture report</body></html>";

    public static void main(String[] args) throws Exception {
        check(args.length == 2, "Usage: java src/test/integration/DastIntegration.java <packaged-jar> <evidence-dir>");
        Path jar = Path.of(args[0]).toAbsolutePath();
        check(Files.isRegularFile(jar), "Packaged JAR unavailable. Run mvn clean package or provide the JAR path.");
        Path run = Files.createDirectories(Path.of(args[1]).toAbsolutePath());
        SSLContext tls = createTlsContext(run);
        runCase(tls, jar, Files.createDirectory(run.resolve("ready")), true);
        runCase(tls, jar, Files.createDirectory(run.resolve("failed")), false);
        System.out.println("DAST integration: 2 passed");
    }

    private static void runCase(SSLContext tls, Path jar, Path workdir, boolean ready) throws Exception {
        Fixture fixture = new Fixture(ready);
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(tls));
        server.createContext("/", fixture::handle);
        server.start();
        try {
            String service = "https://127.0.0.1:" + server.getAddress().getPort();
            List<String> command = new ArrayList<>(List.of(jdkTool("java"), "-Dfile.encoding=UTF-8",
                    "-Dpicocli.ansi=false", "-jar", jar.toString(), "invokedynamicscan",
                    "--serviceUrl=" + service, "--acceptssl=true", "--target=" + TARGET,
                    "--appId=" + APP_ID, "--scanName=qa-dast-fixture", "--loginType=Automatic",
                    "--loginUser=" + LOGIN_USER, "--waitForResults=true", "--reportFormat=html"));
            if (!ready) {
                command.add("--loginPassword=" + FLAG_PASSWORD);
            }
            Path log = workdir.resolve("cli.log");
            ProcessBuilder builder = new ProcessBuilder(command).directory(workdir.toFile())
                    .redirectErrorStream(true).redirectOutput(log.toFile());
            builder.environment().keySet().removeIf(name -> {
                String upper = name.toUpperCase(Locale.ROOT);
                return upper.startsWith("APPSCAN_") || upper.equals("JAVA_TOOL_OPTIONS")
                        || upper.equals("JDK_JAVA_OPTIONS") || upper.equals("_JAVA_OPTIONS");
            });
            builder.environment().put("APPSCAN_API_KEY", API_KEY);
            builder.environment().put("APPSCAN_API_SECRET", API_SECRET);
            builder.environment().put("APPSCAN_DAST_LOGIN_PASSWORD", ENV_PASSWORD);
            int exit = await(builder.start(), 65, log);
            String output = Files.readString(log);
            check(fixture.problem == null, fixture.problem + " (see " + log + ")");
            check(exit == (ready ? 0 : 10), "Unexpected CLI exit " + exit + " (see " + log + ")");
            check(fixture.submitted && fixture.polls > 0, "Expected a submission followed by a status request");
            check(!output.contains(ENV_PASSWORD) && !output.contains(FLAG_PASSWORD) && !output.contains(API_SECRET),
                    "CLI output contained a fixture password");

            Path reports = workdir.resolve("AppscanReports");
            List<Path> html = filesEndingWith(reports, ".html");
            if (ready) {
                check(fixture.polls > 1 && output.contains("Scan Status : Running")
                        && output.contains("Finished with status: Ready"), "Expected Running then Ready");
                check(output.contains("Total Findings : 2"), "Expected unfiltered findings in the standard scan summary");
                check(fixture.reportRequested && html.size() == 1 && HTML.equals(Files.readString(html.get(0))),
                        "Expected the fixture HTML report to be downloaded intact");
            } else {
                check(!fixture.reportRequested && html.isEmpty(), "A failed scan must not download a report");
            }
            List<Path> logs = filesEndingWith(reports, ".zip");
            check(logs.size() == 1 && Arrays.equals(fixture.scanLog, Files.readAllBytes(logs.get(0))),
                    "Expected the fixture scan log ZIP to be downloaded intact");
            System.out.println(ready ? "PASS environment login, Running to Ready, HTML report and scan log"
                    : "PASS explicit login password precedence, Failed exit and scan log");
        } finally {
            server.stop(0);
        }
    }

    private static final class Fixture {
        private final boolean ready;
        private final byte[] scanLog;
        private volatile String problem;
        private volatile boolean submitted;
        private volatile int polls;
        private volatile int reportPolls;
        private volatile boolean reportRequested;

        private Fixture(boolean ready) throws IOException {
            this.ready = ready;
            var bytes = new ByteArrayOutputStream();
            try (var zip = new ZipOutputStream(bytes)) {
                zip.putNextEntry(new ZipEntry("fixture.log"));
                zip.write("canned DAST scan log\n".getBytes(StandardCharsets.UTF_8));
            }
            scanLog = bytes.toByteArray();
        }

        private void handle(HttpExchange request) throws IOException {
            String route = request.getRequestMethod() + " " + request.getRequestURI().getPath();
            try {
                if (route.equals("HEAD /")) {
                    request.sendResponseHeaders(200, -1);
                } else if (route.equals("POST " + API + "/Account/ApiKeyLogin")) {
                    String body = body(request);
                    field(body, "KeyId", API_KEY);
                    field(body, "KeySecret", API_SECRET);
                    json(request, "{\"Token\":\"" + TOKEN + "\"}");
                } else {
                    check(("Bearer " + TOKEN).equals(request.getRequestHeaders().getFirst("Authorization")),
                            "Missing fixture authorization for " + route);
                    authenticated(request, route);
                }
            } catch (AssertionError error) {
                problem = error.getMessage();
                reply(request, 400, "application/json", "{\"Message\":\"Fixture rejected request\"}"
                        .getBytes(StandardCharsets.UTF_8));
            } finally {
                request.close();
            }
        }

        private void authenticated(HttpExchange request, String route) throws IOException {
            switch (route) {
                case "GET " + API + "/Account/IsAuthenticated":
                    json(request, "{}");
                    break;
                case "POST " + API + "/Scans/IsValidUrl":
                    field(body(request), "Url", TARGET);
                    json(request, "{\"IsValid\":true}");
                    break;
                case "GET " + API + "/Apps":
                    json(request, "{\"Items\":[{\"Id\":\"" + APP_ID + "\",\"Name\":\"Fixture\"}]}");
                    break;
                case "POST " + API + "/Scans/Dast":
                    String body = body(request);
                    field(body, "AppId", APP_ID);
                    field(body, "LoginType", "Automatic");
                    field(body, "StartingUrl", TARGET);
                    var login = Pattern.compile("\"Login\"\\s*:\\s*\\{([^{}]*)}").matcher(body);
                    check(login.find(), "Expected the scan request to contain a login object");
                    field(login.group(1), "UserName", LOGIN_USER);
                    field(login.group(1), "Password", ready ? ENV_PASSWORD : FLAG_PASSWORD);
                    submitted = true;
                    json(request, "{\"Id\":\"" + SCAN_ID + "\"}");
                    break;
                case "GET " + API + "/Scans":
                    check(submitted && ("$filter=Id eq " + SCAN_ID).equals(request.getRequestURI().getQuery()),
                            "Expected a status poll for the submitted scan");
                    polls++;
                    String status = ready ? (polls == 1 ? "Running" : "Ready") : "Failed";
                    json(request, "{\"Items\":[{\"Name\":\"DAST fixture\",\"AppName\":\"Fixture\",\"CreatedAt\":\"2026-01-01T00:00:00Z\","
                            + "\"CreatedBy\":{\"UserName\":\"fixture\",\"FirstName\":\"QA\",\"LastName\":\"Fixture\","
                            + "\"Email\":\"fixture@example.invalid\"},\"TestOptimizationLevel\":\"Fast\","
                            + "\"LatestExecution\":{\"Status\":\"" + status + "\",\"NIssuesFound\":2,"
                            + "\"NCriticalIssues\":0,\"NHighIssues\":0,\"NMediumIssues\":2,\"NLowIssues\":0,"
                            + "\"NInfoIssues\":0}}]}");
                    break;
                case "POST " + API + "/Reports/Security/Scan/" + SCAN_ID:
                    reportRequested = true;
                    check(ready && polls > 1, "The CLI requested a report before the scan was Ready");
                    String reportBody = body(request);
                    field(reportBody, "ReportFileType", "html");
                    field(reportBody, "ApplyPolicies", "All");
                    json(request, "{\"Id\":\"" + REPORT_ID + "\",\"Status\":\"Pending\"}");
                    break;
                case "GET " + API + "/Reports":
                    check(reportRequested && ("$top=100&$filter=Id eq " + REPORT_ID + "&$count=false")
                                    .equals(request.getRequestURI().getQuery()),
                            "Expected a status poll for the created report job");
                    String reportStatus = ++reportPolls == 1 ? "Running" : "Ready";
                    json(request, "{\"Items\":[{\"Id\":\"" + REPORT_ID + "\",\"Status\":\"" + reportStatus + "\"}]}");
                    break;
                case "GET " + API + "/Reports/" + REPORT_ID + "/Download":
                    check(reportPolls > 1, "The CLI downloaded a report before its report job was Ready");
                    reply(request, 200, "text/html", HTML.getBytes(StandardCharsets.UTF_8));
                    break;
                case "GET " + API + "/Scans/ScanLogs/" + SCAN_ID:
                    reply(request, 200, "application/zip", scanLog);
                    break;
                default:
                    throw new AssertionError("Unexpected fixture route: " + route);
            }
        }
    }

    private static SSLContext createTlsContext(Path run) throws Exception {
        Path storeFile = run.resolve("loopback.p12");
        String password = "dast-loopback-fixture";
        Path log = run.resolve("keytool.log");
        try {
            Process process = new ProcessBuilder(jdkTool("keytool"), "-genkeypair", "-alias", "dast-fixture",
                    "-keyalg", "RSA", "-validity", "1", "-dname", "CN=localhost", "-ext", "SAN=ip:127.0.0.1",
                    "-storetype", "PKCS12", "-keystore", storeFile.toString(), "-storepass", password, "-noprompt")
                    .redirectErrorStream(true).redirectOutput(log.toFile()).start();
            check(await(process, 30, log) == 0, "Loopback certificate generation failed (see " + log + ")");
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (InputStream input = Files.newInputStream(storeFile)) {
                store.load(input, password.toCharArray());
            }
            KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keys.init(store, password.toCharArray());
            SSLContext tls = SSLContext.getInstance("TLS");
            tls.init(keys.getKeyManagers(), null, null);
            return tls;
        } finally {
            Files.deleteIfExists(storeFile);
        }
    }

    private static List<Path> filesEndingWith(Path directory, String suffix) throws IOException {
        if (!Files.isDirectory(directory)) {
            return List.of();
        }
        try (Stream<Path> files = Files.list(directory)) {
            return files.filter(path -> path.getFileName().toString().endsWith(suffix)).collect(Collectors.toList());
        }
    }

    private static String jdkTool(String tool) {
        String suffix = System.getProperty("os.name").startsWith("Windows") ? ".exe" : "";
        return Path.of(System.getProperty("java.home"), "bin", tool + suffix).toString();
    }

    private static int await(Process process, long seconds, Path log) throws InterruptedException {
        try {
            check(process.waitFor(seconds, TimeUnit.SECONDS), "Process timed out (see " + log + ")");
            return process.exitValue();
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
                process.waitFor();
            }
        }
    }

    private static String body(HttpExchange request) throws IOException {
        return new String(request.getRequestBody().readAllBytes(), StandardCharsets.UTF_8).replace("\\/", "/");
    }

    private static void field(String json, String name, String value) {
        String expression = Pattern.quote("\"" + name + "\"") + "\\s*:\\s*" + Pattern.quote("\"" + value + "\"");
        check(Pattern.compile(expression).matcher(json).find(), "Unexpected fixture field: " + name);
    }

    private static void json(HttpExchange request, String body) throws IOException {
        reply(request, 200, "application/json", body.getBytes(StandardCharsets.UTF_8));
    }

    private static void reply(HttpExchange request, int code, String type, byte[] body) throws IOException {
        request.getResponseHeaders().set("Content-Type", type);
        request.sendResponseHeaders(code, body.length);
        request.getResponseBody().write(body);
    }

    private static void check(boolean condition, String error) {
        if (!condition) {
            throw new AssertionError(error);
        }
    }
}
