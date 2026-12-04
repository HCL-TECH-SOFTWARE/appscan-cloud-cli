/*
 *
 * Copyright HCL Technologies Ltd. 2023, 2026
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
 * /
 */

package com.hcl.appscan.cli.handlers;

import com.hcl.appscan.cli.auth.CloudAuthenticationHandler;
import com.hcl.appscan.cli.auth.Credentials;
import com.hcl.appscan.cli.auth.LoginUtility;
import com.hcl.appscan.cli.constants.ScannerConstants;
import com.hcl.appscan.cli.exception.AbortException;
import com.hcl.appscan.cli.results.ReportDownload;
import com.hcl.appscan.cli.results.ScanProgress;
import com.hcl.appscan.cli.results.ScanResults;
import com.hcl.appscan.cli.results.ScanStatusPoller;
import com.hcl.appscan.cli.scanners.DynamicAnalyzer;
import com.hcl.appscan.cli.scanners.Scanner;
import com.hcl.appscan.cli.scanners.ValidationUtil;
import com.hcl.appscan.sdk.CoreConstants;
import com.hcl.appscan.sdk.logging.IProgress;
import com.hcl.appscan.sdk.presence.CloudPresenceProvider;
import com.hcl.appscan.sdk.results.CloudResultsProvider;
import com.hcl.appscan.sdk.results.IResultsProvider;
import com.hcl.appscan.sdk.results.NonCompliantIssuesResultProvider;
import com.hcl.appscan.sdk.scan.IScan;
import com.hcl.appscan.sdk.scan.IScanFactory;
import com.hcl.appscan.sdk.scan.IScanServiceProvider;
import com.hcl.appscan.sdk.scanners.ScanConstants;
import com.hcl.appscan.sdk.scanners.dynamic.DASTScanFactory;
import com.hcl.appscan.sdk.utils.SystemUtil;
import org.apache.wink.json4j.JSONException;
import org.apache.wink.json4j.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.io.File;
import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.*;
import static com.hcl.appscan.cli.constants.CLIConstants.*;
import static com.hcl.appscan.cli.constants.ScannerConstants.*;
import static java.io.File.separator;
import static picocli.CommandLine.*;
import static picocli.CommandLine.Help.*;

enum ScanType { Production, Staging }
enum Optimization { Fast, Faster, Fastest, NoOptimization }
enum ReportFormat { html, pdf, csv, xml }
enum LoginType { None , Automatic , Manual }
@Command(name = "invokedynamicscan", sortOptions = false, mixinStandardHelpOptions = true,
        versionProvider = AppscanCLIApp.VersionProvider.class,
        description = "This command serves the purpose of configuring and triggering the initiation of a Dynamic Security Analysis Scan on AppScan on Cloud or AppScan 360°. This operation is designed to seamlessly retrieve the outcomes of the scan once it has concluded. The yielded results encompass a list of pinpointed vulnerabilities, comprehensive analytical documents, and associated URLs for these reports. Moreover, the Command Line Interface (CLI) can be customized by employing specific command line options to establish criteria for failure instances. Consequently, this enables the CLI to transmit a signal indicating success or failure to the designated pipeline in a well-defined manner." ,
        optionListHeading = "%n@|bold,underline Options|@:%n" , descriptionHeading = "%n@|bold,underline Description|@:%n%n",
        subcommands = {HelpCommand.class})
public class InvokeDynamicScan implements Callable<Integer> {

    private static final Logger logger = LoggerFactory.getLogger(InvokeDynamicScan.class);
    ResourceBundle messageBundle = ResourceBundle.getBundle("messages");
    @Spec
    Model.CommandSpec spec;

    @ArgGroup(exclusive = false)
    private ApiCredentialOptions apiCredentials;
    @Option(names = {"--appId"}, description = "[Required] The HCL AppScan on Cloud or AppScan 360° application that this scan will be associated with", required = true , order = 3)
    private String appId;
    @Option(names = {"--scanName"}, description = "[Required] Specify a name to use for the scan. This value is used to distinguish this scan and its results from others.", required = true , order = 4)
    private String scanName;
    private String target;

    @Option(names = {"--scanType"}, defaultValue = "Production",description = "[Optional] Mention whether your site is a Staging site (under development) or a Production site (live and in use). Valid values : ${COMPLETION-CANDIDATES}", required = false , showDefaultValue = Visibility.ALWAYS , order = 6)
    private ScanType scanType;
    @Option(names = {"--optimization"}, defaultValue = "fast", description = "[Optional] You can reduce scan time by choosing a balance between speed and issue coverage. Valid values : ${COMPLETION-CANDIDATES}", required = false , showDefaultValue = Visibility.ALWAYS , order = 7)
    private Optimization optimization;
    @Option(names = {"--reportFormat"},defaultValue = "html",  description = "[Optional] Specify the format for the scan result report. Valid values : ${COMPLETION-CANDIDATES}.", required = false , showDefaultValue = Visibility.ALWAYS , order = 9)
    private ReportFormat reportFormat;
    private Boolean allowIntervention;
    private String presenceId;
    private Boolean waitForResults;
    private Boolean failBuildNonCompliance;
    private  String scanFile;
    @Option(names = {"--loginType"},defaultValue = "None", description = "[Optional] Which Login method do you want to use? Enter None if login not required. Enter Automatic if you want to provide loginUser and password. Enter Manual if you want to specify Login Sequence File. Valid values : ${COMPLETION-CANDIDATES} ", required = false ,showDefaultValue = Visibility.ALWAYS , order = 15)
    private  LoginType loginType;

    @Option(names = {"--loginUser"}, description = "[Optional] If your app requires login, enter valid user credentials so that Application Security on Cloud can log in to the site.", required = false , order = 16)
    private String loginUser;
    @Option(names = {"--loginPassword"}, description = "Password for automatic login. Defaults to APPSCAN_DAST_LOGIN_PASSWORD.", order = 17)
    private String loginPassword;
    private File loginSequenceFile;

    @Option(names = {"--serviceUrl"}, description = "[Optional] AppScan Service URL", required = false , order = 19)
    private String serviceUrl;

    private boolean acceptssl;

    @Option(names = {"--acceptssl"},defaultValue = "false",  paramLabel = "BOOLEAN" , description = "[Optional] Ignore untrusted certificates when connecting to AppScan 360°. Only intended for testing purposes. Not applicable to AppScan on Cloud.", required = false ,showDefaultValue = Help.Visibility.ALWAYS , order = 20)
    public void setAcceptssl(String value) {
        if (!"true".equalsIgnoreCase(value) && !"false".equalsIgnoreCase(value)) {
            throw new ParameterException(spec.commandLine(),
                    String.format(messageBundle.getString("error.invalid.acceptssl"), value));
        }
        acceptssl = Boolean.parseBoolean(value);
    }

    private void validateConnectionOptions(boolean localKey) {
        if (acceptssl) {
            if (localKey) {
                if (serviceUrl == null || serviceUrl.isBlank()) {
                    throw new ParameterException(spec.commandLine(),
                            messageBundle.getString("error.acceptssl.without.serviceurl"));
                }
            } else {
                logger.warn(messageBundle.getString("error.acceptssl.without.a360"));
            }
        }
    }
    @Option(names = {"--presenceId"}, description = "[Optional] For sites not available on the internet, provide the ID of the AppScan Presence that can be used for the scan. This option is applicable for AppScan on CLoud only.", required = false ,order = 11)
    public void setPresenceId(String value) {
        presenceId = value;
    }

    @Option(names = {"--scanFile"},  description = "[Optional] The path to a scan template file (.scan or .scant).", required = false ,showDefaultValue = Visibility.ALWAYS , order = 14)
    public void setScanFile(String filepath) {
        if(null!=filepath && filepath.isBlank()){
            throw new ParameterException(spec.commandLine(),
                    String.format(messageBundle.getString("error.blank.scanfile")));
        }
        File file = new File(filepath);
        String value = file.getAbsolutePath();
        boolean invalid =  !value.trim().equals(EMPTY) && !value.endsWith(TEMPLATE_EXTENSION) && !value.endsWith(TEMPLATE_EXTENSION2) && !value.startsWith("${");
        if(!file.isFile()){
            throw new ParameterException(spec.commandLine(),
                    String.format(messageBundle.getString("error.invalid.filepath"), value));
        }
        if (invalid) {
            throw new ParameterException(spec.commandLine(),
                    String.format(messageBundle.getString("error.invalid.scanfile"), value));
        }
        scanFile = filepath;
    }
    @Option(names = {"--target"}, description = "[Required] Enter the URL from where you want the scan to start exploring the site.", required = true , order = 5)
    public void setTarget(String url){
        boolean valid = isValidURL(url);
        if(!valid){
            throw new ParameterException(spec.commandLine(),
                    String.format(messageBundle.getString("error.invalid.target"), url));
        }
        target=url;
    }

    public static boolean isValidURL(String urlStr) {
        try {
            URL url = new URL(urlStr);
            return true;
        } catch (MalformedURLException e) {
            return false;
        }
    }
    @Option(names = {"--failBuildNonCompliance"},defaultValue = "false",paramLabel = "BOOLEAN",  description = "[Optional] Fail the job if one or more issues are found which are non compliant with respect to the selected application's policies.", required = false ,showDefaultValue = Visibility.ALWAYS , order = 13)
    public void setFailBuildNonCompliance(String value) {
        boolean invalid = !"true".equalsIgnoreCase(value) && !"false".equalsIgnoreCase(value);

        if (invalid) {
            throw new ParameterException(spec.commandLine(),
                    String.format(messageBundle.getString("error.invalid.failBuildNonCompliance"), value));
        }
        failBuildNonCompliance = Boolean.parseBoolean(value);
    }
    @Option(names = {"--waitForResults"},defaultValue = "true",  paramLabel = "BOOLEAN" , description = "[Optional] Suspend the job until the security analysis results are available.", required = false ,showDefaultValue = Visibility.ALWAYS , order = 12)
    public void setWaitForResults(String value) {

        boolean invalid = !"true".equalsIgnoreCase(value) && !"false".equalsIgnoreCase(value);

        if (invalid) {
            throw new ParameterException(spec.commandLine(),
                    String.format(messageBundle.getString("error.invalid.waitForResults"), value));
        }
        waitForResults = Boolean.parseBoolean(value);
    }
    @Option(names = {"--allowIntervention"},defaultValue = "false",  paramLabel = "BOOLEAN" , description = "[Optional] When set to true, our scan enablement team will step in if the scan fails, or if no issues are found, and try to fix the configuration. This may delay the scan result. This option is valid only for AppScan on Cloud scans.", required = false ,showDefaultValue = Visibility.ALWAYS , order = 10)
    public void setAllowIntervention(String value) {
        boolean invalid = !"true".equalsIgnoreCase(value) && !"false".equalsIgnoreCase(value);

        if (invalid) {
            throw new ParameterException(spec.commandLine(),
                    String.format(messageBundle.getString("error.invalid.allowIntervention"), value));
        }

        allowIntervention = Boolean.parseBoolean(value);
    }
    private boolean emailNotificationProvided;

    @Option(names = {"--emailNotification"}, paramLabel = "BOOLEAN", hidden = true)
    public void setEmailNotification(String value) {
        boolean invalid = !"true".equalsIgnoreCase(value) && !"false".equalsIgnoreCase(value);

        if (invalid) {
            throw new ParameterException(spec.commandLine(),
                    String.format(messageBundle.getString("error.invalid.emailNotification"), value));
        }
        // "emailNotificationProvided" means "the user included this option in the command."
        // We no longer use its true/false value, but we keep this flag so we can show a warning
        // only to people who still use this old option.
        emailNotificationProvided = true;
    }

    @Option(names = {"--loginSequenceFile","--trafficFile"},  description = "[Optional] Provide a path to the login sequence file data. Supported file type: CONFIG: AppScan Activity Recorder file. Deprecation Notice: Option --trafficFile is deprecated; please use Option --loginSequenceFile for future compatibility.", required = false ,showDefaultValue = Visibility.ALWAYS , order = 18)
    public void setLoginSequenceFile(File file) {
        loginSequenceFile = file;
    }

    private void validateScanOptions(boolean localKey) {
        if (localKey) {
            if (presenceId != null) {
                throw new ParameterException(spec.commandLine(),
                        messageBundle.getString("error.invalid.presenceId.withlocalkey"));
            }
            if (Boolean.TRUE.equals(allowIntervention)) {
                throw new ParameterException(spec.commandLine(),
                        messageBundle.getString("error.invalid.allowIntervention.withlocalkey"));
            }
        }
        if (LoginType.Manual.equals(loginType)) {
            if (loginSequenceFile == null) {
                throw new ParameterException(spec.commandLine(), messageBundle.getString("error.trafficfile.required"));
            }
            if (!loginSequenceFile.isFile()) {
                throw new ParameterException(spec.commandLine(),
                        String.format(messageBundle.getString("error.invalid.filepath"), loginSequenceFile.getAbsolutePath()));
            }
            if (!loginSequenceFile.getName().toLowerCase(Locale.ROOT).endsWith(TEMPLATE_EXTENSION3)) {
                throw new ParameterException(spec.commandLine(), messageBundle.getString("error.invalid.traficfile"));
            }
        }
    }

    @Override
    public Integer call() throws Exception {
        return invokeDynamicScan(ApiCredentialOptions.resolve(apiCredentials, spec));
    }
    @Command(name = "failbuildif", description = "[Optional] A list of conditions that will fail the build. These conditions are logically \"OR\"'d together, so if one of the conditions is met, the build will fail.")
    int failbuildif(@Option(names = {"--totalissuesgt", "-ti"}, description = "Fail build if total issues greater than", defaultValue = Integer.MAX_VALUE + "") int totalissuesgt, @Option(names = {"--highissuesgt", "-hi"}, description = "Fail build if high sev issues greater than", defaultValue = Integer.MAX_VALUE + "") int highissuesgt, @Option(names = {"--medissuesgt", "-mi"}, description = "Fail build if medium sev issues greater than", defaultValue = Integer.MAX_VALUE + "") int medissuesgt, @Option(names = {"--lowissuesgt", "-li"}, description = "Fail build if low sev issues greater than", defaultValue = Integer.MAX_VALUE + "") int lowissuesgt, @Option(names = {"--criticalissuesgt", "-ci"}, description = "Fail build if critical sev issues greater than", defaultValue = Integer.MAX_VALUE + "") int criticalissuesgt) {
        Credentials credentials = ApiCredentialOptions.resolve(apiCredentials, spec);

            if(totalissuesgt==Integer.MAX_VALUE && highissuesgt==Integer.MAX_VALUE && medissuesgt==Integer.MAX_VALUE && lowissuesgt==Integer.MAX_VALUE && criticalissuesgt==Integer.MAX_VALUE){
                throw new ParameterException(spec.commandLine(),
                        String.format(messageBundle.getString("error.failbuildif.nothresholdspecified")));
              }
             StringBuilder thresholdErrMsg = new StringBuilder();
             if(totalissuesgt<0){
                 thresholdErrMsg.append(messageBundle.getString("error.invalid.totalissuesgt"));
             }
             if(highissuesgt<0){
                 thresholdErrMsg.append(messageBundle.getString("error.invalid.highissuesgt"));
             }
            if(medissuesgt<0){
                thresholdErrMsg.append(messageBundle.getString("error.invalid.medissuesgt"));
             }
            if(lowissuesgt<0){
                thresholdErrMsg.append(messageBundle.getString("error.invalid.lowissuesgt"));
             }
            if(criticalissuesgt<0){
                thresholdErrMsg.append(messageBundle.getString("error.invalid.criticalissuesgt"));
            }
            if(totalissuesgt<0 || highissuesgt<0 || medissuesgt<0 || lowissuesgt<0 || criticalissuesgt<0 ){
                throw new ParameterException(spec.commandLine(),thresholdErrMsg.toString());
            }
            if(!waitForResults){
                throw new ParameterException(spec.commandLine(),
                        String.format(messageBundle.getString("error.invalid.waitforresults.withfailbuildif")));

            }
            if(failBuildNonCompliance){
                throw new ParameterException(spec.commandLine(),
                        String.format(messageBundle.getString("error.invalid.failbuildif.withfailBuildNonCompliance")));
            }


        try{
            Optional<ScanResults> results = runScanAndGetResults(credentials);
            if (results.isPresent() && (results.get().getTotalFindings() > totalissuesgt || results.get().getCriticalCount() > criticalissuesgt ||
                    results.get().getHighCount() > highissuesgt || results.get().getMediumCount() > medissuesgt || results.get().getLowCount() > lowissuesgt )) {

                logger.error(messageBundle.getString("error.threshold.exceeded"));
                return 10;
            } else {
                logger.info(messageBundle.getString("info.within.threshold"));
                return 0;
            }
        }
        catch (Exception e){
            return 10;
        }
    }
    private int invokeDynamicScan(Credentials credentials) throws Exception {

            if(!waitForResults && failBuildNonCompliance){
                logger.error(messageBundle.getString("error.invalid.waitforresults.withfailBuildNonCompliance"));
                return 2;
            }
            try{
                Optional<ScanResults> results = runScanAndGetResults(credentials);
                if(failBuildNonCompliance && results.isPresent() && results.get().getTotalFindings()>0){
                    logger.error(messageBundle.getString("error.noncomplaint.issues"));
                    return 12;
                }
            }catch (ParameterException pe){
                throw pe;
            }catch (Exception e){
                return 10;
            }

        return 0;
    }
    private Optional<ScanResults> runScanAndGetResults(Credentials credentials) throws Exception {
        boolean localKey = credentials.getKey().startsWith("local_");
        validateConnectionOptions(localKey);
        validateScanOptions(localKey);
        warnIfEmailNotificationProvided();

        CloudAuthenticationHandler authHandler = new CloudAuthenticationHandler();
        if(null!=serviceUrl && localKey){
            if(serviceUrl.endsWith("/")){
                serviceUrl = serviceUrl.substring(0, serviceUrl.length()-1);
            }
            boolean isValidURL = ValidationUtil.checkASoCConnectivity(serviceUrl,acceptssl);
            if(!isValidURL){
                throw new ParameterException(spec.commandLine(),
                        String.format(messageBundle.getString("error.unreachable.serviceurl")));
            }
            authHandler = new CloudAuthenticationHandler(serviceUrl , acceptssl);
        }else{
            authHandler = new CloudAuthenticationHandler();
        }

        try {
            boolean isAuthenticated = authHandler.updateCredentials(credentials.getKey(), credentials.getSecret());

            if(!isAuthenticated) {
                throw new ParameterException(spec.commandLine(),
                        String.format(messageBundle.getString("error.invalid.credentials")));
            }

        } catch (Exception pe){
            throw new ParameterException(spec.commandLine(),
                    String.format(messageBundle.getString("error.invalid.credentials")));
        }

        if(presenceId!=null){
            Map<String, String> presenceMap = getPresenceMap(authHandler);
            if(!presenceMap.containsKey(presenceId)){
                throw new ParameterException(spec.commandLine(),
                        String.format(messageBundle.getString("error.invalid.presenceId")));
            }else{
                Map<String, String> presenceDetails = getPresenceDetails(authHandler,presenceId);
                if("Inactive".equalsIgnoreCase(presenceDetails.get("Status"))){
                    throw new ParameterException(spec.commandLine(),
                            String.format(messageBundle.getString("error.inactive.presenceId")));
                }
            }
        }else{
            boolean isValidURL = ValidationUtil.isValidUrl(target,authHandler);
            if(!isValidURL){
                throw new ParameterException(spec.commandLine(),
                        String.format(messageBundle.getString("error.unreachable.target")));
            }
        }
        Optional<ScanResults> results = Optional.empty();
        IScan scan = null;
        CloudResultsProvider resultsProvider = null;
        try {
            IProgress progress = new ScanProgress();
            scan = getScan(authHandler, progress);
            scan.run();
            if(!waitForResults){
                return results;
            }
            resultsProvider = Boolean.TRUE.equals(failBuildNonCompliance)
                    ? new NonCompliantIssuesResultProvider(scan.getScanId(), scan.getType(), scan.getServiceProvider(), progress)
                    : new CloudResultsProvider(scan.getScanId(), scan.getType(), scan.getServiceProvider(), progress);
            results = getScanResults(scan, progress, authHandler, resultsProvider);
            processScanResults(results, resultsProvider, scan);

        } catch (ParameterException pe) {
            throw pe;
        } catch (Exception e) {
            logger.error(e.getMessage());
            throw e;
        } finally {
            if(null!=scan && null!=resultsProvider)
                getScanLogs(scan, resultsProvider);
        }
        return results;
    }

    private void processScanResults(Optional<ScanResults> results ,IResultsProvider resultsProvider , IScan scan ) throws Exception {
        if (results.isPresent()) {
            logScanResults(scan, results.get());
            logger.info("Downloading Scan Report. Please wait...");
            resultsProvider.setReportFormat(reportFormat.name());
            File report = ReportDownload.await(() -> getReport(resultsProvider, results.get()));
            logger.info("Report downloaded successfully. Download location - {}", report.getAbsolutePath());

        } else {
            logger.error(messageBundle.getString("error.invalid.scanresult"));
            throw new AbortException(com.hcl.appscan.sdk.Messages.getMessage(ScanConstants.SCAN_FAILED, (" Scan Id: " + scan.getScanId() +
                    ", Scan Name: " + scan.getName())));

        }

    }

    private IScan getScan(CloudAuthenticationHandler authHandler, IProgress progress) throws Exception {
        IScanFactory factory = new DASTScanFactory();
        DynamicAnalyzer m_scanner = getDynamicAnalyzer();
        Map<String, String> properties = getScanProperties(m_scanner, authHandler);
        return factory.create(properties, progress, authHandler);

    }
    private Map<String, String> getScanProperties(Scanner scanner, CloudAuthenticationHandler authHandler) throws Exception {

        Map<String, String> properties = scanner.getProperties();
        properties.put(CoreConstants.SCANNER_TYPE, scanner.getType());
        properties.put(CoreConstants.APP_ID, appId);
        if(null==scanName || "".equals(scanName)){
            scanName = "DAST_" + SystemUtil.getTimeStamp() + "_" + getTargetOrigin();
        }else{
            scanName = scanName + "_" + SystemUtil.getTimeStamp();
        }
        properties.put(CoreConstants.SCAN_NAME, scanName);
        properties.put(FULLY_AUTOMATIC, Boolean.toString(!allowIntervention));
        properties.put(CoreConstants.SERVER_URL, authHandler.getServer());
        properties.put(CoreConstants.ACCEPT_INVALID_CERTS, Boolean.toString(authHandler.getacceptInvalidCerts()));
        if(scanFile!=null)
            properties.put(SCAN_FILE, scanFile);
        if(presenceId!=null)
            properties.put(PRESENCE_ID, presenceId);
        properties.put(CLIENT_TYPE, LoginUtility.getClientType());
        return properties;

    }

    private void warnIfEmailNotificationProvided() {
        if (emailNotificationProvided) {
            String message = messageBundle.getString("warning.emailNotification.message");
            System.out.println(Ansi.AUTO.string(String.format("@|yellow %s|@", message)));
        }
    }

    private DynamicAnalyzer getDynamicAnalyzer() throws ParameterException {
        DynamicAnalyzer m_scanner = new DynamicAnalyzer(target);

        if (loginType.equals(LoginType.Automatic)) {
            String password = loginPassword == null ? System.getenv("APPSCAN_DAST_LOGIN_PASSWORD") : loginPassword;
            if (loginUser == null || loginUser.isBlank() || password == null || password.isBlank()) {
                throw new ParameterException(spec.commandLine(), messageBundle.getString("error.loginUser.required"));
            }
            m_scanner.setLoginType(ScannerConstants.AUTOMATIC);
            m_scanner.setLoginUser(loginUser);
            m_scanner.setLoginPassword(password);
        } else if(loginType.equals(LoginType.Manual)){
             m_scanner.setLoginType(RECORDED);
             if(loginSequenceFile !=null){
                 m_scanner.setTrafficFile(loginSequenceFile.getAbsolutePath());
             }
        } else{
            m_scanner.setLoginType(NONE);
        }
        m_scanner.setOptimization(optimization.name());
        m_scanner.setScanType(scanType.name());
        return m_scanner;
    }

    public File getReport(IResultsProvider provider, ScanResults results) throws IOException {
        Path directory = Path.of("").toAbsolutePath().resolve(messageBundle.getString("report.download.location"));
        return ReportDownload.save(directory, getReportName(provider, results), provider);
    }

    private String getReportName(IResultsProvider provider, ScanResults results) {
        String name = (provider.getType() + results.getName());
        String sanitizedName = sanitizeFileName(name);
        return sanitizedName + REPORT_SUFFIX + "." + provider.getResultsFormat().toLowerCase();
    }

    // Using a regular expression to remove all special characters from a report Name except '_' and '-'
    // This is required as some operating systems do not support certain special characters
    public static String sanitizeFileName(String input) {
        String regex = "[^A-Za-z0-9_-]";
        return input.replaceAll(regex, "");
    }

    private Optional<ScanResults> getScanResults(IScan scan, IProgress progress, CloudAuthenticationHandler authHandler, IResultsProvider provider) throws Exception {
        logger.info(messageBundle.getString("info.wait.for.scan"));
        logger.info(messageBundle.getString("info.scan.progress"), scan.getName(), scan.getScanId());
        String scanStatus = ScanStatusPoller.awaitCompletion(scan.getServiceProvider(), scan.getScanId());

        if (CoreConstants.FAILED.equalsIgnoreCase(scanStatus)) {
            logger.error(messageBundle.getString("error.scan.cancelled"), scan.getName());
            throw new AbortException(com.hcl.appscan.sdk.Messages.getMessage(ScanConstants.SCAN_FAILED,
                    " Scan Id: " + scan.getScanId() + ", Scan Name: " + scan.getName()));
        }
        // Load findings only after the execution is Ready. Reading the SDK
        // provider earlier can cache incomplete results for a Stopping scan.
        if (!CoreConstants.READY.equalsIgnoreCase(scanStatus)
                || !CoreConstants.READY.equalsIgnoreCase(provider.getStatus())) {
            throw new AbortException(messageBundle.getString("error.invalid.scanresult"));
        }

        logger.info(messageBundle.getString("info.scan.completed"), scanStatus);
        String serverUrl = authHandler.getServer();
        String scanUrlPrefix = serverUrl.endsWith("/") ? serverUrl : serverUrl + "/";
        String asocAppUrl = scanUrlPrefix + "main/myapps/" + appId + "/scans/" + scan.getScanId();
        ScanResults results = new ScanResults(provider, scan.getName(), scanStatus,
                provider.getFindingsCount(), provider.getCriticalCount(), provider.getHighCount(),
                provider.getMediumCount(), provider.getLowCount(), provider.getInfoCount(), asocAppUrl);
        return Optional.of(results);
    }

    private void logScanResults(IScan scan, ScanResults results) throws Exception {

        IScanServiceProvider scanServiceProvider = scan.getServiceProvider();
        JSONObject scanSummary = scanServiceProvider.getScanDetails(scan.getScanId());
        JSONObject createdBy = scanSummary.getJSONObject("CreatedBy");
        logger.info(messageBundle.getString("scan.summary.format"),appId,
                scanSummary.getString("AppName"),scan.getScanId(),results.getName(),
                scanSummary.getString("CreatedAt"),createdBy.getString("UserName"),
                createdBy.getString("FirstName") + " " + createdBy.getString("LastName"),
                createdBy.getString("Email"),getTargetOrigin(),scanSummary.getString("TestOptimizationLevel"),
                results.getScanServerUrl(),results.getTotalFindings(),results.getCriticalCount(),
                results.getHighCount(),results.getMediumCount(),results.getLowCount(),results.getInfoCount());
    }

    private String getTargetOrigin() {
        try {
            URI uri = new URI(target);
            if (uri.getScheme() != null && uri.getHost() != null) {
                return new URI(uri.getScheme(), null, uri.getHost(), uri.getPort(), null, null, null).toASCIIString();
            }
        } catch (URISyntaxException e) {
            // The scan accepts some URLs that URI cannot safely extract an origin from.
        }
        return "[redacted]";
    }

    public static Map<String, String> getPresenceMap(CloudAuthenticationHandler authHandler) throws Exception {
        return new CloudPresenceProvider(authHandler).getPresences();
    }

    public static Map<String, String> getPresenceDetails(CloudAuthenticationHandler authHandler , String presenceId) throws Exception {
        return new CloudPresenceProvider(authHandler).getDetails(presenceId);
    }

    private void getScanLogs(IScan scan , CloudResultsProvider resultsProvider ) throws JSONException, IOException {
        ExecutorService executor = Executors.newSingleThreadExecutor();
        logger.info("Downloading Scan Logs. Please wait...");
        Callable<String> downloadScanLogTask = () -> {
            String cwd = Path.of("").toAbsolutePath().toString();
            String baseDir = cwd+separator+messageBundle.getString("report.download.location");
            String fileName = "ScanLog" + "_" + SystemUtil.getTimeStamp() + "." + "zip";
            File scanLogFile = new File(baseDir ,fileName);
            resultsProvider.getScanLogFile(scanLogFile,scan.getScanId());
            if(scanLogFile.isFile()){
                String scanLogFilePath = scanLogFile.getAbsolutePath();
                return "ScanLog File downloaded successfully. Download location - " + scanLogFilePath;
            }else{
                return "ScanLog File is not available for this Scan";
            }

        };
        try {
            Future<String> future = executor.submit(downloadScanLogTask);
            String scanLogDownloadStatus = future.get(90, TimeUnit.SECONDS);
            logger.info(scanLogDownloadStatus);
        } catch (TimeoutException e) {
            logger.error("Unable to download the scan log. Operation timed out!");
        } catch (Exception e) {
            logger.error("Caught Exception while downloading the scan log : Error - "+ e.getMessage());
        } finally {
            executor.shutdown();
        }

    }

}
