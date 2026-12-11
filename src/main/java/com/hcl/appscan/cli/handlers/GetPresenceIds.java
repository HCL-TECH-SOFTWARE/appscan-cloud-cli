/*
 *
 * Copyright 2023,2024 HCL America, Inc.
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
import com.hcl.appscan.sdk.presence.CloudPresenceProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.Callable;

import static picocli.CommandLine.*;

@Command(name = "getpresenceids" , sortOptions = false, mixinStandardHelpOptions = true , subcommands = {HelpCommand.class} ,
        versionProvider = AppscanCLIApp.VersionProvider.class,
        description = "List Presence IDs from AppScan on Cloud or AppScan 360°."
)
public class GetPresenceIds implements Callable<Integer> {

    private static final Logger logger = LoggerFactory.getLogger(GetPresenceIds.class);
    @Spec
    Model.CommandSpec spec;

    ResourceBundle messageBundle = ResourceBundle.getBundle("messages");
    @ArgGroup(exclusive = false)
    private ApiCredentialOptions apiCredentials;

    @Option(names = {"--serviceUrl"}, description = "Trusted HTTPS deployment URL, required for AppScan 360° keys.", order = 3)
    private String serviceUrl;

    @Override
    public Integer call() {
        Credentials credentials = ApiCredentialOptions.resolve(apiCredentials, spec);
        CloudAuthenticationHandler authHandler = createAuthenticationHandler(credentials.getKey());
        try {
            Map<String, String> presenceMap = getPresenceMap(authHandler, credentials);
            System.out.println("Presence ID \t\t\t\t\t\t\tPresence Name");
            System.out.println("---------------------------------------------------------------------------------");
            for (Map.Entry<String, String> entry : presenceMap.entrySet()) {
                System.out.printf("%-15s\t-\t%s%n", entry.getKey(), entry.getValue());
            }
            return 0;
        } catch (Exception e) {
            logger.error(e.getMessage());
            return 2;
        }
    }

    private CloudAuthenticationHandler createAuthenticationHandler(String key) {
        if (!key.startsWith("local_")) {
            if (serviceUrl != null) {
                throw new ParameterException(spec.commandLine(),
                        messageBundle.getString("error.serviceurl.with.cloudkey"));
            }
            return new CloudAuthenticationHandler();
        }
        if (serviceUrl == null || serviceUrl.isBlank()) {
            throw new ParameterException(spec.commandLine(),
                    messageBundle.getString("error.serviceurl.required.withlocalkey"));
        }

        String invalidUrlMessage = messageBundle.getString("error.invalid.https.serviceurl");
        URI endpoint;
        try {
            endpoint = new URI(serviceUrl);
        } catch (URISyntaxException e) {
            throw new ParameterException(spec.commandLine(), invalidUrlMessage);
        }
        if (!"https".equalsIgnoreCase(endpoint.getScheme()) || endpoint.getHost() == null
                || endpoint.getRawUserInfo() != null || endpoint.getRawQuery() != null
                || endpoint.getRawFragment() != null) {
            throw new ParameterException(spec.commandLine(), invalidUrlMessage);
        }
        return new CloudAuthenticationHandler(endpoint.toASCIIString().replaceFirst("/+$", ""), false);
    }

    Map<String, String> getPresenceMap(CloudAuthenticationHandler authHandler, Credentials credentials) throws Exception {
        try {
            authHandler.updateCredentials(credentials.getKey(), credentials.getSecret());
        } catch (Exception e) {
            throw new IllegalStateException(messageBundle.getString("error.invalid.credentials"), e);
        }
        return new CloudPresenceProvider(authHandler).getPresences();
    }

}
