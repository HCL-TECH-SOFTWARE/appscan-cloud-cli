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

import com.hcl.appscan.cli.auth.Credentials;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;

import java.util.ResourceBundle;

final class ApiCredentialOptions {
    @Option(names = "--key", required = true, order = 1,
            description = "AppScan API key. Supply with --secret, or set APPSCAN_API_KEY and APPSCAN_API_SECRET.")
    private String key;

    @Option(names = "--secret", required = true, order = 2,
            description = "AppScan API secret. Supply with --key, or set APPSCAN_API_KEY and APPSCAN_API_SECRET.")
    private String secret;

    static Credentials resolve(ApiCredentialOptions options, CommandSpec spec) {
        String key = options == null ? System.getenv("APPSCAN_API_KEY") : options.key;
        String secret = options == null ? System.getenv("APPSCAN_API_SECRET") : options.secret;
        if (key == null || key.isBlank() || secret == null || secret.isBlank()) {
            throw new ParameterException(spec.commandLine(),
                    ResourceBundle.getBundle("messages").getString("error.api.credentials.required"));
        }
        return new Credentials(key, secret);
    }
}
