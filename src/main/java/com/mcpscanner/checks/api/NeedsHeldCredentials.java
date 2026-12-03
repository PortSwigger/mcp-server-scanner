package com.mcpscanner.checks.api;

import burp.api.montoya.http.HttpService;

public interface NeedsHeldCredentials {

    boolean holdsCredentialsFor(HttpService target);
}
