package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.util.List;

record ReplayBaseline(HttpRequestResponse held, HttpRequestResponse anonymous, HttpRequestResponse malformed) {

    List<HttpRequestResponse> refusalControls() {
        return List.of(anonymous, malformed);
    }
}
