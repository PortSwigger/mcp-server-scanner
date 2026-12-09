package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.util.List;

record IntrospectedAudience(List<String> audiences, HttpRequestResponse exchange) {

    IntrospectedAudience {
        audiences = List.copyOf(audiences);
    }
}
