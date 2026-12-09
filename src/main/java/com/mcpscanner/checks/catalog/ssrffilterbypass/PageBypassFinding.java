package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.http.message.HttpRequestResponse;

record PageBypassFinding(HttpRequestResponse base, FetchField field, Refusal refusal, Lead lead,
                         HttpRequestResponse page) {
}
