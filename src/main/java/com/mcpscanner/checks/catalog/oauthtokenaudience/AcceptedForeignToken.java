package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;

record AcceptedForeignToken(ForeignToken foreign, HttpRequestResponse tampered, HttpRequestResponse accepted)
        implements Judgement {
}
