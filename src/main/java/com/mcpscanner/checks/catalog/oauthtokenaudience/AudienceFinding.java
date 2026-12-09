package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.util.Optional;

record AudienceFinding(HttpRequestResponse base, ReplayBaseline baseline, Optional<String> heldClientId,
                       AcceptedForeignToken accepted, String afterwards) {

    ForeignToken foreign() {
        return accepted.foreign();
    }
}
