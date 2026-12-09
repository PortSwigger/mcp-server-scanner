package com.mcpscanner.checks.catalog.sessionlifecycle;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.util.Optional;

record BareSessionUse(HttpRequestResponse refusedWithoutSession, HttpRequestResponse anonymousInitializeRefused,
                      HttpRequestResponse unissuedIdRefused, HttpRequestResponse answeredWithSessionOnly,
                      Optional<SessionOnlyToolCall> toolCall) {

    BareSessionUse withToolCall(Optional<SessionOnlyToolCall> proof) {
        return new BareSessionUse(refusedWithoutSession, anonymousInitializeRefused, unissuedIdRefused,
                answeredWithSessionOnly, proof);
    }
}
