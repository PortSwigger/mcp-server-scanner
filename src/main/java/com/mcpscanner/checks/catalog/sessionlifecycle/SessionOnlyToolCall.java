package com.mcpscanner.checks.catalog.sessionlifecycle;

import burp.api.montoya.http.message.HttpRequestResponse;

record SessionOnlyToolCall(ChosenTool tool, int calls, HttpRequestResponse withCredentials,
                           HttpRequestResponse withSessionOnly, HttpRequestResponse unissuedIdRefused) {
}
