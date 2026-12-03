package com.mcpscanner.ui;

import java.net.URI;
import java.util.List;
import java.util.Set;

record ScopeRequest(List<String> scopes, URI issuer, URI resource, String clientId) {

    ScopeRequest(Set<String> scopes, URI issuer, URI resource, String clientId) {
        this(scopes.stream().sorted().toList(), issuer, resource, clientId);
    }

    ScopeRequest {
        scopes = List.copyOf(scopes);
    }
}
