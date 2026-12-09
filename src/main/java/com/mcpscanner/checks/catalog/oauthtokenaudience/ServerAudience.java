package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.shared.oauth.HttpUris;

import java.net.URI;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class ServerAudience {

    private final Set<String> names;

    ServerAudience(URI resource, URI mcpEndpoint) {
        this.names = Stream.of(resource.toString(), mcpEndpoint.toString(), HttpUris.origin(mcpEndpoint))
                .map(AudienceName::canonical).collect(Collectors.toSet());
    }

    boolean namedBy(List<String> audiences) {
        return audiences.stream().map(AudienceName::canonical).anyMatch(names::contains);
    }

    static boolean names(List<String> audiences, URI resource) {
        return audiences.stream().anyMatch(audience -> same(audience, resource));
    }

    static boolean namesOnly(List<String> audiences, URI resource) {
        return !audiences.isEmpty() && audiences.stream().allMatch(audience -> same(audience, resource));
    }

    private static boolean same(String audience, URI resource) {
        return AudienceName.canonical(audience).equals(AudienceName.canonical(resource.toString()));
    }
}
