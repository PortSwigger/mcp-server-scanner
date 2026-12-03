package com.mcpscanner.auth.oauth.discovery;

import com.fasterxml.jackson.databind.JsonNode;

import java.net.URI;
import java.util.Optional;

final class ProtectedResourceBinding {

    private static final String PRM_PATH = OAuthWellKnownPaths.PRM_WELL_KNOWN_PATH;

    private ProtectedResourceBinding() {}

    static boolean accepts(JsonNode metadata, URI prmUrl, URI mcpEndpoint) {
        return MetadataParsers.matchesProtectedResource(metadata, mcpEndpoint)
                || resourceNamedBy(prmUrl)
                        .filter(resource -> MetadataParsers.matchesProtectedResource(metadata, resource))
                        .filter(resource -> sameOrigin(resource, mcpEndpoint))
                        .isPresent();
    }

    private static Optional<URI> resourceNamedBy(URI prmUrl) {
        String path = prmUrl.getRawPath();
        if (prmUrl.getHost() == null || path == null || !isPrmPath(path)) {
            return Optional.empty();
        }
        String query = prmUrl.getRawQuery() != null ? "?" + prmUrl.getRawQuery() : "";
        try {
            return Optional.of(URI.create(prmUrl.getScheme() + "://" + prmUrl.getRawAuthority()
                    + path.substring(PRM_PATH.length()) + query));
        } catch (IllegalArgumentException invalidResource) {
            return Optional.empty();
        }
    }

    private static boolean isPrmPath(String path) {
        return path.equals(PRM_PATH) || path.startsWith(PRM_PATH + "/");
    }

    private static boolean sameOrigin(URI resource, URI mcpEndpoint) {
        return mcpEndpoint != null
                && resource.getScheme().equalsIgnoreCase(mcpEndpoint.getScheme())
                && resource.getHost().equalsIgnoreCase(mcpEndpoint.getHost())
                && resource.getPort() == mcpEndpoint.getPort();
    }
}
