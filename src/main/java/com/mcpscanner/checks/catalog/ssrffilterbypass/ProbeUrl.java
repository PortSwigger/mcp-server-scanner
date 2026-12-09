package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.collaborator.CollaboratorPayload;

record ProbeUrl(String host, int port, String url) {

    static final int CLOSED_PORT = 1;

    private static final int HTTP_PORT = 80;

    static ProbeUrl loopback(String host, int port) {
        return loopback("http", host, port);
    }

    static ProbeUrl loopback(String scheme, String host, int port) {
        return new ProbeUrl(host, port, scheme + "://" + host + ":" + port + "/");
    }

    ProbeUrl onPort(int otherPort) {
        return loopback(url.substring(0, url.indexOf("://")), host, otherPort);
    }

    static ProbeUrl control(String host, CollaboratorPayload payload) {
        return control("http", host, payload);
    }

    static ProbeUrl control(String scheme, String host, CollaboratorPayload payload) {
        int port = scheme.equals("https") ? 443 : HTTP_PORT;
        return new ProbeUrl(host, port, scheme + "://" + host + "/" + payload);
    }
}
