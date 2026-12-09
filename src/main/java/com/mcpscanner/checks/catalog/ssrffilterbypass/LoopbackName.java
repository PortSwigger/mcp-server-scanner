package com.mcpscanner.checks.catalog.ssrffilterbypass;

enum LoopbackName implements LoopbackSpelling {

    LOCALHOST("localhost"),
    ROOTED_LOCALHOST("localhost."),
    IP6_LOCALHOST("ip6-localhost"),
    IP6_LOOPBACK("ip6-loopback");

    private final String host;

    LoopbackName(String host) {
        this.host = host;
    }

    @Override
    public String label() {
        return "loopback host name " + host;
    }

    @Override
    public String loopbackHost() {
        return host;
    }

    @Override
    public String controlHost(CollaboratorTarget collaborator) {
        return collaborator.payload().toString();
    }
}
