package com.mcpscanner.checks.catalog.ssrffilterbypass;

interface LoopbackSpelling {

    String label();

    String loopbackHost();

    String controlHost(CollaboratorTarget collaborator);
}
