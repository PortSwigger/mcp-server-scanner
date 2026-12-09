package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.collaborator.CollaboratorPayload;

record CollaboratorTarget(Ipv4Literal address, CollaboratorPayload payload) {
}
