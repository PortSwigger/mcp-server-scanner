package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class UnadvertisedCapabilityDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "unadvertised-capability",
            "MCP unadvertised capabilities",
            "Finds capability-gated MCP methods the server answers although its initialize reply does not declare "
                    + "the capability: completion, logging, resource subscriptions, and the tool, prompt and "
                    + "resource listings. It probes only undeclared capabilities, in a probe session of its own, "
                    + "completes and subscribes only to a prompt or resource selected in the scan, asks for the "
                    + "most verbose log level and never calls a tool, reads a resource or gets a prompt.",
            "Tests whether the server answers capability-gated MCP methods it does not advertise.",
            CheckKind.HOST,
            AuditIssueSeverity.INFORMATION,
            AuditIssueConfidence.FIRM,
            true,
            List.of("https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle#capability-negotiation",
                    "https://modelcontextprotocol.io/specification/2025-11-25/server/utilities/completion",
                    "https://modelcontextprotocol.io/specification/2025-11-25/server/utilities/logging",
                    "https://modelcontextprotocol.io/specification/2025-11-25/server/resources#subscriptions"),
            "MCP servers declare what they support in the capabilities object of their initialize reply, and the "
                    + "specification requires a server that supports a feature to declare it. Clients, gateways "
                    + "and security tools that respect the declaration never send the methods of an undeclared "
                    + "capability, so a server that still implements them carries request handlers that those "
                    + "tools neither review nor test, and that capability-based filtering in front of the server "
                    + "may not expect.",
            List.of(new Cwe(912, "Hidden Functionality")));

    private UnadvertisedCapabilityDescriptor() {
    }
}
