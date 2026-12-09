package com.mcpscanner.checks.catalog.commandinjection;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class CommandInjectionDescriptor {

    private static final String ID = "command-injection";

    private static final List<String> REFERENCES = List.of(
            "https://portswigger.net/web-security/os-command-injection",
            "https://modelcontextprotocol.io/specification/2025-06-18/server/tools#security-considerations",
            "https://cwe.mitre.org/data/definitions/78.html",
            "https://cwe.mitre.org/data/definitions/94.html");

    private static final List<Cwe> CWES = List.of(
            new Cwe(78, "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"),
            new Cwe(94, "Improper Control of Generation of Code ('Code Injection')"));

    private static final String BACKGROUND = "MCP servers often wrap command-line tools and interpreters. When a "
            + "server splices a request value into a shell command line or passes it to an evaluator, any client "
            + "that can send that request runs commands or code as the server's own user.";

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            ID,
            "MCP command injection",
            "Finds MCP fields that reach a shell command or code interpreter, letting anyone who can send "
                    + "the request run commands as the server. It looks for evaluated results and disclosed program "
                    + "output in replies. Blind detection needs Burp Collaborator.",
            "Tests whether MCP fields reach a shell or interpreter, letting an attacker run commands on the server.",
            CheckKind.INSERTION_POINT,
            AuditIssueSeverity.HIGH,
            AuditIssueConfidence.FIRM,
            true,
            REFERENCES,
            BACKGROUND,
            CWES);

    private CommandInjectionDescriptor() {
    }
}
