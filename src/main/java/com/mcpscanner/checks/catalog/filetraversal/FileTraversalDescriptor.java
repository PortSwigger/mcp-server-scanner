package com.mcpscanner.checks.catalog.filetraversal;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class FileTraversalDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "file-traversal",
            "MCP file path traversal",
            "Finds MCP fields that read files outside the intended directory through path traversal, "
                    + "exposing configuration, credentials or source code. It reports recognisable file "
                    + "content that a missing file does not return, plus bypassable filters and directory boundary "
                    + "flaws.",
            "Tests whether MCP fields can read files outside the intended directory through path traversal.",
            CheckKind.INSERTION_POINT,
            AuditIssueSeverity.HIGH,
            AuditIssueConfidence.FIRM,
            true,
            List.of(
                    "https://portswigger.net/web-security/file-path-traversal"),
            "MCP tools, resources and prompts often take file paths from the client. When the server does not "
                    + "confine a path to its intended root, a client can read arbitrary files on the server host.",
            List.of(new Cwe(22, "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')")));

    private FileTraversalDescriptor() {
    }
}
