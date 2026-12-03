package com.mcpscanner.checks.catalog.sqlinjection;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class SqlInjectionDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "sql-injection",
            "MCP SQL injection",
            "Finds MCP fields and URI segments that are spliced into SQL statements, letting an attacker "
                    + "read or change the database. It compares equivalent and broken SQL syntax against a stable "
                    + "baseline. Fields that run whole SQL statements by design are not reported.",
            "Tests whether MCP fields are spliced into SQL statements.",
            CheckKind.INSERTION_POINT,
            AuditIssueSeverity.HIGH,
            AuditIssueConfidence.FIRM,
            true,
            List.of(
                    "https://portswigger.net/web-security/sql-injection",
                    "https://cwe.mitre.org/data/definitions/89.html",
                    "https://modelcontextprotocol.io/specification/2025-06-18/server/tools#security-considerations"),
            "Database MCP servers often build SQL from tool arguments and resource URIs, typically table, column "
                    + "or database names that cannot be bound as parameters. When a server splices such a value "
                    + "into a statement, any client that can send the request, including an agent steered by "
                    + "untrusted content, can change the statement: read other tables, bypass a read-only mode or "
                    + "modify data.",
            List.of(new Cwe(89, "Improper Neutralization of Special Elements used in an SQL Command "
                    + "('SQL Injection')")));

    private SqlInjectionDescriptor() {
    }
}
