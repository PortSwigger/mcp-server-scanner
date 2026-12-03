package com.mcpscanner.automation;

import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.sitemap.SiteMap;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SiteMapIssuesTest {

    private final SiteMap siteMap = mock(SiteMap.class);

    @Test
    void listsTheNameAndBaseUrlOfEveryIssueInTheSiteMap() {
        AuditIssue email = issue("Email addresses disclosed", "http://127.0.0.1:1/reply");
        AuditIssue other = issue("Cacheable HTTPS response", "https://example.org/");
        when(siteMap.issues()).thenReturn(List.of(email, other));

        assertThat(new SiteMapIssues(siteMap).listed()).containsExactly(
                new SiteMapIssue("Email addresses disclosed", "http://127.0.0.1:1/reply"),
                new SiteMapIssue("Cacheable HTTPS response", "https://example.org/"));
    }

    private static AuditIssue issue(String name, String baseUrl) {
        AuditIssue issue = mock(AuditIssue.class);
        when(issue.name()).thenReturn(name);
        when(issue.baseUrl()).thenReturn(baseUrl);
        return issue;
    }
}
