package com.mcpscanner.automation;

import burp.api.montoya.sitemap.SiteMap;

import java.util.List;

public final class SiteMapIssues {

    private final SiteMap siteMap;

    public SiteMapIssues(SiteMap siteMap) {
        this.siteMap = siteMap;
    }

    public List<SiteMapIssue> listed() {
        return siteMap.issues().stream().map(issue -> new SiteMapIssue(issue.name(), issue.baseUrl())).toList();
    }
}
