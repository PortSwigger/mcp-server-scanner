package com.mcpscanner.checks.catalog.oauthauthorizationconsent;

import com.mcpscanner.checks.shared.oauth.CodeGrantClient;

record RegisteredProbe(CodeGrantClient client, String name) {
}
