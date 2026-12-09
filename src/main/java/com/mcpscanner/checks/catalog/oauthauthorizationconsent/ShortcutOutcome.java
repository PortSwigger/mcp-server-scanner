package com.mcpscanner.checks.catalog.oauthauthorizationconsent;

import com.mcpscanner.checks.shared.oauth.UnattendedAuthorization;

import java.util.Optional;

record ShortcutOutcome(UnattendedAuthorization authorization, Optional<ConsentFinding> finding) {
}
