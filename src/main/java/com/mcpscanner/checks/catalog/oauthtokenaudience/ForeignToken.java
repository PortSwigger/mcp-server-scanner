package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.shared.auth.JwtClaims;
import com.mcpscanner.checks.shared.oauth.GrantedToken;

import java.util.List;
import java.util.Optional;

record ForeignToken(String clientId, GrantedToken granted, Provenance provenance, Optional<List<String>> audiences,
                    List<HttpRequestResponse> audienceEvidence) {

    static ForeignToken readFromJwt(String clientId, GrantedToken granted, Provenance provenance) {
        return new ForeignToken(clientId, granted, provenance,
                JwtClaims.of(granted.accessToken()).map(JwtClaims::audiences), List.of());
    }

    ForeignToken describedBy(IntrospectedAudience introspected) {
        return new ForeignToken(clientId, granted, provenance, Optional.of(introspected.audiences()),
                List.of(introspected.exchange()));
    }

    String value() {
        return granted.accessToken();
    }

    Optional<String> altered() {
        String token = value();
        int signatureStart = token.lastIndexOf('.') + 1;
        if (signatureStart == token.length()) {
            return Optional.empty();
        }
        int middleOfSignature = (signatureStart + token.length()) / 2;
        char replacement = token.charAt(middleOfSignature) == 'A' ? 'B' : 'A';
        return Optional.of(token.substring(0, middleOfSignature) + replacement
                + token.substring(middleOfSignature + 1));
    }

    @Override
    public String toString() {
        return "ForeignToken[redacted, clientId=" + clientId + ", audiences=" + audiences + "]";
    }
}
