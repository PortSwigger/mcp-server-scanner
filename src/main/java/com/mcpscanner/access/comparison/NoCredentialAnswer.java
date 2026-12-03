package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.responses.HttpResponse;
import com.fasterxml.jackson.databind.node.MissingNode;
import com.mcpscanner.checks.api.crossidentity.OperationReply;
import com.mcpscanner.checks.shared.jsonrpc.JsonRpcMessages;
import com.mcpscanner.checks.shared.jsonrpc.ReplyBody;
import com.mcpscanner.identity.AuthorisationRefusal;

enum NoCredentialAnswer {

    OWNERS_RESULT(""),
    REFUSED("was refused"),
    DIFFERENT_RESULT("returned a different result"),
    UNUSABLE("");

    private final String description;

    NoCredentialAnswer(String description) {
        this.description = description;
    }

    static NoCredentialAnswer of(OperationReply ownerReply, OperationReply reply) {
        if (ownerReply.sameResult(reply)) {
            return OWNERS_RESULT;
        }
        if (reply.success()) {
            return DIFFERENT_RESULT;
        }
        return refused(reply) ? REFUSED : UNUSABLE;
    }

    boolean usable() {
        return this != UNUSABLE;
    }

    boolean distinctFromOwner() {
        return this == REFUSED || this == DIFFERENT_RESULT;
    }

    boolean needsConfirmation() {
        return this == DIFFERENT_RESULT;
    }

    String description() {
        return description;
    }

    private static boolean refused(OperationReply reply) {
        return reply.answered() && refused(reply.exchange().response());
    }

    private static boolean refused(HttpResponse response) {
        int status = response.statusCode();
        return AuthorisationRefusal.refuses(status, MissingNode.getInstance())
                || JsonRpcMessages.in(ReplyBody.text(response)).stream()
                        .anyMatch(message -> AuthorisationRefusal.refuses(status, message));
    }
}
