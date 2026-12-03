package com.mcpscanner.core.protocol;

public final class HandshakeErrorReplyException extends IllegalArgumentException {

    HandshakeErrorReplyException(String stage, Object errorMessage) {
        super(stage + " returned a JSON-RPC error: " + errorMessage);
    }
}
