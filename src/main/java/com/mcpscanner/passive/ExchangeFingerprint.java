package com.mcpscanner.passive;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.HttpRequestResponse;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Optional;

record ExchangeFingerprint(long high, long low) {

    static Optional<ExchangeFingerprint> of(HttpRequestResponse exchange) {
        return textOf(exchange.request()).flatMap(request -> textOf(exchange.response())
                .map(response -> repeatInsensitive(request, response)));
    }

    private static ExchangeFingerprint repeatInsensitive(String request, String response) {
        RepeatInsensitiveText text = RepeatInsensitiveText.forRequest(request);
        return digestOf(text.of(request) + '\0' + text.of(response));
    }

    private static Optional<String> textOf(HttpMessage message) {
        return Optional.ofNullable(message).map(HttpMessage::toByteArray).map(ByteArray::getBytes)
                .map(bytes -> new String(bytes, StandardCharsets.ISO_8859_1));
    }

    private static ExchangeFingerprint digestOf(String text) {
        ByteBuffer digest = ByteBuffer.wrap(sha256().digest(text.getBytes(StandardCharsets.ISO_8859_1)));
        return new ExchangeFingerprint(digest.getLong(), digest.getLong());
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }
}
