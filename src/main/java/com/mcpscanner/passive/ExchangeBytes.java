package com.mcpscanner.passive;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.HttpRequestResponse;

import java.util.Optional;

final class ExchangeBytes {

    private ExchangeBytes() {
    }

    static long of(HttpRequestResponse exchange) {
        return lengthOf(exchange.request()) + lengthOf(exchange.response());
    }

    private static long lengthOf(HttpMessage message) {
        return Optional.ofNullable(message).map(HttpMessage::toByteArray).map(ByteArray::length).orElse(0);
    }
}
