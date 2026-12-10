package com.mcpscanner.http;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

public interface OutsideBurpSends {

    void sentOutsideBurp(HttpRequestResponse exchange);

    default void streamRefused() {
    }

    default void resentAfterRefusal(HttpRequest probe) {
    }

    default void withheldAfterRefusal(HttpRequest probe) {
    }

    static void reportRefusal(Http http) {
        if (http instanceof OutsideBurpSends observer) {
            observer.streamRefused();
        }
    }

    static void reportResent(Http http, HttpRequest probe) {
        if (http instanceof OutsideBurpSends observer) {
            observer.resentAfterRefusal(probe);
        }
    }

    static void reportWithheld(Http http, HttpRequest probe) {
        if (http instanceof OutsideBurpSends observer) {
            observer.withheldAfterRefusal(probe);
        }
    }

    static void report(Http http, HttpRequestResponse exchange) {
        if (http instanceof OutsideBurpSends observer) {
            observer.sentOutsideBurp(exchange);
        }
    }
}
