package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.checks.shared.jsonrpc.JsonRpcMessages;
import com.mcpscanner.checks.shared.jsonrpc.ReplyBody;
import com.mcpscanner.mcp.BoundedBodyReader;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

final class TargetPage {

    private static final Pattern TITLE = Pattern.compile("(?i)<title[^<>]*+>([^<]*+)</title>");
    private static final int SHORTEST = 4;
    private static final int LONGEST = 200;

    private final Optional<String> title;
    private final Optional<String> body;
    private final Optional<HttpRequestResponse> exchange;

    private TargetPage(Optional<String> title, Optional<String> body, Optional<HttpRequestResponse> exchange) {
        this.title = title;
        this.body = body;
        this.exchange = exchange;
    }

    static TargetPage fetch(Http http, HttpRequest base) {
        try {
            HttpRequestResponse page = http.sendRequest(base.withMethod("GET").withPath("/").withBody("")
                    .withRemovedHeader("Content-Type").withUpdatedHeader("Accept", "*/*"));
            Optional<String> body = bodyOf(page);
            return new TargetPage(body.flatMap(text -> titlesIn(text).findFirst()), body.filter(text ->
                    text.length() >= 40), Optional.ofNullable(page));
        } catch (RuntimeException unreachable) {
            return new TargetPage(Optional.empty(), Optional.empty(), Optional.empty());
        }
    }

    boolean shownIn(SentUrl sent) {
        return sent.answered() && title.filter(shown -> texts(ReplyBody.text(sent.exchange().response()))
                .anyMatch(text -> titlesIn(text).anyMatch(shown::equals)))
                .isPresent();
    }

    boolean returnedBodyIn(SentUrl sent) {
        return sent.answered() && body.filter(shown -> texts(ReplyBody.text(
                sent.exchange().response())).anyMatch(text -> text.contains(shown))).isPresent();
    }

    Optional<HttpRequestResponse> exchange() {
        return exchange;
    }

    private static Optional<String> bodyOf(HttpRequestResponse page) {
        if (page == null || page.response() == null || page.response().statusCode() >= 400) {
            return Optional.empty();
        }
        try {
            return Optional.of(BoundedBodyReader.readUtf8(new ByteArrayInputStream(
                    page.response().body().getBytes())));
        } catch (IOException oversized) {
            return Optional.empty();
        }
    }

    private static Stream<String> titlesIn(String text) {
        return TITLE.matcher(text).results().map(title -> title.group(1).strip())
                .filter(title -> title.length() >= SHORTEST && title.length() <= LONGEST);
    }

    private static Stream<String> texts(String body) {
        return Stream.concat(Stream.of(body), JsonRpcMessages.in(body).stream().flatMap(TargetPage::stringsIn));
    }

    private static Stream<String> stringsIn(JsonNode node) {
        if (node.isTextual()) {
            return Stream.of(node.asText());
        }
        return StreamSupport.stream(node.spliterator(), false).flatMap(TargetPage::stringsIn);
    }
}
