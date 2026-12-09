package com.mcpscanner.proxy;

import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.mcpscanner.http.ConnectionClose;
import com.mcpscanner.mcp.ScannerSentinels;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Collectors;

public class Http1LoopbackRelay {

    private static final String HTTP_2 = "HTTP/2";
    private static final String CRLF = "\r\n";

    private final Http http;
    private final LoopbackSocket socket;

    public Http1LoopbackRelay(Http http, LoopbackSocket socket) {
        this.http = Objects.requireNonNull(http);
        this.socket = Objects.requireNonNull(socket);
    }

    public boolean needsRelay(HttpRequestToBeSent request) {
        return isHttp2(request) || !request.toolSource().isFromTool(ToolType.SCANNER);
    }

    public Optional<HttpResponse> relay(HttpRequest request, HttpService loopback, ToolSource source) {
        return isBurpTool(source) ? overLoopbackSocket(request, loopback) : throughBurp(request, loopback);
    }

    private static boolean isBurpTool(ToolSource source) {
        return !source.isFromTool(ToolType.SCANNER) && !source.isFromTool(ToolType.EXTENSIONS);
    }

    private Optional<HttpResponse> throughBurp(HttpRequest request, HttpService loopback) {
        HttpRequest http1 = HttpRequest.httpRequest(loopback, http1Head(request, List.of())).withBody(request.body());
        return Optional.ofNullable(http.sendRequest(http1, HttpMode.HTTP_1).response());
    }

    private Optional<HttpResponse> overLoopbackSocket(HttpRequest request, HttpService loopback) {
        byte[] body = request.body().getBytes();
        String head = http1Head(request, List.of(
                ScannerSentinels.RAW_REPLY_HEADER + ": " + ScannerSentinels.SENTINEL_VALUE,
                "Content-Length: " + body.length));
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        wire.writeBytes(head.getBytes(StandardCharsets.ISO_8859_1));
        wire.writeBytes(body);
        return socket.exchange(loopback, request.method(), wire.toByteArray());
    }

    private static boolean isHttp2(HttpRequest request) {
        String version = request.httpVersion();
        return version != null && version.startsWith(HTTP_2);
    }

    private static String http1Head(HttpRequest request, List<String> addedLines) {
        return request.method() + " " + request.path() + " HTTP/1.1" + CRLF
                + request.headers().stream()
                        .filter(Http1LoopbackRelay::isCarriedOver)
                        .map(header -> header.name() + ": " + header.value() + CRLF)
                        .collect(Collectors.joining())
                + addedLines.stream().map(line -> line + CRLF).collect(Collectors.joining())
                + ConnectionClose.HEADER + ": " + ConnectionClose.VALUE + CRLF
                + CRLF;
    }

    private static boolean isCarriedOver(HttpHeader header) {
        return !header.name().startsWith(":") && !header.name().equalsIgnoreCase("Content-Length")
                && !header.name().equalsIgnoreCase(ScannerSentinels.RAW_REPLY_HEADER)
                && !ConnectionClose.isConnectionHeader(header.name());
    }
}
