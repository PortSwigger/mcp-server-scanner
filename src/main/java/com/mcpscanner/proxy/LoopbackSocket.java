package com.mcpscanner.proxy;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.mcpscanner.http.evidence.WireRecord;
import com.mcpscanner.http.wire.SocketHttpTransport;
import com.mcpscanner.http.wire.UnsentRequestException;
import com.mcpscanner.http.wire.WireExchange;
import com.mcpscanner.http.wire.WireRequest;
import com.mcpscanner.mcp.BoundedBodyReader;

import java.io.IOException;
import java.time.Duration;
import java.util.Optional;

public class LoopbackSocket {

    private static final byte[] NOTHING_READ = new byte[0];

    private final SocketHttpTransport transport;

    public LoopbackSocket(Duration readTimeout) {
        this.transport = new SocketHttpTransport(readTimeout);
    }

    Optional<HttpResponse> exchange(HttpService loopback, String method, byte[] request) {
        WireRequest wire = new WireRequest(method, loopback.host(), loopback.port(), false, request);
        try (WireExchange exchange = transport.exchange(wire)) {
            BoundedBodyReader.readUtf8(exchange.response().body());
            return Optional.ofNullable(exchange.record().evidence().response());
        } catch (UnsentRequestException notSent) {
            return Optional.empty();
        } catch (IOException noAnswer) {
            return Optional.ofNullable(WireRecord.ofSocket(loopback, request, NOTHING_READ, false).evidence().response());
        }
    }
}
