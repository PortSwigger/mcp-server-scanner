package com.mcpscanner.proxy;

import fi.iki.elonen.NanoHTTPD;
import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class RelayedReplyTest {

    @Test
    void printsEachRelayedValueOnItsOwnLineInOrder() throws Exception {
        RelayedReply reply = reply();
        reply.addHeaderLines("Set-Cookie", List.of("first=1", "second=2"));

        assertThat(printed(reply, "Set-Cookie")).isEqualTo("Set-Cookie: first=1\r\nSet-Cookie: second=2\r\n");
    }

    @Test
    void headerTheProxySetsLaterReplacesRelayedLinesOfTheSameName() throws Exception {
        RelayedReply reply = reply();
        reply.addHeaderLines("X-Mcp-Scanner-Exchange", List.of("upstream-a", "upstream-b"));
        reply.addHeader("X-Mcp-Scanner-Exchange", "proxy-id");

        assertThat(printed(reply, "X-Mcp-Scanner-Exchange")).isEqualTo("X-Mcp-Scanner-Exchange: proxy-id\r\n");
    }

    private static RelayedReply reply() throws Exception {
        return RelayedReply.of(NanoHTTPD.newFixedLengthResponse(NanoHTTPD.Response.Status.OK, "application/json", "{}"));
    }

    private static String printed(RelayedReply reply, String name) {
        StringWriter out = new StringWriter();
        try (PrintWriter writer = new PrintWriter(out)) {
            reply.printHeader(writer, name, reply.getHeader(name));
        }
        return out.toString();
    }
}
