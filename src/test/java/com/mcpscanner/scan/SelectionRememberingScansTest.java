package com.mcpscanner.scan;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.engine.EngineScan;
import com.mcpscanner.engine.McpScanEngine;
import com.mcpscanner.engine.ScanLabel;
import com.mcpscanner.mcp.LaunchedSelections;
import com.mcpscanner.mcp.McpRequestNames;
import com.mcpscanner.mcp.ScannedToolCall;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SelectionRememberingScansTest {

    private static final String CALL = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\","
            + "\"params\":{\"name\":\"read_note\",\"arguments\":{\"id\":\"n-1\"}}}";

    private final McpScanEngine engine = mock(McpScanEngine.class);
    private final LaunchedSelections selections = new LaunchedSelections();

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void anMcpOnlyScanSelectsTheToolCallsItWasGivenUntilTheEngineFinishesIt() {
        EngineScan scan = new EngineScan(1, new ScanLabel("Scan 1 request", "", "", "", ""), Clock.systemUTC(),
                () -> { }, () -> 0);
        when(engine.scan(anyList(), any())).thenReturn(scan);
        HttpRequestResponse base = HttpRequestResponse.httpRequestResponse(
                HttpRequest.httpRequestFromUrl("http://target.test/mcp").withMethod("POST").withBody(CALL), null);

        new SelectionRememberingScans(new EngineScans(engine,
                new ScanLabels(FixedConnectionFacts.NONE, new McpRequestNames())), selections).accept(List.of(base));

        assertThat(selections.toolCallsScannedWith(CALL)).extracting(ScannedToolCall::name).containsExactly("read_note");
        scan.completion().complete(scan.snapshot().progress());
        assertThat(selections.toolCallsScannedWith(CALL)).isEmpty();
    }

    @Test
    void anMcpOnlyScanBeginsItsOwnOncePerScanLines() {
        java.util.concurrent.atomic.AtomicInteger begun = new java.util.concurrent.atomic.AtomicInteger();
        selections.whenLaunched(begun::incrementAndGet);
        when(engine.scan(anyList(), any())).thenReturn(new EngineScan(1,
                new ScanLabel("Scan 1 request", "", "", "", ""), Clock.systemUTC(), () -> { }, () -> 0));
        HttpRequestResponse base = HttpRequestResponse.httpRequestResponse(
                HttpRequest.httpRequestFromUrl("http://target.test/mcp").withMethod("POST").withBody(CALL), null);

        new SelectionRememberingScans(new EngineScans(engine,
                new ScanLabels(FixedConnectionFacts.NONE, new McpRequestNames())), selections).accept(List.of(base));

        assertThat(begun).hasValue(1);
    }
}
