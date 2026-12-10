package com.mcpscanner.scan;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.BurpNativeJsonRpcFields;
import com.mcpscanner.scan.field.AddedArgumentRegistry;
import com.mcpscanner.scan.field.MetaEnvelopeRegistry;
import com.mcpscanner.scan.field.TemplateExpansionRegistry;
import com.mcpscanner.scan.request.ClientRegistrationRequestFactory;
import com.mcpscanner.scan.request.GeneratedScan;
import com.mcpscanner.scan.request.McpHttpRequestFactory;
import com.mcpscanner.scan.request.McpMessage;
import com.mcpscanner.scan.request.RequestFamily;
import com.mcpscanner.scan.request.ScanRequestRenderer;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.testutil.RawHttpRequestStub;
import com.mcpscanner.testutil.PlainFraming;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ToolCallEstimatorTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String ENDPOINT = "https://mcp.example.test/mcp";

    private final List<HttpRequest> planned = new ArrayList<>();
    private final AddedArgumentRegistry addedArguments = new AddedArgumentRegistry();
    private final MetaEnvelopeRegistry envelopes = new MetaEnvelopeRegistry();

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void eachToolIsCalledOncePerRequestAndAsOftenAsEachPlannedCheckRunCallsIt() {
        ToolCallEstimator estimator = new ToolCallEstimator(renderer(), base -> {
            planned.add(base.request());
            return base.request().bodyToString().contains("\"limit\"")
                    ? Map.of("fuzzer", 3, "single", 1)
                    : Map.of("fuzzer", 2, "single", 1);
        }, check -> check.equals("fuzzer") ? 10 : 2, noHolds());
        GeneratedScan scan = new GeneratedScan(List.of(list(), call("delete_note", false),
                call("delete_note", true), call("find_note", false)), List.of());

        ToolCallEstimate estimate = estimator.estimate(ENDPOINT, scan, Map.of());

        assertThat(estimate.about("delete_note")).hasValue(56);
        assertThat(estimate.about("find_note")).hasValue(23);
        assertThat(estimate.about("list")).isEmpty();
        assertThat(planned).hasSize(3);
    }

    @Test
    void theEstimateIsPlannedOnRequestsCarryingTheScansSessionHeaders() {
        ToolCallEstimator estimator = new ToolCallEstimator(renderer(), base -> {
            planned.add(base.request());
            return Map.of("fuzzer", 1);
        }, check -> 1, noHolds());

        estimator.estimate(ENDPOINT, new GeneratedScan(List.of(call("delete_note", false)), List.of()),
                Map.of("Mcp-Session-Id", "s-1"));

        assertThat(planned).singleElement()
                .satisfies(request -> assertThat(request.headerValue("Mcp-Session-Id")).isEqualTo("s-1"));
    }

    @Test
    void aToolThatNoPlannedRunCallsIsStillCalledOnce() {
        ToolCallEstimator estimator = new ToolCallEstimator(renderer(), base -> Map.of("silent", 4), check -> 0, noHolds());

        ToolCallEstimate estimate = estimator.estimate(ENDPOINT,
                new GeneratedScan(List.of(call("delete_note", false)), List.of()), Map.of());

        assertThat(estimate.about("delete_note")).hasValue(1);
    }

    @Test
    void aToolCallBehindAListingThatCarriesTheMetaEnvelopeIsPlannedWithoutTheEnvelopesFields() {
        ToolCallEstimate estimate = estimatorCountingFields().estimate(ENDPOINT,
                new GeneratedScan(List.of(withMeta(list()), withMeta(call("delete_note", false))), List.of()), Map.of());

        assertThat(estimate.about("delete_note")).hasValue(1 + 2);
    }

    @Test
    void aProbeThatAddsAnOptionalArgumentIsPlannedOnThatArgumentAlone() {
        ToolCallEstimate estimate = estimatorCountingFields().estimate(ENDPOINT, new GeneratedScan(
                List.of(call("delete_note", true).withAddedArgument(ArgumentPath.of("limit"))), List.of()), Map.of());

        assertThat(estimate.about("delete_note")).hasValue(1 + 1);
    }

    @Test
    void theEstimateLeavesNoFieldHoldBehindForTheScan() {
        estimatorCountingFields().estimate(ENDPOINT, new GeneratedScan(List.of(withMeta(list()),
                withMeta(call("delete_note", true)).withAddedArgument(ArgumentPath.of("limit"))), List.of()), Map.of());

        assertThat(estimatorCountingFields().estimate(ENDPOINT,
                new GeneratedScan(List.of(withMeta(call("delete_note", true))), List.of()), Map.of())
                .about("delete_note")).hasValue(1 + 4);
    }

    private ToolCallEstimator estimatorCountingFields() {
        McpInsertionPointProvider fields = new McpInsertionPointProvider(() -> false, new TemplateExpansionRegistry(),
                BurpNativeJsonRpcFields.ABSENT, addedArguments, envelopes);
        return new ToolCallEstimator(renderer(), base -> Map.of("fuzzer", fields.provideInsertionPoints(base).size()),
                check -> 1, new ScanFieldHolds(addedArguments,
                        new MetaEnvelopeCarriers(envelopes, () -> false, McpEventLog.noop())));
    }

    private static ScanFieldHolds noHolds() {
        return new ScanFieldHolds(new AddedArgumentRegistry(), MetaEnvelopeCarriers.onEveryRequest());
    }

    private static McpMessage withMeta(McpMessage message) {
        message.params().orElseThrow().putObject("_meta").put("progressToken", "p");
        return message;
    }

    private static McpMessage list() {
        return McpMessage.call(RequestFamily.TOOLS_LIST, "tools/list", MAPPER.createObjectNode());
    }

    private static McpMessage call(String tool, boolean withLimit) {
        var arguments = MAPPER.createObjectNode().put("id", "n-1");
        if (withLimit) {
            arguments.put("limit", 1);
        }
        var params = MAPPER.createObjectNode().put("name", tool);
        params.set("arguments", arguments);
        return McpMessage.call(RequestFamily.TOOLS_CALL, "tools/call", params);
    }

    private static ScanRequestRenderer renderer() {
        return new ScanRequestRenderer((endpoint, message, headers) -> RawHttpRequestStub.fromRaw(
                new McpHttpRequestFactory(() -> 0L, PlainFraming.framer()).raw(endpoint, message, headers)),
                new ClientRegistrationRequestFactory());
    }
}
