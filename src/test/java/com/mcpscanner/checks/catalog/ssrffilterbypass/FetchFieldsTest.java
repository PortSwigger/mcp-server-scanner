package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.mcp.BurpNativeJsonRpcFields;
import com.mcpscanner.scan.JsonSchemaDefaults;
import com.mcpscanner.scan.field.McpFieldGenerator;
import com.mcpscanner.testutil.BurpArgumentPoint;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class FetchFieldsTest {

    private final FetchFields fields = new FetchFields(BurpNativeJsonRpcFields.ABSENT);

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
    }

    @Test
    void acceptsHttpAndHttpsUrlValuesRegardlessOfOperationOrArgumentName() {
        HttpRequest request = call("sparql_query", "endpoint_url", "https://graph.example.test/sparql");
        HttpRequest other = call("read", "source", "http://graph.example.test/sparql");

        assertThat(field(request, "endpoint_url")).isPresent();
        assertThat(field(other, "source")).isPresent();
    }

    @Test
    void rejectsNonUrlAndClientMetadataValues() {
        HttpRequest nonUrl = call("sparql_query", "endpoint_url", "graph.example.test/sparql");
        HttpRequest metadata = HttpRequest.httpRequestFromUrl("http://mcp.example.test/mcp")
                .withMethod("POST").withHeader("Content-Type", "application/json")
                .withBody("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{"
                        + "\"clientInfo\":{\"websiteUrl\":\"https://client.example.test\"}}}");

        assertThat(field(nonUrl, "endpoint_url")).isEmpty();
        assertThat(fields.of(metadata, point(metadata, "MCP field: params.clientInfo.websiteUrl"))).isEmpty();
    }

    @Test
    void recognizesABurpNativeJsonArgumentFromItsDecodedBaseValue() {
        HttpRequest request = call("sparql_query", "endpoint_url", "https://graph.example.test/sparql");
        FetchFields burpFields = new FetchFields(BurpNativeJsonRpcFields.PRESENT);

        assertThat(burpFields.of(request, new BurpArgumentPoint(request, "arguments", "endpoint_url"))).isPresent();
    }

    @Test
    void acceptsTheUrlArgumentsOfAFetchToolWhenTheScanSeedsThemFromTheirSchema() {
        HttpRequest seeded = callWithArguments("fetch", JsonSchemaDefaults.buildDefaultArgumentsJson("""
                {"properties":{"link":{"type":"string"},"href":{"type":"string"},"url_to_fetch":{"type":"string"},
                "pageLink":{"type":"string"},"urls":{"type":"array","items":{"type":"string"}},
                "query":{"type":"string"}}}"""));

        assertThat(field(seeded, "link")).isPresent();
        assertThat(field(seeded, "href")).isPresent();
        assertThat(field(seeded, "url_to_fetch")).isPresent();
        assertThat(field(seeded, "pageLink")).isPresent();
        assertThat(field(seeded, "urls[0]")).isPresent();
        assertThat(field(seeded, "query")).isEmpty();
    }

    private java.util.Optional<FetchField> field(HttpRequest request, String argument) {
        return fields.of(request, point(request, "MCP field: params.arguments." + argument));
    }

    private static burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint point(
            HttpRequest request, String name) {
        return new McpFieldGenerator(() -> true).fieldsOf(request).stream()
                .filter(candidate -> candidate.name().equals(name)).findFirst().orElseThrow();
    }

    private static HttpRequest call(String operation, String argument, String value) {
        return callWithArguments(operation, "{\"" + argument + "\":\"" + value + "\"}");
    }

    private static HttpRequest callWithArguments(String operation, String arguments) {
        return HttpRequest.httpRequestFromUrl("http://mcp.example.test/mcp").withMethod("POST")
                .withHeader("Content-Type", "application/json")
                .withBody("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{"
                        + "\"name\":\"" + operation + "\",\"arguments\":" + arguments + "}}");
    }
}
