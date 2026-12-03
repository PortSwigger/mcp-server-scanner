package com.mcpscanner.mcp.capability;

import com.mcpscanner.mcp.McpPromptDefinition;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.McpResourceTemplateDefinition;
import com.mcpscanner.mcp.PromptArgument;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ProbeInputsTest {

    @Test
    void scannedRequestsGiveTheFirstPromptArgumentAndTheFirstReadUri() {
        ProbeInputs inputs = ProbeInputs.fromRequests(List.of(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"prompts/get\",\"params\":{\"name\":\"bare\"}}",
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"prompts/get\","
                        + "\"params\":{\"name\":\"greet\",\"arguments\":{\"who\":\"x\"}}}",
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"resources/read\",\"params\":{\"uri\":\"file:///a.txt\"}}",
                "not json"));

        assertThat(inputs.completion()).contains(new CompletionReference("ref/prompt", "name", "greet", "who"));
        assertThat(inputs.resourceUri()).contains("file:///a.txt");
    }

    @Test
    void aTemplateVariableServesWhenNoPromptHasArguments() {
        ProbeInputs inputs = ProbeInputs.fromCatalog(List.of(new McpPromptDefinition("bare", "", List.of())),
                List.of(new McpResourceTemplateDefinition("note://{id}", "note", "", "text/plain")), List.of());

        assertThat(inputs.completion()).contains(new CompletionReference("ref/resource", "uri", "note://{id}", "id"));
        assertThat(inputs.resourceUri()).isEmpty();
    }

    @Test
    void promptArgumentsComeFirstInTheCatalog() {
        ProbeInputs inputs = ProbeInputs.fromCatalog(
                List.of(new McpPromptDefinition("greet", "", List.of(new PromptArgument("who", "", true)))),
                List.of(new McpResourceTemplateDefinition("note://{id}", "note", "", "text/plain")),
                List.of(new McpResourceDefinition("file:///a.txt", "a", "", "text/plain")));

        assertThat(inputs.completion()).contains(new CompletionReference("ref/prompt", "name", "greet", "who"));
        assertThat(inputs.resourceUri()).contains("file:///a.txt");
    }

    @Test
    void scannedRequestsWithoutAPromptOrReadGiveNoInputs() {
        ProbeInputs inputs = ProbeInputs.fromRequests(
                List.of("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}"));

        assertThat(inputs.completion()).isEmpty();
        assertThat(inputs.resourceUri()).isEmpty();
    }
}
