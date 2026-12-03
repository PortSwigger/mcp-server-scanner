package com.mcpscanner.access.mining;

import com.mcpscanner.mcp.McpPromptDefinition;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.McpResourceTemplateDefinition;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ToolSafety;
import com.mcpscanner.scan.ScanInventory;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import static com.mcpscanner.access.mining.ScriptedServer.identity;
import static com.mcpscanner.access.mining.ScriptedServer.json;
import static com.mcpscanner.access.mining.ScriptedServer.noArguments;
import static com.mcpscanner.access.mining.ScriptedServer.readOnlyTool;
import static org.assertj.core.api.Assertions.assertThat;

class MiningTicksTest {

    private static final String CAMPAIGN = "c0a11ce0-0000-4000-8000-000000055544";
    private static final String TEMPLATE = "crm://campaigns/{campaign_id}";
    private static final McpToolDefinition LIST_CAMPAIGNS = readOnlyTool("campaigns_list", noArguments());
    private static final ScanInventory INVENTORY = new ScanInventory(List.of(LIST_CAMPAIGNS),
            List.of(resource("crm://public"), resource("crm://secret")),
            List.of(new McpResourceTemplateDefinition(TEMPLATE, "campaign", "", null)),
            List.of(prompt("summarise"), prompt("greet")));

    private final ScriptedServer server = new ScriptedServer()
            .tool("alice", "campaigns_list", "{\"campaigns\":[{\"campaign_id\":\"" + CAMPAIGN + "\"}]}")
            .on((identity, call) -> call.method().equals("resources/list")
                    ? Optional.of(MiningReply.of(200, json("{\"resources\":[{\"uri\":\"crm://secret\"},"
                    + "{\"uri\":\"crm://listed\"}]}")))
                    : Optional.empty());

    @Test
    void anUntickedResourcePromptOrTemplateIsNeverRequestedInAnyPass() {
        mine(new Unticked(Set.of("crm://secret"), Set.of("summarise"), Set.of(TEMPLATE)));

        assertThat(requested("resources/read")).contains("crm://public", "crm://listed")
                .doesNotContain("crm://secret", "crm://campaigns/" + CAMPAIGN);
        assertThat(requested("prompts/get")).containsExactly("greet");
    }

    @Test
    void aTickedTemplateIsReadButNotAtTheUriOfAnUntickedResource() {
        mine(new Unticked(Set.of("crm://campaigns/" + CAMPAIGN), Set.of(), Set.of()));

        assertThat(requested("resources/read")).contains("crm://secret")
                .doesNotContain("crm://campaigns/" + CAMPAIGN);
        assertThat(requested("prompts/get")).containsExactlyInAnyOrder("summarise", "greet");
    }

    @Test
    void theDefaultSelectionReadsEveryResourcePromptAndTemplate() {
        mine(MiningSelection.readOnlyPlus(Set.of()));

        assertThat(requested("resources/read")).contains("crm://public", "crm://secret", "crm://listed",
                "crm://campaigns/" + CAMPAIGN);
        assertThat(requested("prompts/get")).containsExactlyInAnyOrder("summarise", "greet");
    }

    private void mine(MiningSelection selection) {
        new AccessMiner(server, MiningSettings.defaults().withSelection(selection))
                .mine(INVENTORY, List.of(identity("alice")), MiningControl.unattended());
    }

    private List<String> requested(String method) {
        return server.sent().stream().map(ScriptedServer.Sent::call).filter(call -> call.method().equals(method))
                .map(call -> call.params().has("uri") ? call.params().path("uri").asText()
                        : call.params().path("name").asText())
                .distinct().toList();
    }

    private static McpResourceDefinition resource(String uri) {
        return new McpResourceDefinition(uri, uri, "", "application/json");
    }

    private static McpPromptDefinition prompt(String name) {
        return new McpPromptDefinition(name, "", List.of());
    }

    private record Unticked(Set<String> resources, Set<String> prompts, Set<String> templates)
            implements MiningSelection {

        @Override
        public boolean callsTool(McpToolDefinition tool) {
            return ToolSafety.readsOnly(tool);
        }

        @Override
        public boolean readsResource(McpResourceDefinition resource) {
            return !resources.contains(resource.uri());
        }

        @Override
        public boolean getsPrompt(McpPromptDefinition prompt) {
            return !prompts.contains(prompt.name());
        }

        @Override
        public boolean readsTemplate(McpResourceTemplateDefinition template) {
            return !templates.contains(template.uriTemplate());
        }
    }
}
