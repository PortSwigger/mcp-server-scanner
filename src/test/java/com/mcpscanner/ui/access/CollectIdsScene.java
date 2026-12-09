package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFixtures;
import com.mcpscanner.identity.EnteredValue;
import com.mcpscanner.identity.MinedSource;
import com.mcpscanner.identity.MinedValue;
import com.mcpscanner.identity.ValueScope;

import java.util.List;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.readOnlyTool;
import static com.mcpscanner.ui.access.AccessPanelFixture.onEdt;

record CollectIdsScene(boolean withRows, boolean selected) {

    private static final int COLLECT_IDS_TAB = 1;

    static final List<MinedValue> COLLECTED = List.of(
            new MinedValue("doc_id", "d-alice-0001", new MinedSource("tools/call list_documents",
                    "structuredContent.documents[0].doc_id"), ValueScope.PRIVATE),
            new MinedValue("project_id", "p-7f3c9e21-4b8a-4d6e-9a12-0c5e8f1b2d34", new MinedSource(
                    "tools/call list_projects_for_organisation", "structuredContent.projects[3].id"),
                    ValueScope.ATTRIBUTED),
            new MinedValue("org", "acme", new MinedSource("resources/read org://current", "contents[0].text.org"),
                    ValueScope.SHARED));

    @Override
    public String toString() {
        return (withRows ? "with rows" : "empty") + (selected ? ", selected" : "");
    }

    Opened open() throws Exception {
        MiningUiFixture mining = new MiningUiFixture();
        AccessPanelFixture access = new AccessPanelFixture(new AccessFixtures()
                .lists(ALICE, List.of(readOnlyTool("search")), List.of()));
        if (withRows) {
            mining.store.replaceMined(mining.alice.id(), COLLECTED);
            mining.store.replaceEntered(mining.alice.id(), List.of(new EnteredValue("doc_id", "typed-by-hand")));
        }
        AccessPanel panel = onEdt(() -> {
            AccessPanel built = new AccessPanel(access.services().withMining(mining.services()),
                    new AccessApprovals(tools -> true, batch -> true), access::repeater, message -> { },
                    Runnable::run);
            built.subTabs().orElseThrow().setSelectedIndex(COLLECT_IDS_TAB);
            built.refresh();
            if (selected && withRows) {
                built.mining().orElseThrow().values().table().setRowSelectionInterval(1, 1);
            }
            return built;
        });
        return new Opened(panel, mining, access);
    }

    record Opened(AccessPanel panel, MiningUiFixture mining, AccessPanelFixture access) implements AutoCloseable {

        OwnedValuesView values() {
            return panel.mining().orElseThrow().values();
        }

        MineIdsControl control() {
            return panel.mining().orElseThrow().control();
        }

        @Override
        public void close() {
            panel.dispose();
            mining.close();
            access.close();
        }
    }
}
