package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFixtures;
import com.mcpscanner.access.AccessMatrix;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.ui.identities.CompareWithText;

import javax.swing.JButton;

import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.readOnlyTool;
import static com.mcpscanner.access.AccessFixtures.tool;
import static com.mcpscanner.access.AccessFixtures.toolKey;

record MatrixScene(int identities, boolean longNames, boolean problems) {

    MatrixScene(int identities, boolean longNames) {
        this(identities, longNames, false);
    }

    static final String LONG_RESOURCE = "file:///private/var/folders/x4/k9q2m7ln5sd0001abcdefghij/T/mcp-fixture-files/readme.txt";

    static AccessPanelFixture tenToolsAndOneLongResource() {
        List<McpToolDefinition> tools = IntStream.range(0, 10).mapToObj(index -> readOnlyTool("tool_" + index)).toList();
        return new AccessPanelFixture(new AccessFixtures().lists(ALICE, tools,
                List.of(AccessFixtures.resource(LONG_RESOURCE))));
    }

    static final List<String> SHORT_ITEMS = List.of("search", "list_users", "delete_project");
    static final List<String> LONG_ITEMS = List.of("search_customer_invoices_by_billing_period_and_region_including_archived",
            "list_users_with_their_roles_and_last_sign_in", "delete_project");

    @Override
    public String toString() {
        return identities + (identities == 1 ? " identity" : " identities") + (longNames ? ", long names" : ", short names")
                + (problems ? ", problems" : "");
    }

    List<String> items() {
        return longNames ? LONG_ITEMS : SHORT_ITEMS;
    }

    List<Principal> compared() {
        return IntStream.range(1, identities).mapToObj(index -> AccessFixtures.identity(
                (longNames ? "reporting-analyst-with-a-long-name-" : "user") + index, PrincipalRole.PEER)).toList();
    }

    AccessPanelFixture fixture() {
        List<Principal> compared = compared();
        List<McpToolDefinition> tools = items().stream()
                .map(name -> name.startsWith("delete") ? tool(name) : readOnlyTool(name)).toList();
        AccessFixtures fixtures = new AccessFixtures().compare(compared.toArray(Principal[]::new))
                .lists(ALICE, tools, List.of());
        compared.forEach(principal -> fixtures.lists(principal, tools, List.of()));
        AccessPanelFixture fixture = new AccessPanelFixture(fixtures)
                .otherUsers(new OtherUsers(compared.size(), List.of()));
        record(fixture.matrix, compared);
        return fixture;
    }

    AccessPanel open(AccessPanelFixture fixture) throws Exception {
        AccessPanel panel = fixture.panel();
        if (identities > 1) {
            JButton compareWith = new JButton();
            compareWith.setText(CompareWithText.of(compared().stream().map(Principal::name).toList(),
                    compareWith.getFontMetrics(compareWith.getFont())));
            panel.setComparisonControl(compareWith);
        }
        if (problems) {
            List<Principal> flagged = compared().stream().limit(2).toList();
            panel.matrixView().show(fixture.matrix.snapshot(),
                    flagged.stream().map(Principal::id).collect(Collectors.toSet()),
                    flagged.stream().limit(1).map(principal -> new SignInFailure(principal.id(), principal.name(),
                            "401")).toList());
        }
        return panel;
    }

    private void record(AccessMatrix matrix, List<Principal> compared) {
        List<AccessOutcome> outcomes = List.of(AccessOutcome.SAME_RESULT, AccessOutcome.REFUSED,
                AccessOutcome.DIFFERENT_RESULT);
        for (int row = 0; row < items().size(); row++) {
            String item = items().get(row);
            for (int column = 0; column < compared.size(); column++) {
                matrix.record(toolKey(item), compared.get(column).id(), outcomes.get((row + column) % outcomes.size()));
            }
            matrix.recordAnonymous(toolKey(item), AccessOutcome.REFUSED);
            matrix.record(toolKey(item), Principal.FAKE_TOKEN_ID, AccessOutcome.REFUSED);
        }
    }
}
