package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFilter;
import com.mcpscanner.access.AccessFixtures;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;
import com.mcpscanner.ui.widgets.Tooltips;
import org.junit.jupiter.api.Test;

import javax.swing.JTable;
import javax.swing.table.TableColumn;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.event.MouseEvent;
import java.util.Collections;
import java.util.List;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.tool;
import static com.mcpscanner.ui.access.AccessPanelFixture.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

class AngledHeaderTest {

    private static final int SYMBOL_WIDTH = 38;
    private static final int WIDE = 2_000;

    @Test
    void growsTallerWithTheLongestIdentityTitle() throws Exception {
        int shortName = onEdt(() -> header(user("bob")).getPreferredSize().height);
        int longName = onEdt(() -> header(user("a-much-longer-user-name-than-bob")).getPreferredSize().height);

        assertThat(longName).isGreaterThan(shortName);
    }

    @Test
    void overhangsTheTableWhenTheLastAngledTitleIsLongerThanItsColumn() throws Exception {
        assertThat(onEdt(() -> sized(header(user("bob")), SYMBOL_WIDTH).overhang())).isPositive();
        assertThat(onEdt(() -> sized(header(user("bob")), WIDE).overhang())).isZero();
    }

    @Test
    void theTooltipOfAnAngledColumnIsItsTitle() throws Exception {
        String tooltip = onEdt(() -> {
            AngledHeader header = sized(header(user("bob")), SYMBOL_WIDTH);
            Rectangle bob = header.getHeaderRect(4);
            Point centre = new Point((int) bob.getCenterX(), (int) bob.getCenterY());
            return header.getToolTipText(new MouseEvent(header, MouseEvent.MOUSE_MOVED, 0, 0, centre.x, centre.y,
                    0, false));
        });

        assertThat(tooltip).isEqualTo(Tooltips.text("bob"));
    }

    private static AngledHeader sized(AngledHeader header, int width) {
        for (TableColumn column : Collections.list(header.getColumnModel().getColumns())) {
            column.setWidth(width);
        }
        return header;
    }

    private static AngledHeader header(Principal compared) {
        AccessTableModel model = new AccessTableModel();
        JTable table = new JTable(model);
        AngledHeader header = new AngledHeader(table, model);
        table.setTableHeader(header);
        model.show(new AccessFixtures().compare(compared).lists(ALICE, List.of(tool("search")), List.of())
                .lists(compared, List.of(tool("search")), List.of()).matrix().snapshot(), AccessFilter.ALL,
                AccessColumns.plain());
        return header;
    }

    private static Principal user(String name) {
        return AccessFixtures.identity(name, PrincipalRole.PEER);
    }
}
