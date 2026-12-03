package com.mcpscanner.ui.widgets;

import com.mcpscanner.testutil.HtmlViews;
import org.junit.jupiter.api.Test;

import javax.swing.JCheckBoxMenuItem;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.table.DefaultTableModel;

import static org.assertj.core.api.Assertions.assertThat;

class SwingHtmlGuardTest {

    private static final String HOSTILE = HtmlViews.imageBeacon("http://127.0.0.1/x");

    @Test
    void aGuardedLabelShowsHtmlAsText() {
        JLabel label = SwingHtmlGuard.label(HOSTILE);

        assertThat(label.getText()).isEqualTo(HOSTILE);
        assertThat(HtmlViews.rendersLiterally(label)).isTrue();
    }

    @Test
    void aGuardedButtonShowsHtmlAsText() {
        assertThat(HtmlViews.rendersLiterally(SwingHtmlGuard.button(HOSTILE))).isTrue();
    }

    @Test
    void literalGuardsTheGivenComponentAndReturnsIt() {
        JCheckBoxMenuItem item = new JCheckBoxMenuItem();

        assertThat(SwingHtmlGuard.literal(item, HOSTILE)).isSameAs(item);
        assertThat(item.getText()).isEqualTo(HOSTILE);
        assertThat(HtmlViews.rendersLiterally(item)).isTrue();
    }

    @Test
    void guardedTablesShowHtmlAsTextInUntypedColumns() {
        JTable table = new JTable(new DefaultTableModel(new Object[][] {{HOSTILE}}, new Object[] {"name"}));

        SwingHtmlGuard.guardTextColumns(table);

        assertThat(HtmlViews.renderedTextCells(table)).isNotEmpty().allMatch(HtmlViews::rendersLiterally);
    }
}
