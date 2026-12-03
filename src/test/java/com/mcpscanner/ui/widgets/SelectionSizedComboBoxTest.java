package com.mcpscanner.ui.widgets;

import com.mcpscanner.testutil.HtmlViews;
import org.junit.jupiter.api.Test;

import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.plaf.basic.ComboPopup;

import static org.assertj.core.api.Assertions.assertThat;

class SelectionSizedComboBoxTest {

    private static final String SHORT = "Primary";
    private static final String LONG = "a-very-long-user-name-from-the-identity-provider@example.com";

    @Test
    void isAsWideAsTheSelectedItemNotTheLongest() {
        SelectionSizedComboBox<String> combo = combo(SHORT, LONG);
        combo.setSelectedItem(SHORT);
        int showingShort = combo.getPreferredSize().width;

        assertThat(showingShort).isLessThan(new JComboBox<>(new String[] {SHORT, LONG}).getPreferredSize().width);

        combo.setSelectedItem(LONG);
        assertThat(combo.getPreferredSize().width).isGreaterThan(showingShort);
    }

    @Test
    void neverNarrowerThanItsMinimum() {
        SelectionSizedComboBox<String> combo = combo("a", LONG);
        combo.setSelectedItem("a");

        assertThat(combo.getPreferredSize().width).isGreaterThanOrEqualTo(SelectionSizedComboBox.MIN_WIDTH);
    }

    @Test
    void shortensALongSelectedNameInTheMiddleAndNamesItInFullInTheTooltip() {
        SelectionSizedComboBox<String> combo = combo(SHORT, LONG);
        combo.describe("Who to compare with.");
        combo.setSelectedItem(LONG);

        String shown = displayed(combo);
        assertThat(shown).contains(MiddleEllipsis.ELLIPSIS).startsWith("a-very").endsWith(".com");
        assertThat(combo.getToolTipText()).contains(LONG).contains("compare with.");

        combo.setSelectedItem(SHORT);
        assertThat(displayed(combo)).isEqualTo(SHORT);
        assertThat(combo.getToolTipText()).doesNotContain(LONG).contains("compare with.");
    }

    @Test
    void thePopupListShowsEveryNameInFull() {
        SelectionSizedComboBox<String> combo = combo(SHORT, LONG);
        combo.setSelectedItem(SHORT);
        JList<?> list = popupList(combo);

        assertThat(rendered(combo, list, LONG, 1)).isEqualTo(LONG);
        combo.firePopupMenuWillBecomeVisible();
        assertThat(combo.getSize().width).isGreaterThanOrEqualTo(list.getPreferredSize().width);
    }

    @Test
    void escapesHtmlInNames() {
        SelectionSizedComboBox<String> combo = combo("<html><b>x</b>");

        assertThat(HtmlViews.rendersLiterally(label(combo, popupList(combo), "<html><b>x</b>", -1))).isTrue();
    }

    private static SelectionSizedComboBox<String> combo(String... items) {
        SelectionSizedComboBox<String> combo = new SelectionSizedComboBox<>();
        for (String item : items) {
            combo.addItem(item);
        }
        combo.setSize(combo.getPreferredSize());
        return combo;
    }

    private static String displayed(SelectionSizedComboBox<String> combo) {
        return rendered(combo, popupList(combo), (String) combo.getSelectedItem(), -1);
    }

    private static String rendered(SelectionSizedComboBox<String> combo, JList<?> list, String value, int index) {
        return label(combo, list, value, index).getText();
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static JLabel label(SelectionSizedComboBox<String> combo, JList list, String value, int index) {
        return (JLabel) combo.getRenderer().getListCellRendererComponent(list, value, index, false, false);
    }

    private static JList<?> popupList(JComboBox<?> combo) {
        return ((ComboPopup) combo.getUI().getAccessibleChild(combo, 0)).getList();
    }
}
