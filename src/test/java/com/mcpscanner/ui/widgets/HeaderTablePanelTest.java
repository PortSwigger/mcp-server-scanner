package com.mcpscanner.ui.widgets;

import com.mcpscanner.testutil.HtmlViews;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class HeaderTablePanelTest {

    @Test
    void aHeaderWithHtmlIsShownLiterally() {
        HeaderTablePanel panel = new HeaderTablePanel();
        String hostile = HtmlViews.imageBeacon("http://127.0.0.1/x");

        panel.setHeaders(Map.of(hostile, hostile));

        assertThat(HtmlViews.renderedTextCells(panel.table())).allMatch(HtmlViews::rendersLiterally);
    }
}
