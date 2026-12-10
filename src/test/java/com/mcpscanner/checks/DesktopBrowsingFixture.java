package com.mcpscanner.checks;

import java.awt.Desktop;
import java.io.IOException;
import java.net.URI;

final class DesktopBrowsingFixture {

    private DesktopBrowsingFixture() {
    }

    static void open(URI uri) throws IOException {
        Desktop.getDesktop().browse(uri);
    }
}
