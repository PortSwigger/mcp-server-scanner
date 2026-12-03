package com.mcpscanner.ui.widgets.dialog;

import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.WarningBanner;
import com.mcpscanner.ui.widgets.WrappingText;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.Font;
import java.util.List;
import java.util.Optional;

final class DialogBody extends JPanel {

    private static final int GAP = 12;
    private static final int HEADING_GAP = 6;

    DialogBody(String title, String sentence, List<JComponent> parts, Optional<String> warning,
               Optional<String> note) {
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setBorder(BorderFactory.createEmptyBorder(16, 16, 14, 16));
        stack(heading(title), HEADING_GAP);
        stack(new WrappingText(sentence).fixedWidth(DialogShell.CONTENT_WIDTH), GAP);
        parts.forEach(part -> stack(part, GAP));
        warning.ifPresent(text -> stack(new WarningBanner(text).wrapAt(DialogShell.CONTENT_WIDTH), GAP));
        note.ifPresent(text -> stack(new WrappingText(text).muted().fixedWidth(DialogShell.CONTENT_WIDTH), 0));
    }

    private void stack(JComponent part, int gapAfter) {
        part.setAlignmentX(LEFT_ALIGNMENT);
        add(part);
        add(Box.createVerticalStrut(gapAfter));
    }

    private static JLabel heading(String title) {
        JLabel heading = SwingHtmlGuard.label(title);
        heading.setFont(heading.getFont().deriveFont(Font.BOLD, heading.getFont().getSize2D() + 2));
        return heading;
    }
}
