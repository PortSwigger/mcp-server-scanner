package com.mcpscanner.ui.sendto;

import com.mcpscanner.testutil.ManualReadScheduler;
import org.junit.jupiter.api.Test;

import javax.swing.KeyStroke;
import java.awt.event.KeyEvent;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class LiveSendToShortcutsTest {

    private static final String REPEATER_ON_Y = """
            {"user_options":{"misc":{"hotkeys":[{"action":"send_to_repeater","hotkey":"Ctrl+Y"}]}}}""";

    private final ManualReadScheduler scheduler = new ManualReadScheduler();
    private final AtomicInteger exports = new AtomicInteger();
    private final AtomicInteger changes = new AtomicInteger();
    private final LiveSendToShortcuts shortcuts = new LiveSendToShortcuts(scheduler.reads(), () -> {
        exports.incrementAndGet();
        return REPEATER_ON_Y;
    }, changes::incrementAndGet);

    @Test
    void askingForShortcutsNeverExportsBurpOptionsOnTheCallingThread() {
        SendToShortcuts current = shortcuts.get();

        assertThat(exports).hasValue(0);
        assertThat(current).isEqualTo(SendToShortcuts.defaults());
    }

    @Test
    void theBackgroundReadReplacesTheShortcutsAndReportsTheChange() {
        shortcuts.get();

        scheduler.runAll();

        assertThat(exports).hasValue(1);
        assertThat(changes).hasValue(1);
        assertThat(shortcuts.get().keyStrokeFor("Repeater"))
                .contains(KeyStroke.getKeyStroke(KeyEvent.VK_Y, BurpHotkey.shortcutMask()));
    }

    @Test
    void anUnchangedReadReportsNoChange() {
        shortcuts.get();
        scheduler.runAll();
        scheduler.advance(LiveSendToShortcuts.READ_INTERVAL_MILLIS);

        shortcuts.get();
        scheduler.runAll();

        assertThat(exports).hasValue(2);
        assertThat(changes).hasValue(1);
    }
}
