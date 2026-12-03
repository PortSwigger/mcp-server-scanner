package com.mcpscanner.ui;

import com.mcpscanner.config.ExtensionConfigStore;
import com.mcpscanner.config.RedirectMode;
import com.mcpscanner.config.SignedInConsentSetting;
import com.mcpscanner.testutil.InMemoryPersistedObject;
import com.mcpscanner.testutil.SwingTree;
import com.mcpscanner.ui.widgets.WrappingText;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class SettingsTextBudgetTest {

    private static final int EXPLANATION_BUDGET = 200;

    @ParameterizedTest
    @EnumSource(SettingsScope.class)
    void everySettingsExplanationStaysShort(SettingsScope scope) {
        assertThat(explanations(scope)).isNotEmpty().allSatisfy(text -> assertThat(text)
                .as(text)
                .hasSizeLessThanOrEqualTo(EXPLANATION_BUDGET));
    }

    @ParameterizedTest
    @EnumSource(RedirectMode.class)
    void everyRedirectModeExplanationStaysShort(RedirectMode mode) {
        assertThat(mode.description()).hasSizeLessThanOrEqualTo(EXPLANATION_BUDGET);
    }

    private static List<String> explanations(SettingsScope scope) {
        ExtensionConfigStore configStore = InMemoryPersistedObject.configStore();
        SettingsPanel panel = new SettingsPanel(configStore, scope,
                Optional.of(new SignedInConsentSetting(configStore)));
        return SwingTree.descendants(panel).stream()
                .filter(WrappingText.class::isInstance)
                .map(component -> ((WrappingText) component).getText())
                .filter(text -> !text.isBlank())
                .toList();
    }
}
