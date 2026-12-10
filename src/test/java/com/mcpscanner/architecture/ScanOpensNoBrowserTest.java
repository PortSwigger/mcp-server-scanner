package com.mcpscanner.architecture;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.lang.ArchRule;
import org.junit.jupiter.api.Test;

import java.awt.Desktop;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ScanOpensNoBrowserTest {

    private static final JavaClasses PRODUCTION_CLASSES = new ClassFileImporter()
            .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
            .importPackages("com.mcpscanner");

    private static final ArchRule CHECKS_OPEN_NO_BROWSER = noClasses().that()
            .resideInAnyPackage("com.mcpscanner.checks..")
            .should().transitivelyDependOnClassesThat()
            .haveSimpleNameStartingWith("BrowserLauncher")
            .orShould().transitivelyDependOnClassesThat().haveSimpleNameStartingWith("CallbackListener")
            .orShould().transitivelyDependOnClassesThat().resideInAPackage("com.mcpscanner.signedin..")
            .orShould().transitivelyDependOnClassesThat().belongToAnyOf(Desktop.class)
            .because("a scan never opens or waits on a browser: every browser window opens at Connect");

    @Test
    void checksNeverReachABrowserOrACallbackListener() {
        CHECKS_OPEN_NO_BROWSER.check(PRODUCTION_CLASSES);
    }

    @Test
    void theGuardCatchesACheckThatOpensTheDesktopBrowserItself() throws ClassNotFoundException {
        JavaClasses browsing = new ClassFileImporter()
                .importClasses(Class.forName("com.mcpscanner.checks.DesktopBrowsingFixture"));

        assertThatThrownBy(() -> CHECKS_OPEN_NO_BROWSER.check(browsing)).isInstanceOf(AssertionError.class)
                .hasMessageContaining("java.awt.Desktop");
    }
}
