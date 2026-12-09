package com.mcpscanner.architecture;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.junit.jupiter.api.Test;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

class ScanOpensNoBrowserTest {

    private static final JavaClasses PRODUCTION_CLASSES = new ClassFileImporter()
            .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
            .importPackages("com.mcpscanner");

    @Test
    void checksNeverReachABrowserOrACallbackListener() {
        noClasses().that().resideInAnyPackage("com.mcpscanner.checks..")
                .should().transitivelyDependOnClassesThat()
                .haveSimpleNameStartingWith("BrowserLauncher")
                .orShould().transitivelyDependOnClassesThat().haveSimpleNameStartingWith("CallbackListener")
                .orShould().transitivelyDependOnClassesThat().resideInAPackage("com.mcpscanner.signedin..")
                .because("a scan never opens or waits on a browser: every browser window opens at Connect")
                .check(PRODUCTION_CLASSES);
    }
}
