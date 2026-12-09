package com.mcpscanner.architecture;

import com.mcpscanner.auth.AuthStrategy;
import com.mcpscanner.auth.StrategyCredentials;
import com.mcpscanner.checks.api.crossidentity.PrincipalRequests;
import com.tngtech.archunit.core.domain.JavaAccess;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.SimpleConditionEvent;

import java.util.Set;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

@AnalyzeClasses(packages = "com.mcpscanner", importOptions = ImportOption.DoNotIncludeTests.class)
public class CredentialOriginTest {

    private static final String CHECKS = "com.mcpscanner.checks..";
    private static final Set<String> CREDENTIAL_READS = Set.of("headers", "currentHeaders", "currentToken",
            "signedInTokens", "refreshGrantStore");
    private static final Set<String> ORIGIN_GATES = Set.of("toward", "heldFor");

    @ArchTest
    static final ArchRule a_check_reads_a_held_credential_only_for_the_target_it_sends_to =
            classes().that().resideInAPackage(CHECKS)
                    .should(new ArchCondition<JavaClass>("ask the strategy toward(target) before reading a credential") {
                        @Override
                        public void check(JavaClass javaClass, ConditionEvents events) {
                            boolean reads = javaClass.getAccessesFromSelf().stream().anyMatch(
                                    access -> onStrategy(access) && CREDENTIAL_READS.contains(access.getName())
                                            || access.getTargetOwner().isEquivalentTo(StrategyCredentials.class));
                            boolean gated = javaClass.getAccessesFromSelf().stream().anyMatch(
                                    access -> onStrategy(access) && ORIGIN_GATES.contains(access.getName()));
                            if (reads && !gated) {
                                events.add(SimpleConditionEvent.violated(javaClass, javaClass.getName()
                                        + " reads a held credential without AuthStrategy.toward(target)"));
                            }
                        }
                    })
                    .because("the extension attaches the connected server's credential only to a request on that "
                            + "server's origin; OriginBoundAuth decides it in toward(target), so a check that reads "
                            + "the credential any other way could send it to another server");

    @ArchTest
    static final ArchRule compared_users_credentials_reach_a_check_request_only_through_principal_requests =
            noClasses().that().resideInAPackage("com.mcpscanner.checks.catalog..")
                    .should().callMethod(com.mcpscanner.checks.api.Principal.class, "credentialHeaders")
                    .because(PrincipalRequests.class.getSimpleName() + " attaches a compared user's credential only "
                            + "where the connected server's credential may go");

    private static boolean onStrategy(JavaAccess<?> access) {
        return access.getTargetOwner().isAssignableTo(AuthStrategy.class);
    }
}
