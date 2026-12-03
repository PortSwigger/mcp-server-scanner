package com.mcpscanner.architecture;

import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.Tooltips;
import com.mcpscanner.ui.widgets.dialog.DialogShell;
import com.tngtech.archunit.core.domain.AccessTarget;
import com.tngtech.archunit.core.domain.JavaAccess;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.domain.JavaModifier;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.SimpleConditionEvent;

import javax.swing.AbstractButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import java.awt.event.MouseEvent;

import static com.tngtech.archunit.base.DescribedPredicate.describe;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noFields;

@AnalyzeClasses(packages = "com.mcpscanner", importOptions = ImportOption.DoNotIncludeTests.class)
public class CodeHygieneTest {

    @ArchTest
    static final ArchRule production_code_does_not_call_test_hooks =
            noClasses().should().callMethodWhere(
                            describe(
                                    "method name ends with ForTest",
                                    call -> call.getTarget().getName().endsWith("ForTest")))
                    .because("a *ForTest method exists only so a test can peek or poke; production paths must "
                            + "use a real, intention-revealing accessor instead.");

    @ArchTest
    static final ArchRule no_mutable_static_state =
            noFields().that().areStatic().and().areDeclaredInClassesThat().resideInAPackage("com.mcpscanner..")
                    .should().notHaveModifier(JavaModifier.FINAL)
                    .because("non-final static fields are global mutable state that leaks across extension "
                            + "reloads and couples otherwise independent components.");

    @ArchTest
    static final ArchRule requests_are_never_started_from_burps_browser_template =
            noClasses().that().doNotHaveFullyQualifiedName("com.mcpscanner.http.BareRequests")
                    .should().callMethod(burp.api.montoya.http.message.requests.HttpRequest.class,
                            "httpRequestFromUrl", String.class)
                    .because("Burp's httpRequestFromUrl starts from its browser template (Chrome User-Agent, "
                            + "Sec-Fetch-*, Accept: text/html and more), which then goes to the target; "
                            + "BareRequests.fromUrl starts from a request line and Host header only.");

    @ArchTest
    static final ArchRule probe_sessions_are_closed_only_through_session_cleanup =
            noClasses().that().doNotHaveFullyQualifiedName("com.mcpscanner.checks.shared.session.SessionCleanup")
                    .should().callMethod(com.mcpscanner.core.connection.HttpProbeSession.class, "close")
                    .because("a probe session's DELETE must still be sent after Scan is cancelled, and only "
                            + "SessionCleanup marks it as a cleanup send.");

    @ArchTest
    static final ArchRule widgets_are_state_and_config_agnostic =
            noClasses().that().resideInAPackage("com.mcpscanner.ui.widgets..")
                    .should().dependOnClassesThat().resideInAnyPackage(
                            "com.mcpscanner.ui.state..",
                            "com.mcpscanner.config..")
                    .because("widgets are reusable Swing building blocks; connection state and persisted "
                            + "settings are wired in by the panels that compose them.");

    @ArchTest
    static final ArchRule tooltips_are_set_only_through_tooltips =
            noClasses().that().doNotBelongToAnyOf(Tooltips.class)
                    .should().callMethodWhere(describe("a setToolTipText method",
                            call -> call.getTarget().getName().startsWith("setToolTipText")))
                    .orShould().accessTargetWhere(describe("a setToolTipText method reference",
                            access -> access.getTarget().getName().startsWith("setToolTipText")))
                    .because("Tooltips.set wraps long text into plain lines of readable width and stops server text rendering as HTML; "
                            + "a raw setToolTipText shows one screen-wide line and may render server text as HTML.");

    @ArchTest
    static final ArchRule dialogs_are_made_only_through_the_dialog_shell =
            noClasses().that().doNotBelongToAnyOf(DialogShell.class)
                    .should().dependOnClassesThat().areAssignableTo(JDialog.class)
                    .orShould().dependOnClassesThat().areAssignableTo(JOptionPane.class)
                    .because("every pop-up follows one pattern (question title, one sentence, details, warning only "
                            + "where something cannot be undone, labelled buttons on the right, Escape cancels); "
                            + "DialogShell owns it, so a dialog supplies text and data and never builds its own frame.");

    @ArchTest
    static final ArchRule swing_text_is_set_only_after_html_is_disabled =
            noClasses().that().doNotBelongToAnyOf(SwingHtmlGuard.class)
                    .should().accessTargetWhere(describe("a Swing label or button constructor that takes its text",
                            CodeHygieneTest::constructsSwingTextWithText))
                    .because("JLabel(text) and AbstractButton(text) build the HTML view, and start fetching <img> "
                            + "URLs, inside the constructor, before html.disable can be set; SwingHtmlGuard creates "
                            + "the component empty, disables HTML, then sets the text.");

    @ArchTest
    static final ArchRule text_components_disable_html_when_constructed =
            classes().that().areAssignableTo(JLabel.class).or().areAssignableTo(AbstractButton.class)
                    .and().resideInAPackage("com.mcpscanner..")
                    .should(disableHtmlInEveryConstructor())
                    .because("a label, button or cell renderer subclass shows whatever text it is later given; "
                            + "html.disable must be set before its first setText, so it is set when it is built.");

    private static ArchCondition<JavaClass> disableHtmlInEveryConstructor() {
        return new ArchCondition<>("call SwingHtmlGuard in every constructor") {
            @Override
            public void check(JavaClass type, ConditionEvents events) {
                type.getConstructors().forEach(constructor -> {
                    boolean guarded = constructor.getCallsFromSelf().stream().anyMatch(call ->
                            call.getTargetOwner().isEquivalentTo(SwingHtmlGuard.class)
                                    || delegatesToAGuardedConstructor(type, call));
                    events.add(new SimpleConditionEvent(constructor, guarded,
                            constructor.getFullName() + " does not call SwingHtmlGuard"));
                });
            }
        };
    }

    private static boolean delegatesToAGuardedConstructor(JavaClass type, JavaAccess<?> call) {
        JavaClass owner = call.getTargetOwner();
        boolean ownOrExtensionSuperclass = owner.equals(type)
                || type.getRawSuperclass().filter(owner::equals).isPresent()
                && owner.getPackageName().startsWith("com.mcpscanner");
        return ownOrExtensionSuperclass && call.getName().equals("<init>");
    }

    private static boolean constructsSwingTextWithText(JavaAccess<?> access) {
        return access.getTarget() instanceof AccessTarget.CodeUnitAccessTarget target
                && target.getName().equals("<init>")
                && isSwingTextComponent(target.getOwner())
                && target.getRawParameterTypes().stream().anyMatch(type -> type.isEquivalentTo(String.class));
    }

    private static boolean isSwingTextComponent(JavaClass owner) {
        return owner.getPackageName().equals("javax.swing")
                && (owner.isAssignableTo(JLabel.class) || owner.isAssignableTo(AbstractButton.class));
    }

    @ArchTest
    static final ArchRule tooltip_overrides_format_through_tooltips =
            methods().that().haveName("getToolTipText").and().haveRawParameterTypes(MouseEvent.class)
                    .should(formatThroughTooltips())
                    .because("a getToolTipText override bypasses Tooltips.set, so it must return Tooltips.text(...) "
                            + "to wrap and neutralise HTML the same way.");

    private static ArchCondition<JavaMethod> formatThroughTooltips() {
        return new ArchCondition<>("call Tooltips.text") {
            @Override
            public void check(JavaMethod method, ConditionEvents events) {
                boolean formats = method.getMethodCallsFromSelf().stream()
                        .anyMatch(call -> call.getTargetOwner().isEquivalentTo(Tooltips.class)
                                && call.getName().equals("text"));
                events.add(new SimpleConditionEvent(method, formats,
                        method.getFullName() + " does not call Tooltips.text"));
            }
        };
    }
}
