package com.mcpscanner.ui.access;

import com.mcpscanner.testutil.OffscreenLayout;
import com.mcpscanner.testutil.OffscreenRender;

import com.formdev.flatlaf.FlatDarkLaf;
import com.formdev.flatlaf.FlatLightLaf;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.swing.JScrollPane;
import javax.swing.LookAndFeel;
import javax.swing.UIManager;
import java.awt.Point;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import static com.mcpscanner.ui.access.AccessPanelFixture.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

@Tag(AccessPanelRenders.UI_RENDER)
class AccessPanelRenders {

    static final String UI_RENDER = "ui-render";
    private static final Path OUTPUT = Path.of(System.getProperty("uiRenders.dir", "build/ui-renders"));
    private static final int HEIGHT = 560;
    private static final List<Integer> WIDTHS = List.of(700, 1000, 1600);
    private static final int SELECTED_COLUMN = 3;

    private LookAndFeel original;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        original = UIManager.getLookAndFeel();
    }

    @AfterEach
    void restore() throws Exception {
        onEdt(() -> {
            UIManager.setLookAndFeel(original);
            return null;
        });
    }

    static Stream<Arguments> matrixRenders() {
        return Stream.of(false, true).flatMap(dark -> WIDTHS.stream().flatMap(width -> Stream.concat(
                Stream.of(1, 3, 8).flatMap(identities -> Stream.of(false, true).map(longNames ->
                        new MatrixScene(identities, longNames))),
                Stream.of(new MatrixScene(3, true, true), new MatrixScene(14, true)))
                .map(scene -> Arguments.of(dark, width, scene))));
    }

    @ParameterizedTest(name = "check access, dark={0}, {1} px, {2}")
    @MethodSource("matrixRenders")
    void rendersTheCheckAccessTable(boolean dark, int width, MatrixScene scene) throws Exception {
        try (AccessPanelFixture fixture = scene.fixture()) {
            Path file = OUTPUT.resolve("check-access").resolve(String.format("%s-%d-%dids-%s%s.png",
                    theme(dark), width, scene.identities(), scene.longNames() ? "long" : "short",
                    scene.problems() ? "-problems" : ""));
            assertThat(onEdt(() -> {
                UIManager.setLookAndFeel(dark ? new FlatDarkLaf() : new FlatLightLaf());
                return OffscreenRender.write(scene.open(fixture), width, HEIGHT, file);
            })).exists();
        }
    }

    @ParameterizedTest(name = "check access with one long item, dark={0}, {1} px")
    @MethodSource("selectedMatrixRenders")
    void rendersOneLongItemCutInTheMiddle(boolean dark, int width) throws Exception {
        try (AccessPanelFixture fixture = MatrixScene.tenToolsAndOneLongResource()) {
            Path file = OUTPUT.resolve("check-access").resolve(String.format("%s-%d-one-long-item.png", theme(dark),
                    width));
            assertThat(onEdt(() -> {
                UIManager.setLookAndFeel(dark ? new FlatDarkLaf() : new FlatLightLaf());
                return OffscreenRender.write(fixture.panel(), width, HEIGHT, file);
            })).exists();
        }
    }

    static Stream<Arguments> selectedMatrixRenders() {
        return Stream.of(false, true).flatMap(dark -> WIDTHS.stream().map(width -> Arguments.of(dark, width)));
    }

    @ParameterizedTest(name = "check access with a selected cell, dark={0}, {1} px")
    @MethodSource("selectedMatrixRenders")
    void rendersTheCheckAccessDetailPane(boolean dark, int width) throws Exception {
        try (AccessPanelFixture fixture = new MatrixScene(3, false).fixture()) {
            Path file = OUTPUT.resolve("check-access").resolve(String.format("%s-%d-selected.png", theme(dark), width));
            assertThat(onEdt(() -> {
                UIManager.setLookAndFeel(dark ? new FlatDarkLaf() : new FlatLightLaf());
                fixture.panel().matrixView().tables().select(0, SELECTED_COLUMN);
                return OffscreenRender.write(fixture.panel(), width, HEIGHT, file);
            })).exists();
        }
    }

    @ParameterizedTest(name = "check access scrolled sideways, dark={0}")
    @ValueSource(booleans = {false, true})
    void rendersTheCheckAccessTableScrolledSideways(boolean dark) throws Exception {
        MatrixScene scene = new MatrixScene(14, true);
        try (AccessPanelFixture fixture = scene.fixture()) {
            Path file = OUTPUT.resolve("check-access").resolve(theme(dark) + "-700-14ids-long-scrolled.png");
            assertThat(onEdt(() -> {
                UIManager.setLookAndFeel(dark ? new FlatDarkLaf() : new FlatLightLaf());
                AccessPanel panel = OffscreenLayout.layOut(scene.open(fixture), 700, HEIGHT);
                panel.matrixView().tables().select(1, SELECTED_COLUMN + 8);
                JScrollPane pane = panel.matrixView().tables().scrollPane();
                pane.getViewport().setViewPosition(new Point(pane.getHorizontalScrollBar().getMaximum(), 0));
                return OffscreenRender.write(panel, 700, HEIGHT, file);
            })).exists();
        }
    }

    static Stream<Arguments> collectIdsRenders() {
        return Stream.of(false, true).flatMap(dark -> WIDTHS.stream().flatMap(width -> Stream.of(
                new CollectIdsScene(false, false), new CollectIdsScene(true, false), new CollectIdsScene(true, true))
                .map(scene -> Arguments.of(dark, width, scene))));
    }

    @ParameterizedTest(name = "collect IDs, dark={0}, {1} px, {2}")
    @MethodSource("collectIdsRenders")
    void rendersTheCollectIdsSubTab(boolean dark, int width, CollectIdsScene scene) throws Exception {
        onEdt(() -> {
            UIManager.setLookAndFeel(dark ? new FlatDarkLaf() : new FlatLightLaf());
            return null;
        });
        try (CollectIdsScene.Opened opened = scene.open()) {
            Path file = OUTPUT.resolve("collect-ids").resolve(String.format("%s-%d-%s.png", theme(dark), width,
                    scene.toString().replace(", ", "-").replace(' ', '-')));
            assertThat(onEdt(() -> OffscreenRender.write(opened.panel(), width, HEIGHT, file))).exists();
        }
    }

    static String theme(boolean dark) {
        return dark ? "dark" : "light";
    }
}
