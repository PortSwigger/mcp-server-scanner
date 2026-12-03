package com.mcpscanner.ui.widgets;

import org.junit.jupiter.api.Test;

import javax.swing.JButton;
import javax.swing.JPanel;
import java.awt.Container;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class WrapLayoutTest {

    private static final int NARROW = 150;
    private static final int WIDE = 600;

    private final List<Container> relayouts = new ArrayList<>();
    private final WrapLayout layout = new WrapLayout(FlowLayout.LEADING, 4, 2, relayouts::add);
    private final JPanel row = rowOfThreeButtons();
    private final int oneRow = oneRowHeight();

    @Test
    void aRowGivenLessHeightThanItsWrappedLinesNeedAsksToBeLaidOutAgain() {
        layOutAt(WIDE, oneRow);
        relayouts.clear();

        layOutAt(NARROW, oneRow);

        assertThat(relayouts).containsExactly(row);
    }

    @Test
    void aRowThatWrapsAsksItsContainersToRecomputeEvenWhenItAlreadyHasTheHeightItNeeds() {
        layOutAt(WIDE, oneRow);
        relayouts.clear();

        layOutAt(NARROW, heightAt(NARROW));

        assertThat(relayouts).as("a parent sized from the old one-line height must be told").containsExactly(row);
    }

    @Test
    void aRowThatUnwrapsAsksItsContainersToGiveTheHeightBack() {
        layOutAt(NARROW, heightAt(NARROW));
        relayouts.clear();

        layOutAt(WIDE, oneRow);

        assertThat(relayouts).containsExactly(row);
    }

    @Test
    void aHeightRequestedEarlierButNeverGrantedIsRequestedAgainWhenTheRowWrapsAgain() {
        layOutAt(NARROW, oneRow);
        layOutAt(WIDE, oneRow);
        relayouts.clear();

        layOutAt(NARROW, oneRow);

        assertThat(relayouts).containsExactly(row);
    }

    @Test
    void aRowWhoseLinesDoNotChangeAsksNoMore() {
        layOutAt(NARROW, oneRow);
        relayouts.clear();

        layOutAt(NARROW, oneRow);
        layOutAt(NARROW, oneRow);

        assertThat(relayouts).isEmpty();
    }

    @Test
    void atEveryWidthThePreferredHeightHoldsEveryLineFlowLayoutDraws() {
        for (int width = 60; width <= WIDE; width++) {
            int preferred = heightAt(width);
            layOutAt(width, preferred);
            int lowest = java.util.Arrays.stream(row.getComponents())
                    .mapToInt(component -> component.getY() + component.getHeight()).max().orElse(0);
            assertThat(lowest).as("bottom of the last line at %d px", width)
                    .isLessThanOrEqualTo(preferred - row.getInsets().bottom);
        }
    }

    private JPanel rowOfThreeButtons() {
        JPanel panel = new JPanel(layout);
        for (int index = 0; index < 3; index++) {
            panel.add(new JButton("Button " + index));
        }
        return panel;
    }

    private int oneRowHeight() {
        return heightAt(WIDE);
    }

    private int heightAt(int width) {
        row.setSize(width, 1);
        return layout.preferredLayoutSize(row).height;
    }

    private void layOutAt(int width, int height) {
        row.setSize(width, height);
        layout.layoutContainer(row);
    }
}
