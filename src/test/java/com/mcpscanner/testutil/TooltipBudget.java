package com.mcpscanner.testutil;

public final class TooltipBudget {

    public static final int GLANCEABLE_CHARACTERS = 150;

    private TooltipBudget() {
    }

    public static String shownText(String tooltip) {
        return tooltip.replaceAll("<br>", " ").replaceAll("<[^>]+>", "")
                .replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    }

    public static boolean isGlanceable(String tooltip) {
        return tooltip == null || shownText(tooltip).length() <= GLANCEABLE_CHARACTERS;
    }
}
