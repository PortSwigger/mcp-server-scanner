package com.mcpscanner.access;

public enum AccessFilter {
    ALL("All items") {
        @Override
        public boolean shows(AccessResult result) {
            return true;
        }
    },
    PROBLEMS("Problems only") {
        @Override
        public boolean shows(AccessResult result) {
            return result.problem();
        }
    },
    NOT_CHECKED("Not checked") {
        @Override
        public boolean shows(AccessResult result) {
            return result == AccessResult.NOT_CHECKED;
        }
    };

    private final String label;

    AccessFilter(String label) {
        this.label = label;
    }

    public abstract boolean shows(AccessResult result);

    @Override
    public String toString() {
        return label;
    }
}
