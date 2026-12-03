package com.mcpscanner.mcp;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class ToolSafetyTest {

    @Test
    void minesAToolAnnotatedReadOnlyAndNotDestructive() {
        assertThat(ToolSafety.minable(tool("campaigns", annotations(true, null)), Set.of())).isTrue();
        assertThat(ToolSafety.minable(tool("campaigns", annotations(true, false)), Set.of())).isTrue();
    }

    @Test
    void neverMinesAReadOnlyToolThatIsAlsoMarkedDestructive() {
        assertThat(ToolSafety.minable(tool("get_campaign", annotations(true, true)), Set.of())).isFalse();
    }

    @Test
    void stillExcludesAToolAnnotatedReadOnlyButNamedLikeAWrite() {
        assertThat(ToolSafety.minable(tool("delete_campaign", annotations(true, null)), Set.of())).isFalse();
        assertThat(ToolSafety.minable(tool("updateCampaign", annotations(true, false)), Set.of())).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"get_campaign", "list-users", "searchDocs", "read_note", "fetch_page", "find_user",
            "describe_table", "show_order", "view_invoice", "query_logs", "count_items", "lookup_customer",
            "GetCampaign", "list"})
    void minesAnUnannotatedToolWhoseFirstNameTokenIsAReadVerb(String name) {
        assertThat(ToolSafety.minable(tool(name, ToolAnnotations.EMPTY), Set.of())).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"campaigns_get", "crm_list", "user_get", "notesSearch", "orders-count",
            "crm_target_lists_list"})
    void minesAnUnannotatedToolWhoseLastNameTokenIsAReadVerb(String name) {
        assertThat(ToolSafety.minable(tool(name, ToolAnnotations.EMPTY), Set.of())).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"get_or_create_user", "list_and_delete", "campaigns_update_get", "get_send_status",
            "delete_then_list", "set_and_get"})
    void neverMinesAnUnannotatedReadVerbToolThatAlsoNamesAWriteVerb(String name) {
        assertThat(ToolSafety.minable(tool(name, ToolAnnotations.EMPTY), Set.of())).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"campaigns", "campaigns_export", "export_report", "whoami", "delete_project",
            "getaway", "crm_list_target_lists", "user_get_profile"})
    void neverMinesAnUnannotatedToolWithoutALeadingOrTrailingReadVerb(String name) {
        assertThat(ToolSafety.minable(tool(name, ToolAnnotations.EMPTY), Set.of())).isFalse();
    }

    @Test
    void readOnlyFalseOrDestructiveExcludesEvenAReadVerbName() {
        assertThat(ToolSafety.minable(tool("get_campaign", annotations(false, null)), Set.of())).isFalse();
        assertThat(ToolSafety.minable(tool("get_campaign", annotations(null, true)), Set.of())).isFalse();
    }

    @Test
    void anOptInAllowsAnyToolByName() {
        Set<String> optIn = Set.of("delete_project", "get_campaign");

        assertThat(ToolSafety.minable(tool("delete_project", annotations(false, true)), optIn)).isTrue();
        assertThat(ToolSafety.minable(tool("get_campaign", annotations(null, true)), optIn)).isTrue();
    }

    @Test
    void readsOnlyExactlyTheToolsMinedWithoutAnOptIn() {
        List<McpToolDefinition> tools = List.of(tool("get_a", ToolAnnotations.EMPTY), tool("a_export",
                ToolAnnotations.EMPTY), tool("b", annotations(true, null)), tool("c", annotations(true, true)));

        assertThat(tools.stream().filter(ToolSafety::readsOnly).map(McpToolDefinition::name))
                .containsExactly("get_a", "b");
    }

    @Test
    void mayWriteUnlessExplicitlyReadOnlyWithNoWriteLikeNameOrDestructiveHint() {
        assertThat(ToolSafety.mayWrite(tool("get_a", annotations(true, null)))).isFalse();
        assertThat(ToolSafety.mayWrite(tool("get_a", ToolAnnotations.EMPTY))).isTrue();
        assertThat(ToolSafety.mayWrite(tool("delete_a", annotations(true, null)))).isTrue();
        assertThat(ToolSafety.mayWrite(tool("get_a", annotations(true, true)))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"delete_a", "archive_logs", "add"})
    void everyClassifierAgreesThatAWriteNamedToolAnnotatedReadOnlyMayWrite(String name) {
        McpToolDefinition claimsReadOnly = tool(name, annotations(true, null));

        assertThat(ToolSafety.mayWrite(claimsReadOnly)).isTrue();
        assertThat(ToolSafety.readsOnly(claimsReadOnly)).isFalse();
        assertThat(ToolSafety.harm(claimsReadOnly)).isNotEqualTo(ToolHarm.READ);
    }

    @ParameterizedTest
    @ValueSource(strings = {"delete_note", "updateCampaign", "send-email", "campaigns.create", "set_status",
            "reload_vault", "append_note", "copy_note", "enqueue_capture", "end_session", "replace_file",
            "lock_account", "unlock_door", "ban_user", "block_user", "close_issue", "accept_invite",
            "reject_request", "confirm_order", "approve_pr", "share_doc", "transition_issue", "process_payment",
            "checkout_cart", "deactivate_user", "activate_user", "assign_ticket", "revoke_token", "grant_role",
            "merge_branch", "publish_post", "cancel_order", "archive_repo", "restore_backup", "submit_form",
            "invite_member"})
    void namesSuggestingAWrite(String name) {
        assertThat(ToolSafety.nameSuggestsWrite(tool(name, ToolAnnotations.EMPTY))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"campaigns_get", "listNotes", "search_orders", "get_settings", "read_email",
            "list_processes", "get_blocks", "list_shares"})
    void namesNotSuggestingAWrite(String name) {
        assertThat(ToolSafety.nameSuggestsWrite(tool(name, ToolAnnotations.EMPTY))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"get_and_lock", "list_then_close", "approve_get", "get_share"})
    void neverMinesAReadVerbToolNamingANewWriteVerb(String name) {
        assertThat(ToolSafety.minable(tool(name, ToolAnnotations.EMPTY), Set.of())).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"fetch_and_wipe_cache", "get_and_truncate_logs", "lookup_and_email_user", "get_next_job",
            "get_login_code", "get_new_api_key", "read_and_ack_messages", "getAndDELETEUser", "get_and_DELETE_user",
            "get2delete_note", "getNote2Wipe", "get_otp", "consume_event", "get_and_pop_message", "dequeue_job",
            "get_and_claim_task", "rotate_key", "get_regenerated_key_regenerate", "issue_token", "mint_token",
            "get_and_acknowledge", "flush_get", "renew_lease_get", "get_then_notify", "invalidate_session_get",
            "get_and_redeem_code", "email_get", "lookup_or_mail_user"})
    void neverReadsOnlyAnUnannotatedReadNamedToolThatAlsoNamesAWriteVerb(String name) {
        assertThat(ToolSafety.readsOnly(tool(name, ToolAnnotations.EMPTY))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"read_email", "get_issue", "list_issues", "get_user_email", "get_claim", "get_news",
            "get_popular_items", "list_sms", "get_lease", "get_deposit"})
    void aNounThatCanBeAVerbAfterAReadVerbStillReadsOnly(String name) {
        assertThat(ToolSafety.readsOnly(tool(name, ToolAnnotations.EMPTY))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"get_note_d\u0435lete", "get_n\u043Ete", "list_caf\u00E9s"})
    void aNameWithANonAsciiLetterNeverReadsAsReadOnly(String name) {
        assertThat(ToolSafety.readsOnly(tool(name, ToolAnnotations.EMPTY))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"wipe_all_users", "truncate_logs", "get_and_purge"})
    void aToolAnnotatedReadOnlyButNamingADestructiveVerbNeedsOptIn(String name) {
        McpToolDefinition claimsReadOnly = tool(name, annotations(true, null));

        assertThat(ToolSafety.readsOnly(claimsReadOnly)).isFalse();
        assertThat(ToolSafety.harm(claimsReadOnly)).isEqualTo(ToolHarm.DESTRUCTIVE);
    }

    private static McpToolDefinition tool(String name, ToolAnnotations annotations) {
        return new McpToolDefinition(name, "", "{\"type\":\"object\"}", List.of(), annotations);
    }

    private static ToolAnnotations annotations(Boolean readOnly, Boolean destructive) {
        return new ToolAnnotations(null, readOnly, destructive, null, null);
    }
}
