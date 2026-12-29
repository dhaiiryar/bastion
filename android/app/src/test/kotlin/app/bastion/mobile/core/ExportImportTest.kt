package app.bastion.mobile.core

import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class ExportImportTest {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    @Test
    fun readsBoundedUtf8AndRejectsOversizedFiles() {
        val sample = """{"format":"bastion.blocks","version":1,"blocks":[]}"""
        val ok = ExportImportSupport.readBoundedUtf8(ByteArrayInputStream(sample.toByteArray(Charsets.UTF_8)), 1024)
        assertEquals(sample, ok.getOrThrow())

        val tooBig = ByteArray(1025) { 'a'.code.toByte() }
        val err = ExportImportSupport.readBoundedUtf8(ByteArrayInputStream(tooBig), 1024)
        assertTrue(err.isFailure)
        assertTrue(err.exceptionOrNull()!!.message!!.contains("1024 bytes"))

        val invalidUtf8 = byteArrayOf(0xC3.toByte(), 0x28.toByte())
        val utf8Err = ExportImportSupport.readBoundedUtf8(ByteArrayInputStream(invalidUtf8), 1024)
        assertTrue(utf8Err.isFailure)
        assertTrue(utf8Err.exceptionOrNull()!!.message!!.contains("UTF-8"))
    }

    @Test
    fun decodesPreviewAndPlanDtosAndFormatsCounts() {
        val raw = """
            {
              "preview": {
                "mode": "replace",
                "duplicate_strategy": "update",
                "total_in_file": 2,
                "create_count": 1,
                "update_count": 0,
                "rename_count": 0,
                "skip_count": 0,
                "delete_count": 0,
                "rejected_count": 1,
                "can_apply": false,
                "warnings": ["Work: Password lock secret was stripped during export."],
                "items": [
                  {
                    "action": "create",
                    "block_id": "00000000-0000-0000-0000-000000000001",
                    "name": "Social",
                    "web_rule_count": 2,
                    "app_rule_count": 1,
                    "lock_label": "Timer until 2027-01-01T00:00:00Z"
                  },
                  {
                    "action": "reject",
                    "existing_id": "00000000-0000-0000-0000-000000000002",
                    "name": "Focus",
                    "web_rule_count": 1,
                    "app_rule_count": 0,
                    "lock_label": "Password (secret stripped)",
                    "reason": "deleting the block is not allowed: the block is password-locked"
                  }
                ]
              },
              "actions": [
                {
                  "kind": "reject",
                  "block_id": "00000000-0000-0000-0000-000000000002",
                  "name": "Focus",
                  "reason": "deleting the block is not allowed: the block is password-locked"
                }
              ]
            }
        """.trimIndent()

        val plan = json.decodeFromString<ImportPlanDto>(raw)
        assertFalse(plan.preview.canApply)
        assertEquals(1, plan.preview.createCount)
        assertEquals(1, plan.preview.rejectedCount)
        assertEquals("Blocked", ExportImportSupport.actionLabel("reject"))
        assertEquals("Keep both", ExportImportSupport.actionLabel("rename"))
        assertEquals("1 create · 1 blocked", ExportImportSupport.formatPreviewCounts(plan.preview))
        assertEquals("reject", plan.actions.single().kind)
    }

    @Test
    fun formatsAppliedSummaryAndErrorMessages() {
        val skippedOnly = ImportPreview(
            mode = "merge",
            duplicateStrategy = "skip",
            totalInFile = 1,
            createCount = 0,
            updateCount = 0,
            renameCount = 0,
            skipCount = 1,
            deleteCount = 0,
            rejectedCount = 0,
            canApply = true,
        )
        assertEquals("No changes applied (1 block skipped).", ExportImportSupport.formatAppliedSummary(skippedOnly))

        val created = skippedOnly.copy(createCount = 2, skipCount = 0)
        assertEquals("Imported: 2 create.", ExportImportSupport.formatAppliedSummary(created))
        assertEquals(
            "Invalid export JSON: unexpected EOF",
            ExportImportSupport.formatErrorMessage(IllegalArgumentException("invalid export JSON: unexpected EOF")),
        )
    }
}
