use super::{DirectoryError, Pe, PeWidth};

/// Integer fields in file order. Shorter versions omit later fields entirely.
/// Pointer values are preferred virtual addresses, never dereferenced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeLoadConfig<'a> {
    pub fields: Vec<(&'static str, u64)>,
    /// Bytes inside Size following the last known field.
    pub extension: &'a [u8],
}

impl Pe {
    pub fn load_config<'a>(
        &self,
        bytes: &'a [u8],
    ) -> Result<Option<PeLoadConfig<'a>>, DirectoryError> {
        let Some(data) = self.directory_bytes(bytes, 10)? else {
            return Ok(None);
        };
        let invalid = DirectoryError::Malformed("invalid load configuration size");
        let size = u32::from_le_bytes(data.first_chunk().copied().ok_or(invalid.clone())?) as usize;
        let wide = self.width == PeWidth::Pe32Plus;
        let ptr = if wide { 8 } else { 4 };
        // Original structure ends at EditList. Later revisions append fields.
        if size < 32 + 7 * ptr || size > data.len() {
            return Err(invalid);
        }
        let mut remaining = &data[..size];
        let mut fields = Vec::new();
        let mut read = |name, width| {
            if !remaining.is_empty() {
                let (field, tail) =
                    remaining
                        .split_at_checked(width)
                        .ok_or(DirectoryError::Malformed(
                            "partial load configuration field",
                        ))?;
                let mut value = [0; 8];
                value[..width].copy_from_slice(field);
                fields.push((name, u64::from_le_bytes(value)));
                remaining = tail;
            }
            Ok::<_, DirectoryError>(())
        };
        read("size", 4)?;
        read("timestamp", 4)?;
        read("major_version", 2)?;
        read("minor_version", 2)?;
        read("global_flags_clear", 4)?;
        read("global_flags_set", 4)?;
        read("critical_section_default_timeout", 4)?;
        read("decommit_free_block_threshold", ptr)?;
        read("decommit_total_free_threshold", ptr)?;
        read("lock_prefix_table", ptr)?;
        read("maximum_allocation_size", ptr)?;
        read("virtual_memory_threshold", ptr)?;
        if wide {
            read("process_affinity_mask", ptr)?;
            read("process_heap_flags", 4)?;
        } else {
            read("process_heap_flags", 4)?;
            read("process_affinity_mask", ptr)?;
        }
        read("csd_version", 2)?;
        read("dependent_load_flags", 2)?;
        read("edit_list", ptr)?;
        read("security_cookie", ptr)?;
        read("se_handler_table", ptr)?;
        read("se_handler_count", ptr)?;
        read("guard_cf_check_function_pointer", ptr)?;
        read("guard_cf_dispatch_function_pointer", ptr)?;
        read("guard_cf_function_table", ptr)?;
        read("guard_cf_function_count", ptr)?;
        read("guard_flags", 4)?;
        read("code_integrity_flags", 2)?;
        read("code_integrity_catalog", 2)?;
        read("code_integrity_catalog_offset", 4)?;
        read("code_integrity_reserved", 4)?;
        read("guard_address_taken_iat_entry_table", ptr)?;
        read("guard_address_taken_iat_entry_count", ptr)?;
        read("guard_long_jump_target_table", ptr)?;
        read("guard_long_jump_target_count", ptr)?;
        read("dynamic_value_reloc_table", ptr)?;
        read("chpe_metadata_pointer", ptr)?;
        read("guard_rf_failure_routine", ptr)?;
        read("guard_rf_failure_routine_function_pointer", ptr)?;
        read("dynamic_value_reloc_table_offset", 4)?;
        read("dynamic_value_reloc_table_section", 2)?;
        read("reserved2", 2)?;
        read("guard_rf_verify_stack_pointer_function_pointer", ptr)?;
        read("hot_patch_table_offset", 4)?;
        read("reserved3", 4)?;
        read("enclave_configuration_pointer", ptr)?;
        read("volatile_metadata_pointer", ptr)?;
        read("guard_eh_continuation_table", ptr)?;
        read("guard_eh_continuation_count", ptr)?;
        read("guard_xfg_check_function_pointer", ptr)?;
        read("guard_xfg_dispatch_function_pointer", ptr)?;
        read("guard_xfg_table_dispatch_function_pointer", ptr)?;
        read("cast_guard_os_determined_failure_mode", ptr)?;
        read("guard_memcpy_function_pointer", ptr)?;
        read("uma_function_pointers", ptr)?;
        Ok(Some(PeLoadConfig {
            fields,
            extension: remaining,
        }))
    }
}
