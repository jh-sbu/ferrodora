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

/// Counted load configuration tables contain 32-bit RVAs even in PE32+.
/// Guard CF entries can append flag bytes to each RVA.
#[derive(Debug, PartialEq, Eq)]
pub struct PeLoadTable<'a> {
    pub name: &'static str,
    pub rva: u32,
    stride: usize,
    data: &'a [u8],
}

impl<'a> PeLoadTable<'a> {
    pub fn entries(&self) -> impl ExactSizeIterator<Item = (u32, &'a [u8])> {
        self.data
            .chunks_exact(self.stride)
            .map(|row| (u32::from_le_bytes(row[..4].try_into().unwrap()), &row[4..]))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct PeLoadTables<'a> {
    pub tables: Vec<PeLoadTable<'a>>,
    pub lock_prefixes: Vec<u64>,
    pub dynamic_relocations: Vec<PeDynamicRelocation<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PeDynamicRelocation<'a> {
    pub symbol: u64,
    /// V2 header fields after Symbol, empty for V1.
    pub header_tail: &'a [u8],
    /// Symbol-specific fixup data.
    pub fixups: &'a [u8],
}

fn read_pointer(data: &[u8], ptr: usize) -> u64 {
    let mut buf = [0; 8];
    buf[..ptr].copy_from_slice(&data[..ptr]);
    u64::from_le_bytes(buf)
}

impl Pe {
    fn config_rva(&self, va: u64) -> Result<u32, DirectoryError> {
        va.checked_sub(self.image_base)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(DirectoryError::Malformed("invalid load configuration VA"))
    }

    /// Resolve nested tables separately so a bad pointer cannot hide the flat fields.
    pub fn load_config_tables<'a>(
        &self,
        bytes: &'a [u8],
    ) -> Result<Option<PeLoadTables<'a>>, DirectoryError> {
        let Some(config) = self.load_config(bytes)? else {
            return Ok(None);
        };
        let field = |key: &str| {
            config
                .fields
                .iter()
                .find(|(name, _)| *name == key)
                .map_or(0, |f| f.1)
        };
        let invalid = DirectoryError::Malformed("invalid load configuration table");
        let mut tables = Vec::new();
        let extra = (field("guard_flags") >> 28) as u32;
        for (name, count_key, padding) in [
            ("se_handler_table", "se_handler_count", 0),
            ("guard_cf_function_table", "guard_cf_function_count", extra),
            (
                "guard_address_taken_iat_entry_table",
                "guard_address_taken_iat_entry_count",
                0,
            ),
            (
                "guard_long_jump_target_table",
                "guard_long_jump_target_count",
                0,
            ),
            (
                "guard_eh_continuation_table",
                "guard_eh_continuation_count",
                0,
            ),
        ] {
            let va = field(name);
            let count = field(count_key);
            if count == 0 {
                continue;
            }
            if va == 0 {
                return Err(invalid);
            }
            let rva = self.config_rva(va)?;
            let stride = 4 + padding;
            let len = u32::try_from(count)
                .ok()
                .and_then(|n| n.checked_mul(stride))
                .ok_or_else(|| invalid.clone())?;
            tables.push(PeLoadTable {
                name,
                rva,
                stride: stride as usize,
                data: self.rva_bytes(bytes, rva, len)?,
            });
        }
        let ptr = if self.width == PeWidth::Pe32 { 4 } else { 8 };
        let mut lock_prefixes = Vec::new();
        let lock = field("lock_prefix_table");
        if lock != 0 {
            let start = self.config_rva(lock)?;
            let mut len = 0u32;
            loop {
                len = len.checked_add(ptr as u32).ok_or_else(|| invalid.clone())?;
                let data = self.rva_bytes(bytes, start, len)?;
                let value = read_pointer(&data[data.len() - ptr..], ptr);
                if value == 0 {
                    break;
                }
                lock_prefixes.push(value);
            }
        }
        let dynamic_relocations = self.dynamic_relocations(bytes, field)?;
        Ok(Some(PeLoadTables {
            tables,
            lock_prefixes,
            dynamic_relocations,
        }))
    }

    fn dynamic_relocations<'a>(
        &self,
        bytes: &'a [u8],
        field: impl Fn(&str) -> u64,
    ) -> Result<Vec<PeDynamicRelocation<'a>>, DirectoryError> {
        let invalid = DirectoryError::Malformed("invalid dynamic relocation table");
        let ptr = if self.width == PeWidth::Pe32 { 4 } else { 8 };
        let mut dynamic_relocations = Vec::new();
        let section = field("dynamic_value_reloc_table_section") as usize;
        let offset = field("dynamic_value_reloc_table_offset") as u32;
        let va = field("dynamic_value_reloc_table");
        let dynamic = if section != 0 {
            let layout = self
                .sections
                .get(section - 1)
                .and_then(|s| self.effective_section_layout(s))
                .ok_or_else(|| invalid.clone())?;
            Some((
                layout
                    .virtual_address
                    .checked_add(offset)
                    .ok_or_else(|| invalid.clone())?,
                layout.virtual_size.saturating_sub(offset),
            ))
        } else if va != 0 {
            Some((self.config_rva(va)?, u32::MAX))
        } else {
            None
        };
        if let Some((rva, limit)) = dynamic {
            let word = |data: &[u8]| u32::from_le_bytes(data[..4].try_into().unwrap());
            let h = self.rva_bytes(bytes, rva, 8)?;
            let version = word(h);
            let len = word(&h[4..])
                .checked_add(8)
                .filter(|&n| n <= limit)
                .ok_or_else(|| invalid.clone())?;
            let mut data = &self.rva_bytes(bytes, rva, len)?[8..];
            let symbol_offset = match version {
                1 => 0,
                2 => 8,
                _ => {
                    return Err(DirectoryError::Malformed(
                        "unsupported dynamic relocation version",
                    ));
                }
            };
            while !data.is_empty() {
                let min = if version == 1 { ptr + 4 } else { ptr + 16 };
                if data.len() < min {
                    return Err(invalid);
                }
                let (header, size) = if version == 1 {
                    (min, word(&data[ptr..]))
                } else {
                    (word(data) as usize, word(&data[4..]))
                };
                if header < min {
                    return Err(invalid);
                }
                let (head, tail) = data
                    .split_at_checked(header)
                    .ok_or_else(|| invalid.clone())?;
                let (fixups, rest) = tail
                    .split_at_checked(size as usize)
                    .ok_or_else(|| invalid.clone())?;
                dynamic_relocations.push(PeDynamicRelocation {
                    symbol: read_pointer(&head[symbol_offset..], ptr),
                    header_tail: if version == 1 { &[] } else { &head[8 + ptr..] },
                    fixups,
                });
                data = rest;
            }
        }
        Ok(dynamic_relocations)
    }
}
