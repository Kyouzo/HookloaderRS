//! Minimal read-only PE reader: enough to place the image, nothing more.

use std::fmt;

const DOS_SIGNATURE: u16 = 0x5A4D; // "MZ"
const NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x020B;
const MACHINE_AMD64: u16 = 0x8664;

const FILE_HEADER_SIZE: usize = 20;
const SECTION_HEADER_SIZE: usize = 40;

#[derive(Debug)]
pub enum PeError {
    Truncated,
    BadDosSignature,
    BadNtSignature,
    NotPe32Plus,
    NotAmd64,
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            PeError::Truncated => "file is truncated or not a PE image",
            PeError::BadDosSignature => "invalid DOS signature",
            PeError::BadNtSignature => "invalid NT signature",
            PeError::NotPe32Plus => "image is not PE32+",
            PeError::NotAmd64 => "image is not x64",
        };
        f.write_str(text)
    }
}

impl std::error::Error for PeError {}

#[derive(Debug, Clone, Copy)]
pub struct Section {
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
}

pub struct Pe<'a> {
    data: &'a [u8],
    nt: usize,
    optional: usize,
    section_table: usize,
}

fn u16_at(data: &[u8], offset: usize) -> Result<u16, PeError> {
    data.get(offset..offset + 2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
        .ok_or(PeError::Truncated)
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32, PeError> {
    data.get(offset..offset + 4)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        .ok_or(PeError::Truncated)
}

fn u64_at(data: &[u8], offset: usize) -> Result<u64, PeError> {
    let low = u32_at(data, offset)? as u64;
    let high = u32_at(data, offset + 4)? as u64;
    Ok(low | (high << 32))
}

impl<'a> Pe<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, PeError> {
        if u16_at(data, 0)? != DOS_SIGNATURE {
            return Err(PeError::BadDosSignature);
        }

        let nt = u32_at(data, 0x3C)? as usize;
        if u32_at(data, nt)? != NT_SIGNATURE {
            return Err(PeError::BadNtSignature);
        }

        let optional = nt + 4 + FILE_HEADER_SIZE;
        if u16_at(data, optional)? != OPTIONAL_MAGIC_PE32_PLUS {
            return Err(PeError::NotPe32Plus);
        }
        if u16_at(data, nt + 4)? != MACHINE_AMD64 {
            return Err(PeError::NotAmd64);
        }

        let size_of_optional_header = u16_at(data, nt + 4 + 16)? as usize;
        let section_table = optional + size_of_optional_header;

        Ok(Self {
            data,
            nt,
            optional,
            section_table,
        })
    }

    /// File offset of the `IMAGE_NT_HEADERS64` signature.
    pub fn nt_offset(&self) -> usize {
        self.nt
    }

    pub fn image_base(&self) -> Result<u64, PeError> {
        u64_at(self.data, self.optional + 24)
    }

    /// Exposed for completeness; the stub reads the entry point in the target.
    #[allow(dead_code)]
    pub fn entry_point(&self) -> Result<u32, PeError> {
        u32_at(self.data, self.optional + 16)
    }

    pub fn size_of_image(&self) -> Result<usize, PeError> {
        Ok(u32_at(self.data, self.optional + 56)? as usize)
    }

    pub fn size_of_headers(&self) -> Result<usize, PeError> {
        Ok(u32_at(self.data, self.optional + 60)? as usize)
    }

    pub fn section_count(&self) -> Result<usize, PeError> {
        Ok(u16_at(self.data, self.nt + 4 + 2)? as usize)
    }

    pub fn section(&self, index: usize) -> Result<Section, PeError> {
        let base = self.section_table + index * SECTION_HEADER_SIZE;
        Ok(Section {
            virtual_address: u32_at(self.data, base + 12)?,
            size_of_raw_data: u32_at(self.data, base + 16)?,
            pointer_to_raw_data: u32_at(self.data, base + 20)?,
        })
    }

    /// View of a section's raw bytes inside the file image.
    pub fn section_data(&self, section: Section) -> Result<&'a [u8], PeError> {
        let start = section.pointer_to_raw_data as usize;
        let end = start + section.size_of_raw_data as usize;
        self.data.get(start..end).ok_or(PeError::Truncated)
    }
}
