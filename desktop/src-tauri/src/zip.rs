//! Writes a small ZIP archive in memory. The error report needs nothing else of the format, so this uses the crates
//! that were in Cargo.lock anyway instead of adding a ZIP library to an elevated program.

use flate2::{Compression, Crc, write::DeflateEncoder};
use std::io::{self, Write};

/// Local time as year, month, day, hour, minute and second.
pub type Stamp = [u16;6];

fn number(value: usize) -> io::Result<u32> { value.try_into().map_err(|_| io::Error::other("Arşiv çok büyük.")) }

/// Archives `files` (ASCII name and content) in order.
pub fn archive(files: &[(&str,&[u8])], stamp: Stamp) -> io::Result<Vec<u8>> {
    let [year, month, day, hour, minute, second] = stamp;
    let time = hour << 11 | minute << 5 | second / 2;
    let date = year.saturating_sub(1980) << 9 | month << 5 | day;
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for (name, content) in files {
        if !name.is_ascii() || name.len() > 100 { return Err(io::Error::other("Geçersiz arşiv adı.")); }
        let mut encoder = DeflateEncoder::new(Vec::new(),Compression::default());
        encoder.write_all(content)?;
        let packed = encoder.finish()?;
        let mut crc = Crc::new();
        crc.update(content);
        // The fields that the local header and the directory share: version 2.0, no flags, deflate.
        let mut common = Vec::new();
        for value in [20u16,0,8,time,date] { common.extend(value.to_le_bytes()); }
        for value in [crc.sum(),number(packed.len())?,number(content.len())?] { common.extend(value.to_le_bytes()); }
        common.extend((name.len() as u16).to_le_bytes());
        common.extend(0u16.to_le_bytes());

        let offset = number(out.len())?;
        out.extend(b"PK\x03\x04");
        out.extend(&common);
        out.extend(name.as_bytes());
        out.extend(&packed);

        directory.extend(b"PK\x01\x02");
        directory.extend(20u16.to_le_bytes());
        directory.extend(&common);
        // No comment, first disk, no attributes.
        directory.extend([0;10]);
        directory.extend(offset.to_le_bytes());
        directory.extend(name.as_bytes());
    }
    let start = number(out.len())?;
    let count = u16::try_from(files.len()).map_err(io::Error::other)?;
    out.extend(&directory);
    out.extend(b"PK\x05\x06");
    out.extend([0;4]);
    for _ in 0..2 { out.extend(count.to_le_bytes()); }
    out.extend(number(directory.len())?.to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend([0;2]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::DeflateDecoder;
    use std::io::Read;

    #[test]
    fn files_can_be_read_back() {
        let long = "satır\n".repeat(5000);
        let files = [("a.txt","çığ".as_bytes()),("bos.json",&b""[..]),("uzun.txt",long.as_bytes())];
        let data = archive(&files,[2026,12,28,14,30,59]).unwrap();
        assert!(data.len() < long.len());
        let short = |at: usize| u16::from_le_bytes([data[at],data[at+1]]) as usize;
        let int = |at: usize| u32::from_le_bytes(data[at..at+4].try_into().unwrap()) as usize;
        let end = data.len() - 22;
        assert_eq!(&data[end..end+4],b"PK\x05\x06");
        assert_eq!((short(end+8),short(end+10)),(3,3));
        let mut entry = int(end+16);
        assert_eq!(entry + int(end+12),end);
        for (name, content) in files {
            assert_eq!(&data[entry..entry+4],b"PK\x01\x02");
            assert_eq!(&data[entry+46..entry+46+short(entry+28)],name.as_bytes());
            let (local, packed) = (int(entry+42),int(entry+20));
            assert_eq!(&data[local..local+4],b"PK\x03\x04");
            assert_eq!(&data[local+4..local+30],&data[entry+6..entry+32]);
            let start = local + 30 + name.len();
            let mut unpacked = Vec::new();
            DeflateDecoder::new(&data[start..start+packed]).read_to_end(&mut unpacked).unwrap();
            assert_eq!(unpacked,content);
            assert_eq!(int(entry+24),content.len());
            entry += 46 + name.len();
        }
        assert_eq!(entry,end);
    }
}
