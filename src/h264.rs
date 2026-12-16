//! H.264 bitstream helpers: Annex-B splitting, AVCC conversion, avcC records.

/// Split an Annex-B buffer into NAL units (without start codes).
pub fn split_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut nals = Vec::with_capacity(starts.len());
    for (k, &s) in starts.iter().enumerate() {
        let mut e = if k + 1 < starts.len() { starts[k + 1] - 3 } else { data.len() };
        // Trailing zero belongs to a 4-byte start code of the next NAL.
        while e > s && data[e - 1] == 0 {
            e -= 1;
        }
        if e > s {
            nals.push(&data[s..e]);
        }
    }
    nals
}

pub fn nal_type(nal: &[u8]) -> u8 {
    nal.first().map(|b| b & 0x1f).unwrap_or(0)
}

pub const NAL_IDR: u8 = 5;
pub const NAL_SPS: u8 = 7;
pub const NAL_PPS: u8 = 8;
pub const NAL_AUD: u8 = 9;

/// One encoded picture.
#[derive(Debug, Clone, Default)]
pub struct AccessUnit {
    pub sps: Option<Vec<u8>>,
    pub pps: Option<Vec<u8>>,
    /// Slice and SEI NALs, without parameter sets or AUDs.
    pub nals: Vec<Vec<u8>>,
    pub keyframe: bool,
}

impl AccessUnit {
    /// Build from the NALs of one picture (Annex-B payload of an encoder packet).
    pub fn from_annexb(data: &[u8]) -> Self {
        let mut au = AccessUnit::default();
        for nal in split_nals(data) {
            match nal_type(nal) {
                NAL_SPS => au.sps = Some(nal.to_vec()),
                NAL_PPS => au.pps = Some(nal.to_vec()),
                NAL_AUD => {}
                t => {
                    if t == NAL_IDR {
                        au.keyframe = true;
                    }
                    au.nals.push(nal.to_vec());
                }
            }
        }
        au
    }

    /// Length-prefixed (4-byte big-endian) NAL units.
    pub fn to_avcc(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.nals.iter().map(|n| n.len() + 4).sum());
        for n in &self.nals {
            out.extend_from_slice(&(n.len() as u32).to_be_bytes());
            out.extend_from_slice(n);
        }
        out
    }
}

/// Split a whole Annex-B stream into access units, using AUD NALs as delimiters.
pub fn split_access_units(data: &[u8]) -> Vec<AccessUnit> {
    let mut aus = Vec::new();
    let mut cur = AccessUnit::default();
    let mut has_slice = false;
    for nal in split_nals(data) {
        match nal_type(nal) {
            NAL_AUD => {
                if has_slice {
                    aus.push(std::mem::take(&mut cur));
                    has_slice = false;
                }
            }
            NAL_SPS => cur.sps = Some(nal.to_vec()),
            NAL_PPS => cur.pps = Some(nal.to_vec()),
            t => {
                if t == NAL_IDR {
                    cur.keyframe = true;
                }
                if (1..=5).contains(&t) {
                    has_slice = true;
                }
                cur.nals.push(nal.to_vec());
            }
        }
    }
    if has_slice {
        aus.push(cur);
    }
    aus
}

/// AVCDecoderConfigurationRecord with one SPS and one PPS.
pub fn avcc_record(sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut v = vec![1, sps[1], sps[2], sps[3], 0xff, 0xe1];
    v.extend_from_slice(&(sps.len() as u16).to_be_bytes());
    v.extend_from_slice(sps);
    v.push(1);
    v.extend_from_slice(&(pps.len() as u16).to_be_bytes());
    v.extend_from_slice(pps);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_and_groups() {
        let s = [
            0, 0, 0, 1, 0x09, 0xf0, // AUD
            0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28, // SPS
            0, 0, 1, 0x68, 0xee, // PPS
            0, 0, 1, 0x65, 0x88, 0x84, // IDR
            0, 0, 0, 1, 0x09, 0xf0, // AUD
            0, 0, 1, 0x41, 0x9a, // P
        ];
        let aus = split_access_units(&s);
        assert_eq!(aus.len(), 2);
        assert!(aus[0].keyframe);
        assert_eq!(aus[0].sps.as_deref(), Some(&[0x67, 0x64, 0x00, 0x28][..]));
        assert_eq!(aus[0].to_avcc(), vec![0, 0, 0, 3, 0x65, 0x88, 0x84]);
        assert!(!aus[1].keyframe);
        let rec = avcc_record(aus[0].sps.as_ref().unwrap(), aus[0].pps.as_ref().unwrap());
        assert_eq!(&rec[..6], &[1, 0x64, 0x00, 0x28, 0xff, 0xe1]);
    }
}
