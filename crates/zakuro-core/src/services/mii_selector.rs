//! the Mii selector applet and the console's persistent user Mii.

use std::path::{Path, PathBuf};

use crate::memory::config::MAC_ADDRESS;
use crate::services::cfg::CONSOLE_HASH;

/// the Mii selector's two applet ids, as a system applet and as a title starts it.
pub const APPLET_IDS: [u32; 2] = [0x202, 0x402];
/// the fixed size of the 3DS shared-extdata Mii database CFL_DB.dat.
pub const DATABASE_SIZE: usize = 0x4BD20;
/// identity used only when this virtual console has no imported console Mii.
const VIRTUAL_MII_ID: u32 = 0x9000_0000 | (421 * 86_400 / 2);

/// A user-editable 3DS Mii profile. Appearance values use the native 3DS Mii
/// field ranges; identity and checksum are generated for this virtual console.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Mii {
    pub name: String,
    pub author: String,
    pub female: bool,
    pub birthday_month: u8,
    pub birthday_day: u8,
    pub favorite_color: u8,
    pub favorite: bool,
    pub height: u8,
    pub width: u8,
    pub face_shape: u8,
    pub skin_color: u8,
    pub wrinkles: u8,
    pub makeup: u8,
    pub hair_style: u8,
    pub hair_color: u8,
    pub hair_flip: bool,
    pub eye_style: u8,
    pub eye_color: u8,
    pub eye_scale: u8,
    pub eye_aspect: u8,
    pub eye_rotation: u8,
    pub eye_spacing: u8,
    pub eye_height: u8,
    pub eyebrow_style: u8,
    pub eyebrow_color: u8,
    pub eyebrow_scale: u8,
    pub eyebrow_aspect: u8,
    pub eyebrow_rotation: u8,
    pub eyebrow_spacing: u8,
    pub eyebrow_height: u8,
    pub nose_style: u8,
    pub nose_scale: u8,
    pub nose_height: u8,
    pub mouth_style: u8,
    pub mouth_color: u8,
    pub mouth_scale: u8,
    pub mouth_aspect: u8,
    pub mouth_height: u8,
    pub mustache_style: u8,
    pub beard_style: u8,
    pub facial_hair_color: u8,
    pub facial_hair_scale: u8,
    pub facial_hair_height: u8,
    pub glasses_style: u8,
    pub glasses_color: u8,
    pub glasses_scale: u8,
    pub glasses_height: u8,
    pub mole_enabled: bool,
    pub mole_scale: u8,
    pub mole_x: u8,
    pub mole_y: u8,
    /// Hex-encoded 0x5C-byte MiiData record from a real console .mii file or
    /// CFL_DB.dat. It keeps the console's identity bytes (flags, system ID,
    /// Mii ID and MAC) when the profile is edited and stored again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_hex: Option<String>,
}

impl Default for Mii {
    fn default() -> Self {
        Self {
            name: "Zakuro".into(),
            author: "Zakuro".into(),
            female: false,
            birthday_month: 0,
            birthday_day: 0,
            favorite_color: 0,
            favorite: false,
            height: 64,
            width: 64,
            face_shape: 0,
            skin_color: 0,
            wrinkles: 0,
            makeup: 0,
            hair_style: 33,
            hair_color: 1,
            hair_flip: false,
            eye_style: 2,
            eye_color: 0,
            eye_scale: 4,
            eye_aspect: 3,
            eye_rotation: 4,
            eye_spacing: 2,
            eye_height: 12,
            eyebrow_style: 6,
            eyebrow_color: 1,
            eyebrow_scale: 4,
            eyebrow_aspect: 3,
            eyebrow_rotation: 6,
            eyebrow_spacing: 2,
            eyebrow_height: 10,
            nose_style: 1,
            nose_scale: 4,
            nose_height: 9,
            mouth_style: 23,
            mouth_color: 0,
            mouth_scale: 4,
            mouth_aspect: 3,
            mouth_height: 13,
            mustache_style: 0,
            beard_style: 0,
            facial_hair_color: 0,
            facial_hair_scale: 4,
            facial_hair_height: 10,
            glasses_style: 0,
            glasses_color: 0,
            glasses_scale: 4,
            glasses_height: 10,
            mole_enabled: false,
            mole_scale: 4,
            mole_x: 2,
            mole_y: 20,
            record_hex: None,
        }
    }
}

/// a Mii store record: 0x5C bytes of MiiData, two padding bytes, then CRC-16.
pub const STORE_DATA_SIZE: usize = 0x60;
const CHECKSUM: usize = 0x5E;

/// what the selector hands back, the user's saved Mii and not a guest.
pub fn result(mii: &Mii) -> Vec<u8> {
    let mut result = vec![0; 0x84];
    result[0x08..0x0C].copy_from_slice(&u32::MAX.to_le_bytes());
    result[0x0C..0x6C].copy_from_slice(&mii.store_data());
    result
}

impl Mii {
    /// Gives the profile a new randomized appearance while preserving its identity.
    pub fn randomize_appearance(&mut self) {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos() as u64)
            ^ (u64::from(std::process::id()) << 32);
        self.randomize_appearance_with_seed(seed);
    }

    /// Uses a small local PRNG so the editor needs no extra runtime dependency.
    fn randomize_appearance_with_seed(&mut self, mut state: u64) {
        if state == 0 {
            state = 0x9E37_79B9_7F4A_7C15;
        }
        let mut pick = |maximum: u8| -> u8 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % (u64::from(maximum) + 1)) as u8
        };

        self.female = pick(1) != 0;
        self.favorite_color = pick(11);
        self.height = pick(127);
        self.width = pick(127);
        self.face_shape = pick(11);
        self.skin_color = pick(5);
        self.wrinkles = pick(11);
        self.makeup = pick(11);
        self.hair_style = pick(132);
        self.hair_color = pick(7);
        self.hair_flip = pick(1) != 0;
        self.eye_style = pick(60);
        self.eye_color = pick(5);
        self.eye_scale = pick(7);
        self.eye_aspect = pick(6);
        self.eye_rotation = pick(7);
        self.eye_spacing = pick(12);
        self.eye_height = pick(18);
        self.eyebrow_style = pick(24);
        self.eyebrow_color = pick(7);
        self.eyebrow_scale = pick(8);
        self.eyebrow_aspect = pick(6);
        self.eyebrow_rotation = pick(11);
        self.eyebrow_spacing = pick(12);
        self.eyebrow_height = 3 + pick(15);
        self.nose_style = pick(17);
        self.nose_scale = pick(8);
        self.nose_height = pick(18);
        self.mouth_style = pick(35);
        self.mouth_color = pick(4);
        self.mouth_scale = pick(8);
        self.mouth_aspect = pick(6);
        self.mouth_height = pick(18);
        self.mustache_style = pick(5);
        self.beard_style = pick(5);
        self.facial_hair_color = pick(7);
        self.facial_hair_scale = pick(8);
        self.facial_hair_height = pick(16);
        self.glasses_style = pick(8);
        self.glasses_color = pick(5);
        self.glasses_scale = pick(7);
        self.glasses_height = pick(20);
        self.mole_enabled = pick(1) != 0;
        self.mole_scale = pick(8);
        self.mole_x = pick(16);
        self.mole_y = pick(30);
    }

    /// Creates a native 3DS Mii StoreData record. A profile loaded from a
    /// console Mii file or CFL_DB.dat keeps that record's real identity bytes;
    /// a profile created here uses this virtual console's identity.
    pub fn store_data(&self) -> [u8; STORE_DATA_SIZE] {
        let mut mii = [0u8; STORE_DATA_SIZE];
        if let Some(record) = self.record_hex.as_deref().and_then(decode_record_hex) {
            mii[..record.len()].copy_from_slice(&record);
            mii[0x00] = 3;
        } else {
            mii[0x00] = 3;
            mii[0x01] = 1; // allow copying
            mii[0x02] = 0x10; // standard Mii selector slot
            mii[0x03] = 3 << 4; // made on a 3DS
            mii[0x04..0x0C].copy_from_slice(&CONSOLE_HASH.to_be_bytes());
            mii[0x0C..0x10].copy_from_slice(&VIRTUAL_MII_ID.to_be_bytes());
            mii[0x10..0x16].copy_from_slice(&MAC_ADDRESS);
        }

        let details = pack(&[
            (u32::from(self.female), 1),
            (self.birthday_month.min(12) as u32, 4),
            (self.birthday_day.min(31) as u32, 5),
            (self.favorite_color.min(11) as u32, 4),
            (u32::from(self.favorite), 1),
        ]) as u16;
        mii[0x18..0x1A].copy_from_slice(&details.to_le_bytes());
        put_name(&mut mii[0x1A..0x2E], &self.name);
        mii[0x2E] = self.height.min(127);
        mii[0x2F] = self.width.min(127);
        mii[0x30] = pack(&[(0, 1), (self.face_shape.min(11) as u32, 4), (self.skin_color.min(5) as u32, 3)]) as u8;
        mii[0x31] = pack(&[(self.wrinkles.min(11) as u32, 4), (self.makeup.min(11) as u32, 4)]) as u8;
        mii[0x32] = self.hair_style.min(132);
        mii[0x33] = pack(&[(self.hair_color.min(7) as u32, 3), (u32::from(self.hair_flip), 1)]) as u8;

        let eyes = pack(&[
            (self.eye_style.min(60) as u32, 6), (self.eye_color.min(5) as u32, 3),
            (self.eye_scale.min(7) as u32, 4), (self.eye_aspect.min(6) as u32, 3),
            (self.eye_rotation.min(7) as u32, 5), (self.eye_spacing.min(12) as u32, 4),
            (self.eye_height.min(18) as u32, 5),
        ]);
        mii[0x34..0x38].copy_from_slice(&eyes.to_le_bytes());
        let eyebrows = pack(&[
            (self.eyebrow_style.min(24) as u32, 5), (self.eyebrow_color.min(7) as u32, 3),
            (self.eyebrow_scale.min(8) as u32, 4), (self.eyebrow_aspect.min(6) as u32, 3),
            (0, 1), (self.eyebrow_rotation.min(11) as u32, 5),
            (self.eyebrow_spacing.min(12) as u32, 4), (self.eyebrow_height.clamp(3, 18) as u32, 5),
        ]);
        mii[0x38..0x3C].copy_from_slice(&eyebrows.to_le_bytes());
        let halfwords = [
            pack(&[(self.nose_style.min(17) as u32, 5), (self.nose_scale.min(8) as u32, 4), (self.nose_height.min(18) as u32, 5)]),
            pack(&[(self.mouth_style.min(35) as u32, 6), (self.mouth_color.min(4) as u32, 3), (self.mouth_scale.min(8) as u32, 4), (self.mouth_aspect.min(6) as u32, 3)]),
            pack(&[(self.mouth_height.min(18) as u32, 5), (self.mustache_style.min(5) as u32, 3)]),
            pack(&[(self.beard_style.min(5) as u32, 3), (self.facial_hair_color.min(7) as u32, 3), (self.facial_hair_scale.min(8) as u32, 4), (self.facial_hair_height.min(16) as u32, 5)]),
            pack(&[(self.glasses_style.min(8) as u32, 4), (self.glasses_color.min(5) as u32, 3), (self.glasses_scale.min(7) as u32, 4), (self.glasses_height.min(20) as u32, 5)]),
            pack(&[(u32::from(self.mole_enabled), 1), (self.mole_scale.min(8) as u32, 4), (self.mole_x.min(16) as u32, 5), (self.mole_y.min(30) as u32, 5)]),
        ];
        for (index, value) in halfwords.into_iter().enumerate() {
            mii[0x3C + index * 2..0x3E + index * 2].copy_from_slice(&(value as u16).to_le_bytes());
        }
        put_name(&mut mii[0x48..0x5C], &self.author);
        let checksum = crc16(&mii[..CHECKSUM]);
        mii[CHECKSUM..].copy_from_slice(&checksum.to_be_bytes());
        mii
    }

    /// Builds the shared 3DS Mii Maker database with this profile as the
    /// console's personal Mii. CFL_DB.dat stores the raw 0x5C-byte MiiData
    /// records (not the 0x60-byte checksummed StoreData records).
    pub fn database_data(&self) -> Vec<u8> {
        const MII_RECORDS_OFFSET: usize = 0x08;
        const MII_RECORD_SIZE: usize = 0x5C;
        const MII_LIST_HEADER: usize = 0x23F8;
        const MII_LIST_OFFSET: usize = 0x2400;
        const MII_LIST_CAPACITY: usize = 3000;
        const MII_LIST_NODE_SIZE: usize = 0x0E;
        const MAIN_CHECKSUM_OFFSET: usize = 0xC81E;
        const INVITATIONS_OFFSET: usize = 0xC820;
        const INVITATIONS_CHECKSUM_OFFSET: usize = 0xE4BE;
        const EXTRA_MII_OFFSET: usize = 0xE4C0;
        const EXTRA_MII_SIZE: usize = 0x3D860;
        const EXTRA_MII_RECORD_SIZE: usize = 0x54;
        const NO_LIST_INDEX: u16 = 0x7FFF;

        let store_data = self.store_data();
        let mut database = vec![0u8; DATABASE_SIZE];

        database[0x00..0x04].copy_from_slice(b"CFOG");
        database[0x04..0x08].copy_from_slice(&0x0000_0100u32.to_le_bytes());
        database[MII_RECORDS_OFFSET..MII_RECORDS_OFFSET + MII_RECORD_SIZE]
            .copy_from_slice(&store_data[..MII_RECORD_SIZE]);

        // The first owned Mii is the console's personal Mii. The CFHE node
        // at index zero links that record to its creator MAC address.
        database[MII_LIST_HEADER..MII_LIST_HEADER + 4].copy_from_slice(b"CFHE");
        database[MII_LIST_HEADER + 4..MII_LIST_HEADER + 6]
            .copy_from_slice(&0u16.to_le_bytes()); // tail index
        database[MII_LIST_HEADER + 6..MII_LIST_HEADER + 8]
            .copy_from_slice(&0u16.to_le_bytes()); // head index

        for index in 0..MII_LIST_CAPACITY {
            let node = MII_LIST_OFFSET + index * MII_LIST_NODE_SIZE;
            database[node + 10..node + 12].copy_from_slice(&NO_LIST_INDEX.to_le_bytes());
            database[node + 12..node + 14].copy_from_slice(&NO_LIST_INDEX.to_le_bytes());
        }
        let first_node = MII_LIST_OFFSET;
        database[first_node..first_node + 4].copy_from_slice(&store_data[0x0C..0x10]);
        database[first_node + 4..first_node + 10].copy_from_slice(&store_data[0x10..0x16]);

        // CFL_DB.dat keeps a compact copy of each CFHE-linked Mii without
        // the author-name field, followed by its creation timestamp.
        let extra_mii = &mut database[EXTRA_MII_OFFSET..EXTRA_MII_OFFSET + EXTRA_MII_RECORD_SIZE];
        extra_mii[..0x48].copy_from_slice(&store_data[..0x48]);
        let mii_id = u32::from_be_bytes(store_data[0x0C..0x10].try_into().unwrap());
        let timestamp_since_2000 = 315_532_800u32
            .saturating_add((mii_id & 0x0FFF_FFFF).saturating_mul(2));
        extra_mii[0x48..0x4C].copy_from_slice(&timestamp_since_2000.to_le_bytes());

        let main_checksum = crc16(&database[..MAIN_CHECKSUM_OFFSET]);
        database[MAIN_CHECKSUM_OFFSET..MAIN_CHECKSUM_OFFSET + 2]
            .copy_from_slice(&main_checksum.to_le_bytes());

        // The invitations database is empty, but still needs its section
        // header and checksum for the complete shared-extdata file layout.
        database[INVITATIONS_OFFSET..INVITATIONS_OFFSET + 4].copy_from_slice(b"CFRA");
        database[0xE4AC] = 1;
        database[0xE4AD] = 0;
        let invitations_checksum =
            crc16(&database[INVITATIONS_OFFSET..INVITATIONS_CHECKSUM_OFFSET]);
        database[INVITATIONS_CHECKSUM_OFFSET..INVITATIONS_CHECKSUM_OFFSET + 2]
            .copy_from_slice(&invitations_checksum.to_le_bytes());

        debug_assert_eq!(EXTRA_MII_OFFSET + EXTRA_MII_SIZE, DATABASE_SIZE);
        database
    }

    /// imports a native, checksummed 0x60-byte 3DS Mii store record and keeps
    /// its console identity bytes for later edits and exports.
    pub fn from_store_data(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != STORE_DATA_SIZE {
            return Err(format!("A 3DS .mii file must be exactly {STORE_DATA_SIZE:#X} bytes; got {:#X}.", bytes.len()));
        }
        if bytes[0] != 3 {
            return Err(format!("Unsupported Mii record version {} (expected 3).", bytes[0]));
        }
        let expected = u16::from_be_bytes([bytes[CHECKSUM], bytes[CHECKSUM + 1]]);
        let actual = crc16(&bytes[..CHECKSUM]);
        if expected != actual {
            return Err("The Mii file's CRC-16 checksum is invalid or the file is damaged.".into());
        }

        let details = u16::from_le_bytes(bytes[0x18..0x1A].try_into().unwrap());
        let eyes = u32::from_le_bytes(bytes[0x34..0x38].try_into().unwrap());
        let eyebrows = u32::from_le_bytes(bytes[0x38..0x3C].try_into().unwrap());
        let nose = u16::from_le_bytes(bytes[0x3C..0x3E].try_into().unwrap()) as u32;
        let mouth = u16::from_le_bytes(bytes[0x3E..0x40].try_into().unwrap()) as u32;
        let mustache = u16::from_le_bytes(bytes[0x40..0x42].try_into().unwrap()) as u32;
        let beard = u16::from_le_bytes(bytes[0x42..0x44].try_into().unwrap()) as u32;
        let glasses = u16::from_le_bytes(bytes[0x44..0x46].try_into().unwrap()) as u32;
        let mole = u16::from_le_bytes(bytes[0x46..0x48].try_into().unwrap()) as u32;
        let face = bytes[0x30];
        let face_details = bytes[0x31];
        let hair_details = bytes[0x33];

        Ok(Self {
            name: get_name(&bytes[0x1A..0x2E])?,
            author: get_name(&bytes[0x48..0x5C])?,
            female: details & 1 != 0,
            birthday_month: ((details >> 1) & 0x0F).min(12) as u8,
            birthday_day: ((details >> 5) & 0x1F).min(31) as u8,
            favorite_color: ((details >> 10) & 0x0F).min(11) as u8,
            favorite: details & (1 << 14) != 0,
            height: bytes[0x2E].min(127),
            width: bytes[0x2F].min(127),
            face_shape: ((face >> 1) & 0x0F).min(11),
            skin_color: ((face >> 5) & 0x07).min(5),
            wrinkles: (face_details & 0x0F).min(11),
            makeup: ((face_details >> 4) & 0x0F).min(11),
            hair_style: bytes[0x32].min(132),
            hair_color: (hair_details & 0x07).min(7),
            hair_flip: hair_details & 0x08 != 0,
            eye_style: (eyes & 0x3F).min(60) as u8,
            eye_color: ((eyes >> 6) & 0x07).min(5) as u8,
            eye_scale: ((eyes >> 9) & 0x0F).min(7) as u8,
            eye_aspect: ((eyes >> 13) & 0x07).min(6) as u8,
            eye_rotation: ((eyes >> 16) & 0x1F).min(7) as u8,
            eye_spacing: ((eyes >> 21) & 0x0F).min(12) as u8,
            eye_height: ((eyes >> 25) & 0x1F).min(18) as u8,
            eyebrow_style: (eyebrows & 0x1F).min(24) as u8,
            eyebrow_color: ((eyebrows >> 5) & 0x07) as u8,
            eyebrow_scale: ((eyebrows >> 8) & 0x0F).min(8) as u8,
            eyebrow_aspect: ((eyebrows >> 12) & 0x07).min(6) as u8,
            eyebrow_rotation: ((eyebrows >> 16) & 0x1F).min(11) as u8,
            eyebrow_spacing: ((eyebrows >> 21) & 0x0F).min(12) as u8,
            eyebrow_height: (((eyebrows >> 25) & 0x1F) as u8).clamp(3, 18),
            nose_style: (nose & 0x1F).min(17) as u8,
            nose_scale: ((nose >> 5) & 0x0F).min(8) as u8,
            nose_height: ((nose >> 9) & 0x1F).min(18) as u8,
            mouth_style: (mouth & 0x3F).min(35) as u8,
            mouth_color: ((mouth >> 6) & 0x07).min(4) as u8,
            mouth_scale: ((mouth >> 9) & 0x0F).min(8) as u8,
            mouth_aspect: ((mouth >> 13) & 0x07).min(6) as u8,
            mouth_height: (mustache & 0x1F).min(18) as u8,
            mustache_style: ((mustache >> 5) & 0x07).min(5) as u8,
            beard_style: (beard & 0x07).min(5) as u8,
            facial_hair_color: ((beard >> 3) & 0x07) as u8,
            facial_hair_scale: ((beard >> 6) & 0x0F).min(8) as u8,
            facial_hair_height: ((beard >> 10) & 0x1F).min(16) as u8,
            glasses_style: (glasses & 0x0F).min(8) as u8,
            glasses_color: ((glasses >> 4) & 0x07).min(5) as u8,
            glasses_scale: ((glasses >> 7) & 0x0F).min(7) as u8,
            glasses_height: ((glasses >> 11) & 0x1F).min(20) as u8,
            mole_enabled: mole & 1 != 0,
            mole_scale: ((mole >> 1) & 0x0F).min(8) as u8,
            mole_x: ((mole >> 5) & 0x1F).min(16) as u8,
            mole_y: ((mole >> 10) & 0x1F).min(30) as u8,
            record_hex: Some(encode_record_hex(&bytes[..0x5C])),
        })
    }

    /// True when this profile still uses the synthesized identity of this
    /// virtual console rather than a real console record.
    pub fn uses_virtual_console_identity(&self) -> bool {
        let record = self.store_data();
        record[0x04..0x0C] == CONSOLE_HASH.to_be_bytes()
            && record[0x0C..0x10] == VIRTUAL_MII_ID.to_be_bytes()
            && record[0x10..0x16] == MAC_ADDRESS
    }
}

fn encode_record_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_record_hex(hex: &str) -> Option<[u8; 0x5C]> {
    if hex.len() != 0x5C * 2 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut record = [0u8; 0x5C];
    for (index, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(pair).ok()?;
        record[index] = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(record)
}

/// Parse and validate a shared-extdata CFL_DB.dat file and return the first
/// saved Mii, which is the console's personal Mii. Azahar/Citra never read
/// this real database, which is why their Mii selector showed only the
/// default fallback Mii.
pub fn personal_mii_from_database(database: &[u8]) -> Result<Mii, String> {
    const MII_RECORDS_OFFSET: usize = 0x08;
    const MII_RECORD_SIZE: usize = 0x5C;
    const MII_RECORD_COUNT: usize = 100;
    const MAIN_CHECKSUM_OFFSET: usize = 0xC81E;
    const INVITATIONS_OFFSET: usize = 0xC820;
    const INVITATIONS_CHECKSUM_OFFSET: usize = 0xE4BE;

    if database.len() != DATABASE_SIZE {
        return Err(format!(
            "CFL_DB.dat must be exactly {DATABASE_SIZE:#X} bytes; got {:#X}",
            database.len()
        ));
    }
    if &database[..4] != b"CFOG" {
        return Err("CFL_DB.dat does not have the CFOG header".to_owned());
    }
    if u32::from_le_bytes(database[4..8].try_into().unwrap()) != 0x100 {
        return Err("CFL_DB.dat has an unsupported version".to_owned());
    }
    let expected_main = u16::from_le_bytes(
        database[MAIN_CHECKSUM_OFFSET..MAIN_CHECKSUM_OFFSET + 2].try_into().unwrap()
    );
    if crc16(&database[..MAIN_CHECKSUM_OFFSET]) != expected_main {
        return Err("CFL_DB.dat's main checksum is invalid or the file is damaged".to_owned());
    }
    if &database[INVITATIONS_OFFSET..INVITATIONS_OFFSET + 4] != b"CFRA" {
        return Err("CFL_DB.dat does not have its CFRA invitations section".to_owned());
    }
    let expected_invitations = u16::from_le_bytes(
        database[INVITATIONS_CHECKSUM_OFFSET..INVITATIONS_CHECKSUM_OFFSET + 2]
            .try_into().unwrap()
    );
    if crc16(&database[INVITATIONS_OFFSET..INVITATIONS_CHECKSUM_OFFSET]) != expected_invitations {
        return Err("CFL_DB.dat's invitations checksum is invalid or the file is damaged".to_owned());
    }

    for index in 0..MII_RECORD_COUNT {
        let offset = MII_RECORDS_OFFSET + index * MII_RECORD_SIZE;
        let record = &database[offset..offset + MII_RECORD_SIZE];
        let mii_id = u32::from_be_bytes(record[0x0C..0x10].try_into().unwrap());
        if mii_id == 0 || record[0] != 3 {
            continue;
        }
        let mut store_data = [0u8; STORE_DATA_SIZE];
        store_data[..MII_RECORD_SIZE].copy_from_slice(record);
        let checksum = crc16(&store_data[..CHECKSUM]);
        store_data[CHECKSUM..].copy_from_slice(&checksum.to_be_bytes());
        return Mii::from_store_data(&store_data)
            .map_err(|error| format!("CFL_DB.dat contains an invalid personal Mii: {error}"));
    }
    Err("CFL_DB.dat has no saved personal Mii".to_owned())
}

/// Path of the shared-extdata Mii database used by the emulated console.
pub fn shared_mii_database_path(data_dir: &Path) -> PathBuf {
    data_dir.join("user/extdata/shared/00000000F000000B/CFL_DB.dat")
}

/// Read the console's personal Mii from this data directory's shared extdata.
/// Also accepts an Azahar/Citra-style NAND layout under `nand/data`. Missing
/// or invalid files return None so the settings Mii remains the fallback.
pub fn load_personal_mii_from_shared_extdata(data_dir: &Path) -> Option<Mii> {
    let mut candidates = vec![shared_mii_database_path(data_dir)];
    for root in [data_dir.join("nand/data"), data_dir.join("user/nand/data")] {
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let path = entry.path().join("extdata/00048000/f000000b/user/CFL_DB.dat");
                if path.is_file() {
                    candidates.push(path);
                }
            }
        }
    }
    for path in candidates {
        let database = match std::fs::read(&path) {
            Ok(database) => database,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                log::warn!("Mii database {} could not be read: {error}", path.display());
                continue;
            }
        };
        match personal_mii_from_database(&database) {
            Ok(mii) => return Some(mii),
            Err(error) => {
                log::warn!("Mii database {} is not usable: {error}", path.display());
            }
        }
    }
    None
}

fn get_name(bytes: &[u8]) -> Result<String, String> {
    let units: Vec<u16> = bytes.chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16(&units).map_err(|_| "The Mii contains an invalid UTF-16 name.".to_owned())
}

fn pack(fields: &[(u32, u32)]) -> u32 {
    fields.iter().rev().fold(0, |packed, &(value, bits)| packed << bits | value)
}

fn put_name(out: &mut [u8], name: &str) {
    let mut units: Vec<u16> = name.encode_utf16().take(out.len() / 2).collect();
    if units.last().is_some_and(|unit| (0xD800..=0xDBFF).contains(unit)) {
        units.pop();
    }
    for (index, unit) in units.into_iter().enumerate() {
        out[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
}

fn crc16(bytes: &[u8]) -> u16 {
    bytes.iter().fold(0, |crc, &byte| {
        (0..8).fold(crc ^ (byte as u16) << 8, |crc, _| {
            if crc & 0x8000 != 0 { crc << 1 ^ 0x1021 } else { crc << 1 }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_crc16_xmodem() {
        assert_eq!(crc16(b"123456789"), 0x31C3);
    }

    #[test]
    fn profile_generates_a_valid_store_record_and_keeps_names() {
        let profile = Mii { name: "PlayerOne".into(), author: "Creator".into(), female: true, birthday_month: 8, birthday_day: 22, favorite_color: 5, favorite: true, ..Mii::default() };
        let bytes = profile.store_data();
        assert_eq!(bytes.len(), STORE_DATA_SIZE);
        assert_eq!(u16::from_be_bytes([bytes[CHECKSUM], bytes[CHECKSUM + 1]]), crc16(&bytes[..CHECKSUM]));
        assert_eq!(bytes[0], 3);
        assert_eq!(&bytes[0x04..0x0C], &CONSOLE_HASH.to_be_bytes());
        assert_eq!(bytes[0x02], 0x10);
        let expected_eyes = pack(&[
            (profile.eye_style as u32, 6), (profile.eye_color as u32, 3),
            (profile.eye_scale as u32, 4), (profile.eye_aspect as u32, 3),
            (profile.eye_rotation as u32, 5), (profile.eye_spacing as u32, 4),
            (profile.eye_height as u32, 5),
        ]).to_le_bytes();
        assert_eq!(&bytes[0x34..0x38], &expected_eyes);
        assert_eq!(bytes[0x18..0x1A], (pack(&[(1, 1), (8, 4), (22, 5), (5, 4), (1, 1)]) as u16).to_le_bytes());
        let name: Vec<u16> = bytes[0x1A..0x2E].as_chunks::<2>().0.iter().map(|&unit| u16::from_le_bytes(unit)).collect();
        assert_eq!(String::from_utf16_lossy(&name).trim_end_matches('\0'), "PlayerOne");
    }

    #[test]
    fn default_components_match_the_3ds_mii_reference_layout() {
        let bytes = Mii::default().store_data();
        assert_eq!(&bytes[0x34..0x38], &[0x02, 0x68, 0x44, 0x18]);
        assert_eq!(&bytes[0x38..0x3C], &[0x26, 0x34, 0x46, 0x14]);
        assert_eq!(&bytes[0x3C..0x3E], &[0x81, 0x12]);
        assert_eq!(&bytes[0x3E..0x40], &[0x17, 0x68]);
        assert_eq!(&bytes[0x40..0x42], &[0x0D, 0x00]);
        assert_eq!(&bytes[0x42..0x44], &[0x00, 0x29]);
        assert_eq!(&bytes[0x44..0x46], &[0x00, 0x52]);
        assert_eq!(&bytes[0x46..0x48], &[0x48, 0x50]);
    }

    #[test]
    fn random_appearance_stays_in_range_and_preserves_profile_identity() {
        let mut profile = Mii {
            name: "KartRacer".into(),
            author: "Creator".into(),
            birthday_month: 8,
            birthday_day: 22,
            favorite: true,
            ..Mii::default()
        };
        profile.randomize_appearance_with_seed(0x1234_5678_9ABC_DEF0);

        assert_eq!(profile.name, "KartRacer");
        assert_eq!(profile.author, "Creator");
        assert_eq!((profile.birthday_month, profile.birthday_day), (8, 22));
        assert!(profile.favorite);
        assert!(profile.favorite_color <= 11);
        assert!(profile.height <= 127 && profile.width <= 127);
        assert!(profile.face_shape <= 11 && profile.skin_color <= 5);
        assert!(profile.wrinkles <= 11 && profile.makeup <= 11);
        assert!(profile.hair_style <= 132 && profile.hair_color <= 7);
        assert!(profile.eye_style <= 60 && profile.eye_color <= 5);
        assert!(profile.eye_scale <= 7 && profile.eye_aspect <= 6);
        assert!(profile.eye_rotation <= 7 && profile.eye_spacing <= 12 && profile.eye_height <= 18);
        assert!(profile.eyebrow_style <= 24 && profile.eyebrow_color <= 7);
        assert!(profile.eyebrow_scale <= 8 && profile.eyebrow_aspect <= 6);
        assert!(profile.eyebrow_rotation <= 11 && profile.eyebrow_spacing <= 12);
        assert!((3..=18).contains(&profile.eyebrow_height));
        assert!(profile.nose_style <= 17 && profile.nose_scale <= 8 && profile.nose_height <= 18);
        assert!(profile.mouth_style <= 35 && profile.mouth_color <= 4);
        assert!(profile.mouth_scale <= 8 && profile.mouth_aspect <= 6 && profile.mouth_height <= 18);
        assert!(profile.mustache_style <= 5 && profile.beard_style <= 5);
        assert!(profile.facial_hair_color <= 7 && profile.facial_hair_scale <= 8 && profile.facial_hair_height <= 16);
        assert!(profile.glasses_style <= 8 && profile.glasses_color <= 5);
        assert!(profile.glasses_scale <= 7 && profile.glasses_height <= 20);
        assert!(profile.mole_scale <= 8 && profile.mole_x <= 16 && profile.mole_y <= 30);

        let bytes = profile.store_data();
        assert_eq!(
            u16::from_be_bytes([bytes[CHECKSUM], bytes[CHECKSUM + 1]]),
            crc16(&bytes[..CHECKSUM])
        );
    }

    #[test]
    fn imported_mii_records_roundtrip_and_corrupt_checksums_are_rejected() {
        let original = Mii {
            name: "PlayerOne".into(), author: "Creator".into(), female: true,
            birthday_month: 8, birthday_day: 22, favorite_color: 5, favorite: true,
            eye_style: 60, eyebrow_style: 24, nose_style: 17, mouth_style: 35,
            mustache_style: 5, beard_style: 5, glasses_style: 8, mole_enabled: true,
            mole_scale: 8, mole_x: 16, mole_y: 30, ..Mii::default()
        };
        let bytes = original.store_data();
        let imported = Mii::from_store_data(&bytes).unwrap();
        assert_eq!(imported.name, original.name);
        assert_eq!(imported.author, original.author);
        assert_eq!(imported.eye_style, original.eye_style);
        assert_eq!(imported.mole_y, original.mole_y);
        assert!(imported.record_hex.is_some());
        assert_eq!(imported.store_data(), bytes);

        let mut damaged = bytes;
        damaged[0x35] ^= 0x20;
        assert!(Mii::from_store_data(&damaged).unwrap_err().contains("checksum"));
        assert!(Mii::from_store_data(&bytes[..0x5C]).unwrap_err().contains("exactly"));
    }

    #[test]
    fn personal_mii_database_has_valid_records_links_and_checksums() {
        const RECORD_OFFSET: usize = 0x08;
        const LIST_OFFSET: usize = 0x2400;
        const NODE_SIZE: usize = 0x0E;
        const MAIN_CHECKSUM: usize = 0xC81E;
        const INVITATIONS: usize = 0xC820;
        const INVITATIONS_CHECKSUM: usize = 0xE4BE;

        let profile = Mii {
            name: "PlayerOne".into(),
            author: "Creator".into(),
            favorite: true,
            ..Mii::default()
        };
        let store_data = profile.store_data();
        let database = profile.database_data();

        assert_eq!(database.len(), 0x4BD20);
        assert_eq!(&database[..4], b"CFOG");
        assert_eq!(u32::from_le_bytes(database[4..8].try_into().unwrap()), 0x100);
        assert_eq!(&database[RECORD_OFFSET..RECORD_OFFSET + 0x5C], &store_data[..0x5C]);

        assert_eq!(&database[0x23F8..0x23FC], b"CFHE");
        assert_eq!(u16::from_le_bytes(database[0x23FC..0x23FE].try_into().unwrap()), 0);
        assert_eq!(u16::from_le_bytes(database[0x23FE..0x2400].try_into().unwrap()), 0);
        assert_eq!(&database[LIST_OFFSET..LIST_OFFSET + 4], &store_data[0x0C..0x10]);
        assert_eq!(&database[LIST_OFFSET + 4..LIST_OFFSET + 10], &store_data[0x10..0x16]);
        assert_eq!(&database[0xE4C0..0xE4C0 + 0x48], &store_data[..0x48]);
        let mii_id = u32::from_be_bytes(store_data[0x0C..0x10].try_into().unwrap());
        let timestamp_since_2000 = 315_532_800u32
            .saturating_add((mii_id & 0x0FFF_FFFF).saturating_mul(2));
        assert_eq!(
            u32::from_le_bytes(database[0xE4C0 + 0x48..0xE4C0 + 0x4C].try_into().unwrap()),
            timestamp_since_2000
        );
        assert!(database[0xE4C0 + 0x4C..0xE4C0 + 0x54].iter().all(|byte| *byte == 0));
        assert_eq!(
            u16::from_le_bytes(database[LIST_OFFSET + 10..LIST_OFFSET + 12].try_into().unwrap()),
            0x7FFF
        );
        assert_eq!(
            u16::from_le_bytes(database[LIST_OFFSET + 12..LIST_OFFSET + 14].try_into().unwrap()),
            0x7FFF
        );
        let second_node = LIST_OFFSET + NODE_SIZE;
        assert!(database[second_node..second_node + 10].iter().all(|byte| *byte == 0));
        assert_eq!(
            u16::from_le_bytes(database[second_node + 10..second_node + 12].try_into().unwrap()),
            0x7FFF
        );
        assert_eq!(
            u16::from_le_bytes(database[second_node + 12..second_node + 14].try_into().unwrap()),
            0x7FFF
        );
        assert_eq!(
            u16::from_le_bytes(database[MAIN_CHECKSUM..MAIN_CHECKSUM + 2].try_into().unwrap()),
            crc16(&database[..MAIN_CHECKSUM])
        );

        assert_eq!(&database[INVITATIONS..INVITATIONS + 4], b"CFRA");
        assert_eq!(
            u16::from_le_bytes(database[INVITATIONS_CHECKSUM..INVITATIONS_CHECKSUM + 2].try_into().unwrap()),
            crc16(&database[INVITATIONS..INVITATIONS_CHECKSUM])
        );
    }

    #[test]
    fn imported_mii_keeps_console_identity_when_its_appearance_is_edited() {
        let mut bytes = Mii::default().store_data();
        bytes[0x01] = 0x03;
        bytes[0x02] = 0x21;
        bytes[0x03] = 0x30;
        bytes[0x04..0x0C].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
        bytes[0x0C..0x10].copy_from_slice(&0xABCD_EF01u32.to_be_bytes());
        bytes[0x10..0x16].copy_from_slice(&[0x18, 0x2A, 0x7B, 0x44, 0x55, 0x66]);
        let checksum = crc16(&bytes[..CHECKSUM]);
        bytes[CHECKSUM..].copy_from_slice(&checksum.to_be_bytes());

        let mut mii = Mii::from_store_data(&bytes).unwrap();
        assert!(!mii.uses_virtual_console_identity());
        assert_eq!(mii.store_data(), bytes);
        mii.name = "NewName".into();
        mii.hair_style = 12;
        let edited = mii.store_data();
        assert_eq!(&edited[..0x18], &bytes[..0x18]);
        assert_ne!(edited, bytes);
        assert_eq!(Mii::from_store_data(&edited).unwrap().name, "NewName");
    }

    #[test]
    fn personal_mii_database_parsing_returns_first_saved_mii_and_validates_file() {
        let profile = Mii {
            name: "ConsoleMii".into(),
            author: "Player".into(),
            hair_style: 45,
            favorite: true,
            ..Mii::default()
        };
        let mut database = profile.database_data();
        let parsed = personal_mii_from_database(&database).unwrap();
        assert_eq!(parsed.name, "ConsoleMii");
        assert_eq!(parsed.author, "Player");
        assert_eq!(parsed.hair_style, 45);
        assert_eq!(parsed.store_data()[..0x5C], profile.store_data()[..0x5C]);
        assert_eq!(
            u16::from_le_bytes(database[0xC81E..0xC820].try_into().unwrap()),
            crc16(&database[..0xC81E])
        );

        let mut damaged = database.clone();
        damaged[0x08 + 0x35] ^= 0x40;
        assert!(personal_mii_from_database(&damaged).unwrap_err().contains("checksum"));

        // A blank but structurally valid database has no personal Mii.
        database[0x08 + 0x0C..0x08 + 0x10].fill(0);
        let checksum = crc16(&database[..0xC81E]);
        database[0xC81E..0xC820].copy_from_slice(&checksum.to_le_bytes());
        assert!(personal_mii_from_database(&database).unwrap_err().contains("no saved personal Mii"));
        assert!(personal_mii_from_database(&database[..0x100]).is_err());
    }

    #[test]
    fn shared_extdata_and_azahar_layouts_load_the_personal_mii() {
        let root = std::env::temp_dir().join(format!("zakuro-mii-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let profile = Mii { name: "ConsoleMii".into(), ..Mii::default() };
        let database = profile.database_data();

        let shared = shared_mii_database_path(&root);
        std::fs::create_dir_all(shared.parent().unwrap()).unwrap();
        std::fs::write(&shared, &database).unwrap();
        assert_eq!(load_personal_mii_from_shared_extdata(&root).unwrap().name, "ConsoleMii");
        std::fs::remove_dir_all(&root).unwrap();

        let azahar = root.join("nand/data/00000000000000000000000000000000/extdata/00048000/f000000b/user/CFL_DB.dat");
        std::fs::create_dir_all(azahar.parent().unwrap()).unwrap();
        std::fs::write(&azahar, &database).unwrap();
        assert_eq!(load_personal_mii_from_shared_extdata(&root).unwrap().name, "ConsoleMii");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn selector_returns_the_customized_mii_as_a_non_guest() {
        let profile = Mii { name: "KartRacer".into(), hair_style: 75, glasses_style: 3, ..Mii::default() };
        let answer = result(&profile);
        assert_eq!(answer.len(), 0x84);
        assert_eq!(u32::from_le_bytes(answer[8..12].try_into().unwrap()), u32::MAX);
        assert_eq!(&answer[0x0C..0x6C], &profile.store_data());
    }
}
