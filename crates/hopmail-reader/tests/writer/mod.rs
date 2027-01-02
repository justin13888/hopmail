//! A writer of small volumes, from the storage pages alone, as the reader is. Nothing in it is
//! random, so that it gives the committed files again. Never for real mail.

use std::collections::BTreeMap;
use std::path::Path;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use ciborium::{Value, cbor};
use data_encoding::BASE32_NOPAD;
use hkdf::Hkdf;
use hopmail_reader::{Hash, Id, SERVER, key_id};
use sha2::{Digest, Sha256};

pub const RECOVERY: [u8; 32] = [0xa1; 32];
pub const ROOT: [u8; 32] = [0xa2; 32];
pub const SERVER_KEY: ([u8; 16], [u8; 32]) = ([0xb0; 16], [0xa3; 32]);
pub const ALICE_KEY: ([u8; 16], [u8; 32]) = ([0xb1; 16], [0xa4; 32]);
/// Alice's second epoch.
pub const ALICE_NEXT: ([u8; 16], [u8; 32]) = ([0xb2; 16], [0xa5; 32]);
pub const ALICE: Id = [0xc1; 16];
pub const INBOX: Id = [0xd1; 16];
pub const WORK: Id = [0xd2; 16];
pub const THREAD: Id = [0xe0; 16];
/// 2027-01-01T00:00:00Z
pub const NOW: i64 = 1_798_761_600_000;

pub fn sha(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

pub fn id(n: u8) -> Id {
    let mut id = [n; 16];
    id[15] = 0xff;
    id
}

/// A key as it's written down.
pub fn written(prefix: &str, key: &[u8; 32]) -> String {
    let text = BASE32_NOPAD.encode(&[key.as_slice(), &sha(key)[..4]].concat());
    let groups: Vec<&str> = (0..text.len())
        .step_by(4)
        .map(|i| &text[i..text.len().min(i + 4)])
        .collect();
    format!("{prefix}-{}", groups.join("-"))
}

pub fn cbor(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).unwrap();
    out
}

pub fn bytes(bytes: &[u8]) -> Value {
    Value::Bytes(bytes.to_vec())
}

/// The header, and the key it's sealed with.
fn header(purpose: u8, key: &([u8; 16], [u8; 32]), salt: &str) -> (Vec<u8>, Aes256Gcm) {
    let mut out = b"\x89HOP\r\n\x1a\n\x00\x01\x00\x01".to_vec();
    out.push(if purpose == 2 { 0 } else { 16 });
    out.push(purpose);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&key.0);
    out.extend_from_slice(&sha(salt.as_bytes()));
    let info = [b"hopmail container 1", out.as_slice(), &sha(b"")].concat();
    let mut okm = [0; 64];
    Hkdf::<Sha256>::new(Some(&out[32..64]), &key.1)
        .expand(&info, &mut okm)
        .unwrap();
    out.extend_from_slice(&okm[32..]);
    (out, Aes256Gcm::new_from_slice(&okm[..32]).unwrap())
}

fn seal(cipher: &Aes256Gcm, i: u32, last: bool, msg: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut nonce = [0; 12];
    nonce[7..11].copy_from_slice(&i.to_be_bytes());
    nonce[11] = u8::from(last);
    cipher.encrypt(&nonce.into(), Payload { msg, aad }).unwrap()
}

/// A container, and every way it can be made wrong under a seal that's right.
#[derive(Clone)]
pub struct File {
    pub purpose: u8,
    pub key: ([u8; 16], [u8; 32]),
    pub id: Id,
    pub account: Id,
    pub kind: u64,
    pub body: Vec<u8>,
    /// The body as one zstd frame.
    pub frame: Option<Vec<u8>>,
    /// Put into the metadata, over what's there.
    pub fields: Vec<(u64, Value)>,
    /// Added to the padding.
    pub more: usize,
    pub dirt: u8,
    pub never_final: bool,
}

impl File {
    pub fn object(n: u8, kind: u64, body: &[u8]) -> Self {
        Self {
            purpose: 1,
            key: ALICE_KEY,
            id: id(n),
            account: ALICE,
            kind,
            body: body.to_vec(),
            frame: None,
            fields: Vec::new(),
            more: 0,
            dirt: 0,
            never_final: false,
        }
    }

    pub fn seal(&self) -> Vec<u8> {
        let stored = self.frame.as_ref().unwrap_or(&self.body);
        let mut fields: BTreeMap<u64, Value> = BTreeMap::from([
            (0, 1.into()),
            (1, bytes(&self.id)),
            (2, bytes(&self.account)),
            (3, self.kind.into()),
            (4, u64::from(self.frame.is_some()).into()),
            (5, (stored.len() as u64).into()),
            (6, (self.body.len() as u64).into()),
            (7, bytes(&sha(&self.body))),
            (8, NOW.into()),
        ]);
        fields.extend(self.fields.iter().cloned());
        let fields = fields.into_iter().map(|(n, v)| (n.into(), v)).collect();
        let metadata = cbor(&Value::Map(fields));
        let mut plain = u32::try_from(metadata.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        plain.extend_from_slice(&metadata);
        plain.extend_from_slice(stored);
        // The least, or Padmé, as the page has it.
        let padded = if plain.len() <= 3952 {
            3952
        } else {
            let e = plain.len().ilog2();
            let s = e.ilog2() + 1;
            plain.len().next_multiple_of(1 << (e - s))
        };
        plain.resize(padded + self.more, 0);
        *plain.last_mut().unwrap() |= self.dirt;

        let salt = format!("{}{}{}", self.purpose, hex::encode(self.id), self.kind);
        let (mut out, cipher) = header(self.purpose, &self.key, &salt);
        let count = plain.len().div_ceil(65_536);
        for (i, segment) in plain.chunks(65_536).enumerate() {
            let last = i + 1 == count && !self.never_final;
            out.extend(seal(&cipher, u32::try_from(i).unwrap(), last, segment, &[]));
        }
        out.extend(sha(&out));
        out
    }
}

pub fn commitment(file: &[u8]) -> Hash {
    file[64..96].try_into().unwrap()
}

/// A journal segment.
pub struct Segment {
    pub bytes: Vec<u8>,
    /// Where each frame ends.
    pub ends: Vec<usize>,
    pub chain: Hash,
    pub next: u64,
    cipher: Aes256Gcm,
    frames: u32,
}

/// Whose segment it is, and where it starts.
#[derive(Clone)]
pub struct Head {
    pub account: Id,
    pub key: ([u8; 16], [u8; 32]),
    pub number: u64,
    pub term: u64,
    pub epoch: u64,
    pub chain: Hash,
    pub first: u64,
}

impl Head {
    pub fn alice(number: u64, chain: Hash, first: u64) -> Self {
        Self {
            account: ALICE,
            key: ALICE_KEY,
            number,
            term: 1,
            epoch: 1,
            chain,
            first,
        }
    }

    pub fn start(&self) -> Segment {
        let salt = format!("segment {} {} {}", self.account[0], self.number, self.first);
        let (bytes_, cipher) = header(2, &self.key, &salt);
        let mut out = Segment {
            bytes: bytes_,
            ends: Vec::new(),
            chain: self.chain,
            next: self.first,
            cipher,
            frames: 0,
        };
        let head = cbor!({
            0 => 1, 1 => bytes(&id(0x99)), 2 => bytes(&self.account), 3 => self.number,
            4 => self.term, 5 => self.epoch, 6 => bytes(&self.chain), 7 => self.first, 8 => NOW
        });
        out.frame(&cbor(&head.unwrap()), false);
        out
    }
}

impl Segment {
    fn frame(&mut self, cbor: &[u8], last: bool) {
        let mut plain = u32::try_from(cbor.len()).unwrap().to_be_bytes().to_vec();
        plain.extend_from_slice(cbor);
        plain.resize(plain.len().next_multiple_of(256), 0);
        let n = u32::try_from(plain.len() + 16).unwrap().to_be_bytes();
        self.bytes.extend_from_slice(&n);
        let sealed = seal(&self.cipher, self.frames, last, &plain, &n);
        self.bytes.extend(sealed);
        self.ends.push(self.bytes.len());
        self.frames += 1;
    }

    /// One commit, a frame for each list of records.
    pub fn commit(mut self, frames: &[Vec<Value>]) -> Self {
        let mut said = self.chain.to_vec();
        for (i, records) in frames.iter().enumerate() {
            let mut entry = vec![
                (0.into(), self.next.into()),
                (1.into(), NOW.into()),
                (3.into(), Value::Array(records.clone())),
            ];
            if i + 1 < frames.len() {
                entry.push((4.into(), true.into()));
            }
            let entry = cbor(&Value::Map(entry));
            said.extend_from_slice(&entry);
            self.frame(&entry, false);
        }
        self.chain = sha(&said);
        self.next += 1;
        self
    }

    /// The tail and the trailer.
    pub fn close(mut self) -> Self {
        let tail = cbor!({ 0 => self.next - 1, 1 => bytes(&self.chain) }).unwrap();
        self.frame(&cbor(&tail), true);
        self.bytes.extend(sha(&self.bytes));
        self
    }
}

pub fn checkpoint(at: &Segment, term: u64, next: u64, records: &[Value]) -> Vec<u8> {
    let body = cbor!({ 0 => term, 1 => 1, 2 => next, 3 => records }).unwrap();
    let mut file = File::object(0x70, 18, &cbor(&body));
    file.purpose = 7;
    let (commit, chain) = (at.next - 1, bytes(&at.chain));
    file.fields = vec![(10, cbor!([commit, chain, 1]).unwrap())];
    file.seal()
}

pub fn mailbox(id: &Id, name: &str, role: Option<u64>) -> Value {
    let mut value = vec![(0.into(), name.into())];
    value.extend(role.map(|role| (2.into(), role.into())));
    value.extend([
        (3.into(), true.into()),
        (4.into(), 0.into()),
        (5.into(), 7.into()),
        (6.into(), 9.into()),
        (7.into(), 1.into()),
        (8.into(), 1.into()),
        (9.into(), 1.into()),
    ]);
    Value::Array(vec![1.into(), bytes(id), Value::Map(value)])
}

pub fn message(n: u8, file: &[u8], size: usize, places: &[(Id, u64)], keywords: &[&str]) -> Value {
    let places: Vec<Value> = places
        .iter()
        .map(|(mailbox, uid)| cbor!([bytes(mailbox), uid, false]).unwrap())
        .collect();
    cbor!([2, bytes(&id(n + 0x80)), {
        0 => bytes(&id(n)), 1 => size, 2 => bytes(&THREAD), 3 => NOW + i64::from(n),
        4 => places, 5 => keywords, 6 => true, 7 => 1, 9 => bytes(&commitment(file)), 10 => 1,
        11 => Vec::<Value>::new()
    }])
    .unwrap()
}

/// `body` and then `n` times `a`, and both as a zstd frame: a raw block, and one that repeats.
pub fn repetitive(body: &[u8], n: u32) -> (Vec<u8>, Vec<u8>) {
    let mut whole = body.to_vec();
    whole.resize(body.len() + n as usize, b'a');
    let block = |size: u32, kind: u32, last: u32| {
        (size << 3 | kind << 1 | last).to_le_bytes()[..3].to_vec()
    };
    let mut frame = b"\x28\xb5\x2f\xfd\xa0".to_vec();
    frame.extend(u32::try_from(whole.len()).unwrap().to_le_bytes());
    frame.extend(block(u32::try_from(body.len()).unwrap(), 0, 0));
    frame.extend_from_slice(body);
    frame.extend(block(n, 1, 1));
    frame.push(b'a');
    (whole, frame)
}

/// Files by their path from the top of the volume.
pub type Tree = BTreeMap<String, Vec<u8>>;

pub fn dir(account: &Id) -> String {
    format!("accounts/{}", hex::encode(account))
}

pub fn object_path(account: &Id, object: &Id) -> String {
    let name = hex::encode(object);
    format!("{}/objects/{}/{name}", dir(account), &name[..2])
}

/// Both copies of a journal's file.
pub fn put(tree: &mut Tree, account: &Id, name: &str, file: &[u8]) {
    for copy in ["journal", "journal.2"] {
        tree.insert(format!("{}/{copy}/{name}", dir(account)), file.to_vec());
    }
}

pub const FORMAT: &[u8] = b"# What's here\nhopmail-volume 1\ncontainer 1\nschema 1\n";
pub const PLAIN: &[u8] = b"From: bob@example.org\r\nSubject: Hello\r\n\r\nPlain.\r\n";
/// Long enough for what follows it not to shrink more than a body may.
pub const LONG: &[u8] = b"From: carol@example.org\r\nSubject: Long\r\n\r\n\
    Dear all, what follows compresses to next to nothing, and has to stay under 1024 times.\r\n";
pub const EVENT: &[u8] = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n";
pub const CARD: &[u8] = b"BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Dan\r\nEND:VCARD\r\n";
pub const LOST: &[u8] = b"Subject: Nobody names me\r\n\r\n";
pub const UPLOAD: &[u8] = b"An upload, \x00 and bytes.";

/// The keys, `FORMAT`, and a server's journal that has Alice, up to her commit `at`.
pub fn base(at: u64, chain: &Hash) -> Tree {
    let root = (key_id(&ROOT), ROOT);
    let entry = |key: &([u8; 16], [u8; 32]), account: &Id, epoch: u64, current: u64| {
        cbor!([
            bytes(&key.0),
            bytes(account),
            epoch,
            bytes(&key.1),
            current,
            NOW
        ])
        .unwrap()
    };
    let keyring = cbor!({ 0 => bytes(&root.0), 1 => [
        entry(&SERVER_KEY, &SERVER, 1, 1),
        entry(&ALICE_KEY, &ALICE, 1, 0),
        entry(&ALICE_NEXT, &ALICE, 2, 1),
    ] });
    let recovery = cbor!({ 0 => [[bytes(&root.0), bytes(&ROOT)]] });
    let mut tree = Tree::new();
    for (name, purpose, kind, key, body) in [
        ("keyring", 3, 16, root, keyring.unwrap()),
        (
            "recovery",
            4,
            17,
            (key_id(&RECOVERY), RECOVERY),
            recovery.unwrap(),
        ),
    ] {
        for (n, name) in [(1, name.to_owned()), (2, format!("{name}.2"))] {
            let mut file = File::object(n, kind, &cbor(&body));
            (file.purpose, file.key, file.account) = (purpose, key, SERVER);
            file.fields = vec![(9, 1.into())];
            tree.insert(name, file.seal());
        }
    }
    tree.insert("FORMAT".to_owned(), FORMAT.to_vec());
    let head = Head {
        account: SERVER,
        key: SERVER_KEY,
        ..Head::alice(1, [0; 32], 1)
    };
    let account = cbor!([32, bytes(&ALICE), { 0 => "alice", 1 => ["alice@example.org"], 2 => false, 3 => NOW }]);
    let position = cbor!([37, bytes(&ALICE), { 0 => at, 1 => bytes(chain) }]);
    let server = head
        .start()
        .commit(&[vec![account.unwrap()]])
        .commit(&[vec![position.unwrap()]]);
    put(&mut tree, &SERVER, "1.seg", &server.bytes);
    tree
}

/// A volume with something of everything: what a checkpoint replaced, the checkpoint, a closed
/// segment after it, and an open one. Also where the open one's frames end.
pub fn volume() -> (Tree, Vec<usize>) {
    let plain = File::object(1, 1, PLAIN).seal();
    let (whole, frame) = repetitive(LONG, 100_000);
    let mut long = File::object(2, 1, &whole);
    long.frame = Some(frame);
    // Too large for one segment, as it's stored whole.
    let large = File::object(3, 1, &whole).seal();
    let long = long.seal();
    let upload = File::object(4, 1, UPLOAD).seal();

    let inbox = mailbox(&INBOX, "Inbox", Some(1));
    let work = mailbox(&WORK, "Work/2027", None);
    let first = message(1, &plain, PLAIN.len(), &[(INBOX, 1)], &[]);
    let seen = message(1, &plain, PLAIN.len(), &[(INBOX, 1)], &["$seen", "blue"]);
    let second = message(
        2,
        &long,
        whole.len(),
        &[(INBOX, 2), (WORK, 1)],
        &["$flagged"],
    );
    let third = message(3, &large, whole.len(), &[], &[]);
    let spare =
        cbor!([14, bytes(&id(4)), { 0 => bytes(&commitment(&upload)), 1 => UPLOAD.len(), 2 => 1 }]);
    let gone = cbor!([1, bytes(&id(0x55)), null]).unwrap();
    let later = cbor!([39, bytes(b"x"), { 0 => 1 }]).unwrap();

    let one = Head::alice(1, [0; 32], 1)
        .start()
        .commit(&[vec![inbox.clone()]])
        .commit(&[vec![first.clone(), gone.clone()]])
        .close();
    let state = checkpoint(&one, 1, 2, &[inbox, first, gone]);
    let two = Head::alice(2, one.chain, one.next)
        .start()
        .commit(&[vec![work], vec![second], vec![later]])
        .close();
    let three = Head::alice(3, two.chain, two.next)
        .start()
        .commit(&[vec![seen]])
        .commit(&[vec![third], vec![spare.unwrap()]]);

    let mut tree = base(two.next - 1, &two.chain);
    put(&mut tree, &ALICE, "1.seg", &one.bytes);
    put(&mut tree, &ALICE, "2.ckp", &state);
    put(&mut tree, &ALICE, "2.seg", &two.bytes);
    put(&mut tree, &ALICE, "3.seg", &three.bytes);
    for (n, file) in [(1, plain), (2, long), (3, large), (4, upload)] {
        tree.insert(object_path(&ALICE, &id(n)), file);
    }
    for (n, kind, body) in [(5, 2, EVENT), (6, 3, CARD), (7, 1, LOST)] {
        tree.insert(
            object_path(&ALICE, &id(n)),
            File::object(n, kind, body).seal(),
        );
    }
    (tree, three.ends)
}

/// Single files, each wrong in one way, or right.
pub fn files() -> Tree {
    let good = File::object(1, 1, PLAIN);
    let (whole, frame) = repetitive(LONG, 100_000);
    let with = |change: &dyn Fn(&mut File)| {
        let mut file = good.clone();
        change(&mut file);
        file.seal()
    };
    let sealed = good.seal();
    let large = File::object(1, 1, &whole).seal();
    // Cut where a segment ends, with a trailer that vouches for it.
    let cut = large[..96 + 65_552].to_vec();
    let cut = [cut.as_slice(), &sha(&cut)].concat();
    let flip = |at: usize| {
        let mut file = sealed.clone();
        file[at] ^= 1;
        file
    };
    let files = [
        ("good", sealed.clone()),
        (
            "compressed",
            with(&|f| (f.body, f.frame) = (whole.clone(), Some(frame.clone()))),
        ),
        ("unknown-field", with(&|f| f.fields = vec![(99, 1.into())])),
        ("magic", flip(5)),
        ("version", flip(9)),
        ("suite", flip(11)),
        ("recipients", flip(15)),
        ("key", flip(16)),
        ("salt", flip(40)),
        ("commitment", flip(70)),
        ("segment", flip(200)),
        ("trailer", flip(sealed.len() - 1)),
        ("empty", Vec::new()),
        ("cut-header", sealed[..50].to_vec()),
        ("cut", sealed[..sealed.len() - 100].to_vec()),
        ("cut-between-segments", cut),
        ("no-final", with(&|f| f.never_final = true)),
        ("padding-not-zero", with(&|f| f.dirt = 1)),
        ("padding-too-long", with(&|f| f.more = 16)),
        ("other-id", with(&|f| f.fields = vec![(1, bytes(&id(9)))])),
        (
            "other-account",
            with(&|f| f.fields = vec![(2, bytes(&SERVER))]),
        ),
        ("other-kind", with(&|f| f.fields = vec![(3, 16.into())])),
        ("other-schema", with(&|f| f.fields = vec![(0, 2.into())])),
        ("generation", with(&|f| f.fields = vec![(9, 1.into())])),
        (
            "body-too-long",
            with(&|f| f.fields = vec![(5, 9000.into()), (6, 9000.into())]),
        ),
        (
            "other-hash",
            with(&|f| f.fields = vec![(7, bytes(&[0; 32]))]),
        ),
        ("not-zstd", with(&|f| f.frame = Some(b"nonsense".to_vec()))),
        (
            "bomb",
            with(&|f| {
                (f.body, f.frame) = (whole.clone(), Some(frame.clone()));
                f.fields = vec![(6, (1_u64 << 29).into())];
            }),
        ),
    ];
    let named = files
        .into_iter()
        .map(|(name, file)| (format!("{name}.hop"), file));
    named.collect()
}

pub fn save(tree: &Tree, dir: &Path) {
    for (path, file) in tree {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, file).unwrap();
    }
}

pub fn load(dir: &Path) -> Tree {
    let mut out = Tree::new();
    let mut left = vec![dir.to_owned()];
    while let Some(at) = left.pop() {
        for entry in std::fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                left.push(path);
            } else {
                let name = path.strip_prefix(dir).unwrap().to_str().unwrap();
                out.insert(name.to_owned(), std::fs::read(&path).unwrap());
            }
        }
    }
    out
}
