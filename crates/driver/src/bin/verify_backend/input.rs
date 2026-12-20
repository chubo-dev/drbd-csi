//! Strict line protocol on stdin. Objects only, no positional arrays, no
//! unknown or duplicate fields, lowercase hex for bytes.

use std::fmt;
use std::io::{BufRead, Read};
use std::marker::PhantomData;

use drbd_csi::wonton::bootstrap::{Checkpoint, Generation, Manifest, Pin, Refused};
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};

/// Manifest line cap, including the LF.
pub const MAX_MANIFEST_LINE: usize = 36 * 1024 * 1024;
/// Generation line cap, including the LF.
pub const MAX_GENERATION_LINE: usize = 256;

/// Accepts only a JSON object, never an array, for `T`.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(V(PhantomData))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGeneration {
    namespace: String,
    epoch: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPin {
    key: String,
    created: u64,
    modified: u64,
    record: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    generation: Object<RawGeneration>,
    epoch_index: u64,
    slots: Vec<Object<RawPin>>,
}

fn hex(s: &str) -> Result<Vec<u8>, Refused> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(Refused);
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Refused),
    };
    b.chunks_exact(2)
        .map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

fn generation(raw: RawGeneration) -> Result<Generation, Refused> {
    let epoch = hex(&raw.epoch)?.try_into().map_err(|_| Refused)?;
    Ok(Generation {
        namespace: raw.namespace,
        epoch,
    })
}

/// Reads one LF-terminated line of at most `cap` bytes, LF included.
fn line(input: &mut impl BufRead, cap: usize) -> Result<Vec<u8>, Refused> {
    let mut buf = Vec::new();
    input
        .take(cap as u64)
        .read_until(b'\n', &mut buf)
        .map_err(|_| Refused)?;
    if buf.pop() != Some(b'\n') {
        return Err(Refused);
    }
    Ok(buf)
}

fn object<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, Refused> {
    serde_json::from_slice::<Object<T>>(bytes)
        .map(|o| o.0)
        .map_err(|_| Refused)
}

/// Reads and decodes the manifest line.
pub fn read_manifest(input: &mut impl BufRead) -> Result<Manifest, Refused> {
    let raw: RawManifest = object(&line(input, MAX_MANIFEST_LINE)?)?;
    let slots = raw
        .slots
        .into_iter()
        .map(|Object(p)| {
            Ok(Pin {
                key: p.key,
                created: p.created,
                modified: p.modified,
                record: hex(&p.record)?,
            })
        })
        .collect::<Result<_, Refused>>()?;
    Ok(Manifest {
        generation: generation(raw.generation.0)?,
        epoch_index: raw.epoch_index,
        slots,
    })
}

/// Checkpoint attestation line cap, including the LF.
pub const MAX_CHECKPOINT_LINE: usize = 512;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheckpoint {
    id: String,
    hold: String,
    clean: bool,
    exclusive: bool,
    drained: bool,
}

fn id16(s: &str) -> Result<[u8; 16], Refused> {
    let id: [u8; 16] = hex(s)?.try_into().map_err(|_| Refused)?;
    if id == [0; 16] {
        return Err(Refused);
    }
    Ok(id)
}

/// Reads one checkpoint attestation line, then its separate manifest line.
pub fn read_checkpoint(input: &mut impl BufRead) -> Result<Checkpoint, Refused> {
    let raw: RawCheckpoint = object(&line(input, MAX_CHECKPOINT_LINE)?)?;
    if !(raw.clean && raw.exclusive && raw.drained) {
        return Err(Refused);
    }
    let id = id16(&raw.id)?;
    let hold = id16(&raw.hold)?;
    Ok(Checkpoint {
        id,
        hold,
        manifest: read_manifest(input)?,
    })
}

/// Reads and decodes one generation line.
pub fn read_generation(input: &mut impl BufRead) -> Result<Generation, Refused> {
    generation(object(&line(input, MAX_GENERATION_LINE)?)?)
}
