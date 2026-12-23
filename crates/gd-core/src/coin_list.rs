//! Count coins by script and public key visibility in one Bitcoin Core wallet.
//!
//! The list is sensitive. It can contain addresses and wallet public keys.
//! Nothing from the input is kept. Only counts and the history decision remain.
//! A list can be incomplete without saying so, even when it is empty.

use std::{cell::Cell, collections::BTreeMap, fmt};

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};

use crate::Untrusted;
use crate::key_visibility::{KeyVisibility, PastSpends, ScriptKind, key_visibility};

/// Largest list in bytes, including whitespace.
pub const MAX_LIST_BYTES: usize = 33_554_432;
/// Most coins accepted in one list.
pub const MAX_COINS: usize = 20_000;
/// Maximum number of open arrays and objects, including the outer array.
pub const MAX_NESTING: usize = 8;
/// Largest locking script in bytes after decoding its hex digits.
pub const MAX_SCRIPT_BYTES: usize = 10_000;

/// What the user says about this wallet's spend history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum History {
    /// A missing record cannot rule out an earlier spend.
    NotConfirmed,
    /// The user confirms that the wallet has a complete record of spends.
    UserSaysComplete,
}

/// Counts for a whole list, with no details of individual coins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinCounts {
    total: usize,
    counts: BTreeMap<(ScriptKind, KeyVisibility), usize>,
    reuse_field_on_every_coin: bool,
    history_claimed: bool,
}

impl CoinCounts {
    /// The number of coins in the list, including unrecognised scripts.
    #[must_use]
    pub fn total(&self) -> usize {
        self.total
    }

    /// How many coins have this script kind and visibility.
    #[must_use]
    pub fn count(&self, kind: ScriptKind, visibility: KeyVisibility) -> usize {
        match self.counts.get(&(kind, visibility)) {
            Some(&n) => n,
            None => 0,
        }
    }

    /// How many coins have this visibility across all script kinds.
    #[must_use]
    pub fn with(&self, visibility: KeyVisibility) -> usize {
        ScriptKind::ALL
            .into_iter()
            .map(|kind| self.count(kind, visibility))
            .sum()
    }

    /// Whether the list is nonempty and every coin has a reuse mark or an explicit false.
    #[must_use]
    pub fn reuse_field_on_every_coin(&self) -> bool {
        self.reuse_field_on_every_coin
    }

    /// What the user said, even when the list ruled out using that claim.
    #[must_use]
    pub fn history_claimed(&self) -> bool {
        self.history_claimed
    }

    /// Whether the user's confirmation applies to this list.
    #[must_use]
    pub fn history_used(&self) -> bool {
        self.history_claimed && self.reuse_field_on_every_coin
    }
}

/// Why the entire list was refused. Parser messages can include private input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinListError {
    /// No bytes arrived, or there was only JSON whitespace.
    Empty,
    /// The input exceeded the byte limit.
    TooLarge,
    /// The list exceeded the coin limit.
    TooManyCoins,
    /// Too many arrays and objects were open at once.
    TooDeep,
    /// The input was not one complete array of valid coin entries.
    NotACoinList,
}

impl fmt::Display for CoinListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "Nothing arrived. If bitcoin-cli printed an error, fix that first, then run the command again.",
            Self::TooLarge => "The list is larger than 32 MiB, so Guard Dog stopped. Nothing was counted.",
            Self::TooManyCoins => "The list has more than 20,000 coins, so Guard Dog stopped. Nothing was counted.",
            Self::TooDeep | Self::NotACoinList => "Guard Dog can't read this as a coin list. It needs exactly what bitcoin-cli listunspent prints, from one wallet at a time. Nothing was counted.",
        })
    }
}

impl std::error::Error for CoinListError {}

/// Read one complete list from bitcoin-cli listunspent. Any error discards all counts.
#[must_use = "An unreadable list must be distinguished from an empty array"]
pub fn count_coins(
    list: &Untrusted<Vec<u8>>,
    history: History,
) -> Result<CoinCounts, CoinListError> {
    // Borrow the raw bytes only for the length and whitespace checks and the JSON parser.
    let bytes = list.expose_untrusted();
    if bytes.len() > MAX_LIST_BYTES {
        return Err(CoinListError::TooLarge);
    }
    if bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Err(CoinListError::Empty);
    }

    let reason = Cell::new(CoinListError::NotACoinList);
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let tally = List { reason: &reason }
        .deserialize(&mut decoder)
        .map_err(|_| reason.get())?;
    decoder.end().map_err(|_| CoinListError::NotACoinList)?;
    Ok(tally.finish(history))
}

// The last entry can invalidate the history claim for the first. Keep at most
// three counts per kind until we know whether the claim applies.
#[derive(Default)]
struct Tally {
    total: usize,
    fields: usize,
    by_reuse: BTreeMap<(ScriptKind, Option<bool>), usize>,
}

impl Tally {
    fn finish(self, history: History) -> CoinCounts {
        let mut result = CoinCounts {
            total: self.total,
            counts: BTreeMap::new(),
            reuse_field_on_every_coin: self.total > 0 && self.fields == self.total,
            history_claimed: history == History::UserSaysComplete,
        };
        for ((kind, reused), n) in self.by_reuse {
            let spends = match reused {
                Some(true) => PastSpends::SpentBefore,
                Some(false) if result.history_used() => PastSpends::NoneRecordedHistoryConfirmed,
                Some(false) | None => PastSpends::NotKnown,
            };
            *result
                .counts
                .entry((kind, key_visibility(kind, spends)))
                .or_insert(0) += n;
        }
        result
    }
}

struct List<'a> {
    reason: &'a Cell<CoinListError>,
}

impl<'de> DeserializeSeed<'de> for List<'_> {
    type Value = Tally;

    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<Tally, D::Error> {
        decoder.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for List<'_> {
    type Value = Tally;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of coins")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Tally, A::Error> {
        let mut tally = Tally::default();
        // Core records one mark per address. Compare at most MAX_COINS hashes
        // of 20 or 32 bytes each, then drop them before returning the tally.
        let mut marks = BTreeMap::new();
        while let Some((script, reused)) = seq.next_element_seed(Entry {
            prior: tally.total,
            reason: self.reason,
        })? {
            let kind = script.kind;
            if let (Some(hash), Some(mark)) = (script.hash, reused)
                && let Some(prior) = marks.insert((kind, hash), mark)
                && prior != mark
            {
                return Err(de::Error::custom("conflicting reuse marks"));
            }
            tally.total += 1;
            tally.fields += usize::from(reused.is_some());
            *tally.by_reuse.entry((kind, reused)).or_insert(0) += 1;
        }
        Ok(tally)
    }
}

struct Entry<'a> {
    prior: usize,
    reason: &'a Cell<CoinListError>,
}

impl<'de> DeserializeSeed<'de> for Entry<'_> {
    type Value = (ClassifiedScript, Option<bool>);

    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<Self::Value, D::Error> {
        // Called only if another element exists, before reading any of its fields.
        if self.prior >= MAX_COINS {
            self.reason.set(CoinListError::TooManyCoins);
            return Err(de::Error::custom("coin limit"));
        }
        decoder.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Entry<'_> {
    type Value = (ClassifiedScript, Option<bool>);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a coin object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut script = None;
        let mut reused = None;
        while let Some(field) = map.next_key_seed(FieldName)? {
            match field {
                Field::Script if script.is_none() => script = Some(map.next_value_seed(Script)?),
                Field::Reused if reused.is_none() => reused = Some(map.next_value::<bool>()?),
                Field::Script | Field::Reused => {
                    return Err(de::Error::custom("duplicate coin field"));
                }
                Field::Other => map.next_value_seed(Skip {
                    depth: 2, // The outer array and this coin.
                    reason: self.reason,
                })?,
            }
        }
        let script = script.ok_or_else(|| de::Error::custom("missing script"))?;
        Ok((script, reused))
    }
}

enum Field {
    Script,
    Reused,
    Other,
}

struct FieldName;

impl<'de> DeserializeSeed<'de> for FieldName {
    type Value = Field;

    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<Field, D::Error> {
        decoder.deserialize_str(self)
    }
}

impl Visitor<'_> for FieldName {
    type Value = Field;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a field name")
    }

    fn visit_str<E: de::Error>(self, name: &str) -> Result<Field, E> {
        Ok(match name {
            "scriptPubKey" => Field::Script,
            "reused" => Field::Reused,
            _ => Field::Other,
        })
    }
}

struct Script;

struct ClassifiedScript {
    kind: ScriptKind,
    hash: Option<Box<[u8]>>,
}

impl<'de> DeserializeSeed<'de> for Script {
    type Value = ClassifiedScript;

    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<Self::Value, D::Error> {
        decoder.deserialize_str(self)
    }
}

impl Visitor<'_> for Script {
    type Value = ClassifiedScript;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a hex script")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
        let (pairs, tail) = text.as_bytes().as_chunks::<2>();
        if !tail.is_empty() || pairs.len() > MAX_SCRIPT_BYTES {
            return Err(E::custom("invalid script length"));
        }
        let digit = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(E::custom("invalid hex digit")),
        };
        let mut script = Vec::with_capacity(pairs.len());
        for &[high, low] in pairs {
            script.push(digit(high)? << 4 | digit(low)?);
        }
        let kind = ScriptKind::of(&script);
        // Only these four templates depend on reuse. Drop the script itself,
        // including any public keys, as soon as it has been classified.
        let hash = match (kind, script.as_slice()) {
            (ScriptKind::P2pkh, [_, _, _, hash @ .., _, _])
            | (ScriptKind::P2sh, [_, _, hash @ .., _])
            | (ScriptKind::P2wpkh | ScriptKind::P2wsh, [_, _, hash @ ..]) => Some(Box::from(hash)),
            _ => None,
        };
        Ok(ClassifiedScript { kind, hash })
    }
}

// Visit skipped values too, so strings and field names must be UTF-8 and
// every open container counts toward the same limit. Numbers outside
// serde_json's range still invalidate the list, even in an unused field.
#[derive(Clone, Copy)]
struct Skip<'a> {
    depth: usize,
    reason: &'a Cell<CoinListError>,
}

impl Skip<'_> {
    fn nested<E: de::Error>(self) -> Result<Self, E> {
        if self.depth >= MAX_NESTING {
            self.reason.set(CoinListError::TooDeep);
            return Err(E::custom("nesting limit"));
        }
        Ok(Self {
            depth: self.depth + 1,
            ..self
        })
    }
}

impl<'de> DeserializeSeed<'de> for Skip<'_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        decoder.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Skip<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let nested = self.nested()?;
        while seq.next_element_seed(nested)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let nested = self.nested()?;
        while map.next_key_seed(FieldName)?.is_some() {
            map.next_value_seed(nested)?;
        }
        Ok(())
    }
}
