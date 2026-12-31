//! Select one address per row without building a JSON tree or allocating
//! one CSV offset per field. Ignore unrelated columns as they are read.
use super::{Result, add};
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;

pub(super) fn csv(mut input: &[u8], index: usize, out: &mut Vec<String>) -> Result<()> {
    use csv_core::ReadFieldResult::*;
    let mut reader = csv_core::Reader::new();
    let mut field = [0; 4096];
    let (mut column, mut used) = (0, 0);
    loop {
        let (state, consumed, n) = reader.read_field(input, &mut field[used..]);
        input = &input[consumed..];
        if column == index {
            used += n;
        }
        match state {
            End => return Ok(()),
            InputEmpty => continue,
            OutputFull if column == index => return Err("oversized CSV address field".into()),
            OutputFull => continue,
            Field { record_end } => {
                if column == index {
                    add(out, std::str::from_utf8(&field[..used])?)?;
                }
                used = 0;
                if record_end && column < index {
                    return Err("missing column".into());
                }
                column = if record_end { 0 } else { column + 1 };
            }
        }
    }
}

pub(super) fn json(text: &str, column: &str, out: &mut Vec<String>) -> Result<()> {
    let mut de = serde_json::Deserializer::from_str(text);
    de.deserialize_any(Rows { column, out })?;
    Ok(de.end()?)
}

pub(super) fn line(text: &str, column: &str, out: &mut Vec<String>) -> Result<()> {
    let mut de = serde_json::Deserializer::from_str(text);
    de.deserialize_map(Row {
        column,
        out,
        ndjson: true,
    })?;
    Ok(de.end()?)
}

struct Rows<'a> {
    column: &'a str,
    out: &'a mut Vec<String>,
}

impl<'de> Visitor<'de> for Rows<'_> {
    type Value = ();
    fn expecting(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.write_str("a feed array or an object containing a feed array")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> std::result::Result<(), M::Error> {
        let mut found = false;
        while let Some(key) = map.next_key::<String>()? {
            if key == self.column {
                if found {
                    return Err(de::Error::custom("duplicate feed array"));
                }
                map.next_value_seed(Rows {
                    column: self.column,
                    out: self.out,
                })?;
                found = true;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        if !found {
            return Err(de::Error::custom("missing feed array"));
        }
        Ok(())
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> std::result::Result<(), S::Error> {
        while seq
            .next_element_seed(Row {
                column: self.column,
                out: self.out,
                ndjson: false,
            })?
            .is_some()
        {}
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Rows<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> std::result::Result<(), D::Error> {
        de.deserialize_seq(self)
    }
}

struct Row<'a> {
    column: &'a str,
    out: &'a mut Vec<String>,
    ndjson: bool,
}
impl<'de> DeserializeSeed<'de> for Row<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> std::result::Result<(), D::Error> {
        de.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Row<'_> {
    type Value = ();
    fn expecting(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.write_str("an IP range or an object with an address field")
    }
    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<(), E> {
        add(self.out, value).map_err(E::custom)
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> std::result::Result<(), M::Error> {
        let (mut found, mut copyright) = (false, false);
        while let Some(key) = map.next_key::<String>()? {
            if key == self.column {
                if found {
                    return Err(de::Error::custom("duplicate address"));
                }
                add(self.out, &map.next_value::<String>()?).map_err(de::Error::custom)?;
                found = true;
            } else {
                copyright |= key == "copyright";
                map.next_value::<IgnoredAny>()?;
            }
        }
        if found || self.ndjson && copyright {
            Ok(())
        } else {
            Err(de::Error::custom("missing address"))
        }
    }
}
