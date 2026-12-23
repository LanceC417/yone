//! Resource-bounded YAML value loading shared by configuration entry points.
//!
//! `serde_yaml` expands aliases while deserializing and only applies its jump
//! counter after parsing the entire event stream. Its default `Value`
//! deserializer can therefore allocate hundreds of megabytes from a tiny alias
//! bomb. This visitor charges every visited node and scalar byte *before*
//! allocating or recursing, so repeated aliases cannot bypass the budget.

use serde::de::{DeserializeSeed, Error as DeError, MapAccess, SeqAccess, Visitor};
use serde_yaml::{Mapping, Number, Value};
use std::fmt;

/// Maximum total nodes after alias expansion, including mapping keys and
/// containers. Real configuration documents are vastly smaller.
pub(crate) const MAX_YAML_NODES: usize = 65_536;
/// Maximum total UTF-8 bytes copied into string scalar values.
pub(crate) const MAX_YAML_SCALAR_BYTES: usize = 8 * 1024 * 1024;
/// Maximum container nesting (sequence or mapping) accepted by the loader.
/// This preserves the legacy parser's accepted depth-100 configuration boundary.
pub(crate) const MAX_YAML_DEPTH: usize = 100;

#[derive(Default)]
struct Budget {
    nodes: usize,
    scalar_bytes: usize,
}

impl Budget {
    fn charge_node<E: DeError>(&mut self) -> Result<(), E> {
        self.nodes = self.nodes.checked_add(1).ok_or_else(budget_error::<E>)?;
        if self.nodes > MAX_YAML_NODES {
            return Err(budget_error());
        }
        Ok(())
    }

    fn charge_scalar<E: DeError>(&mut self, len: usize) -> Result<(), E> {
        self.scalar_bytes = self
            .scalar_bytes
            .checked_add(len)
            .ok_or_else(budget_error::<E>)?;
        if self.scalar_bytes > MAX_YAML_SCALAR_BYTES {
            return Err(budget_error());
        }
        Ok(())
    }
}

fn budget_error<E: DeError>() -> E {
    E::custom("YAML resource budget exceeded")
}

fn depth_error<E: DeError>() -> E {
    E::custom("YAML nesting depth exceeded")
}

struct BoundedValue<'a> {
    budget: &'a mut Budget,
    depth: usize,
}

impl<'de, 'a> DeserializeSeed<'de> for BoundedValue<'a> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a> Visitor<'de> for BoundedValue<'a> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a configuration value within YAML resource limits")
    }

    fn visit_unit<E: DeError>(self) -> Result<Value, E> {
        self.budget.charge_node()?;
        Ok(Value::Null)
    }

    // An empty/comment-only stream is the `Void` event. The unbounded
    // `serde_yaml::Value` visitor accepted it as null; parse_config then
    // reports the stable top-level mapping diagnostic.
    fn visit_none<E: DeError>(self) -> Result<Value, E> {
        self.visit_unit()
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_bool<E: DeError>(self, value: bool) -> Result<Value, E> {
        self.budget.charge_node()?;
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: DeError>(self, value: i64) -> Result<Value, E> {
        self.budget.charge_node()?;
        Ok(Value::Number(Number::from(value)))
    }

    fn visit_u64<E: DeError>(self, value: u64) -> Result<Value, E> {
        self.budget.charge_node()?;
        Ok(Value::Number(Number::from(value)))
    }

    fn visit_f64<E: DeError>(self, value: f64) -> Result<Value, E> {
        self.budget.charge_node()?;
        Ok(Value::Number(Number::from(value)))
    }

    fn visit_str<E: DeError>(self, value: &str) -> Result<Value, E> {
        self.budget.charge_node()?;
        self.budget.charge_scalar(value.len())?;
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: DeError>(self, value: String) -> Result<Value, E> {
        self.budget.charge_node()?;
        self.budget.charge_scalar(value.len())?;
        Ok(Value::String(value))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        self.budget.charge_node()?;
        if self.depth > MAX_YAML_DEPTH {
            return Err(depth_error());
        }
        let budget = self.budget;
        let depth = self.depth + 1;
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(BoundedValue {
            budget: &mut *budget,
            depth,
        })? {
            values.push(value);
        }
        Ok(Value::Sequence(values))
    }

    fn visit_map<A>(self, mut mapping: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        self.budget.charge_node()?;
        if self.depth > MAX_YAML_DEPTH {
            return Err(depth_error());
        }
        let budget = self.budget;
        let depth = self.depth + 1;
        let mut values = Mapping::new();
        while let Some(key) = mapping.next_key_seed(BoundedValue {
            budget: &mut *budget,
            depth,
        })? {
            if values.contains_key(&key) {
                return Err(<A::Error as DeError>::custom("duplicate YAML mapping key"));
            }
            let value = mapping.next_value_seed(BoundedValue {
                budget: &mut *budget,
                depth,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Mapping(values))
    }
}

/// Parse one YAML document to `Value` with pre-allocation node, scalar-byte,
/// and nesting budgets. The budgets are shared across every alias expansion.
pub(crate) fn parse_value(source: &str) -> Result<Value, serde_yaml::Error> {
    let mut budget = Budget::default();
    let deserializer = serde_yaml::Deserializer::from_str(source);
    BoundedValue {
        budget: &mut budget,
        depth: 0,
    }
    .deserialize(deserializer)
}
