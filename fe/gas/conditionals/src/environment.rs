//! The assembly state that conditional directives consult.

use alloc::collections::{BTreeMap, BTreeSet};
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Arc;
use alloc::string::String;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

/// The subset of assembly state the conditional pass needs.
///
/// An `Environment` records which symbol names are *defined* (consulted by `.ifdef`/`.ifndef`)
/// and the absolute value of symbols (consulted by the numeric `.if` family). A symbol that has
/// a value is also considered defined, matching the GAS rule that an assigned symbol is defined.
///
/// Build one with [`Environment::new`] and the chainable [`with_defined`](Self::with_defined)
/// and [`with_value`](Self::with_value) constructors, or mutate one in place with
/// [`define`](Self::define) and [`set_value`](Self::set_value).
#[derive(Clone)]
pub struct Environment {
    state: Arc<EnvironmentState>,
}

struct EnvironmentState {
    parent: Option<Arc<Self>>,
    depth: usize,
    defined: BTreeSet<String>,
    values: BTreeMap<String, i128>,
    symbol_sections: BTreeMap<String, Option<String>>,
    current_section: Option<String>,
}

const MAX_ENVIRONMENT_LAYERS: usize = 64;

type FlattenedEnvironment = (
    BTreeSet<String>,
    BTreeMap<String, i128>,
    BTreeMap<String, Option<String>>,
    Option<String>,
);

impl Default for Environment {
    fn default() -> Self {
        Self {
            state: Arc::new(EnvironmentState {
                parent: None,
                depth: 1,
                defined: BTreeSet::new(),
                values: BTreeMap::new(),
                symbol_sections: BTreeMap::new(),
                current_section: Some(String::from(".text")),
            }),
        }
    }
}

impl Environment {
    /// Creates an empty environment with no defined symbols and no values.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the environment with `name` marked as defined.
    #[must_use]
    pub fn with_defined(mut self, name: impl Into<String>) -> Self {
        self.define(name);
        self
    }

    /// Returns the environment with `name` bound to `value` (which also defines it).
    #[must_use]
    pub fn with_value(mut self, name: impl Into<String>, value: i128) -> Self {
        self.set_value(name, value);
        self
    }

    /// Marks `name` as defined without giving it a value.
    pub fn define(&mut self, name: impl Into<String>) {
        self.ensure_unique_leaf();
        let _updated = Arc::get_mut(&mut self.state).is_some_and(|state| {
            let name = name.into();
            state.defined.insert(name.clone());
            state.symbol_sections.insert(name, None);
            true
        });
    }

    /// Marks `name` as a label in the currently selected section.
    pub fn define_label(&mut self, name: impl Into<String>) {
        let section = self.current_section().map(String::from);
        self.ensure_unique_leaf();
        let _updated = Arc::get_mut(&mut self.state).is_some_and(|state| {
            let name = name.into();
            state.defined.insert(name.clone());
            state.symbol_sections.insert(name, section);
            true
        });
    }

    /// Selects the section in which subsequent labels are defined.
    pub fn select_section(&mut self, name: impl Into<String>) {
        self.ensure_unique_leaf();
        let _updated = Arc::get_mut(&mut self.state).is_some_and(|state| {
            state.current_section = Some(name.into());
            true
        });
    }

    /// Binds `name` to `value`, which also marks it as defined.
    pub fn set_value(&mut self, name: impl Into<String>, value: i128) {
        self.ensure_unique_leaf();
        let _updated = Arc::get_mut(&mut self.state).is_some_and(|state| {
            let name = name.into();
            state.values.insert(name.clone(), value);
            state.symbol_sections.insert(name, None);
            true
        });
    }

    /// Returns `true` if `name` is defined, either explicitly or by having a value.
    #[must_use]
    pub fn defined(&self, name: &str) -> bool {
        let mut state = Some(self.state.as_ref());
        while let Some(current) = state {
            if current.defined.contains(name) || current.values.contains_key(name) {
                return true;
            }
            state = current.parent.as_deref();
        }
        false
    }

    /// Returns the absolute value bound to `name`, if any.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<i128> {
        let mut state = Some(self.state.as_ref());
        while let Some(current) = state {
            if let Some(value) = current.values.get(name) {
                return Some(*value);
            }
            state = current.parent.as_deref();
        }
        None
    }

    /// Returns the section containing the label `name`, if it is known to be section-relative.
    #[must_use]
    pub fn symbol_section(&self, name: &str) -> Option<&str> {
        if self.value(name).is_some() {
            return None;
        }
        let mut state = Some(self.state.as_ref());
        while let Some(current) = state {
            if let Some(section) = current.symbol_sections.get(name) {
                return section.as_deref();
            }
            state = current.parent.as_deref();
        }
        None
    }

    fn current_section(&self) -> Option<&str> {
        let mut state = Some(self.state.as_ref());
        while let Some(current) = state {
            if let Some(section) = current.current_section.as_deref() {
                return Some(section);
            }
            state = current.parent.as_deref();
        }
        None
    }

    fn ensure_unique_leaf(&mut self) {
        if Arc::get_mut(&mut self.state).is_some() {
            return;
        }
        if self.state.depth >= MAX_ENVIRONMENT_LAYERS {
            let (defined, values, symbol_sections, current_section) = self.flattened();
            self.state = Arc::new(EnvironmentState {
                parent: None,
                depth: 1,
                defined,
                values,
                symbol_sections,
                current_section,
            });
            return;
        }
        self.state = Arc::new(EnvironmentState {
            parent: Some(Arc::clone(&self.state)),
            depth: self.state.depth.saturating_add(1),
            defined: BTreeSet::new(),
            values: BTreeMap::new(),
            symbol_sections: BTreeMap::new(),
            current_section: None,
        });
    }

    fn flattened(&self) -> FlattenedEnvironment {
        let mut chain = Vec::new();
        let mut state = Some(self.state.as_ref());
        while let Some(current) = state {
            chain.push(current);
            state = current.parent.as_deref();
        }
        let mut defined = BTreeSet::new();
        let mut values = BTreeMap::new();
        let mut symbol_sections = BTreeMap::new();
        let mut current_section = None;
        for state in chain.into_iter().rev() {
            defined.extend(state.defined.iter().cloned());
            values.extend(
                state
                    .values
                    .iter()
                    .map(|(name, value)| (name.clone(), *value)),
            );
            symbol_sections.extend(
                state
                    .symbol_sections
                    .iter()
                    .map(|(name, section)| (name.clone(), section.clone())),
            );
            if let Some(section) = &state.current_section {
                current_section = Some(section.clone());
            }
        }
        (defined, values, symbol_sections, current_section)
    }
}

impl PartialEq for Environment {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state) || self.flattened() == other.flattened()
    }
}

impl Eq for Environment {}

impl fmt::Debug for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (defined, values, symbol_sections, current_section) = self.flattened();
        f.debug_struct("Environment")
            .field("defined", &defined)
            .field("values", &values)
            .field("symbol_sections", &symbol_sections)
            .field("current_section", &current_section)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::Environment;
    use crate::alloc_prelude::*;
    #[cfg(not(target_has_atomic = "ptr"))]
    use alloc::rc::Rc as Arc;
    #[cfg(target_has_atomic = "ptr")]
    use alloc::sync::Arc;

    #[test]
    fn empty_environment_knows_nothing() {
        let env = Environment::new();
        assert!(!env.defined("x"));
        assert_eq!(env.value("x"), None);
        assert_eq!(env.symbol_section("x"), None);
        assert_eq!(env, Environment::default());
    }

    #[test]
    fn builders_define_and_value() {
        let env = Environment::new()
            .with_defined("flag")
            .with_value("count", 7);
        assert!(env.defined("flag"));
        assert_eq!(env.value("flag"), None);
        assert!(env.defined("count"));
        assert_eq!(env.value("count"), Some(7));
        assert!(!env.defined("missing"));
    }

    #[test]
    fn mutators_define_and_value() {
        let mut env = Environment::new();
        env.define("a");
        env.set_value("b", -3);
        assert!(env.defined("a"));
        assert!(env.defined("b"));
        assert_eq!(env.value("b"), Some(-3));
        assert!(format!("{env:?}").contains("Environment"));
    }

    #[test]
    fn labels_retain_section_provenance_across_shared_overlays() {
        let mut base = Environment::new();
        base.define_label("text_label");
        base.select_section(".data");
        base.define_label("data_label");
        assert_eq!(base.symbol_section("text_label"), Some(".text"));
        assert_eq!(base.symbol_section("data_label"), Some(".data"));

        let mut overlay = base.clone();
        overlay.set_value("text_label", 7);
        overlay.define("absolute_without_value");
        assert_eq!(overlay.symbol_section("text_label"), None);
        assert_eq!(overlay.value("text_label"), Some(7));
        assert_eq!(overlay.symbol_section("absolute_without_value"), None);
        assert_eq!(overlay.symbol_section("data_label"), Some(".data"));
        overlay.define_label("inherited_section_label");
        assert_eq!(
            overlay.symbol_section("inherited_section_label"),
            Some(".data")
        );
        assert_eq!(base.symbol_section("text_label"), Some(".text"));
    }

    #[test]
    fn labels_can_be_defined_without_a_selected_section() {
        let mut environment = Environment::new();
        Arc::get_mut(&mut environment.state)
            .unwrap()
            .current_section = None;
        environment.define_label("absolute_context");
        assert_eq!(environment.symbol_section("absolute_context"), None);
    }

    #[test]
    fn clones_share_large_bases_and_mutate_through_small_overlays() {
        const SYMBOLS: usize = 10_000;
        let mut base = Environment::new();
        for index in 0..SYMBOLS {
            base.set_value(
                format!("symbol_{index}"),
                i128::try_from(index).unwrap_or(i128::MAX),
            );
        }
        let mut preview = base.clone();
        assert!(Arc::ptr_eq(&base.state, &preview.state));
        assert_eq!(base, preview);

        preview.set_value("generated", 7);
        assert!(!Arc::ptr_eq(&base.state, &preview.state));
        assert!(
            preview
                .state
                .parent
                .as_ref()
                .is_some_and(|parent| Arc::ptr_eq(parent, &base.state))
        );
        assert_eq!(preview.value("symbol_9999"), Some(9_999));
        assert_eq!(preview.value("generated"), Some(7));
        assert_eq!(base.value("generated"), None);
    }

    #[test]
    fn adopted_overlay_chains_are_compacted_before_they_become_deep() {
        const UPDATES: usize = 10_000;
        let mut environment = Environment::new();
        for index in 0..UPDATES {
            let mut next = environment.clone();
            next.set_value(
                format!("overlay_{index}"),
                i128::try_from(index).unwrap_or(i128::MAX),
            );
            environment = next;
            assert!(environment.state.depth <= super::MAX_ENVIRONMENT_LAYERS);
        }
        assert_eq!(environment.value("overlay_0"), Some(0));
        assert_eq!(environment.value("overlay_9999"), Some(9_999));
    }
}
