//! Inputs that seed the GAS pipeline.

use crate::alloc_prelude::*;
use stratum_gas_conditionals::Environment;

/// The inputs that seed a pipeline run.
///
/// `Options` carries the symbol information that must be known *before* assembly so the
/// conditional pass can evaluate `.if`/`.ifdef` directives. `defines` supplies `name = value`
/// bindings (as produced by the `as --defsym` flag), and `defined` marks names as defined
/// without giving them a value (consulted by `.ifdef`/`.ifndef`).
///
/// These bindings seed the pipeline's source-order conditional environment. Symbols defined
/// later by active source statements can extend that environment before following conditionals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Initial RISC-V architecture and ABI, before any source directives.
    pub riscv_profile: Option<stratum_gas_directives::RiscvProfile>,
    /// `name = value` bindings, each of which also marks the name as defined.
    pub defines: Vec<(String, i128)>,
    /// Names marked as defined without an associated value.
    pub defined: Vec<String>,
    /// Continue preprocessing after recoverable errors so callers can emit a partial object.
    pub keep_going: bool,
    /// Emit common definitions with the ELF `STT_COMMON` symbol type.
    pub elf_stt_common: bool,
}

impl Options {
    /// Creates empty options with no defined symbols.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the options with `name` bound to `value`, which also defines it.
    #[must_use]
    pub fn with_define(mut self, name: impl Into<String>, value: i128) -> Self {
        self.defines.push((name.into(), value));
        self
    }

    /// Returns the options with `name` marked as defined without a value.
    #[must_use]
    pub fn with_defined(mut self, name: impl Into<String>) -> Self {
        self.defined.push(name.into());
        self
    }

    /// Enables recovery after macro and conditional preprocessing errors.
    #[must_use]
    pub const fn with_keep_going(mut self) -> Self {
        self.keep_going = true;
        self
    }

    /// Selects the GNU ELF `STT_COMMON` type for `.comm` definitions.
    #[must_use]
    pub const fn with_elf_stt_common(mut self) -> Self {
        self.elf_stt_common = true;
        self
    }

    /// Builds the conditional-pass [`Environment`] described by these options.
    #[must_use]
    pub fn environment(&self) -> Environment {
        let mut env = Environment::new();
        for name in &self.defined {
            env.define(name.clone());
        }
        for (name, value) in &self.defines {
            env.set_value(name.clone(), *value);
        }
        env
    }
}

#[cfg(test)]
mod tests {
    use super::Options;
    use crate::alloc_prelude::*;

    #[test]
    fn new_is_empty() {
        let options = Options::new();
        assert_eq!(options.defines, []);
        assert_eq!(options.defined, [] as [String; 0]);
        assert!(!options.keep_going);
        assert!(!options.elf_stt_common);
        assert_eq!(options, Options::default());
    }

    #[test]
    fn builders_record_symbols() {
        let options = Options::new()
            .with_define("count", 7)
            .with_defined("flag")
            .with_keep_going()
            .with_elf_stt_common();
        assert_eq!(options.defines, vec![(String::from("count"), 7_i128)]);
        assert_eq!(options.defined, vec![String::from("flag")]);
        assert!(options.keep_going);
        assert!(options.elf_stt_common);
        assert!(format!("{options:?}").contains("Options"));
        assert_eq!(options.clone(), options);
    }

    #[test]
    fn environment_reflects_defines_and_defined() {
        let options = Options::new().with_define("count", 7).with_defined("flag");
        let env = options.environment();
        assert!(env.defined("flag"));
        assert_eq!(env.value("flag"), None);
        assert!(env.defined("count"));
        assert_eq!(env.value("count"), Some(7));
        assert!(!env.defined("missing"));
    }
}
