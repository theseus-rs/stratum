#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]

use core::fmt;
#[cfg(feature = "std")]
use std::path::{Path, PathBuf};

/// Default Docker image tag for the Stratum multi-arch QEMU emulator container.
pub const DEFAULT_EMULATOR_IMAGE: &str = "stratum-emulator:latest";

/// Default `qemu-system-rx` machine flags for bare-metal Renesas RX execution.
pub const DEFAULT_RX_MACHINE_ARGS: &[&str] = &["-M", "gdbsim-r5f562n8", "-nographic"];

/// Execution verification tier declared for an ISA family in `targets/isa-support.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EmulatorTier {
    /// Clean-room `#![no_std]` Rust crate under `emu/<family>`.
    Native,
    /// User-mode QEMU inside `stratum-emulator:latest` via `oracle/emulator/run-emu.sh`.
    QemuUser,
    /// System-mode QEMU inside `stratum-emulator:latest` via `oracle/emulator/run-emu.sh --kernel`.
    QemuSystem,
    /// Host `wasmtime` WebAssembly runtime.
    Wasmtime,
    /// SIMH simulator inside `stratum-emulator:latest` via `oracle/emulator/run-emu.sh`.
    Simh,
    /// Standalone GNU GDB `sim` binary (`<target>-run`) on the host `PATH` or in Docker.
    GdbSim,
    /// Encoding/disassembly and GNU `as` golden oracle verification only.
    None,
}

impl EmulatorTier {
    /// Returns the canonical `targets/isa-support.toml` string identifier for this tier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::QemuUser => "qemu-user",
            Self::QemuSystem => "qemu-system",
            Self::Wasmtime => "wasmtime",
            Self::Simh => "simh",
            Self::GdbSim => "gdb-sim",
            Self::None => "none",
        }
    }

    /// Parses a `targets/isa-support.toml` `emulator` field value into an [`EmulatorTier`].
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "native" => Some(Self::Native),
            "qemu-user" => Some(Self::QemuUser),
            "qemu-system" => Some(Self::QemuSystem),
            "wasmtime" => Some(Self::Wasmtime),
            "simh" => Some(Self::Simh),
            "gdb-sim" => Some(Self::GdbSim),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

impl fmt::Display for EmulatorTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Declarative execution-tier entry mirroring `targets/isa-support.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FamilyEmulatorSpec {
    /// Canonical ISA family name from `targets/isa-support.toml`.
    pub family: &'static str,
    /// Assigned execution verification tier.
    pub tier: EmulatorTier,
    /// Native crate name (`stratum_emu_*`), external binary name, or empty string for [`EmulatorTier::None`].
    pub runner_bin: &'static str,
}

/// Authoritative execution-tier table for all 83 ISA families in `targets/isa-support.toml`.
pub const FAMILY_EMULATORS: &[FamilyEmulatorSpec] = &[
    FamilyEmulatorSpec {
        family: "x86",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-x86_64",
    },
    FamilyEmulatorSpec {
        family: "arm",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-arm",
    },
    FamilyEmulatorSpec {
        family: "aarch64",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-aarch64",
    },
    FamilyEmulatorSpec {
        family: "alpha",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-alpha",
    },
    FamilyEmulatorSpec {
        family: "arc",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "bfin",
        tier: EmulatorTier::GdbSim,
        runner_bin: "bfin-elf-run",
    },
    FamilyEmulatorSpec {
        family: "cr16",
        tier: EmulatorTier::GdbSim,
        runner_bin: "cr16-elf-run",
    },
    FamilyEmulatorSpec {
        family: "cris",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-cris",
    },
    FamilyEmulatorSpec {
        family: "crx",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "d10v",
        tier: EmulatorTier::GdbSim,
        runner_bin: "d10v-elf-run",
    },
    FamilyEmulatorSpec {
        family: "d30v",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "dlx",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_dlx",
    },
    FamilyEmulatorSpec {
        family: "epiphany",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "fr30",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "frv",
        tier: EmulatorTier::GdbSim,
        runner_bin: "frv-elf-run",
    },
    FamilyEmulatorSpec {
        family: "h8300",
        tier: EmulatorTier::GdbSim,
        runner_bin: "h8300-elf-run",
    },
    FamilyEmulatorSpec {
        family: "ip2k",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "iq2000",
        tier: EmulatorTier::GdbSim,
        runner_bin: "iq2000-elf-run",
    },
    FamilyEmulatorSpec {
        family: "kvx",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "m32c",
        tier: EmulatorTier::GdbSim,
        runner_bin: "m32c-elf-run",
    },
    FamilyEmulatorSpec {
        family: "m32r",
        tier: EmulatorTier::GdbSim,
        runner_bin: "m32r-elf-run",
    },
    FamilyEmulatorSpec {
        family: "m68hc11",
        tier: EmulatorTier::GdbSim,
        runner_bin: "m68hc11-elf-run",
    },
    FamilyEmulatorSpec {
        family: "mcore",
        tier: EmulatorTier::GdbSim,
        runner_bin: "mcore-elf-run",
    },
    FamilyEmulatorSpec {
        family: "mep",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "metag",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "microblaze",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-microblaze",
    },
    FamilyEmulatorSpec {
        family: "mn10200",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "mn10300",
        tier: EmulatorTier::GdbSim,
        runner_bin: "mn10300-elf-run",
    },
    FamilyEmulatorSpec {
        family: "mt",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "ia64",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "riscv",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-riscv64",
    },
    FamilyEmulatorSpec {
        family: "powerpc",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-powerpc",
    },
    FamilyEmulatorSpec {
        family: "parisc",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-hppa",
    },
    FamilyEmulatorSpec {
        family: "mips",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-mips",
    },
    FamilyEmulatorSpec {
        family: "m6800",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_m6800",
    },
    FamilyEmulatorSpec {
        family: "m6805",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_m6805",
    },
    FamilyEmulatorSpec {
        family: "m6809",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_m6809",
    },
    FamilyEmulatorSpec {
        family: "sparc",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-sparc64",
    },
    FamilyEmulatorSpec {
        family: "systemz",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-s390x",
    },
    FamilyEmulatorSpec {
        family: "loongarch",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-loongarch64",
    },
    FamilyEmulatorSpec {
        family: "wasm",
        tier: EmulatorTier::Wasmtime,
        runner_bin: "wasmtime",
    },
    FamilyEmulatorSpec {
        family: "avr",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_avr",
    },
    FamilyEmulatorSpec {
        family: "xtensa",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-xtensa",
    },
    FamilyEmulatorSpec {
        family: "bpf",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_bpf",
    },
    FamilyEmulatorSpec {
        family: "csky",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "hexagon",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-hexagon",
    },
    FamilyEmulatorSpec {
        family: "msp430",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_msp430",
    },
    FamilyEmulatorSpec {
        family: "m68k",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-m68k",
    },
    FamilyEmulatorSpec {
        family: "ft32",
        tier: EmulatorTier::GdbSim,
        runner_bin: "ft32-elf-run",
    },
    FamilyEmulatorSpec {
        family: "lm32",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_lm32",
    },
    FamilyEmulatorSpec {
        family: "moxie",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_moxie",
    },
    FamilyEmulatorSpec {
        family: "mmix",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "pj",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "mos6502",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_mos6502",
    },
    FamilyEmulatorSpec {
        family: "wdc65816",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_wdc65816",
    },
    FamilyEmulatorSpec {
        family: "mcs51",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_mcs51",
    },
    FamilyEmulatorSpec {
        family: "mcs48",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_mcs48",
    },
    FamilyEmulatorSpec {
        family: "i8085",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_i8085",
    },
    FamilyEmulatorSpec {
        family: "pdp11",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_pdp11",
    },
    FamilyEmulatorSpec {
        family: "z80",
        tier: EmulatorTier::Native,
        runner_bin: "stratum_emu_z80",
    },
    FamilyEmulatorSpec {
        family: "superh",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-sh4",
    },
    FamilyEmulatorSpec {
        family: "nds32",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "nios2",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-nios2",
    },
    FamilyEmulatorSpec {
        family: "ns32k",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "or1k",
        tier: EmulatorTier::QemuUser,
        runner_bin: "qemu-or1k",
    },
    FamilyEmulatorSpec {
        family: "pru",
        tier: EmulatorTier::GdbSim,
        runner_bin: "pru-elf-run",
    },
    FamilyEmulatorSpec {
        family: "rl78",
        tier: EmulatorTier::GdbSim,
        runner_bin: "rl78-elf-run",
    },
    FamilyEmulatorSpec {
        family: "rx",
        tier: EmulatorTier::QemuSystem,
        runner_bin: "qemu-system-rx",
    },
    FamilyEmulatorSpec {
        family: "s12z",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "score",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "spu",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "tic30",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "tic4x",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "tic54x",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "tic6x",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "tilegx",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "tilepro",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "v850",
        tier: EmulatorTier::GdbSim,
        runner_bin: "v850-elf-run",
    },
    FamilyEmulatorSpec {
        family: "vax",
        tier: EmulatorTier::Simh,
        runner_bin: "vax",
    },
    FamilyEmulatorSpec {
        family: "visium",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "xgate",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "xstormy16",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
    FamilyEmulatorSpec {
        family: "z8k",
        tier: EmulatorTier::None,
        runner_bin: "",
    },
];

/// Looks up the [`FamilyEmulatorSpec`] execution-tier policy entry for an ISA family name in
/// [`FAMILY_EMULATORS`].
///
/// Returns `None` if `family` is not a recognized canonical family name.
#[must_use]
pub fn emulator_spec_for_family(family: &str) -> Option<&'static FamilyEmulatorSpec> {
    FAMILY_EMULATORS.iter().find(|spec| spec.family == family)
}

#[cfg(feature = "std")]
mod runners {
    //! Host-side external runner implementations, command builders, and process helpers.

    use super::{
        DEFAULT_EMULATOR_IMAGE, DEFAULT_RX_MACHINE_ARGS, EmulatorTier, Path, PathBuf,
        emulator_spec_for_family,
    };
    use core::fmt;
    use std::process::{Command, Output};

    /// Constructs the configured [`ExternalRunner`] for an ISA family, if it uses an external tier.
    ///
    /// Returns `None` for unknown families, [`EmulatorTier::Native`] (handled in-process by
    /// `stratum_emu_*`), and [`EmulatorTier::None`] (encoding/oracle-only).
    #[must_use]
    pub fn external_runner_for_family(family: &str) -> Option<Box<dyn ExternalRunner>> {
        let spec = emulator_spec_for_family(family)?;
        match spec.tier {
            EmulatorTier::QemuUser => Some(Box::new(DockerQemuRunner::new(spec.runner_bin))),
            EmulatorTier::QemuSystem => Some(Box::new(DockerQemuSystemRunner::new(
                spec.runner_bin,
                DEFAULT_RX_MACHINE_ARGS,
            ))),
            EmulatorTier::Wasmtime => Some(Box::new(WasmtimeRunner)),
            EmulatorTier::Simh => Some(Box::new(DockerSimhRunner::new(spec.runner_bin))),
            EmulatorTier::GdbSim => Some(Box::new(GdbSimRunner::new(spec.runner_bin))),
            EmulatorTier::Native | EmulatorTier::None => None,
        }
    }

    /// Captured process result returned by an external emulator invocation.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ExternalRunResult {
        /// Exit status code (or `-1` if terminated by a signal).
        pub exit_code: i32,
        /// Decoded UTF-8 standard output.
        pub stdout: String,
        /// Decoded UTF-8 standard error.
        pub stderr: String,
    }

    /// Deterministic command specification built prior to host execution.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct CommandSpec {
        /// Executable program name or path.
        pub program: String,
        /// Argument list passed to `program`.
        pub args: Vec<String>,
    }

    /// Common interface for host-process external emulator runners (`wasmtime`, Docker QEMU, SIMH,
    /// and GNU GDB `sim`).
    ///
    /// Concrete implementations ([`WasmtimeRunner`], [`DockerQemuRunner`],
    /// [`DockerQemuSystemRunner`], [`DockerSimhRunner`], and [`GdbSimRunner`]) can be constructed
    /// directly or looked up by ISA family via [`external_runner_for_family`]. Use
    /// [`command_spec`](Self::command_spec) to inspect the deterministic [`CommandSpec`] without
    /// spawning a child process, or [`run`](Self::run) to execute and capture an
    /// [`ExternalRunResult`].
    pub trait ExternalRunner: fmt::Debug {
        /// Returns `true` if the external runtime is available on the host.
        fn is_available(&self) -> bool;

        /// Builds the deterministic [`CommandSpec`] to execute `artifact` with `args`.
        fn command_spec(&self, artifact: &Path, args: &[&str]) -> CommandSpec;

        /// Executes `artifact` with `args` and captures exit code, stdout, and stderr.
        ///
        /// # Errors
        /// Returns an error message if spawning the external runner process fails.
        fn run(&self, artifact: &Path, args: &[&str]) -> Result<ExternalRunResult, String> {
            run_command_spec(&self.command_spec(artifact, args))
        }
    }

    /// External runner executing WebAssembly modules under `wasmtime`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct WasmtimeRunner;

    impl ExternalRunner for WasmtimeRunner {
        fn is_available(&self) -> bool {
            wasmtime_available()
        }

        fn command_spec(&self, artifact: &Path, args: &[&str]) -> CommandSpec {
            wasmtime_command_spec(artifact, args)
        }
    }

    /// External runner executing ELF binaries under QEMU user-mode inside the Stratum Docker emulator
    /// image (`qemu-x86_64`, `qemu-hexagon`, `qemu-or1k`, `qemu-microblaze`, `qemu-xtensa`, etc.).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DockerQemuRunner {
        qemu_bin: String,
        script_path: PathBuf,
    }

    impl DockerQemuRunner {
        /// Creates a runner for `qemu_bin` (for example `"qemu-riscv64"` or `"qemu-hexagon"`) using
        /// the default workspace `oracle/emulator/run-emu.sh` script.
        #[must_use]
        pub fn new(qemu_bin: impl Into<String>) -> Self {
            Self {
                qemu_bin: qemu_bin.into(),
                script_path: default_run_emu_script(),
            }
        }

        /// Creates a runner with an explicit `run-emu.sh` script path.
        #[must_use]
        pub fn with_script(qemu_bin: impl Into<String>, script_path: impl Into<PathBuf>) -> Self {
            Self {
                qemu_bin: qemu_bin.into(),
                script_path: script_path.into(),
            }
        }

        /// Returns the configured QEMU user-mode binary name.
        #[must_use]
        pub fn qemu_bin(&self) -> &str {
            &self.qemu_bin
        }

        /// Returns the configured path to `run-emu.sh`.
        #[must_use]
        pub fn script_path(&self) -> &Path {
            &self.script_path
        }
    }

    impl ExternalRunner for DockerQemuRunner {
        fn is_available(&self) -> bool {
            docker_emulator_available()
        }

        fn command_spec(&self, artifact: &Path, args: &[&str]) -> CommandSpec {
            docker_qemu_command_spec(&self.script_path, &self.qemu_bin, artifact, args)
        }
    }

    /// External runner executing bare-metal kernel ELF images under QEMU system-mode inside the
    /// Stratum Docker emulator image (for example `qemu-system-rx` via `run-emu.sh --kernel`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DockerQemuSystemRunner {
        qemu_system_bin: String,
        machine_args: Vec<String>,
        script_path: PathBuf,
    }

    impl DockerQemuSystemRunner {
        /// Creates a runner for `qemu_system_bin` with default machine arguments using the workspace
        /// `oracle/emulator/run-emu.sh` script.
        #[must_use]
        pub fn new(qemu_system_bin: impl Into<String>, machine_args: &[&str]) -> Self {
            Self {
                qemu_system_bin: qemu_system_bin.into(),
                machine_args: machine_args.iter().map(|&arg| arg.to_owned()).collect(),
                script_path: default_run_emu_script(),
            }
        }

        /// Creates a runner with an explicit `run-emu.sh` script path.
        #[must_use]
        pub fn with_script(
            qemu_system_bin: impl Into<String>,
            machine_args: &[&str],
            script_path: impl Into<PathBuf>,
        ) -> Self {
            Self {
                qemu_system_bin: qemu_system_bin.into(),
                machine_args: machine_args.iter().map(|&arg| arg.to_owned()).collect(),
                script_path: script_path.into(),
            }
        }

        /// Returns the configured QEMU system-mode binary name.
        #[must_use]
        pub fn qemu_system_bin(&self) -> &str {
            &self.qemu_system_bin
        }

        /// Returns the configured machine/board arguments passed before `-kernel`.
        #[must_use]
        pub fn machine_args(&self) -> &[String] {
            &self.machine_args
        }

        /// Returns the configured path to `run-emu.sh`.
        #[must_use]
        pub fn script_path(&self) -> &Path {
            &self.script_path
        }
    }

    impl ExternalRunner for DockerQemuSystemRunner {
        fn is_available(&self) -> bool {
            docker_emulator_available()
        }

        fn command_spec(&self, artifact: &Path, args: &[&str]) -> CommandSpec {
            let machine_refs: Vec<&str> = self.machine_args.iter().map(String::as_str).collect();
            docker_qemu_system_command_spec(
                &self.script_path,
                &self.qemu_system_bin,
                &machine_refs,
                artifact,
                args,
            )
        }
    }

    /// External runner executing SIMH scripts (for example `vax`) inside the Stratum Docker emulator
    /// image via `oracle/emulator/run-emu.sh`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DockerSimhRunner {
        simh_bin: String,
        script_path: PathBuf,
    }

    impl DockerSimhRunner {
        /// Creates a SIMH runner for `simh_bin` (for example `"vax"`) using the default workspace
        /// `oracle/emulator/run-emu.sh` script.
        #[must_use]
        pub fn new(simh_bin: impl Into<String>) -> Self {
            Self {
                simh_bin: simh_bin.into(),
                script_path: default_run_emu_script(),
            }
        }

        /// Creates a SIMH runner with an explicit `run-emu.sh` script path.
        #[must_use]
        pub fn with_script(simh_bin: impl Into<String>, script_path: impl Into<PathBuf>) -> Self {
            Self {
                simh_bin: simh_bin.into(),
                script_path: script_path.into(),
            }
        }

        /// Returns the configured SIMH simulator binary name.
        #[must_use]
        pub fn simh_bin(&self) -> &str {
            &self.simh_bin
        }

        /// Returns the configured path to `run-emu.sh`.
        #[must_use]
        pub fn script_path(&self) -> &Path {
            &self.script_path
        }
    }

    impl ExternalRunner for DockerSimhRunner {
        fn is_available(&self) -> bool {
            docker_emulator_available()
        }

        fn command_spec(&self, artifact: &Path, args: &[&str]) -> CommandSpec {
            docker_simh_command_spec(&self.script_path, &self.simh_bin, artifact, args)
        }
    }

    /// External runner executing ELF images under standalone GNU GDB `sim` binaries.
    ///
    /// Supports standalone simulator executables (`h8300-elf-run`, `v850-elf-run`, `bfin-elf-run`,
    /// etc.), either directly on the host `PATH` or inside a Docker emulator image via
    /// `oracle/emulator/run-emu.sh`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct GdbSimRunner {
        sim_bin: String,
        script_path: Option<PathBuf>,
    }

    impl GdbSimRunner {
        /// Creates a host-`PATH` runner for `sim_bin` (for example `"h8300-elf-run"`).
        #[must_use]
        pub fn new(sim_bin: impl Into<String>) -> Self {
            Self {
                sim_bin: sim_bin.into(),
                script_path: None,
            }
        }

        /// Creates a Docker-hosted GDB `sim` runner using the default workspace
        /// `oracle/emulator/run-emu.sh` script.
        #[must_use]
        pub fn in_docker(sim_bin: impl Into<String>) -> Self {
            Self {
                sim_bin: sim_bin.into(),
                script_path: Some(default_run_emu_script()),
            }
        }

        /// Creates a Docker-hosted GDB `sim` runner with an explicit `run-emu.sh` script path.
        #[must_use]
        pub fn with_script(sim_bin: impl Into<String>, script_path: impl Into<PathBuf>) -> Self {
            Self {
                sim_bin: sim_bin.into(),
                script_path: Some(script_path.into()),
            }
        }

        /// Returns the configured GDB `sim` binary name.
        #[must_use]
        pub fn sim_bin(&self) -> &str {
            &self.sim_bin
        }

        /// Returns the configured `run-emu.sh` path when running inside Docker, or `None` for host
        /// execution.
        #[must_use]
        pub fn script_path(&self) -> Option<&Path> {
            self.script_path.as_deref()
        }
    }

    impl ExternalRunner for GdbSimRunner {
        fn is_available(&self) -> bool {
            match &self.script_path {
                Some(_) => docker_emulator_available(),
                None => gdb_sim_available(&self.sim_bin),
            }
        }

        fn command_spec(&self, artifact: &Path, args: &[&str]) -> CommandSpec {
            match &self.script_path {
                Some(script_path) => {
                    docker_qemu_command_spec(script_path, &self.sim_bin, artifact, args)
                }
                None => gdb_sim_command_spec(&self.sim_bin, artifact, args),
            }
        }
    }

    /// Resolves the Docker emulator image tag from an optional override string.
    #[must_use]
    pub fn resolve_emulator_image(override_image: Option<&str>) -> String {
        match override_image {
            Some(image) if !image.is_empty() => image.to_owned(),
            _ => DEFAULT_EMULATOR_IMAGE.to_owned(),
        }
    }

    /// Returns the default workspace path to `oracle/emulator/run-emu.sh`.
    #[must_use]
    pub fn default_run_emu_script() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../oracle/emulator/run-emu.sh")
    }

    /// Builds the command specification for executing a WebAssembly module under `wasmtime`.
    #[must_use]
    pub fn wasmtime_command_spec(wasm_path: &Path, args: &[&str]) -> CommandSpec {
        let mut cmd_args = Vec::with_capacity(args.len() + 1);
        cmd_args.push(wasm_path.to_string_lossy().into_owned());
        for &arg in args {
            cmd_args.push(arg.to_owned());
        }
        CommandSpec {
            program: "wasmtime".to_owned(),
            args: cmd_args,
        }
    }

    /// Builds the command specification for running an ELF binary under `oracle/emulator/run-emu.sh`.
    #[must_use]
    pub fn docker_qemu_command_spec(
        script_path: &Path,
        qemu_bin: &str,
        elf_path: &Path,
        args: &[&str],
    ) -> CommandSpec {
        let mut cmd_args = Vec::with_capacity(args.len() + 3);
        cmd_args.push(script_path.to_string_lossy().into_owned());
        cmd_args.push(qemu_bin.to_owned());
        cmd_args.push(elf_path.to_string_lossy().into_owned());
        for &arg in args {
            cmd_args.push(arg.to_owned());
        }
        CommandSpec {
            program: "bash".to_owned(),
            args: cmd_args,
        }
    }

    /// Builds the command specification for running a bare-metal kernel ELF under QEMU system-mode
    /// via `oracle/emulator/run-emu.sh --kernel`.
    #[must_use]
    pub fn docker_qemu_system_command_spec(
        script_path: &Path,
        qemu_system_bin: &str,
        machine_args: &[&str],
        kernel_path: &Path,
        extra_args: &[&str],
    ) -> CommandSpec {
        let mut cmd_args = Vec::with_capacity(machine_args.len() + extra_args.len() + 4);
        cmd_args.push(script_path.to_string_lossy().into_owned());
        cmd_args.push("--kernel".to_owned());
        cmd_args.push(qemu_system_bin.to_owned());
        cmd_args.push(kernel_path.to_string_lossy().into_owned());
        for &arg in machine_args {
            cmd_args.push(arg.to_owned());
        }
        for &arg in extra_args {
            cmd_args.push(arg.to_owned());
        }
        CommandSpec {
            program: "bash".to_owned(),
            args: cmd_args,
        }
    }

    /// Builds the command specification for running a SIMH simulator script inside the Docker image
    /// via `oracle/emulator/run-emu.sh`.
    #[must_use]
    pub fn docker_simh_command_spec(
        script_path: &Path,
        simh_bin: &str,
        simh_script_path: &Path,
        args: &[&str],
    ) -> CommandSpec {
        docker_qemu_command_spec(script_path, simh_bin, simh_script_path, args)
    }

    /// Builds the command specification for running an ELF binary directly under a host GNU GDB
    /// `sim` executable (`<target>-run`).
    #[must_use]
    pub fn gdb_sim_command_spec(sim_bin: &str, elf_path: &Path, args: &[&str]) -> CommandSpec {
        let mut cmd_args = Vec::with_capacity(args.len() + 1);
        cmd_args.push(elf_path.to_string_lossy().into_owned());
        for &arg in args {
            cmd_args.push(arg.to_owned());
        }
        CommandSpec {
            program: sim_bin.to_owned(),
            args: cmd_args,
        }
    }

    /// Converts a raw process [`Output`] into an [`ExternalRunResult`].
    #[must_use]
    pub fn parse_process_output(output: &Output) -> ExternalRunResult {
        ExternalRunResult {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Executes a [`CommandSpec`] on the host and captures its exit code, stdout, and stderr.
    ///
    /// # Errors
    /// Returns an error message if spawning the child process fails.
    pub fn run_command_spec(spec: &CommandSpec) -> Result<ExternalRunResult, String> {
        let output = Command::new(&spec.program)
            .args(&spec.args)
            .output()
            .map_err(|err| format!("failed to spawn {}: {err}", spec.program))?;
        Ok(parse_process_output(&output))
    }

    /// Probes whether `program` succeeds when invoked with `args`.
    #[must_use]
    pub fn probe_command(program: &str, args: &[&str]) -> bool {
        Command::new(program)
            .args(args)
            .output()
            .is_ok_and(|out| out.status.success())
    }

    /// Returns `true` if `wasmtime` is installed and executable on `PATH`.
    #[must_use]
    pub fn wasmtime_available() -> bool {
        probe_command("wasmtime", &["--version"])
    }

    /// Returns `true` if `sim_bin` (for example `"h8300-elf-run"`) is executable on `PATH`.
    #[must_use]
    pub fn gdb_sim_available(sim_bin: &str) -> bool {
        probe_command(sim_bin, &["--version"])
    }

    /// Returns `true` if `docker` can inspect the configured Stratum emulator image.
    #[must_use]
    pub fn docker_emulator_available() -> bool {
        let image = resolve_emulator_image(std::env::var("STRATUM_EMULATOR_IMAGE").ok().as_deref());
        probe_command("docker", &["image", "inspect", &image])
    }

    /// Runs `wasm_path` with `args` using `wasmtime`.
    ///
    /// # Errors
    /// Returns an error message if spawning `wasmtime` fails.
    pub fn run_wasmtime(wasm_path: &Path, args: &[&str]) -> Result<ExternalRunResult, String> {
        WasmtimeRunner.run(wasm_path, args)
    }

    /// Runs `elf_path` under `qemu_bin` inside the Stratum Docker emulator image via `run-emu.sh`.
    ///
    /// # Errors
    /// Returns an error message if spawning `bash` / `run-emu.sh` fails.
    pub fn run_docker_qemu(
        qemu_bin: &str,
        elf_path: &Path,
        args: &[&str],
    ) -> Result<ExternalRunResult, String> {
        DockerQemuRunner::new(qemu_bin).run(elf_path, args)
    }

    /// Runs `kernel_path` under `qemu_system_bin` inside the Stratum Docker emulator image via
    /// `run-emu.sh --kernel`.
    ///
    /// # Errors
    /// Returns an error message if spawning `bash` / `run-emu.sh` fails.
    pub fn run_docker_qemu_system(
        qemu_system_bin: &str,
        machine_args: &[&str],
        kernel_path: &Path,
        extra_args: &[&str],
    ) -> Result<ExternalRunResult, String> {
        DockerQemuSystemRunner::new(qemu_system_bin, machine_args).run(kernel_path, extra_args)
    }

    /// Runs `simh_script_path` under `simh_bin` inside the Stratum Docker emulator image via
    /// `run-emu.sh`.
    ///
    /// # Errors
    /// Returns an error message if spawning `bash` / `run-emu.sh` fails.
    pub fn run_docker_simh(
        simh_bin: &str,
        simh_script_path: &Path,
        args: &[&str],
    ) -> Result<ExternalRunResult, String> {
        DockerSimhRunner::new(simh_bin).run(simh_script_path, args)
    }

    /// Runs `elf_path` under host GDB `sim` binary `sim_bin`.
    ///
    /// # Errors
    /// Returns an error message if spawning `sim_bin` fails.
    pub fn run_gdb_sim(
        sim_bin: &str,
        elf_path: &Path,
        args: &[&str],
    ) -> Result<ExternalRunResult, String> {
        GdbSimRunner::new(sim_bin).run(elf_path, args)
    }
}

#[cfg(feature = "std")]
pub use runners::*;

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn tier_round_trip_and_family_registry_lookup() {
        for (tier, name) in [
            (EmulatorTier::Native, "native"),
            (EmulatorTier::QemuUser, "qemu-user"),
            (EmulatorTier::QemuSystem, "qemu-system"),
            (EmulatorTier::Wasmtime, "wasmtime"),
            (EmulatorTier::Simh, "simh"),
            (EmulatorTier::GdbSim, "gdb-sim"),
            (EmulatorTier::None, "none"),
        ] {
            assert_eq!(tier.as_str(), name);
            assert_eq!(tier.to_string(), name);
            assert_eq!(EmulatorTier::parse(name), Some(tier));
        }
        assert_eq!(EmulatorTier::parse("unknown-tier"), None);
        assert_eq!(FAMILY_EMULATORS.len(), 83);
        assert!(emulator_spec_for_family("nonexistent-arch").is_none());
        assert!(external_runner_for_family("nonexistent-arch").is_none());
        assert!(external_runner_for_family("mos6502").is_none());
        assert!(external_runner_for_family("ia64").is_none());

        let script = default_run_emu_script();
        assert_eq!(
            external_runner_for_family("hexagon")
                .map(|runner| runner.command_spec(Path::new("/tmp/hex.elf"), &[])),
            Some(docker_qemu_command_spec(
                &script,
                "qemu-hexagon",
                Path::new("/tmp/hex.elf"),
                &[],
            ))
        );
        assert_eq!(
            external_runner_for_family("rx")
                .map(|runner| runner.command_spec(Path::new("/tmp/rx.elf"), &[])),
            Some(docker_qemu_system_command_spec(
                &script,
                "qemu-system-rx",
                DEFAULT_RX_MACHINE_ARGS,
                Path::new("/tmp/rx.elf"),
                &[],
            ))
        );
        assert_eq!(
            external_runner_for_family("wasm")
                .map(|runner| runner.command_spec(Path::new("/tmp/app.wasm"), &[])),
            Some(wasmtime_command_spec(Path::new("/tmp/app.wasm"), &[]))
        );
        assert_eq!(
            external_runner_for_family("vax")
                .map(|runner| runner.command_spec(Path::new("/tmp/vax.ini"), &[])),
            Some(docker_simh_command_spec(
                &script,
                "vax",
                Path::new("/tmp/vax.ini"),
                &[],
            ))
        );
        assert_eq!(
            external_runner_for_family("h8300")
                .map(|runner| runner.command_spec(Path::new("/tmp/h8.elf"), &["--trace"])),
            Some(gdb_sim_command_spec(
                "h8300-elf-run",
                Path::new("/tmp/h8.elf"),
                &["--trace"],
            ))
        );
    }

    #[test]
    fn command_builders_runners_and_image_resolution() {
        assert_eq!(resolve_emulator_image(None), DEFAULT_EMULATOR_IMAGE);
        assert_eq!(resolve_emulator_image(Some("")), DEFAULT_EMULATOR_IMAGE);
        assert_eq!(
            resolve_emulator_image(Some("custom-emu:v2")),
            "custom-emu:v2"
        );

        let wspec = WasmtimeRunner.command_spec(Path::new("/tmp/prog.wasm"), &["--arg1", "val"]);
        assert_eq!(wspec.program, "wasmtime");
        assert_eq!(wspec.args, vec!["/tmp/prog.wasm", "--arg1", "val"]);

        let script = default_run_emu_script();
        assert!(script.ends_with("oracle/emulator/run-emu.sh"));
        let runner = DockerQemuRunner::with_script("qemu-riscv64", &script);
        assert_eq!(runner.qemu_bin(), "qemu-riscv64");
        assert_eq!(runner.script_path(), script.as_path());
        let dspec = runner.command_spec(Path::new("/tmp/prog.elf"), &["hello"]);
        assert_eq!(dspec.program, "bash");
        assert_eq!(
            dspec.args,
            vec![
                script.to_string_lossy().into_owned(),
                "qemu-riscv64".to_owned(),
                "/tmp/prog.elf".to_owned(),
                "hello".to_owned(),
            ]
        );

        let sys_runner =
            DockerQemuSystemRunner::with_script("qemu-system-rx", DEFAULT_RX_MACHINE_ARGS, &script);
        assert_eq!(sys_runner.qemu_system_bin(), "qemu-system-rx");
        assert_eq!(
            sys_runner.machine_args(),
            &["-M", "gdbsim-r5f562n8", "-nographic"]
        );
        assert_eq!(sys_runner.script_path(), script.as_path());
        let sspec = sys_runner.command_spec(Path::new("/tmp/rx.elf"), &["-monitor", "none"]);
        assert_eq!(sspec.program, "bash");
        assert_eq!(
            sspec.args,
            vec![
                script.to_string_lossy().into_owned(),
                "--kernel".to_owned(),
                "qemu-system-rx".to_owned(),
                "/tmp/rx.elf".to_owned(),
                "-M".to_owned(),
                "gdbsim-r5f562n8".to_owned(),
                "-nographic".to_owned(),
                "-monitor".to_owned(),
                "none".to_owned(),
            ]
        );

        let simh_runner = DockerSimhRunner::with_script("vax", &script);
        assert_eq!(simh_runner.simh_bin(), "vax");
        assert_eq!(simh_runner.script_path(), script.as_path());
        let simh_spec = simh_runner.command_spec(Path::new("/tmp/boot.ini"), &["-q"]);
        assert_eq!(simh_spec.program, "bash");
        assert_eq!(
            simh_spec.args,
            vec![
                script.to_string_lossy().into_owned(),
                "vax".to_owned(),
                "/tmp/boot.ini".to_owned(),
                "-q".to_owned(),
            ]
        );

        let gdb_host = GdbSimRunner::new("v850-elf-run");
        assert_eq!(gdb_host.sim_bin(), "v850-elf-run");
        assert_eq!(gdb_host.script_path(), None);
        let gdb_host_spec = gdb_host.command_spec(Path::new("/tmp/v850.elf"), &["-t"]);
        assert_eq!(gdb_host_spec.program, "v850-elf-run");
        assert_eq!(gdb_host_spec.args, vec!["/tmp/v850.elf", "-t"]);

        let gdb_docker = GdbSimRunner::in_docker("bfin-elf-run");
        assert_eq!(gdb_docker.sim_bin(), "bfin-elf-run");
        assert_eq!(gdb_docker.script_path(), Some(script.as_path()));
        let gdb_docker_custom = GdbSimRunner::with_script("bfin-elf-run", &script);
        assert_eq!(gdb_docker, gdb_docker_custom);
        let gdb_docker_spec = gdb_docker.command_spec(Path::new("/tmp/bfin.elf"), &["--trace"]);
        assert_eq!(gdb_docker_spec.program, "bash");
        assert_eq!(
            gdb_docker_spec.args,
            vec![
                script.to_string_lossy().into_owned(),
                "bfin-elf-run".to_owned(),
                "/tmp/bfin.elf".to_owned(),
                "--trace".to_owned(),
            ]
        );
    }

    #[test]
    fn command_execution_probing_and_wrappers() {
        assert!(probe_command("/bin/sh", &["-c", "exit 0"]));
        assert!(!probe_command("/bin/sh", &["-c", "exit 1"]));
        assert!(!probe_command("stratum-nonexistent-emu-binary-xyz", &[]));

        let ok = run_command_spec(&CommandSpec {
            program: "/bin/sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                "printf 'hello'; printf 'warn' >&2; exit 0".to_owned(),
            ],
        });
        assert_eq!(
            ok,
            Ok(ExternalRunResult {
                exit_code: 0,
                stdout: "hello".to_owned(),
                stderr: "warn".to_owned(),
            })
        );

        let nonzero = run_command_spec(&CommandSpec {
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "exit 42".to_owned()],
        });
        assert_eq!(nonzero.map(|r| r.exit_code), Ok(42));

        let signaled = run_command_spec(&CommandSpec {
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "kill -9 $$".to_owned()],
        });
        assert_eq!(signaled.map(|r| r.exit_code), Ok(-1));

        let err = run_command_spec(&CommandSpec {
            program: "stratum-nonexistent-emu-binary-xyz".to_owned(),
            args: vec![],
        });
        assert!(err.is_err());

        let dyn_wasm: Box<dyn ExternalRunner> = Box::new(WasmtimeRunner);
        let dyn_qemu: Box<dyn ExternalRunner> = Box::new(DockerQemuRunner::new("qemu-riscv64"));
        let dyn_sys: Box<dyn ExternalRunner> = Box::new(DockerQemuSystemRunner::new(
            "qemu-system-rx",
            DEFAULT_RX_MACHINE_ARGS,
        ));
        let dyn_simh: Box<dyn ExternalRunner> = Box::new(DockerSimhRunner::new("vax"));
        let dyn_gdb_host: Box<dyn ExternalRunner> =
            Box::new(GdbSimRunner::new("stratum-nonexistent-gdb-sim-xyz"));
        let dyn_gdb_docker: Box<dyn ExternalRunner> =
            Box::new(GdbSimRunner::in_docker("h8300-elf-run"));
        let _ = dyn_wasm.is_available();
        let _ = dyn_qemu.is_available();
        let _ = dyn_sys.is_available();
        let _ = dyn_simh.is_available();
        assert!(!dyn_gdb_host.is_available());
        let _ = dyn_gdb_docker.is_available();

        #[expect(
            clippy::let_underscore_must_use,
            reason = "smoke test exercises runner wrappers regardless of host tool availability"
        )]
        {
            let _ = run_wasmtime(Path::new("/nonexistent/stratum_test.wasm"), &[]);
            let _ = run_docker_qemu(
                "qemu-riscv64",
                Path::new("/nonexistent/stratum_test.elf"),
                &[],
            );
            let _ = run_docker_qemu_system(
                "qemu-system-rx",
                DEFAULT_RX_MACHINE_ARGS,
                Path::new("/nonexistent/stratum_test.elf"),
                &[],
            );
            let _ = run_docker_simh("vax", Path::new("/nonexistent/stratum_test.ini"), &[]);
        }
        assert!(
            run_gdb_sim(
                "stratum-nonexistent-gdb-sim-xyz",
                Path::new("/nonexistent/stratum_test.elf"),
                &[],
            )
            .is_err()
        );
    }
}
