//! Integration tests (`hello_world`) for `stratum_asm_targets`.

use stratum_asm::{AsmBridge, AsmModule, AsmTarget, IsaFamily, ObjectLowering, TargetBackend};
use stratum_asm_parser::parse;
use stratum_asm_targets::{ALL_FAMILIES, backend_for_family};
use stratum_elf::{read as read_elf, samples as elf_samples, write as write_elf};
use stratum_macho::{samples as macho_samples, write as write_macho};
use stratum_oir::{
    Architecture, BinaryFormat, ObjectModule, SectionKind, SymbolBinding, SymbolKind, TargetSpec,
};

const HELLO: &[u8] = b"Hello, world!\n";

#[derive(Debug, Clone, Copy)]
struct HelloCase {
    family: IsaFamily,
    target: TargetSpec,
    instruction: &'static [u8],
}

#[expect(
    clippy::print_stderr,
    reason = "integration test failure diagnostic before abort"
)]
fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        eprintln!("unexpected error: {error:?}");
        std::process::abort();
    })
}

fn some<T>(value: Option<T>) -> T {
    value.unwrap_or_else(|| std::process::abort())
}

fn section_data(module: &ObjectModule, kind: SectionKind) -> &[u8] {
    let (_, section) = some(module.sections().find(|(_, section)| section.kind == kind));
    &section.data
}

fn elf_supported(architecture: Architecture) -> bool {
    !matches!(
        architecture,
        Architecture::M6800
            | Architecture::M6805
            | Architecture::M6809
            | Architecture::I8085
            | Architecture::Mos6502
            | Architecture::Wdc65816
            | Architecture::Pdp11
            | Architecture::Tic30
            | Architecture::Tic4x
            | Architecture::Tic54x
            | Architecture::Z8k
            | Architecture::Wasm32
            | Architecture::Wasm64
    )
}

fn configure_target(module: &mut AsmModule, family: IsaFamily) {
    if family == IsaFamily::Kvx {
        let feature = must(module.intern("kv3-v2-bcu"));
        let mode = must(module.intern("kv3-v2"));
        module.target_mut().features.push(feature);
        module.target_mut().mode = Some(mode);
    }
}

fn expected_profile_flags(family: IsaFamily, target: TargetSpec) -> Option<u32> {
    if family == IsaFamily::Kvx {
        Some(0x2308)
    } else {
        target.default_elf_header_flags()
    }
}

fn instruction_source(family: IsaFamily) -> &'static str {
    match family {
        IsaFamily::X86 => "syscall",
        IsaFamily::Arm => "mov reg(r0,class=gpr,index=0), reg(r0,class=gpr,index=0)",
        IsaFamily::Ia64 => {
            "bundle imm(0), imm(0), imm(0), imm(0), imm(0), imm(0), imm(0), imm(0), imm(0), imm(0), imm(0), imm(0), imm(0), imm(0), imm(0), imm(0)"
        }
        IsaFamily::Bpf => "exit",
        IsaFamily::Csky => "mov16 reg(r0,class=gpr,index=0), reg(r0,class=gpr,index=0)",
        IsaFamily::Dlx => "rfe",
        IsaFamily::Frv => "fnop",
        IsaFamily::Kvx => "await",
        IsaFamily::Microblaze => {
            "add reg(r0,class=general,index=0), reg(r0,class=general,index=0), reg(r0,class=general,index=0)"
        }
        IsaFamily::Lm32 => "addi reg(r0,class=gpr,index=0), reg(r0,class=gpr,index=0), imm(0)",
        IsaFamily::Mmix => "swym imm(1), imm(2), imm(3)",
        IsaFamily::Or1k => "l.nop",
        _ => "nop",
    }
}

fn hello_source(case: HelloCase) -> String {
    format!(
        ".text\n\
         .symbol _start binding=global kind=function size={} flags=none\n\
         _start:\n\
         {}\n\
         .rodata\n\
         .symbol message binding=local kind=object size={} flags=none\n\
         message:\n\
         .byte 0x48 0x65 0x6c 0x6c 0x6f 0x2c 0x20 0x77 0x6f 0x72 0x6c 0x64 0x21 0x0a\n",
        case.instruction.len(),
        instruction_source(case.family),
        HELLO.len(),
    )
}

fn hello_module(case: HelloCase) -> AsmModule {
    let mut module = must(parse(
        &hello_source(case),
        AsmTarget::from_spec(case.target),
    ));
    configure_target(&mut module, case.family);
    assert_eq!(module.target().family, case.family);
    assert_eq!(module.symbol_count(), 2);

    let backend = backend_for_family(case.family);
    let mut decoded_module = AsmModule::from_target_spec(case.target);
    configure_target(&mut decoded_module, case.family);

    let decoded = some(must(
        backend.decode_instruction(&mut decoded_module, case.instruction),
    ));
    assert_eq!(decoded.1, case.instruction.len(), "{:?}", case.family);
    let mut instruction = decoded.0;
    instruction.encoding = None;
    assert_eq!(
        must(backend.encode_instruction(&decoded_module, &instruction)),
        case.instruction,
        "{:?}",
        case.family
    );
    module
}

fn assert_image_symbol_contract(module: &ObjectModule) {
    let start =
        some(module.symbols().find_map(|(_, symbol)| {
            (must(module.resolve(symbol.name)) == "_start").then_some(symbol)
        }));
    assert_eq!(start.kind, SymbolKind::Function);
    assert_eq!(start.binding, SymbolBinding::Global);

    let message = some(module.symbols().find_map(|(_, symbol)| {
        (must(module.resolve(symbol.name)) == "message").then_some(symbol)
    }));
    assert_eq!(message.kind, SymbolKind::Object);
    assert_eq!(message.binding, SymbolBinding::Local);
}

fn assert_case(case: HelloCase) {
    let module = hello_module(case);
    let bridge = ObjectLowering::new(backend_for_family(case.family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    if let Some(expected) = expected_profile_flags(case.family, case.target) {
        assert_eq!(some(object.elf()).header_flags, expected);
    }
    assert_eq!(section_data(&object, SectionKind::Text), case.instruction);
    assert_eq!(section_data(&object, SectionKind::ReadOnlyData), HELLO);
    assert_eq!(object.symbol_count(), 2);
    assert_image_symbol_contract(&object);
    assert!(!instruction_source(case.family).starts_with("insn8"));

    let round_trip_object = if elf_supported(case.target.arch) {
        let encoded = must(write_elf(&object));
        let parsed = must(read_elf(&encoded));
        if let Some(expected) = expected_profile_flags(case.family, case.target) {
            assert_eq!(some(parsed.elf()).header_flags, expected);
        }
        assert_eq!(parsed.target(), case.target);
        assert_eq!(section_data(&parsed, SectionKind::Text), case.instruction);
        assert_eq!(section_data(&parsed, SectionKind::ReadOnlyData), HELLO);
        assert_eq!(parsed.symbol_count(), 2);
        parsed
    } else {
        object
    };

    let raised = must(bridge.raise_from_oir(&round_trip_object));
    assert_eq!(raised.symbol_count(), 2);
    let relowered = must(bridge.lower_to_oir(&raised, BinaryFormat::Elf));
    if let Some(expected) = expected_profile_flags(case.family, case.target) {
        assert_eq!(some(relowered.elf()).header_flags, expected);
    }
    assert_eq!(
        section_data(&relowered, SectionKind::Text),
        case.instruction
    );
    assert_eq!(section_data(&relowered, SectionKind::ReadOnlyData), HELLO);
    assert_eq!(relowered.symbol_count(), 2);
    assert_image_symbol_contract(&relowered);
}

const MESSAGE_SOURCE: &str =
    ".byte 0x48 0x65 0x6c 0x6c 0x6f 0x2c 0x20 0x77 0x6f 0x72 0x6c 0x64 0x21 0x0a\n";

const AARCH64_LINUX_INSTRUCTIONS: &str = "movz %x0, imm(1)\n\
     adr %x1, imm(28)\n\
     movz %x2, imm(14)\n\
     movz %x8, imm(64)\n\
     svc imm(0)\n\
     movz %x0, imm(0)\n\
     movz %x8, imm(93)\n\
     svc imm(0)\n";

const AARCH64_MACOS_INSTRUCTIONS: &str = "movz %x0, imm(1)\n\
     adr %x1, imm(28)\n\
     movz %x2, imm(14)\n\
     movz %x16, imm(4)\n\
     svc imm(128)\n\
     movz %x0, imm(0)\n\
     movz %x16, imm(1)\n\
     svc imm(128)\n";

// The x86 backend's declared structured subset does not include the 32-bit-immediate moves used
// by the trusted samples. Those instructions remain explicit raw transport; `syscall` is encoded
// through the backend's structured form. These contracts make no claim of full x86 assembly.
const X86_64_LINUX_INSTRUCTIONS: &str = "insn imm(0xb8), imm(0x01), imm(0), imm(0), imm(0)\n\
     insn imm(0xbf), imm(0x01), imm(0), imm(0), imm(0)\n\
     insn imm(0x48), imm(0xbe), imm(0x27), imm(0x10), imm(0x40), imm(0), imm(0), imm(0), imm(0), imm(0)\n\
     insn imm(0xba), imm(0x0e), imm(0), imm(0), imm(0)\n\
     syscall\n\
     insn imm(0xb8), imm(0x3c), imm(0), imm(0), imm(0)\n\
     insn imm(0xbf), imm(0), imm(0), imm(0), imm(0)\n\
     syscall\n";

const X86_64_MACOS_INSTRUCTIONS: &str = "insn imm(0xb8), imm(0x04), imm(0), imm(0), imm(0x02)\n\
     insn imm(0xbf), imm(0x01), imm(0), imm(0), imm(0)\n\
     insn imm(0x48), imm(0x8d), imm(0x35), imm(0x10), imm(0), imm(0), imm(0)\n\
     insn imm(0xba), imm(0x0e), imm(0), imm(0), imm(0)\n\
     syscall\n\
     insn imm(0xb8), imm(0x01), imm(0), imm(0), imm(0x02)\n\
     insn imm(0x31), imm(0xff)\n\
     syscall\n";

fn executable_source(instructions: &str) -> String {
    format!(".text\n_start:\n{instructions}{MESSAGE_SOURCE}")
}

fn assemble_executable_text(
    instructions: &str,
    target: TargetSpec,
    format: BinaryFormat,
) -> Vec<u8> {
    let module = must(parse(
        &executable_source(instructions),
        AsmTarget::from_spec(target),
    ));
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, format));
    assert_eq!(object.section_count(), 1);
    section_data(&object, SectionKind::Text).to_vec()
}

fn elf_executable(instructions: &str, reference: stratum_oir::Result<ObjectModule>) -> Vec<u8> {
    let mut reference = must(reference);
    let assembled = assemble_executable_text(instructions, reference.target(), BinaryFormat::Elf);
    install_assembled_text(&mut reference, assembled);
    must(write_elf(&reference))
}

fn macho_executable(instructions: &str, reference: stratum_oir::Result<ObjectModule>) -> Vec<u8> {
    let mut reference = must(reference);
    let assembled = assemble_executable_text(instructions, reference.target(), BinaryFormat::MachO);
    install_assembled_text(&mut reference, assembled);
    must(write_macho(&reference))
}

fn install_assembled_text(module: &mut ObjectModule, assembled: Vec<u8>) {
    let section = some(
        module
            .sections()
            .find_map(|(id, section)| (section.kind == SectionKind::Text).then_some(id)),
    );
    assert_eq!(assembled, module.section(section).data);
    let size = must(u64::try_from(assembled.len()));
    let text = module.section_mut(section);
    text.data = assembled;
    text.size = size;
}

fn aarch64_linux_executable() -> Vec<u8> {
    elf_executable(
        AARCH64_LINUX_INSTRUCTIONS,
        elf_samples::hello_world_aarch64_linux(),
    )
}

fn x86_64_linux_executable() -> Vec<u8> {
    elf_executable(
        X86_64_LINUX_INSTRUCTIONS,
        elf_samples::hello_world_x86_64_linux(),
    )
}

fn aarch64_macos_executable() -> Vec<u8> {
    macho_executable(
        AARCH64_MACOS_INSTRUCTIONS,
        macho_samples::hello_world_aarch64_macos(),
    )
}

fn x86_64_macos_executable() -> Vec<u8> {
    macho_executable(
        X86_64_MACOS_INSTRUCTIONS,
        macho_samples::hello_world_x86_64_macos(),
    )
}

#[test]
fn structured_aarch64_programs_match_trusted_executable_text() {
    let _ = aarch64_linux_executable();
    let _ = aarch64_macos_executable();
}

#[test]
fn mixed_transport_x86_64_programs_match_trusted_executable_text() {
    let _ = x86_64_linux_executable();
    let _ = x86_64_macos_executable();
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
fn run_native(name: &str, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;

    let path = std::env::temp_dir().join(format!("stratum_asm_{name}_{}", std::process::id()));
    must(std::fs::write(&path, bytes));
    must(std::fs::set_permissions(
        &path,
        std::fs::Permissions::from_mode(0o755),
    ));
    let output = must(std::process::Command::new(&path).output());
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort temporary file cleanup"
    )]
    let _ = std::fs::remove_file(&path);
    assert!(
        output.status.success(),
        "process failed: {:?}",
        output.status
    );
    assert_eq!(output.stdout, HELLO);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn assembled_x86_64_linux_program_executes_on_native_host() {
    run_native("x86_64_linux", &x86_64_linux_executable());
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn assembled_aarch64_linux_program_executes_on_native_host() {
    run_native("aarch64_linux", &aarch64_linux_executable());
}

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
#[test]
fn assembled_x86_64_macos_program_executes_on_native_host() {
    run_native("x86_64_macos", &x86_64_macos_executable());
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn assembled_aarch64_macos_program_executes_on_native_host() {
    run_native("aarch64_macos", &aarch64_macos_executable());
}

const HELLO_CASES: [HelloCase; ALL_FAMILIES.len()] = [
    HelloCase {
        family: IsaFamily::X86,
        target: TargetSpec::x86_64(),
        instruction: &[0x0f, 0x05],
    },
    HelloCase {
        family: IsaFamily::Arm,
        target: TargetSpec::arm(),
        instruction: &[0x00, 0x00, 0xa0, 0xe1],
    },
    HelloCase {
        family: IsaFamily::Aarch64,
        target: TargetSpec::aarch64(),
        instruction: &[0x1f, 0x20, 0x03, 0xd5],
    },
    HelloCase {
        family: IsaFamily::Alpha,
        target: TargetSpec::alpha(),
        instruction: &[0x1f, 0x04, 0xff, 0x47],
    },
    HelloCase {
        family: IsaFamily::Ia64,
        target: TargetSpec::ia64(),
        instruction: &[0; 16],
    },
    HelloCase {
        family: IsaFamily::Riscv,
        target: TargetSpec::riscv64(),
        instruction: &[0x13, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::PowerPc,
        target: TargetSpec::powerpc(),
        instruction: &[0x60, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::PaRisc,
        target: TargetSpec::parisc(),
        instruction: &[0x08, 0x00, 0x02, 0x40],
    },
    HelloCase {
        family: IsaFamily::Mips,
        target: TargetSpec::mips(),
        instruction: &[0x00, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Sparc,
        target: TargetSpec::sparc(),
        instruction: &[0x01, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::SystemZ,
        target: TargetSpec::s390x(),
        instruction: &[0x47, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::LoongArch,
        target: TargetSpec::loongarch64(),
        instruction: &[0x00, 0x00, 0x40, 0x03],
    },
    HelloCase {
        family: IsaFamily::Wasm,
        target: TargetSpec::wasm32(),
        instruction: &[0x01],
    },
    HelloCase {
        family: IsaFamily::Avr,
        target: TargetSpec::avr(),
        instruction: &[0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Bpf,
        target: TargetSpec::bpf(),
        instruction: &[0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Csky,
        target: TargetSpec::csky(),
        instruction: &[0x03, 0x6c],
    },
    HelloCase {
        family: IsaFamily::Arc,
        target: TargetSpec::arc(),
        instruction: &[0x4a, 0x26, 0x00, 0x70],
    },
    HelloCase {
        family: IsaFamily::Bfin,
        target: TargetSpec::bfin(),
        instruction: &[0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Cr16,
        target: TargetSpec::cr16(),
        instruction: &[0x00, 0x2c],
    },
    HelloCase {
        family: IsaFamily::Cris,
        target: TargetSpec::cris(),
        instruction: &[0xb0, 0x05],
    },
    HelloCase {
        family: IsaFamily::Crx,
        target: TargetSpec::crx(),
        instruction: &[0x02, 0x30],
    },
    HelloCase {
        family: IsaFamily::D10v,
        target: TargetSpec::d10v(),
        instruction: &[0x2f, 0x00, 0x5e, 0x00],
    },
    HelloCase {
        family: IsaFamily::D30v,
        target: TargetSpec::d30v(),
        instruction: &[0x00, 0xf0, 0x00, 0x00, 0x00, 0xf0, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Dlx,
        target: TargetSpec::dlx(),
        instruction: &[0x40, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Epiphany,
        target: TargetSpec::epiphany(),
        instruction: &[0xa2, 0x01],
    },
    HelloCase {
        family: IsaFamily::Fr30,
        target: TargetSpec::fr30(),
        instruction: &[0x9f, 0xa0],
    },
    HelloCase {
        family: IsaFamily::Frv,
        target: TargetSpec::frv(),
        instruction: &[0x81, 0xe4, 0x03, 0x40],
    },
    HelloCase {
        family: IsaFamily::H8300,
        target: TargetSpec::h8300(),
        instruction: &[0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Ip2k,
        target: TargetSpec::ip2k(),
        instruction: &[0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Iq2000,
        target: TargetSpec::iq2000(),
        instruction: &[0x00, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Kvx,
        target: TargetSpec::kvx(),
        instruction: &[0x00, 0x00, 0xa0, 0x0f],
    },
    HelloCase {
        family: IsaFamily::M32c,
        target: TargetSpec::m32c(),
        instruction: &[0xde],
    },
    HelloCase {
        family: IsaFamily::M32r,
        target: TargetSpec::m32r(),
        instruction: &[0x70, 0x00],
    },
    HelloCase {
        family: IsaFamily::M68hc11,
        target: TargetSpec::m68hc11(),
        instruction: &[0x01],
    },
    HelloCase {
        family: IsaFamily::Mcore,
        target: TargetSpec::mcore(),
        instruction: &[0x00, 0x12],
    },
    HelloCase {
        family: IsaFamily::Mep,
        target: TargetSpec::mep(),
        instruction: &[0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Metag,
        target: TargetSpec::metag(),
        instruction: &[0xfe, 0xff, 0xff, 0xa0],
    },
    HelloCase {
        family: IsaFamily::Microblaze,
        target: TargetSpec::microblaze(),
        instruction: &[0x00, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Mn10200,
        target: TargetSpec::mn10200(),
        instruction: &[0xf6],
    },
    HelloCase {
        family: IsaFamily::Mn10300,
        target: TargetSpec::mn10300(),
        instruction: &[0xcb],
    },
    HelloCase {
        family: IsaFamily::Mt,
        target: TargetSpec::mt(),
        instruction: &[0x12, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Hexagon,
        target: TargetSpec::hexagon(),
        instruction: &[0x00, 0xc0, 0x00, 0x7f],
    },
    HelloCase {
        family: IsaFamily::Msp430,
        target: TargetSpec::msp430(),
        instruction: &[0x03, 0x43],
    },
    HelloCase {
        family: IsaFamily::M6800,
        target: TargetSpec::m6800(),
        instruction: &[0x01],
    },
    HelloCase {
        family: IsaFamily::M6805,
        target: TargetSpec::m6805(),
        instruction: &[0x9d],
    },
    HelloCase {
        family: IsaFamily::M6809,
        target: TargetSpec::m6809(),
        instruction: &[0x12],
    },
    HelloCase {
        family: IsaFamily::M68k,
        target: TargetSpec::m68k(),
        instruction: &[0x4e, 0x71],
    },
    HelloCase {
        family: IsaFamily::Ft32,
        target: TargetSpec::ft32(),
        instruction: &[0x00, 0x40, 0x00, 0x40],
    },
    HelloCase {
        family: IsaFamily::Lm32,
        target: TargetSpec::lm32(),
        instruction: &[0x34, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Mmix,
        target: TargetSpec::mmix(),
        instruction: &[0xfd, 0x01, 0x02, 0x03],
    },
    HelloCase {
        family: IsaFamily::Moxie,
        target: TargetSpec::moxie(),
        instruction: &[0x0f, 0x00],
    },
    HelloCase {
        family: IsaFamily::Pj,
        target: TargetSpec::pj(),
        instruction: &[0x00],
    },
    HelloCase {
        family: IsaFamily::I8085,
        target: TargetSpec::i8085(),
        instruction: &[0x00],
    },
    HelloCase {
        family: IsaFamily::Mcs48,
        target: TargetSpec::mcs48(),
        instruction: &[0x00],
    },
    HelloCase {
        family: IsaFamily::Mcs51,
        target: TargetSpec::mcs51(),
        instruction: &[0x00],
    },
    HelloCase {
        family: IsaFamily::Mos6502,
        target: TargetSpec::mos6502(),
        instruction: &[0xea],
    },
    HelloCase {
        family: IsaFamily::Wdc65816,
        target: TargetSpec::wdc65816(),
        instruction: &[0xea],
    },
    HelloCase {
        family: IsaFamily::Pdp11,
        target: TargetSpec::pdp11(),
        instruction: &[0xa0, 0x00],
    },
    HelloCase {
        family: IsaFamily::Z80,
        target: TargetSpec::z80(),
        instruction: &[0x00],
    },
    HelloCase {
        family: IsaFamily::Xtensa,
        target: TargetSpec::xtensa(),
        instruction: &[0xf0, 0x20, 0x00],
    },
    HelloCase {
        family: IsaFamily::SuperH,
        target: TargetSpec::superh(),
        instruction: &[0x09, 0x00],
    },
    HelloCase {
        family: IsaFamily::Nds32,
        target: TargetSpec::nds32(),
        instruction: &[0x09, 0x00, 0x00, 0x40],
    },
    HelloCase {
        family: IsaFamily::Nios2,
        target: TargetSpec::nios2(),
        instruction: &[0x3a, 0x88, 0x01, 0x00],
    },
    HelloCase {
        family: IsaFamily::Ns32k,
        target: TargetSpec::ns32k(),
        instruction: &[0xa2],
    },
    HelloCase {
        family: IsaFamily::Or1k,
        target: TargetSpec::or1k(),
        instruction: &[0x15, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Pru,
        target: TargetSpec::pru(),
        instruction: &[0xe0, 0xe0, 0xe0, 0x12],
    },
    HelloCase {
        family: IsaFamily::Rl78,
        target: TargetSpec::rl78(),
        instruction: &[0x00],
    },
    HelloCase {
        family: IsaFamily::Rx,
        target: TargetSpec::rx(),
        instruction: &[0x03],
    },
    HelloCase {
        family: IsaFamily::S12z,
        target: TargetSpec::s12z(),
        instruction: &[0x01],
    },
    HelloCase {
        family: IsaFamily::Score,
        target: TargetSpec::score(),
        instruction: &[0x80, 0x00, 0x80, 0x00],
    },
    HelloCase {
        family: IsaFamily::Spu,
        target: TargetSpec::spu(),
        instruction: &[0x40, 0x20, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Tic30,
        target: TargetSpec::tic30(),
        instruction: &[0x00, 0x00, 0x80, 0x0c],
    },
    HelloCase {
        family: IsaFamily::Tic4x,
        target: TargetSpec::tic4x(),
        instruction: &[0x00, 0x00, 0x80, 0x0c],
    },
    HelloCase {
        family: IsaFamily::Tic54x,
        target: TargetSpec::tic54x(),
        instruction: &[0x95, 0xf4],
    },
    HelloCase {
        family: IsaFamily::Tic6x,
        target: TargetSpec::tic6x(),
        instruction: &[0x00, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::TileGx,
        target: TargetSpec::tilegx(),
        instruction: &[0x00, 0x30, 0x48, 0x51, 0x00, 0x08, 0x6b, 0x28],
    },
    HelloCase {
        family: IsaFamily::TilePro,
        target: TargetSpec::tilepro(),
        instruction: &[0x00, 0x50, 0x16, 0x70, 0x00, 0x88, 0x0b, 0x40],
    },
    HelloCase {
        family: IsaFamily::V850,
        target: TargetSpec::v850(),
        instruction: &[0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Vax,
        target: TargetSpec::vax(),
        instruction: &[0x01],
    },
    HelloCase {
        family: IsaFamily::Visium,
        target: TargetSpec::visium(),
        instruction: &[0x00, 0x00, 0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Xgate,
        target: TargetSpec::xgate(),
        instruction: &[0x01, 0x00],
    },
    HelloCase {
        family: IsaFamily::Xstormy16,
        target: TargetSpec::xstormy16(),
        instruction: &[0x00, 0x00],
    },
    HelloCase {
        family: IsaFamily::Z8k,
        target: TargetSpec::z8k(),
        instruction: &[0x8d, 0x07],
    },
];

/// Exercises every registered backend through source parsing, structured or raw instruction
/// encoding, decoding without cached bytes, object lowering, supported ELF serialization, and
/// OIR raising/lowering. This is an assembly/object integration contract, not an execution claim;
/// execution is covered only by the trusted executable-image tests above.
#[test]
fn every_assembler_round_trips_a_hello_world_image() {
    for (case, expected_family) in HELLO_CASES.into_iter().zip(ALL_FAMILIES.iter().copied()) {
        assert_eq!(case.family, expected_family);
        assert_case(case);
    }
}
