# Object Fixture Provenance

The checked-in ELF relocatable object files under:

- `fixtures/gas/x86_64-linux-gnu/emit/*.o` (31 objects)
- `fixtures/gas/aarch64/emit/smoke.o` (1 object)
- `fixtures/gas/arm/emit/smoke.o` (1 object)
- `fixtures/gas/arm/emit/thumb_branches.o` (1 object)
- `fixtures/gas/arm/emit/thumb_relax.o` (1 object)
- `fixtures/gas/m68k/emit/smoke.o` (1 object)
- `fixtures/gas/mips/emit/smoke.o` (1 object)
- `fixtures/gas/mips/emit/split.o` and `split_le.o` (2 objects)
- `fixtures/gas/mips/emit/branches.o` (1 object)
- `fixtures/gas/riscv/emit/smoke.o` (1 object)
- `fixtures/gas/riscv/emit/compressed.o` and `compressed32.o` (2 objects)
- `fixtures/gas/riscv/emit/branches.o`, `branches32.o` and `far.o` (3 objects)
- `fixtures/gas/riscv/emit/rv64gc.o` and `rv32imac.o` (2 objects)
- `fixtures/gas/riscv/emit/addresses.o`, `modifiers.o` and `pic32.o` (3 objects)
- `fixtures/gas/riscv/emit/alignment.o` and `alignment_fill.o` (2 objects)
- `fixtures/gas/x86_64-linux-gnu/sample.manifest` (2 hex-encoded `ET_REL` objects corresponding to
  first-party `fixtures/gas/x86_64-linux-gnu/corpus/nop.s` and `corpus/syscall.s`)

were generated offline with GNU `as` from first-party Stratum `.s` test snippets and
are used only as byte-identity validation oracles for Stratum's object writers. Each
committed `.o` fixture must have a matching same-stem `.s` source file so the fixture
can be regenerated and reviewed, and must contain no linked runtime/startup code.

Local scratch objects under `fe/gas/emit/scratch/` are ignored and must not be
committed or packaged.

The x86-64 symbol suffix case was generated using GNU Binutils **2.45**:

```sh
x86_64-linux-gnu-as -o fixtures/gas/x86_64-linux-gnu/emit/symbol_suffixes.o fixtures/gas/x86_64-linux-gnu/emit/symbol_suffixes.s
```

The Thumb branch, M68K, MIPS and non-smoke RISC-V objects were generated separately from the 2.47 corpus,
using the installed GNU Binutils **2.46.1** target assemblers as black boxes:

```sh
arm-none-eabi-as -o fixtures/gas/arm/emit/thumb_branches.o fixtures/gas/arm/emit/thumb_branches.s
arm-none-eabi-as -o fixtures/gas/arm/emit/thumb_relax.o fixtures/gas/arm/emit/thumb_relax.s
m68k-elf-as -m68000 -o fixtures/gas/m68k/emit/smoke.o fixtures/gas/m68k/emit/smoke.s
mips-linux-gnu-as -o fixtures/gas/mips/emit/smoke.o fixtures/gas/mips/emit/smoke.s
mips-linux-gnu-as -EB -o fixtures/gas/mips/emit/split.o fixtures/gas/mips/emit/split.s
mips-linux-gnu-as -EL -o fixtures/gas/mips/emit/split_le.o fixtures/gas/mips/emit/split_le.s
mips-linux-gnu-as -o fixtures/gas/mips/emit/branches.o fixtures/gas/mips/emit/branches.s
riscv64-elf-as -march=rv64imafd -mabi=lp64d -o fixtures/gas/riscv/emit/compressed.o fixtures/gas/riscv/emit/compressed.s
riscv64-elf-as -march=rv32g -mabi=ilp32d -o fixtures/gas/riscv/emit/compressed32.o fixtures/gas/riscv/emit/compressed32.s
riscv64-elf-as -march=rv64imafd -mabi=lp64d -o fixtures/gas/riscv/emit/branches.o fixtures/gas/riscv/emit/branches.s
riscv64-elf-as -march=rv32g -mabi=ilp32d -o fixtures/gas/riscv/emit/branches32.o fixtures/gas/riscv/emit/branches32.s
riscv64-elf-as -march=rv64imafd -mabi=lp64d -o fixtures/gas/riscv/emit/far.o fixtures/gas/riscv/emit/far.s
riscv64-elf-as -march=rv64gc -mabi=lp64d -o fixtures/gas/riscv/emit/rv64gc.o fixtures/gas/riscv/emit/rv64gc.s
riscv64-elf-as -march=rv32imac -mabi=ilp32 -o fixtures/gas/riscv/emit/rv32imac.o fixtures/gas/riscv/emit/rv32imac.s
riscv64-elf-as -march=rv64imafd -mabi=lp64d -o fixtures/gas/riscv/emit/addresses.o fixtures/gas/riscv/emit/addresses.s
riscv64-elf-as -march=rv64imafd -mabi=lp64d -o fixtures/gas/riscv/emit/modifiers.o fixtures/gas/riscv/emit/modifiers.s
riscv64-elf-as -march=rv32g -mabi=ilp32d -o fixtures/gas/riscv/emit/pic32.o fixtures/gas/riscv/emit/pic32.s
riscv64-elf-as -march=rv64imafd -mabi=lp64d -o fixtures/gas/riscv/emit/alignment.o fixtures/gas/riscv/emit/alignment.s
riscv64-elf-as -march=rv64imafd -mabi=lp64d -o fixtures/gas/riscv/emit/alignment_fill.o fixtures/gas/riscv/emit/alignment_fill.s
```
