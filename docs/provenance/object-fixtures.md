# Object Fixture Provenance

The checked-in ELF relocatable object files under:

- `fixtures/gas/x86_64-linux-gnu/emit/*.o` (30 objects)
- `fixtures/gas/aarch64/emit/smoke.o` (1 object)
- `fixtures/gas/arm/emit/smoke.o` (1 object)
- `fixtures/gas/riscv/emit/smoke.o` (1 object)
- `fixtures/gas/x86_64-linux-gnu/sample.manifest` (2 hex-encoded `ET_REL` objects corresponding to
  first-party `fixtures/gas/x86_64-linux-gnu/corpus/nop.s` and `corpus/syscall.s`)

were generated offline with GNU `as` from first-party Stratum `.s` test snippets and
are used only as byte-identity validation oracles for Stratum's object writers. Each
committed `.o` fixture must have a matching same-stem `.s` source file so the fixture
can be regenerated and reviewed, and must contain no linked runtime/startup code.

Local scratch objects under `fe/gas/emit/scratch/` are ignored and must not be
committed or packaged.
