//! End-to-end differential tests for `C -> HIR -> MIR -> opt -> interp` and `MIR -> HIR -> MIR`.

use stratum_arena::Interner;
use stratum_c_bridge::lower as lower_c_to_hir;
use stratum_c_lexer::lex;
use stratum_c_parser::{finalize, parse};
use stratum_diagnostics::SourceMap;
use stratum_hir::HirContext;
use stratum_mir::{
    BinOp, BlockTarget, CmpOp, DataLayout, Error, FuncBuilder, HirMirBridge, InstKind, IntBits,
    InterpValue, Linkage, MirBridge, MirFunction, MirModule, MirType, OptLevel, PassManager,
    Terminator, default_span, interpret, parse_module, verify_module,
};

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

fn ensure(cond: bool, msg: impl Into<String>) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(std::io::Error::other(msg.into()).into())
    }
}

fn c_to_hir(src: &str) -> TestResult<HirContext> {
    let mut map = SourceMap::new();
    let file = map.add_root("test.c", src)?;
    let mut interner = Interner::new();
    let lexed = lex(src, file, &mut interner)?;
    let finalized = finalize(&lexed.tokens, &mut interner);
    let parsed = parse(&finalized.tokens, interner)?;
    let result = lower_c_to_hir(&parsed.ast)?;
    ensure(
        !result.has_errors(),
        format!("C lowering errors: {:?}", result.diagnostics),
    )?;
    Ok(result.hir)
}

fn c_to_mir(src: &str) -> TestResult<MirModule> {
    let hir = c_to_hir(src)?;
    let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let module = bridge.lower_from_hir(&hir)?;
    verify_module(&module)?;

    // Verify lossless textual round-trip on every lowered C program.
    let dumped = module.dump();
    let reparsed = parse_module(&dumped)?;
    verify_module(&reparsed)?;
    let redumped = reparsed.dump();
    ensure(
        dumped == redumped,
        format!("text round-trip mismatch:\n--- first ---\n{dumped}\n--- second ---\n{redumped}"),
    )?;

    // Also verify compact dump parses cleanly.
    let compact = module.dump_compact();
    let parsed_compact = parse_module(&compact)?;
    verify_module(&parsed_compact)?;

    Ok(module)
}

/// Runs `src`'s `entry` function at O0, O1, and O2 (with `verify_each`), plus after raising
/// `MIR -> HIR -> MIR`, and asserts all return `expected`.
fn assert_c_eval_all(src: &str, entry: &str, args: &[InterpValue], expected: i128) -> TestResult {
    let base = c_to_mir(src)?;
    let base_text = base.dump();

    for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = parse_module(&base_text)?;
        let mut pm = PassManager::for_level(level);
        pm.set_verify_each(true);
        let _ = pm.run(&mut m)?;
        verify_module(&m)?;
        let res = interpret(&m, entry, args)?;
        let got = res
            .value
            .as_signed_int()
            .ok_or_else(|| std::io::Error::other(format!("expected int, got {}", res.value)))?;
        ensure(
            got == expected,
            format!(
                "mismatch at {level:?} for `{entry}`: expected {expected}, got {got}\nMIR:\n{}",
                m.dump_compact()
            ),
        )?;
    }

    // Test raising O1 MIR back to HIR and re-lowering to MIR.
    let mut opt_m = parse_module(&base_text)?;
    let _ = PassManager::for_level(OptLevel::O1).run(&mut opt_m)?;
    let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let raised_hir = bridge.raise_to_hir(&opt_m)?;
    let relowered = bridge.lower_from_hir(&raised_hir)?;
    verify_module(&relowered)?;
    let res = interpret(&relowered, entry, args)?;
    let got = res
        .value
        .as_signed_int()
        .ok_or_else(|| std::io::Error::other(format!("raised expected int, got {}", res.value)))?;
    ensure(
        got == expected,
        format!(
            "raised MIR->HIR->MIR mismatch for `{entry}`: expected {expected}, got {got}\nRaised HIR:\n{}\nRelowered MIR:\n{}",
            raised_hir.dump_root(),
            relowered.dump_compact()
        ),
    )?;
    Ok(())
}

#[test]
fn c_arithmetic_bitwise_and_ternary() -> TestResult {
    let src = "
        int compute(int a, int b) {
            int sum = a + b;
            int diff = a - b;
            int prod = sum * diff;
            int q = prod / 3;
            int r = prod % 5;
            int bits = ((q & 0xff) | (r << 2)) ^ 0x55;
            int neg = -bits;
            int notv = ~neg;
            int shifted = (notv >> 1) + (a < b ? 10 : 20);
            int sc = (a > 0 && b > 0) || (a == 0);
            return shifted + sc + !0 + (a != b);
        }
    ";
    let (a, b): (i32, i32) = (17, 5);
    let sum = a.wrapping_add(b);
    let diff = a.wrapping_sub(b);
    let prod = sum.wrapping_mul(diff);
    let q = prod / 3;
    let r = prod % 5;
    let bits = ((q & 0xff) | (r << 2)) ^ 0x55;
    let neg = bits.wrapping_neg();
    let notv = !neg;
    let shifted = (notv >> 1).wrapping_add(if a < b { 10 } else { 20 });
    let sc = i32::from((a > 0 && b > 0) || a == 0);
    let expected = i128::from(shifted + sc + 1 + i32::from(a != b));
    assert_c_eval_all(
        src,
        "compute",
        &[InterpValue::i32(a), InterpValue::i32(b)],
        expected,
    )
}

#[test]
fn c_loops_and_recursion_differential() -> TestResult {
    let src = "
        int sum_loops(int n) {
            int total = 0;
            for (int i = 0; i < n; i++) {
                if (i == 2) continue;
                if (i == 8) break;
                total += i;
            }
            int j = 0;
            while (j < 4) {
                total += j * 2;
                j++;
            }
            int k = 3;
            do {
                total += k;
                k--;
            } while (k > 0);
            return total;
        }

        int fib(int n) {
            if (n <= 1) return n;
            return fib(n - 1) + fib(n - 2);
        }

        int fact_tail(int n, int acc) {
            if (n <= 1) return acc;
            return fact_tail(n - 1, acc * n);
        }
    ";
    // for: 0+1+3+4+5+6+7 = 26; while: 0+2+4+6 = 12; do: 3+2+1 = 6; sum = 44
    assert_c_eval_all(src, "sum_loops", &[InterpValue::i32(10)], 44)?;
    assert_c_eval_all(src, "fib", &[InterpValue::i32(10)], 55)?;
    assert_c_eval_all(
        src,
        "fact_tail",
        &[InterpValue::i32(6), InterpValue::i32(1)],
        720,
    )?;
    Ok(())
}

#[test]
fn c_switch_fallthrough_and_goto() -> TestResult {
    let src = "
        int classify(int x) {
            int acc = 0;
            switch (x) {
                case 1:
                    acc += 10;
                case 2:
                    acc += 20;
                    break;
                case 3:
                    acc = 99;
                    break;
                default:
                    acc = -1;
                    break;
            }
            if (acc < 0) goto done;
            acc += 1;
        done:
            return acc;
        }
    ";
    assert_c_eval_all(src, "classify", &[InterpValue::i32(1)], 31)?;
    assert_c_eval_all(src, "classify", &[InterpValue::i32(2)], 21)?;
    assert_c_eval_all(src, "classify", &[InterpValue::i32(3)], 100)?;
    assert_c_eval_all(src, "classify", &[InterpValue::i32(7)], -1)?;
    Ok(())
}

#[test]
fn c_structs_unions_bitfields_and_pointers() -> TestResult {
    let src = "
        struct Point {
            int x;
            int y;
        };

        struct Flags {
            unsigned a : 3;
            unsigned b : 5;
            int s : 4;
        };

        union Overlay {
            int i;
            unsigned char bytes[4];
        };

        int test_records(int base) {
            struct Point p = { .y = base + 5, .x = base };
            struct Point *pp = &p;
            pp->x += 3;
            int arr[4] = { 10, 20, 30, 40 };
            int *q = &arr[1];
            int diff = (int)(&arr[3] - q);

            struct Flags fl;
            fl.a = 5;
            fl.b = 17;
            fl.s = -3;

            union Overlay u;
            u.i = 0x01020304;
            int low_byte = (int)u.bytes[0];

            int sz = (int)sizeof(struct Point) + (int)_Alignof(struct Point);
            return p.x + p.y + q[1] + diff + (int)fl.a + (int)fl.b + fl.s + low_byte + sz;
        }
    ";
    // base=10 => p.x=13, p.y=15, q[1]=30, diff=2, fl.a=5, fl.b=17, fl.s=-3, low_byte=4, sz=8+4=12
    // total = 13 + 15 + 30 + 2 + 5 + 17 - 3 + 4 + 12 = 95
    assert_c_eval_all(src, "test_records", &[InterpValue::i32(10)], 95)
}

#[test]
fn c_globals_statics_strings_and_fn_ptrs() -> TestResult {
    let src = r#"
        static int counter = 5;
        const int TABLE[3] = { 7, 11, 13 };

        int add_one(int x) { return x + 1; }
        int mul_two(int x) { return x * 2; }

        int apply(int (*fn)(int), int v) {
            return fn(v);
        }

        int bump(void) {
            static int local_state = 100;
            local_state += 1;
            counter += 2;
            return local_state + counter;
        }

        int driver(void) {
            const char *s = "abc";
            int first = bump();
            int second = bump();
            int f1 = apply(add_one, TABLE[1]);
            int f2 = apply(mul_two, TABLE[2]);
            return first + second + f1 + f2 + (int)s[0] + (int)s[2];
        }
    "#;
    // first: local_state=101, counter=7 -> 108
    // second: local_state=102, counter=9 -> 111
    // f1 = 12, f2 = 26, s[0] = 97, s[2] = 99
    // total = 108 + 111 + 12 + 26 + 97 + 99 = 453
    assert_c_eval_all(src, "driver", &[], 453)
}

#[test]
fn c_floats_casts_atomics_and_generic() -> TestResult {
    let src = "
        struct Pair { int a; int b; };
        int test_misc(int x) {
            double d = (double)x + 2.5;
            float f = (float)d * 2.0f;
            int trunc = (int)f;
            int cmp = (d > 4.0) + (f == 13.0f);

            _Atomic int atom = 10;
            atom = atom + 5;
            int aval = atom;

            int g = _Generic(x, int: 100, double: 200, default: 300);
            int cl = (struct Pair){ 3, 4 }.b;
            return trunc + cmp + aval + g + cl;
        }
    ";
    // x=4 => d=6.5, f=13.0, trunc=13, cmp=1+1=2, aval=15, g=100, cl=4 => 134
    assert_c_eval_all(src, "test_misc", &[InterpValue::i32(4)], 134)
}

#[test]
fn c_compound_assign_inc_dec_and_comma() -> TestResult {
    let src = "
        int test_ops(int x) {
            int a = x++;
            int b = ++x;
            int c = x--;
            int d = --x;
            int e = (x += 4, x -= 1, x *= 2, x /= 3, x %= 5, x <<= 2, x >>= 1, x &= 7, x |= 8, x ^= 1);
            return a + b + c + d + e;
        }
    ";
    // x starts at 5: a=5 (x=6), b=7 (x=7), c=7 (x=6), d=5 (x=5)
    // x+=4 -> 9, -=1 -> 8, *=2 -> 16, /=3 -> 5, %=5 -> 0, <<=2 -> 0, >>=1 -> 0, &=7 -> 0, |=8 -> 8, ^=1 -> 9
    // total = 5 + 7 + 7 + 5 + 9 = 33
    assert_c_eval_all(src, "test_ops", &[InterpValue::i32(5)], 33)
}

#[test]
#[expect(
    clippy::many_single_char_names,
    reason = "MIR CFG test uses short block and value names"
)]
fn raise_irreducible_cfg_uses_goto_fallback() -> TestResult {
    let mut m = MirModule::new();
    let i32_ty = m.ty_i32()?;
    let i1_ty = m.ty_i1()?;
    let sig = m.intern_type(MirType::Func {
        params: vec![i1_ty],
        ret: i32_ty,
        variadic: false,
    })?;
    let name = m.intern("irred")?;
    let fid = m.add_func(MirFunction::new(
        name,
        sig,
        Linkage::External,
        default_span(),
    ))?;

    let mut b = FuncBuilder::new(&mut m, fid)?;
    let cond = *b.entry_params().first().ok_or("missing param")?;
    let b1 = b.create_block(Some("b1"))?;
    let b2 = b.create_block(Some("b2"))?;
    let exit = b.create_block(Some("exit"))?;
    let x = b.add_block_param(b1, i32_ty)?;
    let y = b.add_block_param(b2, i32_ty)?;
    let r = b.add_block_param(exit, i32_ty)?;

    let c0 = b.const_int(IntBits::I32, 0)?;
    let c1 = b.const_int(IntBits::I32, 1)?;
    b.branch(
        cond,
        BlockTarget::with_args(b1, vec![c0]),
        BlockTarget::with_args(b2, vec![c1]),
    )?;

    b.switch_to(b1);
    let one = b.const_int(IntBits::I32, 1)?;
    let four = b.const_int(IntBits::I32, 4)?;
    let nx = b.binary(BinOp::Add, x, one)?;
    let cmp1 = b.cmp(CmpOp::SLt, nx, four)?;
    b.branch(
        cmp1,
        BlockTarget::with_args(b2, vec![nx]),
        BlockTarget::with_args(exit, vec![nx]),
    )?;

    b.switch_to(b2);
    let two = b.const_int(IntBits::I32, 2)?;
    let four2 = b.const_int(IntBits::I32, 4)?;
    let ny = b.binary(BinOp::Add, y, two)?;
    let cmp2 = b.cmp(CmpOp::SLt, ny, four2)?;
    b.branch(
        cmp2,
        BlockTarget::with_args(b1, vec![ny]),
        BlockTarget::with_args(exit, vec![ny]),
    )?;

    b.switch_to(exit);
    b.ret(Some(r))?;

    verify_module(&m)?;
    let orig_t = interpret(&m, "irred", &[InterpValue::bool(true)])?;
    let orig_f = interpret(&m, "irred", &[InterpValue::bool(false)])?;
    ensure(
        orig_t.value.as_signed_int() == Some(4),
        "expected 4 for true",
    )?;
    ensure(
        orig_f.value.as_signed_int() == Some(4),
        "expected 4 for false",
    )?;

    let bridge = HirMirBridge::new();
    let hir = bridge.raise_to_hir(&m)?;
    let relowered = bridge.lower_from_hir(&hir)?;
    verify_module(&relowered)?;
    let raised_t = interpret(&relowered, "irred", &[InterpValue::bool(true)])?;
    let raised_f = interpret(&relowered, "irred", &[InterpValue::bool(false)])?;
    ensure(
        raised_t.value == orig_t.value && raised_f.value == orig_f.value,
        "irreducible raised MIR mismatch",
    )
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "tests every MIR-only construct rejected by HIR raising"
)]
fn raise_rejects_mir_only_constructs() -> TestResult {
    let bridge = HirMirBridge::new();

    // 1. >64-bit integer (i128)
    {
        let mut m = MirModule::new();
        let t = m.ty_int(IntBits::I128)?;
        let sig = m.intern_type(MirType::Func {
            params: vec![t],
            ret: t,
            variadic: false,
        })?;
        let name = m.intern("f")?;
        let fid = m.add_func(MirFunction::new(
            name,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m, fid)?;
        let p = *b.entry_params().first().ok_or("missing param")?;
        b.ret(Some(p))?;
        verify_module(&m)?;
        ensure(
            matches!(bridge.raise_to_hir(&m), Err(Error::Unsupported(_))),
            "expected Unsupported for i128",
        )?;
    }

    // 2. SIMD vector type
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let vty = m.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 4,
        })?;
        let sig = m.intern_type(MirType::Func {
            params: vec![vty],
            ret: vty,
            variadic: false,
        })?;
        let name = m.intern("f")?;
        let fid = m.add_func(MirFunction::new(
            name,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m, fid)?;
        let p = *b.entry_params().first().ok_or("missing param")?;
        b.ret(Some(p))?;
        verify_module(&m)?;
        ensure(
            matches!(bridge.raise_to_hir(&m), Err(Error::Unsupported(_))),
            "expected Unsupported for SIMD vector",
        )?;
    }

    // 3. Dynamic Alloca
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let ptr_ty = m.ty_ptr()?;
        let sig = m.intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: ptr_ty,
            variadic: false,
        })?;
        let name = m.intern("f")?;
        let fid = m.add_func(MirFunction::new(
            name,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m, fid)?;
        let cnt = *b.entry_params().first().ok_or("missing param")?;
        let p = b.emit_val(
            InstKind::Alloca {
                ty: i32_ty,
                count: cnt,
                align: None,
            },
            ptr_ty,
        )?;
        b.ret(Some(p))?;
        verify_module(&m)?;
        ensure(
            matches!(bridge.raise_to_hir(&m), Err(Error::Unsupported(_))),
            "expected Unsupported for dynamic alloca",
        )?;
    }

    // 4. Unwinding (Throw)
    {
        let mut m = MirModule::new();
        let void_ty = m.ty_void()?;
        let ptr_ty = m.ty_ptr()?;
        let i32_ty = m.ty_i32()?;
        let sig = m.intern_type(MirType::Func {
            params: vec![ptr_ty, i32_ty],
            ret: void_ty,
            variadic: false,
        })?;
        let name = m.intern("f")?;
        let fid = m.add_func(MirFunction::new(
            name,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m, fid)?;
        let params = b.entry_params();
        let exc = *params.first().ok_or("missing exc")?;
        let sel = *params.get(1).ok_or("missing sel")?;
        b.terminate(Terminator::Throw {
            exception: exc,
            selector: sel,
        })?;
        verify_module(&m)?;
        ensure(
            matches!(bridge.raise_to_hir(&m), Err(Error::Unsupported(_))),
            "expected Unsupported for Throw",
        )?;
    }

    // 5. External declaration round-trip via MirBridge trait
    let mut m = MirModule::new();
    let void_ty = m.ty_void()?;
    let sig = m.intern_type(MirType::Func {
        params: Vec::new(),
        ret: void_ty,
        variadic: false,
    })?;
    let name = m.intern("empty")?;
    let _ = m.add_func(MirFunction::new(
        name,
        sig,
        Linkage::External,
        default_span(),
    ))?;
    let hir = bridge.raise_to_hir(&m)?;
    let re = bridge.lower_from_hir(&hir)?;
    ensure(re.find_func("empty").is_some(), "expected empty func")?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all C->HIR->MIR lowering and MIR->HIR raising audit regressions"
)]
fn audit_c_lowering_and_raising_regressions() -> TestResult {
    // 1. Narrow promotions, array/fn == 0, _Bool ++/+=, compound shift LHS promotion, switch promotion
    let promo_c = "
        int helper(void) { return 1; }
        int test_promo(void) {
            int arr[2] = { 10, 20 };
            int r0 = (arr == 0) + (helper == 0);
            signed char sc = -1;
            unsigned char uc = 1;
            int r1 = (sc < uc);
            _Bool b = 1;
            int r2 = (b == 2);
            b += 1;
            b++;
            int r3 = b;
            int x = -8;
            x >>= 1u;
            int r4 = (x == -4);

            unsigned char c = 0;
            int sw1 = 0;
            switch (c) {
                case 256: sw1 = 99; break;
                default: sw1 = 1; break;
            }
            signed char sc2 = -1;
            int sw2 = 0;
            switch (sc2) {
                case -1: sw2 = 1; break;
                case 255: sw2 = 99; break;
            }
            return r0 * 100 + r1 + r2 * 10 + r3 + r4 + sw1 + sw2;
        }
    ";
    // r0=0, r1=1, r2=0, r3=1, r4=1, sw1=1, sw2=1 => 5
    assert_c_eval_all(promo_c, "test_promo", &[], 5)?;

    // 2. Bit-fields: _Bool:1 packing, 3-byte span, assignment truncation, volatile, unnamed skip, global init
    let bf_c = "
        struct Flags {
            _Bool a : 1;
            _Bool b : 1;
            unsigned : 2;
            unsigned c : 3;
        };
        struct Span3 {
            unsigned x : 3;
            unsigned y : 20;
            unsigned char tail;
        };
        struct Flags g_flags = { 1, 0, 5 };
        int test_bf(void) {
            volatile struct Flags f = { 1, 1, 3 };
            f.a = 0;
            int r_trunc = (f.c = 10);
            struct Span3 sp = { 5, 0x12345, 0x7a };
            return g_flags.a + g_flags.b * 2 + g_flags.c
                + f.a * 10 + f.b + r_trunc
                + sp.x + (sp.y == 0x12345) + (sp.tail == 0x7a);
        }
    ";
    // g_flags: a=1, b=0, c=5 -> 6; f: a=0, b=1, r_trunc=(10&7)=2 -> 3; sp: 5 + 1 + 1 = 7 => 16
    assert_c_eval_all(bf_c, "test_bf", &[], 16)?;

    // 3. _Atomic compound assignments (int, double, ptr) and ++/--
    let atomic_c = "
        int test_atomic(void) {
            _Atomic int a = 10;
            a += 5;
            a *= 2;
            int pre = ++a;
            int post = a--;
            _Atomic double d = 1.5;
            d += 2.5;
            int arr[3] = { 10, 20, 30 };
            _Atomic(int *) p = arr;
            p += 2;
            return pre + post + a + (int)d + *p;
        }
    ";
    // a=10 -> 15 -> 30 -> pre=31, post=31, a=30; d=4; *p=30 => 31+31+30+4+30 = 126
    let atomic_hir = c_to_hir(atomic_c)?;
    let atomic_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let atomic_o0 = atomic_bridge.lower_from_hir(&atomic_hir)?;
    verify_module(&atomic_o0)?;
    let atomic_dump = atomic_o0.dump();
    ensure(
        atomic_dump.contains("atomic_rmw add seq_cst")
            && atomic_dump.contains("atomic_cmpxchg seq_cst seq_cst"),
        format!("expected indivisible atomic_rmw/cmpxchg in MIR:\n{atomic_dump}"),
    )?;
    for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut opt_m = parse_module(&atomic_dump)?;
        let _ = stratum_mir::optimize(&mut opt_m, level)?;
        verify_module(&opt_m)?;
        let res = interpret(&opt_m, "test_atomic", &[])?;
        ensure(
            res.value.as_signed_int() == Some(126),
            format!("atomic {level:?} mismatch: {:?}", res.value),
        )?;
    }
    ensure(
        matches!(
            atomic_bridge.raise_to_hir(&atomic_o0),
            Err(Error::Unsupported(_))
        ),
        "raising atomic_rmw/cmpxchg must return Unsupported",
    )?;

    // 4. Initializers & global const eval: designated union, multi-level designators, brace elision,
    //    braced string literal, &g.field / &arr[2] / "hi"+1, global float math, (unsigned char)-1,
    //    local extern, block-scope fn decl, &local_static, typedef shadowing
    let init_c = "
        union U { int i; double d; };
        struct Inner { int x; int y; };
        struct Outer { struct Inner in; int z; };
        struct TinyInner { char c; };
        struct Tiny { struct TinyInner s; };
        union U g_u = { .d = 3.5 };
        struct Outer g_o = { .in.x = 4, .in.y = 6, .z = 10 };
        int g_arr[4] = { 1, 2, 3, 4 };
        int *g_ptr_arr = &g_arr[2];
        int *g_ptr_fld = &g_o.in.y;
        const char *g_str_off = \"hello\" + 1;
        char g_bstr[4] = { \"abc\" };
        int g_cast = (int)(unsigned char)-1;
        double g_fmath = 1.5 + 2.5;
        int g_ext = 11;
        int ext_fn(int v) { return v + 1; }
        int test_inits(void) {
            int ext_fn(int v);
            extern int g_ext;
            static int st = 7;
            int *pst = &st;
            int mat[2][2] = { 1, 2, 3, 4 };
            struct Tiny tiny = { 0 };
            char lstr[4] = { \"xyz\" };
            struct Outer lo = { .in.x = 2, .in.y = 3, .z = 5 };
            int sum_mat = mat[0][0] + mat[0][1] + mat[1][0] + mat[1][1];
            return (int)(g_u.d * 2.0)
                + g_o.in.x + g_o.in.y + g_o.z
                + *g_ptr_arr + *g_ptr_fld
                + (*g_str_off == 'e') + (g_bstr[2] == 'c') + (lstr[1] == 'y')
                + (g_cast == 255) + (int)g_fmath
                + ext_fn(g_ext) + *pst
                + sum_mat + tiny.s.c + lo.in.x + lo.in.y + lo.z;
        }
    ";
    // 7 + 20 + 3 + 6 + 1 + 1 + 1 + 1 + 4 + 12 + 7 + 10 + 0 + 10 = 83
    assert_c_eval_all(init_c, "test_inits", &[], 83)?;

    // 5. Raising regressions: parallel-copy swap loop (Fibonacci), forward refs, duplicate local
    //    struct tags, local/global name shadowing, BitCast, i1 Trunc/SExt, FONe/unordered FP Cmp,
    //    AtomicRmw UMax/UMin, bit-field FieldAddr, entry-block loop goto, and local SSA Array wrapper
    let raise_mir = "
        global external @x: i32 = i32 10
        global external @g_fp: ptr = func_addr @later_fn
        func external @fib(%n: i32) -> i32 {
        bb0(%n: i32):
          %c0 = const i32 0
          %c1 = const i32 1
          jump bb1(%n, %c0, %c1)
        bb1(%k: i32, %a: i32, %b: i32):
          %done = cmp.sle i32 %k, %c0
          br %done, bb2, bb3
        bb3:
          %k1 = sub i32 %k, %c1
          %sum = add i32 %a, %b
          jump bb1(%k1, %b, %sum)
        bb2:
          ret %a
        }
        func external @swap_loop(%n: i32) -> i32 {
        bb0(%n: i32):
          %c1 = const i32 1
          %c2 = const i32 2
          jump bb1(%n, %c1, %c2)
        bb1(%k: i32, %a: i32, %b: i32):
          %c0 = const i32 0
          %done = cmp.sle i32 %k, %c0
          br %done, bb2, bb3
        bb3:
          %k1 = sub i32 %k, %c1
          jump bb1(%k1, %b, %a)
        bb2:
          ret %a
        }
        func external @raise_semantics(%u: i32) -> i32 {
          slot %s0: i32 name=\"x\"
          slot %sa: [i32; 2]
          slot %at: i32
        bb0(%u: i32):
          %gx = global_addr @x
          %gxv = load i32, %gx
          %sp = stack_addr %s0
          %c5 = const i32 5
          store i32 %c5, %sp
          %lx = load i32, %sp

          %f1 = const f32 0x3f800000
          %f1_bits = bitcast %f1 to i32
          %bc_ok = cmp.eq i32 %f1_bits, %f1_bits
          %c3 = const i32 3
          %t1 = trunc %c3 to i1
          %sext1 = sext %t1 to i32

          %nan_bits = const i32 2143289344
          %nan = bitcast %nan_bits to f32
          %fone = cmp.fone f32 %nan, %f1
          %funo = cmp.funo f32 %nan, %f1
          %fone_i = zext %fone to i32
          %funo_i = zext %funo to i32

          %atp = stack_addr %at
          store i32 %c5, %atp, volatile
          %vval = load i32, %atp, volatile
          atomic_store seq_cst i32 %c5, %atp
          %aval = atomic_load seq_cst i32, %atp
          %mem_ok = cmp.eq i32 %vval, %aval
          %umax_i = zext %mem_ok to i32

          %sap = stack_addr %sa
          %za = const zero [i32; 2]
          %za1 = insert_value %za, %c5, 1
          store [i32; 2] %za1, %sap
          %la = load [i32; 2], %sap
          %ea = extract_value %la, 1

          %gfp = global_addr @g_fp
          %fp = load ptr, %gfp
          %lfn = call_indirect %fp : fn() -> i32 ()

          %sum1 = add i32 %gxv, %lx
          %sum2 = add i32 %sum1, %sext1
          %sum3 = add i32 %sum2, %fone_i
          %sum4 = add i32 %sum3, %funo_i
          %sum5 = add i32 %sum4, %umax_i
          %sum6 = add i32 %sum5, %ea
          %sum7 = add i32 %sum6, %lfn
          ret %sum7
        }
        func external @later_fn() -> i32 {
        bb0:
          %c = const i32 7
          ret %c
        }
    ";
    let rm = parse_module(raise_mir)?;
    verify_module(&rm)?;
    let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let raised_hir = bridge.raise_to_hir(&rm)?;
    let relowered = bridge.lower_from_hir(&raised_hir)?;
    verify_module(&relowered)?;

    // Verify volatile and seq_cst atomic accesses survived raising and re-lowering
    let re_dump = relowered.dump();
    ensure(
        re_dump.contains(", volatile") && re_dump.contains("atomic_load seq_cst"),
        format!("raised MIR lost volatile/atomic qualifiers:\n{re_dump}"),
    )?;
    // fib(7) = 13
    ensure(
        interpret(&relowered, "fib", &[InterpValue::i32(7)])?
            .value
            .as_signed_int()
            == Some(13),
        "raised fib(7) must be 13",
    )?;
    // swap_loop(3): (1,2) -> (2,1) -> (1,2) -> (2,1) => returns 2!
    ensure(
        interpret(&relowered, "swap_loop", &[InterpValue::i32(3)])?
            .value
            .as_signed_int()
            == Some(2),
        "raised parallel-copy swap_loop(3) must be 2",
    )?;
    // raise_semantics: gxv(10) + lx(5) + sext1(-1) + fone(0) + funo(1) + mem_ok(1) + ea(5) + later_fn(7) = 28
    ensure(
        interpret(&relowered, "raise_semantics", &[InterpValue::i32(0)])?
            .value
            .as_signed_int()
            == Some(28),
        "raised semantics mismatch",
    )?;

    // 6. Raise rejects non-C int width, by-value array params, reachable traps, intrinsics,
    //    non-seq_cst atomics, atomic_rmw, atomic_cmpxchg, and fences.
    for unsupported in [
        "func external @f(%x: i24) -> i24 { bb0(%x: i24): ret %x }",
        "func external @f(%x: i7) -> i7 { bb0(%x: i7): ret %x }",
        "func external @f(%x: [i32; 2]) -> void { bb0(%x: [i32; 2]): ret }",
        "func external @f() -> void { bb0: trap 1 }",
        "func external @f(%v: i32) -> i32 { bb0(%v: i32): %r = intrinsic @mir.popcnt(%v) -> i32\n ret %r }",
        "func external @f(%p: ptr) -> i32 { bb0(%p: ptr): %r = atomic_load acquire i32, %p\n ret %r }",
        "func external @f(%p: ptr, %x: i32) -> void { bb0(%p: ptr, %x: i32): atomic_store release i32 %x, %p\n ret }",
        "func external @f(%p: ptr, %x: i32) -> i32 { bb0(%p: ptr, %x: i32): %r = atomic_rmw add seq_cst i32 %p, %x\n ret %r }",
        "func external @f(%p: ptr, %x: i32) -> i1 { bb0(%p: ptr, %x: i32): %r = atomic_cmpxchg seq_cst seq_cst i32 %p, %x, %x\n %ok = extract_value %r, 1\n ret %ok }",
        "func external @f() -> void { bb0: fence seq_cst\n ret }",
    ] {
        let um = parse_module(unsupported)?;
        verify_module(&um)?;
        ensure(
            matches!(bridge.raise_to_hir(&um), Err(Error::Unsupported(_))),
            format!("expected Unsupported for:\n{unsupported}"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies exact reproducers from all review comments end-to-end"
)]
fn review_comments_exact_reproducers() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());

    // 1. SROA candidate vs escaping struct zero-store at -O1
    let sroa_c = "
        struct S { int a; };
        int f(struct S *p) { return p->a; }
        int main(void) { struct S x = {1}, y = {2}; return f(&x) + y.a; }
    ";
    assert_c_eval_all(sroa_c, "main", &[], 3)?;

    // 2. While loop with short-circuit assignment at -O1 must dump, re-parse, verify, and run!
    let fwd_c = "
        int main(void) {
            int x = 0, i = 0;
            while (i < 3 && (x = i + 1)) { i = x + 1; }
            return i;
        }
    ";
    let mut fwd_m = lp64_bridge.lower_from_hir(&c_to_hir(fwd_c)?)?;
    let _ = stratum_mir::optimize(&mut fwd_m, OptLevel::O1)?;
    verify_module(&fwd_m)?;
    let fwd_parsed = parse_module(&fwd_m.dump())?;
    verify_module(&fwd_parsed)?;
    ensure(
        interpret(&fwd_parsed, "main", &[])?.value.as_signed_int() == Some(4),
        "short-circuit while loop at -O1 must round-trip and return 4",
    )?;

    // 4 & 5. Static initializers: double expr, sizeof with/without layout, subobject address
    let static_c = "
        double x = 1.5 + 2.5;
        int n = sizeof(int);
        int a[2] = { 1, 2 };
        int *p = &a[1];
        _Bool flag = 2;
        _Bool f_flt = 0.5;
        _Bool f_zero = 0.0;
        int cast_trunc = (unsigned char)257;
        union T { unsigned char a; int b; };
        union T g_u = { .b = 300 };
        struct BF { unsigned a : 4, b : 4; };
        struct BF g_bf = { 1, 2 };
        int g_mat[2][2] = { 1, 2, 3, 4 };
        int g_des[2][2] = { [0][1] = 5 };
        int g_sc_and = 0 && (1 / 0);
        int g_sc_or = 1 || (1 / 0);
        int g_wrap = ((unsigned)-1 + 1) == 0;
        double g_hex = 0x1.8p+2;
        float g_hexf = 0x1.4p+3f;
        long double g_hexld = -0x1.0p+1L;
        double g_intdiv = 1 / 2;
        double g_fdiv = 4.0 / 2.0;
        int g_u_ops = (int)((10U / 3U) + (10U % 3U) + (1U < 2U) + (1U <= 1U) + (2U > 1U)
            + (2U >= 2U) + (8U >> 1) + (1L + 1) + (1 + 1L) + (1U + 1) + (1 + 1U)
            + ((unsigned char)1 + 1));
        int main(void) {
            return (int)x + n + *p + flag * 10 + f_flt + f_zero
                + cast_trunc + g_u.b + g_bf.a * 10 + g_bf.b
                + g_mat[1][1] + g_des[0][0] * 100 + g_des[0][1]
                + g_sc_and + g_sc_or + g_wrap
                + (int)g_hex + (int)g_hexf + (int)g_hexld + (int)(g_intdiv * 100.0)
                + (int)g_fdiv + g_u_ops;
        }
    ";
    // 381 + 2 = 383
    assert_c_eval_all(static_c, "main", &[], 383)?;

    // int n = sizeof(int); without layout must fail instead of silently zeroing
    let no_layout_bridge = HirMirBridge::new();
    ensure(
        matches!(
            no_layout_bridge.lower_from_hir(&c_to_hir("int n = sizeof(int);")?),
            Err(Error::Unsupported(_))
        ),
        "sizeof static init without layout must return Unsupported",
    )?;

    // 8, 9, 15, 16, 17, 18, 19, 21, 22, 23, 26, 27, 28, 33, 35, 36. C semantics & lowering reproducers
    let c_sem = "
        extern int ext_arr[];
        int ext_arr[4];
        extern int uninit_ext_arr[];
        struct Flex { int len; int data[]; };
        int g_ext_val = 10;
        enum E {
            E_SC_AND = 0 && 1 / 0,
            E_SC_OR = 1 || 1 / 0,
            E_WRAP = ((unsigned)-1 + 1) == 0,
            E_SZ = sizeof(int),
            E_LIT_U = (1U < -1),
            E_LIT_HEX = (0xffffffff == -1)
        };
        int const_bound_arr[2 + 2];
        int sz_bound_arr[sizeof(int)];
        int test_vla(int n) {
            int a[n];
            a[2] = 7;
            return a[2] + (int)sizeof(a);
        }
        int test_switch(unsigned char x) {
            switch (x) {
                case -1: return 1;
                default: return 2;
            }
        }
        int main(void) {
            _Bool b = 1;
            int cmp_b = (b == 2);
            signed char sc = -1;
            unsigned char uc = 1;
            int cmp_sc_uc = (sc < uc);
            int self_x = sizeof self_x;
            int loop_sum = 0;
            for (int i = 0, j = 0; i < 3; i++) {
                j++;
                loop_sum += j;
            }
            extern int g_ext_val;
            int arr2[2] = { 1, 2 };
            int arr_ne = (arr2 != 0);
            struct BF3 { unsigned a : 3; };
            struct BF3 bf3 = { 0 };
            int bf_ret = (bf3.a = 9);
            _Bool bx = 1;
            int bx_inc = ++bx;
            int hex_val = (int)0x1.8p+2;
            int lit_u = (1U < -1);
            int lit_hex = (0xffffffff == -1);
            const_bound_arr[2] = 5;
            sz_bound_arr[3] = 6;
            struct Flex fl;
            fl.len = 1;
            return cmp_b * 100 + cmp_sc_uc + self_x + loop_sum + (int)sizeof(ext_arr)
                + g_ext_val + arr_ne + test_switch(255) + bf_ret + bx_inc + hex_val
                + lit_u + lit_hex + E_SC_AND + E_SC_OR + E_WRAP + E_SZ + E_LIT_U + E_LIT_HEX
                + const_bound_arr[2] + sz_bound_arr[3] + fl.len + test_vla(4);
        }
    ";
    // cmp_b=0, cmp_sc_uc=1, self_x=4, loop_sum=6, sizeof(ext_arr)=16, g_ext_val=10, arr_ne=1,
    // switch=2, bf_ret=1, bx_inc=1, hex_val=6, lit_u=1, lit_hex=1,
    // E: 0 + 1 + 1 + 4 + 1 + 1 = 8, const_bound_arr[2]=5, sz_bound_arr[3]=6, fl.len=1,
    // test_vla(4) = 7 + 16 = 23 => sum = 93
    let sem_m = lp64_bridge.lower_from_hir(&c_to_hir(c_sem)?)?;
    verify_module(&sem_m)?;
    let sem_val = interpret(&sem_m, "main", &[])?.value.as_signed_int();
    ensure(
        sem_val == Some(93),
        format!("review C semantics reproducer mismatch: got {sem_val:?}"),
    )?;
    let mut sem_o1 = parse_module(&sem_m.dump())?;
    let _ = stratum_mir::optimize(&mut sem_o1, OptLevel::O1)?;
    verify_module(&sem_o1)?;
    ensure(
        interpret(&sem_o1, "main", &[])?.value.as_signed_int() == Some(93),
        "review C semantics reproducer O1 mismatch",
    )?;

    // Unresolved internal-linkage/local array storage sizes, VLA initializers, recursive records, and bad float consts rejected
    for bad_arr in [
        "static int a[];",
        "int f(void) { int a[]; return 0; }",
        "int f(int n) { int a[n] = { 1 }; return a[0]; }",
        "struct S { struct S member; }; struct S x;",
        "int g1 = 1; double g2 = (-g1) + 1.0;",
        "int g1 = 1; double g2 = 1.0 + (+g1);",
        "double g = 3.0 % 2.0;",
        "int g1 = 1; int g2 = (int)(g1 + 1);",
    ] {
        ensure(
            lp64_bridge.lower_from_hir(&c_to_hir(bad_arr)?).is_err(),
            format!("expected error for `{bad_arr}`"),
        )?;
    }

    // 11 & 34. Volatile member access and volatile/atomic local initialization preserved at -O1 and -O2
    let vol_c = "
        struct S { const int a; };
        volatile struct S v;
        int main(void) {
            const volatile int x = 7;
            volatile char s[3] = \"ab\";
            volatile struct S ls = { 3 };
            struct S plain = { 2 };
            _Atomic struct S as_copy = plain;
            _Atomic int ax = 9;
            _Atomic int az = {};
            int * restrict rp = 0;
            v.a;
            return (int)s[0] - (int)s[0] + ls.a - ls.a + ax - ax + az + as_copy.a - as_copy.a + (rp != 0);
        }
    ";
    let mut vol_m = lp64_bridge.lower_from_hir(&c_to_hir(vol_c)?)?;
    let _ = stratum_mir::optimize(&mut vol_m, OptLevel::O2)?;
    verify_module(&vol_m)?;
    let vol_dump = vol_m.dump();
    ensure(
        vol_dump.contains("store i32 %")
            && vol_dump.contains(", volatile")
            && vol_dump.contains("load i32, %")
            && vol_dump.contains("atomic_store seq_cst"),
        format!("volatile/atomic init or member load lost at -O2:\n{vol_dump}"),
    )?;

    // 12, 48, 49, 50, 52, 55. Raising reproducers:
    // - 3-iteration swap loop returning a*10 + b == 21
    // - function prototype before global fn-ptr init
    // - global name reserved when raising local stack slot
    // - bitcast 1065353216 -> f32 -> i32 == 1
    // - unreachable trap allowed, reachable trap rejected
    // - cmp.fone(NaN, NaN) == false
    let swap_c = "
        int main(void) {
            int a = 1, b = 2;
            for (int i = 0; i < 3; i++) {
                int t = a; a = b; b = t;
            }
            return a * 10 + b;
        }
    ";
    assert_c_eval_all(swap_c, "main", &[], 21)?;

    let fnptr_c = "
        int f(void) { return 7; }
        int (*fp)(void) = f;
        int main(void) { return fp(); }
    ";
    assert_c_eval_all(fnptr_c, "main", &[], 7)?;

    let shadow_c = "
        int x = 9;
        int main(void) {
            int t = x;
            { int x = 3; t += x; }
            return t;
        }
    ";
    assert_c_eval_all(shadow_c, "main", &[], 12)?;

    let raise_edge_mir = "
        func external @bitcast_check() -> i32 {
        bb0:
          %bits = const i32 1065353216
          %flt = bitcast %bits to f32
          %i = fptosi %flt to i32
          ret %i
        }
        func external @nan_fone() -> i32 {
        bb0:
          %nan_bits = const i32 2143289344
          %nan = bitcast %nan_bits to f32
          %ne = cmp.fone f32 %nan, %nan
          %r = zext %ne to i32
          ret %r
        }
        func external @dead_trap() -> i32 {
        bb0:
          %c = const i32 5
          ret %c
        bb_dead:
          trap 1
        }
    ";
    let rem = parse_module(raise_edge_mir)?;
    verify_module(&rem)?;
    let raised = lp64_bridge.raise_to_hir(&rem)?;
    let relowered = lp64_bridge.lower_from_hir(&raised)?;
    verify_module(&relowered)?;
    ensure(
        interpret(&relowered, "bitcast_check", &[])?
            .value
            .as_signed_int()
            == Some(1),
        "raised bitcast 1065353216 -> f32 -> i32 must be 1",
    )?;
    ensure(
        interpret(&relowered, "nan_fone", &[])?
            .value
            .as_signed_int()
            == Some(0),
        "raised cmp.fone(NaN, NaN) must be 0",
    )?;
    ensure(
        interpret(&relowered, "dead_trap", &[])?
            .value
            .as_signed_int()
            == Some(5),
        "unreachable trap block must raise cleanly",
    )?;

    // 13. AVR16 pointer width address allocation: `int g=1; int *p=&g; int main(void){return *p;}`
    let avr_c = "int g = 1; int *p = &g; int main(void) { return *p; }";
    let avr_bridge = HirMirBridge::with_data_layout(DataLayout::avr16());
    let avr_m = avr_bridge.lower_from_hir(&c_to_hir(avr_c)?)?;
    verify_module(&avr_m)?;
    ensure(
        interpret(&avr_m, "main", &[])?.value.as_signed_int() == Some(1),
        "avr16 global pointer deref must return 1",
    )?;

    // 31 & 32. Big-endian bit-field order and SysV bit-field packing (`offsetof(c)==1, sizeof==4`)
    let bf_sysv_c = "
        struct S { unsigned x : 1; char c; };
        int test_sz(void) { return (int)sizeof(struct S); }
        int test_off(void) {
            struct S s;
            return (int)((char *)&s.c - (char *)&s);
        }
    ";
    let bf_m = lp64_bridge.lower_from_hir(&c_to_hir(bf_sysv_c)?)?;
    verify_module(&bf_m)?;
    ensure(
        interpret(&bf_m, "test_sz", &[])?.value.as_signed_int() == Some(4),
        "SysV sizeof(struct { unsigned x:1; char c; }) must be 4",
    )?;
    ensure(
        interpret(&bf_m, "test_off", &[])?.value.as_signed_int() == Some(1),
        "SysV offsetof(c) must be 1",
    )?;

    // 36. Hex float rounding edge cases & invalid float spelling rejection in direct HIR
    let sp = default_span();
    for (lit, is_f32, ok) in [
        ("0x0.0p0", false, true),
        ("+0x1.8p+2", false, true),
        ("0x.8p+1", false, true),
        ("0x1.Ap+0", false, true),
        ("0x1.ffffffffffffffp+0", false, true),
        ("0x1.fffffffffffffp+1023", false, true),
        ("0x1.ffffffffffffffp+1023", false, true),
        ("0x1p+2000", false, true),
        ("0x1p-2000", false, true),
        ("0x1p-1074", false, true),
        ("0x1.8p-1074", false, true),
        ("0x1.00000000000008p+0", false, true),
        ("0x1.00000000000018p+0", false, true),
        ("0x1.0000000000000800000000000000001p+0", false, true),
        (
            "0x10000000000000000000000000000001.00000000000000000000000000000001p0",
            false,
            true,
        ),
        ("0x1.ffffffp+127f", true, true),
        ("+0x1.8p+2f", true, true),
        ("-0x1.8p+2f", true, true),
        ("0x1.fffffep+0f", true, true),
        ("0x1.8", false, false),
        ("0x1.2.3p0", false, false),
        ("0x.p0", false, false),
        ("0x1gp0", false, false),
        ("0x1.gp0", false, false),
        ("0x1pBAD", false, false),
        ("not_a_float", false, false),
        ("not_a_floatf", true, false),
    ] {
        let mut h = HirContext::new();
        let fty = h.alloc_type(stratum_hir::HirType::Float {
            bits: if is_f32 { 32 } else { 64 },
        })?;
        let sym = h.intern(lit)?;
        let node = h.alloc(stratum_hir::HirNode::FloatLiteral(sym), sp)?;
        let gn = h.intern("g")?;
        let gv = h.alloc(
            stratum_hir::HirNode::Var {
                name: gn,
                ty: fty,
                flags: stratum_hir::DeclFlags::default(),
                init: Some(stratum_hir::HirInit::Expr(node)),
            },
            sp,
        )?;
        let root = h.alloc(stratum_hir::HirNode::Module(vec![gv]), sp)?;
        h.set_root(root);
        let res = lp64_bridge.lower_from_hir(&h);
        ensure(
            res.is_ok() == ok,
            format!("hex/decimal float `{lit}` (f32={is_f32}) expected ok={ok}, got {res:?}"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers all batch 2 C lowering and MIR raising review reproducers"
)]
fn review_batch2_c_lowering_and_raising_reproducers() -> TestResult {
    use stratum_c_bridge::{CDataModel, lower_with_data_model};

    let c_to_hir_dm = |src: &str, dm: CDataModel| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("t.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&finalized.tokens, interner)?;
        let res = lower_with_data_model(&parsed.ast, dm)?;
        ensure(
            !res.has_errors(),
            format!("C errors: {:?}", res.diagnostics),
        )?;
        Ok(res.hir)
    };

    let assert_c_layout =
        |src: &str, dm: CDataModel, layout: DataLayout, expected: i128| -> TestResult {
            let h = c_to_hir_dm(src, dm)?;
            let base = HirMirBridge::with_data_layout(layout).lower_from_hir(&h)?;
            let text = base.dump();
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(&text)?;
                let mut pm = PassManager::for_level(lvl);
                pm.set_verify_each(true);
                let _ = pm.run(&mut m)?;
                let got = interpret(&m, "main", &[])?.value.as_signed_int();
                ensure(
                    got == Some(expected),
                    format!(
                        "layout {layout:?} {lvl:?}: expected {expected}, got {got:?}\nsrc:\n{src}"
                    ),
                )?;
            }
            Ok(())
        };

    // 1. No LP64 offsets baked into layout-free initializers (`&s.x`, `&a[1]`), while ILP32 succeeds.
    let member_addr_c = "
        struct S { void *p; int x; };
        struct S s = { 0, 41 };
        int *q = &s.x;
        int main(void) { return *q; }
    ";
    let h_ma = c_to_hir_dm(member_addr_c, CDataModel::ilp32())?;
    ensure(
        matches!(
            HirMirBridge::new().lower_from_hir(&h_ma),
            Err(Error::Unsupported(_))
        ),
        "layout-free &s.x must return Error::Unsupported",
    )?;
    assert_c_layout(member_addr_c, CDataModel::ilp32(), DataLayout::ilp32(), 41)?;

    let arr_addr_c = "
        int a[2] = { 10, 20 };
        int *p = &a[1];
        int main(void) { return *p; }
    ";
    let arr_addr_hir = c_to_hir(arr_addr_c)?;
    ensure(
        matches!(
            HirMirBridge::new().lower_from_hir(&arr_addr_hir),
            Err(Error::Unsupported(_))
        ),
        "layout-free &a[1] must return Error::Unsupported",
    )?;
    // Zero-offset & byte-stride offsets remain valid layout-free.
    let ok_neutral_addr_c = "
        struct S { void *p; int x; };
        struct S s = { 0, 7 };
        void **pp = &s.p;
        char c[3] = { 1, 2, 3 };
        char *cp = &c[2];
        int a[2] = { 9, 8 };
        int *ap0 = &a[0];
        int main(void) { return *cp + *ap0; }
    ";
    let h_ok = c_to_hir(ok_neutral_addr_c)?;
    let m_ok = HirMirBridge::new().lower_from_hir(&h_ok)?;
    verify_module(&m_ok)?;

    // 2. Promoted operand types for static integer expressions (`(unsigned char)1 + 256`, `<< 8`).
    assert_c_eval_all(
        "int x = (unsigned char)1 + 256; int y = (unsigned char)1 << 8; int main(void) { return x * 1000 + y; }",
        "main",
        &[],
        257_256,
    )?;

    // 3. Target C `int` width on AVR16 (`sizeof(1+2)==2`, `65535U+1U==0`, `sizeof('a')==2`).
    assert_c_layout(
        "int main(void) { return (int)sizeof(1 + 2) * 100 + (65535U + 1U == 0) * 10 + (int)sizeof('a'); }",
        CDataModel::avr16(),
        DataLayout::avr16(),
        212,
    )?;

    // 4. Array bound inference by complete initialized subobjects (`char lines[][4] = {"ab", "cd"}`, etc.).
    assert_c_eval_all(
        r#"
        struct P { int x; int y; };
        char lines[][4] = { "ab", "cd" };
        int cube[][2][2] = { 1, 2, 3, 4, 5 };
        struct P pts[] = { 1, 2, 3, 4 };
        int main(void) {
            struct P p1 = { 10, 20 };
            struct P p2 = { 30, 40 };
            struct P whole[] = { p1, p2 };
            return (int)sizeof(lines) * 1000
                + (lines[1][0] == 'c') * 100
                + (int)(sizeof(cube) / sizeof(cube[0])) * 10
                + (int)(sizeof(pts) / sizeof(pts[0]))
                + (int)(sizeof(whole) / sizeof(whole[0]));
        }
        "#,
        "main",
        &[],
        8124,
    )?;

    // 5. Floating-point casts before integer conversion, ternary common type, source-precision float
    //    rounding, and operand conversion before f32 arithmetic.
    assert_c_eval_all(
        "
        int a = (int)((double)1 / (double)2 * 4);
        int b = (_Bool)0.5;
        long c = 1 ? -1 : 0U;
        double d1 = 16777217.0f;
        double d2 = (float)16777217.0;
        float f_sub = 16777217 - 16777216.0f;
        int main(void) {
            float f_local = 16777217 - 16777216.0f;
            return a * 10000
                + b * 1000
                + (c == 4294967295L) * 100
                + (d1 == 16777216.0 && d2 == 16777216.0) * 10
                + (f_sub == 0.0f && f_local == 0.0f);
        }
        ",
        "main",
        &[],
        21111,
    )?;

    // 6. VLA parameter bounds in parameter scope + VLA scope release on AVR16 (4000 loop iters +
    //    break/continue/goto).
    assert_c_eval_all(
        "
        int last_elem(int n, int a[n]);
        int last_elem(int n, int a[n]) { return a[n - 1]; }
        int main(void) {
            int arr[4] = { 10, 20, 30, 42 };
            return last_elem(4, arr);
        }
        ",
        "main",
        &[],
        42,
    )?;
    assert_c_layout(
        "
        int vla_exits(int n, int mode) {
            int acc = 0;
            {
                int a[n];
                int b[n];
                a[0] = 3;
                b[0] = 4;
                if (mode == 1) {
                    return a[0] + b[0];
                }
                if (mode == 2) {
                    goto fwd_out;
                }
                if (mode == 3) {
                    goto fwd_in;
                }
                acc += a[0];
            fwd_in:
                acc += b[0];
            }
        fwd_out:
            return acc;
        }
        int main(void) {
            int sum = 0;
            int n = 4;
            for (int i = 0; i < 4000; i++) {
                int vla[n];
                vla[0] = 1;
                if (i == 3999) {
                    sum += vla[0];
                    break;
                }
                if ((i & 1) == 0) {
                    sum += vla[0];
                    continue;
                }
                if (i == 5) {
                    goto skip_once;
                }
                sum += vla[0];
                continue;
            skip_once:
                sum += 1;
            }
            return sum + vla_exits(2, 0) + vla_exits(2, 1) + vla_exits(2, 2) + vla_exits(2, 3);
        }
        ",
        CDataModel::avr16(),
        DataLayout::avr16(),
        4018,
    )?;

    // 7. Bit-field integer promotion (`-1 < s.a` is true for `unsigned a:3`, false for `unsigned b:32`).
    assert_c_eval_all(
        "
        struct S { unsigned a : 3; unsigned b : 32; };
        int main(void) {
            struct S s = { 7, 7 };
            return (-1 < s.a) * 10 + (-1 < s.b);
        }
        ",
        "main",
        &[],
        10,
    )?;

    // 8. _Generic: literal unsignedness, member access, LP64 rank preservation (long vs long long),
    //    and lvalue lowering.
    assert_c_eval_all(
        "
        struct S { double f; };
        int main(void) {
            struct S s = { 1.5 };
            int x = 1;
            _Generic(x, int: x, default: x) = 7;
            int g1 = _Generic(0xffffffff, int: 42, unsigned: 99, default: 0);
            int g2 = _Generic(s.f, double: 1, default: 0);
            int g3 = _Generic(1LL, long: 1, default: 2);
            return g1 * 1000 + g2 * 100 + g3 * 10 + x;
        }
        ",
        "main",
        &[],
        99_127,
    )?;

    // 9. Aggregate initializers: nested designator continuation, subsequent union designators,
    //    union bit-field BE encoding, unnamed union bit-field skipping, subaggregate braced reset,
    //    and excess scalar designators rejected without looping.
    assert_c_eval_all(
        "
        struct Pair { int x; int y; };
        struct Outer { struct Pair s; };
        union U { struct Pair t; int i; };
        union A { unsigned : 3; unsigned x : 6; };
        int ga[2][2] = { [0][0] = 1, 2 };
        union U gu = { .t.x = 2, .t.y = 3 };
        union U gu_sw = { .i = 999, .t.y = 4 };
        union A gua = { 15 };
        int main(void) {
            int la[2][2] = { [0][0] = 1, 2 };
            int lreset[2][2] = { [0][1] = 3, [0] = { 5 } };
            int lbrace_elide[2][2] = { [0][1] = 3, [0] = 5 };
            struct Outer lo = { .s.y = 3, .s = { 6 } };
            union U lu = { .t.x = 2, .t.y = 3 };
            union U lu_sw = { .i = 999, .t.y = 4 };
            union A lua = { 15 };
            return ga[0][1] * 100000
                + la[0][1] * 10000
                + (lreset[0][0] == 5 && lreset[0][1] == 0 && lbrace_elide[0][1] == 0) * 1000
                + (lo.s.x == 6 && lo.s.y == 0) * 100
                + (gu.t.x == 2 && gu.t.y == 3 && lu.t.x == 2 && lu.t.y == 3
                   && gu_sw.t.x == 0 && gu_sw.t.y == 4 && lu_sw.t.x == 0 && lu_sw.t.y == 4) * 10
                + (gua.x == 15 && lua.x == 15);
        }
        ",
        "main",
        &[],
        221_111,
    )?;

    // Big-endian bit-field struct & union constants (global and local).
    assert_c_layout(
        "
        struct BS { unsigned x : 3; unsigned y : 5; };
        union BU { unsigned x : 3; int y; };
        struct BS gbs = { 3, 8 };
        union BU gbu = { .x = 3 };
        int main(void) {
            struct BS lbs = { 3, 8 };
            union BU lbu = { .x = 3 };
            return gbs.x * 1000 + lbs.x * 100 + gbu.x * 10 + lbu.x;
        }
        ",
        CDataModel::lp64(),
        DataLayout::lp64_be(),
        3333,
    )?;

    // Excess scalar designators rejected without hanging (global and local).
    for bad_desig_c in [
        "int a[1] = { [0][0] = 3 }; int main(void) { return a[0]; }",
        "int main(void) { int a[1] = { [0][0] = 3 }; return a[0]; }",
    ] {
        let h = c_to_hir(bad_desig_c)?;
        ensure(
            HirMirBridge::with_data_layout(DataLayout::lp64())
                .lower_from_hir(&h)
                .is_err(),
            format!("excess scalar designator must fail cleanly: {bad_desig_c}"),
        )?;
    }

    // 10. MIR -> HIR -> MIR raising fidelity: i1 arithmetic/signed/fptoi, narrow shifts, narrow
    //     switch keys, external global forward decls, param shadowing @__arg_0, unnamed bit-fields
    //     (0-width, nonzero-width, struct init skip, unsigned extraction).
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let raise_fidelity_mir = r#"
        layout little ptr=8/8 int=8 f128=16
        global external @p_fwd: ptr = global_addr @g_after
        global external @g_after: i32
        global external @__arg_0: i32 = i32 10
        global external @bf_zero: struct { "a": i32 : 3, i32 : 0, "b": i32 : 3 } = agg struct { "a": i32 : 3, i32 : 0, "b": i32 : 3 } { i32 2, i32 0, i32 3 }

        func external @i1_ops() -> i32 {
        bb0:
          %t = const i1 1
          %f = const i1 0
          %add = add i1 %t, %t
          %sub = sub i1 %f, %t
          %mul = mul i1 %t, %t
          %not1 = not i1 %t
          %neg1 = neg i1 %t
          %shl1 = shl i1 %t, %t
          %div1 = udiv i1 %t, %t
          %rem1 = urem i1 %t, %t
          %slt = cmp.slt i1 %t, %f
          %sf = sitofp %t to f32
          %sfi = fptosi %sf to i32
          %q25 = const f32 0x3e800000
          %f15 = const f32 0x3fc00000
          %fm1 = const f32 0xbf800000
          %u25 = fptoui %q25 to i1
          %u15 = fptoui %f15 to i1
          %s25 = fptosi %q25 to i1
          %sm1 = fptosi %fm1 to i1
          %e_add = zext %add to i32
          %e_sub = zext %sub to i32
          %e_mul = zext %mul to i32
          %e_not = zext %not1 to i32
          %e_neg = zext %neg1 to i32
          %e_shl = zext %shl1 to i32
          %e_div = zext %div1 to i32
          %e_rem = zext %rem1 to i32
          %e_slt = zext %slt to i32
          %e_u25 = zext %u25 to i32
          %e_u15 = zext %u15 to i32
          %e_s25 = zext %s25 to i32
          %e_sm1 = zext %sm1 to i32
          %c10 = const i32 10
          %r0 = add i32 %e_add, %e_not
          %r1 = add i32 %r0, %e_rem
          %r2 = add i32 %r1, %e_u25
          %r3 = add i32 %r2, %e_s25
          %r4 = mul i32 %r3, %c10
          %ok0 = add i32 %e_sub, %e_mul
          %ok1 = add i32 %ok0, %e_neg
          %ok2 = add i32 %ok1, %e_shl
          %ok3 = add i32 %ok2, %e_div
          %ok4 = add i32 %ok3, %e_slt
          %ok5 = add i32 %ok4, %e_u15
          %ok6 = add i32 %ok5, %e_sm1
          %ok7 = sub i32 %ok6, %sfi
          %final = add i32 %r4, %ok7
          ret %final
        }

        func external @narrow_shifts() -> i32 {
        bb0:
          %c4 = const i8 4
          %c8 = const i8 8
          %s = shl i8 %c4, %c8
          %r = zext %s to i32
          ret %r
        }

        func external @narrow_switch() -> i32 {
        bb0:
          %x = const i8 255
          switch %x, default bb_def, [255 => bb_hit]
        bb_hit:
          %y = const i16 65535
          switch %y, default bb_def, [65535 => bb_ok]
        bb_ok:
          %c1 = const i32 1
          ret %c1
        bb_def:
          %c0 = const i32 0
          ret %c0
        }

        func external @param_no_shadow(%x: i32) -> i32 {
        bb0(%x: i32):
          %gp = global_addr @__arg_0
          %v = load i32, %gp
          ret %v
        }

        func external @bf_roundtrip() -> i32 {
        bb0:
          %gp = global_addr @bf_zero
          %s = load struct { "a": i32 : 3, i32 : 0, "b": i32 : 3 }, %gp
          %b = extract_value %s, 2
          %sz = sizeof struct { i32 : 3, i8 } as i32
          %s2 = const agg struct { "f": i32 : 3 } { i32 7 }
          %e7 = extract_value %s2, 0
          %c100 = const i32 100
          %c10 = const i32 10
          %t0 = mul i32 %b, %c100
          %t1 = mul i32 %sz, %c10
          %t2 = add i32 %t0, %t1
          %res = add i32 %t2, %e7
          ret %res
        }
    "#;
    let rfm = parse_module(raise_fidelity_mir)?;
    verify_module(&rfm)?;
    let rf_hir = lp64_bridge.raise_to_hir(&rfm)?;
    let rf_re = lp64_bridge.lower_from_hir(&rf_hir)?;
    verify_module(&rf_re)?;
    for (fname, args, want) in [
        ("i1_ops", vec![], 9_i128),
        ("narrow_shifts", vec![], 4),
        ("narrow_switch", vec![], 1),
        ("param_no_shadow", vec![InterpValue::i32(7)], 10),
        ("bf_roundtrip", vec![], 327),
    ] {
        let before = interpret(&rfm, fname, &args)?.value.as_signed_int();
        let after = interpret(&rf_re, fname, &args)?.value.as_signed_int();
        ensure(
            before == Some(want) && after == Some(want),
            format!("raise round-trip `{fname}`: before={before:?}, after={after:?}, want={want}"),
        )?;
    }

    // 11. Unsupported constructs rejected during MIR -> HIR raising.
    for (label, mir_src) in [
        (
            "packed struct",
            "func external @f() -> i32 { bb0: %s = sizeof packed struct { i8, i32 } as i32\n ret %s }",
        ),
        (
            "non-f64-exact f128 const",
            "func external @f() -> f128 { bb0: %c = const f128 0x3fff0000000000000000000000000001\n ret %c }",
        ),
        (
            "f32 NaN const",
            "func external @f() -> f32 { bb0: %c = const f32 0x7fc00001\n ret %c }",
        ),
        (
            "f64 NaN const",
            "func external @f() -> f64 { bb0: %c = const f64 0x7ff8000000000001\n ret %c }",
        ),
        (
            "reachable unreachable",
            "func external @f() -> i32 { bb0: unreachable }",
        ),
        (
            "aligned load > 1",
            "func external @f(%p: ptr) -> i32 { bb0(%p: ptr): %v = load i32, %p, align 4\n ret %v }",
        ),
        (
            "aligned store > 1",
            "func external @f(%p: ptr, %v: i32) -> void { bb0(%p: ptr, %v: i32): store i32 %v, %p, align 4\n ret }",
        ),
        (
            "return_call with escaping stack slot",
            "declare external @rd(ptr) -> i32\nfunc external @f() -> i32 { slot %s: i32\n bb0: %p = stack_addr %s\n return_call @rd(%p) }",
        ),
        (
            "direct extract of unnamed bitfield",
            "func external @f() -> i32 { bb0: %s = const agg struct { i32 : 3 } { i32 1 }\n %v = extract_value %s, 0\n ret %v }",
        ),
        (
            "unnamed bitfield union constant",
            "global external @g: union { i32 : 3 } = agg union { i32 : 3 } { #0: i32 1 }",
        ),
        (
            "legacy unnamed bitfield union constant",
            "global external @g: union { i32 : 3 } = agg union { i32 : 3 } { i32 1 }",
        ),
    ] {
        let m = parse_module(mir_src)?;
        verify_module(&m)?;
        ensure(
            matches!(lp64_bridge.raise_to_hir(&m), Err(Error::Unsupported(_))),
            format!("raise_to_hir must reject `{label}` as Unsupported"),
        )?;
    }

    // 12. Remaining C lowering & MIR raising coverage edge cases:
    //     - LeadDesig::Consumed on array/struct/union (global & local), union-in-struct update,
    //       unnamed-only union/struct, local braceless overwrite, OOB local array designator,
    //       &arr[0], &union.field1, float ternary/cast/enum/f128 constants, all bit-field promotions.
    assert_c_eval_all(
        "
        struct Inner { int x; int y; };
        struct Outer { struct Inner s; int z; };
        struct L1 { int x; };
        struct L2 { struct L1 l1; };
        struct L3 { struct L2 l2; };
        union U { struct Inner s; int k; };
        union UScalar { int k; int m; };
        struct WrapU { union U u; int after; };
        union OnlyAnonU { unsigned : 3; };
        struct OnlyAnonS { unsigned : 3; };
        struct WrapAnon { struct OnlyAnonS a; int x; };
        enum EBF { EV = 2 };
        struct BFAll { _Bool b : 1; enum EBF e : 3; int s32 : 32; unsigned u32 : 32; long long s40 : 40; unsigned long long u40 : 40; };

        int g_arr[2][2] = { [1] = 7, 8 };
        int g_a3[2][2][2] = { [1] = 1, 2, 3, 4 };
        struct L3 g_l3 = { .l2 = 5 };
        struct Outer g_out = { .s = 3, 4 };
        union U g_u1 = { .s = 5, 6 };
        union UScalar g_u2 = { 1, 2 };
        struct WrapU g_wu1 = { .u = 9, 10 };
        struct WrapU g_wu2 = { .u.s.x = 1, .u.s.y = 2 };
        union OnlyAnonU g_oau = { 1 };
        struct WrapAnon g_wa = { .a = {}, 2 };
        int g_a0[2] = { 11, 22 };
        int *g_p0 = &g_a0[0];
        int *g_p_add0 = g_a0 + 0;
        union UB { int a; int b; };
        union UB g_ub = { .b = 33 };
        int *g_pub = &g_ub.b;
        double g_ft1 = 1.5 ? 2.5 : 3.5;
        double g_ft2 = 0 ? 2.5 : 3.5;
        double g_ft3 = 1 ? 2 : 3.5;
        float g_fc32 = (float)16777217;

        int main(void) {
            int l_arr[2][2] = { [1] = 7, 8 };
            int l_a3[2][2][2] = { [1] = 1, 2, 3, 4 };
            struct Outer l_out = { .s = 3, 4 };
            struct Outer l_over = { .s.y = 9, .s = 1, 2 };
            union U l_u1 = { .s = 5, 6 };
            union UScalar l_u2 = { 1, 2 };
            union U l_u3 = { .k = 1, .k = 2 };
            struct WrapU l_wu1 = { .u = 9, 10 };
            struct WrapU l_wu2 = { .u.s.x = 1, .u.s.y = 2 };
            union OnlyAnonU l_oau = { 1 };
            struct WrapAnon l_wa = { .a = {}, 2 };
            int l_oob[2] = { [1] = 1, [0] = 7 };
            struct BFAll bf = { 1, EV, -1, 1U, 3, 4 };
            (void)g_oau;
            (void)l_oau;
            int sum = g_arr[1][0] + g_arr[1][1] + g_out.s.x + g_out.s.y
                + g_a3[1][1][1] + g_l3.l2.l1.x + *g_p_add0
                + g_u1.s.x + g_u1.s.y + g_u2.k
                + g_wu1.u.s.x + g_wu1.u.s.y + g_wu2.u.s.x + g_wu2.u.s.y
                + g_wa.x + *g_p0 + *g_pub
                + (int)(g_ft1 + g_ft2 + g_ft3) + (g_fc32 == 16777216.0f)
                + l_arr[1][0] + l_arr[1][1] + l_a3[1][1][1] + l_out.s.x + l_out.s.y
                + l_over.s.x + l_over.s.y
                + l_u1.s.x + l_u1.s.y + l_u2.k + l_u3.k
                + l_wu1.u.s.x + l_wu1.u.s.y + l_wu2.u.s.x + l_wu2.u.s.y
                + l_wa.x + l_oob[0]
                + (bf.b == 1) + (bf.e == EV) + (bf.s32 < 0) + (bf.u32 > 0U)
                + (bf.s40 == 3) + (bf.u40 == 4);
            return sum;
        }
        ",
        "main",
        &[],
        211,
    )?;
    // Non-constant float ternary, cast, and deref static initializers must be rejected.
    for bad_f in [
        "int v = 1; double d = v ? 1.0 : 2.0;",
        "int v = 1; double d = (double)v;",
        "double x = 1.0; double d = x;",
    ] {
        ensure(
            lp64_bridge.lower_from_hir(&c_to_hir(bad_f)?).is_err(),
            format!("non-const float static init must fail: `{bad_f}`"),
        )?;
    }

    // MIR -> HIR raising coverage:
    // - return_call with non-escaping stack slot
    // - i1 bit-field in struct
    // - single declaration-only external global
    // - legacy ConstValue::Aggregate union constant
    // - f128 NaN rejection
    // - or i1, fptoui f64->i1, fptosi f64->i1, f32/f64 infinities
    let raise_ok_mir = "
        func external @id(%x: i32) -> i32 {
        bb0(%x: i32):
          ret %x
        }
        func external @tail_nonescape(%x: i32) -> i32 {
          slot %tmp: i32
        bb0(%x: i32):
          %p = stack_addr %tmp
          store i32 %x, %p
          %v = load i32, %p
          return_call @id(%v)
        }
        global external @g_leg_u: union { i32, i32 } = agg union { i32, i32 } { i32 9 }
        func external @bf_i1_and_ops(%a: i1, %b: i1, %d: f64) -> i32 {
          slot %sb: struct { i1 : 1, i32 }
        bb0(%a: i1, %b: i1, %d: f64):
          %inf32 = const f32 0x7f800000
          %inf64 = const f64 0x7ff0000000000000
          %or1 = or i1 %a, %b
          %u1 = fptoui %d to i1
          %s1 = fptosi %d to i1
          %ps = stack_addr %sb
          %s0 = load struct { i1 : 1, i32 }, %ps
          %o1 = zext %or1 to i32
          %o2 = zext %u1 to i32
          %o3 = zext %s1 to i32
          %r0 = add i32 %o1, %o2
          %r1 = add i32 %r0, %o3
          ret %r1
        }
    ";
    let r_ok_m = parse_module(raise_ok_mir)?;
    verify_module(&r_ok_m)?;
    let r_ok_h = lp64_bridge.raise_to_hir(&r_ok_m)?;
    let r_ok_m2 = lp64_bridge.lower_from_hir(&r_ok_h)?;
    verify_module(&r_ok_m2)?;
    ensure(
        interpret(
            &r_ok_m2,
            "bf_i1_and_ops",
            &[
                InterpValue::bool(false),
                InterpValue::bool(true),
                InterpValue::Float64(1.5_f64.to_bits()),
            ],
        )?
        .value
        .as_signed_int()
            == Some(2),
        "raised or i1 + fptoui/fptosi f64->i1 mismatch",
    )?;
    // Single declaration-only global raising
    let single_ext_m = parse_module("global external @only_ext: i32\n")?;
    verify_module(&single_ext_m)?;
    let _ = lp64_bridge.raise_to_hir(&single_ext_m)?;
    // f128 NaN constant rejected during raising
    let f128_nan_m = parse_module(
        "func external @f() -> f128 { bb0: %c = const f128 0x7fff8000000000000000000000000000\n ret %c }\n",
    )?;
    verify_module(&f128_nan_m)?;
    ensure(
        matches!(
            lp64_bridge.raise_to_hir(&f128_nan_m),
            Err(Error::Unsupported(_))
        ),
        "f128 NaN constant must be rejected when raising",
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all 18 C/HIR/MIR lowering and raising review regressions end to end"
)]
fn review_batch3_c_lowering_and_raising_reproducers() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let ilp32_bridge = HirMirBridge::with_data_layout(DataLayout::ilp32());
    let neutral_bridge = HirMirBridge::new();

    // 1. Multi-declarator for-initializer VLAs stay alive throughout the loop at O0, O1, O2.
    for (src, expected) in [
        (
            "int main(void) { \
                for (int n = 3, a[n]; n > 1; n--) { a[0] = n; return a[0]; } \
                return 0; \
             }",
            3_i128,
        ),
        (
            "int main(void) { \
                int sum = 0; \
                for (int n = 3, a[n]; n > 0; n--) { \
                    a[0] = n; \
                    if (n == 2) continue; \
                    sum += a[0]; \
                } \
                return sum; \
             }",
            4_i128,
        ),
    ] {
        let base_text = c_to_mir(src)?.dump();
        for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&base_text)?;
            let mut pm = PassManager::for_level(level);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(expected),
                format!("for-init VLA mismatch at {level:?} for `{src}`"),
            )?;
        }
    }

    // 2. Unresolved array designators without explicit layout are rejected, not silently dropped.
    let desig_src = "int a[8] = { [sizeof(int)] = 42 }; \
                     int main(void) { int b[8] = { [sizeof(int)] = 42 }; return a[4] * 100 + b[4]; }";
    ensure(
        neutral_bridge
            .lower_from_hir(&c_to_hir(desig_src)?)
            .is_err(),
        "sizeof array designator without explicit layout must fail rather than drop entry",
    )?;
    assert_c_eval_all(desig_src, "main", &[], 4242)?;

    // 3. Unresolved bit-field widths without explicit layout are rejected, not turned into plain fields.
    let bf_src = "struct S { unsigned x : sizeof(int); }; \
                  int main(void) { struct S s = { 31 }; return (int)s.x; }";
    ensure(
        neutral_bridge.lower_from_hir(&c_to_hir(bf_src)?).is_err(),
        "sizeof bit-field width without explicit layout must fail rather than become plain field",
    )?;
    assert_c_eval_all(bf_src, "main", &[], 15)?;

    // 4. Atomic aggregate loads and stores are explicitly rejected when MIR cannot represent them.
    let atomic_store_src = "struct S { int x; int y; }; _Atomic struct S gs; \
                            void f(struct S a, struct S b) { gs = a; gs = b; }";
    ensure(
        matches!(
            lp64_bridge.lower_from_hir(&c_to_hir(atomic_store_src)?),
            Err(Error::Unsupported(_))
        ),
        "atomic aggregate store must be rejected rather than lowered to plain store",
    )?;
    let atomic_load_src = "struct S { int x; int y; }; _Atomic struct S gs; \
                           struct S g(void) { return gs; }";
    ensure(
        matches!(
            lp64_bridge.lower_from_hir(&c_to_hir(atomic_load_src)?),
            Err(Error::Unsupported(_))
        ),
        "atomic aggregate load must be rejected rather than lowered to plain load",
    )?;

    // 5. Complete array bounds are preserved across initialized global redeclarations.
    assert_c_eval_all(
        "int a[4]; int a[] = { 1 }; \
         int main(void) { return (int)sizeof(a) * 10 + a[0] + a[1] + a[2] + a[3]; }",
        "main",
        &[],
        161,
    )?;

    // 9. VLA parameter bounds are evaluated on function entry with preceding parameter bindings.
    assert_c_eval_all(
        "int f(int n, int a[n++]) { return n; } \
         int g(int n, int [n++]) { return n; } \
         int main(void) { int a[4] = {0}; return f(2, a) * 10 + g(4, a); }",
        "main",
        &[],
        35,
    )?;

    // 10. Variably modified typedef bounds are evaluated at declaration and retained for uses.
    {
        let td_vla_src = "int main(void) { \
            int n = 3; \
            typedef int A[n++]; \
            int after = n; \
            n = 10; \
            A x; \
            x[0] = 5; \
            return after * 1000 + (int)sizeof(x) * 10 + (int)sizeof(A) + x[0]; \
         }";
        let base_text = c_to_mir(td_vla_src)?.dump();
        for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&base_text)?;
            let mut pm = PassManager::for_level(level);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(4137),
                format!("variably modified typedef mismatch at {level:?}"),
            )?;
        }
    }

    // 11. Backward jumps within a block release VLAs declared after the target label.
    let vla_goto_src = "int main(void) { \
        int n = 32; \
        int a[n]; \
        a[0] = 7; \
        int i = 0; \
    again: \
        ; \
        int b[n]; \
        b[0] = i; \
        i++; \
        if (i < 1500) goto again; \
        return a[0] + b[0]; \
    }";
    let mut avr_map = SourceMap::new();
    let avr_file = avr_map.add_root("vla_avr.c", vla_goto_src)?;
    let mut avr_int = Interner::new();
    let avr_lex = lex(vla_goto_src, avr_file, &mut avr_int)?;
    let avr_fin = finalize(&avr_lex.tokens, &mut avr_int);
    let avr_parsed = parse(&avr_fin.tokens, avr_int)?;
    let avr_hir = stratum_c_bridge::lower_with_data_model(
        &avr_parsed.ast,
        stratum_c_bridge::CDataModel::avr16(),
    )?;
    ensure(!avr_hir.has_errors(), "avr16 vla lowering errors")?;
    let avr_module =
        HirMirBridge::with_data_layout(DataLayout::avr16()).lower_from_hir(&avr_hir.hir)?;
    verify_module(&avr_module)?;
    let avr_cfg = stratum_mir::InterpConfig {
        layout: DataLayout::avr16(),
        max_steps: 500_000,
        ..stratum_mir::InterpConfig::default()
    };
    let mut avr_interp = stratum_mir::MirInterpreter::new(&avr_module, avr_cfg)?;
    let avr_res = avr_interp.call_by_name("main", &[])?;
    ensure(
        avr_res.value.as_signed_int() == Some(1506),
        format!(
            "avr16 backward-goto VLA expected 1506, got {}",
            avr_res.value
        ),
    )?;

    // 12. Global string array initializers preserve untouched bytes across designated overrides.
    assert_c_eval_all(
        "char ga[1][4] = { \"abc\", [0][1] = 88 }; \
         int main(void) { \
             char la[1][4] = { \"abc\", [0][1] = 88 }; \
             return (ga[0][0] == la[0][0]) + (ga[0][1] == la[0][1]) * 10 \
                  + (ga[0][2] == la[0][2]) * 100 + (ga[0][3] == la[0][3]) * 1000 \
                  + (unsigned char)ga[0][0]; \
         }",
        "main",
        &[],
        1208,
    )?;

    // 13. Compound literals infer incomplete array bounds from their initializers.
    assert_c_eval_all(
        "int main(void) { \
            return (int)sizeof((int[]){ 1, 2, 3 }) * 100 + ((int[]){ 10, 20, 30 })[2]; \
         }",
        "main",
        &[],
        1230,
    )?;

    // 14. Static initializers for structs with flexible array members use lowered field types.
    assert_c_eval_all(
        "struct S { int a; char data[]; }; \
         struct S s = { .a = 3 }; \
         int main(void) { return s.a; }",
        "main",
        &[],
        3,
    )?;

    // 15. Numeric escapes above 0x7f in narrow C string literals preserve exact raw bytes.
    assert_c_eval_all(
        "char gs[] = \"\\xff\\x80\"; \
         int main(void) { \
             char ls[] = \"\\377\" \"a\"; \
             return (int)sizeof(\"\\xff\") * 100000 \
                  + (unsigned char)\"\\xff\"[0] * 100 \
                  + (int)sizeof(gs) * 10 \
                  + ((unsigned char)gs[0] == 255) \
                  + ((unsigned char)gs[1] == 128) \
                  + ((int)sizeof(ls) == 3) \
                  + ((unsigned char)ls[0] == 255) \
                  + (ls[1] == 'a'); \
         }",
        "main",
        &[],
        225_535,
    )?;

    // 16. Equal-width C integer ranks remain distinct in tentative _Generic selections.
    assert_c_eval_all(
        "struct S { long long x; long y; char c; }; \
         int f(struct S s) { \
             return _Generic(s.x, long: 1, long long: 2, default: 3) * 100 \
                  + _Generic(s.y, long long: 1, long: 2, default: 3) * 10 \
                  + _Generic(&s.x, long *: 1, long long *: 2, default: 3); \
         } \
         int main(void) { struct S s = { 0, 0, 0 }; return f(s); }",
        "main",
        &[],
        222,
    )?;

    // 17. Mixed signed/unsigned usual arithmetic conversions in _Generic follow the data model.
    assert_c_eval_all(
        "int main(void) { return _Generic(1L + 0xffffffff, long: 1, default: 2); }",
        "main",
        &[],
        1,
    )?;
    // On ILP32, long is 32-bit, so long + unsigned int converts to unsigned long (selects default: 2).
    let ilp32_gen_src = "int main(void) { return _Generic(1L + 0xffffffff, long: 1, default: 2); }";
    let mut m32 = SourceMap::new();
    let f32 = m32.add_root("gen32.c", ilp32_gen_src)?;
    let mut i32_int = Interner::new();
    let l32 = lex(ilp32_gen_src, f32, &mut i32_int)?;
    let fin32 = finalize(&l32.tokens, &mut i32_int);
    let p32 = parse(&fin32.tokens, i32_int)?;
    let h32 =
        stratum_c_bridge::lower_with_data_model(&p32.ast, stratum_c_bridge::CDataModel::ilp32())?;
    let mir32 = ilp32_bridge.lower_from_hir(&h32.hir)?;
    ensure(
        interpret(&mir32, "main", &[])?.value.as_signed_int() == Some(2),
        "ILP32 _Generic(1L + 0xffffffff, long: 1, default: 2) must select default (2)",
    )?;

    // 19. Target-neutral MIR bit-field field_addr uses configured layout or rejects without layout.
    let bf_addr_mir = r#"
        func external @main() -> i64 {
          slot %s: struct { ptr, "x": i32 : 4 }
        bb0:
          %base = stack_addr %s
          %f = field_addr %base, struct { ptr, "x": i32 : 4 }, 1
          %bi = ptrtoint %base to i64
          %fi = ptrtoint %f to i64
          %d = sub i64 %fi, %bi
          ret %d
        }
    "#;
    let m19 = parse_module(bf_addr_mir)?;
    verify_module(&m19)?;
    ensure(
        matches!(
            neutral_bridge.raise_to_hir(&m19),
            Err(Error::Unsupported(_))
        ),
        "raising bit-field field_addr without layout must return Unsupported",
    )?;
    let ilp32_cfg = stratum_mir::InterpConfig {
        layout: DataLayout::ilp32(),
        ..stratum_mir::InterpConfig::default()
    };
    let mut direct_19 = stratum_mir::MirInterpreter::new(&m19, ilp32_cfg)?;
    ensure(
        direct_19.call_by_name("main", &[])?.value.as_signed_int() == Some(4),
        "direct ILP32 bit-field offset must be 4",
    )?;
    let raised_19 = ilp32_bridge.raise_to_hir(&m19)?;
    let relowered_19 = ilp32_bridge.lower_from_hir(&raised_19)?;
    let mut rt_19 = stratum_mir::MirInterpreter::new(&relowered_19, ilp32_cfg)?;
    ensure(
        rt_19.call_by_name("main", &[])?.value.as_signed_int() == Some(4),
        "round-tripped ILP32 bit-field offset must stay 4",
    )?;

    // 20. Raising ElemAddr sign-extends element indices (including i1 where 1 means -1).
    let elem_i1_mir = "
        func external @main() -> i64 {
          slot %arr: [i32; 4]
        bb0:
          %base = stack_addr %arr
          %one = const i64 1
          %p1 = elem_addr %base, i32, %one
          %i1_one = const i1 1
          %p2 = elem_addr %p1, i32, %i1_one
          %bi = ptrtoint %base to i64
          %p2i = ptrtoint %p2 to i64
          %d = sub i64 %p2i, %bi
          ret %d
        }
    ";
    let m20 = parse_module(elem_i1_mir)?;
    verify_module(&m20)?;
    ensure(
        interpret(&m20, "main", &[])?.value.as_signed_int() == Some(0),
        "direct ElemAddr i1=1 must step back to base",
    )?;
    let raised_20 = lp64_bridge.raise_to_hir(&m20)?;
    let relowered_20 = lp64_bridge.lower_from_hir(&raised_20)?;
    ensure(
        interpret(&relowered_20, "main", &[])?.value.as_signed_int() == Some(0),
        "round-tripped ElemAddr i1=1 must still step back to base",
    )?;

    // 21. Raising SizeOf / AlignOf targeting i1 preserves low-bit truncation.
    let sz_i1_mir = "
        func external @test_sz_even() -> i1 {
        bb0:
          %r = sizeof i32 as i1
          ret %r
        }
        func external @test_al_even() -> i1 {
        bb0:
          %r = alignof i32 as i1
          ret %r
        }
        func external @test_sz_odd() -> i1 {
        bb0:
          %r = sizeof i8 as i1
          ret %r
        }
    ";
    let m21 = parse_module(sz_i1_mir)?;
    verify_module(&m21)?;
    let raised_21 = lp64_bridge.raise_to_hir(&m21)?;
    let relowered_21 = lp64_bridge.lower_from_hir(&raised_21)?;
    for (fname, expected) in [
        ("test_sz_even", 0_u128),
        ("test_al_even", 0_u128),
        ("test_sz_odd", 1_u128),
    ] {
        ensure(
            interpret(&m21, fname, &[])?.value.as_int() == Some((IntBits::I1, expected)),
            format!("direct `{fname}` mismatch"),
        )?;
        ensure(
            interpret(&relowered_21, fname, &[])?.value.as_int() == Some((IntBits::I1, expected)),
            format!("round-tripped `{fname}` mismatch"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers all review batch 4 C lowering, semantic, SROA-AVR16, and lossless MIR raising reproducers"
)]
fn review_batch4_c_lowering_and_raising_reproducers() -> TestResult {
    use stratum_c_bridge::{CDataModel, lower_with_data_model};

    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let win64_bridge = HirMirBridge::with_data_layout(DataLayout::llp64());
    let avr16_bridge = HirMirBridge::with_data_layout(DataLayout::avr16());
    let neutral_bridge = HirMirBridge::new();

    let c_to_hir_dm = |src: &str, dm: CDataModel| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("t.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&finalized.tokens, interner)?;
        ensure(
            !parsed.has_errors(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = lower_with_data_model(&parsed.ast, dm)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };

    let assert_c_profile =
        |src: &str, dm: CDataModel, layout: DataLayout, expected: i128| -> TestResult {
            let hir = c_to_hir_dm(src, dm)?;
            let bridge = HirMirBridge::with_data_layout(layout);
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = bridge.lower_from_hir(&hir)?;
                let mut pm = PassManager::for_level(lvl);
                pm.set_verify_each(true);
                let _ = pm.run(&mut m)?;
                verify_module(&m)?;
                let got = interpret(&m, "main", &[])?.value.as_signed_int();
                ensure(
                    got == Some(expected),
                    format!("mismatch at {lvl:?} ({layout:?}): got {got:?}, want {expected}"),
                )?;
            }
            Ok(())
        };

    // 1. Nested aggregate replacement designated initializers zero previous subobject elements.
    assert_c_eval_all(
        "int main(void) {
            int a[1][1][2] = { [0][0][1] = 5, [0][0] = {2} };
            int b[1][1][2] = { [0][0] = {1, 5}, [0][0][0] = 2 };
            int c[1][1][2] = { [0][0][1] = 5, [0][0] = 2 };
            struct Inner { int x; int y; };
            struct Outer { struct Inner s; };
            struct Outer o = { .s.y = 5, .s = {2} };
            union U { struct Inner s; int k; };
            struct Wrap { union U u; };
            struct Wrap w = { .u.s.y = 5, .u.s = {2} };
            return a[0][0][0] * 1000 + a[0][0][1] * 100
                 + b[0][0][1] * 10 + c[0][0][1]
                 + o.s.x + o.s.y * 100 + w.u.s.x + w.u.s.y * 100;
        }",
        "main",
        &[],
        2054,
    )?;

    // 2. VLA bounds in local pointer declarations are evaluated once without double-evaluating VLAs.
    assert_c_eval_all(
        "int main(void) {
            int n = 3;
            int (*p)[n++];
            (void)p;
            int k = 4;
            int (*arr[2])[k++];
            (void)arr;
            return n * 10 + k;
        }",
        "main",
        &[],
        45,
    )?;
    assert_c_profile(
        "int main(void) {
            int n = 3;
            int (*p)[n++];
            (void)p;
            int m = 2;
            int vla[m++];
            vla[0] = 1;
            int k = 4;
            int (*arr[2])[k++];
            (void)arr;
            return n * 100 + m * 10 + k + vla[0];
        }",
        CDataModel::lp64(),
        DataLayout::lp64(),
        436,
    )?;

    // 3. LP64 size_t / _Alignof rank in _Generic does not depend on association order.
    assert_c_profile(
        "int main(void) {
            int r1 = _Generic(sizeof(int), unsigned long long: 1, unsigned long: 2, default: 3);
            int r2 = _Generic(sizeof(int), unsigned long: 2, unsigned long long: 1, default: 3);
            int r3 = _Generic(_Alignof(int), unsigned long long: 1, unsigned long: 2, default: 3);
            int r4 = _Generic(_Alignof(int), unsigned long: 2, unsigned long long: 1, default: 3);
            return r1 * 1000 + r2 * 100 + r3 * 10 + r4;
        }",
        CDataModel::lp64(),
        DataLayout::lp64(),
        2222,
    )?;

    // 4. LLP64 ptrdiff_t rank is long long (with and without default association).
    assert_c_profile(
        "int main(void) {
            int *p = 0;
            int a = _Generic(p - p, long long: 1, default: 2);
            int b = _Generic(p - p, long long: 10);
            int c = _Generic(sizeof(int), unsigned long: 100, unsigned long long: 200, default: 300);
            return a + b + c;
        }",
        CDataModel::llp64(),
        DataLayout::llp64(),
        211,
    )?;

    // 5. AVR16 SROA does not retain dead 16KB aggregate slot or unreferenced field slots.
    assert_c_profile(
        "struct A { char buf[16000]; int tag; };
        int main(void) { struct A a; a.tag = 42; return a.tag; }",
        CDataModel::avr16(),
        DataLayout::avr16(),
        42,
    )?;

    // 8, 9, 10, 11. Lossless MIR -> HIR raising rejections.
    for (label, mir_src) in [
        (
            "explicit over-aligned global",
            "layout little ptr=8/8 int=8 f128=16\nglobal external align 64 @g: i32 = i32 2",
        ),
        (
            "explicit under-aligned global",
            "layout little ptr=8/8 int=8 f128=16\nglobal external align 1 @g: i32 = i32 2",
        ),
        (
            "explicit over-aligned stack slot",
            "layout little ptr=8/8 int=8 f128=16\nfunc external @f() -> i32 { slot %s: i32, align 64\n bb0: %z = const i32 0\n ret %z }",
        ),
        ("weak global linkage", "global weak @x: i32 = i32 42"),
        ("common global linkage", "global common @x: i32 = i32 0"),
        (
            "weak function linkage",
            "func weak @f() -> i32 { bb0: %z = const i32 0\n ret %z }",
        ),
        (
            "variadic i8 argument",
            "declare external @foo(i32, ...) -> i32\nfunc external @main() -> i32 { bb0: %a = const i32 1\n %b = const i8 2\n %r = call @foo(%a, %b)\n ret %r }",
        ),
        (
            "variadic f32 argument",
            "declare external @foo(i32, ...) -> i32\nfunc external @main() -> i32 { bb0: %a = const i32 1\n %b = const f32 0x3f800000\n %r = call @foo(%a, %b)\n ret %r }",
        ),
        (
            "undef pointer constant",
            "func external @main() -> i64 { bb0: %u = const undef ptr\n %r = ptrtoint %u to i64\n ret %r }",
        ),
        (
            "undef global initializer",
            "global external @gu: i32 = undef i32",
        ),
    ] {
        let m = parse_module(mir_src)?;
        verify_module(&m)?;
        ensure(
            matches!(lp64_bridge.raise_to_hir(&m), Err(Error::Unsupported(_))),
            format!("raise_to_hir must reject `{label}` as Unsupported"),
        )?;
    }

    // Target-neutral raising still accepts byte-aligned align-1 string globals and already-promoted variadics.
    let ok_variadic_str = r#"
        global internal const align 1 @__str_0: [i8; 3] = bytes "hi\x00"
        declare external @foo(i32, ...) -> i32
        func external @main() -> i32 {
        bb0:
          %a = const i32 1
          %b = const i32 2
          %c = const f64 0x3ff0000000000000
          %r = call @foo(%a, %b, %c)
          ret %r
        }
    "#;
    let m_ok = parse_module(ok_variadic_str)?;
    verify_module(&m_ok)?;
    let _ = neutral_bridge.raise_to_hir(&m_ok)?;
    let _ = lp64_bridge.raise_to_hir(&m_ok)?;
    let _ = win64_bridge.raise_to_hir(&m_ok)?;

    // AVR16 allows i16 variadic arg (not promoted on 16-bit int) but rejects i8.
    let avr_va_ok = "
        layout little ptr=2/1 int=1 f128=1
        declare external @foo(i16, ...) -> i16
        func external @main() -> i16 {
        bb0:
          %a = const i16 1
          %b = const i16 2
          %r = call @foo(%a, %b)
          ret %r
        }
    ";
    let m_avr_ok = parse_module(avr_va_ok)?;
    verify_module(&m_avr_ok)?;
    let _ = avr16_bridge.raise_to_hir(&m_avr_ok)?;

    // 12. Conflicting global declarations and duplicate initialized definitions are rejected.
    for bad_globals in [
        "int x = 1; int x = 2; int main(void) { return x; }",
        "int x; double x; int main(void) { return 0; }",
        "int x; static int x; int main(void) { return 0; }",
    ] {
        let hir = c_to_hir(bad_globals)?;
        ensure(
            lp64_bridge.lower_from_hir(&hir).is_err(),
            format!("conflicting globals must fail: `{bad_globals}`"),
        )?;
    }

    // 13. External-linkage tentative incomplete arrays complete to one element at TU end.
    assert_c_eval_all(
        "int a[]; int main(void) { a[0] = 3; return a[0]; }",
        "main",
        &[],
        3,
    )?;

    // 14. Floating-point comparisons and boolean ops in static integer initializers.
    assert_c_eval_all(
        "int g1 = 1.0 < 2.0;
        int g2 = 2.0 <= 1.0;
        int g3 = 1.0f == 1;
        int g4 = 1.5 != 2.5;
        int g5 = !0.0;
        int g6 = 1.5 && 2.0;
        int g7 = 0.0 || 2.5;
        int g8 = 1.5 ? 7 : 9;
        int g9 = 0.0 ? 7 : 9;
        int main(void) {
            return g1 + g2 * 2 + g3 * 4 + g4 * 8 + g5 * 16 + g6 * 32 + g7 * 64 + g8 + g9;
        }",
        "main",
        &[],
        141,
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all C/HIR/MIR review batch 5 lowering, raising, and semantic regressions end to end"
)]
fn review_batch5_c_and_mir_bridge_reproducers() -> TestResult {
    use stratum_mir::{
        ConstValue, InterpConfig, MirInterpreter, NoopExternHandler, StructField,
        interpret_with_handler,
    };

    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let strict_cfg = InterpConfig {
        layout: DataLayout::lp64(),
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };

    // #1: `_Atomic(long)` preserves atomicity and Long rank identically to `_Atomic long`.
    let atomic_paren = c_to_mir(
        "int main(void) { _Atomic(long) x = 1; x++; \
         return (int)x + _Generic(x, long: 10, int: 20, default: 30); }",
    )?;
    let atomic_qual = c_to_mir(
        "int main(void) { _Atomic long x = 1; x++; \
         return (int)x + _Generic(x, long: 10, int: 20, default: 30); }",
    )?;
    ensure(
        atomic_paren
            .dump_compact()
            .contains("atomic_rmw add seq_cst"),
        format!(
            "_Atomic(long) x++ must emit atomic_rmw:\n{}",
            atomic_paren.dump_compact()
        ),
    )?;
    ensure(
        interpret(&atomic_paren, "main", &[])?.value.as_signed_int() == Some(12),
        "_Atomic(long) result mismatch",
    )?;
    ensure(
        interpret(&atomic_qual, "main", &[])?.value.as_signed_int() == Some(12),
        "_Atomic long result mismatch",
    )?;

    // #2: MIR `extract_value` and `insert_value` on array fields (including nested arrays)
    //     survive MIR -> HIR -> MIR round-trip without pointer decay.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i32_ty = m.ty_int(IntBits::I32)?;
        let arr_ty = m.intern_type(MirType::Array {
            elem: i32_ty,
            len: 2,
        })?;
        let fname = m.intern("a")?;
        let s_ty = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: Some(fname),
                ty: arr_ty,
                bit_width: None,
            }],
            packed: false,
        })?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let fn_name = m.intern("main")?;
        let fid = m.add_func(MirFunction::new(
            fn_name,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let arr_c = ConstValue::Aggregate {
                ty: arr_ty,
                elements: vec![
                    ConstValue::int(IntBits::I32, 11),
                    ConstValue::int(IntBits::I32, 22),
                ],
            };
            let arr_c2 = ConstValue::Aggregate {
                ty: arr_ty,
                elements: vec![
                    ConstValue::int(IntBits::I32, 33),
                    ConstValue::int(IntBits::I32, 44),
                ],
            };
            let s_c = ConstValue::Aggregate {
                ty: s_ty,
                elements: vec![arr_c],
            };
            let sv = b.const_val(s_c)?;
            let av = b.emit_val(InstKind::ExtractValue { agg: sv, index: 0 }, arr_ty)?;
            let e1 = b.emit_val(InstKind::ExtractValue { agg: av, index: 1 }, i32_ty)?;
            let new_arr = b.const_val(arr_c2)?;
            let sv2 = b.emit_val(
                InstKind::InsertValue {
                    agg: sv,
                    val: new_arr,
                    index: 0,
                },
                s_ty,
            )?;
            let av2 = b.emit_val(InstKind::ExtractValue { agg: sv2, index: 0 }, arr_ty)?;
            let e2 = b.emit_val(InstKind::ExtractValue { agg: av2, index: 0 }, i32_ty)?;
            let sum = b.binary(BinOp::Add, e1, e2)?;
            b.ret(Some(sum))?;
        }
        verify_module(&m)?;
        let before = interpret(&m, "main", &[])?.value.as_signed_int();
        ensure(before == Some(55), format!("before mismatch: {before:?}"))?;
        let raised_hir = lp64_bridge.raise_to_hir(&m)?;
        let re_mir = lp64_bridge.lower_from_hir(&raised_hir)?;
        verify_module(&re_mir)?;
        let after = interpret(&re_mir, "main", &[])?.value.as_signed_int();
        ensure(
            after == Some(55),
            format!("after round-trip mismatch: {after:?}"),
        )?;
    }

    // #4: `_Generic(!1.0, int: 1, default: 2)` returns 1.
    assert_c_eval_all(
        "int main(void) { return _Generic(!1.0, int: 1, default: 2); }",
        "main",
        &[],
        1,
    )?;

    // #6: Composite pointer type of conditional expressions (null pointer constant, qualifiers, rank).
    assert_c_eval_all(
        "int main(void) { \
            int x = 23; \
            long l = 5; \
            int a = *(0 ? (void *)0 : &x); \
            int b = *(1 ? &x : (void *)0); \
            int c = _Generic(0 ? (void *)0 : &l, long *: 10, default: 0); \
            return a + b + c; \
         }",
        "main",
        &[],
        56,
    )?;

    // #7: Nested union member overriding initializers clear previous member contents at O0/O1/O2,
    //     while partial element updates of the active member preserve sibling elements.
    assert_c_eval_all(
        "union U { int x; int a[2]; }; \
         struct S { union U u; }; \
         int main(void) { \
             struct S s1 = { .u = { .a = { 9, 2 } }, .u.a = { 1 } }; \
             struct S s2 = { .u = { .a = { 9, 2 } }, .u.a[0] = 1 }; \
             struct S s3 = { .u = { .a = { 9, 2 } }, .u = { 5 } }; \
             return s1.u.a[0] * 100 + s1.u.a[1] * 10 + s2.u.a[1] + s3.u.x; \
         }",
        "main",
        &[],
        107,
    )?;

    // #10: Full-width bit-field write skips the read-modify-write load (strict uninit safe + no volatile read).
    let bf_full = c_to_mir(
        "struct S { unsigned a:32; }; \
         int main(void) { struct S s; s.a = 1; return (int)s.a; }",
    )?;
    let bf_strict = interpret_with_handler(&bf_full, "main", &[], strict_cfg, NoopExternHandler)?;
    ensure(
        bf_strict.value.as_signed_int() == Some(1),
        "full-width bit-field initialization must succeed under trap_on_uninit_read",
    )?;
    let bf_vol = c_to_mir(
        "struct S { volatile unsigned a:32; }; \
         void f(struct S *s) { s->a = 1; }",
    )?;
    ensure(
        !bf_vol.dump_compact().contains("load i32,")
            && !bf_vol.dump_compact().contains("bitfield.load")
            && bf_vol.dump_compact().contains("bitfield.store.volatile"),
        format!(
            "volatile full-width bit-field must emit a write-only bitfield.store.volatile without reading storage unit:\n{}",
            bf_vol.dump_compact()
        ),
    )?;

    // #11: Bit-field widths propagate through `_Generic` selections.
    assert_c_eval_all(
        "struct S { unsigned a:4; }; \
         int main(void) { struct S s = {8}; return -1 < _Generic(1, int: s.a); }",
        "main",
        &[],
        1,
    )?;

    // #12: Flexible array members in constant record layout (`sizeof` in enum).
    assert_c_eval_all(
        "struct S { int n; char data[]; }; \
         enum E { N = sizeof(struct S) }; \
         int main(void) { return N; }",
        "main",
        &[],
        4,
    )?;

    // #13: Block-scope `extern` array refinement exposes composite size locally.
    assert_c_eval_all(
        "extern int g[]; \
         int main(void) { extern int g[3]; return (int)sizeof(g); } \
         int g[3];",
        "main",
        &[],
        12,
    )?;

    // #14: Block-scope `extern` variables and functions do not leak to file scope.
    for leak_src in [
        "int f(void) { extern int x; return x; } int main(void) { return x; }",
        "int f(void) { int g(void); return g(); } int main(void) { return g(); }",
    ] {
        ensure(
            lp64_bridge.lower_from_hir(&c_to_hir(leak_src)?).is_err(),
            format!("block-scope extern must not leak to main: `{leak_src}`"),
        )?;
    }

    // #15: Pre-C23 `()` allows arguments with default promotions; `(void)` and C23 `()` enforce 0 args.
    {
        let src = "int f(); \
                   int main(void) { char c = 3; return f(c); } \
                   int f(int x) { return x; }";
        let mut map = SourceMap::new();
        let file = map.add_root("c11.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C11,
        );
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C11,
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(
            &parsed.ast,
            stratum_c_bridge::CDataModel::lp64(),
        )?;
        let base_text = lp64_bridge.lower_from_hir(&lowered.hir)?.dump();
        for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&base_text)?;
            let mut pm = PassManager::for_level(level);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(3),
                format!("C11 unprototyped call mismatch at {level:?}"),
            )?;
        }
    }
    ensure(
        lp64_bridge
            .lower_from_hir(&c_to_hir("int f(void); int main(void) { return f(3); }")?)
            .is_err(),
        "void prototype call with argument must fail",
    )?;
    // Verify C23 treats `int f();` as a 0-arg prototype.
    ensure(
        lp64_bridge
            .lower_from_hir(&c_to_hir("int f(); int main(void) { return f(3); }")?)
            .is_err(),
        "C23 empty `()` must reject extra arguments",
    )?;

    // #16: Incompatible function redeclarations are rejected.
    for bad_fn in [
        "int f(int); double f(int x) { return x; }",
        "int f(int); int f(long x) { return (int)x; }",
        "int f(int); int f(int x, ...) { return x; }",
        "int f(); int f(float x) { return (int)x; }",
    ] {
        ensure(
            lp64_bridge.lower_from_hir(&c_to_hir(bad_fn)?).is_err(),
            format!("incompatible function redeclaration must fail: `{bad_fn}`"),
        )?;
    }

    // #17: Non-modifiable lvalues rejected for assignment, compound assignment, and inc/dec.
    for bad_lval in [
        "int main(void) { const int x = 2; x += 1; return x; }",
        "int main(void) { int x = 2; (x + 1) = 4; return x; }",
        "int main(void) { const int x = 2; ++x; return x; }",
        "int main(void) { const int x = 2; x++; return x; }",
        "struct S { const int x; }; int main(void) { struct S a = {1}, b = {2}; a = b; return a.x; }",
    ] {
        ensure(
            lp64_bridge.lower_from_hir(&c_to_hir(bad_lval)?).is_err(),
            format!("non-modifiable lvalue must fail: `{bad_lval}`"),
        )?;
    }

    // #18: Unresolved external globals trap on access unless host-bound.
    let ext_glob_mir = c_to_mir("extern int x; int main(void) { return x; }")?;
    ensure(
        interpret(&ext_glob_mir, "main", &[]).is_err(),
        "reading unresolved external global must trap",
    )?;
    let mut interp = MirInterpreter::new(&ext_glob_mir, InterpConfig::default())?;
    interp.bind_global("x", &InterpValue::i32(77))?;
    ensure(
        interp.call_by_name("main", &[])?.value.as_signed_int() == Some(77),
        "host-bound external global must return bound value",
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end C/HIR/MIR regression suite for second review findings (#1, #4-#11, #14-#15)"
)]
fn review2_bridge_and_lowering_regressions() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let run_c_all_opts = |src: &str, dialect: stratum_c_lexer::Dialect, want: i128| -> TestResult {
        let mut map = SourceMap::new();
        let file = map.add_root("rev2.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        let parsed = stratum_c_parser::parse_with_dialect(&fin.tokens, interner, dialect)?;
        let lowered = stratum_c_bridge::lower_with_data_model(
            &parsed.ast,
            stratum_c_bridge::CDataModel::lp64(),
        )?;
        ensure(
            !lowered.has_errors(),
            format!(
                "unexpected C bridge errors for `{src}`: {:?}",
                lowered.diagnostics
            ),
        )?;
        let base_text = lp64_bridge.lower_from_hir(&lowered.hir)?.dump();
        for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&base_text)?;
            let mut pm = PassManager::for_level(level);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(want),
                format!("`{src}` at {level:?}: got {got:?}, want Some({want})"),
            )?;
        }
        Ok(())
    };

    // #1: Pre-C23 unprototyped indirect calls construct the call signature from promoted args.
    for (src, want) in [
        (
            "int f(int x) { return x + 1; } \
             int main(void) { int (*fp)() = f; return fp(2); }",
            3,
        ),
        (
            "int g(double d) { return (int)(d * 2.0); } \
             int main(void) { int (*fp)() = g; return fp(2.5f); }",
            5,
        ),
        (
            "int h(int x) { return x * 3; } \
             int main(void) { char c = 4; int (*fp)() = h; return fp(c); }",
            12,
        ),
        (
            "int z(void) { return 9; } \
             int main(void) { int (*fp)() = z; return fp(); }",
            9,
        ),
    ] {
        run_c_all_opts(src, stratum_c_lexer::Dialect::C17, want)?;
    }

    // #4: `long double` keeps its distinct floating-point rank in `_Generic`.
    for (src, want) in [
        (
            "int main(void) { return _Generic(1.0L, double: 1, default: 3); }",
            3,
        ),
        (
            "int main(void) { return _Generic(1.0L, long double: 1, double: 2, default: 3); }",
            1,
        ),
        (
            "int main(void) { return _Generic(-1.0L, double: 1, long double: 2, default: 3); }",
            2,
        ),
        (
            "int main(void) { return _Generic(1.0L + 1.0, double: 1, long double: 2, default: 3); }",
            2,
        ),
        (
            "int main(void) { long double x = 1.0L; return _Generic(&x, double *: 1, long double *: 2, default: 3); }",
            2,
        ),
    ] {
        run_c_all_opts(src, stratum_c_lexer::Dialect::C11, want)?;
    }

    // #5: `_Generic` retains top-level qualifiers on association types while decaying controlling exprs.
    for (src, want) in [
        (
            "int main(void) { return _Generic(1, const int: 1, default: 2); }",
            2,
        ),
        (
            "int main(void) { return _Generic(1, volatile int: 1, default: 2); }",
            2,
        ),
        (
            "int main(void) { return _Generic(1, _Atomic(int): 1, default: 2); }",
            2,
        ),
        (
            "int main(void) { const int x = 1; return _Generic(x, const int: 1, int: 2, default: 3); }",
            2,
        ),
        (
            "int main(void) { const int x = 1; return _Generic(&x, int *: 1, const int *: 2, default: 3); }",
            2,
        ),
        (
            "int main(void) { int * const p = 0; return _Generic(p, int * const: 1, int *: 2, default: 3); }",
            2,
        ),
    ] {
        run_c_all_opts(src, stratum_c_lexer::Dialect::C11, want)?;
    }

    // #6: Mixed arithmetic conditionals and complex controlling expressions work without `default`.
    for (src, want) in [
        (
            "int f(int x) { return _Generic(x ? 1 : 1U, int: 1, unsigned: 2); } \
             int main(void) { return f(0); }",
            2,
        ),
        (
            "int main(void) { int x = 0; return _Generic(x ? (void *)0 : &x, int *: 1, void *: 2); }",
            1,
        ),
        (
            "int h(void) { return 0; } \
             int main(void) { return _Generic(h(), int: 7, double: 8); }",
            7,
        ),
    ] {
        run_c_all_opts(src, stratum_c_lexer::Dialect::C11, want)?;
    }

    // #7: Static locals are registered before lowering their constant initializers.
    for (src, want) in [
        (
            "int main(void) { struct A { struct A *p; }; static struct A a = {&a}; return a.p == &a; }",
            1,
        ),
        (
            "int main(void) { static void *p = &p; return p == (void *)&p; }",
            1,
        ),
    ] {
        run_c_all_opts(src, stratum_c_lexer::Dialect::C11, want)?;
    }

    // #8: Immediate floating-point casts in integer constant expressions (enum, case, array bound).
    for (src, want) in [
        (
            "enum A { SIZE = (int)2.0, NEG = (int)-2.9, HEX = (int)0x1.8p2, B = (_Bool)0.5 }; \
             int main(void) { return SIZE * 100 + (NEG + 10) * 10 + HEX + B; }",
            287,
        ),
        (
            "int main(void) { switch (2) { case (int)2.0: return 1; default: return 0; } }",
            1,
        ),
        (
            "int main(void) { int a[(int)2.0] = {10, 20}; return a[1]; }",
            20,
        ),
    ] {
        run_c_all_opts(src, stratum_c_lexer::Dialect::C11, want)?;
    }
    ensure(
        lp64_bridge
            .lower_from_hir(&c_to_hir(
                "enum Bad { X = (int)(1.0 + 1.0) }; int main(void){return X;}",
            )?)
            .is_err(),
        "non-immediate float arithmetic inside cast must not be an ICE",
    )?;

    // #9: Aggregate designators outside the destination object are diagnosed.
    for bad_init in [
        "int main(void) { int a[4] = {[5] = 9}; return a[0]; }",
        "int main(void) { int a[4] = {[4] = 9}; return a[0]; }",
        "struct S { int x; }; int main(void) { struct S s = {.missing = 1}; return s.x; }",
        "struct S { int a[2]; }; int main(void) { struct S s = {.a[2] = 1}; return s.a[0]; }",
        "struct S { int a[2]; }; int main(void) { struct S s = {.a = {[2] = 1}}; return s.a[0]; }",
        "int main(void) { int a[2] = {.x = 1}; return a[0]; }",
        "struct S { int x; }; int main(void) { struct S s = {[0] = 1}; return s.x; }",
        "int main(void) { return ((int[2]){[2] = 1})[0]; }",
        "struct Inner { int x; }; struct S { int a[2]; struct Inner in_; }; \
         int main(void) { struct S s = {.a[0] = 1, 2, {.bad = 3}}; return s.a[0]; }",
    ] {
        ensure(
            lp64_bridge.lower_from_hir(&c_to_hir(bad_init)?).is_err(),
            format!("invalid designator must fail: `{bad_init}`"),
        )?;
    }
    // Valid multi-level designators followed by positional sub-initializers still succeed.
    run_c_all_opts(
        "struct Inner { int x; }; struct S { int a[2]; struct Inner in_; }; \
         int main(void) { struct S s = {.a[0] = 1, 2, {.x = 3}}; return s.a[0] + s.a[1] + s.in_.x; }",
        stratum_c_lexer::Dialect::C11,
        6,
    )?;

    // #10: MIR-to-HIR raising preserves TLS declaration status and internal linkage independently.
    {
        let ext_tls = parse_module(
            "layout little ptr=8/8 int=8 f128=16\n\
             global external tls @a: i32\n\
             func external @main() -> i32 {\n\
             bb0:\n\
               %p = global_addr @a\n\
               %v = load i32, %p\n\
               ret %v\n\
             }\n",
        )?;
        verify_module(&ext_tls)?;
        ensure(
            interpret(&ext_tls, "main", &[]).is_err(),
            "unresolved external TLS must trap before round-trip",
        )?;
        let hir = lp64_bridge.raise_to_hir(&ext_tls)?;
        let lowered = lp64_bridge.lower_from_hir(&hir)?;
        verify_module(&lowered)?;
        let (_, g) = lowered
            .globals()
            .next()
            .ok_or_else(|| "missing TLS global after round-trip".to_string())?;
        ensure(
            g.linkage == Linkage::External && g.thread_local && g.init.is_none(),
            format!("external TLS decl corrupted: {g:?}"),
        )?;
        ensure(
            interpret(&lowered, "main", &[]).is_err(),
            "unresolved external TLS must still trap after round-trip",
        )?;

        let multi_tls = parse_module(
            "layout little ptr=8/8 int=8 f128=16\n\
             global internal tls @b: i32 = i32 5\n\
             global external tls @c: i32 = i32 9\n\
             func external @main() -> i32 {\n\
             bb0:\n\
               %pb = global_addr @b\n\
               %pc = global_addr @c\n\
               %vb = load i32, %pb\n\
               %vc = load i32, %pc\n\
               %sum = add i32 %vb, %vc\n\
               ret %sum\n\
             }\n",
        )?;
        verify_module(&multi_tls)?;
        let hir_m = lp64_bridge.raise_to_hir(&multi_tls)?;
        let lowered_m = lp64_bridge.lower_from_hir(&hir_m)?;
        verify_module(&lowered_m)?;
        let mut saw_b = false;
        let mut saw_c = false;
        for (_, g) in lowered_m.globals() {
            match lowered_m.resolve(g.name)? {
                "b" => {
                    saw_b = true;
                    ensure(
                        g.linkage == Linkage::Internal && g.thread_local && g.init.is_some(),
                        format!("internal TLS definition corrupted: {g:?}"),
                    )?;
                }
                "c" => {
                    saw_c = true;
                    ensure(
                        g.linkage == Linkage::External && g.thread_local && g.init.is_some(),
                        format!("external TLS definition corrupted: {g:?}"),
                    )?;
                }
                _ => {}
            }
        }
        ensure(saw_b && saw_c, "missing expected TLS globals")?;
        ensure(
            interpret(&lowered_m, "main", &[])?.value.as_signed_int() == Some(14),
            "multi-TLS round-trip result mismatch",
        )?;

        let int_decl = parse_module(
            "layout little ptr=8/8 int=8 f128=16\n\
             global internal tls @d: i32\n\
             func external @main() -> i32 {\n\
             bb0:\n\
               %z = const i32 0\n\
               ret %z\n\
             }\n",
        )?;
        verify_module(&int_decl)?;
        ensure(
            matches!(
                lp64_bridge.raise_to_hir(&int_decl),
                Err(Error::Unsupported(_))
            ),
            "declaration-only internal global must be rejected as Unsupported",
        )?;
    }

    // #11: Conflicting function and global names are rejected by MIR verification (and raising).
    {
        let colliding = parse_module(
            "layout little ptr=8/8 int=8 f128=16\n\
             global external @a: i32 = i32 42\n\
             func external @a() -> i32 {\n\
             bb0:\n\
               %p = global_addr @a\n\
               %v = load i32, %p\n\
               ret %v\n\
             }\n",
        )?;
        ensure(
            matches!(verify_module(&colliding), Err(Error::Verify(_))),
            "colliding global and function names must fail verification",
        )?;
        ensure(
            matches!(lp64_bridge.raise_to_hir(&colliding), Err(Error::Verify(_))),
            "colliding global and function name must return Error::Verify",
        )?;
    }

    // #14: Commuted subscripts in static address initializers.
    run_c_all_opts(
        "int a[2] = {1, 2}; int *p = &1[a]; int main(void) { return *p; }",
        stratum_c_lexer::Dialect::C11,
        2,
    )?;

    // #15: Arrow expressions in static member address initializers (offset 0 and non-zero offset).
    run_c_all_opts(
        "struct S { int a; int x; }; \
         struct S s = {10, 42}; \
         int *p = &(&s)->a; \
         int *q = &(&s)->x; \
         int main(void) { return *p + *q; }",
        stratum_c_lexer::Dialect::C11,
        52,
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all batch 6 C/HIR/MIR bridge review reproducers across optimization levels"
)]
fn review_batch6_c_and_mir_bridge_reproducers() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_mir::{OptLevel, optimize};
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let no_layout_bridge = HirMirBridge::new();

    let c_to_hir_dm =
        |src: &str, dialect: stratum_c_lexer::Dialect, dm: CDataModel| -> TestResult<HirContext> {
            let mut interner = Interner::new();
            let lexed = lex(src, stratum_diagnostics::FileId::from_raw(0), &mut interner)?;
            let fin =
                stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
            ensure(
                fin.diagnostics.is_empty(),
                format!("finalize failed: {:?}", fin.diagnostics),
            )?;
            let parsed = stratum_c_parser::parse_with_dialect(&fin.tokens, interner, dialect)?;
            ensure(
                parsed.diagnostics.is_empty(),
                format!("parse failed: {:?}", parsed.diagnostics),
            )?;
            let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
            ensure(
                !lowered.has_errors(),
                format!("bridge failed: {:?}", lowered.diagnostics),
            )?;
            Ok(lowered.hir)
        };

    // 1. Unresolved explicit array bounds without layout must fail rather than allocating [1] or [0].
    {
        let arr_src = "int a[sizeof(int)]; int main(void) { a[2] = 1; return a[2]; }";
        let arr_hir = c_to_hir_dm(arr_src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        ensure(
            no_layout_bridge.lower_from_hir(&arr_hir).is_err(),
            "int a[sizeof(int)] without --layout must be rejected",
        )?;
        let m = lp64_bridge.lower_from_hir(&arr_hir)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(1),
            "int a[sizeof(int)] with LP64 layout must allocate 4 elements",
        )?;

        let struct_src = "struct S { int x; int arr[sizeof(int)]; }; struct S g; int main(void) { g.arr[2] = 7; return g.arr[2]; }";
        let struct_hir = c_to_hir_dm(
            struct_src,
            stratum_c_lexer::Dialect::C11,
            CDataModel::lp64(),
        )?;
        ensure(
            no_layout_bridge.lower_from_hir(&struct_hir).is_err(),
            "explicitly sized final struct member without --layout must not become flexible array",
        )?;
        let ms = lp64_bridge.lower_from_hir(&struct_hir)?;
        ensure(
            interpret(&ms, "main", &[])?.value.as_signed_int() == Some(7),
            "struct with int arr[sizeof(int)] under LP64 must allocate 4 elements",
        )?;
    }

    // 5. Float literal precision in integer constant expressions matches runtime evaluation.
    {
        let src = "\
            enum { E = (int)0x1.ffffff8p0f, D = (int)1.99999995f };
            int arr[(int)0x1.ffffff8p0f];
            int main(void) {
                int rt = (int)0x1.ffffff8p0f;
                return (E == rt) * 100 + (D == 2) * 10 + (int)(sizeof(arr) / sizeof(int));
            }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(112),
            "f32 precision in ICE must match runtime (E=2, D=2, sizeof/int=2)",
        )?;
    }

    // 6. Plain-char signedness applies to narrow character constants (both signed & unsigned char).
    {
        let src = "\
            enum { CE = '\\xff' };
            int g = '\\xff';
            char a[] = \"\\xff\";
            int main(void) {
                return (a[0] == '\\xff') * 1000 + (CE == g) * 100 + (CE < 0 ? 1 : 2);
            }
        ";
        let h_signed = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        let m_signed = lp64_bridge.lower_from_hir(&h_signed)?;
        ensure(
            interpret(&m_signed, "main", &[])?.value.as_signed_int() == Some(1101),
            "signed plain char: a[0] == '\\xff', CE == g == -1",
        )?;

        let mut unsigned_dm = CDataModel::lp64();
        unsigned_dm.plain_char_signed = false;
        let h_unsigned = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, unsigned_dm)?;
        let m_unsigned = lp64_bridge.lower_from_hir(&h_unsigned)?;
        ensure(
            interpret(&m_unsigned, "main", &[])?.value.as_signed_int() == Some(1102),
            "unsigned plain char: a[0] == '\\xff', CE == g == 255",
        )?;
    }

    // 7. String literal encoding prefixes preserve element width and code units.
    {
        let src = "\
            unsigned int u32_arr[] = U\"\\x100\";
            unsigned short u16_arr[] = u\"\\x100\";
            int main(void) {
                int s_u32 = (int)sizeof(U\"xy\");
                int c_u32 = (int)U\"\\x100\"[0];
                int s_u16 = (int)sizeof(u\"xy\");
                int c_u16 = (int)u\"\\x100\"[0];
                int s_wide = (int)sizeof(L\"xy\");
                int s_concat = (int)sizeof(U\"x\" \"y\");
                int g_match = _Generic(U\"xy\", unsigned int *: 1, char *: 2, default: 3);
                return (s_u32 == 12) + (c_u32 == 256) * 2 + (s_u16 == 6) * 4
                     + (c_u16 == 256) * 8 + (s_wide == 12) * 16 + (s_concat == 12) * 32
                     + (g_match == 1) * 64 + (u32_arr[0] == 256 && u16_arr[0] == 256) * 128;
            }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = lp64_bridge.lower_from_hir(&h)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(255),
                format!("encoded string literal checks failed at {lvl:?}"),
            )?;
        }
    }

    // 8. Variably modified bounds on local pointer declarations are evaluated, while static /
    //    thread-local variably modified objects are rejected per C11 §6.7.6.2p2.
    {
        let src = "\
            int main(void) {
                int n = 2;
                int (*p)[n++];
                int (*q)[n++];
                (void)p;
                (void)q;
                return n;
            }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(4),
            "local VLA pointer bounds must evaluate side effects",
        )?;

        // Per C11 §6.7.6.2p2 & §6.7.6p3, block-scope no-linkage `static` and `_Thread_local`
        // pointers to VLAs are valid (only VLA objects or identifiers with linkage are forbidden).
        let valid_vm_static = "\
            int main(void) {
                int n = 2;
                static int (*p)[n++];
                static _Thread_local int (*q)[n++];
                (void)p;
                (void)q;
                return n;
            }
        ";
        let h_ok = c_to_hir_dm(
            valid_vm_static,
            stratum_c_lexer::Dialect::C11,
            CDataModel::lp64(),
        )?;
        let m_ok = lp64_bridge.lower_from_hir(&h_ok)?;
        ensure(
            interpret(&m_ok, "main", &[])?.value.as_signed_int() == Some(4),
            "block-scope static/_Thread_local pointers to VLAs must evaluate side effects",
        )?;

        for invalid_vm in [
            "int main(void) { int n = 2; static int a[n]; (void)a; return n; }",
            "int main(void) { int n = 2; static _Thread_local int a[n]; (void)a; return n; }",
            "int main(void) { int n = 2; extern int (*p)[n]; (void)p; return n; }",
            "int n = 2; static int (*p)[n];",
        ] {
            let h_bad = c_to_hir_dm(
                invalid_vm,
                stratum_c_lexer::Dialect::C11,
                CDataModel::lp64(),
            )?;
            ensure(
                lp64_bridge.lower_from_hir(&h_bad).is_err(),
                format!("invalid VM declaration must be rejected: {invalid_vm}"),
            )?;
        }
    }

    // 9. Variable array bounds in cast type names are evaluated.
    {
        let src = "\
            int main(void) {
                int n = 2;
                (void)(int (*)[n++])0;
                return n;
            }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(3),
            "cast target VLA bound must evaluate side effects",
        )?;
    }

    // 10. Guaranteed tail calls (`return_call`) survive MIR -> HIR -> MIR round trip without
    //     exceeding the default call-depth limit (256) on a 300-step countdown.
    {
        let tail_mir = "\
            layout little ptr=8/8 int=8 f128=16
            global external @out_val: i32 = i32 0
            func external @countdown(%n: i32) -> i32 {
            bb0(%n: i32):
              %z = const i32 0
              %done = cmp.sle i32 %n, %z
              br %done, bb_ret, bb_rec
            bb_ret:
              ret %n
            bb_rec:
              %one = const i32 1
              %next = sub i32 %n, %one
              return_call @countdown(%next)
            }
            func external @countdown_void(%n: i32) -> void {
            bb0(%n: i32):
              %z = const i32 0
              %done = cmp.sle i32 %n, %z
              br %done, bb_ret, bb_rec
            bb_ret:
              %g = global_addr @out_val
              %ok = const i32 77
              store i32 %ok, %g
              ret
            bb_rec:
              %one = const i32 1
              %next = sub i32 %n, %one
              return_call @countdown_void(%next)
            }
            func external @run_void(%n: i32) -> i32 {
            bb0(%n: i32):
              call @countdown_void(%n)
              %g = global_addr @out_val
              %v = load i32, %g
              ret %v
            }
        ";
        let orig = parse_module(tail_mir)?;
        verify_module(&orig)?;
        ensure(
            interpret(&orig, "countdown", &[InterpValue::i32(300)])?
                .value
                .as_signed_int()
                == Some(0),
            "original tail-recursive countdown(300) must succeed",
        )?;
        let raised = lp64_bridge.raise_to_hir(&orig)?;
        let relowered = lp64_bridge.lower_from_hir(&raised)?;
        verify_module(&relowered)?;
        let dump_rt = relowered.dump();
        ensure(
            dump_rt.contains("return_call @countdown")
                && dump_rt.contains("return_call @countdown_void"),
            format!("relowered MIR must preserve return_call:\n{dump_rt}"),
        )?;
        ensure(
            interpret(&relowered, "countdown", &[InterpValue::i32(300)])?
                .value
                .as_signed_int()
                == Some(0),
            "round-tripped non-void return_call countdown(300) must not hit call depth 256",
        )?;
        ensure(
            interpret(&relowered, "run_void", &[InterpValue::i32(300)])?
                .value
                .as_signed_int()
                == Some(77),
            "round-tripped void return_call countdown(300) must not hit call depth 256",
        )?;
    }

    // 12, 13, 14. Exact integer-to-f128 static init, decimal128 literal width/Generic, and full
    //             C23 decimal float suffixes (`df`/`dd`/`dl`).
    {
        let src = "\
            _Decimal128 a = 9007199254740993LL;
            _Decimal128 a_cast = (_Decimal128)9007199254740993LL;
            _Decimal128 c = 9007199254740992LL;
            _Decimal32 d32 = 1.5df;
            _Decimal64 d64 = 2.5dd;
            _Decimal128 d128 = 3.5dl;
            int main(void) {
                _Decimal128 b = 9007199254740993LL;
                int eq = (a == b) && (a_cast == b) && (a != c);
                int sz = ((int)sizeof(1.0dl) == (int)sizeof(_Decimal128)) && ((int)sizeof(1.0dl) == 16);
                int gm = _Generic(1.0dl, _Decimal128: 1, double: 2, default: 3);
                int casts = (int)1.0df + (int)2.0dd + (int)3.0dl + (int)d32 + (int)d64 + (int)d128;
                return eq * 1000 + sz * 100 + gm * 10 + (casts == 12);
            }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C23, CDataModel::lp64())?;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = lp64_bridge.lower_from_hir(&h)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(1111),
                format!("C23 _Decimal128 static init/width/suffix checks failed at {lvl:?}"),
            )?;
        }
    }

    // 15. Generic selections in non-integer static initializers (float, pointer, string).
    {
        let src = "\
            int x = 42;
            double d = _Generic(1, int: 1.5, default: 2.5);
            int *p = _Generic(1, int: &x, default: 0);
            int *q = &_Generic(1, int: x, default: x);
            char s[] = _Generic(1, int: \"ok\", default: \"no\");
            int main(void) {
                return (d == 1.5) * 1000 + (*p == 42) * 100 + (*q == 42) * 10 + (s[0] == 'o');
            }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(1111),
            "generic selection in float/pointer/string static initializers must resolve",
        )?;
    }

    // 17. Tentative `_Generic` selection is not dumped as `selected 0` in HIR while MIR resolves
    //     the true matching association.
    {
        let src = "\
            struct S { int x; };
            int f(struct S s) { return _Generic(s.x, double: 1, int: 2); }
            int g(struct S s) { return _Generic(s.x, int: 1, default: 2); }
            int main(void) { struct S s = { 0 }; return f(s) * 10 + g(s); }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        let hdump = h.dump_root();
        ensure(
            !hdump.contains("generic-selection selected"),
            format!("tentative generic selections must not dump as selected:\n{hdump}"),
        )?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(21),
            "MIR must resolve tentative generic selections to associations 1 and 0",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers review batch 7 MIR<->HIR bridge lowering and raising regressions"
)]
fn review_batch7_mir_hir_bridge_regressions() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_mir::{InterpConfig, optimize};

    let c_to_hir_dm =
        |src: &str, dialect: stratum_c_lexer::Dialect, dm: CDataModel| -> TestResult<HirContext> {
            let mut map = SourceMap::new();
            let file = map.add_root("b7.c", src)?;
            let mut interner = Interner::new();
            let lexed = lex(src, file, &mut interner)?;
            let finalized =
                stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
            let parsed =
                stratum_c_parser::parse_with_dialect(&finalized.tokens, interner, dialect)?;
            let res = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
            ensure(
                !res.has_errors(),
                format!("C lowering errors: {:?}", res.diagnostics),
            )?;
            Ok(res.hir)
        };

    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());

    // 1. Critical #5: raise_hir CmpOp::Eq / CmpOp::Ne on narrow unsigned param vs signed local.
    {
        let src = "\
            int is_ff(unsigned char a) {
                signed char b = (signed char)-1;
                return (a == (unsigned char)b) * 10 + (a != (unsigned char)b);
            }
            int main(void) {
                return is_ff(255) * 100 + is_ff(1);
            }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        let mut m = lp64_bridge.lower_from_hir(&h)?;
        let _ = optimize(&mut m, OptLevel::O2)?;
        verify_module(&m)?;
        let raised = lp64_bridge.raise_to_hir(&m)?;
        let relowered = lp64_bridge.lower_from_hir(&raised)?;
        verify_module(&relowered)?;
        ensure(
            interpret(&relowered, "main", &[])?.value.as_signed_int() == Some(1001),
            "raised/relowered narrow unsigned param Eq/Ne must return 1001",
        )?;
    }

    // 2. High #21: anonymous struct/union/enum pointers & scoped tag kind shadowing survive HIR->MIR->HIR->MIR.
    {
        let src = "\
            typedef struct { int x; int y; } Point;
            typedef union { int i; float f; } Val;
            typedef enum { E0 = 3 } Kind;
            int get_x(Point *p, Point **pp, Point (*pa)[2], void (*fp)(Point), Point (*fr)(void)) {
                (void)pp; (void)pa; (void)fp; (void)fr;
                return p->x + p->y;
            }
            int use_val(Val *v, Kind *k) { return v->i + (int)*k; }
            struct Foo { int a; };
            int shadow_tag(void) {
                union Foo { int b; };
                static union Foo *gp = 0;
                union Foo u = { .b = 11 };
                gp = &u;
                return gp->b;
            }
            int main(void) {
                Point pt = { 10, 20 };
                Val v = { .i = 5 };
                Kind k = E0;
                return get_x(&pt, 0, 0, 0, 0) + use_val(&v, &k) + shadow_tag();
            }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        let raised = lp64_bridge.raise_to_hir(&m)?;
        let relowered = lp64_bridge.lower_from_hir(&raised)?;
        verify_module(&relowered)?;
        ensure(
            interpret(&relowered, "main", &[])?.value.as_signed_int() == Some(49),
            "anonymous tag pointers and shadowed tags must round-trip cleanly",
        )?;
    }

    // 3. High #22 & Medium #11 & Low #12 (raise_hir): trailing variadic Array rejected, non-zero
    //    unnamed struct bit-field rejected, out-of-order MirTypeId post-order succeeds.
    {
        let var_arr_mir = "\
            declare external @vf(i32, ...) -> void
            func external @main() -> void {
              slot %s: [i32; 2]
            bb0:
              %p = stack_addr %s
              %a = load [i32; 2], %p
              %n = const i32 1
              call @vf(%n, %a)
              ret
            }
        ";
        let m_va = parse_module(var_arr_mir)?;
        verify_module(&m_va)?;
        ensure(
            lp64_bridge.raise_to_hir(&m_va).is_err(),
            "trailing variadic Array arg must be rejected by raise_hir",
        )?;

        let nz_bf_mir = "\
            global external @g: struct { i32 : 4, \"a\": i32 : 4 } = agg struct { i32 : 4, \"a\": i32 : 4 } { i32 5, i32 3 }
        ";
        let m_bf = parse_module(nz_bf_mir)?;
        verify_module(&m_bf)?;
        ensure(
            lp64_bridge.raise_to_hir(&m_bf).is_err(),
            "non-zero unnamed struct bit-field const must be rejected by raise_hir",
        )?;

        // Out-of-order MirTypeId: Outer struct allocated BEFORE Inner struct.
        let mut m_ooo = MirModule::new();
        let i32_ty = m_ooo.ty_i32()?;
        // Pre-allocate Outer pointing to Inner's future MirTypeId (raw id = next + 1).
        let dummy = m_ooo.intern_type(MirType::Struct {
            name: None,
            fields: vec![stratum_mir::StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            }],
            packed: false,
        })?;
        let inner_id = stratum_mir::MirTypeId::from_raw(dummy.raw() + 2);
        let outer_name = m_ooo.intern("Outer")?;
        let inner_name = m_ooo.intern("Inner")?;
        let outer_id = m_ooo.intern_type(MirType::Struct {
            name: Some(outer_name),
            fields: vec![stratum_mir::StructField {
                name: None,
                ty: inner_id,
                bit_width: None,
            }],
            packed: false,
        })?;
        let actual_inner = m_ooo.intern_type(MirType::Struct {
            name: Some(inner_name),
            fields: vec![stratum_mir::StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            }],
            packed: false,
        })?;
        ensure(
            actual_inner == inner_id,
            "inner type id must follow outer type id",
        )?;
        let g_sym = m_ooo.intern("g")?;
        let _ = m_ooo.add_global(stratum_mir::GlobalVar {
            name: g_sym,
            ty: outer_id,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(stratum_mir::ConstValue::Zero(outer_id)),
            span: default_span(),
        })?;
        verify_module(&m_ooo)?;
        let raised_ooo = lp64_bridge.raise_to_hir(&m_ooo)?;
        let relowered_ooo = lp64_bridge.lower_from_hir(&raised_ooo)?;
        verify_module(&relowered_ooo)?;
    }

    // 4. High #23 & #24: C11 anonymous struct/union members (const & runtime designated init +
    //    member access + const member address) AND local bit-field `{}` overwrite zeroing.
    {
        let src = "\
            struct S { int a; struct { int x; int y; }; };
            union U { struct { int ux; int uy; }; int uw; };
            static struct S gs = { .y = 42, .a = 3 };
            static union U gu = { .uy = 9 };
            int *gp = &gs.y;
            struct Bf { unsigned a : 4; unsigned b : 4; };
            int main(void) {
                struct S ls = { .x = 10, .y = 20 };
                union U lu = { .ux = 4, .uy = 5 };
                struct Bf bf = { .a = 7, .b = 3, .a = {} };
                return gs.a + gs.y + *gp + gu.uy + ls.x + ls.y + lu.ux + lu.uy + (int)bf.a * 100 + (int)bf.b;
            }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C23, CDataModel::lp64())?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        verify_module(&m)?;
        // 3 + 42 + 42 + 9 + 10 + 20 + 4 + 5 + 0 + 3 = 138
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(138),
            "anonymous struct/union init+access and local bitfield {} overwrite failed",
        )?;
    }

    // 5. High #25 & Medium #7 & #9: eval_const_addr rejects _Bool/narrow casts, supports array decay
    //    on Member/Index and &*p, and synthetic globals avoid colliding with user globals/functions.
    {
        let bad_bool_cast = "int g; void *p = (void *)(_Bool)&g;";
        let h_bad1 = c_to_hir_dm(
            bad_bool_cast,
            stratum_c_lexer::Dialect::C11,
            CDataModel::lp64(),
        )?;
        ensure(
            lp64_bridge.lower_from_hir(&h_bad1).is_err(),
            "static init casting address through _Bool must be rejected",
        )?;

        let bad_narrow_cast = "int g; void *p = (void *)(unsigned char)(unsigned long)&g;";
        let h_bad2 = c_to_hir_dm(
            bad_narrow_cast,
            stratum_c_lexer::Dialect::C11,
            CDataModel::lp64(),
        )?;
        ensure(
            lp64_bridge.lower_from_hir(&h_bad2).is_err(),
            "static init casting address through unsigned char must be rejected",
        )?;

        let addr_and_collide = "\
            struct S { int arr[4]; } g = { { 10, 20, 30, 40 } };
            int *p = g.arr;
            int *q = &g.arr[2];
            int m[3][4] = { { 1, 2, 3, 4 }, { 5, 6, 7, 8 }, { 9, 10, 11, 12 } };
            int *r = m[1];
            int *t = &m[1][2];
            int *u = &*(g.arr + 3);
            const char *__str_0 = \"hi\";
            int __static_f_x_0 = 100;
            void __str_1(void) {}
            int f(void) {
                static int x = 5;
                return x + __static_f_x_0 + __str_0[0];
            }
            int main(void) {
                __str_1();
                return *p + *q + *r + *t + *u + f();
            }
        ";
        let h_ok = c_to_hir_dm(
            addr_and_collide,
            stratum_c_lexer::Dialect::C11,
            CDataModel::lp64(),
        )?;
        let m_ok = lp64_bridge.lower_from_hir(&h_ok)?;
        verify_module(&m_ok)?;
        // 10 + 30 + 5 + 7 + 40 + (5 + 100 + 'h'(104)) = 301
        ensure(
            interpret(&m_ok, "main", &[])?.value.as_signed_int() == Some(301),
            "const Member/Index array decay, &*p, and synthetic global collision avoidance failed",
        )?;
    }

    // 6. Medium #10: indirect call via unprototyped fn ptr to external declaration-only unprototyped fn.
    {
        struct ExtAddHandler;
        impl stratum_mir::ExternCallHandler for ExtAddHandler {
            fn call(
                &mut self,
                _module: &MirModule,
                name: &str,
                args: &[InterpValue],
                _mem: &mut stratum_mir::InterpMemory,
            ) -> stratum_mir::Result<InterpValue> {
                if name == "ext_fn" {
                    let sum: i128 = args.iter().filter_map(InterpValue::as_signed_int).sum();
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "test arguments fit in i32"
                    )]
                    return Ok(InterpValue::i32(sum as i32));
                }
                Err(Error::Interp(format!("unexpected extern `{name}`")))
            }
        }
        let src = "\
            extern int ext_fn();
            int main(void) {
                int (*fp)() = ext_fn;
                return fp(20, 22);
            }
        ";
        let h = c_to_hir_dm(src, stratum_c_lexer::Dialect::C11, CDataModel::lp64())?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        verify_module(&m)?;
        let res = stratum_mir::interpret_with_handler(
            &m,
            "main",
            &[],
            InterpConfig {
                layout: DataLayout::lp64(),
                ..InterpConfig::default()
            },
            ExtAddHandler,
        )?;
        ensure(
            res.value.as_signed_int() == Some(42),
            "indirect call to external unprototyped decl must succeed and return 42",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end C->HIR->MIR->interp and MIR->HIR->MIR regression suite for batch-8 findings"
)]
fn review_batch8_c_hir_mir_end_to_end_regressions() -> TestResult {
    use stratum_c_bridge::{CDataModel, lower_with_data_model};

    let c_to_hir_dm =
        |src: &str, dialect: stratum_c_lexer::Dialect, dm: CDataModel| -> TestResult<HirContext> {
            let mut map = SourceMap::new();
            let file = map.add_root("t.c", src)?;
            let mut interner = Interner::new();
            let lexed = lex(src, file, &mut interner)?;
            let finalized =
                stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
            let parsed =
                stratum_c_parser::parse_with_dialect(&finalized.tokens, interner, dialect)?;
            let res = lower_with_data_model(&parsed.ast, dm)?;
            ensure(
                !res.has_errors(),
                format!("C lowering errors: {:?}", res.diagnostics),
            )?;
            Ok(res.hir)
        };
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());

    // R-3: Enum bit-field integer promotions and usual arithmetic conversions end-to-end.
    assert_c_eval_all(
        "
        enum E { A = 1 };
        struct S { enum E e : 3; };
        int main(void) {
            struct S s = { A };
            long long sum = s.e + 10000000000LL;
            int ucmp = (s.e - 2U) > 0;
            int sz = (int)sizeof(s.e + 1LL);
            int g = _Generic(s.e + 1LL, long long: 1, default: 2);
            return (sum == 10000000001LL) * 1000 + ucmp * 100 + sz * 10 + g;
        }
        ",
        "main",
        &[],
        1181,
    )?;

    // R-4, R-13, R-14: Incomplete types, invalid pointer arithmetic, and mismatched struct/int coercions rejected.
    for (label, bad_c) in [
        (
            "sizeof incomplete struct",
            "struct S; int main(void) { return (int)sizeof(struct S); }",
        ),
        (
            "sizeof incomplete extern array",
            "extern int a[]; int main(void) { return (int)sizeof(a); }",
        ),
        (
            "array of incomplete struct",
            "struct S; struct S a[4]; int main(void) { return 0; }",
        ),
        (
            "void pointer arithmetic",
            "int main(void) { int x = 0; void *p = &x; return (p + 1) != 0; }",
        ),
        (
            "void pointer subtraction",
            "int main(void) { int x = 0; void *p = &x; return (int)(p - p); }",
        ),
        (
            "incomplete struct pointer arithmetic",
            "struct S; int f(struct S *p, struct S *q) { return (int)(p - q) + ((p + 1) != 0); }",
        ),
        (
            "struct to int coercion",
            "struct A { int x; int y; }; int main(void) { struct A a = { 1, 2 }; int y = a; return y; }",
        ),
        (
            "struct to bool cast",
            "struct A { int x; int y; }; int main(void) { struct A a = { 1, 2 }; return (_Bool)a; }",
        ),
    ] {
        let h = c_to_hir(bad_c)?;
        ensure(
            lp64_bridge.lower_from_hir(&h).is_err(),
            format!("must reject `{label}`"),
        )?;
    }

    // R-5: `MIR -> HIR -> MIR` round-trip for functions taking pointers to named enum / opaque / pointer-only struct.
    for (label, src) in [
        (
            "enum ptr param",
            "enum Color { RED = 1 }; int read_color(enum Color *p) { return *p; } int main(void) { enum Color c = RED; return read_color(&c); }",
        ),
        (
            "opaque struct ptr param",
            "struct Opaque; int is_null(struct Opaque *p) { return p == 0; } int main(void) { return is_null(0); }",
        ),
        (
            "pointer-only struct param",
            "struct Node { int x; struct Node *next; }; int is_null(struct Node *p) { return p == 0; } int main(void) { return is_null(0); }",
        ),
    ] {
        let h = c_to_hir(src)?;
        let m1 = lp64_bridge.lower_from_hir(&h)?;
        verify_module(&m1)?;
        let raised = lp64_bridge.raise_to_hir(&m1)?;
        let m2 = lp64_bridge.lower_from_hir(&raised)?;
        verify_module(&m2)?;
        let v1 = interpret(&m1, "main", &[])?.value.as_signed_int();
        let v2 = interpret(&m2, "main", &[])?.value.as_signed_int();
        ensure(
            v1 == Some(1) && v2 == Some(1),
            format!("R-5 `{label}` round-trip mismatch: v1={v1:?}, v2={v2:?}"),
        )?;
    }

    // R-10: `volatile` and `const` qualifiers on array types preserved in globals, local inits, and MIR->HIR->MIR.
    {
        let qual_arr_c = "
            const int TABLE[3] = { 7, 11, 13 };
            struct HasVol { volatile int v; int x; };
            int main(void) {
                static const char MSG[] = \"hi\";
                volatile char s[3] = \"ab\";
                volatile int a[4] = { 1 };
                struct HasVol hv = { .x = 5 };
                return TABLE[1] + MSG[0] + s[0] + a[0] + hv.x;
            }
        ";
        let h = c_to_hir(qual_arr_c)?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        verify_module(&m)?;
        let table_gid = m.find_global("TABLE").ok_or("missing TABLE")?;
        ensure(
            m.global(table_gid).is_const,
            "R-10 const global array TABLE must have is_const == true",
        )?;
        let msg_gid = m
            .globals()
            .find_map(|(gid, g)| {
                m.resolve(g.name)
                    .is_ok_and(|n| n.contains("MSG"))
                    .then_some(gid)
            })
            .ok_or("missing static const MSG")?;
        ensure(
            m.global(msg_gid).is_const,
            "R-10 static const local array MSG must have is_const == true",
        )?;
        let main_fid = m.find_func("main").ok_or("missing main")?;
        let volatile_stores = m
            .func(main_fid)
            .insts
            .iter()
            .filter(
                |(_, inst)| matches!(inst.kind, InstKind::Store { flags, .. } if flags.volatile),
            )
            .count();
        // 3 volatile char stores ("ab\0") + 4 volatile element stores for a[0..4] + 1 volatile field store for hv.v
        ensure(
            volatile_stores == 8,
            format!("R-10 expected 8 volatile stores, found {volatile_stores}"),
        )?;
        // Round-trip preserves `is_const` on TABLE.
        let raised = lp64_bridge.raise_to_hir(&m)?;
        let m2 = lp64_bridge.lower_from_hir(&raised)?;
        let table2 = m2.find_global("TABLE").ok_or("missing TABLE after raise")?;
        ensure(
            m2.global(table2).is_const,
            "R-10 TABLE is_const must survive MIR -> HIR -> MIR",
        )?;
    }

    // R-11: `_Decimal128` static constant expressions retain full binary128 precision/exponent range.
    {
        let f128_c = "
            int g_eq = ((_Decimal128)9007199254740993LL == (_Decimal128)9007199254740992LL);
            long long g_i = (long long)(_Decimal128)9007199254740993LL;
            _Bool g_b = 1e-400dl;
            double g_d = 1e-400dl * 1e+400dl;
            int main(void) {
                return (g_eq == 0) * 1000
                    + (g_i == 9007199254740993LL) * 100
                    + (g_b == 1) * 10
                    + (g_d == 1.0);
            }
        ";
        let h = c_to_hir_dm(f128_c, stratum_c_lexer::Dialect::C23, CDataModel::lp64())?;
        let base = lp64_bridge.lower_from_hir(&h)?;
        let base_text = base.dump();
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&base_text)?;
            let mut pm = PassManager::for_level(lvl);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(1111),
                format!("R-11 f128 static const ({lvl:?}): expected 1111, got {got:?}"),
            )?;
        }
    }

    // R-12 + R-25: `constexpr`, braced scalar `constexpr`, `static constexpr`, `constexpr static`,
    // and `_Generic` switch cases referencing `constexpr` variables.
    {
        let ce_c = "
            constexpr int N = 42;
            constexpr int B = { 7 };
            static constexpr int K = 4;
            constexpr static int L = 5;
            int g = N + B;
            int arr[K] = { 1, 2, 3, 4 };
            int main(void) {
                switch (5) {
                    case _Generic(1, int: L):
                        return g + arr[3];
                    default:
                        return 0;
                }
            }
        ";
        let h = c_to_hir_dm(ce_c, stratum_c_lexer::Dialect::C23, CDataModel::lp64())?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        verify_module(&m)?;
        let got = interpret(&m, "main", &[])?.value.as_signed_int();
        ensure(
            got == Some(53),
            format!("R-12/R-25 constexpr expected 53, got {got:?}"),
        )?;
    }

    // R-15: Internal file-scope symbol shadowed by external block-scope symbol of the same name.
    {
        let shadow_c = "
            static int x = 5;
            int read_internal(void) { return x; }
            int read_external(void) {
                int x = 1;
                {
                    extern int x;
                    return x;
                }
            }
        ";
        let h = c_to_hir(shadow_c)?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        verify_module(&m)?;
        let ext_gid = m.find_global("x").ok_or("external @x must keep raw name")?;
        ensure(
            m.global(ext_gid).linkage == Linkage::External,
            "raw @x must be the external-linkage symbol",
        )?;
        ensure(
            interpret(&m, "read_internal", &[])?.value.as_signed_int() == Some(5),
            "internal shadowed x must evaluate to 5",
        )?;
    }

    // R-22, R-23, R-26: End-to-end execution of inline anonymous structs, nested field structs,
    // and frontend `_Generic` edge cases.
    assert_c_eval_all(
        "
        struct { char c; } prev;
        struct Outer1 { struct Inner { int x; } a, b; };
        struct Outer2 { struct { int x; } a, b; };
        struct Outer3 { enum { EN_A = 1 } a, b; };
        struct Outer4 { struct Helper { int x; }; int y; };
        typedef struct { int x; } TagA;
        typedef struct { double y; } TagB;
        enum Col { C0 = 1 };
        int arr_param_gen(int a[4]) { return _Generic(&a, int **: 1, int (*)[4]: 2); }
        int anon_gen(TagA a) { return _Generic(a, TagB: 1, TagA: 2, default: 3); }
        int enum_gen(enum Col e) { return _Generic(+e, int: 1) + _Generic(e, int: 1); }
        int main(void) {
            struct Outer2 o2 = { { 3 }, { 9 } };
            o2.a = o2.b;
            int sz_inline = (int)sizeof(struct { int a; int b; });
            int cl_y = ((struct { int x; int y; }){ 1, 2 }).y;
            int sz_o4 = (int)sizeof(struct Outer4);
            int buf[4] = { 0 };
            TagA ta = { 1 };
            int arr_inf[] = { 1, 2, 3 };
            int g_str = _Generic(&\"hi\", char (*)[3]: 1) + _Generic(&arr_inf, int (*)[3]: 1);
            int (*p3)[3] = &arr_inf;
            int g_inc = _Generic(p3, int (*)[]: 1);
            return sz_inline * 10000
                + cl_y * 1000
                + sz_o4 * 100
                + o2.a.x * 10
                + arr_param_gen(buf)
                + anon_gen(ta)
                + enum_gen(C0)
                + g_str
                + g_inc;
        }
        ",
        "main",
        &[],
        82_498,
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-5..R-9, R-18, and R-21..R-27 end-to-end C/HIR/MIR bridge and raising regressions"
)]
fn review_batch9_bridge_and_raising_regressions() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let neutral_bridge = HirMirBridge::new();
    let avr_bridge = HirMirBridge::with_data_layout(DataLayout::avr16());

    // R-5: Out-of-int-range enumerator gets wide unsigned type consistently across runtime & switch/const eval.
    assert_c_eval_all(
        "
        enum E { C = 0xFFFFFFFFU };
        int main(void) {
            unsigned long long x = C;
            int sw = 0;
            switch (x) {
                case C: sw = 1; break;
                default: sw = 0; break;
            }
            int gt = (C > 0) ? 10 : 0;
            int eq = (C == 4294967295ULL) ? 100 : 0;
            return sw + gt + eq;
        }
        ",
        "main",
        &[],
        111,
    )?;

    // R-6, R-7, R-8, R-9: End-to-end C -> HIR -> MIR -> interp across O0/O1/O2, plus C round-trip for anon members.
    assert_c_eval_all(
        "
        typedef int T;
        int f_generic_tern(int c, short a, short b) {
            return _Generic(c ? a : b, int: 1, short: 2);
        }
        int f_shadow_typedef(T a) {
            typedef double T;
            T d = 1.5;
            return _Generic(a, int: 10, double: 20) + _Generic(d, double: 3, int: 4);
        }
        struct S { int x; };
        int f_shadow_tag(struct S outer) {
            struct S { double y; };
            return _Generic(outer, struct S: 1, default: 2);
        }
        struct OuterReorder {
            int a[sizeof(struct A { int x; })];
            struct B { struct A inner; } b;
        };
        _Atomic(struct RetS { int a; }) f_ret_order(struct ParamT { struct RetS s; } *unused) {
            struct ParamT pt = { { 6 } };
            (void)unused;
            return pt.s;
        }
        struct HasAnon {
            union { int x; float y; };
            int z;
        };
        int main(void) {
            struct S s = { 1 };
            struct OuterReorder or_v = { { 0 }, { { 5 } } };
            struct RetS rs = f_ret_order(0);
            struct HasAnon ha = { .x = 7, .z = 8 };
            return f_generic_tern(1, 2, 3) * 1000
                + f_shadow_typedef(1) * 100
                + f_shadow_tag(s) * 10
                + or_v.b.inner.x
                + rs.a
                + ha.x
                + ha.z;
        }
        ",
        "main",
        &[],
        2346,
    )?;

    // R-18: C11 union with unnamed zero-width bit-field lowers, verifies, and executes.
    assert_c_eval_all(
        "
        union U { int : 0; int x; };
        int main(void) { union U u = { 7 }; return u.x; }
        ",
        "main",
        &[],
        7,
    )?;

    // R-21: Non-empty initializers for flexible array members are cleanly rejected (no verify failure or OOB store).
    for fam_src in [
        "struct S { int n; int arr[]; }; struct S g = { 5, { 1, 2 } };",
        "struct S2 { int n; char s[]; }; struct S2 g = { 5, \"abc\" };",
        "struct S { int n; int arr[]; }; int f(void) { struct S x = { 5, { 1, 2 } }; return x.n; }",
        "struct S2 { int n; char s[]; }; int f(void) { struct S2 x = { 5, \"abc\" }; return x.n; }",
    ] {
        let h = c_to_hir(fam_src)?;
        ensure(
            lp64_bridge.lower_from_hir(&h).is_err(),
            format!("R-21 FAM non-empty initializer must be rejected: {fam_src}"),
        )?;
    }

    // R-22: Wide/UTF-16/UTF-32 string literals have `align: None`, round-trip through target-neutral
    // `HirMirBridge::new()`, and lower/raise cleanly on `avr16`.
    {
        let wide_src = "
            const int *g_w = L\"hi\";
            const unsigned short *g_u16 = u\"ab\";
            const unsigned int *g_u32 = U\"cd\";
            int main(void) {
                return (int)L\"hi\"[0] + (int)u\"ab\"[1] + (int)U\"cd\"[0];
            }
        ";
        let h = c_to_hir(wide_src)?;
        let m_neutral = neutral_bridge.lower_from_hir(&h)?;
        verify_module(&m_neutral)?;
        for (_, gv) in m_neutral.globals() {
            if m_neutral.resolve(gv.name)?.starts_with("__str_") {
                ensure(
                    gv.align.is_none(),
                    "R-22 interned string global must have align: None",
                )?;
            }
        }
        let raised_neutral = neutral_bridge.raise_to_hir(&m_neutral)?;
        let resolved_neutral = stratum_hir::resolve(&raised_neutral)?;
        ensure(
            !resolved_neutral.has_errors(),
            format!(
                "R-22 target-neutral raised wide strings failed resolve: {:?}",
                resolved_neutral.diagnostics()
            ),
        )?;

        let avr_resolve_layout = stratum_hir::ResolveLayout {
            pointer_bytes: 2,
            pointer_align: 1,
            max_int_align: 1,
            f128_align: 1,
            int_width: stratum_hir::IntWidth::W16,
        };
        let m_avr = avr_bridge.lower_from_hir(&h)?;
        verify_module(&m_avr)?;
        let raised_avr = avr_bridge.raise_to_hir(&m_avr)?;
        let resolved_avr = stratum_hir::resolve_with_layout(&raised_avr, Some(avr_resolve_layout))?;
        ensure(
            !resolved_avr.has_errors(),
            format!(
                "R-22 avr16 raised wide strings failed resolve: {:?}",
                resolved_avr.diagnostics()
            ),
        )?;
    }

    // R-23: Whole-aggregate load/store/init of a struct containing a volatile field preserves `volatile`
    // and is not eliminated by DSE / O2.
    {
        let vol_src = "
            struct VolS { volatile int reg; int other; };
            void copy_twice(struct VolS *dst, struct VolS *src) {
                *dst = *src;
                *dst = *src;
            }
            struct VolS init_from(struct VolS x) {
                struct VolS y = x;
                return y;
            }
        ";
        let mut m = c_to_mir(vol_src)?;
        let fid = m.find_func("copy_twice").ok_or("copy_twice")?;
        let count_volatile_mem = |module: &MirModule, f: stratum_mir::FuncId| -> (usize, usize) {
            let mut loads = 0;
            let mut stores = 0;
            for (_, inst) in &module.func(f).insts {
                match &inst.kind {
                    InstKind::Load { flags, .. } if flags.volatile => loads += 1,
                    InstKind::Store { flags, .. } if flags.volatile => stores += 1,
                    _ => {}
                }
            }
            (loads, stores)
        };
        let (loads_before, stores_before) = count_volatile_mem(&m, fid);
        ensure(
            loads_before >= 2 && stores_before >= 2,
            format!(
                "R-23 expected >=2 volatile loads and stores before O2, got ({loads_before}, {stores_before})"
            ),
        )?;
        let mut pm = PassManager::for_level(OptLevel::O2);
        pm.set_verify_each(true);
        let _ = pm.run(&mut m)?;
        let (loads_after, stores_after) = count_volatile_mem(&m, fid);
        ensure(
            loads_after >= 2 && stores_after >= 2,
            format!(
                "R-23 O2 must preserve volatile aggregate copies, got ({loads_after}, {stores_after})"
            ),
        )?;
    }

    // R-24: Local string-literal array initialization of large zero-padded buffers stays O(1) in MIR size.
    {
        let big_buf_src = "
            int main(void) {
                char buf[65536] = \"abc\";
                return buf[0] + buf[2] + buf[3] + buf[65535];
            }
        ";
        let m = c_to_mir(big_buf_src)?;
        let fid = m.find_func("main").ok_or("main")?;
        let inst_count = m.func(fid).insts.len();
        ensure(
            inst_count < 200,
            format!(
                "R-24 large local string buffer emitted {inst_count} MIR insts (expected < 200)"
            ),
        )?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(i128::from(b'a' + b'c')),
            "R-24 large local string buffer evaluated incorrectly",
        )?;
    }

    // R-25: `ConstValue::Zero` on `[i32; 0]`, `[[i32; 0]; 2]`, and `struct { a: [i32; 0], b: i32 }`
    // raises cleanly to HIR and C, resolves with zero errors, and re-lowers to valid MIR.
    {
        let zarr_mir = "\
            layout little ptr=8/8 int=8 f128=16
            global external @g0: [i32; 0] = zero [i32; 0]
            global external @g1: [[i32; 0]; 2] = zero [[i32; 0]; 2]
            global external @g2: struct \"ZHead\" { \"a\": [i32; 0], \"b\": i32 } = zero struct \"ZHead\" { \"a\": [i32; 0], \"b\": i32 }
            func external @main() -> i32 {
            bb0:
              %z0 = const zero [i32; 0]
              %z2 = const zero struct \"ZHead\" { \"a\": [i32; 0], \"b\": i32 }
              %b = extract_value %z2, 1
              ret %b
            }
        ";
        let m = parse_module(zarr_mir)?;
        verify_module(&m)?;
        let lp64_resolve_layout = stratum_hir::ResolveLayout {
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 16,
            int_width: stratum_hir::IntWidth::W32,
        };
        let raised = lp64_bridge.raise_to_hir(&m)?;
        let resolved = stratum_hir::resolve_with_layout(&raised, Some(lp64_resolve_layout))?;
        ensure(
            !resolved.has_errors(),
            format!(
                "R-25 raised zero-array HIR failed resolve: {:?}",
                resolved.diagnostics()
            ),
        )?;
        let re_mir = lp64_bridge.lower_from_hir(&raised)?;
        verify_module(&re_mir)?;
        ensure(
            interpret(&re_mir, "main", &[])?.value.as_signed_int() == Some(0),
            "R-25 re-lowered zero-array MIR must return 0",
        )?;
    }

    // R-26: Pointer to multi-dimensional VLA lowers to MIR and raises cleanly to valid HIR (falling
    // back to `void *` instead of invalid `int (*)[4][]`).
    {
        let vla_ptr_src = "int f(int n, int (*p)[4][n]) { return p != 0; }";
        let m = c_to_mir(vla_ptr_src)?;
        let raised = lp64_bridge.raise_to_hir(&m)?;
        let resolved = stratum_hir::resolve(&raised)?;
        ensure(
            !resolved.has_errors(),
            format!(
                "R-26 raised pointer-to-2D-VLA HIR failed resolve: {:?}",
                resolved.diagnostics()
            ),
        )?;
        let re_mir = lp64_bridge.lower_from_hir(&raised)?;
        verify_module(&re_mir)?;
    }

    // R-27: (a) ±inf raises to valid C source (`1.0 / 0.0` etc.) and round-trips;
    // (b) `BinOp::FRem` is cleanly rejected by `raise_to_hir`;
    // (c) 64-bit switch keys > i64::MAX and i64::MIN constants raise to valid C source and round-trip.
    {
        // (a) ±inf round-trip through HIR -> C -> parse -> HIR -> MIR -> interp
        let mut m_inf = MirModule::with_data_layout(DataLayout::lp64());
        let f32_t = m_inf.ty_float(stratum_mir::FloatKind::F32)?;
        let f64_t = m_inf.ty_float(stratum_mir::FloatKind::F64)?;
        let i32_t = m_inf.ty_i32()?;
        let sig = m_inf.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_t,
            variadic: false,
        })?;
        let fname = m_inf.intern("main")?;
        let fid = m_inf.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m_inf, fid)?;
            let pf = b.emit_val(
                InstKind::Const(stratum_mir::ConstValue::Float32(f32::INFINITY.to_bits())),
                f32_t,
            )?;
            let nf = b.emit_val(
                InstKind::Const(stratum_mir::ConstValue::Float32(
                    f32::NEG_INFINITY.to_bits(),
                )),
                f32_t,
            )?;
            let pd = b.emit_val(
                InstKind::Const(stratum_mir::ConstValue::Float64(f64::INFINITY.to_bits())),
                f64_t,
            )?;
            let nd = b.emit_val(
                InstKind::Const(stratum_mir::ConstValue::Float64(
                    f64::NEG_INFINITY.to_bits(),
                )),
                f64_t,
            )?;
            let c1 = b.cmp(CmpOp::FOGt, pf, nf)?;
            let c2 = b.cmp(CmpOp::FOGt, pd, nd)?;
            let both = b.binary(BinOp::And, c1, c2)?;
            let res = b.cast(stratum_mir::CastOp::ZExt, both, i32_t)?;
            b.ret(Some(res))?;
        }
        verify_module(&m_inf)?;
        let h_inf = lp64_bridge.raise_to_hir(&m_inf)?;
        let c_inf = stratum_c_bridge::raise(&h_inf)?;
        ensure(
            !c_inf.contains("inff") && !c_inf.contains(" inf"),
            format!("R-27 raised C must not emit undeclared inf/inff identifiers:\n{c_inf}"),
        )?;
        let m_inf2 = c_to_mir(&c_inf)?;
        ensure(
            interpret(&m_inf2, "main", &[])?.value.as_signed_int() == Some(1),
            "R-27 ±inf C round-trip must evaluate to 1",
        )?;

        // (b) `frem` must return Error::Unsupported from `raise_to_hir`
        let frem_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @f(%a: f64, %b: f64) -> f64 {
            bb0(%a: f64, %b: f64):
              %r = frem f64 %a, %b
              ret %r
            }
        ";
        let m_frem = parse_module(frem_mir)?;
        verify_module(&m_frem)?;
        ensure(
            matches!(
                lp64_bridge.raise_to_hir(&m_frem),
                Err(Error::Unsupported(_))
            ),
            "R-27 frem must be rejected by raise_to_hir with Error::Unsupported",
        )?;

        // (c) 64-bit switch keys > i64::MAX (`case -1LL:`) and `i64::MIN` constant raise to valid C
        let sw_c = "
            int test_sw(long long x) {
                long long lo = (-9223372036854775807LL - 1);
                switch (x) {
                    case -1LL: return 11;
                    case (-9223372036854775807LL - 1): return (lo < 0) ? 22 : 0;
                    default: return 33;
                }
            }
            int main(void) {
                return test_sw(-1LL) + test_sw(-9223372036854775807LL - 1);
            }
        ";
        let m_sw = c_to_mir(sw_c)?;
        let h_sw = lp64_bridge.raise_to_hir(&m_sw)?;
        let c_sw = stratum_c_bridge::raise(&h_sw)?;
        ensure(
            !c_sw.contains("-9223372036854775808"),
            format!("R-27 raised C must not emit overflowing -9223372036854775808:\n{c_sw}"),
        )?;
        let m_sw2 = c_to_mir(&c_sw)?;
        ensure(
            interpret(&m_sw2, "main", &[])?.value.as_signed_int() == Some(33),
            "R-27 64-bit switch key and i64::MIN C round-trip must return 33",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end C->HIR->MIR regression suite covering 64-bit/unsigned enums, empty/pad union init, scoped condition hoisting, typedef-void _Generic, enum bit-field promotion, external array inference, and incomplete enums"
)]
fn review_batch10_c_and_mir_bridge_regressions() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());

    // R-1: 64-bit and unsigned enums across switch, comparisons, compound ops, shifts, bit-fields,
    // and static constant initializers.
    {
        let src = "\
            enum Big { A = 0x100000000LL, B = 0x200000000LL };
            enum U { U_HI = 0x80000000U, U_LO = 1 };
            struct BF { enum Big b : 40; enum U u : 32; };

            long long g1 = (enum Big)A + 1;
            int g2 = ((enum U)U_HI > 0);
            int g3 = ((enum Big)A == (enum Big)B);
            unsigned int g4 = ((enum U)U_HI >> 1);

            int sw_big(enum Big x) {
                switch (x) {
                    case A: return 11;
                    case B: return 22;
                    default: return 33;
                }
            }

            int main(void) {
                enum Big a = A;
                enum Big b = B;
                enum U hi = U_HI;
                enum U lo = U_LO;
                enum U div_v = U_HI;
                div_v /= 2;
                enum U shr_v = U_HI;
                shr_v >>= 1;
                struct BF s = { A, U_HI };
                int score = 0;
                if (sw_big(A) == 11) score += 1;
                if (sw_big(B) == 22) score += 2;
                if (sw_big((enum Big)0) == 33) score += 4;
                if ((a == b) == 0 && (a < b) == 1) score += 8;
                if ((hi > lo) == 1 && (hi > 0) == 1) score += 16;
                if (div_v == 0x40000000U && shr_v == 0x40000000U) score += 32;
                if (g1 == 0x100000001LL && g2 == 1 && g3 == 0 && g4 == 0x40000000U) score += 64;
                if (s.b == A && (s.b + 1) == 0x100000001LL && s.u > 0) score += 128;
                return score;
            }
        ";
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = c_to_mir(src)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(255),
                format!("R-1 enum promotions failed at {lvl:?}"),
            )?;
        }
    }

    // R-8: Empty union and unnamed-bitfield-only union inside aggregates must behave consistently
    // between static and local initialization without dropping sibling initializers.
    {
        let src = "\
            union Empty {};
            union Pad { int : 4; };
            struct SE { union Empty e; int x; };
            struct SP { union Pad p; int x; };

            struct SE g_se = { 7 };
            struct SE g_se2 = { 1, 7 };
            struct SE g_se_d = { .e = {}, 7 };
            struct SP g_sp = { 9 };
            struct SP g_sp_d = { .p = {}, 9 };

            int main(void) {
                struct SE l_se = { 7 };
                struct SE l_se2 = { 1, 7 };
                struct SE l_se_d = { .e = {}, 7 };
                struct SP l_sp = { 9 };
                struct SP l_sp_d = { .p = {}, 9 };
                int ok = (g_se.x == 7 && l_se.x == 7)
                    && (g_se2.x == l_se2.x)
                    && (g_se_d.x == 7 && l_se_d.x == 7)
                    && (g_sp.x == 9 && l_sp.x == 9)
                    && (g_sp_d.x == 9 && l_sp_d.x == 9);
                return ok ? 42 : 0;
            }
        ";
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = c_to_mir(src)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(42),
                format!("R-8 empty/pad union aggregate init failed at {lvl:?}"),
            )?;
        }
    }

    // R-10: Inline aggregate definitions in `for` cond/step and `if`/`while`/`do-while`/`switch`
    // conditions must stay within the statement's own scope.
    {
        let src = "\
            int main(void) {
                struct S { char c; } outer = { 1 };
                int acc = 0;
                for (struct S { int x; } i = { 0 }; sizeof(struct T { struct S a; }) == 4 && i.x < 3; i.x++) {
                    acc += (int)sizeof(struct T);
                }
                if (sizeof(struct S { int a; int b; }) == 8) {
                    acc += (int)sizeof(outer);
                }
                while (sizeof(struct S { int a; int b; int c; }) == 12) {
                    acc += 100;
                    break;
                }
                do {
                    acc += 10;
                } while (sizeof(struct S { short a; }) == 2 && 0);
                switch (sizeof(struct S { long long a; })) {
                    case 8: acc += 1000; break;
                    default: break;
                }
                return acc;
            }
        ";
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = c_to_mir(src)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(1123),
                format!("R-10 statement-scoped inline aggregates failed at {lvl:?}"),
            )?;
        }
    }

    // R-11: Frontend `_Generic` normalizes a single unqualified typedef-ed `void` parameter `(V)`
    // to empty prototype `()`, while not collapsing qualified `const void`.
    {
        let src = "\
            typedef void V;
            int g(V) { return 5; }
            int main(void) {
                int a = _Generic(&g, int (*)(void): 10);
                int b = _Generic(&g, int (*)(void): 20, default: 99);
                int c = _Generic(&g, int (*)(V): 30, default: 99);
                return a + b + c;
            }
        ";
        let m = c_to_mir(src)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(60),
            "R-11 typedef void parameter _Generic matching must return 60",
        )?;
    }

    // R-12: `external_symbols` is updated and re-checked after unsized global array length inference.
    {
        let conflict1 = "\
            int a[] = { 1, 2, 3 };
            void f(void) { int a = 0; (void)a; { extern int a[5]; (void)a; } }
            void g(void) { extern int a[3]; (void)a; }
        ";
        let h1 = c_to_hir(conflict1)?;
        ensure(
            lp64_bridge.lower_from_hir(&h1).is_err(),
            "R-12 conflicting block extern int a[5] after int a[] = {1,2,3} must fail",
        )?;

        let conflict2 = "\
            extern int a[];
            void f(void) { extern int a[5]; (void)a; }
            int a[] = { 1, 2, 3 };
        ";
        let h2 = c_to_hir(conflict2)?;
        ensure(
            lp64_bridge.lower_from_hir(&h2).is_err(),
            "R-12 int a[] = {1,2,3} after block extern int a[5] must fail",
        )?;

        let valid = "\
            int a[] = { 1, 2, 3 };
            void g(void) { extern int a[3]; (void)a; }
            int main(void) { return a[0] + a[1] + a[2]; }
        ";
        let m_ok = c_to_mir(valid)?;
        ensure(
            interpret(&m_ok, "main", &[])?.value.as_signed_int() == Some(6),
            "R-12 matching block extern int a[3] after int a[] = {1,2,3} must succeed",
        )?;
    }

    // R-13: `promote_rank_shape` honors bit-field width for `enum` bit-fields so `_Generic`
    // matches `int` / `unsigned int` consistently with `node_types`.
    {
        let src = "\
            enum Big { A = 0xFFFFFFFFU };
            struct S { enum Big b : 3; enum Big c : 32; };
            int main(void) {
                struct S s = { 1, 2 };
                int x = _Generic(+s.b, int: 10, unsigned int: 20);
                int y = _Generic(+s.c, int: 1, unsigned int: 2);
                return x + y;
            }
        ";
        let m = c_to_mir(src)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(12),
            "R-13 enum bit-field _Generic promotion must return 12",
        )?;
    }

    // R-15: Incomplete `enum` types must not fold to provisional `int` size.
    {
        for bad_enum in [
            "enum E { BIG = 1LL << 40, SZ = sizeof(enum E) };",
            "int a[sizeof(enum E)]; enum E { BIG = 1LL << 40 };",
        ] {
            let h = c_to_hir(bad_enum)?;
            ensure(
                lp64_bridge.lower_from_hir(&h).is_err(),
                format!("R-15 incomplete enum must be rejected: {bad_enum}"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end round-4 regressions covering R-7 through R-26 across C -> HIR -> MIR -> C"
)]
fn round4_bridge_sema_and_c_regressions() -> TestResult {
    use stratum_c_bridge::{CDataModel, lower_with_data_model, raise as raise_hir_to_c};
    use stratum_mir::{InterpConfig, NoopExternHandler, interpret_with_handler};

    let c_to_hir_model = |src: &str, model: CDataModel| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("r4.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&finalized.tokens, interner)?;
        let result = lower_with_data_model(&parsed.ast, model)?;
        ensure(
            !result.has_errors(),
            format!("C lowering errors: {:?}", result.diagnostics),
        )?;
        Ok(result.hir)
    };

    // R-7: Direct calls to pre-C23 unprototyped functions whose promoted call-site args differ
    // from the function's merged signature must verify cleanly and only trap if executed.
    {
        let c11_to_mir = |src: &str| -> TestResult<MirModule> {
            let mut map = SourceMap::new();
            let file = map.add_root("r7.c", src)?;
            let mut interner = Interner::new();
            let lexed = lex(src, file, &mut interner)?;
            let finalized = stratum_c_parser::finalize_with_dialect(
                &lexed.tokens,
                &mut interner,
                stratum_c_lexer::Dialect::C11,
            );
            let parsed = stratum_c_parser::parse_with_dialect(
                &finalized.tokens,
                interner,
                stratum_c_lexer::Dialect::C11,
            )?;
            let lowered = lower_with_data_model(&parsed.ast, CDataModel::lp64())?;
            ensure(
                !lowered.has_errors(),
                format!("C11 lowering errors: {:?}", lowered.diagnostics),
            )?;
            let m =
                HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&lowered.hir)?;
            verify_module(&m)?;
            Ok(m)
        };
        let src1 = "\
            int f();
            int caller(int flag) { if (flag) return f(1, 2); return f(); }
            int f() { return 42; }
        ";
        let m1 = c11_to_mir(src1)?;
        ensure(
            interpret(&m1, "caller", &[InterpValue::i32(0)])?
                .value
                .as_signed_int()
                == Some(42),
            "R-7 unprototyped call with matching args must return 42",
        )?;
        ensure(
            matches!(
                interpret(&m1, "caller", &[InterpValue::i32(1)]),
                Err(Error::Interp(_))
            ),
            "R-7 incompatible unprototyped call must trap at runtime when executed",
        )?;

        let src2 = "\
            int f();
            int caller(int flag) { if (flag) return f(1); return 0; }
            int f(double x) { return (int)x; }
        ";
        let m2 = c11_to_mir(src2)?;
        ensure(
            interpret(&m2, "caller", &[InterpValue::i32(0)])?
                .value
                .as_signed_int()
                == Some(0),
            "R-7 unprototyped call with later prototyped def must return 0 when unexecuted",
        )?;
    }

    // R-8: Non-Block VLA substatements in if/while/do-while/for/switch must save/restore
    // `vla_watermarks` cleanly (no SSA dominance failure and no stack leak in do-while).
    {
        let vla_src = "\
            int test_vla(int n, int flag) {
                if (flag) int a[n]; else int b[n];
                int i = 0;
                while (i++ < 2) int w[n];
                int j = 0;
                do int d[n]; while (++j < 4);
                for (int k = 0; k < 2; k++) int f[n];
                switch (flag) case 1: int s[n];
                return j;
            }
        ";
        let m = c_to_mir(vla_src)?;
        ensure(
            interpret(&m, "test_vla", &[InterpValue::i32(4), InterpValue::i32(1)])?
                .value
                .as_signed_int()
                == Some(4),
            "R-8 non-Block VLA substatements must verify and execute cleanly",
        )?;
    }

    // R-9: `SizeOf`/`AlignOf` wider than target `size_t` must round-trip without silent truncation.
    {
        let avr_mir = "\
            layout little ptr=2/1 int=1 f128=1
            func external @big_sz() -> i64 {
            bb0:
              %s = sizeof [i8; 70000] as i64
              ret %s
            }
        ";
        let m_avr = parse_module(avr_mir)?;
        verify_module(&m_avr)?;
        let avr_bridge = HirMirBridge::with_data_layout(DataLayout::avr16());
        let raised_avr = avr_bridge.raise_to_hir(&m_avr)?;
        let re_avr = avr_bridge.lower_from_hir(&raised_avr)?;
        verify_module(&re_avr)?;
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        ensure(
            interpret_with_handler(&re_avr, "big_sz", &[], avr_cfg, NoopExternHandler)?
                .value
                .as_signed_int()
                == Some(70000),
            "R-9 AVR16 sizeof [i8; 70000] as i64 must round-trip as 70000, not 4464",
        )?;

        let ilp32_mir = "\
            layout little ptr=4/4 int=8 f128=16
            func external @big_sz32() -> i64 {
            bb0:
              %s = sizeof [i8; 5000000000] as i64
              ret %s
            }
        ";
        let m32 = parse_module(ilp32_mir)?;
        verify_module(&m32)?;
        let b32 = HirMirBridge::with_data_layout(DataLayout::ilp32());
        let r32 = b32.lower_from_hir(&b32.raise_to_hir(&m32)?)?;
        verify_module(&r32)?;
        let cfg32 = InterpConfig {
            layout: DataLayout::ilp32(),
            ..InterpConfig::default()
        };
        ensure(
            interpret_with_handler(&r32, "big_sz32", &[], cfg32, NoopExternHandler)?
                .value
                .as_signed_int()
                == Some(5_000_000_000),
            "R-9 ILP32 sizeof [i8; 5000000000] as i64 must round-trip losslessly",
        )?;

        // Target-neutral module without layout cannot guarantee lossless size_t for 70000.
        let neutral_mir = "\
            func external @big_sz() -> i64 {
            bb0:
              %s = sizeof [i8; 70000] as i64
              ret %s
            }
        ";
        let mn = parse_module(neutral_mir)?;
        verify_module(&mn)?;
        ensure(
            matches!(
                HirMirBridge::new().raise_to_hir(&mn),
                Err(Error::Unsupported(_))
            ),
            "R-9 target-neutral oversized sizeof as i64 without layout must return Unsupported",
        )?;
    }

    // R-10: Partial-unit bit-field initialization on uninitialized automatic struct succeeds under
    // `trap_on_uninit_read = true` while reading an unwritten sibling bit-field still traps.
    {
        let strict_cfg = InterpConfig {
            trap_on_uninit_read: true,
            ..InterpConfig::default()
        };
        let valid_bf = "\
            struct S { unsigned a : 3; unsigned b : 5; };
            int both_init(void) { struct S s; s.a = 1; s.b = 2; return (int)(s.a + s.b); }
            int only_a_init(void) { struct S s; s.a = 5; return (int)s.a; }
            int read_uninit_b(void) { struct S s; s.a = 1; return (int)s.b; }
        ";
        assert_c_eval_all(valid_bf, "both_init", &[], 3)?;
        assert_c_eval_all(valid_bf, "only_a_init", &[], 5)?;
        let m_bf = c_to_mir(valid_bf)?;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut mo = parse_module(&m_bf.dump())?;
            let mut pm = PassManager::for_level(lvl);
            pm.set_verify_each(true);
            let _ = pm.run(&mut mo)?;
            ensure(
                interpret_with_handler(&mo, "both_init", &[], strict_cfg, NoopExternHandler)?
                    .value
                    .as_signed_int()
                    == Some(3),
                format!("R-10 both_init must succeed under strict uninit at {lvl:?}"),
            )?;
            ensure(
                interpret_with_handler(&mo, "only_a_init", &[], strict_cfg, NoopExternHandler)?
                    .value
                    .as_signed_int()
                    == Some(5),
                format!("R-10 only_a_init must succeed under strict uninit at {lvl:?}"),
            )?;
            ensure(
                matches!(
                    interpret_with_handler(
                        &mo,
                        "read_uninit_b",
                        &[],
                        strict_cfg,
                        NoopExternHandler
                    ),
                    Err(Error::Interp(_))
                ),
                format!(
                    "R-10 reading unwritten bit-field b must trap under strict uninit at {lvl:?}"
                ),
            )?;
        }
    }

    // R-11: Exact f128 hex guard/sticky rounding, decimal f128 parsing without f64 truncation,
    // and 128-bit Decimal128 casts in HIR sema ICEs.
    {
        let f128_src = "\
            int a[(unsigned long long)18446744073709551615.5dl - 18446744073709551614ULL];
            int main(void) {
                _Decimal128 h = 1.00000000000000000000000000000001dl;
                _Decimal128 d = 1.00000000000000000001dl;
                _Decimal128 big = 1e400dl;
                int c1 = h > 1.0dl;
                int c2 = d > 1.0dl;
                int c3 = (big / big) == 1.0dl;
                return c1 * 100 + c2 * 10 + c3 + (int)(sizeof(a) / sizeof(a[0]));
            }
        ";
        let m = c_to_mir(f128_src)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(112),
            "R-11 f128 hex/decimal rounding, 1e400dl, and ICE cast must evaluate to 112",
        )?;
    }

    // R-12: Pointer subtraction on zero-sized pointees must not divide by zero.
    {
        let zst_src = "\
            struct Empty {};
            int main(void) {
                struct Empty e[2];
                int a[2][0];
                return (int)(&e[1] - &e[0]) + (int)(&a[1] - &a[0]);
            }
        ";
        assert_c_eval_all(zst_src, "main", &[], 0)?;
    }

    // R-13..R-19: C -> HIR sema diagnostics and valid constructs.
    {
        // R-13: Integer-cast null pointer constants accepted; non-ICE casts rejected.
        let r13_ok =
            "int f(int *p) { return (p == (long)0) + (p == (int)0) + (p == (unsigned long)0); }";
        let h13 = c_to_hir(r13_ok)?;
        ensure(
            !stratum_hir::resolve(&h13)?.has_errors(),
            "R-13 integer-cast null pointer constants must be accepted",
        )?;
        let r13_bad = "int f(int *p) { return p == (int)(void *)0; }";
        ensure(
            stratum_hir::resolve(&c_to_hir(r13_bad)?)?.has_errors(),
            "R-13 non-ICE (int)(void*)0 must still be rejected as null pointer constant",
        )?;

        // R-14: Tentative incomplete array vs conflicting block-scope `extern int a[4]`.
        for conflict in [
            "int a[]; void f(void) { extern int a[4]; }",
            "void f(void) { extern int b[4]; } int b[];",
        ] {
            let h = c_to_hir(conflict)?;
            ensure(
                stratum_hir::resolve(&h)?.has_errors(),
                format!("R-14 conflicting tentative array vs block extern must error: {conflict}"),
            )?;
        }

        // R-15: Non-constant file-scope and static/_Thread_local initializers rejected; valid
        // address constants (`&(*p)`, `&p->field`, `&0[arr]`, `&_Generic(...)`) accepted.
        for bad_init in [
            "int x = 1; int y = x + 1;",
            "int f(int n) { static int s = n; return s; }",
            "int f(int n) { static _Thread_local int t = n; return t; }",
        ] {
            let h = c_to_hir(bad_init)?;
            ensure(
                stratum_hir::resolve(&h)?.has_errors(),
                format!("R-15 non-constant static initializer must error: {bad_init}"),
            )?;
        }
        let valid_addr_init = "\
            struct S { int x; int y; };
            struct S gs = { 10, 20 };
            int garr[3] = { 1, 2, 3 };
            int *p1 = &(*(&gs.x));
            int *p2 = &(&gs)->y;
            int *p3 = &0[garr];
            int *p4 = &_Generic(1, int: garr[2]);
            int main(void) { return *p1 + *p2 + *p3 + *p4; }
        ";
        assert_c_eval_all(valid_addr_init, "main", &[], 34)?;

        // R-16: File-scope `extern` with initializer requires complete object type.
        for bad_ext in [
            "struct Inc; extern struct Inc s = { 1 };",
            "extern void v = {};",
            "extern enum IncE e = 0;",
        ] {
            let h = c_to_hir(bad_ext)?;
            ensure(
                stratum_hir::resolve(&h)?.has_errors(),
                format!("R-16 extern definition with incomplete type must error: {bad_ext}"),
            )?;
        }

        // R-17: Self-referential non-integer `constexpr` rejected.
        for bad_ce in [
            "constexpr double d = d;",
            "constexpr int *p = p;",
            "void f(void) { constexpr double x = x; }",
        ] {
            let h = c_to_hir(bad_ce)?;
            ensure(
                stratum_hir::resolve(&h)?.has_errors(),
                format!("R-17 self-referential constexpr must error: {bad_ce}"),
            )?;
        }

        // R-18: `_Atomic` bit-fields rejected.
        {
            let h = c_to_hir("struct S { _Atomic unsigned int bf : 3; };")?;
            ensure(
                stratum_hir::resolve(&h)?.has_errors(),
                "R-18 _Atomic bit-field must be rejected by HIR sema",
            )?;
        }

        // R-19: Invalid storage-class and function specifiers rejected.
        for bad_spec in [
            "register int g = 1;",
            "auto int g = 1;",
            "inline int g = 1;",
            "_Noreturn int g = 1;",
            "_Thread_local void f(void) {}",
            "constexpr void f(void) {}",
            "register void f(void) {}",
            "auto void f(void) {}",
        ] {
            let h = c_to_hir(bad_spec)?;
            ensure(
                stratum_hir::resolve(&h)?.has_errors(),
                format!("R-19 invalid specifier must error: {bad_spec}"),
            )?;
        }
    }

    // R-20: Enumerator shadowing outer variable in `_Generic`.
    {
        let src = "\
            double x = 1.0;
            int main(void) {
                enum { x = 1 };
                return _Generic(x, int: 1) + _Generic(x, int: 10, double: 20);
            }
        ";
        assert_c_eval_all(src, "main", &[], 11)?;
    }

    // R-21: Inline named structs in function parameter lists obey function-prototype scope.
    {
        let src = "\
            struct P { int a; };
            int f(struct P { double b; } p) { return (int)p.b; }
            int g(struct P { int y; } p) { return p.y; }
            int main(void) {
                struct P outer = { 7 };
                return outer.a + (int)sizeof(outer);
            }
        ";
        assert_c_eval_all(src, "main", &[], 11)?;
    }

    // R-22: Hoisting inline named structs ahead of return, var init, and do-while body must not
    // retroactively shadow outer tags.
    {
        let src = "\
            struct S { int a; };
            int t_ret(void) {
                return (int)sizeof(struct S) + (int)sizeof(struct S { double b; double c; });
            }
            int t_var(void) {
                struct S x = { (int)sizeof(struct S { double b; double c; }) };
                return x.a;
            }
            int t_do(void) {
                int r = 0;
                do {
                    struct S x = { 1 };
                    r = (int)sizeof(x);
                } while (sizeof(struct S { double b; double c; }) == 0);
                return r;
            }
            int main(void) { return t_ret() * 1000 + t_var() * 10 + t_do(); }
        ";
        assert_c_eval_all(src, "main", &[], 20164)?;
    }

    // R-23: Labelled statements (`label:`, `case:`, `default:`) keep hoisted inline definitions
    // visible in the enclosing block scope.
    {
        let src = "\
            int t_lbl(void) {
                L1: (void)sizeof(enum { E = 42 });
                return E;
            }
            int t_sw(int x) {
                switch (x) {
                case 1:
                    (void)sizeof(struct S { int a; });
                    struct S s = { 42 };
                    return s.a;
                default:
                    return 0;
                }
            }
            int main(void) { return t_lbl() + t_sw(1); }
        ";
        assert_c_eval_all(src, "main", &[], 84)?;
    }

    // R-24: `for` loops with hoisted inline tags in `cond`/`step` raise to valid re-parsable C.
    {
        let src = "\
            int main(void) {
                int sum = 0;
                for (int i = 0; i < (int)sizeof(struct S { int a; }); i++) { sum += i; }
                return sum;
            }
        ";
        let h = c_to_hir(src)?;
        let raised_c = raise_hir_to_c(&h)?;
        // Re-parse and evaluate the raised C source!
        assert_c_eval_all(&raised_c, "main", &[], 6)?;
    }

    // R-25: Non-LP64 (`avr16`, `ilp32`, `llp64`) and unsigned-`char` MIR -> HIR -> C neutrality,
    // plus `CDataModel::avr16()` -> `HirContext` -> `stratum_hir::resolve(&hir)`.
    {
        let avr_h = c_to_hir_model(
            "int main(void) { return (int)sizeof(int); }",
            CDataModel::avr16(),
        )?;
        let avr_res = stratum_hir::resolve(&avr_h)?;
        ensure(
            !avr_res.has_errors(),
            "R-25 AVR16 layout-free resolve must succeed",
        )?;
        ensure(
            avr_res.int_width() == stratum_hir::IntWidth::W16,
            "R-25 HirContext from CDataModel::avr16() must preserve 16-bit int_width in layout-free resolve",
        )?;

        // AVR16 MIR -> HIR -> C -> HIR -> MIR round-trip with i8, i32, i64, and 32-bit switch.
        let avr_mir = "\
            layout little ptr=2/1 int=1 f128=1
            func external @check(%a: i8, %b: i32, %c: i64) -> i64 {
            bb0(%a: i8, %b: i32, %c: i64):
              switch %b, default bb2, [70000 => bb1]
            bb1:
              %sa = sext %a to i64
              %sb = sext %b to i64
              %t = add i64 %sa, %sb
              %r = add i64 %t, %c
              ret %r
            bb2:
              %z = const i64 0
              ret %z
            }
        ";
        let m_avr = parse_module(avr_mir)?;
        verify_module(&m_avr)?;
        let b_avr = HirMirBridge::with_data_layout(DataLayout::avr16());
        let h_avr = b_avr.raise_to_hir(&m_avr)?;
        let c_avr = raise_hir_to_c(&h_avr)?;
        let mut uchar_avr = CDataModel::avr16();
        uchar_avr.plain_char_signed = false;
        let reparsed_hir = c_to_hir_model(&c_avr, uchar_avr)?;
        let relowered_mir = b_avr.lower_from_hir(&reparsed_hir)?;
        verify_module(&relowered_mir)?;
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        let got = interpret_with_handler(
            &relowered_mir,
            "check",
            &[
                InterpValue::int(IntBits::I8, 0xff), // -1 signed i8
                InterpValue::i32(70_000),
                InterpValue::i64(5_000_000_000),
            ],
            avr_cfg,
            NoopExternHandler,
        )?
        .value
        .as_signed_int();
        ensure(
            got == Some(5_000_069_999),
            format!(
                "R-25 AVR16+unsigned-char MIR->HIR->C->HIR->MIR round-trip failed: got {got:?}"
            ),
        )?;
    }

    // R-26: Prefixed character constants (`u8'x'`, `u'x'`, `U'x'`, `L'x'`) preserve encoding,
    // C types, `sizeof`, `_Generic`, non-sign-extension of `0xff`, and C round-trip.
    {
        let char_src = "\
            int main(void) {
                int v_u8 = (int)u8'\\xff';
                int v_u16 = (int)u'\\xff';
                int v_u32 = (int)U'\\xff';
                int v_wide = (int)L'\\xff';
                int sz = (int)sizeof(u8'A') * 100 + (int)sizeof(u'A') * 10 + (int)sizeof(U'A');
                int gen = _Generic(u8'A', unsigned char: 1, int: 2);
                int w_sz = (int)sizeof(L'A');
                return (v_u8 == 255) * 100000
                    + (v_u16 == 255) * 10000
                    + (v_u32 == 255) * 1000
                    + (v_wide == 255) * 100
                    + gen * 10
                    + w_sz
                    + (sz == 124);
            }
        ";
        // LP64: wchar_t is 4 bytes -> 111_115.
        assert_c_eval_all(char_src, "main", &[], 111_115)?;

        // LLP64: wchar_t is 2 bytes -> 111_113.
        let h_llp64 = c_to_hir_model(char_src, CDataModel::llp64())?;
        let m_llp64 =
            HirMirBridge::with_data_layout(DataLayout::llp64()).lower_from_hir(&h_llp64)?;
        verify_module(&m_llp64)?;
        ensure(
            interpret(&m_llp64, "main", &[])?.value.as_signed_int() == Some(111_113),
            "R-26 LLP64 sizeof(L'A') must be 2",
        )?;

        // C -> HIR -> C round-trip preserves prefixes.
        let raised_c = raise_hir_to_c(&c_to_hir(char_src)?)?;
        assert_c_eval_all(&raised_c, "main", &[], 111_115)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies every round-5 C-bridge, HIR-sema, MIR-lowering, and MIR-raising regression end to end"
)]
fn round5_bridge_sema_and_raising_regressions() -> TestResult {
    use stratum_c_bridge::{CDataModel, lower_with_data_model, raise as raise_hir_to_c};
    use stratum_c_lexer::Dialect;
    use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};
    use stratum_mir::{InterpConfig, NoopExternHandler, interpret_with_handler};

    let c_to_hir_c11 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("test.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C11);
        let parsed = parse_with_dialect(&finalized.tokens, interner, Dialect::C11)?;
        let result = lower_c_to_hir(&parsed.ast)?;
        ensure(
            !result.has_errors(),
            format!("C11 lowering errors: {:?}", result.diagnostics),
        )?;
        Ok(result.hir)
    };

    let c_to_hir_model = |src: &str, model: CDataModel| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("test.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&finalized.tokens, interner)?;
        let result = lower_with_data_model(&parsed.ast, model)?;
        ensure(
            !result.has_errors(),
            format!("C lowering errors: {:?}", result.diagnostics),
        )?;
        Ok(result.hir)
    };

    // R-1: Hoisted inline enum definitions must not prematurely shadow lexically prior identifiers
    // in do-while bodies, for-loop conditions, or earlier subexpressions of the same statement.
    {
        let r1_src = "\
            int A = 42;
            int test_do_read(void) {
                int r = 0;
                do { r = A; } while (sizeof(enum E { A = 1 }) == 0);
                return r;
            }
            int test_do_write(void) {
                int saved = A;
                do { A = 7; } while (sizeof(enum E { A = 1 }) == 0);
                int got = A;
                A = saved;
                return got;
            }
            int test_for_step(void) {
                int count = 0;
                for (int i = 0; i < A; i += (int)(sizeof(enum E { A = 1 }) > 0)) {
                    count += A;
                }
                return count;
            }
            int test_expr_lhs(void) {
                int r = A + (int)sizeof(enum E { A = 1 });
                return r + A;
            }
            int test_nested_struct_enum(void) {
                int r = A + (int)sizeof(struct S { enum E { A = 3 } e; });
                return r + A;
            }
            int main(void) {
                return test_do_read() * 100000
                     + test_do_write() * 10000
                     + test_for_step() * 100
                     + test_expr_lhs()
                     + (test_nested_struct_enum() == 49);
            }
        ";
        // 42*100000 + 7*10000 + 42*100 + 47 + 1 = 4_274_248
        assert_c_eval_all(r1_src, "main", &[], 4_274_248)?;

        // Same-scope redeclaration between local var and hoisted inline enum must still error.
        let same_scope_bad = "int f(void) { int A = 1; return (int)sizeof(enum E { A = 2 }); }";
        ensure(
            stratum_hir::resolve(&c_to_hir(same_scope_bad)?)?.has_errors(),
            "R-1 same-scope var + hoisted inline enum must still error",
        )?;
        let same_scope_rev =
            "int f(void) { int r = (int)sizeof(enum E { A = 2 }); int A = 1; return r + A; }";
        ensure(
            stratum_hir::resolve(&c_to_hir(same_scope_rev)?)?.has_errors(),
            "R-1 same-scope hoisted inline enum + var must still error",
        )?;
    }

    // R-2: Prototype-scope forward tag references share the same HIR tag as later definitions in
    // the same parameter list or nested inside a parameter's struct definition.
    {
        let r2_src = "\
            int f(struct B *b, struct B { int x; } val) {
                return b->x + val.x;
            }
            int g(struct Outer { struct S *p; struct S { int x; } v; } o) {
                return o.p->x + o.v.x;
            }
            int main(void) {
                struct B { int x; int y; };
                struct B local = { 10, 20 };
                return local.x + local.y;
            }
        ";
        assert_c_eval_all(r2_src, "main", &[], 30)?;

        let r2_call = "\
            int f(struct B *b, struct B { int x; } val) {
                struct B tmp = { val.x + 1 };
                b = &tmp;
                return b->x + val.x;
            }
            int main(void) { return 0; }
        ";
        let h = c_to_hir(r2_call)?;
        let res = stratum_hir::resolve(&h)?;
        ensure(
            !res.has_errors(),
            format!(
                "R-2 prototype forward tag failed sema: {:?}",
                res.diagnostics()
            ),
        )?;
    }

    // R-3: Named parameters enter scope immediately in function signatures and function-pointer
    // declarators so later parameters' `_Generic` expressions see the shadowing parameter.
    {
        let r3_src = "\
            double T = 1.5;
            int proto(int T, int (*p)[_Generic(T, int: 4, double: 8)]);
            typedef int (*fp_t)(int T, int (*p)[_Generic(T, int: 4, double: 8)]);
            int f(int T, int (*p)[_Generic(T, int: 4)]) {
                (void)T;
                return (int)sizeof(*p);
            }
            int g(int T[_Generic(T, double: 3)], int (*p)[_Generic(T, int *: 5)]) {
                (void)T;
                return (int)sizeof(*p);
            }
            int main(void) {
                int arr4[4] = { 0 };
                int arr3[3] = { 0 };
                int arr5[5] = { 0 };
                return f(1, &arr4) * 100 + g(arr3, &arr5);
            }
        ";
        assert_c_eval_all(r3_src, "main", &[], 1620)?;
    }

    // R-4: Bare forward tag declarations (`struct S;` / `union U;`) shadow outer tags in the
    // current scope, and empty-declarator `_Atomic(struct S { ... });` hoists inline definitions.
    {
        let r4_src = "\
            struct S { char c; };
            union U { char c; };
            _Atomic(struct AS { int x; });
            _Atomic(enum AE { AE_VAL = 11 });
            int main(void) {
                struct S;
                struct S *p = 0;
                struct S { int a, b, c, d; };
                union U;
                union U *up = 0;
                union U { int i; double d; };
                struct AS s = { 42 };
                return (int)sizeof(*p) * 1000 + (int)sizeof(*up) * 100 + s.x + AE_VAL;
            }
        ";
        // 16*1000 + 8*100 + 42 + 11 = 16853
        assert_c_eval_all(r4_src, "main", &[], 16_853)?;

        let incomplete_shadow = "\
            struct S { char c; };
            int main(void) { struct S; return (int)sizeof(struct S); }
        ";
        ensure(
            stratum_hir::resolve(&c_to_hir(incomplete_shadow)?)?.has_errors(),
            "R-4 shadowed incomplete `struct S;` must reject sizeof(struct S)",
        )?;
    }

    // R-5: Cross-scope compatibility tracking applies to internal-linkage (`static`) symbols as
    // well as external-linkage symbols (tested under C11 so `static int h();` is unprototyped).
    {
        for bad_static in [
            "static int h(); void g(void) { extern int h(double); h(3.5); } static int h(int x) { return x; }",
            "static int a[4]; void f(void) { extern int a[5]; }",
            "static int a[]; void f(void) { extern int a[4]; } static int a[5] = { 1 };",
            "static int a[]; void f(void) { extern int a[4]; } static int a[] = { 1, 2, 3, 4, 5 };",
            "static int a[]; void f(void) { extern int a[4]; } void g(void) { extern int a[5]; } static int a[4] = { 1 };",
            "static int h(); void f(void) { extern int h(double); } void g(void) { extern int h(int); } static int h(double x) { return (int)x; }",
        ] {
            let h = c_to_hir_c11(bad_static)?;
            ensure(
                stratum_hir::resolve(&h)?.has_errors(),
                format!("R-5 conflicting static redeclaration must error: {bad_static}"),
            )?;
        }

        let good_static = "\
            static int h();
            static int a[4];
            int g(void) { extern int h(int); extern int a[4]; return h(a[2]); }
            static int h(int x) { return x * 2; }
            static int a[] = { 1, 2, 21, 4 };
            int main(void) { return g(); }
        ";
        let h_good = c_to_hir_c11(good_static)?;
        let m_good = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h_good)?;
        verify_module(&m_good)?;
        ensure(
            interpret(&m_good, "main", &[])?.value.as_signed_int() == Some(42),
            "R-5 matching static cross-scope redeclarations must run cleanly",
        )?;
    }

    // R-6: Pointer-to-array qualifier handling in pointer subtraction and ternary expressions
    // peels and merges qualifiers through array layers per C11 §6.7.3p9.
    {
        let r6_src = "\
            volatile int va[3] = { 7, 8, 9 };
            int nb[3] = { 1, 2, 3 };
            int f_vol(int c) {
                return (*(c ? &nb : &va))[0];
            }
            int main(void) {
                int a[2][3] = { { 1, 2, 3 }, { 4, 5, 6 } };
                const int (*p)[3] = &a[1];
                int (*q)[3] = &a[0];
                long d = (long)(p - q);
                int g = _Generic(d ? &nb : (const int (*)[3])&a[0], const int (*)[3]: 10, default: 20);
                return (int)d * 100 + g + f_vol(0);
            }
        ";
        assert_c_eval_all(r6_src, "main", &[], 117)?;
        let r6_mir = c_to_mir(r6_src)?;
        ensure(
            r6_mir.dump().contains(", volatile"),
            format!(
                "R-6 ternary on volatile array pointer must emit volatile load:\n{}",
                r6_mir.dump()
            ),
        )?;

        let r6_const_write = "\
            const int ca[3] = { 1, 2, 3 };
            int nb[3] = { 4, 5, 6 };
            void f(int c) { (*(c ? &nb : &ca))[0] = 7; }
        ";
        ensure(
            stratum_hir::resolve(&c_to_hir(r6_const_write)?)?.has_errors(),
            "R-6 ternary merging const array qualifier must forbid element mutation",
        )?;
    }

    // R-7: Incomplete enum types are rejected across operators, conditions, switch, indexing,
    // compound assignment, ternary, and array bounds.
    {
        for bad_enum in [
            "int f(enum E *p) { if (*p) return 1; return 0; }",
            "int f(enum E *p) { return *p + 1; }",
            "int f(enum E *p) { switch (*p) { default: return 0; } }",
            "int f(enum E *p, int *a) { return a[*p]; }",
            "int f(enum E *p) { int x = 0; x += *p; return x; }",
            "int f(enum E *p) { return -*p; }",
            "int f(enum E *p) { return !*p; }",
            "int f(enum E *p) { return ~*p; }",
            "int f(enum E *p, int c) { return (int)(c ? *p : *p); }",
            "void f(enum E *p) { int a[*p]; (void)a; }",
            "void f(enum E *p) { (*p)++; }",
        ] {
            let h = c_to_hir(bad_enum)?;
            ensure(
                stratum_hir::resolve(&h)?.has_errors(),
                format!("R-7 incomplete enum usage must error: {bad_enum}"),
            )?;
        }
    }

    // R-8: Block-scope compound literals are rejected in static/constexpr initializers.
    {
        for bad_cl in [
            "void f(void) { static int *p = (int[]){ 1, 2 }; (void)p; }",
            "void f(void) { static int *q = &((int[]){ 1, 2 })[0]; (void)q; }",
        ] {
            let h = c_to_hir(bad_cl)?;
            ensure(
                stratum_hir::resolve(&h)?.has_errors(),
                format!("R-8 block-scope compound literal static init must error: {bad_cl}"),
            )?;
        }
    }

    // R-9: Narrow character constants with code values > 0xff convert to target signed `int`
    // width consistently in HIR const eval and MIR lowering.
    {
        let bad_lp64_arr = "int a['\\x80000000'];";
        ensure(
            stratum_hir::resolve(&c_to_hir(bad_lp64_arr)?)?.has_errors(),
            "R-9 LP64 negative narrow char constant array bound must error",
        )?;
        let lp64_char = "\
            enum { E = '\\x80000000' };
            int main(void) { return (E < 0) * 10 + ('\\x80000000' < 0); }
        ";
        assert_c_eval_all(lp64_char, "main", &[], 11)?;

        let bad_avr_arr = "int a['\\x8000'];";
        let h_avr_bad = c_to_hir_model(bad_avr_arr, CDataModel::avr16())?;
        ensure(
            stratum_hir::resolve(&h_avr_bad)?.has_errors(),
            "R-9 AVR16 negative narrow char constant array bound must error",
        )?;
        let avr_char = "\
            enum { E = '\\x8000' };
            int main(void) { return (E < 0) * 10 + ('\\x8000' < 0); }
        ";
        let h_avr = c_to_hir_model(avr_char, CDataModel::avr16())?;
        let m_avr = HirMirBridge::with_data_layout(DataLayout::avr16()).lower_from_hir(&h_avr)?;
        verify_module(&m_avr)?;
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        let got = interpret_with_handler(&m_avr, "main", &[], avr_cfg, NoopExternHandler)?
            .value
            .as_signed_int();
        ensure(
            got == Some(11),
            format!("R-9 AVR16 expected 11, got {got:?}"),
        )?;
    }

    // R-10: `_Alignof` works on VLA types/expressions and oversized arrays (alignment depends
    // only on element type), while rejecting incomplete types in constant expressions.
    {
        let r10_src = "\
            int f(int n) {
                enum { A = _Alignof(int[n]), B = _Alignof(double[n]) };
                int a[n];
                return A * 100 + B * 10 + (int)_Alignof(a);
            }
            int main(void) { return f(5); }
        ";
        let r10_base = c_to_mir(r10_src)?;
        let r10_text = r10_base.dump();
        for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&r10_text)?;
            let mut pm = PassManager::for_level(level);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(484),
                format!("R-10 _Alignof VLA mismatch at {level:?}: got {got:?}"),
            )?;
        }

        let avr_big_align = "enum { A = _Alignof(char[65536]) }; int main(void) { return A; }";
        let h_avr = c_to_hir_model(avr_big_align, CDataModel::avr16())?;
        let m_avr = HirMirBridge::with_data_layout(DataLayout::avr16()).lower_from_hir(&h_avr)?;
        verify_module(&m_avr)?;
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        let got = interpret_with_handler(&m_avr, "main", &[], avr_cfg, NoopExternHandler)?
            .value
            .as_signed_int();
        ensure(
            got == Some(1),
            format!("R-10 AVR16 _Alignof(char[65536]) expected 1, got {got:?}"),
        )?;

        for bad_alignof in [
            "struct Incomplete; static int x = (int)_Alignof(struct Incomplete);",
            "static int x = (int)_Alignof(int[]);",
        ] {
            let h = c_to_hir(bad_alignof)?;
            ensure(
                stratum_hir::resolve(&h)?.has_errors(),
                format!("R-10 incomplete _Alignof must error: {bad_alignof}"),
            )?;
        }
    }

    // R-11: Bit-fields narrower than `int` with wider declared backing types undergo integer
    // promotion in default argument promotions (unprototyped C11 and variadic calls).
    {
        struct VaCheckHandler;
        impl stratum_mir::ExternCallHandler for VaCheckHandler {
            fn call(
                &mut self,
                _module: &MirModule,
                name: &str,
                args: &[InterpValue],
                _mem: &mut stratum_mir::InterpMemory,
            ) -> stratum_mir::Result<InterpValue> {
                if name == "sum_va"
                    && let [_, a_val, b_val, c_val] = args
                {
                    let a = match *a_val {
                        InterpValue::Int {
                            bits: IntBits::I32,
                            value,
                        } => IntBits::I32.sext(value),
                        _ => {
                            return Err(Error::Interp(format!(
                                "expected i32 for u3 bit-field, got {a_val}"
                            )));
                        }
                    };
                    let b = match *b_val {
                        InterpValue::Int {
                            bits: IntBits::I32,
                            value,
                        } => IntBits::I32.sext(value),
                        _ => {
                            return Err(Error::Interp(format!(
                                "expected i32 for s5 bit-field, got {b_val}"
                            )));
                        }
                    };
                    let InterpValue::Int {
                        bits: IntBits::I32,
                        value: c,
                    } = *c_val
                    else {
                        return Err(Error::Interp(format!(
                            "expected i32 for u32 bit-field, got {c_val}"
                        )));
                    };
                    let total = a * 1000 + b * 10 + i128::from(u32::try_from(c & 7).unwrap_or(0));
                    let total_i32 = i32::try_from(total).unwrap_or(0);
                    return Ok(InterpValue::i32(total_i32));
                }
                Err(Error::Interp(format!("unexpected extern call `{name}`")))
            }
        }

        let r11_src = "\
            struct S {
                unsigned long long u3 : 3;
                long long s5 : 5;
                unsigned long long u32 : 32;
            };
            int take_int(int v) { return v; }
            int take_two(int a, int b) { return a * 100 + b; }
            unsigned int take_uint(unsigned int v) { return v; }
            extern int sum_va(int n, ...);
            int main(void) {
                struct S s = { 5, -3, 12 };
                int (*fp1)() = take_int;
                int (*fp2)() = take_two;
                unsigned int (*fpu)() = take_uint;
                return fp1(s.u3) + fp2(s.u3, s.s5) + (int)fpu(s.u32) + sum_va(3, s.u3, s.s5, s.u32);
            }
        ";
        // 5 + (500 - 3) + 12 + (5000 - 30 + 4) = 5 + 497 + 12 + 4974 = 5488
        let h_r11 = c_to_hir_c11(r11_src)?;
        let m_r11 = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h_r11)?;
        verify_module(&m_r11)?;
        let got =
            interpret_with_handler(&m_r11, "main", &[], InterpConfig::default(), VaCheckHandler)?
                .value
                .as_signed_int();
        ensure(
            got == Some(5488),
            format!(
                "R-11 unprototyped + variadic bit-field default promotions expected 5488, got {got:?}"
            ),
        )?;
    }

    // R-12: `sizeof` on a VLA type evaluates side effects inside nested variably-modified
    // element bounds.
    {
        let r12_src = "\
            int f(int n, int m) {
                int k = 0;
                unsigned long s = sizeof(int (*[n])[m + (++k)]);
                return k * 1000 + (int)s;
            }
            int main(void) { return f(3, 5); }
        ";
        // k = 1, s = 3 * 8 = 24 -> 1024
        assert_c_eval_all(r12_src, "main", &[], 1024)?;
    }

    // R-13: Raising a verified MIR module whose global initializer references a `thread_local`
    // global returns `Error::Unsupported`.
    {
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        for tls_mir in [
            "global external tls @tls: i32 = i32 1\nglobal external @p: ptr = global_addr @tls\n",
            "global external tls @tls: i32 = i32 1\nglobal external @arr: [ptr; 1] = agg [ptr; 1] { global_addr @tls }\n",
            "global external tls @tls: i32 = i32 1\nglobal external @u: union { ptr, i64 } = agg union { ptr, i64 } { #0: global_addr @tls }\n",
        ] {
            let m = parse_module(tls_mir)?;
            verify_module(&m)?;
            ensure(
                matches!(bridge.raise_to_hir(&m), Err(Error::Unsupported(_))),
                format!("R-13 TLS global addr initializer must return Unsupported:\n{tls_mir}"),
            )?;
        }
    }

    // R-14: Raised HIR/C preserves MIR wrapping semantics for integer add/sub/mul/shl/neg,
    // guards `INT_MIN / -1` on signed div/rem, and zero-extends `inttoptr` from narrow ints.
    {
        let r14_mir = "\
            func external @wrap_ops(%a32: i32, %b32: i32, %s16: i16, %a64: i64, %b64: i64) -> i64 {
            bb0(%a32: i32, %b32: i32, %s16: i16, %a64: i64, %b64: i64):
              %c31 = const i32 31
              %cm1 = const i32 -1
              %add = add i32 %a32, %b32
              %sub = sub i32 %add, %b32
              %mul16 = mul i16 %s16, %s16
              %shl = shl i32 %b32, %c31
              %neg = neg i32 %shl
              %d32 = sdiv i32 %neg, %cm1
              %r32 = srem i32 %neg, %cm1
              %d64 = sdiv i64 %a64, %b64
              %r64 = srem i64 %a64, %b64
              %p = inttoptr %shl to ptr
              %pi = ptrtoint %p to i64
              %e1 = sext %sub to i64
              %e2 = zext %mul16 to i64
              %e3 = sext %d32 to i64
              %e4 = sext %r32 to i64
              %t0 = add i64 %e1, %e2
              %t1 = add i64 %t0, %e3
              %t2 = add i64 %t1, %e4
              %t3 = add i64 %t2, %d64
              %t4 = add i64 %t3, %r64
              %t5 = add i64 %t4, %pi
              ret %t5
            }
        ";
        let orig = parse_module(r14_mir)?;
        verify_module(&orig)?;
        let args = [
            InterpValue::i32(i32::MAX),
            InterpValue::i32(1),
            InterpValue::int(IntBits::I16, 30_000),
            InterpValue::i64(i64::MIN),
            InterpValue::i64(-1),
        ];
        let expected = interpret(&orig, "wrap_ops", &args)?
            .value
            .as_signed_int()
            .ok_or("missing expected i64")?;

        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let raised_hir = bridge.raise_to_hir(&orig)?;
        let raised_c = raise_hir_to_c(&raised_hir)?;
        // Verify C source uses unsigned casts for wrapping ops and zero-extending inttoptr,
        // and emits explicit INT_MIN / -1 guards for signed division/remainder.
        ensure(
            raised_c.contains("(unsigned int)"),
            format!("R-14 expected unsigned wrapping/inttoptr casts in raised C:\n{raised_c}"),
        )?;
        ensure(
            raised_c.contains("(-9223372036854775807LL - 1)"),
            format!("R-14 expected INT64_MIN guard in raised C:\n{raised_c}"),
        )?;

        let reparsed_hir = c_to_hir(&raised_c)?;
        let relowered = bridge.lower_from_hir(&reparsed_hir)?;
        verify_module(&relowered)?;
        let got = interpret(&relowered, "wrap_ops", &args)?
            .value
            .as_signed_int()
            .ok_or("missing relowered i64")?;
        ensure(
            got == expected,
            format!("R-14 round-trip mismatch: expected {expected}, got {got}\nC:\n{raised_c}"),
        )?;

        // Specifically verify `inttoptr i32 0x80000000 to ptr` zero-extends to 0x0000000080000000.
        let i2p_mir = "\
            func external @zext_ptr(%x: i32) -> i64 {
            bb0(%x: i32):
              %p = inttoptr %x to ptr
              %v = ptrtoint %p to i64
              ret %v
            }
        ";
        let m_i2p = parse_module(i2p_mir)?;
        verify_module(&m_i2p)?;
        let c_i2p = raise_hir_to_c(&bridge.raise_to_hir(&m_i2p)?)?;
        let re_i2p = bridge.lower_from_hir(&c_to_hir(&c_i2p)?)?;
        verify_module(&re_i2p)?;
        let pval = interpret(&re_i2p, "zext_ptr", &[InterpValue::i32(i32::MIN)])?
            .value
            .as_int();
        ensure(
            pval == Some((IntBits::I64, 0x8000_0000)),
            format!("R-14 inttoptr must zero-extend 0x80000000, got {pval:?}\nC:\n{c_i2p}"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end C->HIR->MIR regression suite covering batch 11 critical/high fixes"
)]
fn review_batch11_c_bridge_and_lowering_regressions() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_c_lexer::Dialect;

    let c_to_hir_c23 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("test.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized =
            stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
        let parsed =
            stratum_c_parser::parse_with_dialect(&finalized.tokens, interner, Dialect::C23)?;
        ensure(
            !parsed.has_errors(),
            format!("C23 parse errors: {:?}", parsed.diagnostics),
        )?;
        let result = stratum_c_bridge::lower_with_data_model(&parsed.ast, CDataModel::lp64())?;
        ensure(
            !result.has_errors(),
            format!("C23 lowering errors: {:?}", result.diagnostics),
        )?;
        Ok(result.hir)
    };

    let eval_c23 = |src: &str, entry: &str, expected: i128| -> TestResult {
        let h = c_to_hir_c23(src)?;
        let lp64_resolve = stratum_hir::ResolveLayout {
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 16,
            int_width: stratum_hir::IntWidth::W32,
        };
        let resolved = stratum_hir::resolve_with_layout(&h, Some(lp64_resolve))?;
        ensure(
            !resolved.has_errors(),
            format!("C23 sema errors: {:?}", resolved.diagnostics()),
        )?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let base = bridge.lower_from_hir(&h)?;
        verify_module(&base)?;
        let base_text = base.dump();
        for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&base_text)?;
            let mut pm = PassManager::for_level(level);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            verify_module(&m)?;
            let got = interpret(&m, entry, &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("C23 `{entry}` mismatch at {level:?}: expected {expected}, got {got:?}"),
            )?;
        }
        Ok(())
    };

    // R-1: Never hoist unmangled typedef / struct / union / enum declarations ahead of `case`.
    {
        let r1_typedef = "\
            typedef int T;
            int main(void) {
                switch (4) {
                case sizeof(T):
                L:
                    typedef double T;
                    return (int)sizeof(T);
                }
                return 0;
            }
        ";
        eval_c23(r1_typedef, "main", 8)?;

        let r1_direct = "\
            typedef int T;
            struct S { int a; };
            enum E { K = 4 };
            int t_td(void) {
                switch (4) {
                case sizeof(T):
                L:
                    typedef double T;
                    return (int)sizeof(T);
                }
                return 0;
            }
            int t_struct(void) {
                switch (4) {
                case sizeof(struct S):
                L:
                    struct S { double a; double b; };
                    return (int)sizeof(struct S);
                }
                return 0;
            }
            int t_struct_inline(void) {
                switch (4) {
                case sizeof(struct S):
                    (void)sizeof(struct S { double a; double b; });
                    return (int)sizeof(struct S);
                }
                return 0;
            }
            int t_enum(void) {
                switch (4) {
                case K:
                L:
                    enum E { K = 9 };
                    return K;
                }
                return 0;
            }
            int main(void) {
                return t_td() * 100000 + t_struct() * 1000 + t_struct_inline() * 10 + t_enum();
            }
        ";
        eval_c23(r1_direct, "main", 816_169)?;
    }

    // R-2: Parameter-declared enumerators shadow outer typedefs inside the function body.
    {
        let r2_src = "\
            typedef double T;
            int f(enum { T = 42 } x) {
                (void)x;
                return (int)((T) - 1) * 100 + (int)sizeof(T);
            }
            int g(struct { enum { T = 10 } field; } *s) {
                (void)s;
                return (int)((T) - 3);
            }
            int h(int (*cb)(enum { T = 99 } y)) {
                (void)cb;
                return (int)sizeof(T);
            }
            int main(void) { return f(0) * 1000 + g(0) * 10 + h(0); }
        ";
        // f(0) = 41*100 + 4 = 4104; g = 7; h = 8 -> 4104*1000 + 70 + 8 = 4_104_078
        assert_c_eval_all(r2_src, "main", &[], 4_104_078)?;
    }

    // R-5: `alloc_unique_global_name` checks `external_names` so string/internal/static globals
    // never collide with later file-scope or block-scope `extern` globals or functions.
    {
        let r5_str_var = "\
            const char *a(void) { return \"hello\"; }
            int b(void) { extern int __str_0; return __str_0; }
            int __str_0 = 42;
            int main(void) { return a()[0] == 'h' ? b() : 0; }
        ";
        assert_c_eval_all(r5_str_var, "main", &[], 42)?;

        let r5_str_fn = "\
            const char *a(void) { return \"hi\"; }
            int __str_0(void) { return 7; }
            int main(void) { return a()[0] == 'h' ? __str_0() : 0; }
        ";
        assert_c_eval_all(r5_str_fn, "main", &[], 7)?;

        let r5_internal_shadow = "\
            static int g = 1;
            int __internal_g_0 = 2;
            int f(int g) { { extern int g; return g; } }
            int g_ext(void) { return g; }
            int main(void) { return g_ext() * 10 + __internal_g_0; }
        ";
        let m = c_to_mir(r5_internal_shadow)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(12),
            "R-5 internal symbol mangling must not collide with __internal_g_0",
        )?;
    }

    // R-6: Forward-tag return type resolves in enclosing scope before parameter list.
    {
        let r6_src = "\
            struct Foo *f(struct Foo *p);
            struct Foo { int x; };
            struct Foo *f(struct Foo *p) { return p; }
            int main(void) { struct Foo s = { 42 }; return f(&s)->x; }
        ";
        assert_c_eval_all(r6_src, "main", &[], 42)?;
    }

    // R-7: Out-of-int-range enumerators keep initializer type during enumerator-list evaluation.
    {
        let r7_src = "\
            enum E { A = 4294967295LL, B = A + 1 };
            enum E2 { C = 4294967294LL, D, F = D + 1 };
            enum E3 { U = 4294967295LL };
            int main(void) {
                return (B == 4294967296LL) * 1000
                     + (int)sizeof(enum E) * 100
                     + (F == 4294967296LL) * 10
                     + (int)sizeof(enum E3);
            }
        ";
        // 1000 + 800 + 10 + 4 = 1814
        assert_c_eval_all(r7_src, "main", &[], 1814)?;
    }

    // R-8: Automatic `constexpr` array decay rejected in HIR sema, and `_Thread_local constexpr`
    // rejected in both C bridge lowering and HIR sema.
    {
        for bad in [
            "void f(void) { constexpr int local_arr[2] = { 1, 2 }; static const int *p = local_arr; (void)p; }",
            "void f(void) { constexpr int local_arr[2] = { 1, 2 }; static const int *p = &local_arr[0]; (void)p; }",
        ] {
            let h = c_to_hir_c23(bad)?;
            let res = stratum_hir::resolve(&h)?;
            ensure(
                res.has_errors(),
                format!("R-8 expected HIR sema error for: {bad}"),
            )?;
        }
        {
            let bad_tls = "_Thread_local constexpr int x = 1;";
            let mut map = SourceMap::new();
            let file = map.add_root("test.c", bad_tls)?;
            let mut interner = Interner::new();
            let lexed = lex(bad_tls, file, &mut interner)?;
            let finalized =
                stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
            let parsed =
                stratum_c_parser::parse_with_dialect(&finalized.tokens, interner, Dialect::C23)?;
            ensure(!parsed.has_errors(), "R-8 parse errors")?;
            let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, CDataModel::lp64())?;
            ensure(
                lowered.has_errors(),
                "R-8 `_Thread_local constexpr` must fail C bridge storage-class validation",
            )?;
            let res = stratum_hir::resolve(&lowered.hir)?;
            ensure(
                res.has_errors(),
                "R-8 `_Thread_local constexpr` must also fail HIR sema",
            )?;
        }
    }

    // R-9: Malformed float literals fail token finalization (and direct HIR sema) with diagnostics.
    {
        for bad in [
            "double g = 0x1.0;",
            "double g = 1.2.3;",
            "double g = 1.0e;",
            "float g = 1.0ff;",
        ] {
            let mut map = SourceMap::new();
            let file = map.add_root("bad_float.c", bad)?;
            let mut interner = Interner::new();
            let lexed = lex(bad, file, &mut interner)?;
            let finalized = finalize(&lexed.tokens, &mut interner);
            ensure(
                !finalized.diagnostics.is_empty(),
                format!("R-9 expected finalize error for: {bad}"),
            )?;
        }
    }

    // R-10: External-linkage tentative definitions of incomplete structs completed later in TU.
    {
        let r10_ok = "\
            struct S;
            struct S g;
            struct S { int x; };
            int main(void) { g.x = 7; return g.x; }
        ";
        assert_c_eval_all(r10_ok, "main", &[], 7)?;

        for bad in [
            "struct S; struct S g;",
            "struct S; static struct S g; struct S { int x; };",
        ] {
            let h = c_to_hir(bad)?;
            let res = stratum_hir::resolve(&h)?;
            ensure(
                res.has_errors(),
                format!("R-10 expected HIR sema error for: {bad}"),
            )?;
        }
    }

    // R-11: Function returning function pointer does not leak return prototype parameter names.
    {
        let r11_src = "\
            typedef int T;
            int (*f(void))(int T) { T x = 11; (void)x; return 0; }
            int main(void) { return f() == 0 ? 11 : 0; }
        ";
        assert_c_eval_all(r11_src, "main", &[], 11)?;
    }

    // R-12: Enumerator initializer sees outer typedef before shadowing.
    {
        let r12_src = "\
            typedef int T;
            typedef double D;
            int main(void) {
                enum { T = (T)42, U = T + 1 };
                enum { D = (int)sizeof(D) };
                return T + U + D;
            }
        ";
        assert_c_eval_all(r12_src, "main", &[], 93)?;
    }

    // R-13: Return-type derivations of functions lower in enclosing scope, preserving inline tags
    // and enumerators declared in return types.
    {
        let r13_src = "\
            int (*f(void))[sizeof(struct S { int x; })];
            int (*g(void))[sizeof(enum { K = 9 })];
            int main(void) {
                struct S s = { 33 };
                return s.x + K;
            }
        ";
        assert_c_eval_all(r13_src, "main", &[], 42)?;
    }

    // R-14: Standalone `struct S;` / `union U;` emits `ForwardRecord` preserving tag identity
    // across nested blocks and round-trips through C raising.
    {
        let r14_src = "\
            int main(void) {
                struct S;
                { extern struct S *p; }
                struct S { int a; };
                extern struct S *p;
                return 42;
            }
        ";
        let h = c_to_hir(r14_src)?;
        let res = stratum_hir::resolve(&h)?;
        ensure(
            !res.has_errors(),
            format!("R-14 sema failed: {:?}", res.diagnostics()),
        )?;
        let raised = stratum_c_bridge::raise(&h)?;
        ensure(
            raised.contains("struct S;"),
            format!("R-14 raised C must retain forward declaration:\n{raised}"),
        )?;
        assert_c_eval_all(&raised, "main", &[], 42)?;
    }

    // R-18: `lower_vla_type_bounds` recurses into `HirType::Function` parameters and return type.
    {
        let r18_src = "\
            int main(void) {
                int n = 1;
                void (*fp)(int a[++n]);
                (void)fp;
                typedef void F(int a[++n]);
                (void)(void (*)(int a[++n]))0;
                return n;
            }
        ";
        assert_c_eval_all(r18_src, "main", &[], 4)?;
    }

    // R-19: Invalid constant shifts (negative, >= width, 64-bit truncated count) and signed
    // INT_MIN / -1 or INT_MIN % -1 must not silently wrap during MIR lowering.
    {
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        for bad in [
            "unsigned int g = ((unsigned int)(1.0 + 1.0)) << -1;",
            "int g = ((int)(1.0 + 1.0)) << (1ULL << 32);",
            "int g = ((int)(1.0 + 1.0)) << 32;",
            "int g = ((int)(-2147483648.0)) / ((int)(-1.0));",
            "int g = ((int)(-2147483648.0)) % ((int)(-1.0));",
        ] {
            let h = c_to_hir(bad)?;
            ensure(
                bridge.lower_from_hir(&h).is_err(),
                format!("R-19 invalid constant op must not silently fold: {bad}"),
            )?;
        }
    }

    // R-20: All four C11/C23 static constant-expression forms lower cleanly to MIR.
    {
        let r20_src = "\
            int x = 10;
            int y = 20;
            int *p1 = 1 ? &x : &y;
            int *p1b = 0 ? &x : &y;
            const char *s1 = 1 ? \"yes\" : \"no\";
            int *p2 = 1 ? &x : 0;
            int *p2n = 0 ? &x : 0;

            int mat[2][3] = { { 1, 2, 3 }, { 4, 5, 6 } };
            int *p3 = *mat;
            int arr[4] = { 7, 8, 9, 10 };
            int *p4 = *(&arr);

            int n1 = !nullptr;
            _Bool n2 = (_Bool)nullptr;
            _Bool n2b = nullptr;
            int n3 = nullptr ? 1 : 2;
            int n4 = (nullptr == nullptr);
            int n5 = (nullptr != nullptr);

            constexpr double PI = 3.5;
            double g_pi = PI;
            constexpr float F = 1.5f;
            double g_f = F + 0.5;
            constexpr _Decimal128 D128 = 2.0dl;
            _Decimal128 g_d128 = D128 + 1.0dl;
            constexpr void *NP = nullptr;
            void *g_np = NP;
            struct Pair { int a; int b; };
            constexpr struct Pair CP = { 4, 5 };
            struct Pair g_pair = CP;

            int local_ce(void) {
                constexpr double L = 6.0;
                static double sl = L;
                constexpr void *LN = nullptr;
                static void *sn = LN;
                return (int)sl + (sn == nullptr);
            }

            int main(void) {
                int sum = *p1 + *p1b + (s1[0] == 'y') + *p2 + (p2n == nullptr)
                        + p3[2] + p4[1]
                        + n1 + (n2 == 0) + (n2b == 0) + n3 + n4 + (n5 == 0)
                        + (int)(g_pi * 2.0) + (int)g_f + (int)g_d128
                        + (g_np == nullptr) + g_pair.a + g_pair.b
                        + local_ce();
                return sum;
            }
        ";
        // 10 + 20 + 1 + 10 + 1 + 3 + 8 + 1 + 1 + 1 + 2 + 1 + 1 + 7 + 2 + 3 + 1 + 4 + 5 + 7 = 89
        eval_c23(r20_src, "main", 89)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 12 end-to-end C->HIR->MIR regressions for R-1, R-2, R-3, R-5, R-6, R-7, R-8, R-9, R-16, and R-17"
)]
fn review_batch12_c_hir_mir_end_to_end_regressions() -> TestResult {
    use stratum_mir::{MirBridge as _, OptLevel, optimize};

    let c_to_hir_c23 = |src: &str| -> TestResult<HirContext> {
        let mut interner = Interner::new();
        let lexed = lex(src, stratum_diagnostics::FileId::from_raw(0), &mut interner)?;
        ensure(!lexed.has_errors(), "c23 lex errors")?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        ensure(fin.diagnostics.is_empty(), "c23 finalize errors")?;
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("c23 parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower(&parsed.ast)?;
        ensure(
            !lowered.has_errors(),
            format!("c23 bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };

    let eval_c23 = |src: &str, entry: &str, expected: i128| -> TestResult {
        let h = c_to_hir_c23(src)?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = bridge.lower_from_hir(&h)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = interpret(&m, entry, &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("expected {expected} at {lvl:?}, got {got:?}"),
            )?;
        }
        Ok(())
    };

    // R-1: Block-scope `struct` shadowing outer tag with nested named and anonymous structs
    // referencing the inner tag.
    {
        let r1_named = "\
            struct Outer { char c; };
            int main(void) {
                struct Outer {
                    struct Inner {
                        struct Outer *parent;
                        int val;
                    } head;
                    int extra;
                } o;
                o.head.parent = &o;
                o.head.val = 1;
                o.extra = 2;
                return (int)sizeof(*o.head.parent) + o.head.parent->extra;
            }
        ";
        // LP64: struct Inner { ptr (8), int (4), pad (4) } = 16; struct Outer { Inner (16), int (4), pad (4) } = 24; + 2 = 26
        assert_c_eval_all(r1_named, "main", &[], 26)?;

        let r1_anon = "\
            struct Outer { char c; };
            int main(void) {
                struct Outer {
                    struct {
                        struct Outer *parent;
                        int val;
                    };
                    int extra;
                } o;
                o.parent = &o;
                o.extra = 5;
                return (int)sizeof(*o.parent) + o.parent->extra;
            }
        ";
        assert_c_eval_all(r1_anon, "main", &[], 29)?;
    }

    // R-2: Non-member forward tag declarations (`struct Inner;` / `union Inner;`) inside record bodies.
    {
        let r2_struct = "\
            struct Inner { char c; };
            int main(void) {
                struct Outer {
                    struct Inner;
                    struct Inner *p;
                    struct Inner { int a; int b; } v;
                } o;
                o.v.a = 3;
                o.v.b = 4;
                o.p = &o.v;
                return (int)sizeof(*o.p) + o.p->a + o.p->b;
            }
        ";
        assert_c_eval_all(r2_struct, "main", &[], 15)?;

        let r2_union = "\
            union U { char c; };
            int main(void) {
                struct S {
                    union U;
                    union U *p;
                    union U { long long x; int y; } v;
                } s;
                s.v.y = 9;
                s.p = &s.v;
                return (int)sizeof(*s.p) + s.p->y;
            }
        ";
        assert_c_eval_all(r2_union, "main", &[], 17)?;
    }

    // R-3: End-to-end `if`/`while`/`do-while`/`switch` enumerator scoping does not shadow outer typedef.
    {
        let r3_src = "\
            typedef int T;
            int main(void) {
                int acc = 0;
                if (sizeof(enum { T = 7 }) == 4) {
                    acc += (int)((T) - 1);
                }
                T x = 42;
                while (sizeof(enum { T = 3 }) == 0) { acc += T; }
                T y = 1;
                switch (sizeof(enum { T = 5 })) { default: break; }
                T z = 2;
                return acc + x + y + z;
            }
        ";
        // 6 + 42 + 1 + 2 = 51
        assert_c_eval_all(r3_src, "main", &[], 51)?;
    }

    // R-5: Untaken branch of `&&`, `||`, `?:` cannot hide non-constant expressions in VLA bounds,
    // `enum` ICEs, or static initializers.
    {
        for bad in [
            "void g(int n) { static int a[1 ? 4 : n]; (void)a; }",
            "void g(int n) { int a[1 ? 4 : n] = { 1 }; (void)a; }",
            "int x; enum { A = 0 && x };",
            "int f(void); enum { B = 1 || f() };",
            "int x; enum { C = 1 ? 4 : (x = 99) };",
            "void g(void) { int local = 0; static int *p = 1 ? 0 : &local; (void)p; }",
        ] {
            let h = c_to_hir(bad)?;
            let res = stratum_hir::resolve(&h)?;
            ensure(
                res.has_errors(),
                format!("R-5 expected HIR sema error for: {bad}"),
            )?;
        }

        // Valid short-circuiting with unevaluated UB must still work.
        let r5_ok = "\
            enum { A = 0 && (1 / 0), B = 1 || (1 / 0), C = 1 ? 4 : (1 / 0) };
            int main(void) { return A * 100 + B * 10 + C; }
        ";
        assert_c_eval_all(r5_ok, "main", &[], 14)?;
    }

    // R-6: Incomplete `enum` must not match `int` in `_Generic` or declarations.
    {
        let r6_generic = "\
            enum F {
                V = _Generic((enum F *)0, int *: 1, default: 2)
            };
            int test(enum IncF *fp) {
                return _Generic(fp, int *: 1, default: 2);
            }
            int main(void) {
                return V * 10 + test(0);
            }
        ";
        assert_c_eval_all(r6_generic, "main", &[], 22)?;

        let r6_conflict = "\
            extern enum E *p;
            extern int *p;
            enum E { BIG = 0x100000000LL };
        ";
        let h = c_to_hir(r6_conflict)?;
        let res = stratum_hir::resolve(&h)?;
        ensure(
            res.has_errors(),
            "R-6 incomplete `enum E *` vs `int *` must fail HIR sema",
        )?;
    }

    // R-7: Zero-length array member in brace-elided aggregate initializer preserves all elements.
    {
        let r7_src = "\
            struct S { int z[0]; int x; };
            struct Z { int z[0]; };
            struct Outer { struct Z a; int x; };
            struct S a[] = { 1, 2 };
            struct S b[] = { [0] = 3, 4 };
            struct Outer c[] = { 5, 6 };
            int main(void) {
                struct S loc = { {}, 9 };
                return (int)(sizeof(a) / sizeof(a[0])) * 10000
                     + a[0].x * 1000 + a[1].x * 100
                     + b[0].x * 10 + b[1].x
                     + c[0].x + c[1].x + loc.x;
            }
        ";
        // 20000 + 1000 + 200 + 30 + 4 + 5 + 6 + 9 = 21254
        assert_c_eval_all(r7_src, "main", &[], 21_254)?;
    }

    // R-8: C23 `constexpr bool` from `nullptr`, floating-point constants, pointer constants,
    // and `(bool)nullptr`.
    {
        let r8_src = "\
            int g_obj = 1;
            constexpr bool b1 = nullptr;
            constexpr bool b2 = 1.5;
            constexpr bool b3 = 0.0;
            constexpr bool b4 = (void *)0;
            constexpr bool b5 = (bool)nullptr;
            constexpr bool b6 = &g_obj;
            _Static_assert(!b1 && b2 && !b3 && !b4 && !b5 && b6, \"constexpr bool\");
            int main(void) {
                return (!b1) * 1 + b2 * 2 + (!b3) * 4 + (!b4) * 8 + (!b5) * 16 + b6 * 32;
            }
        ";
        eval_c23(r8_src, "main", 63)?;
    }

    // R-9: Empty `{}` on incomplete array / compound literal is diagnosed; explicit `T[0] = {}` works.
    {
        for bad in [
            "int a[] = {};",
            "int main(void) { int a[] = {}; (void)a; return 0; }",
            "int main(void) { int *p = (int[]){}; (void)p; return 0; }",
        ] {
            let h = c_to_hir_c23(bad)?;
            let res = stratum_hir::resolve(&h)?;
            ensure(
                res.has_errors(),
                format!("R-9 incomplete array with empty {{}} must fail HIR sema: {bad}"),
            )?;
        }
        eval_c23(
            "int a[0] = {}; int main(void) { return (int)sizeof(a); }",
            "main",
            0,
        )?;
    }

    // R-16: Target-neutral bit-field MIR -> HIR -> MIR round-trip without layout, and volatile
    // non-power-of-two bit-fields must emit a single `bitfield.load.volatile`/`bitfield.store.volatile`.
    {
        let bf_src = "\
            struct BF { unsigned a : 5; int b : 6; };
            int main(void) {
                struct BF s = { 13, -7 };
                s.a = 21;
                return (int)s.a + s.b;
            }
        ";
        let h = c_to_hir(bf_src)?;
        let neutral = HirMirBridge::new();
        let m1 = neutral.lower_from_hir(&h)?;
        verify_module(&m1)?;
        ensure(
            interpret(&m1, "main", &[])?.value.as_signed_int() == Some(14),
            "R-16 target-neutral lowered bit-field must evaluate to 14",
        )?;
        let raised = neutral.raise_to_hir(&m1)?;
        let m2 = neutral.lower_from_hir(&raised)?;
        verify_module(&m2)?;
        ensure(
            interpret(&m2, "main", &[])?.value.as_signed_int() == Some(14),
            "R-16 target-neutral MIR -> HIR -> MIR bit-field round-trip must evaluate to 14",
        )?;

        // Volatile 24-bit bit-field must NOT split into 3 volatile `i8` loads/stores.
        let vol24_src = "\
            struct V24 { volatile unsigned a : 24; };
            unsigned rw(struct V24 *p, unsigned v) {
                p->a = v;
                return p->a;
            }
            int main(void) {
                struct V24 x = { 0 };
                return (int)rw(&x, 0x123456U);
            }
        ";
        let hv24 = c_to_hir(vol24_src)?;
        let lp64 = HirMirBridge::with_data_layout(DataLayout::lp64());
        let mv24 = lp64.lower_from_hir(&hv24)?;
        verify_module(&mv24)?;
        let dump = mv24.dump_compact();
        ensure(
            dump.contains("bitfield.store.volatile")
                && dump.contains("bitfield.load.volatile")
                && !dump.contains("store i8")
                && !dump.contains("load i8"),
            format!("R-16 volatile 24-bit bit-field must emit single bitfield intrinsic:\n{dump}"),
        )?;
        assert_c_eval_all(vol24_src, "main", &[], 0x12_3456)?;
    }

    // R-17: File-scope C99/C11 compound literals and `&"string"` in static initializers.
    {
        let r17_src = "\
            struct Pair { int a; int b; };
            int *p = (int[]){ 10, 20, 30 };
            int *q = &(int){ 42 };
            struct Pair g = (struct Pair){ 3, 4 };
            const char (*sp)[6] = &\"hello\";
            int *mp = &((struct Pair){ 100, 200 }).b;
            const int *cp = (const int[]){ 7, 8 };
            int sc = (int){ 5 };
            int main(void) {
                *q = 43;
                p[1] = 25;
                return p[0] + p[1] + p[2] + *q + g.a + g.b + (*sp)[1] + *mp + cp[1] + sc;
            }
        ";
        // 10 + 25 + 30 + 43 + 3 + 4 + 'e'(101) + 200 + 8 + 5 = 429
        assert_c_eval_all(r17_src, "main", &[], 429)?;

        // Writing through a `const` file-scope compound literal must trap as read-only.
        let r17_ro = "\
            const int *cp = (const int[]){ 7, 8 };
            int main(void) {
                *(int *)cp = 99;
                return cp[0];
            }
        ";
        let m_ro = c_to_mir(r17_ro)?;
        ensure(
            interpret(&m_ro, "main", &[]).is_err(),
            "R-17 writing to const file-scope compound literal must trap as read-only",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies end-to-end C/HIR/MIR regressions for R-1..R-6 and R-12..R-14"
)]
fn batch2_round3_c_hir_mir_regressions() -> TestResult<()> {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let win64_bridge = HirMirBridge::with_data_layout(DataLayout::llp64());
    let avr16_bridge = HirMirBridge::with_data_layout(DataLayout::avr16());

    // R-1: Designated static/global union initializers targeting empty / unnamed-bitfield-only /
    // zero-length-array-only struct members must terminate and evaluate cleanly.
    {
        let r1_src = "\
            struct Pad { int : 3; };
            struct Zero { int a[0]; };
            union UP { struct Pad p; int x; };
            union UZ { struct Zero z; int x; };
            static union UP g1 = { .p = {} };
            static union UZ g2 = { .z = {} };
            static union UP g3 = { .p = {}, .x = 7 };
            static union UP g4 = { {}, .x = 9 };
            static union UP *gp = &(union UP){ .p = {}, .x = 11 };
            int main(void) {
                union UP l1 = { .p = {} };
                union UZ l2 = { .z = {} };
                union UP l3 = { .p = {}, .x = 7 };
                union UP l4 = { {}, .x = 9 };
                return g1.x + g2.x + g3.x + g4.x + gp->x + l1.x + l2.x + l3.x + l4.x;
            }
        ";
        // 0 + 0 + 7 + 9 + 11 + 0 + 0 + 7 + 9 = 43
        assert_c_eval_all(r1_src, "main", &[], 43)?;
    }

    // R-2: Sema and MIR lowering agree on brace-elided empty / unnamed-bitfield-only structs.
    {
        let r2_ok = "\
            struct Pad { int : 3; };
            struct Empty {};
            struct Outer { struct Pad p; int x; };
            struct OuterE { struct Empty e; int x; };
            static struct Outer g = { 1, 2 };
            static struct Outer arr[] = { 3, 4 };
            static struct OuterE ge = { 5 };
            int main(void) {
                struct Outer s = { 1, 2 };
                struct Pad pv = {};
                struct Outer with_same = { pv, 6 };
                return g.x * 10000 + s.x * 1000 + arr[0].x * 100 + arr[1].x * 10 + ge.x + with_same.x;
            }
        ";
        // 10000 + 1000 + 300 + 40 + 5 + 6 = 11351
        assert_c_eval_all(r2_ok, "main", &[], 11_351)?;

        let r2_bad = "\
            struct Pad { int : 3; };
            struct Outer { struct Pad p; double d; };
            int f(void *vp) { struct Outer s = { vp, 1.5 }; return (int)s.d; }
        ";
        let h_bad = c_to_hir(r2_bad)?;
        let res_bad = stratum_hir::resolve(&h_bad)?;
        ensure(
            res_bad.has_errors(),
            "R-2 brace-elided `void *` past unnamed-bitfield-only struct into `double` must fail sema",
        )?;
    }

    // R-3: O(1) handling of huge zero-length-element arrays and memoized diamond zero-init structs.
    {
        let r3_huge = "\
            struct Z { int x[0]; };
            static int a[1ULL << 60][0] = { 1 };
            static struct Z b[1ULL << 60] = { 1 };
            static int c[][1ULL << 60][0] = { 1 };
            int main(void) {
                int la[1ULL << 60][0] = { 1 };
                struct Z lb[1ULL << 60] = { 1 };
                (void)a; (void)b; (void)c; (void)la; (void)lb;
                return (int)(sizeof(a) + sizeof(b) + sizeof(c));
            }
        ";
        let h3 = c_to_hir(r3_huge)?;
        let res3 =
            stratum_hir::resolve_with_layout(&h3, Some(DataLayout::lp64().hir_resolve_layout()))?;
        ensure(
            !res3.has_errors(),
            format!(
                "R-3 huge zero-length array must resolve cleanly: {:?}",
                res3.diagnostics()
            ),
        )?;
        let m3 = lp64_bridge.lower_from_hir(&h3)?;
        verify_module(&m3)?;

        let mut diamond = String::from("struct S0 { int z[0]; };\n");
        for i in 1..=35 {
            use core::fmt::Write as _;
            writeln!(diamond, "struct S{i} {{ struct S{} a, b; }};", i - 1)?;
        }
        diamond.push_str(
            "static struct S35 gs = { 1 };\n\
             int main(void) { struct S35 ls = { 1 }; (void)gs; (void)ls; return (int)sizeof(gs); }\n",
        );
        let hd = c_to_hir(&diamond)?;
        let diamond_res =
            stratum_hir::resolve_with_layout(&hd, Some(DataLayout::lp64().hir_resolve_layout()))?;
        ensure(
            !diamond_res.has_errors(),
            format!(
                "R-3 35-level diamond struct must resolve cleanly: {:?}",
                diamond_res.diagnostics()
            ),
        )?;
        let md = lp64_bridge.lower_from_hir(&hd)?;
        verify_module(&md)?;
    }

    // R-4: Wide/unsigned enums give all enumerators the finalized underlying type after `}`.
    {
        let r4_src = "\
            enum U { UA = 0, UB = 0xFFFFFFFFU };
            enum Wide { WA = 1, WB = 0x100000000LL };
            enum Mixed { MA = 0xFFFFFFFFU, MB = -1 };
            enum InList { IA = 1, IB = sizeof(IA), IC = 0x100000000LL };
            int main(void) {
                int u_cmp = ((UA - 1) < 0);
                int u_gen = _Generic(UA, unsigned int: 1, int: 2);
                int w_sz = (int)sizeof(WA);
                int w_sh = ((WA << 32) == 0x100000000LL);
                int m_sz = (int)sizeof(MA) * 10 + (int)sizeof(MB);
                int in_list = (int)IB * 10 + (int)sizeof(IA);
                return u_cmp * 100000 + u_gen * 10000 + w_sz * 1000 + w_sh * 100 + m_sz + in_list;
            }
        ";
        // u_cmp=0, u_gen=1, w_sz=8, w_sh=1, m_sz=88, in_list=48 => 10000 + 8000 + 100 + 88 + 48 = 18236
        assert_c_eval_all(r4_src, "main", &[], 18_236)?;
    }

    // R-5: `usual_arith_rank_shape` agrees with `usual_arithmetic_exprs` on AVR16 and LLP64.
    {
        let lower_model = |src: &str, dm: stratum_c_bridge::CDataModel| -> TestResult<HirContext> {
            let mut map = SourceMap::new();
            let file = map.add_root("model.c", src)?;
            let mut interner = Interner::new();
            let lexed = lex(src, file, &mut interner)?;
            let finalized = finalize(&lexed.tokens, &mut interner);
            let parsed = parse(&finalized.tokens, interner)?;
            let res = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
            ensure(
                !res.has_errors(),
                format!("C lowering errors: {:?}", res.diagnostics),
            )?;
            Ok(res.hir)
        };

        let r5_avr = "\
            int main(void) {
                return _Generic(40000 + sizeof(char), long: 10, unsigned int: 20, default: 30);
            }
        ";
        let h_avr = lower_model(r5_avr, stratum_c_bridge::CDataModel::avr16())?;
        let m_avr = avr16_bridge.lower_from_hir(&h_avr)?;
        verify_module(&m_avr)?;
        let cfg_avr = stratum_mir::InterpConfig {
            layout: DataLayout::avr16(),
            ..stratum_mir::InterpConfig::default()
        };
        let mut interp_avr = stratum_mir::MirInterpreter::new(&m_avr, cfg_avr)?;
        ensure(
            interp_avr.call_by_name("main", &[])?.value.as_signed_int() == Some(10),
            "R-5 AVR16 `40000 + sizeof(char)` must match `long` in `_Generic`",
        )?;

        let r5_llp64 = "\
            int main(void) {
                unsigned long ul = 1;
                return _Generic(3000000000 + ul, long long: 10, unsigned long: 20, default: 30);
            }
        ";
        let h_llp = lower_model(r5_llp64, stratum_c_bridge::CDataModel::llp64())?;
        let m_llp = win64_bridge.lower_from_hir(&h_llp)?;
        verify_module(&m_llp)?;
        let cfg_llp = stratum_mir::InterpConfig {
            layout: DataLayout::llp64(),
            ..stratum_mir::InterpConfig::default()
        };
        let mut interp_llp = stratum_mir::MirInterpreter::new(&m_llp, cfg_llp)?;
        ensure(
            interp_llp.call_by_name("main", &[])?.value.as_signed_int() == Some(10),
            "R-5 LLP64 `3000000000 + ul` must match `long long` in `_Generic`",
        )?;
    }

    // R-6: Selection and iteration statements open block scopes for tags in controlling expressions
    // and non-block substatements (ISO C11 §6.8.4p3 & §6.8.5p5).
    {
        let r6_src = "\
            int f_if(void) { if (sizeof(struct Foo *)) {} union Foo *u = 0; return u == 0; }
            int f_while(void) { while (sizeof(struct Bar *)) { break; } union Bar *u = 0; return u == 0; }
            int f_do(void) { do {} while (sizeof(struct Baz *) && 0); union Baz *u = 0; return u == 0; }
            int f_sw(void) { switch ((int)sizeof(struct Qux *)) { default: break; } union Qux *u = 0; return u == 0; }
            int f_sub(int c) {
                if (c) (void)sizeof(struct Sub *);
                else (void)sizeof(union Sub *);
                return 1;
            }
            int main(void) {
                return f_if() + f_while() + f_do() + f_sw() + f_sub(1);
            }
        ";
        assert_c_eval_all(r6_src, "main", &[], 5)?;
    }

    // R-12: Parameter-list inline enum/struct definitions and variable-initializer inline
    // definitions stay in their exact C11 scopes.
    {
        let r12_exec = "\
            int n;
            int x;
            int f_enum(char n, enum { A = sizeof(n) } e) { (void)e; return A; }
            int f_enum_noglob(char m, enum { B = sizeof(m) } e) { (void)e; return B; }
            int f_struct(char n, struct { char buf[sizeof(n)]; } *sp) { (void)sp; return (int)sizeof(*sp); }
            int f_init(void) {
                char x[10] = { (char)sizeof(struct { char b[sizeof(x)]; }) };
                return x[0];
            }
            int main(void) {
                return f_enum(0, 0) * 1000 + f_enum_noglob(0, 0) * 100 + f_struct(0, 0) * 10 + f_init();
            }
        ";
        // 1000 + 100 + 10 + 10 = 1120
        assert_c_eval_all(r12_exec, "main", &[], 1120)?;

        // Duplicate parameter / enumerator identifier in parameter scope must error and must NOT
        // pollute file scope.
        let r12_dup = "int f(int a, enum { a = 1 } e) { return a; }";
        let h_dup = c_to_hir(r12_dup)?;
        let res_dup = stratum_hir::resolve(&h_dup)?;
        ensure(
            res_dup.has_errors(),
            "R-12 `int f(int a, enum { a = 1 } e)` must report duplicate identifier in param scope",
        )?;

        // Raise-to-C round-trip of parameter-list and var-init inline definitions must re-lower cleanly.
        let h_rt = c_to_hir(r12_exec)?;
        let raised_c = stratum_c_bridge::raise(&h_rt)?;
        let h_rt2 = c_to_hir(&raised_c)?;
        let m_rt2 = lp64_bridge.lower_from_hir(&h_rt2)?;
        verify_module(&m_rt2)?;
        ensure(
            interpret(&m_rt2, "main", &[])?.value.as_signed_int() == Some(1120),
            format!("R-12 raised C must evaluate to 1120:\n{raised_c}"),
        )?;
    }

    // R-13: Prefixed character constant validation (range, single-char, trailing invalid escapes,
    // and target `wchar_t` width on LLP64).
    {
        for bad_ch in [
            "int x = u8'€';",
            "int x = u8'é';",
            "int x = u8'\\x100';",
            "int x = u'😀';",
            "int x = u'\\x10000';",
            "int x = u8'ab';",
            "int x = u'ab';",
            "int x = U'ab';",
            "int x = L'ab';",
            "int x = 'a\\z';",
            "int x = '\\x41\\z';",
        ] {
            let mut map = SourceMap::new();
            let file = map.add_root("bad_ch.c", bad_ch)?;
            let mut interner = Interner::new();
            let lexed = lex(bad_ch, file, &mut interner)?;
            let finalized = finalize(&lexed.tokens, &mut interner);
            ensure(
                !finalized.diagnostics.is_empty(),
                format!("R-13 invalid character constant must be diagnosed: {bad_ch}"),
            )?;
        }

        // `L'😀'` exceeds 16-bit `wchar_t` on LLP64 and must fail lowering/sema.
        let wide_emoji = "int x = L'😀';";
        let mut map = SourceMap::new();
        let file = map.add_root("wide_emoji.c", wide_emoji)?;
        let mut interner = Interner::new();
        let lexed = lex(wide_emoji, file, &mut interner)?;
        let finalized = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&finalized.tokens, interner)?;
        let lowered_llp = stratum_c_bridge::lower_with_data_model(
            &parsed.ast,
            stratum_c_bridge::CDataModel::llp64(),
        )?;
        ensure(
            lowered_llp.has_errors(),
            "R-13 `L'😀'` must fail lowering on LLP64 (16-bit wchar_t)",
        )?;
    }

    // R-14: Integer constants > u64::MAX and malformed C11 §6.4.4.1 suffixes must be diagnosed.
    {
        for bad_int in [
            "_Static_assert(18446744073709551616 == 0, \"overflow\");",
            "unsigned long long x = 18446744073709551617;",
            "int x = 1uu;",
            "int x = 1lll;",
            "int x = 1lul;",
            "int x = 1lL;",
            "int x = 0x1uLu;",
        ] {
            let mut map = SourceMap::new();
            let file = map.add_root("bad_int.c", bad_int)?;
            let mut interner = Interner::new();
            let lexed = lex(bad_int, file, &mut interner)?;
            let finalized = finalize(&lexed.tokens, &mut interner);
            ensure(
                !finalized.diagnostics.is_empty(),
                format!("R-14 invalid integer literal must be diagnosed: {bad_int}"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 2 round 4 end-to-end raising, C bridge, HIR sema, layout, provenance, and global init regressions"
)]
fn review_batch2_round4_end_to_end_regressions() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());

    // R-1: Reducible `while` loop exiting to the function `entry` block must raise cleanly without
    // infinite looping or emitting duplicate `__bb_0:` labels.
    {
        let r1_loop_diamond = "\
            layout little ptr=8/8 int=8 f128=16
            func external @loop_to_entry(%c0: i1, %c1: i1) -> i32 {
            bb0(%c0: i1, %c1: i1):
              br %c0, bb1, bb2
            bb1:
              jump bb2
            bb2:
              br %c1, bb2, bb0(%c0, %c1)
            }
        ";
        let m1 = parse_module(r1_loop_diamond)?;
        verify_module(&m1)?;
        let h1 = lp64_bridge.raise_to_hir(&m1)?;
        let res1 =
            stratum_hir::resolve_with_layout(&h1, Some(DataLayout::lp64().hir_resolve_layout()))?;
        ensure(
            !res1.has_errors(),
            format!(
                "R-1 3-block loop-to-entry raised HIR failed sema: {:?}",
                res1.diagnostics()
            ),
        )?;

        let r1_switch_entry = "\
            layout little ptr=8/8 int=8 f128=16
            func external @switch_to_entry(%x: i32, %c: i1) -> i32 {
            bb0(%x: i32, %c: i1):
              switch %x, default bb3, [ 0 => bb1, 1 => bb2 ]
            bb1:
              %one = const i32 1
              %x1 = add i32 %x, %one
              br %c, bb1, bb0(%x1, %c)
            bb2:
              %r1 = const i32 11
              ret %r1
            bb3:
              %r2 = const i32 22
              ret %r2
            }
        ";
        let m2 = parse_module(r1_switch_entry)?;
        verify_module(&m2)?;
        let h2 = lp64_bridge.raise_to_hir(&m2)?;
        let res2 =
            stratum_hir::resolve_with_layout(&h2, Some(DataLayout::lp64().hir_resolve_layout()))?;
        ensure(
            !res2.has_errors(),
            format!(
                "R-1 4-block switch loop-to-entry raised HIR failed sema: {:?}",
                res2.diagnostics()
            ),
        )?;
        let re_m2 = lp64_bridge.lower_from_hir(&h2)?;
        verify_module(&re_m2)?;
        ensure(
            interpret(
                &re_m2,
                "switch_to_entry",
                &[InterpValue::i32(0), InterpValue::bool(false)],
            )?
            .value
            .as_signed_int()
                == Some(11),
            "R-1 raised+relowered switch_to_entry(0, false) must return 11",
        )?;
        ensure(
            interpret(
                &re_m2,
                "switch_to_entry",
                &[InterpValue::i32(9), InterpValue::bool(false)],
            )?
            .value
            .as_signed_int()
                == Some(22),
            "R-1 raised+relowered switch_to_entry(9, false) must return 22",
        )?;
    }

    // R-2: End-to-end parameter/body shared tag scope executes cleanly.
    {
        let r2_src = "\
            int get_x(struct S *p) {
                struct S { int x; };
                return p->x;
            }
            int main(void) {
                struct Local { int x; } v = { 123 };
                return get_x((void *)&v);
            }
        ";
        assert_c_eval_all(r2_src, "main", &[], 123)?;
    }

    // R-7: Wide/UTF-16/UTF-32 string array initializers reject signedness mismatch and accept exact
    // compatible element types end-to-end.
    {
        for bad_str in [
            "int a[] = U\"hello\";",
            "unsigned int b[] = L\"hello\";",
            "short c[] = u\"hello\";",
        ] {
            let h_bad = c_to_hir(bad_str)?;
            let r_bad = stratum_hir::resolve_with_layout(
                &h_bad,
                Some(DataLayout::lp64().hir_resolve_layout()),
            )?;
            ensure(
                r_bad.has_errors(),
                format!("R-7 mismatched signedness string init must fail sema: `{bad_str}`"),
            )?;
        }
        let ok_str = "\
            int main(void) {
                unsigned int a[] = U\"A\";
                int b[] = L\"B\";
                unsigned short c[] = u\"C\";
                unsigned char d[] = \"D\";
                signed char e[] = u8\"E\";
                return (int)(a[0] + (unsigned int)b[0] + c[0] + d[0] + (unsigned char)e[0]);
            }
        ";
        // 'A'(65) + 'B'(66) + 'C'(67) + 'D'(68) + 'E'(69) = 335
        assert_c_eval_all(ok_str, "main", &[], 335)?;
    }

    // R-8: C23 `constexpr bool` from float comparisons, float arithmetic, and infinity works in ICEs.
    {
        let r8_c23 = "\
            constexpr double inf = 1e999;
            constexpr bool b_cmp = (1.0 == 1.0);
            constexpr bool b_add = 1.0 + 2.0;
            constexpr bool b_zero = 1.0 - 1.0;
            constexpr bool b_inf = inf;
            constexpr bool b_cast = (bool)1e999;
            enum E {
                E1 = b_cmp,
                E2 = b_add,
                E3 = b_zero,
                E4 = b_inf,
                E5 = b_cast
            };
            int main(void) {
                int arr[b_inf + b_cmp + b_add];
                arr[0] = E1 + E2 + E3 + E4 + E5;
                return arr[0] * 10 + (int)(sizeof(arr) / sizeof(arr[0]));
            }
        ";
        // E1=1, E2=1, E3=0, E4=1, E5=1 => sum=4; len=3 => 4*10 + 3 = 43
        let mut interner = Interner::new();
        let lexed = lex(
            r8_c23,
            stratum_diagnostics::FileId::from_raw(0),
            &mut interner,
        )?;
        ensure(!lexed.has_errors(), "R-8 c23 lex errors")?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        ensure(fin.diagnostics.is_empty(), "R-8 c23 finalize errors")?;
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("R-8 c23 parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower(&parsed.ast)?;
        ensure(
            !lowered.has_errors(),
            format!("R-8 c23 bridge errors: {:?}", lowered.diagnostics),
        )?;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = lp64_bridge.lower_from_hir(&lowered.hir)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(43),
                format!("R-8 C23 constexpr bool ICE evaluation failed at {lvl:?}"),
            )?;
        }
    }

    // R-9: `HirMirBridge::lower_from_hir` preserves explicit `CDataModel::int_width` (LP32/ILP64).
    {
        let mut lp32 = stratum_c_bridge::CDataModel::ilp32();
        lp32.int_width = stratum_hir::IntWidth::W16;
        let lp32_src = "\
            int main(void) {
                return (int)sizeof(1) * 100 + (int)sizeof(int) * 10 + _Generic(1, int: 1, default: 2);
            }
        ";
        let mut map = SourceMap::new();
        let file = map.add_root("lp32.c", lp32_src)?;
        let mut interner = Interner::new();
        let lexed = lex(lp32_src, file, &mut interner)?;
        let finalized = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&finalized.tokens, interner)?;
        let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, lp32)?;
        ensure(!lowered.has_errors(), "R-9 LP32 lowering must succeed")?;
        let ilp32_bridge = HirMirBridge::with_data_layout(DataLayout::ilp32());
        let mir = ilp32_bridge.lower_from_hir(&lowered.hir)?;
        verify_module(&mir)?;
        let cfg = stratum_mir::InterpConfig {
            layout: DataLayout::ilp32(),
            ..stratum_mir::InterpConfig::default()
        };
        let mut interp = stratum_mir::MirInterpreter::new(&mir, cfg)?;
        ensure(
            interp.call_by_name("main", &[])?.value.as_signed_int() == Some(221),
            "R-9 LP32 sizeof(1)==2, sizeof(int)==2, _Generic(1, int:1)==1 => 221",
        )?;
    }

    // R-11: End-to-end C `memcpy` and `union` pointer-to-integer punning (data + function ptrs).
    {
        let r11_c = "\
            static void my_memcpy(void *dst, const void *src, unsigned long n) {
                unsigned char *d = dst;
                const unsigned char *s = src;
                for (unsigned long i = 0; i < n; i++) d[i] = s[i];
            }
            static int helper(void) { return 30; }
            int main(void) {
                int x = 42;
                int *p = &x;
                unsigned long u = 0;
                my_memcpy(&u, &p, sizeof(u));
                int *q = (int *)u;

                union { int *p; unsigned long u; } un = { .p = &x };
                int *r = (int *)un.u;

                int (*fp)(void) = helper;
                unsigned long fu = 0;
                my_memcpy(&fu, &fp, sizeof(fu));
                int (*fq)(void) = (int (*)(void))fu;

                union { int (*fp)(void); unsigned long u; } fun = { .fp = helper };
                int (*fr)(void) = (int (*)(void))fun.u;

                return *q + *r + fq() + fr();
            }
        ";
        // 42 + 42 + 30 + 30 = 144
        assert_c_eval_all(r11_c, "main", &[], 144)?;
    }

    // R-12: End-to-end C multi-MB partially-initialized compound global succeeds at O0/O1/O2.
    {
        let r12_c = "\
            struct Big { int tag; char buf[2000000]; };
            struct Big g = { 19 };
            int main(void) { return g.tag; }
        ";
        assert_c_eval_all(r12_c, "main", &[], 19)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 2 round 5 end-to-end C/HIR/MIR regressions (R-5, R-7, R-8, R-9, R-10, R-11, R-12)"
)]
fn review_batch2_round5_c_hir_mir_regressions() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let layout_64 = Some(stratum_hir::ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: stratum_hir::IntWidth::W32,
    });
    let parse_and_lower_c23 =
        |src: &str, dm: stratum_c_bridge::CDataModel| -> TestResult<HirContext> {
            let mut map = SourceMap::new();
            let file = map.add_root("r5.c", src)?;
            let mut interner = Interner::new();
            let lexed = lex(src, file, &mut interner)?;
            let fin = stratum_c_parser::finalize_with_dialect(
                &lexed.tokens,
                &mut interner,
                stratum_c_lexer::Dialect::C23,
            );
            ensure(
                fin.diagnostics.is_empty(),
                format!("finalize errors: {:?}", fin.diagnostics),
            )?;
            let parsed = stratum_c_parser::parse_with_dialect(
                &fin.tokens,
                interner,
                stratum_c_lexer::Dialect::C23,
            )?;
            ensure(
                parsed.diagnostics.is_empty(),
                format!("parse errors: {:?}", parsed.diagnostics),
            )?;
            let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
            ensure(
                !lowered.has_errors(),
                format!("bridge errors: {:?}", lowered.diagnostics),
            )?;
            Ok(lowered.hir)
        };

    // R-5: `typedef`-typed function declarations (extern + defined + chained typedef) lower to
    // MIR functions and verify/execute cleanly.
    {
        let extern_only = "typedef int F(int); F foo; int main(void) { return foo(41); }";
        let h = c_to_hir(extern_only)?;
        let mir = lp64_bridge.lower_from_hir(&h)?;
        verify_module(&mir)?;

        let defined_src = "\
            typedef int F(int);
            typedef F G;
            G foo;
            int foo(int x) { return x + 1; }
            int main(void) { return foo(41); }
        ";
        assert_c_eval_all(defined_src, "main", &[], 42)?;

        // Invalid initialized typedef-function declaration must be diagnosed directly during
        // C-to-HIR lowering (so both `--emit hir` and `--emit mir` reject it).
        let bad_init_fn = "typedef int F(int); F foo = 0;";
        ensure(
            c_to_hir(bad_init_fn).is_err(),
            "R-5 initialized function typedef declaration must produce diagnostic",
        )?;
    }

    // R-7: Out-of-range numeric escapes in wide string literals are diagnosed on 16-bit wchar_t
    // (LLP64), while unescaped non-BMP Unicode chars UTF-16 encode on LLP64 and numeric escapes
    // <= u32::MAX remain valid on 32-bit wchar_t (LP64).
    {
        let llp64_dm = stratum_c_bridge::CDataModel::llp64();
        let llp64_layout = layout_64;
        for bad_wide in [
            "const void *p = L\"\\x10000\";",
            "const void *p = L\"\\x110000\";",
            "const void *p = L\"😀\\x10000\";",
        ] {
            let h = parse_and_lower_c23(bad_wide, llp64_dm)?;
            let res = stratum_hir::resolve_with_layout(&h, llp64_layout)?;
            ensure(
                res.has_errors(),
                format!("R-7 LLP64 must reject out-of-range wide escape: {bad_wide}"),
            )?;
        }

        // Valid on LLP64: L"\xffff" (1 unit + NUL => 4 bytes), L"😀" (2 UTF-16 units + NUL => 6 bytes).
        let valid_win_wide = "\
            int main(void) {
                int s1 = (int)sizeof(L\"\\xffff\");
                int s2 = (int)sizeof(L\"😀\");
                int u0 = (int)(L\"😀\"[0]);
                int u1 = (int)(L\"😀\"[1]);
                return (s1 == 4) + (s2 == 6) * 2 + (u0 == 0xD83D) * 4 + (u1 == 0xDE00) * 8;
            }
        ";
        let h_llp = parse_and_lower_c23(valid_win_wide, llp64_dm)?;
        let r_llp = stratum_hir::resolve_with_layout(&h_llp, llp64_layout)?;
        ensure(
            !r_llp.has_errors(),
            format!(
                "R-7 LLP64 valid wide strings failed: {:?}",
                r_llp.diagnostics()
            ),
        )?;
        let win_bridge = HirMirBridge::with_data_layout(DataLayout::llp64());
        let mir_llp = win_bridge.lower_from_hir(&h_llp)?;
        verify_module(&mir_llp)?;
        let cfg_llp = stratum_mir::InterpConfig {
            layout: DataLayout::llp64(),
            ..stratum_mir::InterpConfig::default()
        };
        ensure(
            stratum_mir::MirInterpreter::new(&mir_llp, cfg_llp)?
                .call_by_name("main", &[])?
                .value
                .as_signed_int()
                == Some(15),
            "R-7 LLP64 wide string UTF-16 encoding and sizing mismatch",
        )?;

        // Valid on LP64 (32-bit wchar_t): L"\x10000" and L"\x110000" are single 32-bit units.
        let valid_unix_wide = "\
            int main(void) {
                int a = (int)(L\"\\x10000\"[0] == 0x10000);
                int b = (int)(L\"\\x110000\"[0] == 0x110000);
                int s = (int)(sizeof(L\"\\x10000\") == 8);
                return a + b * 2 + s * 4;
            }
        ";
        assert_c_eval_all(valid_unix_wide, "main", &[], 7)?;
    }

    // R-8: C23 `constexpr` f32 evaluation must round integer operands directly to f32 without
    // double rounding through f64 and perform f32 arithmetic/comparisons natively in f32.
    {
        let r8_c23 = "\
            constexpr bool b1 = (1.0f + 16777217) == 16777216.0f;
            constexpr bool b2 = ((float)18014401730707455LL == 0x1.000002p+54f);
            constexpr float f1 = 18014401730707455LL;
            constexpr bool b3 = (f1 == 0x1.000002p+54f);
            constexpr float f2 = 1 ? 18014401730707455LL : 0.0f;
            constexpr bool b4 = (f2 == 0x1.000002p+54f);
            constexpr bool b5 = (18014401730707455LL == 0x1.000002p+54f);
            _Static_assert(b1 && b2 && b3 && b4 && b5, \"R-8 exact f32 rounding\");
            int main(void) {
                return (int)b1 + (int)b2 * 2 + (int)b3 * 4 + (int)b4 * 8 + (int)b5 * 16;
            }
        ";
        let h = parse_and_lower_c23(r8_c23, stratum_c_bridge::CDataModel::lp64())?;
        let r = stratum_hir::resolve_with_layout(&h, layout_64)?;
        ensure(
            !r.has_errors(),
            format!("R-8 f32 constexpr sema errors: {:?}", r.diagnostics()),
        )?;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = lp64_bridge.lower_from_hir(&h)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(31),
                format!("R-8 f32 constexpr execution failed at {lvl:?}"),
            )?;
        }
    }

    // R-9: HIR-to-MIR lowering handles static/`constexpr` pointer-to-null comparisons, same-object
    // pointer equality & relational comparisons, and non-zero-offset static member truthiness.
    {
        let r9_c23 = "\
            static int g;
            static struct { int a; int b; } s;
            static int arr[4];
            static int fn_target(void) { return 0; }
            constexpr int *p_null = nullptr;
            constexpr int *p_g = &g;
            constexpr bool b1 = (&g != 0);
            constexpr bool b2 = (p_null == nullptr);
            constexpr bool b3 = &s.b;
            constexpr bool b4 = (p_g == nullptr);
            int x_str = (\"hi\" != 0);
            int y_eq = (&arr[1] == &arr[1]);
            int y_ne = (&arr[1] == &arr[2]);
            int y_lt = (&arr[1] < &arr[2]);
            int y_le = (&arr[2] <= &arr[1]);
            int y_gt = (&arr[2] > &arr[1]);
            int y_ge = (&arr[1] >= &arr[1]);
            int f_eq = (&fn_target == &fn_target);
            int f_nn = (&fn_target != 0);
            int main(void) {
                return (int)b1 + (int)b2 + (int)b3 + (int)(!b4)
                    + x_str + y_eq + (!y_ne) + y_lt + (!y_le) + y_gt + y_ge + f_eq + f_nn;
            }
        ";
        let h = parse_and_lower_c23(r9_c23, stratum_c_bridge::CDataModel::lp64())?;
        let r = stratum_hir::resolve_with_layout(&h, layout_64)?;
        ensure(
            !r.has_errors(),
            format!("R-9 sema errors: {:?}", r.diagnostics()),
        )?;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = lp64_bridge.lower_from_hir(&h)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(13),
                format!("R-9 static pointer comparisons/truthiness failed at {lvl:?}"),
            )?;
        }
    }

    // R-10: Static `1.0 / 0`, short-circuited float/nullptr const exprs, `*fn`, C23 arithmetic
    // `constexpr int`, `constexpr _Decimal128`, and C23 §6.7.1p6 integer representability errors.
    {
        let r10_ok = "\
            int target_fn(void) { return 7; }
            static double pos_inf = 1.0 / 0;
            static int sc_and = 0.0 && (1 / 0);
            static int sc_tern_f = 1.0 ? 42 : (1 / 0);
            static int sc_tern_np = nullptr ? (1 / 0) : 11;
            static int (*fp)(void) = *target_fn;
            constexpr double dv = 3.5;
            constexpr int ce_cmp = (1.0 == 1.0);
            constexpr int ce_cast = (int)(1.0 + 2.0);
            constexpr int ce_dv = (int)dv;
            constexpr _Decimal128 d128 = 1.0dl + 2.0dl;
            constexpr bool b_d128 = d128;
            constexpr bool b_d128_eq = (1.0dl == 1.0dl);
            constexpr bool b_d128_lt = (1.0dl < 2.0dl);
            constexpr signed char c_ok = (signed char)200;
            constexpr unsigned int u_ok = (unsigned int)-1;
            _Static_assert(ce_cmp == 1 && ce_cast == 3 && ce_dv == 3 && b_d128 && b_d128_eq && b_d128_lt, \"R-10 constexpr\");
            int main(void) {
                int inf_ok = (pos_inf > 1e300);
                int ok_cast = (c_ok == -56) && (u_ok > 0);
                return inf_ok + (!sc_and) + (sc_tern_f == 42) + (sc_tern_np == 11)
                    + (fp() == 7) + ce_cmp + ce_cast + ce_dv + (int)b_d128 + ok_cast;
            }
        ";
        let h = parse_and_lower_c23(r10_ok, stratum_c_bridge::CDataModel::lp64())?;
        let r = stratum_hir::resolve_with_layout(&h, layout_64)?;
        ensure(
            !r.has_errors(),
            format!(
                "R-10 valid C23 constexpr/static failed: {:?}",
                r.diagnostics()
            ),
        )?;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = lp64_bridge.lower_from_hir(&h)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(14),
                format!("R-10 valid C23 constexpr/static execution failed at {lvl:?}"),
            )?;
        }

        // C23 §6.7.1p6 representability violations must be diagnosed.
        for bad_narrow in [
            "constexpr signed char c = 200;",
            "constexpr unsigned int u = -1;",
            "constexpr int x = 3.5;",
        ] {
            let h_bad = parse_and_lower_c23(bad_narrow, stratum_c_bridge::CDataModel::lp64())?;
            let r_bad = stratum_hir::resolve_with_layout(&h_bad, layout_64)?;
            ensure(
                r_bad.has_errors(),
                format!("R-10 C23 constexpr narrowing/type violation must error: {bad_narrow}"),
            )?;
        }
    }

    // R-11: Mixing standard binary and decimal floating-point types is diagnosed per C23 §6.3.1.8p1.
    {
        for bad_mix in [
            "void f(void) { (void)(1.0df + 2.0); }",
            "void f(void) { (void)(1.0dd - 2.0f); }",
            "void f(void) { (void)(1.0dl * 2.0); }",
            "void f(void) { (void)(1.0df == 2.0); }",
            "void f(void) { (void)(1.0df < 2.0); }",
            "void f(int c) { (void)(c ? 1.0df : 2.0); }",
            "void f(void) { _Decimal32 d = 1.0df; d += 2.0; }",
            "int f(void) { return _Generic(1.0df + 2.0, double: 1, _Decimal32: 2, _Decimal64: 3, default: 4); }",
        ] {
            let h_bad = parse_and_lower_c23(bad_mix, stratum_c_bridge::CDataModel::lp64())?;
            let r_bad = stratum_hir::resolve_with_layout(&h_bad, layout_64)?;
            ensure(
                r_bad.has_errors(),
                format!("R-11 mixed standard/decimal float must error: {bad_mix}"),
            )?;
        }

        // Valid decimal + decimal and decimal + integer operations still work and select right _Generic.
        let ok_dec = "\
            int main(void) {
                int a = _Generic(1.0df + 2.0dd, _Decimal64: 1, default: 0);
                int b = _Generic(1.0df + 2, _Decimal32: 1, default: 0);
                int c = _Generic(1.0dd + 2.0dl, _Decimal128: 1, default: 0);
                return a + b * 2 + c * 4;
            }
        ";
        let h_ok = parse_and_lower_c23(ok_dec, stratum_c_bridge::CDataModel::lp64())?;
        let r_ok = stratum_hir::resolve_with_layout(&h_ok, layout_64)?;
        ensure(
            !r_ok.has_errors(),
            format!(
                "R-11 valid decimal float _Generic failed: {:?}",
                r_ok.diagnostics()
            ),
        )?;
        let m_ok = lp64_bridge.lower_from_hir(&h_ok)?;
        verify_module(&m_ok)?;
        ensure(
            interpret(&m_ok, "main", &[])?.value.as_signed_int() == Some(7),
            "R-11 valid decimal float _Generic evaluation mismatch",
        )?;
    }

    // R-12: Flexible array member constraints (C11 §6.7.2.1p3 & p18).
    {
        for bad_fam in [
            "struct Bad1 { int : 3; int fam[]; };",
            "struct BadEmptyAnon { struct { int : 3; }; int fam[]; };",
            "struct WithFam { int x; int fam[]; }; struct Bad2 { struct WithFam g; int y; };",
            "struct WithFam { int x; int fam[]; }; union U { struct WithFam g; int y; }; struct Bad3 { union U u; int z; };",
            "struct WithFam { int x; int fam[]; }; union U { struct WithFam g; int y; }; union U bad_arr[2];",
            "struct WithFam { int x; int fam[]; }; struct WithFam arr[4];",
        ] {
            let h_bad = c_to_hir(bad_fam)?;
            let r_bad = stratum_hir::resolve_with_layout(&h_bad, layout_64)?;
            ensure(
                r_bad.has_errors(),
                format!("R-12 invalid FAM usage must error: {bad_fam}"),
            )?;
        }

        let ok_fam = "\
            struct Good1 { int x; int fam[]; };
            struct GoodAnon { struct { int a; }; int fam[]; };
            union GoodUnion { struct Good1 g; int y; };
            int main(void) {
                struct Good1 *p = 0;
                union GoodUnion u = { .y = 1 };
                (void)p;
                return (int)(sizeof(struct Good1) >= sizeof(int))
                    + (int)(sizeof(struct GoodAnon) >= sizeof(int))
                    + u.y;
            }
        ";
        assert_c_eval_all(ok_fam, "main", &[], 3)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Batch 3 Round 1 end-to-end C/HIR/MIR regressions for R-12 through R-28"
)]
fn review_batch3_round1_c_hir_mir_regressions() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_c_lexer::Dialect;
    use stratum_diagnostics::{FileId, Span};
    use stratum_hir::{DeclFlags, HirInit, HirNode, HirType};
    use stratum_mir::{MirBridge as _, OptLevel, optimize};

    let parse_lower_c = |src: &str,
                         dialect: Dialect,
                         dm: CDataModel|
     -> TestResult<stratum_c_bridge::LowerResult> {
        let mut map = SourceMap::new();
        let file = map.add_root("test.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        ensure(
            !lexed.has_errors(),
            format!("lex errors: {:?}", lexed.diagnostics),
        )?;
        let fin = stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize errors: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(&fin.tokens, interner, dialect)?;
        ensure(
            !parsed.has_errors(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        Ok(stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?)
    };

    let c23_to_hir = |src: &str, dm: CDataModel| -> TestResult<HirContext> {
        let res = parse_lower_c(src, Dialect::C23, dm)?;
        ensure(
            !res.has_errors(),
            format!(
                "unexpected C23 lowering errors for `{src}`: {:?}",
                res.diagnostics
            ),
        )?;
        Ok(res.hir)
    };

    let lp64_res_layout = stratum_hir::ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: stratum_hir::IntWidth::W32,
    };

    // R-12: Static vs runtime integer-to-pointer cast agreement across LP64, ILP32, and AVR16,
    // plus target-neutral rejection of non-zero pointer-width-dependent static folds.
    {
        let r12_src = "\
            unsigned long long g_neg = (unsigned long long)(void *)-1;
            unsigned long long g_wide = (unsigned long long)(void *)0x100000001ULL;
            int main(void) {
                unsigned long long r_neg = (unsigned long long)(void *)-1;
                unsigned long long r_wide = (unsigned long long)(void *)0x100000001ULL;
                int eq_ptrs = (((void *)-1) == ((void *)(long long)-1));
                return (g_neg == r_neg) * 100 + (g_wide == r_wide) * 10 + eq_ptrs;
            }
        ";
        for (name, dm, dl) in [
            ("lp64", CDataModel::lp64(), DataLayout::lp64()),
            ("ilp32", CDataModel::ilp32(), DataLayout::ilp32()),
            ("avr16", CDataModel::avr16(), DataLayout::avr16()),
        ] {
            let h = c23_to_hir(r12_src, dm)?;
            let bridge = HirMirBridge::with_data_layout(dl);
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = bridge.lower_from_hir(&h)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                let got = interpret(&m, "main", &[])?.value.as_signed_int();
                ensure(
                    got == Some(111),
                    format!("R-12({name} {lvl:?}): expected 111, got {got:?}"),
                )?;
            }
        }
        // Target-neutral bridge must reject non-zero pointer-width-dependent static int->ptr cast.
        let h_neutral = c23_to_hir(
            "unsigned long long g = (unsigned long long)(void *)-1;",
            CDataModel::lp64(),
        )?;
        ensure(
            HirMirBridge::new().lower_from_hir(&h_neutral).is_err(),
            "R-12 target-neutral bridge must reject non-zero static int->ptr fold",
        )?;
    }

    // R-13: VLA SizeofExpr for `_Generic`, `*&a`, `*(x++, &a)`, and ternary, evaluating side effects.
    {
        let r13_src = "\
            int test_vla_sizeof(int n) {
                int a[n];
                int x = 0;
                int s1 = (int)sizeof(_Generic(0, int: a));
                int s2 = (int)sizeof(*&a);
                int s3 = (int)sizeof(*(x++, &a));
                int (*p)[n] = &a;
                int s4 = (int)sizeof(*(x += 10, p));
                int s5 = (int)sizeof(*(1 ? p : &a));
                int s6 = (int)sizeof(1 ? *p : a);
                return s1 + s2 + s3 + s4 + s5 + s6 + x * 1000;
            }
            int main(void) {
                return test_vla_sizeof(3);
            }
        ";
        // s1..s5 are 3 * 4 = 12 (60); s6 decays to int* = 8; x = 1 + 10 = 11 => 11068
        let h13 = c23_to_hir(r13_src, CDataModel::lp64())?;
        let bridge13 = HirMirBridge::with_data_layout(DataLayout::lp64());
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m13 = bridge13.lower_from_hir(&h13)?;
            let _ = optimize(&mut m13, lvl)?;
            verify_module(&m13)?;
            let got = interpret(&m13, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(11_068),
                format!("R-13({lvl:?}): expected 11068, got {got:?}"),
            )?;
        }
    }

    // R-14: `u64::MAX` array designator must diagnose both overflow and subsequent incompatible init.
    {
        let r14_src = "\
            struct S { int x; };
            int a[] = { [~0ULL] = 1, (struct S){ 0 } };
        ";
        let h = c23_to_hir(r14_src, CDataModel::lp64())?;
        let res = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
        let msgs: Vec<&str> = res
            .diagnostics()
            .iter()
            .map(stratum_diagnostics::Diagnostic::message)
            .collect();
        ensure(
            msgs.iter()
                .any(|m| m.contains("overflow") || m.contains("designator")),
            format!("R-14 expected designator overflow diagnostic, got: {msgs:?}"),
        )?;
        ensure(
            msgs.iter().any(|m| m.contains("incompatible")),
            format!(
                "R-14 expected incompatible initializer diagnostic for subsequent entry, got: {msgs:?}"
            ),
        )?;
    }

    // R-15: 16-bit `wchar_t` fallback (`int_width == W16` / `avr16`) splits non-BMP wide strings
    // into UTF-16 surrogates in both HIR sema and MIR lowering without truncation.
    {
        let mut h = HirContext::new();
        let sp = Span::new(FileId::from_raw(0), 0, 1);
        h.set_int_width(stratum_hir::IntWidth::W16);
        // Leave `wchar_type` unset (`None`) to exercise the `int_width == W16` fallback directly.
        let lit_sym = h.intern("A\u{1F600}")?;
        let lit = h.alloc(HirNode::StringLiteral(lit_sym), sp)?;
        h.set_string_literal_encoding(lit, stratum_hir::StringEncoding::Wide);
        h.set_string_literal_units(lit, vec![0x41, 0x1F600]);
        h.set_string_literal_unit_escapes(lit, vec![false, false]);
        ensure(
            h.resolve_string_literal_units(lit, lit_sym) == vec![0x41, 0xD83D, 0xDE00],
            "R-15 resolve_string_literal_units must split UTF-16 surrogates under int_width == W16",
        )?;
        let sz = h.alloc(HirNode::SizeofExpr(lit), sp)?;
        let idx1 = h.alloc(HirNode::IntLiteral(1), sp)?;
        let idx2 = h.alloc(HirNode::IntLiteral(2), sp)?;
        let elem1 = h.alloc(
            HirNode::Index {
                base: lit,
                index: idx1,
            },
            sp,
        )?;
        let elem2 = h.alloc(
            HirNode::Index {
                base: lit,
                index: idx2,
            },
            sp,
        )?;
        let i64_t = h.alloc_type(HirType::Int {
            signed: true,
            width: stratum_hir::IntWidth::W64,
        })?;
        let c_sz = h.alloc(
            HirNode::Cast {
                ty: i64_t,
                operand: sz,
            },
            sp,
        )?;
        let c_e1 = h.alloc(
            HirNode::Cast {
                ty: i64_t,
                operand: elem1,
            },
            sp,
        )?;
        let c_e2 = h.alloc(
            HirNode::Cast {
                ty: i64_t,
                operand: elem2,
            },
            sp,
        )?;
        let u16_t = h.alloc_type(HirType::Int {
            signed: false,
            width: stratum_hir::IntWidth::W16,
        })?;
        let c_e1_u = h.alloc(
            HirNode::Cast {
                ty: u16_t,
                operand: elem1,
            },
            sp,
        )?;
        let c_e2_u = h.alloc(
            HirNode::Cast {
                ty: u16_t,
                operand: elem2,
            },
            sp,
        )?;
        let _ = (c_e1, c_e2);
        let c_e1_64 = h.alloc(
            HirNode::Cast {
                ty: i64_t,
                operand: c_e1_u,
            },
            sp,
        )?;
        let c_e2_64 = h.alloc(
            HirNode::Cast {
                ty: i64_t,
                operand: c_e2_u,
            },
            sp,
        )?;
        let sh16 = h.alloc(HirNode::IntLiteral(16), sp)?;
        let sh32 = h.alloc(HirNode::IntLiteral(32), sp)?;
        let p_sz = h.alloc(
            HirNode::Binary {
                op: stratum_hir::BinaryOp::Shl,
                lhs: c_sz,
                rhs: sh32,
            },
            sp,
        )?;
        let p_e1 = h.alloc(
            HirNode::Binary {
                op: stratum_hir::BinaryOp::Shl,
                lhs: c_e1_64,
                rhs: sh16,
            },
            sp,
        )?;
        let acc1 = h.alloc(
            HirNode::Binary {
                op: stratum_hir::BinaryOp::BitOr,
                lhs: p_sz,
                rhs: p_e1,
            },
            sp,
        )?;
        let acc2 = h.alloc(
            HirNode::Binary {
                op: stratum_hir::BinaryOp::BitOr,
                lhs: acc1,
                rhs: c_e2_64,
            },
            sp,
        )?;
        let ret = h.alloc(HirNode::Return(Some(acc2)), sp)?;
        let body = h.alloc(HirNode::Block(vec![ret]), sp)?;
        let main_sym = h.intern("main")?;
        let func = h.alloc(
            HirNode::Function {
                name: main_sym,
                params: Vec::new(),
                ret: i64_t,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            sp,
        )?;
        let root = h.alloc(HirNode::Module(vec![func]), sp)?;
        h.set_root(root);

        let avr_res_layout = stratum_hir::ResolveLayout {
            pointer_bytes: 2,
            pointer_align: 1,
            max_int_align: 2,
            f128_align: 16,
            int_width: stratum_hir::IntWidth::W16,
        };
        let resolved = stratum_hir::resolve_with_layout(&h, Some(avr_res_layout))?;
        ensure(
            !resolved.has_errors(),
            format!(
                "R-15 16-bit wchar_t sema errors: {:?}",
                resolved.diagnostics()
            ),
        )?;
        let m = HirMirBridge::with_data_layout(DataLayout::avr16()).lower_from_hir(&h)?;
        verify_module(&m)?;
        // sizeof(L"A\U0001F600") == 4 * 2 == 8; surrogates 0xD83D and 0xDE00
        let expected = (8_i128 << 32) | (0xD83D_i128 << 16) | 0xDE00_i128;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(expected),
            "R-15 16-bit wchar_t fallback must emit UTF-16 surrogates (len=4, 0xD83D, 0xDE00)",
        )?;
    }

    // R-16: Un-lowerable address expressions rejected in HIR sema; constexpr CompoundLiteral /
    // &arr[1] / arr + 1 fold cleanly for downstream constexpr bools.
    {
        for bad in [
            "int a, b; long d = &a - &b;",
            "int a, b; long s = (long)&a + (long)&b;",
            "int a; long sh = (long)&a << 64;",
            "int *p = (int *)1234;",
            "int a; constexpr double f = (double)(long)&a;",
            "int a; long g = (long)&a;",
            "int a; struct S { long x; }; struct S g = { (long)&a };",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let res = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
            ensure(
                res.has_errors(),
                format!("R-16 expected HIR sema error for: {bad}"),
            )?;
        }

        let r16_ok = "\
            int arr[4] = { 10, 20, 30, 40 };
            constexpr double d = (double){ 1.5 };
            constexpr bool bd = d;
            constexpr int *p = &arr[1];
            constexpr bool bp = p;
            constexpr int *q = arr + 2;
            constexpr bool bq = q;
            int main(void) {
                return (int)(d * 2.0) + bd * 10 + bp * 100 + bq * 1000 + *p + *q;
            }
        ";
        let h_ok = c23_to_hir(r16_ok, CDataModel::lp64())?;
        let r_ok = stratum_hir::resolve_with_layout(&h_ok, Some(lp64_res_layout))?;
        ensure(
            !r_ok.has_errors(),
            format!("R-16 valid constexpr failed: {:?}", r_ok.diagnostics()),
        )?;
        let m_ok = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h_ok)?;
        verify_module(&m_ok)?;
        // 3 + 10 + 100 + 1000 + 20 + 30 = 1163
        ensure(
            interpret(&m_ok, "main", &[])?.value.as_signed_int() == Some(1163),
            "R-16 valid constexpr evaluation mismatch",
        )?;
    }

    // R-17: Static addresses must not leak into constexpr integers or ICEs via `!`, `(bool)`,
    // `&&`, `||`, or `?:`.
    {
        for bad in [
            "int g; constexpr int a = !&g;",
            "int g; constexpr int b = (bool)&g;",
            "int g; constexpr int c = &g && 1;",
            "int g; constexpr int d = &g ? 10 : 20;",
            "int g; enum { E = !&g };",
            "int g; constexpr int e = 0 && (bool)&g;",
            "int g; constexpr int f = 1 || !&g;",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let res = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
            ensure(
                res.has_errors(),
                format!("R-17 expected HIR sema error for: {bad}"),
            )?;
        }
    }

    // R-18: Pointer subtraction rank shapes, ternary pointer rank shapes, and relational
    // comparisons rejecting function pointers and nullptr.
    {
        for bad in [
            "long f(long *a, long long *b) { return a - b; }",
            "long f(float *a, _Decimal32 *b) { return a - b; }",
            "int f(void (*a)(void), void (*b)(void)) { return a < b; }",
            "int f(void) { return nullptr < nullptr; }",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let res = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
            ensure(
                res.has_errors(),
                format!("R-18 expected HIR sema error for: {bad}"),
            )?;
        }

        // Verify ternary fallback aligns `node_ranks` with `ternary_type` (always operand A
        // for incompatible pointers, never picking operand B's rank shape).
        let r18_ternary = "\
            int test(long *lp, long long *llp, int *ip, float *fp) {
                int a = _Generic(1 ? lp : llp, long *: 1, long long *: 2, default: 0);
                int b = _Generic(1 ? llp : lp, long *: 1, long long *: 2, default: 0);
                int c = _Generic(1 ? ip : fp, int *: 1, float *: 2, default: 0);
                return a * 100 + b * 10 + c;
            }
            int main(void) {
                long l = 0; long long ll = 0; int i = 0; float f = 0.0f;
                return test(&l, &ll, &i, &f);
            }
        ";
        // a=1 (long*), b=2 (long long*), c=1 (int*) => 121
        let h18 = c23_to_hir(r18_ternary, CDataModel::lp64())?;
        let m18 = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h18)?;
        verify_module(&m18)?;
        ensure(
            interpret(&m18, "main", &[])?.value.as_signed_int() == Some(121),
            "R-18 ternary incompatible-pointer fallback must align node_ranks with ternary_type",
        )?;
    }

    // R-19: Taking address of `register` struct members, arrays, or `_Generic`-wrapped vars rejected.
    {
        for bad in [
            "struct S { int x; int arr[2]; }; int *f(void) { register struct S r = { 1, { 2, 3 } }; return &r.x; }",
            "struct S { int x; int arr[2]; }; void *f(void) { register struct S r = { 1, { 2, 3 } }; return &r.arr; }",
            "int *f(void) { register int v = 1; return &_Generic(0, int: v); }",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let res = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
            ensure(
                res.has_errors(),
                format!("R-19 expected HIR sema error for: {bad}"),
            )?;
        }
    }

    // R-20: `_Alignof(s.bf)` diagnosed, and neither `sizeof(s.bf)` nor `_Alignof(s.bf)` folds into
    // `const_values` or enum ICEs.
    {
        for bad in [
            "struct S { int bf : 3; } s; enum { A = _Alignof(s.bf) };",
            "struct S { int bf : 3; } s; enum { B = sizeof(s.bf) };",
            "struct S { int bf : 3; }; int f(struct S s) { return (int)_Alignof(s.bf); }",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let res = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
            ensure(
                res.has_errors(),
                format!("R-20 expected HIR sema error for: {bad}"),
            )?;
        }
    }

    // R-21: Sibling scopes reusing the same `HirTypeId` (`HirType::Named(A)`) for distinct VLA
    // typedefs must resolve and lower accurately to MIR.
    {
        let mut h = HirContext::new();
        let sp = Span::new(FileId::from_raw(0), 0, 1);
        let i32_t = h.alloc_type(HirType::Int {
            signed: true,
            width: stratum_hir::IntWidth::W32,
        })?;
        let sym_n = h.intern("n")?;
        let sym_a = h.intern("A")?;
        let sym_s1 = h.intern("s1")?;
        let sym_s2 = h.intern("s2")?;
        let sym_main = h.intern("main")?;
        let shared_named_a = h.alloc_type(HirType::Named(sym_a))?;

        let n_ref_1 = h.alloc(HirNode::Name(sym_n), sp)?;
        let n_ref_2 = h.alloc(HirNode::Name(sym_n), sp)?;
        let one = h.alloc(HirNode::IntLiteral(1), sp)?;
        let n_plus_1 = h.alloc(
            HirNode::Binary {
                op: stratum_hir::BinaryOp::Add,
                lhs: n_ref_2,
                rhs: one,
            },
            sp,
        )?;
        let vla_1 = h.alloc_type(HirType::Array {
            element: i32_t,
            length: None,
        })?;
        h.set_array_length_expr(vla_1, n_ref_1);
        let vla_2 = h.alloc_type(HirType::Array {
            element: i32_t,
            length: None,
        })?;
        h.set_array_length_expr(vla_2, n_plus_1);
        let td_1 = h.alloc(
            HirNode::TypeAlias {
                name: sym_a,
                ty: vla_1,
            },
            sp,
        )?;
        let sz_1 = h.alloc(HirNode::SizeofType(shared_named_a), sp)?;
        let cast_1 = h.alloc(
            HirNode::Cast {
                ty: i32_t,
                operand: sz_1,
            },
            sp,
        )?;
        let z_s1 = h.alloc(HirNode::IntLiteral(0), sp)?;
        let var_s1 = h.alloc(
            HirNode::Var {
                name: sym_s1,
                ty: i32_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(z_s1)),
            },
            sp,
        )?;
        let z_s2 = h.alloc(HirNode::IntLiteral(0), sp)?;
        let var_s2 = h.alloc(
            HirNode::Var {
                name: sym_s2,
                ty: i32_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(z_s2)),
            },
            sp,
        )?;
        let s1_ref_l = h.alloc(HirNode::Name(sym_s1), sp)?;
        let assign_s1 = h.alloc(
            HirNode::Assign {
                op: None,
                target: s1_ref_l,
                value: cast_1,
            },
            sp,
        )?;
        let es1 = h.alloc(HirNode::ExprStmt(Some(assign_s1)), sp)?;
        let blk1 = h.alloc(HirNode::Block(vec![td_1, es1]), sp)?;

        let td_2 = h.alloc(
            HirNode::TypeAlias {
                name: sym_a,
                ty: vla_2,
            },
            sp,
        )?;
        let sz_2 = h.alloc(HirNode::SizeofType(shared_named_a), sp)?;
        let cast_2 = h.alloc(
            HirNode::Cast {
                ty: i32_t,
                operand: sz_2,
            },
            sp,
        )?;
        let s2_ref_l = h.alloc(HirNode::Name(sym_s2), sp)?;
        let assign_s2 = h.alloc(
            HirNode::Assign {
                op: None,
                target: s2_ref_l,
                value: cast_2,
            },
            sp,
        )?;
        let es2 = h.alloc(HirNode::ExprStmt(Some(assign_s2)), sp)?;
        let blk2 = h.alloc(HirNode::Block(vec![td_2, es2]), sp)?;

        let s1_r = h.alloc(HirNode::Name(sym_s1), sp)?;
        let s2_r = h.alloc(HirNode::Name(sym_s2), sp)?;
        let c100 = h.alloc(HirNode::IntLiteral(100), sp)?;
        let s1_scaled = h.alloc(
            HirNode::Binary {
                op: stratum_hir::BinaryOp::Mul,
                lhs: s1_r,
                rhs: c100,
            },
            sp,
        )?;
        let sum = h.alloc(
            HirNode::Binary {
                op: stratum_hir::BinaryOp::Add,
                lhs: s1_scaled,
                rhs: s2_r,
            },
            sp,
        )?;
        let ret = h.alloc(HirNode::Return(Some(sum)), sp)?;
        let lit3 = h.alloc(HirNode::IntLiteral(3), sp)?;
        let var_n = h.alloc(
            HirNode::Var {
                name: sym_n,
                ty: i32_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(lit3)),
            },
            sp,
        )?;
        let body = h.alloc(
            HirNode::Block(vec![var_n, var_s1, var_s2, blk1, blk2, ret]),
            sp,
        )?;
        let func = h.alloc(
            HirNode::Function {
                name: sym_main,
                params: Vec::new(),
                ret: i32_t,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            sp,
        )?;
        let root = h.alloc(HirNode::Module(vec![func]), sp)?;
        h.set_root(root);

        let m21 = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h)?;
        verify_module(&m21)?;
        // n=3 => s1=12, s2=16 => 12*100 + 16 = 1216
        ensure(
            interpret(&m21, "main", &[])?.value.as_signed_int() == Some(1216),
            "R-21 shared HirTypeId across sibling VLA typedef scopes must evaluate to 1216",
        )?;
    }

    // R-22: Block-scope function prototype raises back to valid C without error.
    {
        let r22_src = "\
            int helper(int x) { return x + 41; }
            int main(void) {
                int helper(int x);
                return helper(1);
            }
        ";
        let h22 = c23_to_hir(r22_src, CDataModel::lp64())?;
        let raised22 = stratum_c_bridge::raise(&h22)?;
        assert_c_eval_all(&raised22, "main", &[], 42)?;
    }

    // R-23: Function-typedef declarations preserve parameter names and per-parameter hoisted defs.
    {
        let r23_src = "\
            typedef int F(int n, int a[n]);
            F foo;
            int foo(int n, int a[n]) { return a[n - 1]; }
            typedef int G(enum E { K = 1 } e);
            G bar;
            int main(void) {
                int arr[3] = { 10, 20, 42 };
                return foo(3, arr);
            }
        ";
        let h23 = c23_to_hir(r23_src, CDataModel::lp64())?;
        let res23 = stratum_hir::resolve_with_layout(&h23, Some(lp64_res_layout))?;
        ensure(
            !res23.has_errors(),
            format!(
                "R-23 typedef function decl sema errors: {:?}",
                res23.diagnostics()
            ),
        )?;
        let raised23 = stratum_c_bridge::raise(&h23)?;
        ensure(
            raised23.contains("typedef int F(int n, int a[n]);")
                && raised23.contains("F foo;")
                && raised23.contains("typedef int G(enum")
                && raised23.contains("K = 1")
                && raised23.contains("G bar;"),
            format!(
                "R-23 raised C must preserve typedef decls, param names, and hoisted enum:\n{raised23}"
            ),
        )?;
        assert_c_eval_all(r23_src, "main", &[], 42)?;
        assert_c_eval_all(&raised23, "main", &[], 42)?;
    }

    // R-24: `_Static_assert`/`static_assert` across file, block, and struct scopes.
    {
        let r24_ok = "\
            _Static_assert(1, \"file ok\");
            static_assert(sizeof(int) == 4);
            struct S {
                int x;
                _Static_assert(sizeof(int) == 4, \"struct ok\");
                static_assert(2 + 2 == 4);
            };
            int main(void) {
                _Static_assert(1, \"block ok\");
                static_assert(sizeof(struct S) >= 4);
                return 42;
            }
        ";
        let h24 = c23_to_hir(r24_ok, CDataModel::lp64())?;
        let res24 = stratum_hir::resolve_with_layout(&h24, Some(lp64_res_layout))?;
        ensure(
            !res24.has_errors(),
            format!("R-24 valid static_assert failed: {:?}", res24.diagnostics()),
        )?;
        let m24 = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h24)?;
        verify_module(&m24)?;
        ensure(
            interpret(&m24, "main", &[])?.value.as_signed_int() == Some(42),
            "R-24 valid static_assert evaluation mismatch",
        )?;
        let raised24 = stratum_c_bridge::raise(&h24)?;
        ensure(
            raised24.contains("_Static_assert"),
            format!("R-24 raised C should retain _Static_assert:\n{raised24}"),
        )?;

        for bad_sa in [
            "_Static_assert(0, \"file fail\");",
            "int main(void) { _Static_assert(0, \"block fail\"); return 0; }",
            "struct Bad { int x; _Static_assert(0, \"struct fail\"); };",
            "int g; int main(void) { _Static_assert(g, \"non-const\"); return 0; }",
        ] {
            let h_bad = c23_to_hir(bad_sa, CDataModel::lp64())?;
            let res_bad = stratum_hir::resolve_with_layout(&h_bad, Some(lp64_res_layout))?;
            ensure(
                res_bad.has_errors(),
                format!("R-24 failing static_assert must error in sema: {bad_sa}"),
            )?;
        }
    }

    // R-25: C23 `typeof`, `typeof_unqual`, `_BitInt(N)`, `_Complex`, `_Imaginary` emit explicit
    // lowering error diagnostics instead of silently mislowering to `i32`/real floats.
    {
        for unsupported in [
            "double d = 3.5; typeof(d) x = d;",
            "const double d = 3.5; typeof_unqual(d) x = d;",
            "_BitInt(8) b = 1;",
            "_Complex double z = 1.0;",
            "_Imaginary double im = 1.0;",
        ] {
            let res = parse_lower_c(unsupported, Dialect::C23, CDataModel::lp64())?;
            ensure(
                res.has_errors(),
                format!("R-25 unsupported type specifier must emit lowering error: {unsupported}"),
            )?;
        }
    }

    // R-26: Duplicate and conflicting storage-class specifiers diagnosed in C bridge lowering,
    // while valid C11/C23 combinations (`static _Thread_local`, `extern _Thread_local`,
    // `static constexpr`, `auto constexpr`, `register constexpr`) pass cleanly.
    {
        for bad_sc in [
            "static extern int g = 1;",
            "typedef static int T;",
            "int f(void) { auto static int y = 2; return y; }",
            "static static int z = 3;",
            "typedef typedef int U;",
            "extern constexpr int c = 1;",
        ] {
            let res = parse_lower_c(bad_sc, Dialect::C23, CDataModel::lp64())?;
            ensure(
                res.has_errors(),
                format!("R-26 invalid storage-class combination must error: {bad_sc}"),
            )?;
        }

        let ok_sc = "\
            extern _Thread_local int tls_ext;
            static _Thread_local int tls_stat = 5;
            static constexpr int c_stat = 10;
            int main(void) {
                auto constexpr int c_auto = 12;
                register constexpr int c_reg = 15;
                return tls_stat + c_stat + c_auto + c_reg;
            }
        ";
        let h_sc = c23_to_hir(ok_sc, CDataModel::lp64())?;
        let r_sc = stratum_hir::resolve_with_layout(&h_sc, Some(lp64_res_layout))?;
        ensure(
            !r_sc.has_errors(),
            format!(
                "R-26 valid storage-class combinations failed: {:?}",
                r_sc.diagnostics()
            ),
        )?;
        let m_sc = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h_sc)?;
        verify_module(&m_sc)?;
        ensure(
            interpret(&m_sc, "main", &[])?.value.as_signed_int() == Some(42),
            "R-26 valid storage-class evaluation mismatch",
        )?;
    }

    // R-27: `sizeof (type-name){ ... }` and C23 `alignof (type-name){ ... }` compound literals.
    {
        let r27_src = "\
            int main(void) {
                int a = (int)sizeof (int[4]){ 1, 2, 3, 4 };
                int b = (int)sizeof (struct S { int a; }){ 1 }.a;
                int c = (int)alignof (int[4]){ 1 };
                return a * 100 + b * 10 + c;
            }
        ";
        // 16*100 + 4*10 + 4 = 1644
        let h27 = c23_to_hir(r27_src, CDataModel::lp64())?;
        let m27 = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h27)?;
        verify_module(&m27)?;
        ensure(
            interpret(&m27, "main", &[])?.value.as_signed_int() == Some(1644),
            "R-27 sizeof/alignof compound literal must evaluate to 1644",
        )?;
    }

    // R-28: Inline tag definitions pinned to their defining occurrence, not earlier forward refs.
    {
        let r28_src = "\
            int main(void) {
                int n = (int)sizeof(struct S *)
                      + (int)sizeof(enum { K = 4 })
                      + (int)sizeof(struct S { int a[K]; });
                return n;
            }
        ";
        // LP64: 8 + 4 + 16 = 28
        let h28 = c23_to_hir(r28_src, CDataModel::lp64())?;
        let raised28 = stratum_c_bridge::raise(&h28)?;
        assert_c_eval_all(r28_src, "main", &[], 28)?;
        assert_c_eval_all(&raised28, "main", &[], 28)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive end-to-end regression coverage for batch 3 round 2 findings R-3 through R-15"
)]
fn review_batch3_round2_c_hir_mir_regressions() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_c_lexer::Dialect;
    let lp64_res_layout = DataLayout::lp64().hir_resolve_layout();
    let c23_to_hir = |src: &str, dm: CDataModel| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("r2.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        ensure(
            !lexed.has_errors(),
            format!("lex errors: {:?}", lexed.diagnostics),
        )?;
        let fin =
            stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize errors: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(&fin.tokens, interner, Dialect::C23)?;
        ensure(
            !parsed.has_errors(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let res = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
        ensure(
            !res.has_errors(),
            format!(
                "unexpected C23 lowering errors for `{src}`: {:?}",
                res.diagnostics
            ),
        )?;
        Ok(res.hir)
    };

    let eval_c23_o012 = |src: &str, expected: i128| -> TestResult {
        let h = c23_to_hir(src, CDataModel::lp64())?;
        let r = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
        ensure(
            !r.has_errors(),
            format!("unexpected C23 sema errors: {:?}", r.diagnostics()),
        )?;
        let base = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h)?;
        verify_module(&base)?;
        let base_text = base.dump();
        for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&base_text)?;
            let mut pm = PassManager::for_level(level);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            verify_module(&m)?;
            let res = interpret(&m, "main", &[])?;
            ensure(
                res.value.as_signed_int() == Some(expected),
                format!(
                    "mismatch at {level:?}: expected {expected}, got {:?}\nMIR:\n{}",
                    res.value,
                    m.dump_compact()
                ),
            )?;
        }
        Ok(())
    };

    // R-3: Function-typedef declarations preserve lexical scope capture and tag identity.
    {
        let r3_scope = "\
            typedef int Elem;
            typedef int F(Elem x);
            int foo(int x) { return x; }
            int main(void) {
                typedef double Elem;
                F foo;
                return foo(40) + _Generic(foo, int (*)(int): 2, int (*)(double): 99);
            }
        ";
        let h = c23_to_hir(r3_scope, CDataModel::lp64())?;
        let r = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
        ensure(
            !r.has_errors(),
            format!("R-3 lexical scope capture errors: {:?}", r.diagnostics()),
        )?;
        let raised = stratum_c_bridge::raise(&h)?;
        assert_c_eval_all(r3_scope, "main", &[], 42)?;
        assert_c_eval_all(&raised, "main", &[], 42)?;

        let r3_tags = "\
            typedef int F(struct S { int x; } a);
            F foo;
            F foo;
            int main(void) {
                F *fp = foo;
                return fp != 0;
            }
        ";
        let h_tags = c23_to_hir(r3_tags, CDataModel::lp64())?;
        let res_tags = stratum_hir::resolve_with_layout(&h_tags, Some(lp64_res_layout))?;
        ensure(
            !res_tags.has_errors(),
            format!("R-3 tag identity errors: {:?}", res_tags.diagnostics()),
        )?;
        let raised_tags = stratum_c_bridge::raise(&h_tags)?;
        let h_tags2 = c23_to_hir(&raised_tags, CDataModel::lp64())?;
        let res_tags2 = stratum_hir::resolve_with_layout(&h_tags2, Some(lp64_res_layout))?;
        ensure(
            !res_tags2.has_errors(),
            format!(
                "R-3 raised tag identity errors: {:?}\nraised:\n{raised_tags}",
                res_tags2.diagnostics()
            ),
        )?;
    }

    // R-4: `_Static_assert` inside hoisted/inlined records survives raising, and parser collects
    // parameter-scope enumerators inside struct `_Static_assert` conditions.
    {
        let r4_fail = "\
            int main(void) {
                int n = (int)sizeof(struct S { _Static_assert(0, \"boom\"); int x; });
                return n;
            }
        ";
        let h_fail = c23_to_hir(r4_fail, CDataModel::lp64())?;
        let raised_fail = stratum_c_bridge::raise(&h_fail)?;
        ensure(
            raised_fail.contains("_Static_assert"),
            format!("R-4 raised C dropped _Static_assert:\n{raised_fail}"),
        )?;
        let h_fail2 = c23_to_hir(&raised_fail, CDataModel::lp64())?;
        let r_fail2 = stratum_hir::resolve_with_layout(&h_fail2, Some(lp64_res_layout))?;
        ensure(
            r_fail2.has_errors(),
            format!("R-4 raised failing _Static_assert must fail sema:\n{raised_fail}"),
        )?;

        let r4_enum = "\
            int main(void) {
                int n = (int)sizeof(struct A {
                    _Static_assert(sizeof(enum { K = 42 }) > 0, \"ok\");
                    int x;
                });
                return n + K;
            }
        ";
        let h_enum = c23_to_hir(r4_enum, CDataModel::lp64())?;
        let raised_enum = stratum_c_bridge::raise(&h_enum)?;
        assert_c_eval_all(r4_enum, "main", &[], 46)?;
        assert_c_eval_all(&raised_enum, "main", &[], 46)?;

        let r4_param = "\
            typedef double T;
            int f(struct { _Static_assert(sizeof(enum { T = 7 }) > 0, \"ok\"); int m; } s) {
                return (int)((T) - 1) + s.m;
            }
            int main(void) {
                return 0;
            }
        ";
        let h_param = c23_to_hir(r4_param, CDataModel::lp64())?;
        let resolved_param = stratum_hir::resolve_with_layout(&h_param, Some(lp64_res_layout))?;
        ensure(
            !resolved_param.has_errors(),
            format!(
                "R-4 param static_assert enum errors: {:?}",
                resolved_param.diagnostics()
            ),
        )?;
        let m_param =
            HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h_param)?;
        verify_module(&m_param)?;
        let f_id = m_param.find_func("f").ok_or("missing f")?;
        let s_ty = match m_param.ty(m_param.func(f_id).sig) {
            MirType::Func { params, .. } => *params.first().ok_or("missing param")?,
            _ => return Err("expected Func sig".into()),
        };
        let s_arg = InterpValue::Aggregate {
            ty: s_ty,
            elements: vec![InterpValue::i32(36)],
        };
        let res_param = interpret(&m_param, "f", &[s_arg])?;
        ensure(
            res_param.value.as_signed_int() == Some(42),
            format!(
                "R-4 param enum shadow expected 42 ((7 - 1) + 36), got {:?}",
                res_param.value
            ),
        )?;
    }

    // R-5: Selection/iteration substatement block scoping (ISO C11/C23 §6.8.4p3, §6.8.5p5) and
    // C23 labeled declarations inside compound statements (§6.8.1–§6.8.2).
    {
        let r5_src = "\
            int main(void) {
                if (1) (void)sizeof(enum { x = 1 });
                while (0) (void)sizeof(enum { x = 2 });
                do (void)sizeof(enum { x = 3 }); while (0);
                switch (0) (void)sizeof(enum { x = 4 });
                for (int x = 0; x < 1; x++) (void)sizeof(enum { x = 5 });
                if (1) { L1: typedef int x; }
                while (0) { L2: typedef int x; }
                do { L3: typedef int x; } while (0);
                switch (0) { L4: typedef int x; }
                for (int x = 0; x < 1; x++) { L5: typedef int x; }
                int x = 42;
                return x;
            }
        ";
        let h5 = c23_to_hir(r5_src, CDataModel::lp64())?;
        let r5 = stratum_hir::resolve_with_layout(&h5, Some(lp64_res_layout))?;
        ensure(
            !r5.has_errors(),
            format!("R-5 HIR sema errors: {:?}", r5.diagnostics()),
        )?;
        let m5 = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h5)?;
        verify_module(&m5)?;
        ensure(
            interpret(&m5, "main", &[])?.value.as_signed_int() == Some(42),
            "R-5 C23 substatement scoping and compound labeled declarations must evaluate to 42",
        )?;
    }

    // R-6: Static and constexpr pointer casts of `(void *)0` and `nullptr`.
    {
        let r6_src = "\
            static int *p1 = (int *)(void *)0;
            static int *p2 = (int *)nullptr;
            constexpr int *p3 = (int *)nullptr;
            constexpr int *p4 = (int *)(void *)0;
            static int *p5 = 1 ? (int *)0 : (int *)nullptr;
            static int *p6 = 1 ? (int *)0 : (int *)(void *)0;
            int main(void) {
                return (p1 == 0) + (p2 == 0) + (p3 == 0) + (p4 == 0) + (p5 == 0) + (p6 == 0);
            }
        ";
        let h6 = c23_to_hir(r6_src, CDataModel::lp64())?;
        let r6 = stratum_hir::resolve_with_layout(&h6, Some(lp64_res_layout))?;
        ensure(
            !r6.has_errors(),
            format!("R-6 null pointer cast errors: {:?}", r6.diagnostics()),
        )?;
        eval_c23_o012(r6_src, 6)?;
    }

    // R-7: Named `void` parameters in function types are rejected.
    {
        for bad in [
            "int (*fp)(void x);",
            "typedef int F(void x);",
            "int main(void) { return (int)sizeof(int (*)(void x)); }",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let r = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
            ensure(
                r.has_errors(),
                format!("R-7 named void param must error: {bad}"),
            )?;
        }
        let ok = "typedef void V; int (*fp)(V); int main(void) { return fp == 0; }";
        let h_ok = c23_to_hir(ok, CDataModel::lp64())?;
        let r_ok = stratum_hir::resolve_with_layout(&h_ok, Some(lp64_res_layout))?;
        ensure(
            !r_ok.has_errors(),
            format!(
                "R-7 unnamed void typedef param must succeed: {:?}",
                r_ok.diagnostics()
            ),
        )?;
    }

    // R-8: `resolve_static_assert` with `layout == None` rejects layout-independent ICE failures
    // while deferring genuine `sizeof`/`_Alignof`-dependent ICEs.
    {
        for bad in [
            "_Static_assert(1 / 0, \"div0\");",
            "_Static_assert(1 % 0, \"rem0\");",
            "_Static_assert((-2147483647 - 1) / -1, \"ovf\");",
            "_Static_assert(1 << 32, \"shl\");",
            "_Static_assert((int)1e30, \"f2i\");",
            "_Static_assert(sizeof(int) + (1 / 0), \"mixed_div0\");",
            "_Static_assert(sizeof(int) / 0, \"sizeof_div0\");",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let r = stratum_hir::resolve(&h)?;
            ensure(
                r.has_errors(),
                format!("R-8 layout-free static_assert must error: {bad}"),
            )?;
        }
        for ok in [
            "_Static_assert(sizeof(int) == 4, \"layout_dep\");",
            "_Static_assert(1 ? 1 : (1 / 0), \"uneval\");",
            "_Static_assert(sizeof(int) ? 1 : (1 / 0), \"layout_cond\");",
        ] {
            let h = c23_to_hir(ok, CDataModel::lp64())?;
            let r = stratum_hir::resolve(&h)?;
            ensure(
                !r.has_errors(),
                format!(
                    "R-8 valid layout-free static_assert errored ({ok}): {:?}",
                    r.diagnostics()
                ),
            )?;
        }
    }

    // R-9: Static initializer binary ops reject div/rem by zero and bad shifts from float-folded operands.
    {
        for bad in [
            "static int x = 1 / (1.5 == 2.5);",
            "static int y = 1 % (int)(1.5 - 1.5);",
            "static int z = 1 << (int)(20.0 + 20.0);",
            "static int w = 1 / (int){ 0 };",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let r = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
            ensure(
                r.has_errors(),
                format!("R-9 invalid arithmetic const binary must error: {bad}"),
            )?;
        }
        let ok = "static int ok = 1 + (1.5 == 1.5); int main(void) { return ok; }";
        assert_c_eval_all(ok, "main", &[], 2)?;
    }

    // R-10: File-scope `CompoundLiteral` enforces constant initializers even outside `Var` inits.
    {
        for bad in [
            "int x = 1; int a[sizeof((int[]){ x, 2 })];",
            "int x = 1; _Static_assert(sizeof((int){ x }) == 4, \"\");",
            "int x = 1; int a = (int)sizeof((int){ x });",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let r = stratum_hir::resolve_with_layout(&h, Some(lp64_res_layout))?;
            ensure(
                r.has_errors(),
                format!("R-10 non-const file-scope compound literal must error: {bad}"),
            )?;
        }
        let dup_check = "int x = 1; int y = (int){ x };";
        let h_dup = c23_to_hir(dup_check, CDataModel::lp64())?;
        let r_dup = stratum_hir::resolve_with_layout(&h_dup, Some(lp64_res_layout))?;
        ensure(
            r_dup.diagnostics().len() == 1,
            format!(
                "R-10 expected 1 non-duplicate diagnostic, got: {:?}",
                r_dup.diagnostics()
            ),
        )?;
        let ok = "int a = (int)sizeof((int){ 42 }); int main(void) { return a; }";
        assert_c_eval_all(ok, "main", &[], 4)?;
    }

    // R-11: Immediate float casts in ICEs unwrap `_Generic` and resolve C23 `constexpr` floats.
    {
        let r11_src = "\
            _Static_assert((int)_Generic(1, int: 3.5) == 3, \"gen\");
            enum { A = (int)_Generic(1, int: 3.5) };
            constexpr double D = 3.5;
            _Static_assert((int)D == 3, \"ce\");
            _Static_assert((int)-D == -3, \"neg_ce\");
            enum { B = (int)D };
            int arr[(int)D];
            int main(void) {
                return A + B + (int)(sizeof(arr) / sizeof(int));
            }
        ";
        let h11 = c23_to_hir(r11_src, CDataModel::lp64())?;
        let r11 = stratum_hir::resolve_with_layout(&h11, Some(lp64_res_layout))?;
        ensure(
            !r11.has_errors(),
            format!("R-11 immediate float ICE errors: {:?}", r11.diagnostics()),
        )?;
        eval_c23_o012(r11_src, 9)?;
    }

    // R-12: MIR -> HIR -> MIR roundtrip of relational pointer comparison on function-pointer params.
    {
        let r12_src = "\
            int cmp_fp(void (*a)(void), void (*b)(void)) {
                return (char *)a < (char *)b;
            }
            void f1(void) {}
            void f2(void) {}
            int main(void) {
                return cmp_fp(f1, f2) + cmp_fp(f2, f1);
            }
        ";
        let h12 = c23_to_hir(r12_src, CDataModel::lp64())?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let m12 = bridge.lower_from_hir(&h12)?;
        verify_module(&m12)?;
        let raised12 = bridge.raise_to_hir(&m12)?;
        let res12 = stratum_hir::resolve_with_layout(&raised12, Some(lp64_res_layout))?;
        ensure(
            !res12.has_errors(),
            format!("R-12 raised HIR sema errors: {:?}", res12.diagnostics()),
        )?;
        let relowered12 = bridge.lower_from_hir(&raised12)?;
        verify_module(&relowered12)?;
        let v1 = interpret(&m12, "main", &[])?.value.as_signed_int();
        let v2 = interpret(&relowered12, "main", &[])?.value.as_signed_int();
        ensure(
            v1 == Some(1) && v2 == Some(1),
            format!("R-12 roundtrip eval mismatch: orig={v1:?}, relowered={v2:?}"),
        )?;
    }

    // R-13: Outer dimension side effects on multi-dimensional VLA parameters are preserved.
    {
        let r13_src = "\
            int count = 0;
            int bump(int x) { count += x; return x; }
            int f(int n, int a[bump(2)][n]) {
                return (int)sizeof(*a) + count * 100;
            }
            int main(void) {
                int buf[6] = { 0 };
                return f(3, (int (*)[3])buf);
            }
        ";
        // sizeof(*a) = 3 * 4 = 12, count = 2 -> 212
        assert_c_eval_all(r13_src, "main", &[], 212)?;
    }

    // R-14: Pointer-to-VLA indexing/arithmetic/inc-dec/compound-assign, multi-dim VLAs,
    // `sizeof(int[2][n])`, and `sizeof(*(c ? p : 0))` null-pointer ternary branches.
    {
        let r14_src = "\
            int f_idx(int n, int a[][n]) { return a[1][2]; }
            int f_inc(int n, int (*p)[n]) { return (int)sizeof(*(++p)) + (*p)[0]; }
            int f_diff(int n, int (*p)[n]) { return (int)((p + 2) - p); }
            int f_cassign(int n, int (*p)[n]) { p += 1; return (int)sizeof(*p) + (*p)[1]; }
            int f_local2d(int n, int m) {
                int a[n][m];
                a[1][2] = 7;
                return (int)sizeof(a) + (int)sizeof(a[0]) + a[1][2];
            }
            int f_sizeof_type(int n) { return (int)sizeof(int[2][n]); }
            int f_tern_null(int n, int c, int (*p)[n]) { return (int)sizeof(*(c ? p : 0)); }
            int f_cast_idx(int n, int *buf) { return ((int (*)[n])buf)[1][2]; }
            int f_cast_tern_null(int n, int c, int *buf) {
                return (int)sizeof(*(c ? (int (*)[n])buf : 0));
            }
            int f_local_mixed(int n) {
                int a[2][n];
                a[1][n - 1] = 17;
                return (int)sizeof(a) + a[1][n - 1];
            }
            int f_3d(int m, int n, int a[][m][n]) { return a[1][0][1]; }
            int main(void) {
                int buf[6] = { 10, 20, 30, 40, 50, 60 };
                int (*p)[3] = (int (*)[3])buf;
                int r1 = f_idx(3, p);             // 60
                int r2 = f_inc(3, p);             // 12 + 40 = 52
                int r3 = f_diff(3, p);            // 2
                int r4 = f_cassign(3, p);         // 12 + 50 = 62
                int r5 = f_local2d(2, 3);         // 24 + 12 + 7 = 43
                int r6 = f_sizeof_type(3);        // 24
                int r7 = f_tern_null(3, 1, p);    // 12
                int r8 = f_tern_null(3, 0, p);    // 12
                int r9 = f_cast_idx(3, buf);      // 60
                int r10 = f_cast_tern_null(3, 0, buf); // 12
                int r11 = f_local_mixed(3);       // 24 + 17 = 41
                int buf8[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
                int r12 = f_3d(2, 2, (int (*)[2][2])buf8); // 6
                return r1 + r2 + r3 + r4 + r5 + r6 + r7 + r8 + r9 + r10 + r11 + r12;
            }
        ";
        // 60 + 52 + 2 + 62 + 43 + 24 + 12 + 12 + 60 + 12 + 41 + 6 = 386
        eval_c23_o012(r14_src, 386)?;
    }

    // R-15: Static/`constexpr` evaluator supports file-scope scalar `CompoundLiteral`
    // subexpressions and aggregate `Ternary` expressions.
    {
        let r15_src = "\
            double g1 = (double){ 1.5 } + 2.5;
            double g2 = -(double){ 1.5 };
            _Decimal128 g3 = (_Decimal128){ 1.5dl } + 1.0dl;
            int g4 = ((double){ 1.5 } == 1.5);
            _Bool g5 = !(double){ 0.0 };
            int g6 = (int){ 5 } + 1;
            struct P { int x; int y; };
            struct P g7 = (1 ? (struct P){ 1, 2 } : (struct P){ 3, 4 });
            constexpr struct P cp = { 10, 20 };
            struct P g8 = (0 ? (struct P){ 1, 2 } : cp);
            int main(void) {
                int s1 = (int)(g1 * 2.0);   // 8
                int s2 = (int)(g2 * -2.0);  // 3
                int s3 = (int)(g3 + 0.5dl); // 3
                return s1 + s2 + s3 + g4 + g5 + g6 + g7.x + g7.y + g8.x + g8.y;
            }
        ";
        // 8 + 3 + 3 + 1 + 1 + 6 + 1 + 2 + 10 + 20 = 55
        eval_c23_o012(r15_src, 55)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "consolidated batch 3 round 3 VLA and C lowering regression suite"
)]
fn review_batch3_round3_vla_and_c_regressions() -> TestResult {
    let eval_c23_o012 = |src: &str, expected: i128| -> TestResult {
        let h = c_to_hir(src)?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let base = bridge.lower_from_hir(&h)?;
        verify_module(&base)?;
        let base_text = base.dump();
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&base_text)?;
            let mut pm = PassManager::for_level(lvl);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("expected {expected} at {lvl:?}, got {got:?} for:\n{src}"),
            )?;
        }
        Ok(())
    };

    // R-4: `constexpr` pointer and bool initializers with `&p->y`.
    {
        let r4_src = "\
            struct S { int x; int y; };
            struct S g = { 10, 32 };
            constexpr struct S *p = &g;
            constexpr int *q = &p->y;
            constexpr bool b = (&p->y != nullptr);
            int main(void) {
                return *q + (b ? 10 : 0);
            }
        ";
        eval_c23_o012(r4_src, 42)?;
    }

    // R-5: Designated, brace-elided, multi-level, and anonymous-struct static initializers must
    // reject address-carrying integer casts, and implicit float-to-int static initializers must
    // validate non-finite / out-of-range values via `cast_const_float_to_int`.
    {
        for bad in [
            "int g; double d[1] = { [0] = (long)&g };",
            "int g; long a[1] = { [0] = (long)&g };",
            "int g; struct S { double d; }; struct S a[1] = { (long)&g };",
            "int g; struct Inner { long x; }; struct Outer { struct Inner a[2]; }; struct Outer o = { .a[0].x = (long)&g };",
            "int g; struct A { struct { long x; }; }; struct A a = { .x = (long)&g };",
            "static int x = 1.0 / 0.0;",
            "static int y = 1e30;",
            "enum E { A = 1 }; static enum E e = 1e30;",
            "static int a[1] = { [0] = 1.0 / 0.0 };",
            "struct S { int x; }; static struct S s = { 1e30 };",
        ] {
            let h = c_to_hir(bad)?;
            let res = stratum_hir::resolve_with_layout(
                &h,
                Some(DataLayout::lp64().hir_resolve_layout_for(&h)),
            )?;
            ensure(
                res.has_errors(),
                format!("R-5 expected HIR sema error for: {bad}"),
            )?;
        }

        // Valid implicit float-to-int, float-to-_Bool (including inf), and pointer arithmetic casts
        // must remain accepted and evaluate properly.
        let r5_ok = "\
            int g[4] = { 10, 20, 30, 40 };
            static int ok_i = 3.5;
            static _Bool ok_b = 1.0 / 0.0;
            static int *ok_p = (int *)((long)&g[0] + 4);
            int main(void) {
                return ok_i + ok_b + *ok_p;
            }
        ";
        eval_c23_o012(r5_ok, 24)?;
    }

    // R-6: Ternary expressions combining a pointer-to-VLA with a null pointer constant must not
    // miscompile `sizeof` to `0` or trap on division-by-zero during pointer subtraction.
    {
        let r6_src = "\
            int f_sizeof_comma(int n, void *buf) {
                return (int)sizeof(*(0 ? (0, (int (*)[n])buf) : (void *)0));
            }
            int f_sizeof_add(int n, void *buf) {
                return (int)sizeof(*(0 ? ((int (*)[n])buf + 1) : (void *)0));
            }
            int f_sizeof_nested(int n, void *buf) {
                return (int)sizeof(*(0 ? (1 ? (int (*)[n])buf : (void *)0) : (void *)0));
            }
            int f_null_sub_dom(int n, int (*p)[n]) {
                return (int)((0 ? p : (void *)0) - (0 ? p : (void *)0));
            }
            int f_null_sub_cast(int n, void *buf) {
                return (int)((0 ? (0, (int (*)[n])buf) : (void *)0)
                    - (0 ? (0, (int (*)[n])buf) : (void *)0));
            }
            int main(void) {
                int buf[12] = { 0 };
                int (*p)[3] = (int (*)[3])buf;
                int s1 = f_sizeof_comma(3, buf);   // 12
                int s2 = f_sizeof_add(4, buf);     // 16
                int s3 = f_sizeof_nested(5, buf);  // 20
                int d1 = f_null_sub_dom(3, p);     // 0
                int d2 = f_null_sub_cast(3, buf);  // 0
                return s1 + s2 + s3 + d1 + d2;
            }
        ";
        eval_c23_o012(r6_src, 48)?;
    }

    // R-7: Variably modified types beyond direct `T (*p)[n]` (`int (**pp)[n]`, `int (*arr[2])[n]`,
    // nested typedefs, `(*pp)++`, `sizeof(**pp)`, `int (*a[k])[n]`).
    {
        let r7_src = "\
            int f_ptr_ptr(int n, int (*p)[n]) {
                int (**pp)[n] = &p;
                int v1 = (*pp)[1][0];
                int sz = (int)sizeof(**pp);
                (*pp)++;
                int v2 = (*pp)[0][1];
                return v1 + v2 + sz;
            }
            int f_arr_of_ptr(int n, int (*p)[n]) {
                int (*arr[2])[n] = { p, p + 1 };
                int v1 = arr[0][1][0];
                int v2 = arr[1][0][1];
                int sz = (int)sizeof(*arr[0]);
                return v1 + v2 + sz;
            }
            int f_typedef_vm(int n, int (*p)[n]) {
                typedef int (*RowPtr)[n];
                RowPtr *pp = &p;
                RowPtr arr[2] = { p, p + 1 };
                return (*pp)[1][0] + arr[1][0][2];
            }
            int f_vla_of_ptr_to_vla(int n, int (*p)[n]) {
                int (*a[n])[n];
                a[0] = p;
                a[1] = p + 1;
                return a[0][1][0] + a[1][0][2];
            }
            int main(void) {
                int buf[6] = { 1, 2, 3, 10, 20, 30 };
                int (*p)[3] = (int (*)[3])buf;
                int r1 = f_ptr_ptr(3, p);          // 10 + 20 + 12 = 42
                int r2 = f_arr_of_ptr(3, p);       // 10 + 20 + 12 = 42
                int r3 = f_typedef_vm(3, p);       // 10 + 30 = 40
                int r4 = f_vla_of_ptr_to_vla(3, p);// 10 + 30 = 40
                return r1 + r2 + r3 + r4;
            }
        ";
        eval_c23_o012(r7_src, 164)?;
    }

    // R-10: Valid `register` parameter lowers and runs cleanly, while `&param` fails HIR sema.
    {
        let r10_ok = "\
            int f(register int x) { return x + 1; }
            int main(void) { return f(41); }
        ";
        eval_c23_o012(r10_ok, 42)?;

        let r10_bad = "int f(register int x) { int *p = &x; return *p; }";
        let h = c_to_hir(r10_bad)?;
        let res = stratum_hir::resolve(&h)?;
        ensure(
            res.has_errors(),
            "R-10 expected HIR sema error when taking address of register parameter",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers end-to-end C/HIR/MIR differential regressions R-2, R-3, R-4, and R-15 across O0/O1/O2"
)]
fn review_batch3_round4_c_hir_mir_regressions() -> TestResult {
    let parse_and_lower_c23 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b3r4.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize errors: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower(&parsed.ast)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };
    let eval_c23_o012 = |src: &str, expected: i128| -> TestResult {
        let hir = parse_and_lower_c23(src)?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = bridge.lower_from_hir(&hir)?;
            verify_module(&m)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("expected {expected}, got {got:?} at {lvl:?} for:\n{src}"),
            )?;
        }
        Ok(())
    };

    // R-2: `lower_ternary` must not evaluate the untaken branch's VLA bound expression inside the
    // taken non-VLA branch (side effects, guarded NULL deref, and `n == 0` NULL - NULL).
    {
        let r2_src = "\
            int test_side_effect_lhs(void) {
                int buf[4] = { 0 };
                int k = 0;
                void *p = 0 ? (int (*)[++k])buf : (void *)0;
                return k + (p != (void *)0);
            }
            int test_side_effect_rhs(void) {
                int buf[4] = { 0 };
                int k = 0;
                void *p = 1 ? (void *)0 : (int (*)[++k])buf;
                return k + (p != (void *)0);
            }
            int test_side_effect_taken(void) {
                int buf[4] = { 0 };
                int k = 0;
                void *p = 1 ? (int (*)[++k])buf : (void *)0;
                return k * 10 + (p != (void *)0);
            }
            int test_guarded_null(int *np) {
                int buf[4] = { 0 };
                void *p = np ? (int (*)[*np])buf : (void *)0;
                return p != (void *)0;
            }
            int test_null_sub_zero(int c, int n) {
                int buf[4] = { 0 };
                return (int)((c ? (int (*)[n])buf : (void *)0)
                    - (c ? (int (*)[n])buf : (void *)0));
            }
            int test_sizeof_still_evals(int n) {
                int buf[4] = { 0 };
                return (int)sizeof(*(0 ? (int (*)[n])buf : (void *)0));
            }
            int main(void) {
                int n = 2;
                int a = test_side_effect_lhs();       // 0
                int b = test_side_effect_rhs();       // 0
                int c = test_side_effect_taken();     // 11
                int d = test_guarded_null((int *)0);  // 0
                int e = test_guarded_null(&n);        // 1
                int f = test_null_sub_zero(0, 0);     // 0
                int g = test_sizeof_still_evals(3);   // 12
                return a + b + c + d + e + f + g;
            }
        ";
        eval_c23_o012(r2_src, 24)?;
    }

    // R-3: Pointer-to-array ternary differing in array-element qualifiers preserves composite
    // rank shape (runtime VLA sizing, pointer indexing, and compile-time ICE `_Static_assert`).
    {
        let r3_src = "\
            int f_vla(int c, int n, const int (*b)[], int (*a)[n]) {
                return (int)sizeof(*(c ? b : a)) + (c ? b : a)[1][0];
            }
            int f_ice(int c, int n, const int (*b)[n], int (*a)[3]) {
                _Static_assert(sizeof(*(c ? b : a)) == 3 * sizeof(int), \"\");
                return (int)sizeof(*(c ? b : a));
            }
            int main(void) {
                int buf[6] = { 1, 2, 3, 40, 50, 60 };
                int (*a)[3] = (int (*)[3])buf;
                const int (*b)[] = (const int (*)[])buf;
                return f_vla(0, 3, b, a) + f_vla(1, 3, b, a) + f_ice(0, 3, (const int (*)[3])buf, a);
            }
        ";
        eval_c23_o012(r3_src, 116)?;
    }

    // R-4: Valid C23 `constexpr` pointer subtraction and pointer-equality ternary lower and execute
    // cleanly across all opt levels, while invalid non-zero integer pointer initializers are
    // rejected by HIR sema before MIR lowering.
    {
        let r4_src = "\
            int arr[4] = { 10, 20, 30, 40 };
            constexpr int *p = &arr[2];
            constexpr int *q = p - 1;
            int g = 22;
            constexpr int *gp = (&g == &g) ? &g : nullptr;
            static int *p0 = 0;
            static int *p1 = nullptr;
            static int *p2 = (void *)0;
            constexpr int *p3 = {};
            int main(void) {
                return *q + *gp + (p0 != 0) + (p1 != 0) + (p2 != 0) + (p3 != 0);
            }
        ";
        eval_c23_o012(r4_src, 42)?;

        for bad_ptr_init in [
            "static int *p = 1;",
            "constexpr int *q = 1;",
            "static int *p = { 1 };",
            "int g; static int *p = 0 ? &g : 1;",
            "static int *p = (int *)1;",
        ] {
            let h = parse_and_lower_c23(bad_ptr_init)?;
            let res = stratum_hir::resolve(&h)?;
            ensure(
                res.has_errors(),
                format!(
                    "R-4 invalid static/constexpr pointer init must fail sema: `{bad_ptr_init}`"
                ),
            )?;
        }
    }

    // R-15: Prefix `++`/`--` on C99 compound literals (including postfix member/index access)
    // lowers and evaluates cleanly across O0/O1/O2.
    {
        let r15_src = "\
            struct S { int x; int a[2]; };
            int main(void) {
                int a = ++(int){ 41 };
                int b = --(int){ 43 };
                int c = ++(struct S){ 41, { 1, 2 } }.x;
                int d = ++(struct S){ 0, { 9, 10 } }.a[1];
                return a + b + c + d;
            }
        ";
        eval_c23_o012(r15_src, 137)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch-3 round-5 regressions R-3 through R-13 end to end across parser, HIR sema, MIR lowering/raising, and execution"
)]
fn review_batch3_round5_c_hir_mir_regressions() -> TestResult {
    let parse_and_lower = |src: &str,
                           dialect: stratum_c_lexer::Dialect,
                           dm: stratum_c_bridge::CDataModel|
     -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b3r5.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize errors: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(&fin.tokens, interner, dialect)?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };
    let parse_and_lower_c23 = |src: &str| -> TestResult<HirContext> {
        parse_and_lower(
            src,
            stratum_c_lexer::Dialect::C23,
            stratum_c_bridge::CDataModel::lp64(),
        )
    };
    let eval_c23_o012 = |src: &str, expected: i128| -> TestResult {
        let hir = parse_and_lower_c23(src)?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = bridge.lower_from_hir(&hir)?;
            verify_module(&m)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("expected {expected}, got {got:?} at {lvl:?} for:\n{src}"),
            )?;
        }
        Ok(())
    };

    // R-3: Checked layout size/offset and `size_t` wrapping across HIR->MIR lowering & MIR->HIR
    // raising (AVR16 `sizeof` wrap consistency, LP64 overflow errors, member offset overflow, and
    // MIR->HIR raising of overflowing bit-field `field_addr` and `sizeof`).
    {
        let avr_src = "\
            long a = sizeof(char[100000]);
            long b = sizeof(char[100000]) + 0;
            long main(void) {
                long c = sizeof(char[100000]);
                return (a == 34464) * 100 + (b == 34464) * 10 + (c == 34464);
            }
        ";
        let avr_hir = parse_and_lower(
            avr_src,
            stratum_c_lexer::Dialect::C23,
            stratum_c_bridge::CDataModel::avr16(),
        )?;
        let avr_bridge = HirMirBridge::with_data_layout(DataLayout::avr16());
        let avr_cfg = stratum_mir::InterpConfig {
            layout: DataLayout::avr16(),
            ..stratum_mir::InterpConfig::default()
        };
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = avr_bridge.lower_from_hir(&avr_hir)?;
            verify_module(&m)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = stratum_mir::interpret_with_handler(
                &m,
                "main",
                &[],
                avr_cfg,
                stratum_mir::NoopExternHandler,
            )?
            .value
            .as_signed_int();
            ensure(
                got == Some(111),
                format!("R-3 AVR16 sizeof wrap mismatch at {lvl:?}: got {got:?}"),
            )?;
        }

        let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let ovf_sizeof =
            parse_and_lower_c23("unsigned long long g = sizeof(int[4611686018427387904ULL]);\n")?;
        ensure(
            lp64_bridge.lower_from_hir(&ovf_sizeof).is_err(),
            "R-3 LP64 overflowing static sizeof must fail lowering instead of saturating",
        )?;

        let ovf_member = parse_and_lower_c23(
            "struct Huge { char a[9223372036854775808ULL]; char b[9223372036854775808ULL]; int tail; } h;\n\
             int *p = &h.tail;\n",
        )?;
        ensure(
            lp64_bridge.lower_from_hir(&ovf_member).is_err(),
            "R-3 overflowing static member address must fail lowering instead of yielding +0",
        )?;

        let raise_bf_ovf = parse_module(
            "func external @f(%p: ptr) -> ptr {\n\
             bb0(%p: ptr):\n\
               %q = field_addr %p, struct { [i8; 9223372036854775808], [i8; 9223372036854775808], \"bf\": i32 : 3 }, 2\n\
               ret %q\n\
             }\n",
        )?;
        verify_module(&raise_bf_ovf)?;
        ensure(
            lp64_bridge.raise_to_hir(&raise_bf_ovf).is_err(),
            "R-3 raising overflowing bit-field field_addr must fail instead of returning +0",
        )?;

        let raise_sz_ovf = parse_module(
            "func external @f() -> i64 {\n\
             bb0:\n\
               %s = sizeof [i32; 4611686018427387904] as i64\n\
               ret %s\n\
             }\n",
        )?;
        verify_module(&raise_sz_ovf)?;
        let ilp32_bridge = HirMirBridge::with_data_layout(DataLayout::ilp32());
        ensure(
            ilp32_bridge.raise_to_hir(&raise_sz_ovf).is_err(),
            "R-3 raising overflowing sizeof under ilp32 must fail instead of folding to u64::MAX",
        )?;
    }

    // R-4: Comma-expression bit-field retains bit-field width for integer promotion while not
    // being a bit-field designator (so `sizeof((0, s.bf))` remains valid).
    {
        let r4_src = "\
            struct S { unsigned bf : 3; };
            int main(void) {
                struct S s = { 5 };
                int cmp = ((0, s.bf) < -1);
                int gen = _Generic(+(0, s.bf), int: 1, unsigned int: 2);
                int sz = (int)sizeof((0, s.bf));
                return cmp * 100 + gen * 10 + sz;
            }
        ";
        let hir = parse_and_lower_c23(r4_src)?;
        let res =
            stratum_hir::resolve_with_layout(&hir, Some(DataLayout::lp64().hir_resolve_layout()))?;
        ensure(
            !res.has_errors(),
            format!("R-4 comma bit-field sema errors: {:?}", res.diagnostics()),
        )?;
        eval_c23_o012(r4_src, 14)?;
    }

    // R-5: `composite_type` and `composite_rank_shape` preserve `Enum` over compatible `Int`,
    // rejecting incompatible enum redeclarations regardless of order and keeping `_Generic` exact.
    {
        for bad_enum_redecl in [
            "enum E1 { A = -1 }; enum E2 { B = -1 }; extern enum E1 x; extern int x; extern enum E2 x;",
            "enum E1 { A = -1 }; enum E2 { B = -1 }; extern int x; extern enum E1 x; extern enum E2 x;",
            "enum E1 { A = -1 }; enum E2 { B = -1 }; extern enum E1 *p; extern int *p; extern enum E2 *p;",
            "enum E1 { A = -1 }; enum E2 { B = -1 }; extern int *p; extern enum E1 *p; extern enum E2 *p;",
        ] {
            let h = parse_and_lower_c23(bad_enum_redecl)?;
            let res = stratum_hir::resolve(&h)?;
            ensure(
                res.has_errors(),
                format!("R-5 incompatible enum redeclaration must fail sema: `{bad_enum_redecl}`"),
            )?;
        }

        for good_enum_gen in [
            "enum E1 { A = -1 }; enum E2 { B = -1 };\n\
             extern enum E1 x; extern int x;\n\
             enum E1 x = A;\n\
             int main(void) {\n\
                 int a = _Generic(x, enum E2: 1, default: 2);\n\
                 int b = _Generic(x, enum E1: 3, default: 4);\n\
                 return a * 10 + b;\n\
             }",
            "enum E1 { A = -1 }; enum E2 { B = -1 };\n\
             extern int x; extern enum E1 x;\n\
             enum E1 x = A;\n\
             int main(void) {\n\
                 int a = _Generic(x, enum E2: 1, default: 2);\n\
                 int b = _Generic(x, enum E1: 3, default: 4);\n\
                 return a * 10 + b;\n\
             }",
        ] {
            eval_c23_o012(good_enum_gen, 23)?;
        }
    }

    // R-6: Array-to-pointer decay on `Member` and `Index` in static and `constexpr` constant
    // expressions.
    {
        let r6_src = "\
            struct S { int a[4]; };
            static struct S g;
            static int mat[2][3];
            static int c1 = (g.a != 0);
            static int c2 = (g.a == &g.a[0]);
            static int c3 = (mat[0] < mat[1]);
            constexpr bool b = (g.a != nullptr);
            static int t = g.a ? 1 : (1 / 0);
            static int t2 = mat[1] ? 2 : (1 / 0);
            int main(void) {
                return c1 + c2 * 2 + c3 * 4 + (int)b * 8 + t * 16 + t2 * 32;
            }
        ";
        let hir = parse_and_lower_c23(r6_src)?;
        let res =
            stratum_hir::resolve_with_layout(&hir, Some(DataLayout::lp64().hir_resolve_layout()))?;
        ensure(
            !res.has_errors(),
            format!(
                "R-6 static/constexpr member/index decay sema errors: {:?}",
                res.diagnostics()
            ),
        )?;
        eval_c23_o012(r6_src, 1 + 2 + 4 + 8 + 16 + 64)?;
    }

    // R-7: Aggregate `constexpr` declarations enforce C23 §6.7.1p9 per-element/per-field integer
    // type and representability checks (including designated, nested, brace-elided, and bit-field).
    {
        for bad_agg_ce in [
            "constexpr unsigned char a[1] = { -1 };",
            "constexpr struct S { signed char c; } s = { 200 };",
            "constexpr struct S { signed char c; } s = { .c = 200 };",
            "constexpr struct S { signed char c; } s = { { 200 } };",
            "constexpr struct O { struct I { unsigned char x; } in; } o = { .in.x = -1 };",
            "constexpr struct O { struct I { unsigned char x; } in; } o = { -1 };",
            "constexpr int b[1] = { 1.5 };",
            "constexpr struct BF { unsigned bf : 3; } s = { 8 };",
            "constexpr struct BF { unsigned bf : 3; } s = { .bf = 8 };",
            "constexpr struct BF { signed int bf : 3; } s = { 4 };",
        ] {
            let h = parse_and_lower_c23(bad_agg_ce)?;
            let res = stratum_hir::resolve_with_layout(
                &h,
                Some(DataLayout::lp64().hir_resolve_layout()),
            )?;
            ensure(
                res.has_errors(),
                format!("R-7 invalid aggregate constexpr must fail sema: `{bad_agg_ce}`"),
            )?;
        }

        let good_agg_ce = "\
            constexpr unsigned char a[2] = { 0, 255 };
            constexpr struct S { signed char c; unsigned bf : 3; } s = { .bf = 7, .c = -128 };
            constexpr int b[2] = { (int)1.5, 42 };
            int main(void) {
                return (int)a[1] + (int)s.c + (int)s.bf + b[0] + b[1];
            }
        ";
        eval_c23_o012(good_agg_ce, 255 - 128 + 7 + 1 + 42)?;
    }

    // R-8: Compound literals of variably-modified pointer types retain VLA bounds for indexing
    // and `sizeof`.
    {
        let r8_src = "\
            int test_cl(int n) {
                int buf[12];
                for (int i = 0; i < 12; i++) buf[i] = i + 1;
                int v = ((int (*)[n]){ (int (*)[n])buf })[1][2];
                int sz1 = (int)sizeof(*((int (*)[n]){ (int (*)[n])buf }));
                int sz2 = (int)sizeof(*(0 ? (void *)0 : (int (*)[n]){ (int (*)[n])buf }));
                return v * 100 + sz1 + sz2;
            }
            int main(void) { return test_cl(4); }
        ";
        // buf[1*4 + 2] = buf[6] = 7; sz1 = 16; sz2 = 16 -> 732.
        eval_c23_o012(r8_src, 732)?;
    }

    // R-9: VLA ternary with partially-fixed composite dimensions uses the branch's own leading
    // dimensions and never substitutes the other branch's dimension.
    {
        let r9_src = "\
            int test_partial_cast(int c, int n, int m, int *buf) {
                int (*p)[n][m] = (int (*)[n][m])buf;
                return (c ? p : (int (*)[n][2])buf)[1][0][0];
            }
            int test_partial_distinct(int c, int n, int m, int k, int *buf) {
                int (*p)[n][m] = (int (*)[n][m])buf;
                int (*q)[k][2] = (int (*)[k][2])buf;
                return (c ? p : q)[1][0][0];
            }
            int main(void) {
                int buf[20];
                for (int i = 0; i < 20; i++) buf[i] = i + 100;
                int a = test_partial_cast(1, 3, 2, buf);       // buf[6] = 106
                int b = test_partial_cast(0, 3, 2, buf);       // buf[6] = 106
                int c = test_partial_distinct(1, 3, 2, 5, buf); // stride 3*2=6 -> buf[6] = 106
                int d = test_partial_distinct(0, 3, 2, 5, buf); // stride 5*2=10 -> buf[10] = 110
                return a + b + c + d;
            }
        ";
        eval_c23_o012(r9_src, 106 + 106 + 106 + 110)?;
    }

    // R-10: C23 statement attributes after labels and in `for`-init are parsed as statements /
    // expressions rather than shadowing declarations.
    {
        let r10_src = "\
            int test_attr(int flag) {
                int x = 10;
                int i = 99;
                int sum = 0;
                goto L;
            L: [[maybe_unused]] x = 1;
            L2: [[likely]] if (flag) x += 5;
                for ([[maybe_unused]] i = 0; i < 3; i++) {
                    sum += i;
                }
                for ([[maybe_unused]] int j = 1; j <= 2; j++) {
                    sum += j * 10;
                }
                return x * 100 + i * 10 + sum;
            }
            int main(void) { return test_attr(1); }
        ";
        // x = 6, i = 3, sum = (0+1+2) + (10+20) = 33 -> 600 + 30 + 33 = 663.
        eval_c23_o012(r10_src, 663)?;
    }

    // R-11: Valid ISO C labels whose name matches an in-scope `typedef` parse across block items,
    // chained labels, C23 labeled declarations, and C89 post-statement labels.
    {
        let r11_src = "\
            typedef int T;
            typedef int T2;
            int test_labels(void) {
                goto T;
            T:
            T2:
                return 40;
            }
            int test_c23_label_decl(void) {
                goto T;
            T:
                T x = 2;
                return x;
            }
            int main(void) { return test_labels() + test_c23_label_decl(); }
        ";
        eval_c23_o012(r11_src, 42)?;

        // Also valid in C89 after a statement.
        let r11_c89 = "\
            typedef int T;
            int main(void) {
                int x = 0;
                x = 7;
                goto T;
            T:
                return x;
            }
        ";
        let h89 = parse_and_lower(
            r11_c89,
            stratum_c_lexer::Dialect::C89,
            stratum_c_bridge::CDataModel::lp64(),
        )?;
        let m89 = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h89)?;
        verify_module(&m89)?;
        ensure(
            interpret(&m89, "main", &[])?.value.as_signed_int() == Some(7),
            "R-11 C89 typedef-shadowing label after statement must evaluate to 7",
        )?;
    }

    // R-12: Parenthesized `typedef` redeclarations (`int (T) = 42;`) and parenthesized abstract
    // array declarators (`sizeof(int ([3]))`, `void g(int ([3]));`) parse and execute cleanly,
    // while `void h(int (T));` still parses `(T)` as a parameter type per C11 §6.7.6.3p11.
    {
        let r12_src = "\
            typedef int T;
            void g(int ([3]));
            int callee_fn(T v) { return v + 1; }
            int take_fn(int (T)) { return 10; }
            int f(void) {
                int (T) = 42;
                return T;
            }
            int main(void) {
                int sz = (int)sizeof(int ([3]));
                return f() + sz + take_fn(callee_fn);
            }
        ";
        // 42 + 12 + 10 = 64.
        eval_c23_o012(r12_src, 64)?;
    }

    // R-13: C23 `case` and `default` labels support labeled declarations and free-standing labels
    // immediately before `}`, while C11 rejects them.
    {
        let r13_src = "\
            int test_sw(int x) {
                switch (x) {
                case 1:
                    int y = 42;
                    return y;
                case 2:
                    [[maybe_unused]] int z = 9;
                    return z;
                case 3:
                default:
                }
                return 5;
            }
            int main(void) {
                return test_sw(1) + test_sw(2) + test_sw(3) + test_sw(99);
            }
        ";
        // 42 + 9 + 5 + 5 = 61.
        eval_c23_o012(r13_src, 61)?;

        for bad_c11 in [
            "int f(int x) { switch (x) { case 1: int y = 1; return y; } return 0; }",
            "int f(int x) { switch (x) { default: } return 0; }",
        ] {
            let mut map = SourceMap::new();
            let file = map.add_root("c11.c", bad_c11)?;
            let mut interner = Interner::new();
            let lexed = lex(bad_c11, file, &mut interner)?;
            let fin = stratum_c_parser::finalize_with_dialect(
                &lexed.tokens,
                &mut interner,
                stratum_c_lexer::Dialect::C11,
            );
            let parsed = stratum_c_parser::parse_with_dialect(
                &fin.tokens,
                interner,
                stratum_c_lexer::Dialect::C11,
            )?;
            ensure(
                !parsed.diagnostics.is_empty(),
                format!("R-13 C11 must reject C23 case/default label form: `{bad_c11}`"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 4 round 1 end-to-end C23/HIR/MIR regressions R-3 (file-scope constexpr linkage) and R-4 (for-init constraints)"
)]
fn review_batch4_round1_r3_r4_end_to_end_regressions() -> TestResult {
    let parse_and_lower_c23 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b4r1.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize errors: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower(&parsed.ast)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };
    let eval_c23_o012 = |src: &str, expected: i128| -> TestResult {
        let hir = parse_and_lower_c23(src)?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = bridge.lower_from_hir(&hir)?;
            verify_module(&m)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("expected {expected}, got {got:?} at {lvl:?} for:\n{src}"),
            )?;
        }
        Ok(())
    };

    // R-3: File-scope C23 `constexpr` has internal linkage per ISO C23 §6.2.2p3.
    {
        let h_ce = parse_and_lower_c23("constexpr int c = 5; int main(void) { return c; }")?;
        let m_ce = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h_ce)?;
        verify_module(&m_ce)?;
        let gid = m_ce.find_global("c").ok_or("missing global c")?;
        ensure(
            m_ce.global(gid).linkage == Linkage::Internal,
            format!(
                "R-3 file-scope constexpr must have Linkage::Internal, got {:?}",
                m_ce.global(gid).linkage
            ),
        )?;

        // Valid `static const int x; constexpr int x = 5; int a[x];`
        let redecl_src = "\
            static const int x;
            constexpr int x = 5;
            int a[x];
            int main(void) { return (int)(sizeof(a) / sizeof(int)) + x; }
        ";
        let h_redecl = parse_and_lower_c23(redecl_src)?;
        let m_redecl =
            HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h_redecl)?;
        verify_module(&m_redecl)?;
        let x_gid = m_redecl.find_global("x").ok_or("missing global x")?;
        ensure(
            m_redecl.global(x_gid).linkage == Linkage::Internal,
            "R-3 redeclared static + constexpr x must have Linkage::Internal",
        )?;
        eval_c23_o012(redecl_src, 10)?;

        // Valid `constexpr int x = 5; extern const int x;`
        eval_c23_o012(
            "constexpr int x = 5; extern const int x; int main(void) { return x; }",
            5,
        )?;

        // Valid block-scope `extern` shadowed by local variable must not collide with internal
        // file-scope `constexpr`.
        let shadow_src = "\
            constexpr int x = 5;
            int f(void) {
                int x = 1;
                {
                    extern const int x;
                    return x;
                }
            }
            int main(void) { return x; }
        ";
        let h_shadow = parse_and_lower_c23(shadow_src)?;
        let m_shadow =
            HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h_shadow)?;
        verify_module(&m_shadow)?;
        let ext_gid = m_shadow
            .find_global("x")
            .ok_or("missing external global x")?;
        ensure(
            m_shadow.global(ext_gid).linkage == Linkage::External,
            "R-3 shadowed block-scope extern must have Linkage::External",
        )?;
        let internal_count = m_shadow
            .globals()
            .filter(|(_, g)| g.linkage == Linkage::Internal)
            .count();
        ensure(
            internal_count == 1,
            format!("R-3 expected 1 internal constexpr global, got {internal_count}"),
        )?;

        // Invalid C23 linkage mismatches must fail HIR sema.
        for bad in [
            "extern const int y; constexpr int y = 5;",
            "constexpr int z = 5; const int z;",
        ] {
            let h = parse_and_lower_c23(bad)?;
            let res = stratum_hir::resolve(&h)?;
            ensure(
                res.has_errors(),
                format!("R-3 invalid C23 linkage must fail HIR sema: `{bad}`"),
            )?;
        }
    }

    // R-4: Invalid `for`-loop init declarations must fail HIR sema; valid ones execute cleanly.
    {
        for bad in [
            "void f(void) { for (static int i = 0; i < 10; i++) {} }",
            "void f(void) { for (extern int j; j < 10; j++) {} }",
            "void f(void) { for (typedef int T; ; ) {} }",
            "void f(void) { for (int g(void); ; ) {} }",
            "void f(void) { for (static _Thread_local int k = 0; ; ) {} }",
            "void f(void) { for (static constexpr int k = 0; ; ) {} }",
        ] {
            let h = parse_and_lower_c23(bad)?;
            let res = stratum_hir::resolve(&h)?;
            ensure(
                res.has_errors(),
                format!("R-4 invalid for-init must fail HIR sema: `{bad}`"),
            )?;
        }

        let valid_for = "\
            int main(void) {
                int sum = 0;
                for (int i = 0; i < 4; i++) sum += i;
                for (auto int j = 1; j <= 3; j++) sum += j;
                for (register int k = 0; k < 2; k++) sum += k;
                for (constexpr int n = 5; ; ) { sum += n; break; }
                for (struct { int x; } s = { 0 }; s.x < 3; s.x++) sum += s.x;
                for (enum { M = 2 } e = 0; e < M; e++) sum += e;
                return sum;
            }
        ";
        // (0+1+2+3=6) + (1+2+3=6) + (0+1=1) + 5 + (0+1+2=3) + (0+1=1) = 22
        eval_c23_o012(valid_for, 22)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end C->HIR->MIR regression coverage for Batch 4 Round 2 R-3, R-4, and R-5"
)]
fn review_batch4_round2_r3_r4_r5_end_to_end() -> TestResult {
    use stratum_c_bridge::CDataModel;

    let c23_to_hir = |src: &str, dm: CDataModel| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b4r2.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize errors: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };
    let parse_and_lower_c23 =
        |src: &str| -> TestResult<HirContext> { c23_to_hir(src, CDataModel::lp64()) };
    let eval_c23_o012 = |src: &str, expected: i128| -> TestResult {
        let hir = parse_and_lower_c23(src)?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = bridge.lower_from_hir(&hir)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("eval_c23_o012({lvl:?}): expected {expected}, got {got:?}"),
            )?;
        }
        Ok(())
    };

    // R-3: Non-constant address-carrying integer expressions, negative-offset pointer
    // truthiness/null-equality, and direct `nullptr`-to-integer/enum casts must be diagnosed in
    // HIR sema (both layout-free and with LP64 layout) rather than failing MIR lowering with
    // `Error::Unsupported`.
    let lp64_rl = DataLayout::lp64().hir_resolve_layout();
    for bad in [
        "static int g; static _Bool b = (long)&g;",
        "static int g; static _Bool b = (&g - 1);",
        "static int g; static int x = !(long)&g;",
        "static int g; static int x = (_Bool)(long)&g;",
        "static int g; static int x = ((long)&g) || 0;",
        "static int g; static int x = ((long)&g) && 1;",
        "static int g; static int x = ((long)&g) ? 1 : 2;",
        "static int g; static int x = !(&g - 1);",
        "static int g; static int x = (_Bool)(&g - 1);",
        "static int g; static int x = (&g - 1) ? 1 : 2;",
        "static int g; static int *p = (&g - 1) ? &g : 0;",
        "static int g; static int *p = ((long)&g) ? &g : 0;",
        "static int g; static int eq = (&g - 1) == (void *)0;",
        "static int g; static int ne = (void *)0 != (&g - 1);",
        "static int g; static int eq = ((&g - 1) == &g);",
        "static int x = (int)nullptr;",
        "enum E { A }; static enum E e = (enum E)nullptr;",
        "static int x = (int)(void *)nullptr;",
    ] {
        let h = parse_and_lower_c23(bad)?;
        let res_free = stratum_hir::resolve(&h)?;
        ensure(
            res_free.has_errors(),
            format!("R-3 layout-free HIR sema must reject `{bad}`"),
        )?;
        let res_lp64 = stratum_hir::resolve_with_layout(&h, Some(lp64_rl))?;
        ensure(
            res_lp64.has_errors(),
            format!("R-3 LP64 HIR sema must reject `{bad}`"),
        )?;
    }

    // Valid R-3 static pointer truthiness / null comparisons must still pass and evaluate cleanly.
    let valid_r3 = "\
        static int g = 7;
        static _Bool b1 = &g;
        static _Bool b2 = nullptr;
        static _Bool b3 = (void *)0;
        static int x1 = !(&g);
        static int x2 = (_Bool)&g;
        static int x3 = (&g) ? 10 : 20;
        static int x4 = (&g == (void *)0);
        static int x5 = (&g != nullptr);
        static int x6 = ((&g + 1) == &g);
        static int x7 = (1 || (&g - 1));
        int main(void) {
            return b1 + b2 * 2 + b3 * 4 + x1 * 8 + x2 * 16 + x3 + x4 * 32 + x5 * 64 + x6 * 128 + x7 * 256;
        }
    ";
    // 1 + 0 + 0 + 0 + 16 + 10 + 0 + 64 + 0 + 256 = 347
    eval_c23_o012(valid_r3, 347)?;

    // R-4: Valid ISO C programs with layout-dependent `sizeof(int)` array bounds must pass
    // layout-free `stratum_hir::resolve` cleanly and execute under LP64 MIR.
    for (src, expected) in [
        (
            "int main(void) { int a[sizeof(int)] = { 11, 2, 3, 4 }; return a[0]; }",
            11,
        ),
        (
            "int main(void) { goto done; int a[sizeof(int)]; done: return 12; }",
            12,
        ),
        (
            "int main(void) { int *p = (int[sizeof(int)]){ 13, 2 }; return p[0]; }",
            13,
        ),
        (
            "_Static_assert(sizeof(int[sizeof(int)]) > 0, \"\"); int main(void) { return 14; }",
            14,
        ),
        (
            "int main(void) { int x = 0; return _Generic(x, int[sizeof(int)]: 1, default: 15); }",
            15,
        ),
        (
            "static int s = (int)sizeof(int[sizeof(int)]); int main(void) { return s; }",
            16,
        ),
    ] {
        let h = parse_and_lower_c23(src)?;
        let res_free = stratum_hir::resolve(&h)?;
        ensure(
            !res_free.has_errors(),
            format!(
                "R-4 layout-free HIR sema must accept `{src}`: {:?}",
                res_free.diagnostics()
            ),
        )?;
        eval_c23_o012(src, expected)?;
    }

    // R-4: Genuine runtime VLAs must still be rejected in layout-free resolution.
    for bad_vla in [
        "int main(int n) { int a[n] = { 1 }; return a[0]; }",
        "int main(int n) { goto done; int a[n]; done: return 0; }",
        "int main(int n) { int *p = (int[n]){ 1 }; return p[0]; }",
        "int main(int n) { _Static_assert(sizeof(int[n]) > 0, \"\"); return 0; }",
        "int main(int n) { int x = 0; return _Generic(x, int[n]: 1, default: 2); }",
        "int main(int n) { static int s = sizeof(int[n]); return s; }",
    ] {
        let h = parse_and_lower_c23(bad_vla)?;
        let res_free = stratum_hir::resolve(&h)?;
        ensure(
            res_free.has_errors(),
            format!("R-4 runtime VLA must fail layout-free HIR sema: `{bad_vla}`"),
        )?;
    }

    // R-5: Pointer-to-int round-trip static initializer on ILP32 and AVR16 in layout-free MIR.
    for (name, dm, src) in [
        (
            "ilp32",
            CDataModel::ilp32(),
            "static int g = 42; static int *p = (int *)((unsigned long)&g + 4); int main(void) { return p[-1]; }",
        ),
        (
            "avr16",
            CDataModel::avr16(),
            "static int g = 42; static int *p = (int *)((unsigned int)&g + 2); int main(void) { return p[-1]; }",
        ),
    ] {
        let h = c23_to_hir(src, dm)?;
        let m = HirMirBridge::new().lower_from_hir(&h)?;
        verify_module(&m)?;
        let res = stratum_hir::resolve(&h)?;
        ensure(
            !res.has_errors(),
            format!(
                "R-5({name}) layout-free resolve failed: {:?}",
                res.diagnostics()
            ),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end regressions for batch 4 round 3 (R-1, R-5..R-10, R-12, R-13)"
)]
fn review_batch4_round3_c_hir_mir_regressions() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_c_lexer::Dialect;
    use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};
    use stratum_mir::optimize;

    let parse_and_lower_c23 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b4r3.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
        let parsed = parse_with_dialect(&finalized.tokens, interner, Dialect::C23)?;
        let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, CDataModel::lp64())?;
        ensure(
            !lowered.has_errors(),
            format!("C23 lowering errors for `{src}`: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };

    let eval_c23_o012 = |src: &str, expected: i128| -> TestResult {
        let h = parse_and_lower_c23(src)?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = bridge.lower_from_hir(&h)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("C23 eval mismatch at {lvl:?}: expected {expected}, got {got:?}\n{src}"),
            )?;
        }
        Ok(())
    };

    // R-1: Nested variably modified pointers (`int (*(*p)[m])[n]`, parameter `int (*a[k][m])[n]`,
    // typedef `typedef int (*Row[m])[n]; Row *p;`, 3-level nested VM, and nested VM ternary).
    let r1_src = "\
        int param_nested(int k, int m, int n, int (*a[k][m])[n]) {
            a[1][2][1][2] += 100;
            return (int)sizeof(*a[0][1]) * 1000 + a[1][2][1][2];
        }
        int main(void) {
            int m = 5, n = 3;
            int rows[2][3] = { { 1, 2, 3 }, { 4, 5, 6 } };
            int (*arr[5])[n];
            for (int i = 0; i < m; i++) {
                arr[i] = rows;
            }
            int (*(*p)[m])[n] = &arr;
            int sz_outer = (int)sizeof(*p);          // 5 * 8 = 40
            int sz_inner = (int)sizeof(*(*p)[0]);    // 3 * 4 = 12
            (*p)[0][1][2] = 77;                      // rows[1][2] = 77

            typedef int (*Row[m])[n];
            Row *tp = &arr;
            int sz_t_outer = (int)sizeof(*tp);       // 40
            int sz_t_inner = (int)sizeof(*(*tp)[0]); // 12
            int tv = (*tp)[0][1][2];                 // 77

            int (*mat[2][5])[n];
            for (int i = 0; i < 2; i++) {
                for (int j = 0; j < m; j++) {
                    mat[i][j] = rows;
                }
            }
            int pv = param_nested(2, m, n, mat);     // 12 * 1000 + 177 = 12177

            int (*(*q)[m])[n] = (1 ? p : tp);
            int qsz = (int)sizeof(*(*q)[0]);         // 12
            int qv = (*q)[0][1][2];                  // 177

            // 3-level nested VM pointer: int (*(*(*p3)[a])[b])[c]
            int a = 2;
            int (*(*lvl2[2])[m])[n];
            lvl2[0] = p;
            lvl2[1] = tp;
            int (*(*(*p3)[a])[m])[n] = &lvl2;
            int sz3_a = (int)sizeof(*p3);            // 2 * 8 = 16
            int sz3_b = (int)sizeof(*(*p3)[0]);      // 5 * 8 = 40
            int sz3_c = (int)sizeof(*(*(*p3)[0])[0]); // 3 * 4 = 12
            int v3 = (*(*p3)[1])[0][1][2];           // 177

            return (sz_outer == 40) + (sz_inner == 12) * 2
                + (sz_t_outer == 40) * 4 + (sz_t_inner == 12) * 8
                + (tv == 77) * 16 + (pv == 12177) * 32
                + (qsz == 12) * 64 + (qv == 177) * 128
                + (sz3_a == 16) * 256 + (sz3_b == 40) * 512
                + (sz3_c == 12) * 1024 + (v3 == 177) * 2048;
        }
    ";
    eval_c23_o012(r1_src, 4095)?;

    // R-12: Multi-dimensional VLA of pointers to VLA pointer arithmetic dereference/subscript
    // (`(*(q[0] + 1))[1][2]` and `sizeof(**(q[0] + 1))`).
    let multidim_vla_ptr_src = "\
        int main(void) {
            int m = 2, k = 3, n = 4;
            int buf[2][4] = { { 10, 20, 30, 40 }, { 50, 60, 70, 80 } };
            int (*q[m][k])[n];
            q[0][0] = buf;
            q[0][1] = buf;
            q[0][2] = buf;
            (*(q[0] + 1))[1][2] += 5;
            int sz = (int)sizeof(**(q[0] + 1)); // 4 * 4 = 16
            return sz * 100 + (*(q[0] + 1))[1][2]; // 1675
        }
    ";
    eval_c23_o012(multidim_vla_ptr_src, 1675)?;

    // R-13: Composite-type VLA ternary (`cond ? incomplete_arr_ptr : (int (*)[n])buf` and reverse).
    let ternary_vla_src = "\
        int pick(int cond, int n, int *buf) {
            int (*q)[] = (int (*)[])buf;
            int (*p1)[n] = cond ? q : (int (*)[n])buf;
            int (*p2)[n] = cond ? (int (*)[n])buf : q;
            int v1 = (cond ? q : (int (*)[n])buf)[1][2];
            int v2 = (cond ? (int (*)[n])buf : q)[1][2];
            int sz = (int)sizeof(*(cond ? q : (int (*)[n])buf));
            return p1[1][2] + p2[1][2] + v1 + v2 + sz;
        }
        int main(void) {
            int buf[6] = { 1, 2, 3, 4, 5, 9 };
            // n=3 => buf[1*3+2] = 9, sz = 12 => 9*4 + 12 = 48 for both cond=1 and cond=0.
            return pick(1, 3, buf) * 100 + pick(0, 3, buf);
        }
    ";
    eval_c23_o012(ternary_vla_src, 4848)?;

    // R-5: Parameter-list hoisted inline enumerators must not prematurely shadow outer bindings
    // or typedefs, while preserving same-scope redeclaration errors.
    let r5_src = "\
        enum { A = 10 };
        typedef double T;
        int f1(int (*p)[A + sizeof(enum { A = 4 })]) {
            return (int)sizeof(*p) + A;
        }
        int f2(int (*p)[sizeof(T) + sizeof(enum { T = 4 })]) {
            return (int)sizeof(*p) + T;
        }
        int f3(struct Outer { int before[A]; enum { A = 4 }; int after[A]; } *p) {
            return (int)sizeof(p->before) * 100 + (int)sizeof(p->after);
        }
        int main(void) {
            // f1: (10 + 4) * 4 + 4 = 60
            // f2: (8 + 4) * 4 + 4 = 52
            // f3: 40 * 100 + 16 = 4016
            return f1(0) * 100000 + f2(0) * 10000 + f3(0);
        }
    ";
    assert_c_eval_all(r5_src, "main", &[], 60 * 100_000 + 52 * 10_000 + 4016)?;

    for bad_redecl in [
        "int f(int A, enum { A = 1 } x) { return A + (int)x; }",
        "int f(enum { A = 1 } x, int A) { return A + (int)x; }",
        "int f(enum { A = 1 } x) { int A = 2; return A + (int)x; }",
    ] {
        let h = c_to_hir(bad_redecl)?;
        let res = stratum_hir::resolve(&h)?;
        ensure(
            res.has_errors(),
            format!("R-5 same-scope parameter/enum redeclaration must fail: `{bad_redecl}`"),
        )?;
    }

    // R-6: Parenthesized struct/union member declarators naming a visible `typedef`.
    let r6_src = "\
        typedef int T;
        struct S1 { int (T); };
        struct S2 { int (T) : 4; };
        struct S3 { int (T)[3]; };
        struct S4 { int : 4, (T) : 4, : 0; };
        int inc(T x) { return x + 1; }
        struct S5 { int (*T)(T); };
        int main(void) {
            struct S1 s1 = { 10 };
            struct S2 s2 = { 5 };
            struct S3 s3 = { { 1, 2, 3 } };
            struct S4 s4 = { 3 };
            struct S5 s5 = { inc };
            return s1.T + s2.T + s3.T[2] + s4.T + s5.T(20);
        }
    ";
    // 10 + 5 + 3 + 3 + 21 = 42
    assert_c_eval_all(r6_src, "main", &[], 42)?;

    // R-7: Declaratorless `enum Tag;` rejected on undeclared/incomplete/mismatched tags.
    for bad_enum_decl in [
        "enum Undeclared;",
        "struct S { int x; }; enum S;",
        "union U { int x; }; enum U;",
        "struct Outer { enum Undeclared; int x; };",
        "struct S { int x; }; struct Outer { enum S; int x; };",
        "void f(void) { enum Undeclared; }",
        "enum E { A = sizeof(struct Outer { enum E; int x; }) };",
        "enum E { A }; void f(void) { enum E; }",
    ] {
        let mut map = SourceMap::new();
        let file = map.add_root("r7.c", bad_enum_decl)?;
        let mut interner = Interner::new();
        let lexed = lex(bad_enum_decl, file, &mut interner)?;
        let finalized = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&finalized.tokens, interner)?;
        let lowered = lower_c_to_hir(&parsed.ast)?;
        ensure(
            lowered.has_errors(),
            format!("R-7 expected C lowering diagnostic for `{bad_enum_decl}`"),
        )?;
    }

    let lp64_rl = DataLayout::lp64().hir_resolve_layout();

    // R-8: Constant div/rem by zero and invalid shifts via address-derived expressions rejected
    // in HIR sema (both layout-free and LP64).
    for bad_r8 in [
        "static int g = 1; static int x = 1 / (!&g);",
        "static int g = 1; static int x = 1 / (&g == nullptr);",
        "static int g = 1; static int x = 1 % (&g != &g);",
        "static int x = 1 / (int)(void *)0;",
        "static int x = 1 << (32 + (!nullptr));",
    ] {
        let h = parse_and_lower_c23(bad_r8)?;
        ensure(
            stratum_hir::resolve(&h)?.has_errors(),
            format!("R-8 layout-free sema must reject `{bad_r8}`"),
        )?;
        ensure(
            stratum_hir::resolve_with_layout(&h, Some(lp64_rl))?.has_errors(),
            format!("R-8 LP64 sema must reject `{bad_r8}`"),
        )?;
    }

    // R-9: Out-of-bounds and overflowing static pointer offsets must not fold to non-null.
    for bad_r9 in [
        "static int g = 1; constexpr bool b1 = ((&g + 100) != nullptr);",
        "static int a[4]; constexpr bool b2 = (&a[100] != nullptr);",
        "static int g = 1; constexpr bool b3 = ((&g + 0x2000000000000000LL) != nullptr);",
        "static char c = 1; constexpr bool b4 = (((int *)&c + 1) != nullptr);",
        "static int a[4]; constexpr int *p = &a[3]; constexpr bool b5 = ((p + 2) != nullptr);",
        "static int a[4]; constexpr bool b6 = ((a + 5) != nullptr);",
    ] {
        let h = parse_and_lower_c23(bad_r9)?;
        ensure(
            stratum_hir::resolve(&h)?.has_errors(),
            format!("R-9 layout-free sema must reject `{bad_r9}`"),
        )?;
        ensure(
            stratum_hir::resolve_with_layout(&h, Some(lp64_rl))?.has_errors(),
            format!("R-9 LP64 sema must reject `{bad_r9}`"),
        )?;
    }

    // R-9 valid in-bounds / one-past-end static pointer checks must still pass and fold cleanly.
    let ok_r9_layout_free = "\
        static int g = 1;
        static int a[4];
        constexpr bool ok0 = ((&g + 0) != nullptr);
        constexpr bool ok1 = (&a[0] != nullptr);
        constexpr bool ok2 = (&a[4] != nullptr);
        constexpr bool ok3 = ((a + 4) != nullptr);
        int main(void) { return ok0 + ok1 * 2 + ok2 * 4 + ok3 * 8; }
    ";
    ensure(
        !stratum_hir::resolve(&parse_and_lower_c23(ok_r9_layout_free)?)?.has_errors(),
        "R-9 valid layout-free in-bounds/one-past-end checks must succeed",
    )?;
    eval_c23_o012(ok_r9_layout_free, 15)?;

    let ok_r9_lp64 = "\
        static int g = 1;
        static int a[4];
        constexpr int *p = &a[3];
        constexpr bool ok1 = ((&g + 1) != nullptr);
        constexpr bool ok2 = ((p + 1) != nullptr);
        constexpr bool ok3 = ((p - 3) != nullptr);
        int main(void) { return ok1 + ok2 * 2 + ok3 * 4; }
    ";
    eval_c23_o012(ok_r9_lp64, 7)?;

    // R-10: Null-pointer member/index address expressions rejected in HIR sema.
    for bad_r10 in [
        "struct S { int x, y; }; constexpr int *cq = &((struct S *)0)->y; static int cmp = (cq == nullptr);",
        "static int *p = &((int *)0)[1];",
        "struct S { int x, y; }; static int *p = &(*(struct S *)0).y;",
        "constexpr int *np = nullptr; static int *p = &np[1];",
        "constexpr int *np = nullptr; static int *p = np + 1;",
    ] {
        let h = parse_and_lower_c23(bad_r10)?;
        ensure(
            stratum_hir::resolve(&h)?.has_errors(),
            format!("R-10 layout-free sema must reject `{bad_r10}`"),
        )?;
        ensure(
            stratum_hir::resolve_with_layout(&h, Some(lp64_rl))?.has_errors(),
            format!("R-10 LP64 sema must reject `{bad_r10}`"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 4 round 4 R-1 large array initializer bounds and R-4 nullptr conversion diagnostics"
)]
fn review_batch4_round4_r1_r4_regressions() -> TestResult {
    let parse_and_lower_c23 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b4r4.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(
            &parsed.ast,
            stratum_c_bridge::CDataModel::lp64(),
        )?;
        ensure(
            !lowered.has_errors(),
            format!(
                "expected clean C23 lowering for `{src}`, got: {:?}",
                lowered.diagnostics
            ),
        )?;
        Ok(lowered.hir)
    };
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let lp64_rl = DataLayout::lp64().hir_resolve_layout();

    // R-1: Huge zero-initialized static arrays lower directly to `ConstValue::Zero` without
    // panicking or allocating `Vec<ConstValue>` of `max_len` elements.
    for zero_src in [
        "unsigned char big[0x4000000000000000ULL] = {}; int main(void) { return 0; }",
        "unsigned char big[0x4000000000000000ULL] = { 0 }; int main(void) { return 0; }",
        "unsigned char big[0x4000000000000000ULL] = { [0] = 0 }; int main(void) { return 0; }",
        "char big[1000000000000ULL] = \"\"; int main(void) { return 0; }",
        "unsigned short big[1000000000000ULL] = u\"\"; int main(void) { return 0; }",
    ] {
        let h = parse_and_lower_c23(zero_src)?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        verify_module(&m)?;
        let gid = m
            .find_global("big")
            .ok_or("R-1 expected global `big` in lowered MIR")?;
        ensure(
            matches!(m.global(gid).init, Some(stratum_mir::ConstValue::Zero(_))),
            format!(
                "R-1 expected ConstValue::Zero for `{zero_src}`, got {:?}",
                m.global(gid).init
            ),
        )?;
    }

    // R-1: Huge non-zero static aggregate/string initializers and huge volatile local string
    // initializers fail cleanly with `Error::Unsupported` rather than panicking, OOMing, or hanging.
    for huge_src in [
        "unsigned char big[1000000000000ULL] = { 1 };",
        "unsigned char big[0x4000000000000000ULL] = { 1 };",
        "char big[1000000000000ULL] = \"a\";",
        "unsigned short big[1000000000000ULL] = u\"a\";",
        "void f(void) { volatile char big[1000000000ULL] = \"a\"; }",
        "void f(void) { volatile unsigned short big[1000000000ULL] = u\"a\"; }",
    ] {
        let h = parse_and_lower_c23(huge_src)?;
        let res = lp64_bridge.lower_from_hir(&h);
        ensure(
            matches!(res, Err(Error::Unsupported(_))),
            format!("R-1 expected Err(Error::Unsupported) for `{huge_src}`, got {res:?}"),
        )?;
    }

    // R-4: Implicit conversion of `nullptr` to integer/enum/float types (and static initializers
    // using `nullptr` for integer/enum targets) must be rejected in HIR sema.
    for bad_np in [
        "int x = nullptr;",
        "int f(void) { int x = 0; x = nullptr; return x; }",
        "enum E { A }; enum E e = nullptr;",
        "int f(void) { return nullptr; }",
        "void g(int x); void f(void) { g(nullptr); }",
        "static int x = nullptr;",
        "enum E { A }; static enum E e = nullptr;",
        "static int x = _Generic(1, default: nullptr);",
        "int f(void) { int x = _Generic(1, default: nullptr); return x; }",
        "int f(void) { int x = (1 ? nullptr : nullptr); return x; }",
        "int f(void) { int x = (0, nullptr); return x; }",
        "static int x = (void *)nullptr;",
        "static int x = (1 ? nullptr : (void *)0);",
        "struct S { int x; } s = { nullptr };",
        "int a[1] = { nullptr };",
    ] {
        let h = parse_and_lower_c23(bad_np)?;
        ensure(
            stratum_hir::resolve(&h)?.has_errors(),
            format!("R-4 layout-free sema must reject `{bad_np}`"),
        )?;
        ensure(
            stratum_hir::resolve_with_layout(&h, Some(lp64_rl))?.has_errors(),
            format!("R-4 LP64 sema must reject `{bad_np}`"),
        )?;
    }

    // Valid C23 `nullptr` conversions to `_Bool`/`bool` and pointer types must still succeed.
    let valid_np = "\
        static _Bool sb = nullptr;
        constexpr bool cb = nullptr;
        static void *svp = nullptr;
        static int *sip = nullptr;
        int main(void) {
            _Bool lb = nullptr;
            int *lp = nullptr;
            return sb + cb + lb + (svp == nullptr) + (sip == nullptr) + (lp == nullptr);
        }
    ";
    let h_ok = parse_and_lower_c23(valid_np)?;
    ensure(
        !stratum_hir::resolve(&h_ok)?.has_errors(),
        "R-4 valid C23 nullptr conversions must resolve cleanly",
    )?;
    let m_ok = lp64_bridge.lower_from_hir(&h_ok)?;
    verify_module(&m_ok)?;
    let dumped_ok = m_ok.dump();
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut opt_m = parse_module(&dumped_ok)?;
        let mut pm = PassManager::for_level(lvl);
        pm.set_verify_each(true);
        let _ = pm.run(&mut opt_m)?;
        let got = interpret(&opt_m, "main", &[])?.value.as_signed_int();
        ensure(
            got == Some(3),
            format!("R-4 valid nullptr conversions ({lvl:?}) expected 3, got {got:?}"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 4 round 5 end-to-end C->HIR->MIR regressions (R-1..R-5, R-8)"
)]
fn review_batch4_round5_end_to_end_regressions() -> TestResult {
    let eval_c11_o012 = |src: &str, expected: i128| -> TestResult {
        let mut map = SourceMap::new();
        let file = map.add_root("r5.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        ensure(
            !lexed.has_errors(),
            format!("lex errors: {:?}", lexed.diagnostics),
        )?;
        let finalized = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C11,
        );
        let parsed = stratum_c_parser::parse_with_dialect(
            &finalized.tokens,
            interner,
            stratum_c_lexer::Dialect::C11,
        )?;
        ensure(
            !parsed.has_errors(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(
            &parsed.ast,
            stratum_c_bridge::CDataModel::lp64(),
        )?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        let resolved = stratum_hir::resolve_with_layout(
            &lowered.hir,
            Some(DataLayout::lp64().hir_resolve_layout()),
        )?;
        ensure(
            !resolved.has_errors(),
            format!("HIR sema errors: {:?}", resolved.diagnostics()),
        )?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let m = bridge.lower_from_hir(&lowered.hir)?;
        verify_module(&m)?;
        let dumped = m.dump();
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut opt_m = parse_module(&dumped)?;
            let mut pm = PassManager::for_level(lvl);
            pm.set_verify_each(true);
            let _ = pm.run(&mut opt_m)?;
            let got = interpret(&opt_m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("expected {expected}, got {got:?} at {lvl:?} for:\n{src}"),
            )?;
        }
        Ok(())
    };

    // R-1: Untaken VLA ternary branch must never execute side effects or traps (neither in
    // ordinary value context nor inside `sizeof(*(cond ? ... : ...))`).
    let r1_src = "\
        int test_inc_lhs(int cond) {
            int buf[8] = { 0 };
            int m = 3;
            int (*inc)[] = (int (*)[])buf;
            void *p = cond ? (int (*)[++m])buf : inc;
            return m * 10 + (p != 0);
        }
        int test_inc_rhs(int cond) {
            int buf[8] = { 0 };
            int m = 3;
            int (*inc)[] = (int (*)[])buf;
            void *p = cond ? inc : (int (*)[++m])buf;
            return m * 10 + (p != 0);
        }
        int test_div0_val(int cond) {
            int buf[16] = { 0 };
            int (*inc)[] = (int (*)[])buf;
            void *p = cond ? (int (*)[10 / cond])buf : inc;
            return p != 0;
        }
        int test_div0_val_rhs(int cond) {
            int buf[16] = { 0 };
            int (*inc)[] = (int (*)[])buf;
            void *p = cond ? inc : (int (*)[10 / (cond - 1)])buf;
            return p != 0;
        }
        int main(void) {
            int a = test_inc_lhs(0);          // m=3, p!=0 => 31
            int b = test_inc_lhs(1);          // m=4, p!=0 => 41
            int c = test_inc_rhs(1);          // m=3, p!=0 => 31
            int d = test_inc_rhs(0);          // m=4, p!=0 => 41
            int e = test_div0_val(0);         // 1 (no div-by-zero trap)
            int f = test_div0_val(2);         // 1
            int g = test_div0_val_rhs(1);     // 1 (no div-by-zero trap)
            return a + b + c + d + e + f + g;
        }
    ";
    // 31 + 41 + 31 + 41 + 1 + 1 + 1 = 147
    eval_c11_o012(r1_src, 147)?;
    // When `sizeof(*(cond ? ... : ...))` requires an untaken branch's impure or potentially
    // trapping VLA bound, MIR lowering must reject with `Error::Unsupported` rather than
    // silently fabricating a placeholder `1` dimension or executing the untaken expression.
    for unsupported_sizeof in [
        "int test_sizeof_side_effect(int cond) {
             int buf[8] = { 0 };
             int m = 5;
             int (*inc)[] = (int (*)[])buf;
             return (int)sizeof(*(cond ? (int (*)[++m])buf : inc));
         }",
        "int test_sizeof_div0(int cond) {
             int buf[16] = { 0 };
             return (int)sizeof(*(cond ? (int (*)[10 / cond])buf : 0));
         }",
    ] {
        let mut map = SourceMap::new();
        let file = map.add_root("r1_unsup.c", unsupported_sizeof)?;
        let mut interner = Interner::new();
        let lexed = lex(unsupported_sizeof, file, &mut interner)?;
        let finalized = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C11,
        );
        let parsed = stratum_c_parser::parse_with_dialect(
            &finalized.tokens,
            interner,
            stratum_c_lexer::Dialect::C11,
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(
            &parsed.ast,
            stratum_c_bridge::CDataModel::lp64(),
        )?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        ensure(
            matches!(
                bridge.lower_from_hir(&lowered.hir),
                Err(Error::Unsupported(_))
            ),
            format!(
                "expected Error::Unsupported for impure sizeof VLA ternary:\n{unsupported_sizeof}"
            ),
        )?;
    }

    // R-2: Pure incomplete array pointer ternaries (`c ? &a : 0`, `c ? pa : pb`) lower cleanly
    // as ordinary pointer merges without erroring as unsupported VLA ternaries.
    let r2_src = "\
        extern int ext_a[];
        int ext_a[4] = { 10, 20, 30, 40 };
        int pick_null(int c) {
            int (*r)[] = c ? &ext_a : 0;
            return r == 0;
        }
        int pick_two(int c, int (*pa)[], int (*pb)[]) {
            int (*r)[] = c ? pa : pb;
            return r == pa;
        }
        int main(void) {
            int local_b[2] = { 1, 2 };
            int (*pa)[] = &ext_a;
            int (*pb)[] = (int (*)[])local_b;
            return pick_null(0) * 1000
                + pick_null(1) * 100
                + pick_two(1, pa, pb) * 10
                + pick_two(0, pa, pb);
        }
    ";
    eval_c11_o012(r2_src, 1010)?;

    // R-3: Pointers to incomplete arrays of VLAs (`int (*p)[][n]` and `typedef int Row[n]; Row (*p)[]`)
    // retain inner VLA bounds across dereference/decay for indexing and `sizeof`.
    let r3_src = "\
        int test_direct(int n, int *buf) {
            int (*p)[][n] = (int (*)[][n])buf;
            return (*p)[1][2] + (int)sizeof((*p)[0]);
        }
        int test_typedef(int n, int *buf) {
            typedef int Row[n];
            Row (*p)[] = (Row (*)[])buf;
            return (*p)[1][2] + (int)sizeof((*p)[0]);
        }
        int test_param(int n, int (*p)[][n]) {
            return (*p)[1][2] + (int)sizeof((*p)[0]);
        }
        int main(void) {
            int buf[6] = { 1, 2, 3, 40, 50, 60 };
            // n=3: (*p)[1][2] = buf[5] = 60, sizeof((*p)[0]) = 12 => 72 each
            return test_direct(3, buf)
                + test_typedef(3, buf)
                + test_param(3, (int (*)[][3])buf);
        }
    ";
    eval_c11_o012(r3_src, 216)?;

    // R-5: `_Atomic` specifier and qualifier constraints diagnose invalid forms while accepting
    // valid C11 atomic arrays-of-atomics, outer-qualified atomics, and atomic pointers.
    for invalid_atomic in [
        "_Atomic(int [4]) a;",
        "typedef int A[4]; _Atomic A a;",
        "typedef int A[4]; _Atomic(A) a;",
        "_Atomic(const int) x;",
        "_Atomic(volatile int) x;",
        "_Atomic(_Atomic(int)) x;",
        "_Atomic(_Atomic int) x;",
        "typedef const int CI; _Atomic(CI) x;",
        "typedef _Atomic int AI; _Atomic(AI) x;",
        "typedef _Atomic(int (void)) AF;",
        "typedef int F(void); _Atomic F f;",
        "typedef int F(void); _Atomic(F) f;",
    ] {
        let mut map = SourceMap::new();
        let file = map.add_root("bad_atomic.c", invalid_atomic)?;
        let mut interner = Interner::new();
        let lexed = lex(invalid_atomic, file, &mut interner)?;
        let finalized = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C11,
        );
        let parsed = stratum_c_parser::parse_with_dialect(
            &finalized.tokens,
            interner,
            stratum_c_lexer::Dialect::C11,
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(
            &parsed.ast,
            stratum_c_bridge::CDataModel::lp64(),
        )?;
        let hir_err = if lowered.has_errors() {
            true
        } else {
            stratum_hir::resolve(&lowered.hir)?.has_errors()
        };
        ensure(
            parsed.has_errors() || hir_err,
            format!("R-5 expected diagnostic for invalid `_Atomic`: `{invalid_atomic}`"),
        )?;
    }

    let valid_atomic_src = "\
        _Atomic int arr[4];
        const _Atomic(int) ca = 7;
        _Atomic const int ac = 8;
        _Atomic int ret_atomic(void) { return 4; }
        int main(void) {
            int x = 10;
            _Atomic(const int *) ap = &x;
            const _Atomic(int *) cp = &x;
            arr[0] = 3;
            return arr[0] + ca + ac + *ap + *cp + ret_atomic();
        }
    ";
    eval_c11_o012(valid_atomic_src, 42)?;

    // R-8: Comma-separated declarators sharing a typedef specifier resolve the specifier once
    // before earlier declarators shadow the typedef name (`typedef T *T, U;` and `T T = 1, y = T;`).
    let r8_src = "\
        typedef int T;
        int test_typedef_shadow(void) {
            typedef T *T, U;
            int g = _Generic((U)0, int: 100, int *: 200, default: 300);
            return (int)sizeof(T) * 10 + (int)sizeof(U) + g;
        }
        int test_var_shadow(void) {
            T T = 1, y = T, *p = &T;
            return T + y + *p;
        }
        int test_const_shadow(void) {
            const T T = 5, *p = &T, z = T;
            return *p + z;
        }
        int main(void) {
            // LP64: sizeof(int*)=8, sizeof(int)=4 => 80 + 4 + 100 = 184
            return test_typedef_shadow() + test_var_shadow() + test_const_shadow();
        }
    ";
    // 184 + 3 + 10 = 197
    eval_c11_o012(r8_src, 197)?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 1 end-to-end C->HIR->MIR regressions (R-1, R-3, R-4, R-5)"
)]
fn review_batch5_round1_end_to_end_regressions() -> TestResult {
    let parse_and_lower_c11 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b5r1.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        ensure(
            !lexed.has_errors(),
            format!("lex errors: {:?}", lexed.diagnostics),
        )?;
        let finalized = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C11,
        );
        let parsed = stratum_c_parser::parse_with_dialect(
            &finalized.tokens,
            interner,
            stratum_c_lexer::Dialect::C11,
        )?;
        ensure(
            !parsed.has_errors(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(
            &parsed.ast,
            stratum_c_bridge::CDataModel::lp64(),
        )?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };
    let eval_c11_o012 = |src: &str, expected: i128| -> TestResult {
        let hir = parse_and_lower_c11(src)?;
        let resolved =
            stratum_hir::resolve_with_layout(&hir, Some(DataLayout::lp64().hir_resolve_layout()))?;
        ensure(
            !resolved.has_errors(),
            format!("HIR sema errors: {:?}", resolved.diagnostics()),
        )?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let m = bridge.lower_from_hir(&hir)?;
        verify_module(&m)?;
        let dumped = m.dump();
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut opt_m = parse_module(&dumped)?;
            let mut pm = PassManager::for_level(lvl);
            pm.set_verify_each(true);
            let _ = pm.run(&mut opt_m)?;
            let got = interpret(&opt_m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("expected {expected}, got {got:?} at {lvl:?} for:\n{src}"),
            )?;
        }
        Ok(())
    };

    // R-1: Function identifiers enter scope only after their declarator completes (C11 §6.2.1p7).
    {
        // (1) Outer hoisted enumerator shadowing file-scope enumerator in return-type derivation.
        let r1_shadow_src = "\
            enum { f = 8 };
            int main(void) {
                int s = (int)sizeof(enum { f = 4 });
                {
                    int (*f(void))[f];
                    return (int)sizeof(*f()) + s;
                }
            }
        ";
        // sizeof(*f()) = 4 * 4 = 16, sizeof(enum) = 4 => 20
        eval_c11_o012(r1_shadow_src, 20)?;

        // (2) Outer hoisted enumerator with no file-scope `f` referenced in return type & param.
        let r1_hoisted_only_src = "\
            int main(void) {
                int s1 = (int)sizeof(enum { f = 4 });
                int r1 = 0;
                {
                    int (*f(void))[f];
                    r1 = (int)sizeof(*f());
                }
                int s2 = (int)sizeof(enum { g = 5 });
                int r2 = 0;
                {
                    int g(int (*p)[g]);
                    r2 = _Generic(&g, int (*)(int (*)[5]): 10, default: 0);
                }
                return r1 + r2 + s1 + s2;
            }
        ";
        eval_c11_o012(r1_hoisted_only_src, 34)?;

        // (3) `_Generic` in return-type derivation sees outer block `double f`, not inner function `f`.
        let r1_generic_src = "\
            int main(void) {
                double f = 1.0;
                {
                    int (*f(void))[_Generic(f, double: 4)];
                    return (int)sizeof(*f());
                }
            }
        ";
        eval_c11_o012(r1_generic_src, 16)?;

        // (4) Function definition with same-named parameter shadows function name in body, while
        // recursive definitions still see their own function name.
        let r1_def_src = "\
            int shadow_param(int shadow_param) {
                return shadow_param + 1;
            }
            int fact(int n) {
                return n <= 1 ? 1 : n * fact(n - 1);
            }
            int main(void) {
                return shadow_param(9) + fact(4);
            }
        ";
        eval_c11_o012(r1_def_src, 34)?;
    }

    // R-3: Function types with VLA/VM parameters in prototype scope are NOT variably modified
    // unless their return type is variably modified (ISO C11 §6.2.5p20 / §6.7.6p3, C23 N2778).
    {
        let r3_valid_src = "\
            typedef void MatFn(int n, int a[][n]);
            typedef void MatFn(int n, int a[][n]);
            void (*g_fp)(int n, int a[][n]);
            struct Ops {
                void (*fp)(int n, int a[][n]);
                int tag;
            };
            union UOps {
                void (*fp)(int n, int a[][n]);
                int tag;
            };
            void noop_mat(int n, int a[][n]) {
                (void)n;
                (void)a;
            }
            int main(void) {
                extern void (*g_fp)(int n, int a[][n]);
                g_fp = noop_mat;
                struct Ops ops;
                ops.fp = g_fp;
                ops.tag = 5;
                union UOps u;
                u.tag = 3;
                goto after_fp;
                void (*local_fp)(int n, int a[][n]);
            after_fp:
                local_fp = g_fp;
                (void)local_fp;
                int g = _Generic(ops.fp, void (*)(int n, int a[][n]): 7, default: 0);
                return ops.tag + u.tag + g + ((int)sizeof(struct Ops) > 0);
            }
        ";
        eval_c11_o012(r3_valid_src, 16)?;

        // Layout-free mode accepts `sizeof(int)` in function pointer parameter bounds at file scope
        // and inside struct members.
        let r3_layout_free = "\
            void (*fp)(int a[][sizeof(int)]);
            struct S { void (*fp)(int a[][sizeof(int)]); };
        ";
        let hir_lf = parse_and_lower_c11(r3_layout_free)?;
        let resolved_lf = stratum_hir::resolve(&hir_lf)?;
        ensure(
            !resolved_lf.has_errors(),
            format!(
                "R-3 layout-free function pointer with sizeof param bound failed: {:?}",
                resolved_lf.diagnostics()
            ),
        )?;

        // Negative controls: a function pointer whose RETURN type is variably modified MUST still
        // be diagnosed as variably modified (e.g. file-scope, goto bypass, `_Generic`).
        for bad_vm_ret in [
            "extern int n; int (*(*bad_fp)(void))[n];",
            "void g(int n) { goto L; int (*(*bad_fp)(void))[n]; L: ; }",
            "int g(int n) { return _Generic((void *)0, int (*(*)(void))[n]: 1, default: 0); }",
        ] {
            let hir = parse_and_lower_c11(bad_vm_ret)?;
            let resolved = stratum_hir::resolve_with_layout(
                &hir,
                Some(DataLayout::lp64().hir_resolve_layout()),
            )?;
            ensure(
                resolved.has_errors(),
                format!("R-3 expected VM return-type diagnostic for: {bad_vm_ret}"),
            )?;
        }
    }

    // R-4: Composite VLA ternaries with definitely-initialized local or defined global bounds
    // compute exact strides/sizes without fabricating `1`, while impure/potentially-trapping/
    // uninitialized/goto-bypassed/extern bounds reject with `Error::Unsupported`.
    {
        let r4_valid_src = "\
            int g_n = 4;
            int h_local(int c, int n, void *p, int (*q)[]) {
                int k = n;
                return (c ? (int (*)[k])p : q)[1][2];
            }
            int h_local_sz(int c, int n, void *p, int (*q)[]) {
                int k = n;
                return (int)sizeof(*(c ? (int (*)[k])p : q));
            }
            int h_global(int c, void *p, int (*q)[]) {
                return (c ? (int (*)[g_n])p : q)[1][2] + (int)sizeof(*(c ? (int (*)[g_n])p : q));
            }
            int main(void) {
                int buf[8] = { 1, 2, 3, 4, 10, 20, 30, 40 };
                int (*q)[] = (int (*)[])buf;
                // buf[1*4 + 2] = 30, sizeof = 16
                return h_local(0, 4, buf, q)
                    + h_local(1, 4, buf, q)
                    + h_local_sz(0, 4, buf, q)
                    + h_local_sz(1, 4, buf, q)
                    + h_global(0, buf, q)
                    + h_global(1, buf, q);
            }
        ";
        // 30 + 30 + 16 + 16 + 46 + 46 = 184
        eval_c11_o012(r4_valid_src, 184)?;

        for bad_vla_ternary in [
            "int f(int c, void *p, int (*q)[]) {
                 int m = 3;
                 return (c ? (int (*)[++m])p : q)[1][2];
             }",
            "int f(int c, void *p, int (*q)[]) {
                 return (c ? (int (*)[10 / c])p : q)[1][2];
             }",
            "int f(int c, void *p, int (*q)[]) {
                 int k;
                 if (c) k = 4;
                 return (c ? (int (*)[k])p : q)[1][2];
             }",
            "int f(int c, void *p, int (*q)[]) {
                 if (!c) goto L;
                 int k = 4;
             L:
                 return (c ? (int (*)[k])p : q)[1][2];
             }",
            "extern int ext_n;
             int f(int c, void *p, int (*q)[]) {
                 return (c ? (int (*)[ext_n])p : q)[1][2];
             }",
        ] {
            let hir = parse_and_lower_c11(bad_vla_ternary)?;
            let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
            ensure(
                matches!(bridge.lower_from_hir(&hir), Err(Error::Unsupported(_))),
                format!("R-4 expected Error::Unsupported for:\n{bad_vla_ternary}"),
            )?;
        }
    }

    // R-5: Unsized outer dimensions (`int (*p)[][n]`, `int (*(*p)[])[n]`) never leak a fake `1`
    // sentinel into composite ternary types.
    {
        let r5_src = "\
            int sz_vla_outer(int c, int m, int n, int (*p)[][n], int (*q)[m][n]) {
                return (int)sizeof(*(c ? p : q));
            }
            int idx_vla_outer(int c, int m, int n, int (*p)[][n], int (*q)[m][n]) {
                return (c ? p : q)[1][0][0];
            }
            int sz_const_outer(int c, int n, int (*p)[][n], int (*q)[3][n]) {
                return (int)sizeof(*(c ? p : q)) + (c ? p : q)[1][0][0];
            }
            int nested_vla_outer(int c, int m, int n, int (*(*p)[])[n], int (*(*q)[m])[n]) {
                return (int)sizeof(*(c ? p : q))
                    + (int)sizeof(**(c ? p : q)[0])
                    + (*(c ? p : q))[0][1][2];
            }
            int nested_const_outer(int c, int n, int (*(*p)[])[n], int (*(*q)[3])[n]) {
                return (int)sizeof(*(c ? p : q))
                    + (int)sizeof(**(c ? p : q)[0])
                    + (*(c ? p : q))[0][1][2];
            }
            int both_incomplete_outer(int c, int n, int (*p)[][n], int (*q)[][n]) {
                return (*(c ? p : q))[1][2] + (int)sizeof((*(c ? p : q))[0]);
            }
            int main(void) {
                int buf[24];
                for (int i = 0; i < 24; i++) buf[i] = i + 1;
                int (*p)[][4] = (int (*)[][4])buf;
                int (*q)[3][4] = (int (*)[3][4])buf;
                // sz_vla_outer: 3*4*4 = 48 (both c=1 and c=0)
                // idx_vla_outer: buf[12] = 13 (both c=1 and c=0)
                // sz_const_outer: 48 + 13 = 61 (both c=1 and c=0)
                int a = sz_vla_outer(1, 3, 4, p, q) + sz_vla_outer(0, 3, 4, p, q);
                int b = idx_vla_outer(1, 3, 4, p, q) + idx_vla_outer(0, 3, 4, p, q);
                int d = sz_const_outer(1, 4, p, q) + sz_const_outer(0, 4, p, q);

                int (*rows[3])[4] = { (int (*)[4])buf, (int (*)[4])buf, (int (*)[4])buf };
                int (*(*np)[])[4] = (int (*(*)[])[4])rows;
                int (*(*nq)[3])[4] = &rows;
                // nested_vla_outer: sizeof(ptr)*3 = 24, sizeof(int[4]) = 16, buf[1*4+2] = 7 => 47 each
                // nested_const_outer: 24 + 16 + 7 = 47 each
                int e = nested_vla_outer(1, 3, 4, np, nq) + nested_vla_outer(0, 3, 4, np, nq);
                int f = nested_const_outer(1, 4, np, nq) + nested_const_outer(0, 4, np, nq);
                // both_incomplete_outer: buf[1*4+2] = 7, sizeof(int[4]) = 16 => 23 each
                int g = both_incomplete_outer(1, 4, p, p) + both_incomplete_outer(0, 4, p, p);
                return a + b + d + e + f + g;
            }
        ";
        // 96 + 26 + 122 + 94 + 94 + 46 = 478
        eval_c11_o012(r5_src, 478)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 2 regressions R-4, R-5, R-6, R-8, and R-9 end-to-end"
)]
fn review_batch5_round2_bridge_and_hir_regressions() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_c_lexer::Dialect;
    use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};

    let c23_to_hir = |src: &str, dm: CDataModel| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b5r2.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
        let parsed = parse_with_dialect(&fin.tokens, interner, Dialect::C23)?;
        ensure(
            !parsed.has_errors(),
            format!("parse errors for `{src}`: {:?}", parsed.diagnostics),
        )?;
        let res = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
        ensure(
            !res.has_errors(),
            format!("C23 lowering errors for `{src}`: {:?}", res.diagnostics),
        )?;
        Ok(res.hir)
    };
    let lp64_rl = DataLayout::lp64().hir_resolve_layout();

    // R-4: Scalar file-scope compound literals in `constexpr bool` initializers must convert
    // through their target type and reject invalid conversions.
    {
        let ok_src = "\
            constexpr bool b_trunc = (int){ 0.5 };
            constexpr bool b_wrap = (signed char){ 256 };
            constexpr bool b_nz = (int){ 1.5 };
            constexpr bool b_bool = (bool){ 0.5 };
            int g;
            constexpr bool b_ptr = (int *){ &g };
            constexpr bool b_null = (int *){ 0 };
            int main(void) {
                return (b_trunc ? 1 : 0) + (b_wrap ? 2 : 0) + (b_nz ? 4 : 0)
                    + (b_bool ? 8 : 0) + (b_ptr ? 16 : 0) + (b_null ? 32 : 0);
            }
        ";
        let hir = c23_to_hir(ok_src, CDataModel::lp64())?;
        let module = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir)?;
        verify_module(&module)?;
        ensure(
            interpret(&module, "main", &[])?.value.as_signed_int() == Some(4 + 8 + 16),
            "R-4 expected b_trunc=0, b_wrap=0, b_nz=1, b_bool=1, b_ptr=1, b_null=0",
        )?;

        for bad in [
            "constexpr bool b = (int){ 1e50 };",
            "int g; constexpr bool b = (int){ &g };",
            "constexpr bool b = (int *){ 1 };",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let res = stratum_hir::resolve_with_layout(&h, Some(lp64_rl))?;
            ensure(
                res.has_errors(),
                format!("R-4 expected HIR sema error for: {bad}"),
            )?;
        }
    }

    // R-5: `eval_const_static_addr_guarded` must validate untaken ternary branches.
    {
        for bad in [
            "int g; void f(void) { int local = 0; constexpr bool b1 = ((1 ? &g : &local) + 0) != nullptr; }",
            "int g; int foo(void); void f(void) { constexpr bool b2 = ((1 ? &g : (int *)foo()) + 0) != nullptr; }",
            "struct S { int arr[2]; }; struct S gs; void f(void) { struct S ls; constexpr bool b3 = (1 ? &gs : &ls)->arr != nullptr; }",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let res = stratum_hir::resolve_with_layout(&h, Some(lp64_rl))?;
            ensure(
                res.has_errors(),
                format!("R-5 expected HIR sema error for: {bad}"),
            )?;
        }
    }

    // R-6: `_Atomic` is not a CVR qualifier in `ternary_type` or pointer subtraction.
    {
        let ok_generic = "\
            int f(int c, void *vp, _Atomic int *ap) {
                return _Generic(c ? vp : ap, void *: 1, default: 2);
            }
            int g(int c, const _Atomic int *a1, _Atomic int *a2) {
                return _Generic(c ? a1 : a2, const _Atomic int *: 10, default: 20) + (int)(a1 - a2);
            }
            int main(void) {
                _Atomic int x[2] = { 1, 2 };
                return f(1, (void *)&x[0], &x[0]) + g(1, &x[1], &x[0]);
            }
        ";
        let hir = c23_to_hir(ok_generic, CDataModel::lp64())?;
        let module = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir)?;
        verify_module(&module)?;
        ensure(
            interpret(&module, "main", &[])?.value.as_signed_int() == Some(12),
            "R-6 expected f()=1 and g()=11 => 12",
        )?;

        for bad in [
            "void f(int c, _Atomic int *ap, int *p) { *(c ? ap : p) = 1; }",
            "void f(int c, int *p, _Atomic int *ap) { *(c ? p : ap) = 1; }",
            "void f(_Atomic int *ap, int *p) { (void)(ap - p); }",
            "void f(_Atomic int (*ap)[3], int (*p)[3]) { (void)(ap - p); }",
        ] {
            let h = c23_to_hir(bad, CDataModel::lp64())?;
            let res = stratum_hir::resolve_with_layout(&h, Some(lp64_rl))?;
            ensure(
                res.has_errors(),
                format!("R-6 expected HIR sema error for: {bad}"),
            )?;
        }
    }

    // R-8: Incomplete `extern` record, enum, and `void` objects (and prototypes with incomplete
    // record/enum value types) cleanly return `Error::Unsupported` rather than fabricating fake
    // 0-byte structs or `i32` enums, while pointers to incomplete records/enums still lower cleanly.
    {
        for unsupported in [
            "struct Opaque; extern struct Opaque ext_obj; int main(void) { return 0; }",
            "extern enum E g_e; int main(void) { return 0; }",
            "extern void ext_v; int main(void) { return 0; }",
            "struct Opaque; struct Opaque make_opaque(void); int main(void) { return 0; }",
        ] {
            let hir = c23_to_hir(unsupported, CDataModel::lp64())?;
            let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
            let err = bridge.lower_from_hir(&hir);
            ensure(
                matches!(err, Err(Error::Unsupported(_))),
                format!("R-8 expected Error::Unsupported for `{unsupported}`, got {err:?}"),
            )?;
        }

        // Array of incomplete element type is already rejected by HIR sema (ISO C11 §6.7.6.2p1).
        let incomplete_arr = c23_to_hir(
            "struct Opaque; extern struct Opaque arr[]; int main(void) { return 0; }",
            CDataModel::lp64(),
        )?;
        ensure(
            stratum_hir::resolve_with_layout(&incomplete_arr, Some(lp64_rl))?.has_errors(),
            "R-8 array of incomplete struct must be rejected by HIR sema",
        )?;

        let ptr_ok = "\
            struct Opaque;
            extern struct Opaque *g_op;
            extern enum E *g_ep;
            int main(void) { return g_op == 0 && g_ep == 0; }
        ";
        let hir = c23_to_hir(ptr_ok, CDataModel::lp64())?;
        let module = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir)?;
        verify_module(&module)?;
    }

    // R-9: `HirMirBridge::lower_resolved` validates that `ResolvedHir`'s layout and integer/char
    // ABI match `LowerOptions::data_layout` and `HirContext`.
    {
        let src =
            "int sz = (int)sizeof(void *); int main(void) { return sz + (int)sizeof(void *); }";
        let hir_lp64 = c23_to_hir(src, CDataModel::lp64())?;
        let resolved_lp64 = stratum_hir::resolve_with_layout(
            &hir_lp64,
            Some(DataLayout::lp64().hir_resolve_layout_for(&hir_lp64)),
        )?;
        let resolved_neutral = stratum_hir::resolve(&hir_lp64)?;

        // LP64 resolved + ILP32 lowering must error with `Error::Bridge`.
        let mismatch_ilp32 = HirMirBridge::with_data_layout(DataLayout::ilp32())
            .lower_resolved(&hir_lp64, &resolved_lp64);
        ensure(
            matches!(mismatch_ilp32, Err(Error::Bridge(_))),
            format!(
                "R-9 LP64 resolved + ILP32 lower must fail with Bridge, got {mismatch_ilp32:?}"
            ),
        )?;

        // Target-neutral resolved + ILP32 lowering must error with `Error::Bridge`.
        let mismatch_neutral_to_ilp32 = HirMirBridge::with_data_layout(DataLayout::ilp32())
            .lower_resolved(&hir_lp64, &resolved_neutral);
        ensure(
            matches!(mismatch_neutral_to_ilp32, Err(Error::Bridge(_))),
            format!(
                "R-9 neutral resolved + ILP32 lower must fail with Bridge, got {mismatch_neutral_to_ilp32:?}"
            ),
        )?;

        // LP64 resolved + target-neutral lowering must error with `Error::Bridge`.
        let mismatch_lp64_to_neutral =
            HirMirBridge::new().lower_resolved(&hir_lp64, &resolved_lp64);
        ensure(
            matches!(mismatch_lp64_to_neutral, Err(Error::Bridge(_))),
            format!(
                "R-9 LP64 resolved + neutral lower must fail with Bridge, got {mismatch_lp64_to_neutral:?}"
            ),
        )?;

        // Matching LP64 resolved + LP64 lowering succeeds and agrees on compile-time & runtime sizeof.
        let ok_mod = HirMirBridge::with_data_layout(DataLayout::lp64())
            .lower_resolved(&hir_lp64, &resolved_lp64)?;
        verify_module(&ok_mod)?;
        ensure(
            interpret(&ok_mod, "main", &[])?.value.as_signed_int() == Some(16),
            "R-9 matching LP64 lower_resolved expected 8 + 8 = 16",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 3 end-to-end union init, shadowed VLA typedef, constexpr _Generic, and excess/overflow regressions"
)]
fn review_batch5_round3_end_to_end_regressions() -> TestResult {
    use stratum_hir::{BinaryOp, DeclFlags, HirContext, HirNode, HirType, IntWidth, Param};

    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());

    // R-1 (updated for Batch 6 R-6 DR 413 / Clang preserve-sibling model):
    // Braced union member switches and whole-member replacements zero the union, while nested
    // subobject overrides after whole-object union/aggregate expression init overwrite only the
    // designated subobject without zero-filling (preserving sibling fields on same-member init
    // and raw bytes on cross-member runtime init, matching Clang 20/21).
    {
        let src = "\
            struct Pair { int a; int b; };
            union U { struct Pair s; unsigned long long raw; };
            struct Outer { union U u; };
            union UA { struct { int a; int b; }; unsigned long long raw; };
            struct OuterA { union UA u; };
            static const struct Outer g_ref = { .u = { .raw = 0x1122334455667788ULL }, .u.s.a = 7 };
            int main(void) {
                union U cu_raw = { .raw = 0x1122334455667788ULL };
                union U cu_same = { .s = { 10, 20 } };
                struct Outer l_braced_same = { .u = { .s = { 10, 20 } }, .u.s.a = 7 };
                struct Outer l_whole_repl = { .u = cu_raw, .u.s = { .a = 7 } };
                struct Outer l1 = { .u = cu_raw, .u.s.a = 7 };
                struct Outer l2 = { .u = { .s = { 10, 20 } }, .u = cu_raw, .u.s.a = 7 };
                struct Outer l3 = { .u = cu_same, .u.s.a = 7 };
                struct Outer base = { .u = cu_raw };
                struct Outer arr[2] = { [0] = base, [0].u.s.a = 7 };
                struct Outer arr2[2] = { [0] = base, [0].u.s.a = 7, [0].u.s.b = 8 };
                union UA cua = { .raw = 0x1122334455667788ULL };
                struct OuterA la = { .u = cua, .u.a = 7 };
                return (g_ref.u.s.a == 7 && g_ref.u.s.b == 0) * 1
                     + (l_braced_same.u.s.a == 7 && l_braced_same.u.s.b == 20) * 2
                     + (l_whole_repl.u.s.a == 7 && l_whole_repl.u.s.b == 0) * 4
                     + (l1.u.s.a == 7 && l1.u.s.b == 0x11223344) * 8
                     + (l2.u.s.a == 7 && l2.u.s.b == 0x11223344) * 16
                     + (l3.u.s.a == 7 && l3.u.s.b == 20) * 32
                     + (arr[0].u.s.a == 7 && arr[0].u.s.b == 0x11223344) * 64
                     + (arr2[0].u.s.a == 7 && arr2[0].u.s.b == 8) * 128
                     + (la.u.a == 7 && la.u.b == 0x11223344) * 256;
            }
        ";
        assert_c_eval_all(src, "main", &[], 511)?;
    }

    // R-2: Shared `HirType::Named` nested inside compound VLA/VM types (`A inner_arr[2]`,
    // `sizeof(A[2])`, `A (*p)[2]`, `A **pp`) resolves to the enclosing scope's shadowed VLA
    // typedef rather than the last scope visited by sema.
    {
        let s = stratum_diagnostics::Span::point(stratum_diagnostics::FileId::from_raw(0), 0);
        let mut cx = HirContext::new();
        let i32_ty = cx.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let sym_a = cx.intern("A")?;
        let sym_n = cx.intern("n")?;
        let sym_m = cx.intern("m")?;
        let sym_main = cx.intern("main")?;
        let sym_f = cx.intern("f")?;
        let sym_inner_arr = cx.intern("inner_arr")?;
        let sym_outer_arr = cx.intern("outer_arr")?;
        let sym_p = cx.intern("p")?;
        let sym_pp = cx.intern("pp")?;
        let sym_res = cx.intern("res")?;

        // Single shared `HirType::Named(A)` reused across outer and inner shadowing scopes.
        let named_a = cx.alloc_type(HirType::Named(sym_a))?;
        let a_arr_2 = cx.alloc_type(HirType::Array {
            element: named_a,
            length: Some(2),
        })?;
        let ptr_a_arr_2 = cx.alloc_type(HirType::Pointer(a_arr_2))?;
        let ptr_a = cx.alloc_type(HirType::Pointer(named_a))?;
        let ptr_ptr_a = cx.alloc_type(HirType::Pointer(ptr_a))?;

        // Outer typedef `typedef int A[n];`
        let n_ref = cx.alloc(HirNode::Name(sym_n), s)?;
        let outer_vla_ty = cx.alloc_type(HirType::Array {
            element: i32_ty,
            length: None,
        })?;
        cx.set_array_length_expr(outer_vla_ty, n_ref);
        let td_outer = cx.alloc(
            HirNode::TypeAlias {
                name: sym_a,
                ty: outer_vla_ty,
            },
            s,
        )?;

        // Inner block: `typedef int A[m]; A inner_arr[2]; inner_arr[1][5] = 42;
        // A (*p)[2] = &inner_arr; A **pp = 0; res = sizeof(A[2]) + sizeof(inner_arr) + (*p)[1][5];`
        let m_ref = cx.alloc(HirNode::Name(sym_m), s)?;
        let inner_vla_ty = cx.alloc_type(HirType::Array {
            element: i32_ty,
            length: None,
        })?;
        cx.set_array_length_expr(inner_vla_ty, m_ref);
        let td_inner = cx.alloc(
            HirNode::TypeAlias {
                name: sym_a,
                ty: inner_vla_ty,
            },
            s,
        )?;
        let inner_arr_decl = cx.alloc(
            HirNode::Var {
                name: sym_inner_arr,
                ty: a_arr_2,
                flags: DeclFlags::default(),
                init: None,
            },
            s,
        )?;
        let ia_ref1 = cx.alloc(HirNode::Name(sym_inner_arr), s)?;
        let idx1 = cx.alloc(HirNode::IntLiteral(1), s)?;
        let idx5 = cx.alloc(HirNode::IntLiteral(5), s)?;
        let ia_1 = cx.alloc(
            HirNode::Index {
                base: ia_ref1,
                index: idx1,
            },
            s,
        )?;
        let ia_1_5 = cx.alloc(
            HirNode::Index {
                base: ia_1,
                index: idx5,
            },
            s,
        )?;
        let c42 = cx.alloc(HirNode::IntLiteral(42), s)?;
        let assign_el = cx.alloc(
            HirNode::Assign {
                op: None,
                target: ia_1_5,
                value: c42,
            },
            s,
        )?;
        let assign_el_stmt = cx.alloc(HirNode::ExprStmt(Some(assign_el)), s)?;

        let ia_ref2 = cx.alloc(HirNode::Name(sym_inner_arr), s)?;
        let addr_ia = cx.alloc(
            HirNode::Unary {
                op: stratum_hir::UnaryOp::AddressOf,
                operand: ia_ref2,
            },
            s,
        )?;
        let ptr_var_decl = cx.alloc(
            HirNode::Var {
                name: sym_p,
                ty: ptr_a_arr_2,
                flags: DeclFlags::default(),
                init: Some(stratum_hir::HirInit::Expr(addr_ia)),
            },
            s,
        )?;
        let zero_pp = cx.alloc(HirNode::IntLiteral(0), s)?;
        let dbl_ptr_decl = cx.alloc(
            HirNode::Var {
                name: sym_pp,
                ty: ptr_ptr_a,
                flags: DeclFlags::default(),
                init: Some(stratum_hir::HirInit::Expr(zero_pp)),
            },
            s,
        )?;

        let sz_type = cx.alloc(HirNode::SizeofType(a_arr_2), s)?;
        let ia_ref3 = cx.alloc(HirNode::Name(sym_inner_arr), s)?;
        let sz_var = cx.alloc(HirNode::SizeofExpr(ia_ref3), s)?;
        let p_ref = cx.alloc(HirNode::Name(sym_p), s)?;
        let deref_p = cx.alloc(
            HirNode::Unary {
                op: stratum_hir::UnaryOp::Deref,
                operand: p_ref,
            },
            s,
        )?;
        let idx1_b = cx.alloc(HirNode::IntLiteral(1), s)?;
        let idx5_b = cx.alloc(HirNode::IntLiteral(5), s)?;
        let p_1 = cx.alloc(
            HirNode::Index {
                base: deref_p,
                index: idx1_b,
            },
            s,
        )?;
        let p_1_5 = cx.alloc(
            HirNode::Index {
                base: p_1,
                index: idx5_b,
            },
            s,
        )?;
        let sum1 = cx.alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: sz_type,
                rhs: sz_var,
            },
            s,
        )?;
        let sum2 = cx.alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: sum1,
                rhs: p_1_5,
            },
            s,
        )?;
        let sum2_i32 = cx.alloc(
            HirNode::Cast {
                ty: i32_ty,
                operand: sum2,
            },
            s,
        )?;
        let res_ref1 = cx.alloc(HirNode::Name(sym_res), s)?;
        let set_res = cx.alloc(
            HirNode::Assign {
                op: None,
                target: res_ref1,
                value: sum2_i32,
            },
            s,
        )?;
        let set_res_stmt = cx.alloc(HirNode::ExprStmt(Some(set_res)), s)?;
        let inner_block = cx.alloc(
            HirNode::Block(vec![
                td_inner,
                inner_arr_decl,
                assign_el_stmt,
                ptr_var_decl,
                dbl_ptr_decl,
                set_res_stmt,
            ]),
            s,
        )?;

        // Outer use AFTER inner block overwrites global `type_alias_resolutions[named_a]`.
        let outer_arr_decl = cx.alloc(
            HirNode::Var {
                name: sym_outer_arr,
                ty: a_arr_2,
                flags: DeclFlags::default(),
                init: None,
            },
            s,
        )?;
        let oa_ref = cx.alloc(HirNode::Name(sym_outer_arr), s)?;
        let sz_outer = cx.alloc(HirNode::SizeofExpr(oa_ref), s)?;
        let sz_outer_i32 = cx.alloc(
            HirNode::Cast {
                ty: i32_ty,
                operand: sz_outer,
            },
            s,
        )?;
        let res_init = cx.alloc(HirNode::IntLiteral(0), s)?;
        let res_decl = cx.alloc(
            HirNode::Var {
                name: sym_res,
                ty: i32_ty,
                flags: DeclFlags::default(),
                init: Some(stratum_hir::HirInit::Expr(res_init)),
            },
            s,
        )?;
        let res_ref2 = cx.alloc(HirNode::Name(sym_res), s)?;
        let total = cx.alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: res_ref2,
                rhs: sz_outer_i32,
            },
            s,
        )?;
        let ret_f = cx.alloc(HirNode::Return(Some(total)), s)?;
        let f_body = cx.alloc(
            HirNode::Block(vec![res_decl, td_outer, inner_block, outer_arr_decl, ret_f]),
            s,
        )?;
        let fn_f = cx.alloc(
            HirNode::Function {
                name: sym_f,
                params: vec![
                    Param {
                        name: Some(sym_n),
                        ty: i32_ty,
                    },
                    Param {
                        name: Some(sym_m),
                        ty: i32_ty,
                    },
                ],
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(f_body),
            },
            s,
        )?;
        let f_ref = cx.alloc(HirNode::Name(sym_f), s)?;
        let c3 = cx.alloc(HirNode::IntLiteral(3), s)?;
        let c10 = cx.alloc(HirNode::IntLiteral(10), s)?;
        let call_f = cx.alloc(
            HirNode::Call {
                callee: f_ref,
                args: vec![c3, c10],
            },
            s,
        )?;
        let ret_main = cx.alloc(HirNode::Return(Some(call_f)), s)?;
        let main_body = cx.alloc(HirNode::Block(vec![ret_main]), s)?;
        let fn_main = cx.alloc(
            HirNode::Function {
                name: sym_main,
                params: Vec::new(),
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(main_body),
            },
            s,
        )?;
        let root = cx.alloc(HirNode::Module(vec![fn_f, fn_main]), s)?;
        cx.set_root(root);

        let m_vla = lp64_bridge.lower_from_hir(&cx)?;
        verify_module(&m_vla)?;
        // sizeof(A[2]) = 80, sizeof(inner_arr) = 80, (*p)[1][5] = 42, sizeof(outer_arr) = 24 -> 226
        ensure(
            interpret(&m_vla, "main", &[])?.value.as_signed_int() == Some(226),
            "R-2 shared HirType::Named nested inside compound VLA/VM types must preserve shadowed dims",
        )?;
    }

    // R-3: Frontend `_Generic` respects C23 `constexpr` implicit top-level `const` qualification
    // (including pointers becoming `int *const` and arrays propagating `const` to elements).
    {
        let src = "\
            constexpr int x = 1;
            constexpr int *p = 0;
            constexpr int a[2] = { 1, 2 };
            int main(void) {
                int r1 = _Generic(&x, const int *: 1);
                int r2 = _Generic(&x, const int *: 2, int *: 99);
                int r3 = _Generic(&p, int *const *: 4, const int **: 99, int **: 98);
                int r4 = _Generic(a, const int *: 8, int *: 99);
                int r5 = _Generic(&a, const int (*)[2]: 16, int (*)[2]: 99);
                int r6 = _Generic(x, int: 32, const int: 99);
                return r1 + r2 + r3 + r4 + r5 + r6;
            }
        ";
        assert_c_eval_all(src, "main", &[], 63)?;
    }

    // R-10 & R-11: Excess constexpr/scalar initializers and signed ICE/constexpr overflows fail sema.
    for bad in [
        "constexpr signed char a[2] = { 1, 2, 999999999999LL };",
        "struct S { int x; }; constexpr struct S s = { 1, 2 };",
        "struct S { int x; }; constexpr struct S s = { { 1, 2 } };",
        "struct S { int x; }; struct S s = { { 1, 2 } };",
        "_Static_assert(2147483647 + 1 == -2147483648, \"\");",
        "constexpr int x = 2147483647 + 1;",
        "constexpr int y = -(-2147483647 - 1);",
        "int a[2147483647 * 2 + 3];",
        "enum E { A = 1 << 31 };",
        "enum E { B = (-1) << 1 };",
        "static int a[]; static int a[4];",
        "static int a[]; static int a[] = { 1, 2 };",
    ] {
        let hir = c_to_hir(bad)?;
        let res =
            stratum_hir::resolve_with_layout(&hir, Some(DataLayout::lp64().hir_resolve_layout()))?;
        ensure(
            res.has_errors(),
            format!("expected HIR semantic error for `{bad}`"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 5 end-to-end C23 nullptr _Generic (R-1), u8 string typing (R-3), and union whole-object init provenance (R-6)"
)]
fn review_batch5_round5_c23_generic_u8_and_union_init_regressions() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_c_lexer::Dialect;
    use stratum_mir::{OptLevel, optimize};

    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let eval_c_with = |src: &str, dialect: Dialect, dm: CDataModel| -> TestResult<i128> {
        let mut interner = Interner::new();
        let lexed = lex(src, stratum_diagnostics::FileId::from_raw(0), &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize failed: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(&fin.tokens, interner, dialect)?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse failed: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge failed: {:?}", lowered.diagnostics),
        )?;
        let mut expected = None;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = lp64_bridge.lower_from_hir(&lowered.hir)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let val = interpret(&m, "main", &[])?
                .value
                .as_signed_int()
                .ok_or("expected signed int return")?;
            if let Some(prev) = expected {
                ensure(
                    prev == val,
                    format!("opt mismatch at {lvl:?}: {prev} vs {val}"),
                )?;
            } else {
                expected = Some(val);
            }
        }
        Ok(expected.unwrap_or(0))
    };

    // R-1: `_Generic` runtime dispatch with `nullptr` and `nullptr_t` ternary expressions.
    {
        let src = "\
            int main(void) {
                int c = 1;
                int a = _Generic(nullptr, void *: 1, default: 2);
                int b = _Generic(c ? nullptr : nullptr, void *: 1, default: 2);
                int d = _Generic(c ? nullptr : 0, void *: 1, default: 2);
                int e = _Generic(c ? nullptr : (1 - 1), void *: 1, default: 2);
                int f = _Generic(c ? nullptr : (void *)0, void *: 1, default: 2);
                return a * 10000 + b * 1000 + d * 100 + e * 10 + f;
            }
        ";
        ensure(
            eval_c_with(src, Dialect::C23, CDataModel::lp64())? == 22221,
            "R-1 `_Generic` nullptr dispatch mismatch",
        )?;
    }

    // R-3: `u8"..."` is `unsigned char[N]` under C23 and `char[N]` under C11.
    {
        let src = "\
            char a[] = u8\"hi\";
            signed char b[] = u8\"hi\";
            unsigned char c[] = u8\"hi\";
            int main(void) {
                int g = _Generic(u8\"hi\", unsigned char *: 1000, char *: 2000);
                int v = (int)u8\"\\xff\"[0];
                int ok_arr = (a[0] == 'h' && b[1] == 'i' && c[2] == 0) ? 10 : 0;
                return g + ok_arr + (v < 0 ? 1 : v);
            }
        ";
        ensure(
            eval_c_with(src, Dialect::C23, CDataModel::lp64())? == 1000 + 10 + 255,
            "R-3 C23 u8 string literal must be unsigned char[N]",
        )?;
        let mut c11_dm = CDataModel::lp64();
        c11_dm.utf8_string_unsigned = false;
        ensure(
            eval_c_with(src, Dialect::C11, c11_dm)? == 2000 + 10 + 1,
            "R-3 C11 u8 string literal must be plain char[N] (signed on LP64)",
        )?;
    }

    // R-6 (updated for Batch 6 R-6 DR 413 / Clang 20/21 preserve-sibling model):
    // Static/`constexpr` and automatic union initialization agree across all 4 cases:
    // - Braced same member -> preserves sibling (`b == 20`)
    // - Braced member switch / whole-member replacement -> zeroes union (`b == 0`)
    // - Whole-expr same active member -> preserves sibling (`b == 20`) in both static & runtime
    // - Whole-expr all-zero prior union -> zero-initialized target (`b == 0`) in both static & runtime
    // - Whole-expr non-zero cross-member -> preserves raw bytes at runtime, returns `Error::Unsupported`
    //   in static/file-constexpr/block-constexpr lowering (matching Clang 20/21).
    {
        let src = "\
            struct Pair { int a; int b; };
            union U { struct Pair s; unsigned long long raw; };
            struct Outer { union U u; int extra; };

            constexpr union U cu_s = { .s = { 10, 20 } };
            constexpr union U cu_zero = { .raw = 0ULL };
            constexpr union U cu_raw = { .raw = 0x1122334455667788ULL };
            constexpr struct Outer base = { .u = { .s = { 10, 20 } }, .extra = 99 };
            constexpr struct Outer base_zero = { .u = { .raw = 0ULL }, .extra = 77 };

            static const struct Outer s_copy_u = { .u = cu_s, .u.s.a = 7 };
            static const struct Outer s_clit_u = { .u = (union U){ .s = { 10, 20 } }, .u.s.a = 7 };
            static const struct Outer s_arr[1] = { [0] = base, [0].u.s.a = 7 };
            static const struct Outer s_arr_multi[1] = { [0] = base, [0].u.s.a = 7, [0].u.s.b = 33 };
            static const struct Outer s_brace = { .u = { .s = { 10, 20 } }, .u.s.a = 7 };
            static const struct Outer s_brace_sw = { .u = { .raw = 0x1122334455667788ULL }, .u.s.a = 7 };
            static const struct Outer s_whole_repl = { .u = cu_raw, .u.s = { .a = 7 } };
            static const struct Outer s_zero_u = { .u = cu_zero, .u.s.a = 7 };
            static const struct Outer s_zero_arr[1] = { [0] = base_zero, [0].u.s.a = 7 };
            static const struct Outer s_braced_then_expr = { .u = { .s = { 1, 2 } }, .u = cu_s, .u.s.a = 7 };

            int main(void) {
                constexpr struct Outer loc_ce = { .u = cu_s, .u.s.a = 7 };
                static struct Outer stat_from_ce = loc_ce;
                constexpr struct Outer loc_ce_zero = { .u = cu_zero, .u.s.a = 7 };

                struct Outer a_copy_u = { .u = cu_s, .u.s.a = 7 };
                struct Outer a_clit_u = { .u = (union U){ .s = { 10, 20 } }, .u.s.a = 7 };
                struct Outer a_arr[1] = { [0] = base, [0].u.s.a = 7 };
                struct Outer a_arr_multi[1] = { [0] = base, [0].u.s.a = 7, [0].u.s.b = 33 };
                struct Outer a_brace = { .u = { .s = { 10, 20 } }, .u.s.a = 7 };
                struct Outer a_brace_sw = { .u = { .raw = 0x1122334455667788ULL }, .u.s.a = 7 };
                struct Outer a_whole_repl = { .u = cu_raw, .u.s = { .a = 7 } };
                struct Outer a_zero_u = { .u = cu_zero, .u.s.a = 7 };
                struct Outer a_zero_arr[1] = { [0] = base_zero, [0].u.s.a = 7 };
                struct Outer a_braced_then_expr = { .u = { .s = { 1, 2 } }, .u = cu_s, .u.s.a = 7 };
                struct Outer a_cross_raw = { .u = cu_raw, .u.s.a = 7 };

                int ok = 1;
                ok &= (loc_ce.u.s.a == 7 && loc_ce.u.s.b == 20);
                ok &= (stat_from_ce.u.s.a == 7 && stat_from_ce.u.s.b == 20);
                ok &= (loc_ce_zero.u.s.a == 7 && loc_ce_zero.u.s.b == 0);
                ok &= (s_copy_u.u.s.a == 7 && s_copy_u.u.s.b == 20);
                ok &= (a_copy_u.u.s.a == 7 && a_copy_u.u.s.b == 20);
                ok &= (s_clit_u.u.s.a == 7 && s_clit_u.u.s.b == 20);
                ok &= (a_clit_u.u.s.a == 7 && a_clit_u.u.s.b == 20);
                ok &= (s_arr[0].u.s.a == 7 && s_arr[0].u.s.b == 20 && s_arr[0].extra == 99);
                ok &= (a_arr[0].u.s.a == 7 && a_arr[0].u.s.b == 20 && a_arr[0].extra == 99);
                ok &= (s_arr_multi[0].u.s.a == 7 && s_arr_multi[0].u.s.b == 33 && s_arr_multi[0].extra == 99);
                ok &= (a_arr_multi[0].u.s.a == 7 && a_arr_multi[0].u.s.b == 33 && a_arr_multi[0].extra == 99);
                ok &= (s_brace.u.s.a == 7 && s_brace.u.s.b == 20);
                ok &= (a_brace.u.s.a == 7 && a_brace.u.s.b == 20);
                ok &= (s_brace_sw.u.s.a == 7 && s_brace_sw.u.s.b == 0);
                ok &= (a_brace_sw.u.s.a == 7 && a_brace_sw.u.s.b == 0);
                ok &= (s_whole_repl.u.s.a == 7 && s_whole_repl.u.s.b == 0);
                ok &= (a_whole_repl.u.s.a == 7 && a_whole_repl.u.s.b == 0);
                ok &= (s_zero_u.u.s.a == 7 && s_zero_u.u.s.b == 0);
                ok &= (a_zero_u.u.s.a == 7 && a_zero_u.u.s.b == 0);
                ok &= (s_zero_arr[0].u.s.a == 7 && s_zero_arr[0].u.s.b == 0 && s_zero_arr[0].extra == 77);
                ok &= (a_zero_arr[0].u.s.a == 7 && a_zero_arr[0].u.s.b == 0 && a_zero_arr[0].extra == 77);
                ok &= (s_braced_then_expr.u.s.a == 7 && s_braced_then_expr.u.s.b == 20);
                ok &= (a_braced_then_expr.u.s.a == 7 && a_braced_then_expr.u.s.b == 20);
                ok &= (a_cross_raw.u.s.a == 7 && a_cross_raw.u.s.b == 0x11223344);
                return ok;
            }
        ";
        ensure(
            eval_c_with(src, Dialect::C23, CDataModel::lp64())? == 1,
            "R-6 static/constexpr and automatic union whole-object init must agree under DR 413 preserve-sibling model",
        )?;

        // Case 4: non-zero cross-member union subobject override after whole-object constant
        // union expression returns `Error::Unsupported` uniformly for file-scope static,
        // file-scope constexpr, and block-scope constexpr.
        let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        for (label, bad_src) in [
            (
                "file-scope static cross-member union subobject override",
                "\
                    struct Pair { int a; int b; };
                    union U { struct Pair s; unsigned long long raw; };
                    struct Outer { union U u; };
                    constexpr union U cu_raw = { .raw = 0x1122334455667788ULL };
                    static const struct Outer g = { .u = cu_raw, .u.s.a = 7 };
                    int main(void) { return g.u.s.a; }
                ",
            ),
            (
                "file-scope constexpr cross-member union subobject override",
                "\
                    struct Pair { int a; int b; };
                    union U { struct Pair s; unsigned long long raw; };
                    struct Outer { union U u; };
                    constexpr union U cu_raw = { .raw = 0x1122334455667788ULL };
                    constexpr struct Outer g = { .u = cu_raw, .u.s.a = 7 };
                    int main(void) { return g.u.s.a; }
                ",
            ),
            (
                "block-scope constexpr cross-member union subobject override",
                "\
                    struct Pair { int a; int b; };
                    union U { struct Pair s; unsigned long long raw; };
                    struct Outer { union U u; };
                    constexpr union U cu_raw = { .raw = 0x1122334455667788ULL };
                    int main(void) {
                        constexpr struct Outer loc = { .u = cu_raw, .u.s.a = 7 };
                        return loc.u.s.a;
                    }
                ",
            ),
        ] {
            let mut map = SourceMap::new();
            let file = map.add_root("test.c", bad_src)?;
            let mut interner = Interner::new();
            let lexed = lex(bad_src, file, &mut interner)?;
            let finalized =
                stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
            let parsed =
                stratum_c_parser::parse_with_dialect(&finalized.tokens, interner, Dialect::C23)?;
            let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, CDataModel::lp64())?;
            ensure(
                !lowered.has_errors(),
                format!("R-6 {label} bridge failed: {:?}", lowered.diagnostics),
            )?;
            let res = lp64_bridge.lower_from_hir(&lowered.hir);
            ensure(
                matches!(res, Err(Error::Unsupported(_))),
                format!("R-6 {label} must return Error::Unsupported, got {res:?}"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 6 round 1 end-to-end regressions for R-1 through R-6 across parser, bridge, HIR sema, and MIR"
)]
fn review_batch6_round1_c_hir_mir_regressions() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_c_lexer::Dialect;
    use stratum_c_parser::{ParseResult, finalize_with_dialect, parse_with_dialect};
    use stratum_mir::optimize;

    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let parse_dialect = |src: &str, dialect: Dialect| -> TestResult<ParseResult> {
        let mut map = SourceMap::new();
        let file = map.add_root("test.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        Ok(parse_with_dialect(&finalized.tokens, interner, dialect)?)
    };
    let c23_to_hir = |src: &str| -> TestResult<HirContext> {
        let parsed = parse_dialect(src, Dialect::C23)?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let mut dm = CDataModel::lp64();
        dm.utf8_string_unsigned = true;
        let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };
    let eval_c23 = |src: &str| -> TestResult<i128> {
        let hir = c23_to_hir(src)?;
        let mut expected = None;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = lp64_bridge.lower_from_hir(&hir)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let val = interpret(&m, "main", &[])?
                .value
                .as_signed_int()
                .ok_or("expected signed int return")?;
            if let Some(prev) = expected {
                ensure(
                    prev == val,
                    format!("opt mismatch at {lvl:?}: {prev} vs {val}"),
                )?;
            } else {
                expected = Some(val);
            }
        }
        Ok(expected.unwrap_or(0))
    };

    // R-1: Declarator derivations lower payloads left-to-right (ISO C11 §6.2.1p7), and function
    // parameter lists are lowered before return-type derivations (re-entering parameter scope for
    // the body when present).
    {
        assert_c_eval_all(
            "int main(void) { int a[sizeof(enum { N = 4 })][N]; return (int)sizeof(a); }",
            "main",
            &[],
            64,
        )?;
        assert_c_eval_all(
            "enum { N = 1 }; int main(void) { int a[sizeof(enum { N = 4 })][N]; return (int)sizeof(a); }",
            "main",
            &[],
            64,
        )?;
        assert_c_eval_all(
            "struct S { char c; }; int main(void) { int a[sizeof(struct S { int x[10]; })][sizeof(struct S)]; return (int)sizeof(a); }",
            "main",
            &[],
            6400,
        )?;
        assert_c_eval_all(
            "struct S { char c; }; int main(void) { int a[sizeof(struct S)][sizeof(struct S { int x[10]; })]; return (int)sizeof(a); }",
            "main",
            &[],
            160,
        )?;
        assert_c_eval_all(
            "\
                enum { N = 4 };
                int main(void) {
                    int (*f(int (*p)[N]))[sizeof(enum { N = 8 })];
                    int x[4] = { 0 };
                    (void)sizeof(f(&x));
                    return N;
                }
            ",
            "main",
            &[],
            8,
        )?;
        assert_c_eval_all(
            "\
                int (*f(int x))[sizeof(enum { M = 8 })] {
                    (void)x;
                    return 0;
                }
                int main(void) {
                    (void)f(1);
                    return M;
                }
            ",
            "main",
            &[],
            8,
        )?;
        assert_c_eval_all(
            "\
                struct S { char c; };
                int main(void) {
                    struct S s = { 0 };
                    int (*f(struct S p))[sizeof(struct S { int x[10]; })];
                    (void)sizeof(f(s));
                    return (int)sizeof(struct S);
                }
            ",
            "main",
            &[],
            40,
        )?;
        for bad_incomplete in [
            "int a[sizeof(struct S)][sizeof(struct S { int x; })];",
            "int main(void) { int a[sizeof(struct S)][sizeof(struct S { int x; })]; return (int)sizeof(a); }",
            "int main(void) { return (int)sizeof(struct S) + (int)sizeof(struct S { int x; }); }",
            "int main(void) { return (int)sizeof(struct S[sizeof(struct S { int x; })]); }",
            "struct S; int main(void) { int a[sizeof(struct S)][sizeof(struct S { int x; })]; return (int)sizeof(a); }",
        ] {
            let err_from_pipeline = c_to_hir(bad_incomplete).and_then(|h| {
                if stratum_hir::resolve(&h)?.has_errors() {
                    Err("hir sema error".into())
                } else {
                    Ok(())
                }
            });
            ensure(
                err_from_pipeline.is_err(),
                format!("R-1 invalid incomplete sizeof must be rejected: {bad_incomplete}"),
            )?;
        }
    }

    // R-2: Declaratorless `_Atomic(type-name);` (and `typeof(type-name);`) rejects enum forward
    // references, tag-kind mismatches, bare tag references, and declarations that declare nothing
    // at parse, bridge, and MIR stages, while still accepting `_Atomic(struct AS { ... });`.
    {
        for bad_atomic in [
            "_Atomic(enum Undeclared);",
            "struct S { int x; }; _Atomic(enum S);",
            "struct S { int x; }; _Atomic(union S);",
            "struct S { int x; }; _Atomic(struct S);",
            "struct S { int x; }; _Atomic(struct S *);",
            "int f(void) { _Atomic(struct Fwd); { struct Fwd *p = 0; (void)p; } struct Fwd { int x; }; return 0; }",
        ] {
            let parsed = parse_dialect(bad_atomic, Dialect::C11)?;
            ensure(
                !parsed.diagnostics.is_empty(),
                format!("R-2 parser must reject declaratorless _Atomic: {bad_atomic}"),
            )?;
        }
        for bad_typeof in [
            "typeof(enum Undeclared);",
            "struct S { int x; }; typeof(struct S);",
        ] {
            let parsed = parse_dialect(bad_typeof, Dialect::C23)?;
            ensure(
                !parsed.diagnostics.is_empty(),
                format!("R-2 parser must reject declaratorless typeof: {bad_typeof}"),
            )?;
        }
    }

    // R-3: Declaratorless tag/enum declarations reject function specifiers (`inline`, `_Noreturn`)
    // and storage-class specifiers (`constexpr`, `_Thread_local`, `register`, `auto`, `typedef`,
    // `static`, `extern`).
    {
        for bad_spec in [
            "inline struct S { int x; };",
            "_Noreturn struct S { int x; };",
            "inline enum { A = 1 };",
            "_Thread_local struct S { int x; };",
            "register struct S { int x; };",
            "auto struct S { int x; };",
            "typedef struct S { int x; };",
            "static struct S { int x; };",
            "extern struct S { int x; };",
            "static struct S;",
        ] {
            ensure(
                c_to_hir(bad_spec).is_err(),
                format!("R-3 declaratorless specifier must be rejected: {bad_spec}"),
            )?;
        }
        ensure(
            c23_to_hir("constexpr struct S { int x; };").is_err(),
            "R-3 `constexpr struct S { int x; };` must be rejected",
        )?;
    }

    // R-4: `eval_const_bool_guarded` and `constexpr bool` must reject illegal address-carrying
    // integer expressions in short-circuited `&&`, `||`, and `?:`.
    {
        for bad_bool in [
            "int g; constexpr bool b = (0 && (long)&g);",
            "int g; constexpr bool b = (1 || (long)&g);",
            "int g; constexpr bool b = (1 ? 0 : (long)&g);",
            "int g; constexpr bool b = (0 ? (long)&g : 1);",
            "int g; constexpr struct { bool b; } s = { 0 && (long)&g };",
            "int g; constexpr struct { bool b; } s = { 1 || (long)&g };",
            "int g; constexpr struct { bool b; } s = { 1 ? 0 : (long)&g };",
            "int g; constexpr bool b = (0 && (long)&g); int arr[b + 1];",
        ] {
            let h = c23_to_hir(bad_bool)?;
            ensure(
                lp64_bridge.lower_from_hir(&h).is_err(),
                format!("R-4 illegal address-carrying bool must be rejected: {bad_bool}"),
            )?;
        }
    }

    // R-5: `eval_const_bool_guarded` evaluates same-base non-null pointer comparisons (`==`, `!=`,
    // `<`, `<=`, `>`, `>=`), propagating `constexpr` pointer metadata and supporting short-circuit
    // constant evaluation on same-base pointer conditions.
    {
        let r5_src = "\
            int g;
            int arr[4];
            int helper(void) { return 0; }
            constexpr bool b_eq = (&g == &g);
            constexpr bool b_ne = (&g != &g);
            constexpr bool b_arr_eq = (&arr[0] == &arr[1]);
            constexpr bool b_arr_lt = (&arr[0] < &arr[1]);
            constexpr bool b_arr_le = (&arr[0] <= &arr[0]);
            constexpr bool b_arr_gt = (&arr[1] > &arr[0]);
            constexpr bool b_arr_ge = (&arr[0] >= &arr[1]);
            constexpr bool b_fn_eq = (&helper == &helper);
            int ice_arr[b_eq + b_arr_lt + 1];
            constexpr int *r = (&g == &g) ? &g : nullptr;
            constexpr bool r_nonnull = (r != nullptr);
            static int *q = r + 0;
            static bool same = (r == &g);
            static bool sc_or = ((&g == &g) || (1 / 0));
            static int *sc_tern = ((&g == &g) ? &g : (int *)(1 / 0));
            int main(void) {
                return (b_eq == 1) * 1
                     + (b_ne == 0) * 2
                     + (b_arr_eq == 0) * 4
                     + (b_arr_lt == 1) * 8
                     + (b_arr_le == 1) * 16
                     + (b_arr_gt == 1) * 32
                     + (b_arr_ge == 0) * 64
                     + (b_fn_eq == 1) * 128
                     + (sizeof(ice_arr) == 3 * sizeof(int)) * 256
                     + (r_nonnull == 1 && q == &g && same == 1) * 512
                     + (sc_or == 1 && sc_tern == &g) * 1024;
            }
        ";
        ensure(
            eval_c23(r5_src)? == 2047,
            "R-5 same-base pointer comparisons must evaluate cleanly in constexpr and static initializers",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 6 round 3 R-2 empty/union/constexpr initializers, R-3 non-compound assign lowering, and R-4..R-6 hoisted tag completions"
)]
fn review_batch6_round3_c_hir_mir_regressions() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let c23_to_hir = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("r3.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        let parsed = stratum_c_parser::parse_with_dialect(
            &finalized.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        let res = stratum_c_bridge::lower(&parsed.ast)?;
        ensure(
            !res.has_errors(),
            format!("unexpected C23 bridge errors: {:?}", res.diagnostics),
        )?;
        Ok(res.hir)
    };

    // R-2: Invalid initializers for empty records, unions with empty anonymous structs, and
    // constexpr records initialized with non-record scalars must all fail HIR semantic resolution.
    for bad in [
        "void g(void); union U { struct { int : 4; }; int x; }; void f(void) { union U u = { g() }; (void)u; }",
        "void g(void); struct Empty { int : 4; }; struct Outer { struct Empty e; int x; }; void f(void) { struct Outer o = { .e = g() }; (void)o; }",
        "struct Empty { int : 4; }; struct Outer { struct Empty e; int x; }; void f(void) { struct Outer o = { .e = 42 }; (void)o; }",
        "void g(void); struct Empty {}; void f(void) { struct Empty a[] = { g() }; (void)a; }",
        "struct Empty {}; void f(void) { struct Empty a[] = { 42 }; (void)a; }",
        "void g(void); struct Empty {}; void f(void) { struct Empty b[2] = { [0] = g() }; (void)b; }",
        "void g(void); struct Empty {}; void f(void) { struct Empty b[2] = { g() }; (void)b; }",
        "struct Pad { int : 3; }; union UP { struct Pad p; int x; }; static union UP g = { .p = 1 };",
        "struct Pad { int : 3; }; union UP { struct Pad p; int x; }; static union UP g = { 1, .x = 9 };",
        "struct Zero { int a[0]; }; union UZ { struct Zero z; int x; }; static union UZ g = { .z = 1 };",
        "void g(void); struct Zero { int a[0]; }; union UZ { struct Zero z; int x; }; void f(void) { union UZ u = { .z = g() }; (void)u; }",
        "union U { struct { int : 4; }; int x; }; constexpr union U cu = { 1.5 };",
        "struct Empty { int : 4; }; union UNamed { struct Empty e; int x; }; constexpr union UNamed cu = { 1.5 };",
        "struct S { int x; }; constexpr struct S cs = 42;",
    ] {
        let h = c23_to_hir(bad)?;
        let res = stratum_hir::resolve(&h)?;
        ensure(
            res.has_errors(),
            format!("R-2 invalid empty/union/constexpr init must fail sema: `{bad}`"),
        )?;
        ensure(
            lp64_bridge.lower_from_hir(&h).is_err(),
            format!("R-2 invalid empty/union/constexpr init must fail MIR lowering: `{bad}`"),
        )?;
    }

    // R-2 valid parity: union whose first member is an empty anonymous struct skips it and
    // initializes the first named member `x` consistently in both static and local contexts.
    {
        let valid_u = "\
            union U { struct { int : 4; }; int x; };
            static union U gu = { 42 };
            constexpr union U cu = { 10 };
            constexpr struct S { int v; } cs1 = { 7 };
            constexpr struct S cs2 = cs1;
            int main(void) {
                union U lu = { 5 };
                return gu.x + cu.x + lu.x + cs2.v;
            }
        ";
        let h = c23_to_hir(valid_u)?;
        let m = lp64_bridge.lower_from_hir(&h)?;
        verify_module(&m)?;
        let got = interpret(&m, "main", &[])?.value.as_signed_int();
        ensure(
            got == Some(64),
            format!("R-2 valid union with empty anon struct expected 64, got {got:?}"),
        )?;
    }

    // R-3: Non-compound BinaryOp in `HirNode::Assign` fails `lower_from_hir`.
    {
        let s = default_span();
        let mut cx = HirContext::new();
        let i32_t = cx.alloc_type(stratum_hir::HirType::Int {
            signed: true,
            width: stratum_hir::IntWidth::W32,
        })?;
        let px = cx.intern("x")?;
        let lhs = cx.alloc(stratum_hir::HirNode::Name(px), s)?;
        let rhs = cx.alloc(stratum_hir::HirNode::IntLiteral(1), s)?;
        let asn = cx.alloc(
            stratum_hir::HirNode::Assign {
                op: Some(stratum_hir::BinaryOp::Eq),
                target: lhs,
                value: rhs,
            },
            s,
        )?;
        let ret = cx.alloc(stratum_hir::HirNode::Return(Some(asn)), s)?;
        let body = cx.alloc(stratum_hir::HirNode::Block(vec![ret]), s)?;
        let f_sym = cx.intern("f")?;
        let func = cx.alloc(
            stratum_hir::HirNode::Function {
                name: f_sym,
                params: vec![stratum_hir::Param {
                    name: Some(px),
                    ty: i32_t,
                }],
                ret: i32_t,
                variadic: false,
                flags: stratum_hir::DeclFlags::default(),
                body: Some(body),
            },
            s,
        )?;
        let root = cx.alloc(stratum_hir::HirNode::Module(vec![func]), s)?;
        cx.set_root(root);
        ensure(
            lp64_bridge.lower_from_hir(&cx).is_err(),
            "R-3 non-compound BinaryOp::Eq in HirNode::Assign must fail lower_from_hir",
        )?;
    }

    // R-4, R-5, R-6: Inline tag completion inside cast operand, compound-literal initializer,
    // variable initializer (block & file scope), comma operand, and `for` step must be rejected.
    for bad in [
        // R-4: Cast and compound literal
        "int f(void) { return (int)(enum E)sizeof(enum E { A = 1 }); }",
        "int f(void) { enum E; return (int)(enum E)sizeof(enum E { A = 1 }); }",
        "int f(void) { return ((struct S){ .x = (int)sizeof(struct S { int x; }) }).x; }",
        "int f(void) { struct S; return ((struct S){ .x = (int)sizeof(struct S { int x; }) }).x; }",
        "int f(void) { return ((struct S[]){ { .x = (int)sizeof(struct S { int x; }) } })[0].x; }",
        "int f(void) { typedef struct S SAlias; return ((SAlias){ .x = (int)sizeof(struct S { int x; }) }).x; }",
        "int f(void) { return ((struct S[sizeof(struct S { int x; })]){ 0 })[0].x; }",
        // R-5: Variable initializer (block and file scope) & declarator array bound
        "int f(void) { struct S s = { .x = (int)sizeof(struct S { int x; }) }; return s.x; }",
        "struct S s = { .x = (int)sizeof(struct S { int x; }) };",
        "int f(void) { struct S a[] = { { .x = (int)sizeof(struct S { int x; }) } }; return a[0].x; }",
        "struct S a[] = { { .x = (int)sizeof(struct S { int x; }) } };",
        "int f(void) { enum E *p = 0; enum E e = sizeof(enum E { A = 1 }); return (int)e + (p != 0); }",
        "enum E *p = 0; enum E e = sizeof(enum E { A = 1 });",
        "int f(void) { struct S a[sizeof(struct S { int x; })]; return a[0].x; }",
        // R-6: Comma expression and `for` header cond/step
        "int f(void) { struct S *p = 0; return (*p, 1) + (int)sizeof(struct S { int x; }); }",
        "int f(void) { struct S *p = 0; return (*p, (int)sizeof(struct S { int x; })); }",
        "int f(void) { for (enum E *p = 0; *p; (void)sizeof(enum E { A = 1 })) {} return 0; }",
        // Related subexpression ordering: earlier operand internally requires completeness before
        // later operand completes the tag.
        "void *f(void) { struct S *p = 0; return (p + 1) + (int)sizeof(struct S { int x; }); }",
        "int f(void) { struct S *p = 0; return p->x + (int)sizeof(struct S { int x; }); }",
        "int f(void) { struct S; return (int)sizeof(struct S) + (int)sizeof(struct S { int x; }); }",
        "int f(void) { struct S *p = 0; return p[0].x + (int)sizeof(struct S { int x; }); }",
    ] {
        let mut map = SourceMap::new();
        let file = map.add_root("r456.c", bad)?;
        let mut interner = Interner::new();
        let lexed = lex(bad, file, &mut interner)?;
        let finalized = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&finalized.tokens, interner)?;
        let lowered = lower_c_to_hir(&parsed.ast)?;
        let had_err = lowered.has_errors()
            || stratum_hir::resolve(&lowered.hir)?.has_errors()
            || lp64_bridge.lower_from_hir(&lowered.hir).is_err();
        ensure(
            had_err,
            format!("R-4/R-5/R-6 invalid inline tag completion must fail: `{bad}`"),
        )?;
    }

    // Valid contrast cases for R-4/R-5/R-6 must continue to work cleanly.
    {
        let ok_src = "\
            struct S s_tent;
            struct S { int x; };
            int main(void) {
                struct T *pt = (struct T *)sizeof(struct T { int y; });
                int a = ((struct U { int z; }){ .z = 7 }).z;
                int b = (int)(enum E { EV = 3 })EV;
                return a + b + (pt != 0) + s_tent.x;
            }
        ";
        assert_c_eval_all(ok_src, "main", &[], 11)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end C/HIR/MIR regression tests for batch-6 round-4 R-2, R-3, and R-5"
)]
fn review_batch6_round4_r2_r3_r5_end_to_end_regressions() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());

    // R-2: Unsized arrays and compound literals of unions whose leading anonymous record has no
    // initable members must infer length 2 (`sizeof == 16`), not length 4 (`sizeof == 32`).
    {
        let r2_c = "\
            union U {
                struct { int : 3; };
                struct { int a; int b; };
            };
            union U2 {
                struct {};
                struct { int a; int b; };
            };
            union U3 {
                union { struct { int : 5; }; };
                struct { int a; int b; };
            };
            union U g_arr[] = { 1, 2, 3, 4 };
            int main(void) {
                union U l_arr[] = { 1, 2, 3, 4 };
                union U2 l_arr2[] = { 10, 20, 30, 40 };
                union U3 l_arr3[] = { 5, 6, 7, 8 };
                int cl_sz = (int)sizeof((union U[]){ 1, 2, 3, 4 });
                int cl_val = ((union U[]){ 1, 2, 3, 4 })[1].b;
                return (int)sizeof(g_arr) * 10000
                    + (int)sizeof(l_arr) * 100
                    + (int)sizeof(l_arr2)
                    + (int)sizeof(l_arr3)
                    + cl_sz
                    + (g_arr[0].a == 1 && g_arr[0].b == 2 && g_arr[1].a == 3 && g_arr[1].b == 4)
                    + (l_arr[1].a == 3 && l_arr[1].b == 4)
                    + (l_arr2[1].b == 40)
                    + (l_arr3[1].b == 8)
                    + (cl_val == 4);
            }
        ";
        // 16*10000 + 16*100 + 16 + 16 + 16 + 5 = 161653
        assert_c_eval_all(r2_c, "main", &[], 161_653)?;
    }

    // R-3: 36-level anonymous-record DAG must lower to MIR in linear time for both positional
    // initializers (`field_is_initable`) and designated initializers (`find_named_field_step`).
    for kind in [
        stratum_hir::RecordKind::Struct,
        stratum_hir::RecordKind::Union,
    ] {
        use stratum_hir::{
            DeclFlags, Designator, Field, HirContext, HirInit, HirNode, HirType, InitEntry,
            IntWidth, RecordKind, TagKind,
        };
        let s = stratum_diagnostics::Span::point(stratum_diagnostics::FileId::from_raw(0), 0);
        let mut cx = HirContext::new();
        let int_ty = cx.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let one_bf = cx.alloc(HirNode::IntLiteral(1), s)?;
        let mut items = Vec::new();
        let tag_kind = match kind {
            RecordKind::Struct => TagKind::Struct,
            RecordKind::Union => TagKind::Union,
        };
        let d0_sym = cx.intern("D0")?;
        let d0 = cx.alloc(
            HirNode::Record {
                kind,
                tag: Some(d0_sym),
                fields: vec![Field {
                    name: None,
                    ty: int_ty,
                    bit_width: Some(one_bf),
                }],
            },
            s,
        )?;
        items.push(d0);
        let mut prev_ty = cx.alloc_type(HirType::Tag {
            kind: tag_kind,
            name: Some(d0_sym),
        })?;
        for level in 1..=36_u32 {
            let sym = cx.intern(&format!("D{level}"))?;
            let rec = cx.alloc(
                HirNode::Record {
                    kind,
                    tag: Some(sym),
                    fields: vec![
                        Field {
                            name: None,
                            ty: prev_ty,
                            bit_width: None,
                        },
                        Field {
                            name: None,
                            ty: prev_ty,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )?;
            items.push(rec);
            prev_ty = cx.alloc_type(HirType::Tag {
                kind: tag_kind,
                name: Some(sym),
            })?;
        }
        let target_sym = cx.intern("target")?;
        let leaf_sym = cx.intern("Leaf")?;
        let leaf_rec = cx.alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(leaf_sym),
                fields: vec![Field {
                    name: Some(target_sym),
                    ty: int_ty,
                    bit_width: None,
                }],
            },
            s,
        )?;
        items.push(leaf_rec);
        let leaf_ty = cx.alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: Some(leaf_sym),
        })?;

        let outer_sym = cx.intern("Outer")?;
        let outer_rec = cx.alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(outer_sym),
                fields: vec![
                    Field {
                        name: None,
                        ty: prev_ty,
                        bit_width: None,
                    },
                    Field {
                        name: None,
                        ty: leaf_ty,
                        bit_width: None,
                    },
                ],
            },
            s,
        )?;
        items.push(outer_rec);
        let outer_ty = cx.alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: Some(outer_sym),
        })?;

        let x_sym = cx.intern("x")?;
        let v10 = cx.alloc(HirNode::IntLiteral(10), s)?;
        let x_var = cx.alloc(
            HirNode::Var {
                name: x_sym,
                ty: outer_ty,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![InitEntry {
                    designators: Vec::new(),
                    value: HirInit::Expr(v10),
                }])),
            },
            s,
        )?;
        let y_sym = cx.intern("y")?;
        let v32 = cx.alloc(HirNode::IntLiteral(32), s)?;
        let y_var = cx.alloc(
            HirNode::Var {
                name: y_sym,
                ty: outer_ty,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![InitEntry {
                    designators: vec![Designator::Field(target_sym)],
                    value: HirInit::Expr(v32),
                }])),
            },
            s,
        )?;
        let x_ref = cx.alloc(HirNode::Name(x_sym), s)?;
        let x_t = cx.alloc(
            HirNode::Member {
                base: x_ref,
                field: target_sym,
                arrow: false,
            },
            s,
        )?;
        let y_ref = cx.alloc(HirNode::Name(y_sym), s)?;
        let y_t = cx.alloc(
            HirNode::Member {
                base: y_ref,
                field: target_sym,
                arrow: false,
            },
            s,
        )?;
        let sum = cx.alloc(
            HirNode::Binary {
                op: stratum_hir::BinaryOp::Add,
                lhs: x_t,
                rhs: y_t,
            },
            s,
        )?;
        let ret = cx.alloc(HirNode::Return(Some(sum)), s)?;
        let body = cx.alloc(HirNode::Block(vec![x_var, y_var, ret]), s)?;
        let main_sym = cx.intern("main")?;
        let main_fn = cx.alloc(
            HirNode::Function {
                name: main_sym,
                params: Vec::new(),
                ret: int_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            s,
        )?;
        items.push(main_fn);

        let root = cx.alloc(HirNode::Module(items), s)?;
        cx.set_root(root);

        let m = lp64_bridge.lower_from_hir(&cx)?;
        verify_module(&m)?;
        if kind == RecordKind::Union {
            // For the compact union DAG (`sizeof(Outer) == 8`), also execute and verify 10 + 32.
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(42),
                format!("R-3 36-level union DAG expected 42, got {got:?}"),
            )?;
        }
    }

    // R-5: Incomplete struct/union member types completed later in the same struct/union body
    // (via another member, an array length, or the member's own array bound) must be rejected.
    for bad in [
        "int f(void) { struct S; struct T { struct S m; struct S { int x; } k; }; return (int)sizeof(struct T); }",
        "int f(void) { struct S; struct T { struct S m; int n[sizeof(struct S { int x; })]; }; return (int)sizeof(struct T); }",
        "int f(void) { struct S; struct T { struct S a[sizeof(struct S { int x; })]; }; return (int)sizeof(struct T); }",
        "int f(void) { struct T { struct S m; struct S { int x; } k; }; return (int)sizeof(struct T); }",
        "struct S; struct T { struct S m; struct S { int x; } k; };",
        "int f(void) { union U; union T { union U m; union U { int x; } k; }; return (int)sizeof(union T); }",
        "int f(void) { struct S; typedef struct S S_t; struct T { S_t m; struct S { int x; } k; }; return (int)sizeof(struct T); }",
    ] {
        let mut map = SourceMap::new();
        let file = map.add_root("r5.c", bad)?;
        let mut interner = Interner::new();
        let lexed = lex(bad, file, &mut interner)?;
        let finalized = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&finalized.tokens, interner)?;
        let lowered = lower_c_to_hir(&parsed.ast)?;
        let had_err = lowered.has_errors()
            || stratum_hir::resolve(&lowered.hir)?.has_errors()
            || lp64_bridge.lower_from_hir(&lowered.hir).is_err();
        ensure(
            had_err,
            format!("R-5 incomplete member completed later in same record must fail: `{bad}`"),
        )?;
    }

    // Valid contrast cases for R-5 must continue to succeed and evaluate cleanly.
    {
        let ok_src = "\
            int main(void) {
                struct S;
                struct T1 { struct S *p; struct S { int x; } k; };
                struct U;
                struct T2 { int n[sizeof(struct U { int x; })]; struct U m; };
                struct T1 t1 = { 0, { 7 } };
                struct T2 t2 = { { 1, 2, 3, 4 }, { 5 } };
                return t1.k.x + t2.m.x + t2.n[3];
            }
        ";
        assert_c_eval_all(ok_src, "main", &[], 16)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end regressions covering R-1, R-2, and R-3 across C -> HIR -> MIR -> interpret"
)]
fn review_batch6_round5_regressions() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let parse_and_lower = |src: &str,
                           dialect: stratum_c_lexer::Dialect|
     -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("r5_b6.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized =
            stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        let parsed = stratum_c_parser::parse_with_dialect(&finalized.tokens, interner, dialect)?;
        ensure(
            !parsed.has_errors(),
            format!("parse failed for `{src}`: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(
            &parsed.ast,
            stratum_c_bridge::CDataModel::lp64(),
        )?;
        ensure(
            !lowered.has_errors(),
            format!("C->HIR failed for `{src}`: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };

    // R-1: Ambiguous `_Generic` controlling expressions compatible with multiple mutually
    // incompatible associations must be rejected in HIR semantic resolution.
    for (label, dialect, bad_src) in [
        (
            "unprototyped fn ptr",
            stratum_c_lexer::Dialect::C11,
            "void (*fp)(); int x = _Generic(fp, void (*)(int): 1, void (*)(double): 2);",
        ),
        (
            "unprototyped fn ptr with default",
            stratum_c_lexer::Dialect::C11,
            "void (*fp)(); int x = _Generic(fp, void (*)(int): 1, void (*)(double): 2, default: 3);",
        ),
        (
            "pointer to incomplete array",
            stratum_c_lexer::Dialect::C23,
            "extern int a[]; int (*p)[] = &a; int x = _Generic(p, int (*)[3]: 1, int (*)[4]: 2);",
        ),
        (
            "pointer to VLA",
            stratum_c_lexer::Dialect::C23,
            "void f(int n) { int a[n]; int (*p)[n] = &a; int x = _Generic(p, int (*)[3]: 1, int (*)[4]: 2); (void)x; }",
        ),
    ] {
        let hir = parse_and_lower(bad_src, dialect)?;
        let resolved =
            stratum_hir::resolve_with_layout(&hir, Some(DataLayout::lp64().hir_resolve_layout()))?;
        ensure(
            resolved.has_errors() && lp64_bridge.lower_from_hir(&hir).is_err(),
            format!("R-1 ({label}) ambiguous _Generic must fail: `{bad_src}`"),
        )?;
    }

    // Positive R-1 contrast: single matching association succeeds and selects the match.
    {
        let c11_ok = "\
            void (*fp)();
            int main(void) { return _Generic(fp, void (*)(int): 9, double *: 2); }
        ";
        let hir = parse_and_lower(c11_ok, stratum_c_lexer::Dialect::C11)?;
        let m = lp64_bridge.lower_from_hir(&hir)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(9),
            "R-1 C11 single-match unprototyped fn ptr must return 9",
        )?;

        let arr_ok = "\
            int a[3] = { 1, 2, 3 };
            int main(void) {
                extern int a[];
                int (*p)[] = &a;
                return _Generic(p, int (*)[3]: 5, double *: 2);
            }
        ";
        assert_c_eval_all(arr_ok, "main", &[], 5)?;

        let vla_ok = "\
            int f(int n) {
                int a[n];
                int (*p)[n] = &a;
                return _Generic(p, int (*)[3]: 7, double *: 2);
            }
            int main(void) { return f(5); }
        ";
        let m_vla_text = c_to_mir(vla_ok)?.dump();
        for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&m_vla_text)?;
            let _ = PassManager::for_level(level).run(&mut m)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(7),
                format!("R-1 VLA single-match must return 7 at {level:?}"),
            )?;
        }
    }

    // R-2: Qualified function return types and cast expressions produce unqualified result types.
    {
        let call_generic = "\
            struct S { int a[3]; };
            const struct S f(void) {
                struct S s = { { 1, 2, 3 } };
                return s;
            }
            int main(void) {
                return _Generic(f().a, int *: 1, const int *: 2);
            }
        ";
        assert_c_eval_all(call_generic, "main", &[], 1)?;

        let call_subscript_assign = "\
            struct S { int a[3]; };
            const struct S f(void);
            void g(void) { f().a[0] = 1; }
            int main(void) { return 42; }
        ";
        assert_c_eval_all(call_subscript_assign, "main", &[], 42)?;

        let cast_unqual = "\
            int main(void) {
                int x = 5;
                return _Generic((const int)x, int: 11, const int: 22);
            }
        ";
        assert_c_eval_all(cast_unqual, "main", &[], 11)?;
    }

    // R-3: Forward-declared initialized and tentative globals referenced in ternary VLA bounds
    // must lower cleanly because Pass 2a populates all module globals before Pass 2b lowers bodies.
    {
        let fwd_init = "\
            extern int N;
            int f(int cond) {
                int a[4] = { 1, 2, 3, 4 };
                int (*p)[4] = &a;
                return (int)sizeof(*(cond ? (int (*)[])p : (int (*)[N])0));
            }
            int N = 4;
            int main(void) { return f(1) * 100 + f(0); }
        ";
        assert_c_eval_all(fwd_init, "main", &[], 1616)?;

        let fwd_tentative = "\
            extern int N;
            int f(int cond) {
                int a[4] = { 1, 2, 3, 4 };
                int (*p)[4] = &a;
                return (int)sizeof(*(cond ? (int (*)[])p : (int (*)[N])0));
            }
            int N;
            int main(void) {
                N = 4;
                return f(1) * 100 + f(0);
            }
        ";
        assert_c_eval_all(fwd_tentative, "main", &[], 1616)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end C/HIR/MIR regression tests for batch-6 round-6 R-1, R-2, and R-3"
)]
fn review_batch6_round6_regressions() -> TestResult {
    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let neutral_bridge = HirMirBridge::new();

    // R-1: Byte-aligned but naturally misaligned bit-fields and packed-struct bit-fields must
    // lower via `bitfield.load`/`bitfield.store` (never unaligned scalar `Load`/`Store` with
    // `align: None` or `field_addr` on a bit-field), evaluate across LP64/ILP32/big-endian, and
    // raise cleanly back to HIR/C both with and without an explicit target `DataLayout`.
    {
        let odd_bf_src = "\
            struct S { unsigned int a : 8; unsigned int b : 16; };
            struct S2 { unsigned long long a : 8; unsigned long long b : 32; };
            struct S3 { int a : 8; int b : 16; };
            struct Full { unsigned int a : 32; };
            union U { unsigned int a : 16; unsigned int b : 32; };
            struct V { unsigned int a : 8; volatile unsigned int b : 16; };
            unsigned int rw_vol(struct V *vp, unsigned int x) {
                vp->b = x;
                return vp->b;
            }
            int main(void) {
                struct S s = { 0x12u, 0x3456u };
                s.b += 1u;
                struct S2 s2 = { 0xABu, 0x12345678u };
                s2.b = 0x00102030u;
                struct S3 s3 = { -5, -1234 };
                struct Full p = { 42u };
                union U u = { .a = 100u };
                struct V v = { 7u, 0u };
                unsigned int vr = rw_vol(&v, 0x0102u);
                return (int)s.a + (int)s.b + (int)(s2.b & 0xFFFFu) + s3.a + s3.b
                    + (int)p.a + (int)u.a + (int)vr;
            }
        ";
        // 0x12(18) + 0x3457(13399) + 0x2030(8240) + (-5) + (-1234) + 42 + 100 + 0x0102(258) = 20818
        assert_c_eval_all(odd_bf_src, "main", &[], 20818)?;

        let mir_lp64 = c_to_mir(odd_bf_src)?;
        let compact = mir_lp64.dump_compact();
        ensure(
            compact.contains("bitfield.load")
                && compact.contains("bitfield.store")
                && compact.contains("bitfield.load.volatile")
                && compact.contains("bitfield.store.volatile")
                && !compact.contains("load i16,")
                && !compact.contains("store i16 ")
                && !compact.contains("field_addr"),
            format!(
                "R-1 odd-offset/full-width/union bit-fields must emit bitfield intrinsics without scalar load/store or field_addr:\n{compact}"
            ),
        )?;

        // Raising with `data_layout` detached must also succeed and round-trip cleanly.
        let mut detached = mir_lp64;
        detached.set_data_layout(None);
        let raised_detached = neutral_bridge.raise_to_hir(&detached)?;
        let raised_c = stratum_c_bridge::raise(&raised_detached)?;
        ensure(
            raised_c.contains("->b") && !raised_c.contains("int16_t *"),
            format!("R-1 raised C must preserve bit-field member access:\n{raised_c}"),
        )?;
        let relowered = neutral_bridge.lower_from_hir(&raised_detached)?;
        verify_module(&relowered)?;
        ensure(
            interpret(&relowered, "main", &[])?.value.as_signed_int() == Some(20818),
            "R-1 detached-layout MIR -> HIR -> MIR round-trip must evaluate to 20818",
        )?;

        // Also evaluate under big-endian data layout to ensure target-neutral correctness.
        let mut be_dl = DataLayout::lp64();
        be_dl.endian = stratum_mir::Endian::Big;
        let be_bridge = HirMirBridge::with_data_layout(be_dl);
        let h_be = c_to_hir(odd_bf_src)?;
        let m_be = be_bridge.lower_from_hir(&h_be)?;
        verify_module(&m_be)?;
        let be_cfg = stratum_mir::InterpConfig {
            layout: be_dl,
            ..stratum_mir::InterpConfig::default()
        };
        let be_res = stratum_mir::interpret_with_handler(
            &m_be,
            "main",
            &[],
            be_cfg,
            stratum_mir::NoopExternHandler,
        )?;
        ensure(
            be_res.value.as_signed_int() == Some(20818),
            format!(
                "R-1 big-endian odd-offset bit-field expected 20818, got {:?}",
                be_res.value
            ),
        )?;
    }

    // R-2: Multi-operand C11/C23 expressions where a later operand completes a previously
    // incomplete tag (Binary, Index, Assign, Call return/arg, Conditional) must be accepted,
    // while expressions whose earlier operand internally requires completeness remain rejected.
    {
        for ok in [
            "int f(void) { struct S *p = 0; return (p + sizeof(struct S { int x; })) != p; }",
            "int f(void) { struct S *p = 0; return &p[sizeof(struct S { int x; })] != p; }",
            "void f(struct S *p) { *p = (struct S { int x; }){ 1 }; }",
            "int f(void) { struct S *p = 0; p += sizeof(struct S { int x; }); return p != 0; }",
            "int f(void) { struct S g(int); return g(sizeof(struct S { int x; })).x; }",
            "void f(void) { struct S; void h(struct S, int); struct S *p = 0; h(*p, sizeof(struct S { int x; })); }",
            "int f(int c, struct S *p) { return (c ? *p : *(struct S { int x; } *)0).x; }",
            "void *f(void) { struct S *p = 0; return p + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S *p = 0; return p[(int)sizeof(struct S { int x; })].x; }",
            "int f(void) { enum E *p = 0; return *p + (int)sizeof(enum E { A = 1 }); }",
            "int f(void) { enum E *p = 0; int a[2] = { *p, (int)sizeof(enum E { A = 1 }) }; return a[1]; }",
            "void f(void) { struct S g(int); (void)g((int)sizeof(struct S { int x; })); }",
            "int f(void) { int a[8] = { [(int)sizeof(struct S { int x; })] = (int)sizeof(struct S) }; return a[4]; }",
        ] {
            let h = c_to_hir(ok)?;
            let res = stratum_hir::resolve_with_layout(
                &h,
                Some(DataLayout::lp64().hir_resolve_layout_for(&h)),
            )?;
            ensure(
                !res.has_errors(),
                format!(
                    "R-2 valid ISO C expression must pass HIR sema: `{ok}`: {:?}",
                    res.diagnostics()
                ),
            )?;
            let m = lp64_bridge.lower_from_hir(&h)?;
            verify_module(&m)?;
        }

        // End-to-end execution of R-2 patterns on live objects.
        let r2_exec = "\
            int test_binary(void) {
                char buf[16] = { 0 };
                struct S *p = (struct S *)buf;
                return (p + sizeof(struct S { int x; })) != p;
            }
            int test_index(void) {
                char buf[16] = { 0 };
                struct S *p = (struct S *)buf;
                return &p[sizeof(struct S { int x; })] != p;
            }
            int test_assign_val(void) {
                char buf[8] = { 0 };
                struct S *p = (struct S *)buf;
                *p = (struct S { int x; }){ 11 };
                return p->x;
            }
            int test_assign_add(void) {
                char buf[16] = { 0 };
                struct S *p = (struct S *)buf;
                struct S *q = p;
                p += sizeof(struct S { int x; });
                return p != q;
            }
            int test_ternary(int c) {
                char buf[8] = { 0 };
                struct S *p = (struct S *)buf;
                struct S *q = p;
                int v = (c ? *(struct S { int x; } *)q : *p).x;
                return v + (int)sizeof(struct S);
            }
            int test_ternary_rhs(int c) {
                char buf[8] = { 0 };
                struct S *p = (struct S *)buf;
                int v = (c ? *p : *(struct S { int x; } *)p).x;
                return v + (int)sizeof(struct S);
            }
            int main(void) {
                return test_binary() + test_index() + test_assign_val()
                    + test_assign_add() + test_ternary(1) + test_ternary_rhs(0);
            }
        ";
        // 1 + 1 + 11 + 1 + 4 + 4 = 22
        assert_c_eval_all(r2_exec, "main", &[], 22)?;

        // Genuinely invalid expressions: inner operand requires completeness before outer RHS,
        // or outer incomplete tag is merely shadowed (not completed) by an inner scope definition.
        for bad in [
            "int f(void) { struct S *p = 0; return ((p + 1) + sizeof(struct S { int x; })) != p; }",
            "int f(void) { struct S *p = 0; return p->x + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S; return (int)(sizeof(struct S) + sizeof(struct S { int x; })); }",
            "int f(void) { struct S *p = 0; return p[0].x + (int)sizeof(struct S { int x; }); }",
            "struct S g(int); int f(void) { return g(sizeof(struct S { int x; })).x; }",
            "struct S; void f(struct S *p) { (void)(p + sizeof(struct S { int x; })); }",
            "int f(void) { struct S *p = 0; { (void)((p + sizeof(enum { p = 1 })) + sizeof(struct S { int x; })); } return 0; }",
            "int f(void) { enum E *p = 0; int a[2] = { (*p) + 0, (int)sizeof(enum E { A = 1 }) }; return a[1]; }",
            "int f(void) { struct S *p = 0; int a[8] = { [(int)sizeof(*p)] = (int)sizeof(struct S { int x; }) }; return a[0]; }",
        ] {
            let mut map = SourceMap::new();
            let file = map.add_root("r2_bad.c", bad)?;
            let mut interner = Interner::new();
            let lexed = lex(bad, file, &mut interner)?;
            let finalized = finalize(&lexed.tokens, &mut interner);
            let parsed = parse(&finalized.tokens, interner)?;
            let lowered = lower_c_to_hir(&parsed.ast)?;
            let had_err = lowered.has_errors()
                || stratum_hir::resolve(&lowered.hir)?.has_errors()
                || lp64_bridge.lower_from_hir(&lowered.hir).is_err();
            ensure(
                had_err,
                format!("R-2 invalid incomplete-tag expression must fail: `{bad}`"),
            )?;
        }

        // Array designator index `[expr] = init` completes before `init`, so an incomplete-object
        // index expression must be diagnosed directly by the bridge before `init` completes the tag.
        for bad_desig in [
            "int f(void) { enum E *p = 0; int a[2] = { [*p] = (int)sizeof(enum E { A = 1 }) }; return a[0]; }",
            "int f(void) { struct S *p = 0; int a[2] = { [*p] = (int)sizeof(struct S { int x; }) }; return a[0]; }",
        ] {
            let mut map = SourceMap::new();
            let file = map.add_root("r2_bad_desig.c", bad_desig)?;
            let mut interner = Interner::new();
            let lexed = lex(bad_desig, file, &mut interner)?;
            let finalized = finalize(&lexed.tokens, &mut interner);
            let parsed = parse(&finalized.tokens, interner)?;
            let lowered = lower_c_to_hir(&parsed.ast)?;
            let has_desig_err = lowered.diagnostics.iter().any(|d| {
                d.message()
                    .contains("array designator index has incomplete type")
            });
            ensure(
                has_desig_err,
                format!(
                    "expected bridge incomplete-designator diagnostic for `{bad_desig}`, got {:?}",
                    lowered.diagnostics
                ),
            )?;
        }
    }

    // R-3: C23 `constexpr` floating-point evaluation rejects div-by-zero, NaN/invalid results,
    // finite-to-infinite arithmetic overflow, and out-of-range finite-to-infinite narrowing
    // conversions, while preserving valid `constexpr` and non-`constexpr` static initializers.
    {
        let parse_c23 = |src: &str| -> TestResult<HirContext> {
            let mut map = SourceMap::new();
            let file = map.add_root("r3.c", src)?;
            let mut interner = Interner::new();
            let lexed = lex(src, file, &mut interner)?;
            ensure(!lexed.has_errors(), format!("lex failed: `{src}`"))?;
            let fin = stratum_c_parser::finalize_with_dialect(
                &lexed.tokens,
                &mut interner,
                stratum_c_lexer::Dialect::C23,
            );
            ensure(
                fin.diagnostics.is_empty(),
                format!("finalize failed: `{src}`"),
            )?;
            let parsed = stratum_c_parser::parse_with_dialect(
                &fin.tokens,
                interner,
                stratum_c_lexer::Dialect::C23,
            )?;
            ensure(
                parsed.diagnostics.is_empty(),
                format!("parse failed: `{src}`: {:?}", parsed.diagnostics),
            )?;
            let lowered = stratum_c_bridge::lower(&parsed.ast)?;
            ensure(
                !lowered.has_errors(),
                format!("bridge failed: `{src}`: {:?}", lowered.diagnostics),
            )?;
            Ok(lowered.hir)
        };

        for bad in [
            "constexpr float f = 1e40;",
            "constexpr float f = -1e40;",
            "constexpr float f = { 1e40 };",
            "constexpr float f = (float)1e40;",
            "constexpr double d = (float)1e40;",
            "constexpr double d = 1e40; constexpr float f = d;",
            "constexpr struct { float f; } s = { 1e40 };",
            "constexpr float a[1] = { 1e40 };",
            "constexpr union { float f; int i; } u = { .f = 1e40 };",
            "constexpr double d = 1.0 / 0.0;",
            "constexpr double d = -1.0 / 0.0;",
            "constexpr double d = 1.0 / -0.0;",
            "constexpr double n = 0.0 / 0.0;",
            "constexpr float f = 1.0f / 0.0f;",
            "constexpr float f = 0.0f / 0.0f;",
            "constexpr _Decimal128 q = 1.0dl / 0.0dl;",
            "constexpr _Decimal128 q = 0.0dl / 0.0dl;",
            "constexpr double ovf = 1e308 * 10.0;",
            "constexpr double ovf = 1e308 + 1e308;",
            "constexpr double ovf = -1e308 - 1e308;",
            "constexpr double ovf = 1e308 / 1e-308;",
            "constexpr float ovf = 1e38f * 10.0f;",
            "constexpr _Decimal128 ovf = 1e4932dl * 10.0dl;",
            "constexpr double d = 1e400dl;",
            "constexpr float f = 1e40dl;",
            "constexpr double n = 1e999 - 1e999;",
            "constexpr double n = 1e999 * 0.0;",
            "constexpr double n = 1e999 / 1e999;",
            "constexpr int x = (1.0 / 0.0 == 1.0 / 0.0);",
            "constexpr int x = (0.0 / 0.0 != 0.0 / 0.0);",
            "constexpr int x = (1e308 * 10.0 > 0.0);",
            "constexpr int x = ((float)1e40 > 0.0f);",
            "constexpr bool b = (1.0 / 0.0);",
            "constexpr bool b = (0.0 / 0.0);",
            "constexpr bool b = (1e308 * 10.0);",
            "constexpr bool b = (bool)(1.0 / 0.0);",
            "constexpr struct { double d; } s = { 1.0 / 0.0 };",
            "constexpr struct { double d; } s = { 1e308 * 10.0 };",
            "constexpr struct { int x; } s = { (1.0 / 0.0 == 1.0 / 0.0) };",
            "constexpr int *p = ((1.0 / 0.0 == 1.0 / 0.0) ? nullptr : nullptr);",
            "void f(void) { constexpr float x = 1e40; }",
            "void f(void) { constexpr double d = 1.0 / 0.0; }",
            "static int bad_i = 1.0 / 0.0;",
            "static int bad_i2 = (int)(1e308 * 10.0);",
        ] {
            let h = parse_c23(bad)?;
            let res = stratum_hir::resolve_with_layout(
                &h,
                Some(DataLayout::lp64().hir_resolve_layout_for(&h)),
            )?;
            ensure(
                res.has_errors(),
                format!("R-3 invalid C23 constexpr/static float init must fail sema: `{bad}`"),
            )?;
        }

        // Valid contrasts: non-`constexpr` static initializers with div-by-zero / narrowing overflow,
        // short-circuited/untaken `constexpr` branches, and finite `constexpr` narrowing remain valid.
        let r3_ok = "\
            static double s_inf = 1.0 / 0.0;
            static double s_nan = 0.0 / 0.0;
            static float s_ovf = 1e40;
            static double s_mul = 1e308 * 10.0;
            static bool s_b = 1.0 / 0.0;
            constexpr double ce_inf = 1e999;
            constexpr float ce_f = 1.5;
            constexpr double ce_tern = 0 ? (1.0 / 0.0) : 2.5;
            constexpr float ce_tern_f = 0 ? 1e40 : 3.5f;
            constexpr int ce_sc_and = 0 && (1.0 / 0.0);
            constexpr int ce_sc_or = 1 || (1.0 / 0.0);
            constexpr bool ce_b_sc = 0 && (0.0 / 0.0);
            _Static_assert(ce_sc_and == 0 && ce_sc_or == 1 && !ce_b_sc, \"R-3 short-circuit\");
            int main(void) {
                return (s_inf > 1e300) + (s_nan != s_nan) + (s_ovf > 1e30f)
                    + (s_mul > 1e300) + s_b + (ce_inf > 1e300)
                    + (int)(ce_f * 2.0f) + (int)(ce_tern * 2.0) + (int)(ce_tern_f * 2.0f);
            }
        ";
        // 1 + 1 + 1 + 1 + 1 + 1 + 3 + 5 + 7 = 21
        let h_ok = parse_c23(r3_ok)?;
        let res_ok = stratum_hir::resolve_with_layout(
            &h_ok,
            Some(DataLayout::lp64().hir_resolve_layout_for(&h_ok)),
        )?;
        ensure(
            !res_ok.has_errors(),
            format!(
                "R-3 valid C23 contrast failed sema: {:?}",
                res_ok.diagnostics()
            ),
        )?;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = lp64_bridge.lower_from_hir(&h_ok)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(21),
                format!("R-3 valid C23 contrast expected 21 at {lvl:?}"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end differential tests for R-2 (VLA-returning function pointers) and R-3 (f128->i1 round-trip)"
)]
fn review_batch8_round1_r2_r3_vla_fn_ptr_and_f128_i1_roundtrip() -> TestResult {
    // R-2: Variably modified function pointers returning pointer-to-VLA:
    // indexing, pointer arithmetic, `sizeof(*fp())` side effects, casts, ternaries,
    // parameters (pointer & decayed function), typedefs, fixed/VLA arrays, nested fn-ptr
    // return, and combined VLA parameter + return bounds.
    let r2_src = "\
        static int g_buf[32];
        static int g_calls = 0;

        static void *get_buf(void) {
            g_calls++;
            return g_buf;
        }

        static void *get_buf_arg(int delta) {
            g_calls += delta;
            return g_buf;
        }

        static void *get_buf_fn(void) {
            g_calls += 10;
            return (void *)get_buf;
        }

        static void *get_buf_vla_param(int *a) {
            (void)a;
            g_calls++;
            return g_buf;
        }

        static int use_ptr_param(int n, int (*(*fp)(void))[n]) {
            int (*p)[n] = (int (*)[n])g_buf;
            int idx = fp()[1][2];
            int deref_idx = (*fp)()[2][1];
            int add_l = (fp() + 1)[0][2];
            int add_r = (1 + fp())[0][2];
            int sub_i = ((fp() + 2) - 1)[0][2];
            int diff_a = (int)((fp() + 2) - p);
            int diff_b = (int)((p + 3) - fp());
            return idx + deref_idx + add_l + add_r + sub_i + diff_a * 10 + diff_b;
        }

        static int use_decayed_param(int n, int (*fp(void))[n]) {
            int before = g_calls;
            int sz = (int)sizeof(*fp());
            int after = g_calls;
            int v = fp()[1][1];
            return sz * 100 + (after - before) * 10 + v;
        }

        int test_r2(int n) {
            for (int i = 0; i < 32; i++) {
                g_buf[i] = i + 1;
            }
            g_calls = 0;

            int (*(*fp)(void))[n] = (int (*(*)(void))[n])get_buf;

            // Direct indexing, explicit deref, pointer arithmetic, pointer difference.
            int param_res = use_ptr_param(n, fp);
            // n = 3:
            // g_buf[1*3+2=5]=6, g_buf[2*3+1=7]=8, add_l=6, add_r=6, sub_i=6, diff_a=2, diff_b=3
            // param_res = 6 + 8 + 6 + 6 + 6 + 20 + 3 = 55; calls += 7
            int decayed_res = use_decayed_param(n, fp);
            // sz = 12, after-before = 1, g_buf[4]=5 -> 1200 + 10 + 5 = 1215; calls += 2

            // `sizeof(*fp())` and `sizeof(fp()[1])` must evaluate call side effects;
            // `sizeof(fp())` (non-VLA pointer type) must NOT evaluate `fp()`.
            int c0 = g_calls;
            int sz1 = (int)sizeof(*fp());
            int c1 = g_calls;
            int sz2 = (int)sizeof(fp()[1]);
            int c2 = g_calls;
            int sz_ptr = (int)sizeof(fp());
            int c3 = g_calls;
            // sz1 == 12, c1-c0 == 1; sz2 == 12, c2-c1 == 1; sz_ptr == 8, c3-c2 == 0

            // `sizeof` with side-effecting argument on VLA-returning fn ptr.
            int (*(*fp_arg)(int))[n] = (int (*(*)(int))[n])get_buf_arg;
            int arg_hits = 0;
            int sz_arg = (int)sizeof(*fp_arg((arg_hits++, 3)));
            int c4 = g_calls;
            // sz_arg == 12, arg_hits == 1, c4 - c3 == 3

            // Direct cast call + `sizeof` on cast call.
            int cast_idx = ((int (*(*)(void))[n])get_buf)()[2][0];
            int sz_cast = (int)sizeof(*((int (*(*)(void))[n])get_buf)());
            // cast_idx = g_buf[6] = 7, sz_cast = 12; calls += 2

            // Typedefs (both pointer-to-fn and fn type) snapshot `n` at declaration.
            int m = n;
            typedef int (*(*FpTy)(void))[m];
            typedef int (*FnTy(void))[m];
            m = 99;
            FpTy tfp = (FpTy)get_buf;
            FnTy *tfp2 = (FnTy *)get_buf;
            int td_res = tfp()[1][0] + tfp2()[1][2] + (int)sizeof(*tfp()) + (int)sizeof(*tfp2());
            // g_buf[3]=4 + g_buf[5]=6 + 12 + 12 = 34; calls += 4

            // Fixed-size array of function pointers returning pointer-to-VLA.
            int (*(*fps[2])(void))[n];
            fps[0] = fp;
            fps[1] = fp;
            int arr_idx = 0;
            int arr_sz = (int)sizeof(*fps[arr_idx++]());
            int arr_res = fps[1]()[1][2] + fps[0]()[2][0] + arr_sz + arr_idx;
            // g_buf[5]=6 + g_buf[6]=7 + 12 + 1 = 26; calls += 3

            // Ternaries (both call-in-branch with untaken pure cast and fn-ptr ternary).
            int tern_c0 = g_calls;
            int tern_sz_untaken = (int)sizeof(*(0 ? ((int (*(*)(void))[n])get_buf)() : (int (*)[])0));
            int tern_c1 = g_calls;
            int tern_val = (1 ? fp() : (int (*)[])0)[1][2] + (1 ? fp : fp)()[1][1];
            // tern_sz_untaken == 12, tern_c1 == tern_c0 (get_buf NOT called on untaken branch!)
            // tern_val = g_buf[5]=6 + g_buf[4]=5 = 11; calls += 2

            // Nested function pointer returning function pointer returning pointer-to-VLA.
            int (*(*(*get_fp)(void))(void))[n] = (int (*(*(*)(void))(void))[n])get_buf_fn;
            int nested_val = get_fp()()[1][2];
            int nested_sz = (int)sizeof(*get_fp()());
            // nested_val = 6, nested_sz = 12; calls += 22 (10+1 twice)

            // 2D VLA return type.
            int r2d = 2;
            int (*(*fp2d)(void))[r2d][n] = (int (*(*)(void))[r2d][n])get_buf;
            int v2d = fp2d()[1][1][2];
            int sz2d = (int)sizeof(*fp2d()) + (int)sizeof(fp2d()[0][1]);
            // fp2d()[1][1][2] = g_buf[(1*2 + 1)*3 + 2 = 11] = 12;
            // sz2d = 2*3*4 + 3*4 = 24 + 12 = 36; calls += 3

            // Combined side-effecting VLA param + VLA return bounds: each evaluated once.
            int p_cnt = 2;
            int r_cnt = 3;
            int (*(*fp_both)(int a[p_cnt++]))[r_cnt++] =
                (int (*(*)(int a[2]))[3])get_buf_vla_param;
            int dummy = 0;
            int both_val = fp_both(&dummy)[1][0] + p_cnt * 10 + r_cnt;
            // r_cnt was 3 when declared -> g_buf[3]=4; p_cnt==3, r_cnt==4 -> 4 + 30 + 4 = 38; calls += 1

            if (c1 - c0 != 1 || c2 - c1 != 1 || c3 - c2 != 0 || sz_ptr != 8
                || arg_hits != 1 || c4 - c3 != 3 || tern_c1 != tern_c0) {
                return -1;
            }
            return param_res + decayed_res + sz1 + sz2 + sz_arg + cast_idx + sz_cast
                + td_res + arr_res + tern_sz_untaken + tern_val
                + nested_val + nested_sz + v2d + sz2d + both_val + g_calls;
        }
    ";
    // Expected sum for n = 3:
    // param_res=55, decayed_res=1215, sz1=12, sz2=12, sz_arg=12, cast_idx=7, sz_cast=12,
    // td_res=34, arr_res=26, tern_sz_untaken=12, tern_val=11, nested_val=6, nested_sz=12,
    // v2d=12, sz2d=36, both_val=38
    // g_calls = 7 + 2 + 1 + 1 + 0 + 3 + 2 + 4 + 3 + 0 + 2 + 22 + 3 + 1 = 51
    // total = 55 + 1215 + 12 + 12 + 12 + 7 + 12 + 34 + 26 + 12 + 11 + 6 + 12 + 12 + 36 + 38 + 51 = 1563
    assert_c_eval_all(r2_src, "test_r2", &[InterpValue::i32(3)], 1563)?;

    // Also test a VLA array of function pointers returning pointer-to-VLA at O0/O1/O2
    // (uses dynamic stack `alloca`, so tested directly at O0/O1/O2 without `raise_to_hir`).
    let r2_vla_arr_src = "\
        static int g_buf[16];
        static int g_hits = 0;
        static void *get_buf(void) { g_hits++; return g_buf; }
        int test_vla_fn_arr(int m, int n) {
            for (int i = 0; i < 16; i++) g_buf[i] = i + 1;
            g_hits = 0;
            int (*(*vfps[m])(void))[n];
            for (int i = 0; i < m; i++) vfps[i] = (int (*(*)(void))[n])get_buf;
            int idx = 0;
            int sz = (int)sizeof(*vfps[idx++]());
            int v = vfps[1]()[1][2];
            // m=2, n=3 -> sz=12, idx=1, g_buf[5]=6, g_hits=2 -> 12*100 + 1*10 + 6 + 2 = 1218
            return sz * 100 + idx * 10 + v + g_hits;
        }
    ";
    let vla_arr_text = c_to_mir(r2_vla_arr_src)?.dump();
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = parse_module(&vla_arr_text)?;
        let mut pm = PassManager::for_level(lvl);
        pm.set_verify_each(true);
        let _ = pm.run(&mut m)?;
        verify_module(&m)?;
        let got = interpret(
            &m,
            "test_vla_fn_arr",
            &[InterpValue::i32(2), InterpValue::i32(3)],
        )?
        .value
        .as_signed_int();
        ensure(
            got == Some(1218),
            format!("R-2 VLA array of fn ptrs mismatch at {lvl:?}: expected 1218, got {got:?}"),
        )?;
    }

    // R-3: `fptoui` / `fptosi` from `f128` to `i1` must round-trip cleanly through both
    // `MIR -> HIR -> MIR` and `MIR -> HIR -> C (C23 _Decimal128) -> HIR -> MIR`.
    {
        let f128_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @u_from_f128(%x: f128) -> i32 {
            bb0(%x: f128):
              %b = fptoui %x to i1
              %r = zext %b to i32
              ret %r
            }
            func external @s_from_f128(%x: f128) -> i32 {
            bb0(%x: f128):
              %b = fptosi %x to i1
              %r = zext %b to i32
              ret %r
            }
        ";
        let orig_m = parse_module(f128_mir)?;
        verify_module(&orig_m)?;

        let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let raised_hir = lp64_bridge.raise_to_hir(&orig_m)?;
        let res_hir = stratum_hir::resolve_with_layout(
            &raised_hir,
            Some(DataLayout::lp64().hir_resolve_layout_for(&raised_hir)),
        )?;
        ensure(
            !res_hir.has_errors(),
            format!(
                "R-3 direct MIR->HIR sema failed: {:?}",
                res_hir.diagnostics()
            ),
        )?;
        let re_mir_direct = lp64_bridge.lower_from_hir(&raised_hir)?;
        verify_module(&re_mir_direct)?;

        let raised_c = stratum_c_bridge::raise(&raised_hir)?;
        let mut map = SourceMap::new();
        let file = map.add_root("r3_f128.c", &raised_c)?;
        let mut interner = Interner::new();
        let lexed = lex(&raised_c, file, &mut interner)?;
        ensure(
            !lexed.has_errors(),
            format!("R-3 raised C lex failed:\n{raised_c}"),
        )?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        ensure(
            fin.diagnostics.is_empty(),
            format!(
                "R-3 raised C finalize failed: {:?}\n{raised_c}",
                fin.diagnostics
            ),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!(
                "R-3 raised C parse failed: {:?}\n{raised_c}",
                parsed.diagnostics
            ),
        )?;
        let c_lowered = stratum_c_bridge::lower(&parsed.ast)?;
        ensure(
            !c_lowered.has_errors(),
            format!(
                "R-3 raised C bridge failed: {:?}\n{raised_c}",
                c_lowered.diagnostics
            ),
        )?;
        let res_c_hir = stratum_hir::resolve_with_layout(
            &c_lowered.hir,
            Some(DataLayout::lp64().hir_resolve_layout_for(&c_lowered.hir)),
        )?;
        ensure(
            !res_c_hir.has_errors(),
            format!(
                "R-3 MIR->HIR->C->HIR sema failed: {:?}\nRaised C:\n{raised_c}",
                res_c_hir.diagnostics()
            ),
        )?;
        let re_mir_c = lp64_bridge.lower_from_hir(&c_lowered.hir)?;
        verify_module(&re_mir_c)?;

        // Check boundary f128 values (constructed via `sitofp`/`fdiv` helper or exact IEEE binary128
        // bit patterns) across original, direct-HIR round-trip, and C23 round-trip.
        let cases: &[(u128, i128, i128)] = &[
            // -2.0: sign=1, exp=0x4000, frac=0 -> fptoui=0, fptosi=1
            (0xc000_0000_0000_0000_0000_0000_0000_0000, 0, 1),
            // -1.0: sign=1, exp=0x3fff, frac=0 -> fptoui=0, fptosi=1
            (0xbfff_0000_0000_0000_0000_0000_0000_0000, 0, 1),
            // -0.5: sign=1, exp=0x3ffe, frac=0 -> fptoui=0, fptosi=0
            (0xbffe_0000_0000_0000_0000_0000_0000_0000, 0, 0),
            // -0.0 -> fptoui=0, fptosi=0
            (0x8000_0000_0000_0000_0000_0000_0000_0000, 0, 0),
            // +0.0 -> fptoui=0, fptosi=0
            (0x0000_0000_0000_0000_0000_0000_0000_0000, 0, 0),
            // +0.5 -> fptoui=0, fptosi=0
            (0x3ffe_0000_0000_0000_0000_0000_0000_0000, 0, 0),
            // +1.0 -> fptoui=1, fptosi=0
            (0x3fff_0000_0000_0000_0000_0000_0000_0000, 1, 0),
            // +2.0 -> fptoui=1, fptosi=0
            (0x4000_0000_0000_0000_0000_0000_0000_0000, 1, 0),
            // qNaN -> fptoui=0, fptosi=0
            (0x7fff_8000_0000_0000_0000_0000_0000_0000, 0, 0),
        ];
        for &(bits, exp_u, exp_s) in cases {
            let arg = [InterpValue::Float128(bits)];
            for (label, m) in [
                ("orig", &orig_m),
                ("direct_hir", &re_mir_direct),
                ("c23_roundtrip", &re_mir_c),
            ] {
                let got_u = interpret(m, "u_from_f128", &arg)?.value.as_signed_int();
                let got_s = interpret(m, "s_from_f128", &arg)?.value.as_signed_int();
                ensure(
                    got_u == Some(exp_u),
                    format!(
                        "R-3 {label} u_from_f128(0x{bits:032x}): expected {exp_u}, got {got_u:?}"
                    ),
                )?;
                ensure(
                    got_s == Some(exp_s),
                    format!(
                        "R-3 {label} s_from_f128(0x{bits:032x}): expected {exp_s}, got {got_s:?}"
                    ),
                )?;
            }
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch-8 round-2 C->HIR->MIR regressions for R-1 (_Generic inline decls), R-5 (standalone Var root), and R-6 (root aggregate excess positional elements)"
)]
fn review_batch8_round2_r1_r5_r6_c_hir_mir_regressions() -> TestResult {
    let parse_and_lower_c23 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b8r2_mir.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize errors: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower(&parsed.ast)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };
    let eval_c23_o012 = |src: &str, expected: i128| -> TestResult {
        let hir = parse_and_lower_c23(src)?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = bridge.lower_from_hir(&hir)?;
            verify_module(&m)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(expected),
                format!("expected {expected}, got {got:?} at {lvl:?} for:\n{src}"),
            )?;
        }
        Ok(())
    };

    // R-1: `_Generic` whose controlling expression introduces a shadowing enumerator or struct
    // tag executes the exact post-mangling selection across O0/O1/O2.
    {
        let r1_src = "\
            double X = 1.0;
            struct S { int a; };
            int f_only_int(void) {
                return _Generic((sizeof(enum { X = 2 }), X), int: 1);
            }
            int f_both(void) {
                return _Generic((sizeof(enum { X = 2 }), X), double: 20, int: 10);
            }
            int f_outer_first(void) {
                return _Generic(X + sizeof(enum { X = 2 }), int: 1, double: 100);
            }
            int f_tag_shadow(void) {
                struct S s = { 0 };
                return _Generic((sizeof(struct S { double b; }), s), struct S: 1, default: 200);
            }
            int f_nested(void) {
                return _Generic(
                    _Generic((sizeof(enum { X = 2 }), X), double: 2.0, int: 1),
                    double: 5,
                    int: 1000
                );
            }
            int main(void) {
                return f_only_int() + f_both() + f_outer_first() + f_tag_shadow() + f_nested();
            }
        ";
        eval_c23_o012(r1_src, 1 + 10 + 100 + 200 + 1000)?;
    }

    // R-5: Standalone `HirNode::Var` tentative array root completes during `resolve` and lowers
    // cleanly to MIR.
    {
        use stratum_diagnostics::{FileId, Span};
        use stratum_hir::{DeclFlags, HirNode, HirType, IntWidth};
        let s = Span::point(FileId::from_raw(0), 0);
        let mut cx = HirContext::new();
        let int_ty = cx.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let arr_ty = cx.alloc_type(HirType::Array {
            element: int_ty,
            length: None,
        })?;
        let a_sym = cx.intern("standalone_arr")?;
        let var = cx.alloc(
            HirNode::Var {
                name: a_sym,
                ty: arr_ty,
                flags: DeclFlags::default(),
                init: None,
            },
            s,
        )?;
        cx.set_root(var);
        let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&cx)?;
        verify_module(&m)?;
        let gid = m
            .find_global("standalone_arr")
            .ok_or("R-5 missing lowered standalone global array")?;
        let g = m.global(gid);
        ensure(
            matches!(*m.ty(g.ty), MirType::Array { len: 1, .. }),
            format!("R-5 expected [i32; 1], got {:?}", m.ty(g.ty)),
        )?;
    }

    // R-6: Root aggregate initializers with excess positional elements continue processing
    // subsequent designators (static and local) and evaluate discarded local side effects, while
    // non-root brace-elided subaggregates still hand excess elements to their enclosing aggregate.
    {
        let r6_src = "\
            int ga[2] = { 1, 2, 3, [0] = 99 };
            struct S { int x; };
            struct S gs = { 1, 2, .x = 99 };
            union U { int a; int b; };
            union U gu = { 1, 2, .b = 99 };
            int gmat[2][2] = { 1, 2, 3, 4 };
            struct Outer { struct S inner; int y; };
            struct Outer go = { 1, 2 };
            struct WrapU { union U u; int y; };
            struct WrapU gw = { 1, 2 };
            int main(void) {
                int side = 0;
                int la[2] = { 1, 2, (side += 7), [0] = 99 };
                struct S ls = { 1, (side += 8), .x = 99 };
                union U lu = { 1, (side += 9), .b = 99 };
                int lmat[2][2] = { 1, 2, 3, 4 };
                struct Outer lo = { 1, 2 };
                struct WrapU lw = { 1, 2 };
                int ok = (ga[0] == 99 && ga[1] == 2)
                    && (gs.x == 99)
                    && (gu.b == 99)
                    && (gmat[0][0] == 1 && gmat[0][1] == 2 && gmat[1][0] == 3 && gmat[1][1] == 4)
                    && (go.inner.x == 1 && go.y == 2)
                    && (gw.u.a == 1 && gw.y == 2)
                    && (la[0] == 99 && la[1] == 2)
                    && (ls.x == 99)
                    && (lu.b == 99)
                    && (lmat[1][0] == 3 && lmat[1][1] == 4)
                    && (lo.inner.x == 1 && lo.y == 2)
                    && (lw.u.a == 1 && lw.y == 2)
                    && (side == 24);
                return ok ? 42 : 0;
            }
        ";
        eval_c23_o012(r6_src, 42)?;

        // R-6 oversized static array: excess positional `0` must not cause `[0] = 42` to be
        // skipped and silently lowered as `ConstValue::Zero`.
        let big_bad = parse_and_lower_c23("int big[2000000] = { [1999999] = 0, 0, [0] = 42 };")?;
        let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        ensure(
            lp64_bridge.lower_from_hir(&big_bad).is_err(),
            "R-6 oversized static array with non-zero designator after excess positional element must fail lowering",
        )?;

        let big_zero = parse_and_lower_c23("int big[2000000] = { [1999999] = 0, 0, [0] = 0 };")?;
        let m_zero = lp64_bridge.lower_from_hir(&big_zero)?;
        verify_module(&m_zero)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end C23/MIR regressions covering R-3 partial-struct copy, R-4 bypassed/recursive/large constexpr locals, and R-5 narrow-pointer subtraction"
)]
fn review_batch8_round4_r3_r4_r5_end_to_end() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_mir::{InterpConfig, interpret_with_handler};

    let c23_to_hir = |src: &str, dm: CDataModel| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b8r4.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize errors: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };
    let eval_with =
        |src: &str, dm: CDataModel, dl: DataLayout, strict: bool, expected: i128| -> TestResult {
            let hir = c23_to_hir(src, dm)?;
            let bridge = HirMirBridge::with_data_layout(dl);
            let cfg = InterpConfig {
                layout: dl,
                trap_on_uninit_read: strict,
                ..InterpConfig::default()
            };
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = bridge.lower_from_hir(&hir)?;
                let _ = stratum_mir::optimize(&mut m, lvl)?;
                verify_module(&m)?;
                let got =
                    interpret_with_handler(&m, "main", &[], cfg, stratum_mir::NoopExternHandler)?
                        .value
                        .as_signed_int();
                ensure(
                    got == Some(expected),
                    format!(
                        "expected {expected} at {lvl:?} (strict={strict}, ptr={}), got {got:?}",
                        dl.pointer_bytes
                    ),
                )?;
            }
            Ok(())
        };

    // R-3: Valid C11/C23 partial-struct copy and by-value return must succeed under strict
    // `trap_on_uninit_read: true`, while reading an uninitialized copied member still traps.
    {
        let r3_ok = "\
            struct S { int a; int b; };
            struct S make_partial(void) {
                struct S s;
                s.a = 42;
                return s;
            }
            int main(void) {
                struct S s;
                s.a = 17;
                struct S t = s;
                struct S u = make_partial();
                return t.a + u.a;
            }
        ";
        eval_with(r3_ok, CDataModel::lp64(), DataLayout::lp64(), true, 59)?;

        let r3_bad = "\
            struct S { int a; int b; };
            int main(void) {
                struct S s;
                s.a = 42;
                struct S t = s;
                return t.b;
            }
        ";
        let hir = c23_to_hir(r3_bad, CDataModel::lp64())?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let strict_cfg = InterpConfig {
            layout: DataLayout::lp64(),
            trap_on_uninit_read: true,
            ..InterpConfig::default()
        };
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = bridge.lower_from_hir(&hir)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let res =
                interpret_with_handler(&m, "main", &[], strict_cfg, stratum_mir::NoopExternHandler);
            ensure(
                res.is_err(),
                format!("R-3 uninitialized field read must trap at {lvl:?}, got {res:?}"),
            )?;
        }
    }

    // R-4: Block-scope `constexpr` locals must be initialized at function entry so `switch` and
    // `goto` bypasses observe the translation-time value, recursive calls keep distinct stack
    // addresses, and large `constexpr` local string arrays (`> 65_536` bytes) lower cleanly.
    {
        let r4_switch_goto = "\
            int test_switch(int x) {
                switch (x) {
                    constexpr int k = 42;
                case 1:
                    return k;
                default:
                    return 0;
                }
            }
            int test_goto(int c) {
                if (c) goto use_k;
                return 0;
                constexpr int k = 100;
            use_k:
                return k;
            }
            int test_rec(int n, const int *prev) {
                constexpr int k = 7;
                if (n == 0) return (&k != prev) ? k : 0;
                return test_rec(n - 1, &k);
            }
            int test_large_str(void) {
                constexpr char buf[70000] = \"hello\";
                return buf[0] + buf[4] + buf[5] + buf[69999];
            }
            int main(void) {
                return test_switch(1) + test_goto(1) + test_rec(2, 0) + test_large_str();
            }
        ";
        // 42 + 100 + 7 + ('h' 104 + 'o' 111 + 0 + 0) = 364
        eval_with(
            r4_switch_goto,
            CDataModel::lp64(),
            DataLayout::lp64(),
            true,
            364,
        )?;
        eval_with(
            r4_switch_goto,
            CDataModel::lp64(),
            DataLayout::lp64(),
            false,
            364,
        )?;
    }

    // R-5: Pointer subtraction on narrow-pointer layouts (`avr16` and 1-byte pointers) must not
    // miscompile valid in-range differences or trap on `p - p` when `sizeof(*p)` wraps to 0.
    {
        let r5_avr_pos = "\
            struct S { char a[16384]; };
            int main(void) {
                struct S *p = (struct S *)0x0100;
                return (int)((p + 2) - p);
            }
        ";
        eval_with(
            r5_avr_pos,
            CDataModel::avr16(),
            DataLayout::avr16(),
            true,
            2,
        )?;

        let r5_avr_neg = "\
            struct Big { char a[32768]; };
            int main(void) {
                struct Big *p = (struct Big *)0x0100;
                return (int)(p - (p + 1));
            }
        ";
        eval_with(
            r5_avr_neg,
            CDataModel::avr16(),
            DataLayout::avr16(),
            true,
            -1,
        )?;

        let r5_avr_alloc = "\
            struct Small { char a[4096]; };
            int main(void) {
                struct Small arr[4];
                return (int)(&arr[3] - &arr[0]) + (int)(&arr[0] - &arr[2]);
            }
        ";
        eval_with(
            r5_avr_alloc,
            CDataModel::avr16(),
            DataLayout::avr16(),
            true,
            1,
        )?;

        let r5_avr_zero = "\
            struct Huge { char a[65536]; };
            int main(void) {
                struct Huge *p = 0;
                return (int)(p - p);
            }
        ";
        eval_with(
            r5_avr_zero,
            CDataModel::avr16(),
            DataLayout::avr16(),
            true,
            0,
        )?;

        let dl1 = DataLayout {
            pointer_bytes: 1,
            pointer_align: 1,
            ..DataLayout::avr16()
        };
        let dm1 = CDataModel {
            ptr_width: stratum_hir::IntWidth::W8,
            ..CDataModel::avr16()
        };
        let r5_ptr1 = "\
            struct S { char a[64]; };
            struct Huge { char a[256]; };
            int main(void) {
                struct S *s = (struct S *)0x10;
                struct Huge *h = 0;
                return (int)((s + 2) - s) + (int)(h - h);
            }
        ";
        eval_with(r5_ptr1, dm1, dl1, true, 2)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises C end-to-end R-2 rvalue uninitialized member trap preservation and R-3 static integer-cast pointer wrapping across ILP32, AVR16, and LP64"
)]
fn review_batch8_round5_r2_r3_c_rvalue_uninit_and_static_ptr_wrap() -> TestResult {
    use stratum_c_bridge::CDataModel;
    use stratum_mir::{InterpConfig, interpret_with_handler};

    let c23_to_hir = |src: &str, dm: CDataModel| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b8r5.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize errors: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };

    // R-2 (C end-to-end): Reading an uninitialized member of an rvalue struct `(0, s).b * 0` or
    // returned partial struct `make().b * 0` must trap at O0, O1, and O2 under
    // `trap_on_uninit_read: true`.
    for (label, r2_c) in [
        (
            "comma rvalue struct",
            "\
                struct S { int a; int b; };
                int main(void) {
                    struct S s;
                    s.a = 1;
                    return (0, s).b * 0;
                }
            ",
        ),
        (
            "by-value returned struct",
            "\
                struct S { int a; int b; };
                struct S make(void) {
                    struct S s;
                    s.a = 1;
                    return s;
                }
                int main(void) {
                    return make().b * 0;
                }
            ",
        ),
    ] {
        let hir = c23_to_hir(r2_c, CDataModel::lp64())?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let strict_cfg = InterpConfig {
            layout: DataLayout::lp64(),
            trap_on_uninit_read: true,
            ..InterpConfig::default()
        };
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = bridge.lower_from_hir(&hir)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let err =
                interpret_with_handler(&m, "main", &[], strict_cfg, stratum_mir::NoopExternHandler)
                    .err()
                    .ok_or_else(|| format!("R-2 ({label}) must trap at {lvl:?}"))?
                    .to_string();
            ensure(
                err.contains("use of undef") || err.contains("read of uninitialized memory"),
                format!("R-2 ({label}) at {lvl:?} expected undef/uninit trap, got `{err}`"),
            )?;
        }
    }

    // R-3: Static pointer initializers performing wrapped integer arithmetic and narrowing casts
    // must wrap two's-complement offsets modulo integer and pointer widths on ILP32, AVR16, and
    // LP64 while preserving global provenance.
    let eval_layout = |src: &str, dm: CDataModel, dl: DataLayout, expected: i128| -> TestResult {
        let hir = c23_to_hir(src, dm)?;
        let bridge = HirMirBridge::with_data_layout(dl);
        for strict in [false, true] {
            let cfg = InterpConfig {
                layout: dl,
                trap_on_uninit_read: strict,
                ..InterpConfig::default()
            };
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = bridge.lower_from_hir(&hir)?;
                let _ = stratum_mir::optimize(&mut m, lvl)?;
                verify_module(&m)?;
                let got =
                    interpret_with_handler(&m, "main", &[], cfg, stratum_mir::NoopExternHandler)?
                        .value
                        .as_signed_int();
                ensure(
                    got == Some(expected),
                    format!(
                        "R-3 expected {expected} at {lvl:?} (strict={strict}, ptr={}), got {got:?}",
                        dl.pointer_bytes
                    ),
                )?;
            }
        }
        Ok(())
    };

    let r3_ilp32 = "\
        int g[4] = { 10, 20, 30, 40 };
        int *p1 = (int *)((unsigned int)&g[2] + (unsigned int)-4);
        int *p2 = (int *)((unsigned int)-4 + (unsigned int)&g[2]);
        int *p3 = (int *)((unsigned int)&g[2] - (unsigned int)-4);
        int *p4 = (int *)((unsigned long long)&g[0] + 0x100000004ULL);
        int *p5 = (int *)((unsigned int)((unsigned long long)&g[0] + 0x100000004ULL) + 4U);
        int *p6 = (int *)((unsigned int)&g[0] + 0x80000000U + 0x80000004U);
        int *p7 = (int *)((unsigned long long)&g[2] - 0x100000004ULL);
        int main(void) {
            return *p1 + *p2 + *p3 + *p4 + *p5 + *p6 + *p7;
        }
    ";
    // 20 + 20 + 40 + 20 + 30 + 20 + 20 = 170
    eval_layout(r3_ilp32, CDataModel::ilp32(), DataLayout::ilp32(), 170)?;

    let r3_avr16 = "\
        int g[4] = { 10, 20, 30, 40 };
        int *p1 = (int *)((unsigned int)&g[2] + (unsigned int)-2);
        int *p2 = (int *)((unsigned int)&g[2] - (unsigned int)-2);
        int *p3 = (int *)((unsigned long)&g[0] + 0x10002UL);
        int *p4 = (int *)((unsigned int)((unsigned long)&g[0] + 0x10002UL) + 2U);
        int *p5 = (int *)((unsigned int)&g[0] + 0x8000U + 0x8002U);
        int main(void) {
            return *p1 + *p2 + *p3 + *p4 + *p5;
        }
    ";
    // 20 + 40 + 20 + 30 + 20 = 130
    eval_layout(r3_avr16, CDataModel::avr16(), DataLayout::avr16(), 130)?;

    let r3_lp64 = "\
        int g[4] = { 10, 20, 30, 40 };
        int *p1 = (int *)((unsigned long)&g[2] + (unsigned long)-4);
        int *p2 = (int *)((unsigned long)-4 + (unsigned long)&g[2]);
        int *p3 = (int *)((unsigned long)&g[2] - (unsigned long)-4);
        int *p4 = (int *)((unsigned long)&g[0] + 0x8000000000000000UL + 0x8000000000000004UL);
        int main(void) {
            return *p1 + *p2 + *p3 + *p4;
        }
    ";
    // 20 + 20 + 40 + 20 = 100
    eval_layout(r3_lp64, CDataModel::lp64(), DataLayout::lp64(), 100)?;

    Ok(())
}

#[test]
fn review_batch8_round6_r1_c_struct_dag_emit_mir_roundtrip() -> TestResult {
    use core::fmt::Write as _;
    let mut src = String::from("struct S0 { char a, b; };\n");
    for level in 1..=30_u32 {
        let prev = level - 1;
        writeln!(src, "struct S{level} {{ struct S{prev} a, b; }};")?;
    }
    src.push_str(
        "unsigned long f(struct S30 *p) { return (unsigned long)(p + 1); }\n\
         unsigned long sz(void) { return sizeof(struct S30); }\n",
    );

    let mir = c_to_mir(&src)?;
    let dumped = mir.dump();
    let compact = mir.dump_compact();
    ensure(
        dumped.len() < 16_384 && compact.len() < 16_384,
        format!(
            "R-1 C S30 DAG MIR dump must stay O(V + E), got dump={}, compact={}",
            dumped.len(),
            compact.len()
        ),
    )?;
    let reparsed = parse_module(&dumped)?;
    verify_module(&reparsed)?;
    ensure(
        reparsed.dump() == dumped,
        "R-1 C S30 DAG MIR must round-trip canonically",
    )?;
    let got = interpret(&reparsed, "sz", &[])?.value.as_signed_int();
    ensure(
        got == Some(1_i128 << 31),
        format!("R-1 expected sizeof(struct S30) == 2^31, got {got:?}"),
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies batch-9 round-2 regressions for R-1/R-2 C->HIR->MIR end-to-end and R-3 exact volatile/non-volatile local aggregate store counts"
)]
fn review_batch9_round2_r1_to_r3_regressions() -> TestResult {
    use stratum_c_bridge::{CDataModel, lower_with_data_model};
    use stratum_c_lexer::Dialect;
    use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};
    use stratum_hir::{ResolveLayout, resolve, resolve_with_layout};
    use stratum_mir::{InterpConfig, Intrinsic, NoopExternHandler, interpret_with_handler};

    // Inspect lowered MIR store statistics for a single function.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct StoreStats {
        vol_scalar: usize,
        vol_agg: usize,
        nonvol_scalar: usize,
        nonvol_agg: usize,
        vol_bf: usize,
        nonvol_bf: usize,
    }

    let parse_and_lower_c23 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b9r2.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
        ensure(
            fin.diagnostics.is_empty(),
            format!("C23 finalize errors for `{src}`: {:?}", fin.diagnostics),
        )?;
        let parsed = parse_with_dialect(&fin.tokens, interner, Dialect::C23)?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("C23 parse errors for `{src}`: {:?}", parsed.diagnostics),
        )?;
        let lowered = lower_with_data_model(&parsed.ast, CDataModel::lp64())?;
        ensure(
            !lowered.has_errors(),
            format!("C23 lower errors for `{src}`: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };

    let lp64_bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let lp64_sema = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: stratum_hir::IntWidth::W32,
    };

    let inspect_stores = |m: &MirModule, fn_name: &str| -> TestResult<StoreStats> {
        let fid = m
            .find_func(fn_name)
            .ok_or_else(|| format!("missing function `{fn_name}`"))?;
        let func = m.func(fid);
        let mut st = StoreStats::default();
        for (_, inst) in &func.insts {
            match &inst.kind {
                InstKind::Store { val, flags, .. } => {
                    let is_scalar = m.ty(func.value_ty(*val)).is_scalar();
                    match (flags.volatile, is_scalar) {
                        (true, true) => st.vol_scalar += 1,
                        (true, false) => st.vol_agg += 1,
                        (false, true) => st.nonvol_scalar += 1,
                        (false, false) => st.nonvol_agg += 1,
                    }
                }
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldStore { volatile, .. },
                    ..
                } => {
                    if *volatile {
                        st.vol_bf += 1;
                    } else {
                        st.nonvol_bf += 1;
                    }
                }
                _ => {}
            }
        }
        Ok(st)
    };

    let run_strict = |src: &str, expected: i128, label: &str| -> TestResult<MirModule> {
        let h = parse_and_lower_c23(src)?;
        let m_o0 = lp64_bridge.lower_from_hir(&h)?;
        verify_module(&m_o0)?;
        let dumped = m_o0.dump();
        for lvl in [OptLevel::O0, OptLevel::O2] {
            let mut m = parse_module(&dumped)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let cfg = InterpConfig {
                trap_on_uninit_read: true,
                ..InterpConfig::default()
            };
            let got = interpret_with_handler(&m, "main", &[], cfg, NoopExternHandler)?
                .value
                .as_signed_int();
            ensure(
                got == Some(expected),
                format!(
                    "R-3 ({label}) at {lvl:?} expected {expected}, got {got:?}\n{}",
                    m.dump()
                ),
            )?;
        }
        Ok(m_o0)
    };

    // R-1 end-to-end C23: nested zero-sized array and wrapper records rejected in both resolve modes.
    for bad_r1 in [
        "static int arr[2][0]; constexpr bool bad = (&arr[0][0] + 1) != nullptr;",
        "struct Empty {}; struct Wrap { struct Empty e; }; static struct Wrap w; constexpr bool bad = (&w + 1) != nullptr;",
        "struct Z1 { int a[0]; }; static struct Z1 z; constexpr bool bad = (&z + 1) != nullptr;",
        "struct Z2 { int : 0; }; static struct Z2 z; constexpr bool bad = (&z + 1) != nullptr;",
        "struct Wrap2 { int a[2][0]; }; static struct Wrap2 w2; constexpr bool bad = (&w2.a[0][0] + 1) != nullptr;",
    ] {
        let h = parse_and_lower_c23(bad_r1)?;
        let r_free = resolve(&h)?;
        let r_lp64 = resolve_with_layout(&h, Some(lp64_sema))?;
        ensure(
            r_free.has_errors() && r_lp64.has_errors(),
            format!(
                "R-1 C23 expected both layout-free and lp64 to reject `{bad_r1}`, free={:?}, lp64={:?}",
                r_free.diagnostics(),
                r_lp64.diagnostics()
            ),
        )?;
    }

    // R-2 end-to-end C23: unselected `_Generic` arm with `register` array compiles and runs cleanly,
    // while selected arm diagnoses `register`-array decay.
    {
        let ok_r2 = "\
            int main(void) {\n\
                register int a[4] = { 1, 2, 3, 4 };\n\
                int x = _Generic(1, int: 42, double: a[0]);\n\
                int y = _Generic(1, int: 10, default: a[0]);\n\
                int z = _Generic(1, int: _Generic(1.0, double: 5, int: a[0]), double: _Generic(1, int: a[0], double: 0));\n\
                return x + y + z;\n\
            }\n";
        let _ = run_strict(
            ok_r2,
            57,
            "R-2 unselected _Generic arms with register array",
        )?;

        let bad_r2 = "\
            int main(void) {\n\
                register int a[4] = { 1, 2, 3, 4 };\n\
                int x = _Generic(1, int: a[0], double: 42);\n\
                return x;\n\
            }\n";
        let h_bad = parse_and_lower_c23(bad_r2)?;
        let r_bad = resolve(&h_bad)?;
        ensure(
            r_bad.has_errors()
                && r_bad
                    .diagnostics()
                    .iter()
                    .any(|d| d.message().contains("register") && d.message().contains("array")),
            format!(
                "R-2 selected `_Generic` arm with register array must fail sema, got: {:?}",
                r_bad.diagnostics()
            ),
        )?;
    }

    // R-3(1): Full volatile array `volatile int arr[2] = { 1, 2 };` -> exactly 2 volatile scalar stores.
    {
        let src = "\
            int main(void) {\n\
                volatile int arr[2] = { 1, 2 };\n\
                return arr[0] + arr[1];\n\
            }\n";
        let m = run_strict(src, 3, "full volatile array")?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st == StoreStats {
                vol_scalar: 2,
                ..StoreStats::default()
            },
            format!(
                "R-3(1) full volatile array expected 2 vol scalar stores, got {st:?}\n{}",
                m.dump()
            ),
        )?;
    }

    // R-3(2): Partial and empty volatile arrays -> exactly N volatile scalar stores, 0 whole-array stores.
    {
        let src = "\
            int main(void) {\n\
                volatile int a[4] = { 10, [2] = 30 };\n\
                volatile int e[3] = {};\n\
                return a[0] + a[1] + a[2] + a[3] + e[0] + e[1] + e[2];\n\
            }\n";
        let m = run_strict(src, 40, "partial and empty volatile arrays")?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st == StoreStats {
                vol_scalar: 7,
                ..StoreStats::default()
            },
            format!(
                "R-3(2) partial/empty volatile arrays expected 7 vol scalar stores, got {st:?}\n{}",
                m.dump()
            ),
        )?;
    }

    // R-3(3): All-volatile struct (full & partial) -> exact volatile scalar stores, 0 whole-struct stores.
    {
        let src = "\
            struct Reg { volatile int a; volatile int b; };\n\
            int main(void) {\n\
                struct Reg r1 = { 1, 2 };\n\
                struct Reg r2 = { 7 };\n\
                return r1.a + r1.b + r2.a + r2.b;\n\
            }\n";
        let m = run_strict(src, 10, "all-volatile struct full and partial")?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st == StoreStats {
                vol_scalar: 4,
                ..StoreStats::default()
            },
            format!(
                "R-3(3) all-volatile structs expected 4 vol scalar stores, got {st:?}\n{}",
                m.dump()
            ),
        )?;
    }

    // R-3(4): Mixed-volatility struct (full, partial .a, partial .b, empty {}) -> non-volatile
    // sibling `a` always receives non-volatile stores, volatile field `b` always receives 1 volatile store.
    {
        let src = "\
            struct Mix { int a; volatile int b; };\n\
            int main(void) {\n\
                struct Mix m1 = { 1, 2 };\n\
                struct Mix m2 = { .a = 5 };\n\
                struct Mix m3 = { .b = 9 };\n\
                struct Mix m4 = {};\n\
                return m1.a + m1.b + m2.a + m2.b + m3.a + m3.b + m4.a + m4.b;\n\
            }\n";
        let m = run_strict(src, 17, "mixed-volatility struct variants")?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st == StoreStats {
                vol_scalar: 4,
                nonvol_scalar: 4,
                ..StoreStats::default()
            },
            format!(
                "R-3(4) mixed-volatility structs expected 4 vol + 4 nonvol scalar stores, got {st:?}\n{}",
                m.dump()
            ),
        )?;
    }

    // R-3(5): Whole-struct `volatile` qualifier applies volatile to every member without pre-zero duplicate.
    {
        let src = "\
            struct Plain { int a; int b; };\n\
            int main(void) {\n\
                volatile struct Plain p1 = { 3, 4 };\n\
                volatile struct Plain p2 = { 5 };\n\
                return p1.a + p1.b + p2.a + p2.b;\n\
            }\n";
        let m = run_strict(src, 12, "volatile-qualified struct")?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st == StoreStats {
                vol_scalar: 4,
                ..StoreStats::default()
            },
            format!(
                "R-3(5) volatile-qualified structs expected 4 vol scalar stores, got {st:?}\n{}",
                m.dump()
            ),
        )?;
    }

    // R-3(6): Mixed-volatility bit-fields (full & partial) emit exact per-field volatile/non-volatile bitfield.store.
    {
        let src = "\
            struct MixBF { unsigned a : 4; volatile unsigned b : 4; };\n\
            int main(void) {\n\
                struct MixBF bf1 = { 3, 5 };\n\
                struct MixBF bf2 = { .a = 4 };\n\
                struct MixBF bf3 = { .b = 6 };\n\
                return (int)(bf1.a + bf1.b + bf2.a + bf2.b + bf3.a + bf3.b);\n\
            }\n";
        let m = run_strict(src, 18, "mixed-volatility bit-fields")?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st == StoreStats {
                vol_bf: 3,
                nonvol_bf: 3,
                ..StoreStats::default()
            },
            format!(
                "R-3(6) mixed-volatility bit-fields expected 3 vol + 3 nonvol bf stores, got {st:?}\n{}",
                m.dump()
            ),
        )?;
    }

    // R-3(7): Brace-elided subaggregate resets on mixed-volatility struct array and volatile 2D array
    // must NOT emit whole-subobject volatile zero stores.
    {
        let src = "\
            struct Mix { int a; volatile int b; };\n\
            int main(void) {\n\
                struct Mix arr[2] = { [0].b = 5, [0] = 1 };\n\
                return arr[0].a * 100 + arr[0].b * 10 + arr[1].a + arr[1].b;\n\
            }\n";
        let m = run_strict(src, 100, "brace-elided reset on mixed struct array")?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st == StoreStats {
                // arr[0].b = 5 (vol), arr[0].b = 0 (vol), arr[1].b = 0 (vol)
                vol_scalar: 3,
                // arr[0].a = 1 (nonvol), arr[1].a = 0 (nonvol)
                nonvol_scalar: 2,
                ..StoreStats::default()
            },
            format!(
                "R-3(7a) brace-elided mixed struct array reset got unexpected stores {st:?}\n{}",
                m.dump()
            ),
        )?;

        let src2 = "\
            int main(void) {\n\
                volatile int mat[2][2] = { [0][1] = 5, [0] = 1 };\n\
                return mat[0][0] * 100 + mat[0][1] * 10 + mat[1][0] + mat[1][1];\n\
            }\n";
        let m2 = run_strict(src2, 100, "brace-elided reset on volatile 2D array")?;
        let st2 = inspect_stores(&m2, "main")?;
        ensure(
            st2 == StoreStats {
                // mat[0][1] = 5, mat[0][0] = 1, mat[0][1] = 0, mat[1][0] = 0, mat[1][1] = 0
                vol_scalar: 5,
                ..StoreStats::default()
            },
            format!(
                "R-3(7b) brace-elided volatile 2D array reset got unexpected stores {st2:?}\n{}",
                m2.dump()
            ),
        )?;
    }

    // R-3(8): Union switches and nested union switches inside volatile-containing aggregates
    // avoid whole-union volatile zero stores while still zeroing untouched subfields of the new active member.
    {
        let src = "\
            union UV { volatile int a; volatile int b; };\n\
            int main(void) {\n\
                union UV u = { .a = 1, .b = 2 };\n\
                return u.b;\n\
            }\n";
        let m = run_strict(src, 2, "volatile union member switch")?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st == StoreStats {
                vol_scalar: 2,
                ..StoreStats::default()
            },
            format!(
                "R-3(8a) volatile union switch expected 2 vol scalar stores, got {st:?}\n{}",
                m.dump()
            ),
        )?;

        let src_nested = "\
            struct Pair { int x; volatile int y; };\n\
            union UP { int raw; struct Pair p; };\n\
            struct Mid { union UP u; int c; };\n\
            int main(void) {\n\
                struct Mid m = { .u = { .raw = 999 }, .c = 9, .u.p.x = 4 };\n\
                return m.u.p.x * 100 + m.u.p.y * 10 + m.c;\n\
            }\n";
        let m_nested = run_strict(
            src_nested,
            409,
            "nested volatile union switch inside touched_whole",
        )?;
        let st_nested = inspect_stores(&m_nested, "main")?;
        ensure(
            st_nested.vol_agg == 0 && st_nested.vol_scalar == 1,
            format!(
                "R-3(8b) nested volatile union switch expected 1 vol scalar store (m.u.p.y=0) and 0 vol agg stores, got {st_nested:?}\n{}",
                m_nested.dump()
            ),
        )?;
    }

    // R-3(9): Non-volatile subaggregate inside volatile outer struct (partial init, overwrite, and
    // large untouched non-volatile sibling stays O(1) with non-volatile zero-fill).
    {
        let src = "\
            struct Plain { int x; int y; };\n\
            struct Outer { struct Plain p; volatile int v; };\n\
            int main(void) {\n\
                struct Outer o = { .p = { 1 }, .v = 2 };\n\
                return o.p.x * 100 + o.p.y * 10 + o.v;\n\
            }\n";
        let m = run_strict(
            src,
            102,
            "non-volatile subaggregate inside volatile outer struct",
        )?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st.vol_scalar == 1 && st.vol_agg == 0,
            format!(
                "R-3(9a) expected 1 vol scalar store and 0 vol agg stores, got {st:?}\n{}",
                m.dump()
            ),
        )?;

        let src_big = "\
            struct BigSib { int big[100000]; volatile int v; };\n\
            int main(void) {\n\
                struct BigSib b = { .v = 42 };\n\
                return b.big[99999] + b.v;\n\
            }\n";
        let m_big = run_strict(
            src_big,
            42,
            "large non-volatile sibling inside volatile struct",
        )?;
        let st_big = inspect_stores(&m_big, "main")?;
        ensure(
            st_big
                == StoreStats {
                    vol_scalar: 1,
                    nonvol_agg: 1,
                    ..StoreStats::default()
                },
            format!(
                "R-3(9b) large non-volatile sibling expected 1 vol scalar + 1 nonvol agg store, got {st_big:?}\n{}",
                m_big.dump()
            ),
        )?;

        let huge_vol_arr = "void f(void) { volatile int big[1000000000ULL] = { 1 }; }";
        let h_huge = parse_and_lower_c23(huge_vol_arr)?;
        let res_huge = lp64_bridge.lower_from_hir(&h_huge);
        ensure(
            matches!(res_huge, Err(Error::Unsupported(_))),
            format!(
                "R-3(9c) huge volatile array must return Err(Error::Unsupported), got {res_huge:?}"
            ),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end regressions for batch-9 round-3 R-1 (addr-carrying ternary/null/func), R-2 (layout-free _Generic NeedsLayout), and R-3 (volatile/nested union tail & bit-field zeroing)"
)]
fn review_batch9_round3_r1_r2_r3_end_to_end() -> TestResult {
    use stratum_hir::{resolve, resolve_with_layout};
    use stratum_mir::{
        InstKind, InterpConfig, Intrinsic, NoopExternHandler, interpret_with_handler,
    };

    #[derive(Debug, Default, PartialEq, Eq)]
    struct StoreStats {
        vol_scalar: usize,
        vol_agg: usize,
        nonvol_scalar: usize,
        nonvol_agg: usize,
        vol_bf: usize,
        nonvol_bf: usize,
    }

    let parse_and_lower_c23 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b9r3.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize errors: {:?}", fin.diagnostics),
        )?;
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = stratum_c_bridge::lower(&parsed.ast)?;
        ensure(
            !lowered.has_errors(),
            format!("bridge errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };

    let lp64_layout = DataLayout::lp64();
    let lp64_sema = lp64_layout.hir_resolve_layout();
    let lp64_bridge = HirMirBridge::with_data_layout(lp64_layout);
    let free_bridge = HirMirBridge::new();

    let inspect_stores = |m: &MirModule, fn_name: &str| -> TestResult<StoreStats> {
        let fid = m
            .find_func(fn_name)
            .ok_or_else(|| format!("missing function {fn_name}"))?;
        let f = m.func(fid);
        let mut st = StoreStats::default();
        for (_, inst) in &f.insts {
            match &inst.kind {
                InstKind::Store { val, flags, .. } => {
                    let is_scalar = m.ty(f.value_ty(*val)).is_scalar();
                    match (flags.volatile, is_scalar) {
                        (true, true) => st.vol_scalar += 1,
                        (true, false) => st.vol_agg += 1,
                        (false, true) => st.nonvol_scalar += 1,
                        (false, false) => st.nonvol_agg += 1,
                    }
                }
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldStore { volatile, .. },
                    ..
                } => {
                    if *volatile {
                        st.vol_bf += 1;
                    } else {
                        st.nonvol_bf += 1;
                    }
                }
                _ => {}
            }
        }
        Ok(st)
    };

    let run_both_interp_modes = |bridge: &HirMirBridge,
                                 src: &str,
                                 expected: i128,
                                 label: &str|
     -> TestResult<MirModule> {
        let h = parse_and_lower_c23(src)?;
        let m_o0 = bridge.lower_from_hir(&h)?;
        verify_module(&m_o0)?;
        let dumped = m_o0.dump();
        for lvl in [OptLevel::O0, OptLevel::O2] {
            let mut m = parse_module(&dumped)?;
            let _ = stratum_mir::optimize(&mut m, lvl)?;
            verify_module(&m)?;
            for trap_uninit in [false, true] {
                let cfg = InterpConfig {
                    trap_on_uninit_read: trap_uninit,
                    ..InterpConfig::default()
                };
                let got = interpret_with_handler(&m, "main", &[], cfg, NoopExternHandler)?
                    .value
                    .as_signed_int();
                ensure(
                    got == Some(expected),
                    format!(
                        "({label}) at {lvl:?} trap_uninit={trap_uninit} expected {expected}, got {got:?}\n{}",
                        m.dump()
                    ),
                )?;
            }
        }
        Ok(m_o0)
    };

    // --- R-1: Illegal static/constexpr pointer initializers must fail sema (not crash MIR) ---
    for bad_r1 in [
        "int g; static int *p = (int *)(1 ? 123L : (long)&g);",
        "int g; constexpr int *p = (int *)(1 ? 123L : (long)&g);",
        "int g; static int *p = (int *)((1 ? 100L : (long)&g) + 23L);",
        "int g; static int *p = (int *)((long)(0 ? &g : (int *)0) + 123L);",
        "constexpr int *null_p = 0; static int *p = (int *)((long)null_p + 123L);",
        "constexpr int *null_p = 0; constexpr int *p = (int *)((long)null_p + 123L);",
        "static int *p = (int *)((long)(int *){ 0 } + 123L);",
        "void f(void); static int *p = (int *)((long)f + 123L);",
        "void f(void); constexpr int *p = (int *)((long)f + 123L);",
        "void f(void); static int *p = (int *)((long)&f + 123L);",
        "void f(void); static int *p = (int *)((long)f - 123L);",
        "void f(void); static int *p = (int *)(123L + (long)f);",
        "void f(void); static int *p = (int *)f + 1;",
        "void f(void); constexpr void (*fp)(void) = f; static int *p = (int *)((long)fp + 123L);",
        "void f(void); constexpr void (*fp)(void) = (void (*)(void))(long)f; static int *p = (int *)((long)fp + 123L);",
        "void f(void); static int *p = &((int *)f)[1];",
        "struct S { int a; int b; }; void f(void); static int *p = &((struct S *)f)->b;",
        "int g; static int *p = (int *)((sizeof(long) == 8) ? 123L : (long)&g);",
    ] {
        let h = parse_and_lower_c23(bad_r1)?;
        let r_free = resolve(&h)?;
        let r_lp64 = resolve_with_layout(&h, Some(lp64_sema))?;
        ensure(
            r_free.has_errors() && r_lp64.has_errors(),
            format!(
                "R-1 expected both layout-free and lp64 sema to reject `{bad_r1}`, free={:?}, lp64={:?}",
                r_free.diagnostics(),
                r_lp64.diagnostics()
            ),
        )?;
    }

    // Valid R-1 cases must resolve cleanly and evaluate identically in MIR.
    {
        let ok_r1 = "\
            int g = 77;\n\
            int helper(void) { return 9; }\n\
            constexpr int *null_p = 0;\n\
            static long x = (1 ? 42L : (long)&g);\n\
            static double d = (double)(1 ? 42L : (long)&g);\n\
            static _Bool b = (1 ? 42L : (long)&g);\n\
            static int *q = &g + (1 ? 0L : (long)&g);\n\
            static long nx = (long)null_p;\n\
            static long clx = (long)(int *){ 0 };\n\
            static int (*fp)(void) = (int (*)(void))(long)helper;\n\
            int main(void) {\n\
                return (int)x + (int)d + b + *q + (int)nx + (int)clx + fp();\n\
            }\n";
        let h = parse_and_lower_c23(ok_r1)?;
        let r_free = resolve(&h)?;
        ensure(
            !r_free.has_errors(),
            format!(
                "R-1 valid static initializers failed layout-free sema: {:?}",
                r_free.diagnostics()
            ),
        )?;
        // 42 + 42 + 1 + 77 + 0 + 0 + 9 = 171
        let _ = run_both_interp_modes(&lp64_bridge, ok_r1, 171, "R-1 valid static initializers")?;
    }

    // --- R-2: Layout-free `_Generic` with `sizeof(...)` array bounds ---
    {
        let r2_wrong_branch = "\
            int a[4];\n\
            int main(void) {\n\
                return _Generic(&a, int (*)[sizeof(double)]: 1, default: 2);\n\
            }\n";
        let h1 = parse_and_lower_c23(r2_wrong_branch)?;
        let r1_free = resolve(&h1)?;
        ensure(
            r1_free
                .diagnostics()
                .iter()
                .any(|d| d.message().contains("target layout")),
            format!(
                "R-2 layout-free must require target layout, got: {:?}",
                r1_free.diagnostics()
            ),
        )?;
        ensure(
            free_bridge.lower_from_hir(&h1).is_err(),
            "R-2 layout-free MIR lowering must fail rather than miscompile branch 0",
        )?;
        let _ = run_both_interp_modes(
            &lp64_bridge,
            r2_wrong_branch,
            2,
            "R-2 LP64 _Generic selects default",
        )?;

        for (src, expected, label) in [
            (
                "int a[4]; int main(void) { return _Generic(&a, int (*)[sizeof(char)]: 1, int (*)[sizeof(double)]: 2, default: 3); }",
                3,
                "R-2 ptr sizeof(char) vs sizeof(double)",
            ),
            (
                "int main(void) { return _Generic(1, int[sizeof(char)]: 1, int[sizeof(double)]: 2, default: 3); }",
                3,
                "R-2 array sizeof(char) vs sizeof(double)",
            ),
        ] {
            let h = parse_and_lower_c23(src)?;
            let rf = resolve(&h)?;
            ensure(
                rf.diagnostics()
                    .iter()
                    .any(|d| d.message().contains("target layout"))
                    && !rf.diagnostics().iter().any(|d| {
                        d.message().contains("duplicate") || d.message().contains("multiple")
                    }),
                format!(
                    "{label} layout-free must diagnose target layout required without false duplicate/multiple, got: {:?}",
                    rf.diagnostics()
                ),
            )?;
            let _ = run_both_interp_modes(&lp64_bridge, src, expected, label)?;
        }

        let r2_unambig = "\
            int a[4];\n\
            int main(void) {\n\
                return _Generic(&a, double (*)[sizeof(double)]: 1, int (*)[4]: 2, default: 3);\n\
            }\n";
        let _ = run_both_interp_modes(&free_bridge, r2_unambig, 2, "R-2 unambiguous layout-free")?;
        let _ = run_both_interp_modes(&lp64_bridge, r2_unambig, 2, "R-2 unambiguous LP64")?;
    }

    // --- R-3: Local volatile/nested union tail-byte, padding, and bit-field zeroing ---
    // R-3(1): Empty `{}` and compound literal `(union U){}` on volatile-containing unions in a loop.
    {
        let src_nonvol_first = "\
            union U { char a; volatile long long b; };\n\
            int main(void) {\n\
                long long sum = 0;\n\
                for (int i = 0; i < 2; i++) {\n\
                    union U u = {};\n\
                    sum += u.b;\n\
                    u.b = 0x1122334455667788LL;\n\
                }\n\
                for (int i = 0; i < 2; i++) {\n\
                    union U *p = &(union U){};\n\
                    sum += p->b;\n\
                    p->b = 0x1122334455667788LL;\n\
                }\n\
                return sum == 0 ? 11 : 0;\n\
            }\n";
        let m = run_both_interp_modes(
            &lp64_bridge,
            src_nonvol_first,
            11,
            "R-3(1a) empty {} and compound literal on volatile-containing union in loop",
        )?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st.vol_agg == 0 && st.vol_scalar == 2,
            format!(
                "R-3(1a) expected only the 2 explicit volatile writes to u.b/p->b (0 spurious volatile stores from empty init), got {st:?}\n{}",
                m.dump()
            ),
        )?;

        let src_vol_first = "\
            union U { volatile char a; long long b; };\n\
            int main(void) {\n\
                long long sum = 0;\n\
                for (int i = 0; i < 2; i++) {\n\
                    union U u = {};\n\
                    sum += u.b;\n\
                    u.b = 0x1122334455667788LL;\n\
                }\n\
                return sum == 0 ? 12 : 0;\n\
            }\n";
        let m_vf = run_both_interp_modes(
            &lp64_bridge,
            src_vol_first,
            12,
            "R-3(1b) empty {} on volatile-first smaller union in loop",
        )?;
        let st_vf = inspect_stores(&m_vf, "main")?;
        ensure(
            st_vf.vol_agg == 0 && st_vf.vol_scalar == 1,
            format!(
                "R-3(1b) expected exactly 1 vol scalar store (u.a=0) and 0 vol agg stores, got {st_vf:?}\n{}",
                m_vf.dump()
            ),
        )?;
        // Also verify layout-free MIR lowering uses runtime SizeOf + memset cleanly.
        let _ = run_both_interp_modes(
            &free_bridge,
            src_vol_first,
            12,
            "R-3(1b) layout-free empty {} on volatile-first smaller union in loop",
        )?;
    }

    // R-3(2): Larger-to-smaller union member overrides (non-volatile active, volatile active,
    // whole-union volatile, bit-field active, and padded volatile-struct active).
    {
        let src_override_nv = "\
            union U { char a; volatile long long b; };\n\
            int main(void) {\n\
                union U u = { .b = 0x1122334455667788LL, .a = 1 };\n\
                return u.b == 1 ? 21 : 0;\n\
            }\n";
        let m = run_both_interp_modes(
            &lp64_bridge,
            src_override_nv,
            21,
            "R-3(2a) larger-to-smaller override (volatile->nonvol)",
        )?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st.vol_agg == 0 && st.vol_scalar == 1,
            format!(
                "R-3(2a) expected 1 vol scalar store (.b) and 0 vol agg stores, got {st:?}\n{}",
                m.dump()
            ),
        )?;

        let src_override_vol_active = "\
            union U { volatile char a; long long b; };\n\
            int main(void) {\n\
                union U u = { .b = 0x1122334455667788LL, .a = 5 };\n\
                return u.b == 5 ? 22 : 0;\n\
            }\n";
        let m_v = run_both_interp_modes(
            &lp64_bridge,
            src_override_vol_active,
            22,
            "R-3(2b) larger-to-smaller override (nonvol->volatile)",
        )?;
        let st_v = inspect_stores(&m_v, "main")?;
        ensure(
            st_v.vol_agg == 0 && st_v.vol_scalar == 1,
            format!(
                "R-3(2b) expected 1 vol scalar store (.a=5) and 0 vol agg stores, got {st_v:?}\n{}",
                m_v.dump()
            ),
        )?;
        let _ = run_both_interp_modes(
            &free_bridge,
            src_override_vol_active,
            22,
            "R-3(2b) layout-free larger-to-smaller override (nonvol->volatile)",
        )?;

        let src_bf_union = "\
            union U1 { unsigned a : 3; volatile long long b; };\n\
            union U2 { volatile unsigned a : 3; long long b; };\n\
            int main(void) {\n\
                long long ok = 1;\n\
                for (int i = 0; i < 2; i++) {\n\
                    union U1 u1 = {};\n\
                    union U2 u2 = {};\n\
                    if (u1.b != 0 || u2.b != 0) ok = 0;\n\
                    u1.b = 0x1122334455667788LL;\n\
                    u2.b = 0x1122334455667788LL;\n\
                }\n\
                union U1 o1 = { .b = 0x1122334455667788LL, .a = 5 };\n\
                union U2 o2 = { .b = 0x1122334455667788LL, .a = 6 };\n\
                if (o1.b != 5 || o2.b != 6) ok = 0;\n\
                return ok ? 23 : 0;\n\
            }\n";
        let _ = run_both_interp_modes(
            &lp64_bridge,
            src_bf_union,
            23,
            "R-3(2c) bit-field union members (empty {} in loop and larger-to-smaller override)",
        )?;

        let src_padded_struct_union = "\
            struct Padded { char c; volatile short s; };\n\
            union U { struct Padded p; long long big; };\n\
            int main(void) {\n\
                long long ok = 1;\n\
                for (int i = 0; i < 2; i++) {\n\
                    union U u = {};\n\
                    if (u.big != 0) ok = 0;\n\
                    u.big = 0x1122334455667788LL;\n\
                }\n\
                union U o = { .big = 0x1122334455667788LL, .p.c = 7 };\n\
                if (o.big != 7 || o.p.c != 7 || o.p.s != 0) ok = 0;\n\
                return ok ? 24 : 0;\n\
            }\n";
        let m_ps = run_both_interp_modes(
            &lp64_bridge,
            src_padded_struct_union,
            24,
            "R-3(2d) padded volatile struct member inside larger union",
        )?;
        let st_ps = inspect_stores(&m_ps, "main")?;
        ensure(
            st_ps.vol_agg == 0 && st_ps.vol_scalar == 2,
            format!(
                "R-3(2d) expected 2 vol scalar stores (u.p.s=0 and o.p.s=0) and 0 vol agg stores, got {st_ps:?}\n{}",
                m_ps.dump()
            ),
        )?;
    }

    // R-3(3): Non-volatile union inside volatile struct initialized via nested designator in a loop.
    {
        let src_nested_nv = "\
            struct S {\n\
                volatile int flag;\n\
                union { char small; long long big; } u;\n\
            };\n\
            struct S2 {\n\
                volatile int flag;\n\
                union { unsigned bf : 4; long long big; } u;\n\
            };\n\
            struct S3 {\n\
                volatile int flag;\n\
                union { struct { int x; int y; } p; long long big; } u;\n\
            };\n\
            int main(void) {\n\
                long long ok = 1;\n\
                for (int i = 0; i < 2; i++) {\n\
                    struct S s = { .flag = 1, .u.small = 2 };\n\
                    struct S2 s2 = { .flag = 1, .u.bf = 3 };\n\
                    struct S3 s3 = { .flag = 1, .u.p.x = 4 };\n\
                    if (s.flag != 1 || s.u.big != 2) ok = 0;\n\
                    if (s2.flag != 1 || s2.u.big != 3) ok = 0;\n\
                    if (s3.flag != 1 || s3.u.p.x != 4 || s3.u.p.y != 0 || s3.u.big != 4) ok = 0;\n\
                    s.u.big = 0x1122334455667788LL;\n\
                    s2.u.big = 0x1122334455667788LL;\n\
                    s3.u.big = 0x1122334455667788LL;\n\
                }\n\
                return ok ? 31 : 0;\n\
            }\n";
        let m = run_both_interp_modes(
            &lp64_bridge,
            src_nested_nv,
            31,
            "R-3(3) non-volatile union inside volatile struct via nested designator in loop",
        )?;
        let st = inspect_stores(&m, "main")?;
        ensure(
            st.vol_agg == 0 && st.vol_scalar == 3,
            format!(
                "R-3(3) expected exactly 3 vol scalar stores (flag in s, s2, s3) and 0 vol agg stores, got {st:?}\n{}",
                m.dump()
            ),
        )?;
    }

    // Batch 9 Round 4 R-6 & R-7: union containing struct with FAM, plus static integer
    // initializers from null pointer compound literals and uncast C23 null `constexpr` pointers.
    {
        let src_r6_r7 = "\
            struct Fam { int n; int data[]; };\n\
            union UFam { struct Fam f; int raw[4]; };\n\
            constexpr int *null_cp = 0;\n\
            int g_from_cl = (int *){ 0 };\n\
            int g_from_cp = null_cp;\n\
            long long g_ll_cp = null_cp;\n\
            union UFam g_uf = { .raw = { 11, 22, 33, 44 } };\n\
            int main(void) {\n\
                union UFam u = { .f = { 7 } };\n\
                return g_from_cl + g_from_cp + (int)g_ll_cp + g_uf.raw[1] + u.f.n;\n\
            }\n";
        let _ = run_both_interp_modes(
            &lp64_bridge,
            src_r6_r7,
            29,
            "Batch 9 Round 4 R-6 union-with-FAM & R-7 null pointer to static integer",
        )?;
    }

    Ok(())
}
