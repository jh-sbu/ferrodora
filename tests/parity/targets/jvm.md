# JVM decompiler targets

[The inventory](jvm.tsv) covers the **1 language and compiler ID pair** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
The sole language in `JVM.ldefs` (`JVM:BE:32:default`) and its compiler
specification (`JVM.cspec`) are applicable. Ghidra decompiled a return stub
under **1 prototype name and 1 alias** (2 selectable names total), with **no
resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `JVM.cspec` declares no prototype aliases.
  Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`) synthesizes
  `__thiscall` using `__stdcall` as its parent, and `PrototypeModel` marks
  `__thiscall` with `hasThis = true`. The implicit 4-byte `this` pointer fits
  into `parameterSpace:0` (`minsize="1" maxsize="500" align="4"`), so the
  synthesized `__thiscall` alias decompiles cleanly.
- `resolvers` is empty (`-`); `JVM.cspec` declares no `resolveprototype`.
- The probe only establishes that Ghidra accepts each name and emits C for a
  bare `return` (`b1`) stub. Because `JVM.cspec` declares a dynamic
  `uponentry` injection (`PcodeInjectLibraryJava` /
  `InjectPayloadJavaParameters`), a raw `ProgramDB` without a loaded `.class`
  constant pool logs an `EOFException` while resolving class metadata and falls
  back to an empty entry injection. Exercising real Java methods, `this` and
  category-2 (`long`/`double`) parameter passing in `parameterSpace`,
  `localVariableArray` slots, `cat2_return_value`, `switchAssist` jump tables,
  and all 13 dynamic `callotherfixup` constant-pool operations requires
  compiled `.class` fixtures.

## Execution modes and address spaces

`JVM:BE:32:default` is big-endian for instructions and data
(`define endian=big` in `JVM.slaspec`), with 1-byte instruction alignment
(`define alignment=1`), 32-bit `ram`, 32-bit `SP`, and 32-bit pointers
(`pointer_size = 4`, unsigned 2-byte `char`, 8-byte `long`/`double`).
`JVM.slaspec` defines a 16-byte `switch_ctrl` context register whose `noflow`
fields (`switch_low`, `switch_high`, `switch_num`, `in_table_switch`,
`in_lookup_switch`, `alignmentPad`, `padVal`) are not initialized by
`JVM.pspec` (`context = -`). Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `JVM:BE:32:default` | `JVM.pspec` | `JVM.sla` | `JVM.cspec` | big | `-` | `ram:32` / `SP` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/JVM/data/languages/`
(`JVM.ldefs`, `JVM.pspec`, `JVM.cspec` and `JVM.slaspec`), creating five
address spaces:

- `ram` (`size=4`, default `ram_space`): bytecode and operand-stack space.
- `register` (`size=4`, `register_space`): 8-byte `cat2_return_value`
  overlapping 4-byte `return_value`, plus 4-byte `SP`, `PC`, `switch_target`,
  `return_address`, `call_target`, `LVA`, and 16-byte `switch_ctrl`.
- `constantPool` (`size=4`, `ram_space`): Java class file constant pool.
- `localVariableArray` (`size=4`, `ram_space`): per-method local variable
  slots addressed through `LVA`.
- `parameterSpace` (`size=4`, `ram_space`): synthetic parameter space populated
  into `localVariableArray` by `InjectPayloadJavaParameters`.

`JVM.pspec` sets `PC` as the program counter, selects
`ghidra.app.util.pcodeInject.PcodeInjectLibraryJava`, enables the Java Class
and JVM Switch analyzers, restricts `<inferptrbounds>` to `ram:0..0`, and
defines the `switchAssist` `<jumpassist>` p-code for `lookupswitch` tables.

`JVM.cspec` marks `ram` global, bases a negative-growth stack on `ram` with
`SP`, declares 13 dynamic `<callotherfixup>` hooks (`getFieldCallOther`,
`getStaticCallOther`, `invokedynamicCallOther`, `invokeinterfaceCallOther`,
`invokespecialCallOther`, `invokestaticCallOther`, `invokevirtualCallOther`,
`ldcCallOther`, `ldc_wCallOther`, `ldc2_wCallOther`, `multianewarrayCallOther`,
`putFieldCallOther`, `putStaticCallOther`), and defines a single `__stdcall`
prototype (`extrapop="0"`, `stackshift="0"`):

- Input: 1–500-byte 4-byte-aligned parameters starting at `parameterSpace:0`
  (`extension="inttype"`), with dynamic `uponentry` p-code injection and
  `<localrange>` `parameterSpace:0x10000..0x10010`.
- Output: 1–8-byte `cat2_return_value` (`extension="inttype"`).
- Unaffected: `SP`.

## Ferrodora coverage

Ferrodora covers instruction lifting for `JVM:BE:32:default`
(`Architecture::Jvm` in [packed.rs](../../../src/analysis/packed.rs), matching
4,397 inputs in
[tests/parity/README.md](../README.md#java-virtual-machine-jvm)), and models
`JVM.cspec` under `--abi jvm` and `--abi thiscall` (`SP` stack,
`cat2_return_value` output).

Headless Ghidra comparisons (`jvm`, `jvm-thiscall` on `jvm.raw`) close out
both selectable conventions. Class-file loading, dynamic `uponentry` and
constant-pool `callotherfixup` injections, and `localVariableArray` lowering
remain in the broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript JvmInventory.java "$work/jvm.tsv" -deleteProject
diff -u tests/parity/targets/jvm.tsv "$work/jvm.tsv"
```

[JvmInventory.java](../JvmInventory.java) loads `JVM:BE:32:default` and
`JVM.cspec` into a temporary program and gives each selectable name a separate
`return` (`b1`) stub at `ram:0x1000`. Before writing the TSV, it requires
nonempty C and the selected model name for both convention checks. The probe
runs only Ghidra.
