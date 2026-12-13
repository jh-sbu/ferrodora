//! P-code data representations, without evaluation or execution.
//!
//! Ferrodora adapted Ghidra's `PcodeOp.java` opcode numbers and mnemonics
//! into a Rust enum with generated conversions. Varnode fields follow
//! `Varnode.java`. Both upstream files are under
//! `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/pcode/`.

use std::{error::Error, fmt, str::FromStr};

/// Unknown numeric opcode or canonical mnemonic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnknownOpcode;
impl fmt::Display for UnknownOpcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown p-code opcode")
    }
}
impl Error for UnknownOpcode {}

macro_rules! opcodes {
    ($($name:ident = $number:literal => $mnemonic:literal,)*) => {
        /// Ghidra p-code opcode; discriminants are the stable numeric codes.
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        #[repr(u8)]
        pub enum Opcode { $($name = $number,)* }
        impl Opcode {
            pub const fn number(self) -> u8 { self as u8 }
            pub const fn mnemonic(self) -> &'static str {
                match self { $(Self::$name => $mnemonic,)* }
            }
        }
        impl TryFrom<u32> for Opcode {
            type Error = UnknownOpcode;
            fn try_from(value: u32) -> Result<Self, Self::Error> {
                match value { $($number => Ok(Self::$name),)* _ => Err(UnknownOpcode) }
            }
        }
        impl FromStr for Opcode {
            type Err = UnknownOpcode;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value { $($mnemonic => Ok(Self::$name),)* _ => Err(UnknownOpcode) }
            }
        }
        impl fmt::Display for Opcode {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.mnemonic()) }
        }
    };
}

opcodes! {
    Unimplemented = 0 => "UNIMPLEMENTED",
    Copy = 1 => "COPY",
    Load = 2 => "LOAD",
    Store = 3 => "STORE",
    Branch = 4 => "BRANCH",
    Cbranch = 5 => "CBRANCH",
    Branchind = 6 => "BRANCHIND",
    Call = 7 => "CALL",
    Callind = 8 => "CALLIND",
    Callother = 9 => "CALLOTHER",
    Return = 10 => "RETURN",
    IntEqual = 11 => "INT_EQUAL",
    IntNotequal = 12 => "INT_NOTEQUAL",
    IntSless = 13 => "INT_SLESS",
    IntSlessequal = 14 => "INT_SLESSEQUAL",
    IntLess = 15 => "INT_LESS",
    IntLessequal = 16 => "INT_LESSEQUAL",
    IntZext = 17 => "INT_ZEXT",
    IntSext = 18 => "INT_SEXT",
    IntAdd = 19 => "INT_ADD",
    IntSub = 20 => "INT_SUB",
    IntCarry = 21 => "INT_CARRY",
    IntScarry = 22 => "INT_SCARRY",
    IntSborrow = 23 => "INT_SBORROW",
    Int2Comp = 24 => "INT_2COMP",
    IntNegate = 25 => "INT_NEGATE",
    IntXor = 26 => "INT_XOR",
    IntAnd = 27 => "INT_AND",
    IntOr = 28 => "INT_OR",
    IntLeft = 29 => "INT_LEFT",
    IntRight = 30 => "INT_RIGHT",
    IntSright = 31 => "INT_SRIGHT",
    IntMult = 32 => "INT_MULT",
    IntDiv = 33 => "INT_DIV",
    IntSdiv = 34 => "INT_SDIV",
    IntRem = 35 => "INT_REM",
    IntSrem = 36 => "INT_SREM",
    BoolNegate = 37 => "BOOL_NEGATE",
    BoolXor = 38 => "BOOL_XOR",
    BoolAnd = 39 => "BOOL_AND",
    BoolOr = 40 => "BOOL_OR",
    FloatEqual = 41 => "FLOAT_EQUAL",
    FloatNotequal = 42 => "FLOAT_NOTEQUAL",
    FloatLess = 43 => "FLOAT_LESS",
    FloatLessequal = 44 => "FLOAT_LESSEQUAL",
    FloatNan = 46 => "FLOAT_NAN",
    FloatAdd = 47 => "FLOAT_ADD",
    FloatDiv = 48 => "FLOAT_DIV",
    FloatMult = 49 => "FLOAT_MULT",
    FloatSub = 50 => "FLOAT_SUB",
    FloatNeg = 51 => "FLOAT_NEG",
    FloatAbs = 52 => "FLOAT_ABS",
    FloatSqrt = 53 => "FLOAT_SQRT",
    FloatInt2Float = 54 => "INT2FLOAT",
    FloatFloat2Float = 55 => "FLOAT2FLOAT",
    FloatTrunc = 56 => "TRUNC",
    FloatCeil = 57 => "CEIL",
    FloatFloor = 58 => "FLOOR",
    FloatRound = 59 => "ROUND",
    Multiequal = 60 => "MULTIEQUAL",
    Indirect = 61 => "INDIRECT",
    Piece = 62 => "PIECE",
    Subpiece = 63 => "SUBPIECE",
    Cast = 64 => "CAST",
    Ptradd = 65 => "PTRADD",
    Ptrsub = 66 => "PTRSUB",
    Segmentop = 67 => "SEGMENTOP",
    Cpoolref = 68 => "CPOOLREF",
    New = 69 => "NEW",
    Insert = 70 => "INSERT",
    Zpull = 71 => "ZPULL",
    Popcount = 72 => "POPCOUNT",
    Lzcount = 73 => "LZCOUNT",
    Spull = 74 => "SPULL",
}

/// An address-space identifier, offset and storage size in bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Varnode {
    pub space: u32,
    pub offset: u64,
    pub size: u32,
}

/// A p-code operation and its operands. No arity or semantic validation is performed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PcodeOp {
    pub opcode: Opcode,
    pub output: Option<Varnode>,
    pub inputs: Vec<Varnode>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcodes_round_trip() {
        for value in 0..75 {
            if value == 45 {
                assert!(Opcode::try_from(value).is_err());
                continue;
            }
            let op = Opcode::try_from(value).unwrap();
            assert_eq!(u32::from(op.number()), value);
            assert_eq!(op.mnemonic().parse::<Opcode>(), Ok(op));
        }
        assert_eq!(Opcode::IntAdd.number(), 19);
        assert_eq!(Opcode::FloatInt2Float.mnemonic(), "INT2FLOAT");
        assert_eq!(Opcode::Spull.number(), 74);
        assert!(Opcode::try_from(75).is_err());
        assert!(Opcode::try_from(u32::MAX).is_err());
        assert!("INVALID_OP".parse::<Opcode>().is_err());
        assert!("int_add".parse::<Opcode>().is_err());
    }
}
