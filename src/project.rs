//! Self-contained single-function snapshots and a line-oriented navigation interface.
use crate::analysis::{Flow, Function, Indirect, Instruction, analyze};
use crate::program::Program;
use std::error::Error;
use std::io::{BufRead, Write};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub struct Project {
    image: Vec<u8>,
    function: Function,
    cursor: u64,
}

impl Project {
    pub fn new(image: Vec<u8>, entry: u64) -> Result<Self> {
        let function = analyze(&Program::from_bytes(&image)?, entry)?;
        Ok(Self {
            image,
            function,
            cursor: entry,
        })
    }

    /// Version 1 stored only the entry and image. Version 2 adds a cursor and
    /// an explicit image length. Always recompute derived analysis on open.
    pub fn open(bytes: &[u8]) -> Result<Self> {
        let mut input = bytes;
        fn word(input: &mut &[u8]) -> Result<u64> {
            let (field, rest) = input.split_at_checked(8).ok_or("truncated project")?;
            *input = rest;
            Ok(u64::from_le_bytes(field.try_into()?))
        }
        let (magic, rest) = input.split_at_checked(4).ok_or("truncated project")?;
        input = rest;
        let entry = word(&mut input)?;
        let cursor = match magic {
            b"FRD1" => entry,
            b"FRD2" => {
                let cursor = word(&mut input)?;
                if word(&mut input)? != input.len() as u64 {
                    return Err("invalid project length".into());
                }
                cursor
            }
            _ => return Err("unsupported project format".into()),
        };
        let mut project = Self::new(input.to_vec(), entry)?;
        project.go(cursor)?;
        Ok(project)
    }

    pub fn save(&self, mut out: impl Write) -> Result<()> {
        out.write_all(b"FRD2")?;
        for field in [self.function.entry, self.cursor, self.image.len() as u64] {
            out.write_all(&field.to_le_bytes())?;
        }
        out.write_all(&self.image)?;
        Ok(())
    }

    pub fn function(&self) -> &Function {
        &self.function
    }
    pub fn current(&self) -> &Instruction {
        &self.function.instructions[&self.cursor]
    }

    pub fn go(&mut self, address: u64) -> Result<()> {
        if !self.function.instructions.contains_key(&address) {
            return Err(format!("no reachable instruction at {address:#x}").into());
        }
        self.cursor = address;
        Ok(())
    }

    /// Commands are identical for interactive and scripted use. Unknown commands
    /// are passed to the caller's extension with the current project and output.
    pub fn navigate<W: Write>(
        &mut self,
        input: impl BufRead,
        out: &mut W,
        interactive: bool,
        mut extension: impl FnMut(&mut Self, &str, &mut W) -> Result<()>,
    ) -> Result<()> {
        let mut lines = input.lines();
        loop {
            if interactive {
                write!(out, "{:#x} {} > ", self.cursor, self.current().text)?;
                out.flush()?;
            }
            let Some(line) = lines.next() else { break };
            let line = line?;
            let command = line.trim();
            if command == "quit" {
                break;
            }
            let result = match command {
                "" => continue,
                "show" => self
                    .function
                    .write_instruction(self.cursor, out)
                    .map_err(Into::into),
                "list" => self.function.write(out).map_err(Into::into),
                "home" => self.go(self.function.entry),
                "next" => match self.current().flow {
                    Flow::Jump(n) | Flow::Next(n) => self.go(n),
                    Flow::Conditional { fallthrough, .. } | Flow::Call { fallthrough, .. } => {
                        self.go(fallthrough)
                    }
                    Flow::Indirect => match &self.function.indirect[&self.cursor] {
                        Indirect::Target { address, .. } => self.go(*address),
                        Indirect::Table(_) => {
                            Err("select a switch destination with case INDEX".into())
                        }
                        _ => Err("unresolved jump".into()),
                    },
                    _ => Err("end of function".into()),
                },
                "taken" => match self.current().flow {
                    Flow::Conditional { target, .. } => self.go(target),
                    _ => Err("current instruction is not a conditional branch".into()),
                },
                _ if command.starts_with("case ") => {
                    match self.function.indirect.get(&self.cursor) {
                        Some(Indirect::Table(table)) => command[5..]
                            .trim()
                            .parse::<usize>()
                            .ok()
                            .and_then(|index| table.targets.get(index))
                            .copied()
                            .ok_or_else(|| "invalid switch index".into())
                            .and_then(|address| self.go(address)),
                        _ => Err("current instruction has no jump table".into()),
                    }
                }
                _ if command.starts_with("go ") => {
                    let n = command[3..].trim();
                    let parsed = match n.strip_prefix("0x") {
                        Some(hex) => u64::from_str_radix(hex, 16),
                        None => n.parse(),
                    };
                    parsed
                        .map_err(Into::into)
                        .and_then(|address| self.go(address))
                }
                _ => extension(self, command, out),
            };
            if let Err(error) = result {
                if !interactive {
                    return Err(error);
                }
                writeln!(out, "{error}")?;
            }
        }
        Ok(())
    }
}
