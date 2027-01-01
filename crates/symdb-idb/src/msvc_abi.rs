use crate::til_x64::{classify_known_non_trivial_udt_return, UdtReturnClass, X64TilSolver};
use idb_rs::til::function::{CallingConvention, Function as TilFunction};
use idb_rs::til::{Basic, Type as TilType, TypeVariant};
use serde::Serialize;
use std::collections::HashSet;

#[derive(Serialize, Clone, Debug)]
pub struct AbiOut {
    pub cc: String,
    pub this: bool,
    pub sret: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variadic: Option<bool>,
    pub confidence: String,
    pub ret: AbiRetOut,
    pub params: Vec<AbiParamOut>,
}

#[derive(Serialize, Clone, Debug)]
pub struct AbiRetOut {
    pub kind: String,
    #[serde(rename = "type")]
    pub ty: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct AbiParamOut {
    pub role: String,
    pub kind: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_offset: Option<u32>,
}

#[derive(Clone, Debug)]
struct ParsedType {
    kind: &'static str, // "void" | "int" | "float" | "ptr" | "udt"
    expr: String,
    is_udt: bool,
    udt_cpp_name: Option<String>,
}

struct MsvcParser<'a> {
    s: &'a [u8],
    pos: usize,
    name_backrefs: Vec<String>,
    is_ctor_or_dtor: bool,
    is_lambda_call: bool,
    class_name: Option<String>,
}

impl<'a> MsvcParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s: s.as_bytes(),
            pos: 0,
            name_backrefs: Vec::new(),
            is_ctor_or_dtor: false,
            is_lambda_call: false,
            class_name: None,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn peek_at(&self, delta: usize) -> Option<u8> {
        self.s.get(self.pos + delta).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn starts_with(&self, pat: &[u8]) -> bool {
        self.s[self.pos..].starts_with(pat)
    }

    fn skip_number(&mut self) -> Option<()> {
        if self.peek() == Some(b'?') {
            self.pos += 1;
        }
        let b = self.peek()?;
        if b.is_ascii_digit() {
            self.pos += 1;
            return Some(());
        }
        while let Some(c) = self.peek() {
            self.pos += 1;
            if c == b'@' {
                return Some(());
            }
        }
        None
    }

    fn read_ident_until_at(&mut self) -> Option<String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == b'@' {
                let s = std::str::from_utf8(&self.s[start..self.pos]).ok()?.to_string();
                self.pos += 1;
                return Some(s);
            }
            self.pos += 1;
        }
        None
    }

    fn skip_template_name(&mut self) -> Option<String> {
        // Expects `?$`: starts a fresh backref scope in MSVC mangling.
        if !self.starts_with(b"?$") {
            return None;
        }
        self.pos += 2;
        let saved_backrefs = std::mem::take(&mut self.name_backrefs);
        let base = if self.peek() == Some(b'?') {
            // Template operator (e.g. `??$?BI@...` operator cast, `??$?5...` operator>>)
            self.pos += 1;
            let op = self.next()?;
            format!("op_{}", op as char)
        } else {
            self.read_ident_until_at()?
        };
        self.name_backrefs.push(base.clone());
        let mut type_backrefs: Vec<ParsedType> = Vec::new();
        while let Some(c) = self.peek() {
            if c == b'@' {
                self.pos += 1;
                break;
            }
            if c == b'$' {
                self.pos += 1;
                let tag = self.next()?;
                match tag {
                    b'0' => {
                        self.skip_number()?;
                    }
                    b'1' => {
                        if self.peek() == Some(b'?') {
                            self.pos += 1;
                            self.skip_qualified_name(false)?;
                        }
                    }
                    b'2' => {
                        self.skip_number()?;
                        self.skip_number()?;
                    }
                    b'D' | b'F' | b'G' | b'H' | b'I' | b'Q' => {
                        self.skip_number()?;
                        if matches!(tag, b'F' | b'H') {
                            self.skip_number()?;
                        } else if matches!(tag, b'G' | b'I') {
                            self.skip_number()?;
                            self.skip_number()?;
                        }
                    }
                    b'S' => {} // empty parameter pack
                    b'V' | b'Z' => {}
                    _ => return None,
                }
            } else {
                let _ = self.parse_type(&mut type_backrefs, false, true)?;
            }
        }
        self.name_backrefs = saved_backrefs;
        Some(format!("{}<...>", base))
    }

    fn skip_qualified_name(&mut self, is_top_level: bool) -> Option<Vec<String>> {
        let mut parts = Vec::new();
        let mut first = true;
        while let Some(c) = self.peek() {
            if c == b'@' {
                self.pos += 1;
                break;
            }
            if c == b'?' {
                if self.starts_with(b"?$") {
                    let tn = self.skip_template_name()?;
                    if self.name_backrefs.len() < 10 {
                        self.name_backrefs.push(tn.clone());
                    }
                    parts.push(tn);
                } else if self.starts_with(b"?0") || self.starts_with(b"?1") {
                    if is_top_level && first {
                        self.is_ctor_or_dtor = true;
                    }
                    self.pos += 2;
                    parts.push("ctor_dtor".into());
                } else if self.starts_with(b"?R") {
                    self.pos += 2;
                    parts.push("operator()".into());
                } else if self.starts_with(b"?_") {
                    self.pos += 2;
                    let _ = self.next()?;
                    parts.push("special_op".into());
                } else if self.starts_with(b"??") {
                    // Nested anonymous/local scope or special name
                    self.pos += 2;
                    if self.peek() == Some(b'_') {
                        return None; // ??__E / ??__F / ??_7 / ??_R handled elsewhere
                    }
                    parts.push("nested".into());
                } else if self.peek_at(1).map(|x| x.is_ascii_alphanumeric() || x == b'_').unwrap_or(false) {
                    if self.starts_with(b"?A") {
                        let anon = self.read_ident_until_at()?;
                        parts.push(anon);
                    } else if self.peek_at(1).map(|x| x.is_ascii_digit()).unwrap_or(false) {
                        // Numbered local scope ?1? or operator code ?2..?9
                        self.pos += 2;
                        parts.push("op".into());
                    } else {
                        self.pos += 2;
                        parts.push("op".into());
                    }
                } else {
                    return None;
                }
            } else if c.is_ascii_digit() {
                let idx = (c - b'0') as usize;
                self.pos += 1;
                let s = self.name_backrefs.get(idx).cloned().unwrap_or_default();
                parts.push(s);
            } else {
                let id = self.read_ident_until_at()?;
                if id.starts_with("<lambda_") {
                    if is_top_level {
                        self.is_lambda_call = true;
                    }
                }
                if self.name_backrefs.len() < 10 {
                    self.name_backrefs.push(id.clone());
                }
                parts.push(id);
            }
            first = false;
        }
        if is_top_level && parts.len() >= 2 {
            // Reconstruct class name (reverse order excluding method name at parts[0])
            let cls: Vec<&str> = parts[1..].iter().rev().map(|s| s.as_str()).collect();
            self.class_name = Some(cls.join("::"));
        }
        Some(parts)
    }

    fn skip_cv_and_ptr64(&mut self) {
        if self.peek() == Some(b'E') {
            self.pos += 1; // __ptr64
        }
        if self.peek() == Some(b'I') {
            self.pos += 1; // __restrict
        }
        if self.peek() == Some(b'F') {
            self.pos += 1; // __unaligned
        }
        if let Some(c) = self.peek() {
            if matches!(c, b'A' | b'B' | b'C' | b'D') {
                self.pos += 1;
            }
        }
    }

    fn skip_calling_conv(&mut self) -> Option<&'static str> {
        let cc = self.next()?;
        match cc {
            b'A' | b'E' | b'I' | b'G' => Some("win64"),
            b'Q' => Some("vectorcall"),
            _ => None,
        }
    }

    fn skip_func_type(&mut self) -> Option<()> {
        self.skip_calling_conv()?;
        let mut backrefs = Vec::new();
        let _ = self.parse_type(&mut backrefs, true, false)?;
        if self.peek() == Some(b'X') {
            self.pos += 1;
        } else {
            let mut pbackrefs = Vec::new();
            while let Some(c) = self.peek() {
                if c == b'@' || c == b'Z' {
                    break;
                }
                let _ = self.parse_type(&mut pbackrefs, false, true)?;
            }
            if self.peek() == Some(b'@') {
                self.pos += 1;
            }
        }
        if self.peek() == Some(b'Z') {
            self.pos += 1;
        }
        Some(())
    }

    fn parse_type(
        &mut self,
        backrefs: &mut Vec<ParsedType>,
        is_return: bool,
        record_backref: bool,
    ) -> Option<ParsedType> {
        let ch = self.peek()?;

        // Backref 0..9
        if ch.is_ascii_digit() {
            self.pos += 1;
            let idx = (ch - b'0') as usize;
            return backrefs.get(idx).cloned();
        }

        // Return CV prefix ?A / ?B / ?C / ?D
        if ch == b'?' && is_return {
            self.pos += 1;
            if let Some(c) = self.peek() {
                if matches!(c, b'A' | b'B' | b'C' | b'D') {
                    self.pos += 1;
                }
            }
            return self.parse_type(backrefs, false, record_backref);
        }

        // $$ extensions (rvalue ref $$Q, std::nullptr_t $$T, function type $$A6)
        if self.starts_with(b"$$") {
            self.pos += 2;
            let tag = self.next()?;
            match tag {
                b'Q' | b'R' => {
                    self.skip_cv_and_ptr64();
                    let inner = self.parse_type(backrefs, false, false)?;
                    let pt = ParsedType {
                        kind: "ptr",
                        expr: format!("ref<{}>", inner.expr),
                        is_udt: false,
                        udt_cpp_name: None,
                    };
                    if record_backref && backrefs.len() < 10 {
                        backrefs.push(pt.clone());
                    }
                    return Some(pt);
                }
                b'T' => {
                    let pt = ParsedType {
                        kind: "ptr",
                        expr: "ptr<void>".into(),
                        is_udt: false,
                        udt_cpp_name: None,
                    };
                    if record_backref && backrefs.len() < 10 {
                        backrefs.push(pt.clone());
                    }
                    return Some(pt);
                }
                b'A' if self.peek() == Some(b'6') => {
                    self.pos += 1;
                    self.skip_func_type()?;
                    let pt = ParsedType {
                        kind: "ptr",
                        expr: "ptr<unknown>".into(),
                        is_udt: false,
                        udt_cpp_name: None,
                    };
                    if record_backref && backrefs.len() < 10 {
                        backrefs.push(pt.clone());
                    }
                    return Some(pt);
                }
                b'C' => {
                    // $$CA / $$CB / $$CC / $$CD = const/volatile qualifier on type
                    if let Some(c) = self.peek() {
                        if matches!(c, b'A' | b'B' | b'C' | b'D') {
                            self.pos += 1;
                        }
                    }
                    return self.parse_type(backrefs, is_return, record_backref);
                }
                _ => return None,
            }
        }

        // Pointers / references: P, Q, R, S, A, B
        if matches!(ch, b'P' | b'Q' | b'R' | b'S' | b'A' | b'B') {
            self.pos += 1;
            let is_ref = matches!(ch, b'A' | b'B');
            let inner_expr = if self.peek() == Some(b'6') {
                self.pos += 1;
                self.skip_func_type()?;
                "unknown".to_string()
            } else if self.peek() == Some(b'8') {
                self.pos += 1;
                self.skip_qualified_name(false)?;
                self.skip_cv_and_ptr64();
                self.skip_func_type()?;
                "unknown".to_string()
            } else {
                self.skip_cv_and_ptr64();
                // Array pointer/ref modifier Y<dims>
                if self.peek() == Some(b'Y') {
                    self.pos += 1;
                    let ndims = self.next()?;
                    if !ndims.is_ascii_digit() {
                        return None;
                    }
                    for _ in 0..(ndims - b'0') {
                        self.skip_number()?;
                    }
                }
                let inner = self.parse_type(backrefs, false, false)?;
                inner.expr
            };
            let pt = ParsedType {
                kind: "ptr",
                expr: if is_ref {
                    format!("ref<{}>", inner_expr)
                } else {
                    format!("ptr<{}>", inner_expr)
                },
                is_udt: false,
                udt_cpp_name: None,
            };
            if record_backref && backrefs.len() < 10 {
                backrefs.push(pt.clone());
            }
            return Some(pt);
        }

        // Enum: W<digit><qualified_name>
        if ch == b'W' {
            self.pos += 1;
            let sz_ch = self.next()?;
            let _parts = self.skip_qualified_name(false)?;
            let expr = match sz_ch {
                b'0' => "i8",
                b'1' => "u8",
                b'2' => "i16",
                b'3' => "u16",
                b'4' => "i32",
                b'5' => "u32",
                b'6' => "i64",
                b'7' => "u64",
                _ => "i32",
            };
            let pt = ParsedType {
                kind: "int",
                expr: expr.into(),
                is_udt: false,
                udt_cpp_name: None,
            };
            if record_backref && backrefs.len() < 10 {
                backrefs.push(pt.clone());
            }
            return Some(pt);
        }

        // Class / Struct / Union by value: V, U, T
        if matches!(ch, b'V' | b'U' | b'T') {
            self.pos += 1;
            let parts = self.skip_qualified_name(false)?;
            let cpp = parts.iter().rev().cloned().collect::<Vec<_>>().join("::");
            let pt = ParsedType {
                kind: "udt",
                expr: "unknown".into(),
                is_udt: true,
                udt_cpp_name: Some(cpp),
            };
            if record_backref && backrefs.len() < 10 {
                backrefs.push(pt.clone());
            }
            return Some(pt);
        }

        // Extended primitives: _N (bool), _J (i64), _K (u64), _W (u16), _S (u16), _U (u32)
        if ch == b'_' {
            self.pos += 1;
            let ext = self.next()?;
            let expr = match ext {
                b'N' => "bool",
                b'J' => "i64",
                b'K' => "u64",
                b'W' | b'S' => "u16",
                b'U' => "u32",
                b'D' => "i8",
                b'E' => "u8",
                b'F' => "i16",
                b'G' => "u16",
                b'H' => "i32",
                b'I' => "u32",
                b'O' => "m128",
                _ => "unknown",
            };
            let pt = ParsedType {
                kind: if expr == "m128" { "float" } else { "int" },
                expr: expr.into(),
                is_udt: false,
                udt_cpp_name: None,
            };
            if record_backref && backrefs.len() < 10 {
                backrefs.push(pt.clone());
            }
            return Some(pt);
        }

        // Single-char primitives
        self.pos += 1;
        let (kind, expr) = match ch {
            b'X' => ("void", "void"),
            b'C' | b'D' => ("int", "i8"),
            b'E' => ("int", "u8"),
            b'F' => ("int", "i16"),
            b'G' => ("int", "u16"),
            b'H' | b'J' => ("int", "i32"),
            b'I' | b'K' => ("int", "u32"),
            b'M' => ("float", "f32"),
            b'N' | b'O' => ("float", "f64"),
            _ => return None,
        };
        Some(ParsedType {
            kind,
            expr: expr.into(),
            is_udt: false,
            udt_cpp_name: None,
        })
    }
}

/// Parse an MSVC mangled function name into a Win64 `AbiOut`.
/// Returns `None` if parsing fails, or if return SRET is genuinely ambiguous (opaque UDT return).
pub fn parse_msvc_to_win64_abi(
    mangled: &str,
    solver: Option<&mut X64TilSolver<'_>>,
    allowed_type_keys: &HashSet<String>,
) -> Option<AbiOut> {
    if !mangled.starts_with('?') {
        return None;
    }
    // Dynamic initializers (`??__E...@@YAXXZ`) & atexit destructors (`??__F...@@YAXXZ`): void ()
    if (mangled.starts_with("??__E") || mangled.starts_with("??__F")) && mangled.ends_with("@@YAXXZ") {
        return Some(AbiOut {
            cc: "win64".into(),
            this: false,
            sret: false,
            variadic: None,
            confidence: "inferred".into(),
            ret: AbiRetOut {
                kind: "void".into(),
                ty: "void".into(),
            },
            params: Vec::new(),
        });
    }
    // Scalar/vector deleting destructor (`??_G...`, `??_E...`): void* (void* this, uint32_t flags)
    if (mangled.starts_with("??_G") || mangled.starts_with("??_E")) && mangled.ends_with("PEAXI@Z") {
        return Some(AbiOut {
            cc: "win64".into(),
            this: true,
            sret: false,
            variadic: None,
            confidence: "inferred".into(),
            ret: AbiRetOut {
                kind: "ptr".into(),
                ty: "ptr<void>".into(),
            },
            params: vec![
                AbiParamOut {
                    role: "this".into(),
                    kind: "ptr".into(),
                    ty: "ptr<unknown>".into(),
                    pass: Some("reg_gpr".into()),
                    stack_offset: None,
                },
                AbiParamOut {
                    role: "arg".into(),
                    kind: "int".into(),
                    ty: "u32".into(),
                    pass: Some("reg_gpr".into()),
                    stack_offset: None,
                },
            ],
        });
    }
    if mangled.starts_with("??_") {
        return None;
    }
    let mut p = MsvcParser::new(mangled);
    p.pos = 1; // skip '?'
    p.skip_qualified_name(true)?;
    let access = p.next()?;

    // Access codes:
    // Member w/ this: A, B, E, F, I, J, M, N, Q, R, U, V
    // Static member:  C, D, K, L, S, T
    // Free function:  Y, Z
    let (has_this, cc) = match access {
        b'A' | b'B' | b'E' | b'F' | b'I' | b'J' | b'M' | b'N' | b'Q' | b'R' | b'U' | b'V' => {
            p.skip_cv_and_ptr64();
            (true, p.skip_calling_conv()?)
        }
        b'C' | b'D' | b'K' | b'L' | b'S' | b'T' | b'Y' | b'Z' => (false, p.skip_calling_conv()?),
        _ => return None,
    };

    // Return type
    let (ret_kind, ret_expr, has_sret, sret_target_expr) = if p.peek() == Some(b'@') {
        p.pos += 1;
        if p.is_lambda_call {
            return None; // Lambda operator() omits return type; ambiguous SRET
        }
        ("void".to_string(), "void".to_string(), false, None)
    } else {
        let mut rbackrefs = Vec::new();
        let rt = p.parse_type(&mut rbackrefs, true, false)?;
        if rt.is_udt {
            let cpp = rt.udt_cpp_name.as_deref().unwrap_or("");
            let cls = match solver {
                Some(s) => s.classify_udt_return(cpp),
                None => classify_known_non_trivial_udt_return(cpp).unwrap_or(UdtReturnClass::Unknown),
            };
            let t_expr = if allowed_type_keys.contains(cpp) {
                cpp.to_string()
            } else {
                "unknown".to_string()
            };
            match cls {
                UdtReturnClass::Sret => (
                    "sret".to_string(),
                    t_expr.clone(),
                    true,
                    Some(format!("ptr<{}>", t_expr)),
                ),
                UdtReturnClass::Unknown => return None, // Conservative: don't guess SRET on opaque UDTs
            }
        } else {
            let rk = match rt.kind {
                "void" => "void",
                "float" => "float",
                "ptr" => "ptr",
                _ => "int",
            };
            (rk.to_string(), rt.expr, false, None)
        }
    };

    // Parameters
    let mut parsed_args: Vec<ParsedType> = Vec::new();
    let mut variadic = false;
    if p.peek() == Some(b'X') {
        p.pos += 1;
    } else {
        let mut pbackrefs = Vec::new();
        while let Some(c) = p.peek() {
            if c == b'@' || c == b'Z' {
                break;
            }
            let arg = p.parse_type(&mut pbackrefs, false, true)?;
            parsed_args.push(arg);
        }
        if p.peek() == Some(b'@') {
            p.pos += 1;
        } else if p.peek() == Some(b'Z') {
            variadic = true;
            p.pos += 1;
        }
    }
    if p.peek() == Some(b'Z') {
        p.pos += 1;
    }

    // Build Win64 ABI param list with exact register/stack/hidden-ptr slot assignment.
    let mut params: Vec<AbiParamOut> = Vec::new();
    let mut slot: u32 = 0;

    if has_this {
        let this_expr = match p.class_name.as_deref() {
            Some(c) if allowed_type_keys.contains(c) => format!("ptr<{}>", c),
            _ => "ptr<unknown>".to_string(),
        };
        params.push(AbiParamOut {
            role: "this".into(),
            kind: "ptr".into(),
            ty: this_expr,
            pass: Some("reg_gpr".into()),
            stack_offset: None,
        });
        slot += 1;
    }

    if has_sret {
        params.push(AbiParamOut {
            role: "sret".into(),
            kind: "ptr".into(),
            ty: sret_target_expr.unwrap_or_else(|| "ptr<unknown>".into()),
            pass: Some("reg_gpr".into()),
            stack_offset: None,
        });
        slot += 1;
    }

    for arg in parsed_args {
        if arg.kind == "void" {
            continue;
        }
        let (pkind, pexpr, pass, stack_offset) = if arg.is_udt {
            let cpp = arg.udt_cpp_name.as_deref().unwrap_or("");
            let t_expr = if allowed_type_keys.contains(cpp) {
                cpp.to_string()
            } else {
                "unknown".to_string()
            };
            if slot < 4 {
                ("udt", t_expr, Some("by_hidden_ptr".to_string()), None)
            } else {
                ("udt", t_expr, Some("stack".to_string()), Some(32 + (slot - 4) * 8))
            }
        } else {
            let pk = match arg.kind {
                "ptr" => "ptr",
                "float" => "float",
                _ => "int",
            };
            let (ps, so) = if slot < 4 {
                (
                    Some(if pk == "float" { "reg_xmm" } else { "reg_gpr" }.to_string()),
                    None,
                )
            } else {
                (Some("stack".to_string()), Some(32 + (slot - 4) * 8))
            };
            (pk, arg.expr, ps, so)
        };
        params.push(AbiParamOut {
            role: "arg".into(),
            kind: pkind.into(),
            ty: pexpr,
            pass,
            stack_offset,
        });
        slot += 1;
    }

    Some(AbiOut {
        cc: cc.to_string(),
        this: has_this,
        sret: has_sret,
        variadic: if variadic { Some(true) } else { None },
        confidence: "inferred".into(),
        ret: AbiRetOut {
            kind: ret_kind,
            ty: ret_expr,
        },
        params,
    })
}

/// Fallback Win64 ABI builder from IDA's `tinfo` (`idb_rs::til::function::Function`),
/// used when a function lacks an MSVC mangled name (e.g. CivilizationVI.exe demangled/plain functions).
pub fn tinfo_to_win64_abi(
    tf: &TilFunction,
    solver: Option<&X64TilSolver<'_>>,
    allowed_type_keys: &HashSet<String>,
) -> Option<AbiOut> {
    let classify_til = |ty: &TilType| -> (&'static str, String) {
        let expr = solver
            .map(|s| s.to_symdb_type_expr(ty, allowed_type_keys))
            .unwrap_or_else(|| match &ty.type_variant {
                TypeVariant::Basic(Basic::Void) => "void".into(),
                TypeVariant::Basic(Basic::Bool | Basic::BoolSized { .. }) => "bool".into(),
                TypeVariant::Basic(Basic::Float { bytes }) => {
                    if bytes.get() == 4 { "f32" } else { "f64" }.into()
                }
                TypeVariant::Pointer(_) => "ptr<unknown>".into(),
                _ => "unknown".into(),
            });
        let kind = match &ty.type_variant {
            TypeVariant::Basic(Basic::Void) => "void",
            TypeVariant::Basic(Basic::Float { .. } | Basic::LongDouble) => "float",
            TypeVariant::Pointer(_) => "ptr",
            TypeVariant::Basic(_) | TypeVariant::Enum(_) | TypeVariant::Bitfield(_) => "int",
            TypeVariant::Struct(_) | TypeVariant::Union(_) => "udt",
            TypeVariant::Typeref(tr) => {
                if let Some(s) = solver {
                    if let Some(idx) = s.resolve_ref(&tr.typeref_value) {
                        match &s.section.types[idx].tinfo.type_variant {
                            TypeVariant::Enum(_) | TypeVariant::Basic(_) => "int",
                            TypeVariant::Pointer(_) => "ptr",
                            TypeVariant::Struct(_) | TypeVariant::Union(_) => "udt",
                            _ => "int",
                        }
                    } else {
                        "int"
                    }
                } else {
                    "int"
                }
            }
            _ => "int",
        };
        (kind, expr)
    };

    let (rk_raw, ret_expr) = classify_til(&tf.ret);
    let has_sret_arg = tf
        .args
        .iter()
        .any(|a| a.flags.map(|fl| fl.is_return_ptr).unwrap_or(false));
    if rk_raw == "udt" && !has_sret_arg {
        // Ambiguous by-value UDT return without explicit sret arg
        return None;
    }
    let ret_kind = if has_sret_arg { "sret" } else { rk_raw };

    let cc = match tf.calling_convention {
        Some(CallingConvention::Ellipsis) => ("win64", Some(true)),
        _ => ("win64", None),
    };
    let is_thiscall = matches!(tf.calling_convention, Some(CallingConvention::Thiscall))
        || tf
            .args
            .first()
            .and_then(|a| a.name.as_ref())
            .map(|n| n.as_utf8_lossy() == "this")
            .unwrap_or(false);

    let mut params = Vec::with_capacity(tf.args.len());
    for (idx, a) in tf.args.iter().enumerate() {
        let is_ret_ptr = a.flags.map(|fl| fl.is_return_ptr).unwrap_or(false);
        let role = if is_ret_ptr {
            "sret"
        } else if idx == 0 && is_thiscall {
            "this"
        } else {
            "arg"
        };
        let (pkind_raw, pexpr) = classify_til(&a.ty);
        let pkind = if role == "this" || role == "sret" {
            "ptr"
        } else if pkind_raw == "void" {
            continue;
        } else {
            pkind_raw
        };
        let slot = params.len() as u32;
        let (pass, stack_offset) = if slot < 4 {
            let ps = if pkind == "udt" {
                "by_hidden_ptr"
            } else if pkind == "float" {
                "reg_xmm"
            } else {
                "reg_gpr"
            };
            (Some(ps.to_string()), None)
        } else {
            (Some("stack".to_string()), Some(32 + (slot - 4) * 8))
        };
        params.push(AbiParamOut {
            role: role.into(),
            kind: pkind.into(),
            ty: pexpr,
            pass,
            stack_offset,
        });
    }

    Some(AbiOut {
        cc: cc.0.into(),
        this: is_thiscall,
        sret: has_sret_arg,
        variadic: cc.1,
        confidence: "inferred".into(),
        ret: AbiRetOut {
            kind: ret_kind.into(),
            ty: ret_expr,
        },
        params,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plot_coord_member_return_uses_hidden_sret() {
        let mut allowed = HashSet::new();
        allowed.insert("GameCore::PlotCoord".to_string());

        let abi = parse_msvc_to_win64_abi(
            "?GetAdjacentPlotLocation@IInstance@Map@GameCore@@QEBA?AUPlotCoord@3@AEBU43@W4DirectionTypes@3@@Z",
            None,
            &allowed,
        )
        .expect("PlotCoord return should resolve as hidden SRET");

        assert_eq!(abi.cc, "win64");
        assert!(abi.this);
        assert!(abi.sret);
        assert_eq!(abi.ret.kind, "sret");
        assert_eq!(abi.ret.ty, "GameCore::PlotCoord");
        assert_eq!(abi.params.len(), 4);
        assert_eq!(abi.params[0].role, "this");
        assert_eq!(abi.params[1].role, "sret");
        assert_eq!(abi.params[1].ty, "ptr<GameCore::PlotCoord>");
        assert_eq!(abi.params[2].role, "arg");
        assert_eq!(abi.params[3].role, "arg");
        assert_eq!(abi.params[3].ty, "i32");
    }

    #[test]
    fn component_id_member_return_uses_hidden_sret() {
        let mut allowed = HashSet::new();
        allowed.insert("GameCore::Player::ComponentID".to_string());

        let abi = parse_msvc_to_win64_abi(
            "?GetID@MapImprovement@Exports@GameCore@@UEBA?AVComponentID@Player@3@XZ",
            None,
            &allowed,
        )
        .expect("Player::ComponentID return should resolve as hidden SRET");

        assert!(abi.this);
        assert!(abi.sret);
        assert_eq!(abi.ret.kind, "sret");
        assert_eq!(abi.ret.ty, "GameCore::Player::ComponentID");
        assert_eq!(abi.params.len(), 2);
        assert_eq!(abi.params[0].role, "this");
        assert_eq!(abi.params[1].role, "sret");
    }

    #[test]
    fn opaque_small_udt_return_is_not_guessed_as_non_sret() {
        let allowed = HashSet::new();
        let abi = parse_msvc_to_win64_abi(
            "?GetOpaque@Foo@Bar@@QEBA?AUSmallStruct@2@XZ",
            None,
            &allowed,
        );
        assert!(abi.is_none());
    }
}
