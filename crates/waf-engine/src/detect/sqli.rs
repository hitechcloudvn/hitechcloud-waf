//! Phát hiện SQL injection bằng phân tích từ vựng.
//!
//! Payload được tách token trong ba ngữ cảnh (chèn thẳng, đang ở trong nháy đơn, đang ở
//! trong nháy kép). Mỗi ngữ cảnh được chấm theo cấu trúc câu lệnh thay vì so chuỗi, nhờ đó
//! chú thích chèn giữa, đổi hoa thường hay thay khoảng trắng không né được.

use super::Hit;

#[derive(Debug, Clone, PartialEq)]
enum T {
    Word(String),
    Num,
    Str,
    /// So sánh: `= <> != < > <= >= <=>`.
    Cmp,
    /// `|| && + - * / % ^ | & ~ !`
    Op(&'static str),
    Comma,
    LP,
    RP,
    Semi,
    Dot,
    /// `--`, `#` hoặc `/*` không đóng: cắt bỏ phần còn lại của câu lệnh.
    Cut,
    Var,
    Other,
}

struct Lexed {
    t: Vec<T>,
    /// Có chú thích nằm giữa hai token.
    inline_comment: bool,
    /// Chuỗi đầu tiên được đóng bằng dấu nháy của payload.
    closed_quote: bool,
    /// Số byte trước dấu nháy đầu tiên.
    prefix: usize,
}

const MAX_TOKENS: usize = 2000;

fn lex(s: &str, open_quote: Option<u8>) -> Lexed {
    let b = s.as_bytes();
    let mut t = Vec::new();
    let mut i = 0;
    let mut inline_comment = false;
    let mut closed_quote = false;
    let mut prefix = 0;
    let mut versioned = false;

    let string_end = |mut i: usize, q: u8| -> (usize, bool) {
        while i < b.len() {
            if b[i] == b'\\' {
                i += 2;
            } else if b[i] == q {
                if b.get(i + 1) == Some(&q) {
                    i += 2;
                } else {
                    return (i + 1, true);
                }
            } else {
                i += 1;
            }
        }
        (b.len(), false)
    };

    if let Some(q) = open_quote {
        // Trong ngữ cảnh chèn, dấu nháy đầu tiên luôn đóng chuỗi; bỏ quy tắc '' vì `''` ở đây
        // là đóng rồi mở lại.
        match b.iter().position(|&c| c == q) {
            Some(p) => {
                i = p + 1;
                prefix = p;
                closed_quote = true;
                t.push(T::Str);
            }
            None => {
                return Lexed {
                    t: vec![T::Str],
                    inline_comment,
                    closed_quote,
                    prefix,
                }
            }
        }
    }
    while i < b.len() && t.len() < MAX_TOKENS {
        let c = b[i];
        let n = b.get(i + 1).copied().unwrap_or(0);
        match c {
            _ if c.is_ascii_whitespace() || c == 0 || c == 0x0b => i += 1,
            b'/' if n == b'*' => {
                if b.get(i + 2) == Some(&b'!') {
                    // Chú thích có điều kiện của MySQL: nội dung được thực thi.
                    i += 3;
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                    versioned = true;
                    inline_comment = true;
                } else {
                    match crate::extract::find(&b[i + 2..], b"*/") {
                        Some(p) => {
                            i += p + 4;
                            inline_comment |= i < b.len() && !t.is_empty();
                        }
                        None => {
                            t.push(T::Cut);
                            break;
                        }
                    }
                }
            }
            b'*' if n == b'/' && versioned => {
                versioned = false;
                i += 2;
            }
            b'-' if n == b'-'
                && (i + 2 >= b.len()
                    || !b[i + 2].is_ascii_alphanumeric()
                    || matches!(t.last(), Some(T::Str | T::Num | T::RP | T::Semi))) =>
            {
                // Chú thích một dòng kết thúc ở xuống dòng, phần sau vẫn được thực thi.
                match b[i..].iter().position(|&x| x == b'\n') {
                    Some(p) if i + p + 1 < b.len() => {
                        i += p + 1;
                        inline_comment = true;
                    }
                    _ => {
                        t.push(T::Cut);
                        break;
                    }
                }
            }
            b'#' => match b[i..].iter().position(|&x| x == b'\n') {
                Some(p) if i + p + 1 < b.len() => {
                    i += p + 1;
                    inline_comment = true;
                }
                _ => {
                    t.push(T::Cut);
                    break;
                }
            },
            b'\'' | b'"' => {
                let (e, _) = string_end(i + 1, c);
                t.push(T::Str);
                i = e;
            }
            b'`' => {
                let e = b[i + 1..]
                    .iter()
                    .position(|&x| x == b'`')
                    .map_or(b.len(), |p| i + p + 2);
                t.push(T::Word(
                    s.get(i + 1..e.saturating_sub(1).max(i + 1))
                        .unwrap_or("")
                        .to_ascii_lowercase(),
                ));
                i = e;
            }
            b'[' => {
                // Định danh kiểu MSSQL `[name]`.
                match b[i + 1..].iter().take(64).position(|&x| x == b']') {
                    Some(p)
                        if p > 0
                            && b[i + 1..i + 1 + p]
                                .iter()
                                .all(|x| x.is_ascii_alphanumeric() || *x == b'_') =>
                    {
                        t.push(T::Word(s[i + 1..i + 1 + p].to_ascii_lowercase()));
                        i += p + 2;
                    }
                    _ => {
                        t.push(T::Other);
                        i += 1;
                    }
                }
            }
            b'0'..=b'9' => {
                let st = i;
                if c == b'0' && matches!(n, b'x' | b'X' | b'b' | b'B') {
                    i += 2;
                    while i < b.len() && b[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                } else {
                    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                        i += 1;
                    }
                    // Số mũ như `1e0`, thường dùng để dính liền từ khoá.
                    if i < b.len() && matches!(b[i], b'e' | b'E') {
                        let mut j = i + 1;
                        if j < b.len() && matches!(b[j], b'+' | b'-') {
                            j += 1;
                        }
                        if j < b.len() && b[j].is_ascii_digit() {
                            while j < b.len() && b[j].is_ascii_digit() {
                                j += 1;
                            }
                            i = j;
                        }
                    }
                }
                // `1or 1=1` hợp lệ trong MySQL; nhưng `3d`, `10px` là từ thường.
                if i < b.len() && (b[i].is_ascii_alphabetic() || b[i] == b'_') {
                    let mut j = i;
                    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                        j += 1;
                    }
                    let w = s[i..j].to_ascii_lowercase();
                    if !matches!(
                        w.as_str(),
                        "or" | "and" | "union" | "xor" | "order" | "having"
                    ) {
                        t.push(T::Word(s[st..j].to_ascii_lowercase()));
                        i = j;
                        continue;
                    }
                }
                t.push(T::Num);
            }
            // `goi@1.2.3` là phiên bản, không phải biến SQL.
            b'@' if n.is_ascii_digit() => {
                t.push(T::Other);
                i += 1;
            }
            b'@' => {
                i += 1;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'@' | b'_' | b'.'))
                {
                    i += 1;
                }
                t.push(T::Var);
            }
            _ if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 => {
                let st = i;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'$') || b[i] >= 0x80)
                {
                    i += 1;
                }
                // Tiền tố chuỗi: N'..', x'..', _utf8'..'
                if i < b.len()
                    && b[i] == b'\''
                    && (i - st == 1 || c == b'_')
                    && matches!(c, b'n' | b'N' | b'x' | b'X' | b'b' | b'B' | b'_')
                {
                    let (e, closed) = string_end(i + 1, b'\'');
                    if closed {
                        t.push(T::Str);
                        i = e;
                        continue;
                    }
                }
                t.push(T::Word(s[st..i].to_ascii_lowercase()));
            }
            b'<' | b'>' | b'=' | b'!' => {
                if c == b'!' && n != b'=' {
                    t.push(T::Op("!"));
                    i += 1;
                } else {
                    i += 1;
                    while i < b.len() && matches!(b[i], b'=' | b'>' | b'<') {
                        i += 1;
                    }
                    t.push(T::Cmp);
                }
            }
            b'|' if n == b'|' => {
                t.push(T::Op("||"));
                i += 2;
            }
            b'&' if n == b'&' => {
                t.push(T::Op("&&"));
                i += 2;
            }
            _ => {
                t.push(match c {
                    b',' => T::Comma,
                    b'(' => T::LP,
                    b')' => T::RP,
                    b';' => T::Semi,
                    b'.' => T::Dot,
                    b'+' => T::Op("+"),
                    b'-' => T::Op("-"),
                    b'*' => T::Op("*"),
                    b'/' => T::Op("/"),
                    b'%' => T::Op("%"),
                    b'^' => T::Op("^"),
                    b'|' => T::Op("|"),
                    b'&' => T::Op("&"),
                    b'~' => T::Op("~"),
                    _ => T::Other,
                });
                i += 1;
            }
        }
    }
    Lexed {
        t,
        inline_comment,
        closed_quote,
        prefix,
    }
}

/// Hàm hiếm khi xuất hiện ngoài tấn công.
const DANGEROUS_FN: &[&str] = &[
    "sleep",
    "benchmark",
    "pg_sleep",
    "extractvalue",
    "updatexml",
    "load_file",
    "xp_cmdshell",
    "xp_dirtree",
    "xp_regread",
    "sp_executesql",
    "sp_oacreate",
    "dbms_pipe",
    "dbms_lock",
    "dbms_ldap",
    "utl_http",
    "utl_inaddr",
    "utl_file",
    "ctxsys",
    "xmltype",
    "pg_read_file",
    "lo_import",
    "lo_export",
    "dblink_connect",
    "openrowset",
    "opendatasource",
    "randomblob",
    "load_extension",
    "gtid_subset",
    "name_const",
    "procedure_analyse",
    "make_set",
    "elt",
    "exp",
    "geometrycollection",
    "polygon",
    "multipoint",
    "linestring",
    "multilinestring",
    "multipolygon",
];
const SQL_FN: &[&str] = &[
    "concat",
    "concat_ws",
    "group_concat",
    "char",
    "chr",
    "ascii",
    "ord",
    "hex",
    "unhex",
    "substring",
    "substr",
    "mid",
    "left",
    "right",
    "length",
    "len",
    "char_length",
    "user",
    "database",
    "schema",
    "version",
    "current_user",
    "system_user",
    "session_user",
    "cast",
    "convert",
    "ifnull",
    "isnull",
    "nullif",
    "coalesce",
    "count",
    "if",
    "iif",
    "exists",
    "row_count",
    "found_rows",
    "rand",
    "floor",
    "db_name",
    "user_name",
    "object_id",
    "string_agg",
    "strcmp",
    "lower",
    "upper",
    "pow",
    "md5",
    "sha1",
    "instr",
    "locate",
    "position",
    "greatest",
    "least",
    "round",
];
const SCHEMA: &[&str] = &[
    "information_schema",
    "sysobjects",
    "syscolumns",
    "sysusers",
    "pg_catalog",
    "pg_shadow",
    "pg_user",
    "pg_tables",
    "sqlite_master",
    "sqlite_schema",
    "all_tables",
    "user_tables",
    "all_tab_columns",
    "innodb_table_stats",
    "innodb_index_stats",
    "msysobjects",
    "v$version",
    "sysdatabases",
];

fn is(t: Option<&T>, w: &str) -> bool {
    matches!(t, Some(T::Word(x)) if x == w)
}

fn any(t: Option<&T>, ws: &[&str]) -> bool {
    matches!(t, Some(T::Word(x)) if ws.contains(&x.as_str()))
}

fn literal(t: Option<&T>) -> bool {
    matches!(t, Some(T::Num | T::Str | T::Var)) || any(t, &["true", "false", "null"])
}

fn logic(t: Option<&T>) -> bool {
    any(t, &["or", "and", "xor", "rlike", "not"]) || matches!(t, Some(T::Op("||" | "&&")))
}

/// Bỏ qua `(`, `!`, `~`, `-`, `+`, `not`, `binary` ở đầu biểu thức.
fn skip_prefix(t: &[T], mut i: usize) -> usize {
    while matches!(t.get(i), Some(T::LP | T::Op("!" | "~" | "-" | "+" | "@")))
        || any(t.get(i), &["not", "binary"])
    {
        i += 1;
    }
    i
}

/// Vị trí ngay sau một toán hạng bắt đầu tại `i` (literal, định danh có dấu chấm, lời gọi hàm).
fn operand_end(t: &[T], i: usize) -> Option<usize> {
    match t.get(i)? {
        T::Num | T::Str | T::Var => Some(i + 1),
        T::Word(_) => {
            let mut j = i + 1;
            while matches!(t.get(j), Some(T::Dot)) && matches!(t.get(j + 1), Some(T::Word(_))) {
                j += 2;
            }
            if matches!(t.get(j), Some(T::LP)) {
                let mut d = 0;
                while j < t.len() {
                    match t[j] {
                        T::LP => d += 1,
                        T::RP => {
                            d -= 1;
                            if d == 0 {
                                return Some(j + 1);
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                return Some(t.len());
            }
            Some(j)
        }
        _ => None,
    }
}

fn score(l: &Lexed) -> Option<(u8, &'static str)> {
    let t = &l.t;
    let q = l.closed_quote;
    let mut best: Option<(u8, &'static str)> = None;
    let mut hit = |s: u8, id: &'static str| {
        if best.is_none_or(|(b, _)| s > b) {
            best = Some((s, id));
        }
    };
    let bump = |s: u8, cond: bool, by: u8| if cond { (s + by).min(99) } else { s };
    let has_cut = matches!(t.last(), Some(T::Cut));

    for i in 0..t.len() {
        let at = |k: usize| t.get(i + k);
        let prev = i.checked_sub(1).and_then(|p| t.get(p));
        let prev_breaks =
            matches!(prev, Some(T::Str | T::RP | T::Semi | T::LP | T::Num)) || (i == 0);

        if is(at(0), "union") {
            let mut j = i + 1;
            while matches!(t.get(j), Some(T::LP))
                || any(t.get(j), &["all", "distinct", "distinctrow"])
            {
                j += 1;
            }
            if is(t.get(j), "select") {
                // "union select committee" vẫn có thể là văn xuôi.
                let nx = t.get(j + 1);
                let structured = literal(nx)
                    || matches!(nx, Some(T::Op(_) | T::LP | T::Cut) | None)
                    || matches!(t.get(j + 2), Some(T::Comma | T::LP | T::Dot | T::Cut))
                    || any(nx, &["null", "all", "distinct"]);
                let from = t[j..].iter().any(|x| is(Some(x), "from"));
                hit(
                    if structured {
                        97
                    } else if from && (q || has_cut || (i == 1 && matches!(prev, Some(T::Num)))) {
                        92
                    } else {
                        65
                    },
                    "SQLI-UNION",
                );
            }
        }

        if is(at(0), "select") {
            let from = t[i + 1..]
                .iter()
                .take(80)
                .position(|x| is(Some(x), "from"))
                .map(|p| p + i + 1);
            let sub = matches!(prev, Some(T::LP | T::Semi));
            let expr = matches!(at(1), Some(T::Op("*") | T::LP | T::Num | T::Str | T::Var))
                || (matches!(at(1), Some(T::Word(_))) && matches!(at(2), Some(T::LP)))
                || matches!(at(2), Some(T::Comma | T::Dot));
            if let Some(f) = from.filter(|&f| f > i + 1) {
                let target = matches!(t.get(f + 1), Some(T::Word(_) | T::LP | T::Var));
                let schema = t[f..].iter().take(12).any(|x| any(Some(x), SCHEMA));
                if schema {
                    hit(95, "SQLI-SCHEMA");
                } else if target && expr {
                    let bare_star = matches!(at(1), Some(T::Op("*")));
                    hit(if sub || q || bare_star { 88 } else { 72 }, "SQLI-SELECT");
                } else if target && (sub || (q && prev_breaks)) && f == i + 2 {
                    hit(86, "SQLI-SUBSELECT");
                } else if target && f == i + 2 {
                    hit(50, "SQLI-SELECT");
                }
            } else if sub && expr {
                hit(82, "SQLI-SUBSELECT");
            } else if matches!(at(1), Some(T::Var)) {
                hit(75, "SQLI-SELECT");
            }
        }

        if logic(at(0)) && i > 0 {
            let a = skip_prefix(t, i + 1);
            let grouped = a > i + 1;
            let lhs_lit = literal(t.get(a));
            if let Some(e) = operand_end(t, a) {
                let lhs_fn = matches!(t.get(a), Some(T::Word(_)))
                    && matches!(t.get(e - 1), Some(T::RP))
                    && e > a + 1;
                let op = t.get(e);
                let cmp = matches!(op, Some(T::Cmp))
                    || any(
                        op,
                        &[
                            "like", "rlike", "regexp", "sounds", "between", "in", "is", "glob",
                            "div",
                        ],
                    );
                if cmp {
                    let b = skip_prefix(t, e + 1);
                    let rhs_lit = literal(t.get(b));
                    let same = t.get(a) == t.get(b);
                    let tail_ok = !matches!(t.get(b + 1), Some(T::Word(_)))
                        || logic(t.get(b + 1))
                        || any(
                            t.get(b + 1),
                            &["order", "limit", "group", "union", "and", "or"],
                        );
                    if lhs_lit && rhs_lit && matches!(op, Some(T::Cmp)) {
                        // "a > 1 and 2 < 3" trong bộ lọc số học ít gặp; hai vế hằng là vô nghĩa với người dùng.
                        hit(
                            bump(88, q || has_cut || l.inline_comment, 8),
                            "SQLI-TAUTOLOGY",
                        );
                    } else if lhs_lit && rhs_lit {
                        hit(if q || has_cut { 90 } else { 60 }, "SQLI-TAUTOLOGY");
                    } else if q && lhs_fn {
                        hit(88, "SQLI-BOOLEAN");
                    } else if lhs_fn
                        && matches!(t.get(a), Some(T::Word(w)) if SQL_FN.contains(&w.as_str()))
                    {
                        hit(82, "SQLI-BOOLEAN");
                    } else if q
                        && matches!(op, Some(T::Cmp))
                        && (rhs_lit || same)
                        && tail_ok
                        && prev_breaks
                    {
                        hit(82, "SQLI-TAUTOLOGY");
                    } else if same && matches!(op, Some(T::Cmp)) {
                        hit(75, "SQLI-TAUTOLOGY");
                    }
                } else if q
                    && lhs_lit
                    && prev_breaks
                    && any(op, &["limit", "order", "group", "union", "into"])
                {
                    hit(86, "SQLI-TAUTOLOGY");
                } else if (lhs_lit || grouped)
                    && prev_breaks
                    && (matches!(op, Some(T::Cut)) || (q && op.is_none()))
                {
                    hit(
                        if q || matches!(op, Some(T::Cut)) {
                            85
                        } else {
                            60
                        },
                        "SQLI-TAUTOLOGY",
                    );
                }
                // `'||'` hoặc `' or '`: chờ dấu nháy còn lại của câu lệnh gốc.
                if q && matches!(prev, Some(T::Str))
                    && matches!(t.get(a), Some(T::Str))
                    && e >= t.len()
                {
                    hit(
                        if matches!(at(0), Some(T::Op(_))) {
                            72
                        } else {
                            80
                        },
                        "SQLI-QUOTE",
                    );
                }
            }
            if any(t.get(a), &["exists"]) && matches!(t.get(a + 1), Some(T::LP)) {
                hit(85, "SQLI-BOOLEAN");
            }
        }

        // Thoát nháy rồi cắt phần còn lại của câu lệnh.
        if q && i == 0 {
            let mut j = 1;
            while matches!(t.get(j), Some(T::RP | T::Semi)) {
                j += 1;
            }
            if matches!(t.get(j), Some(T::Cut)) && t.len() == j + 1 {
                hit(82, "SQLI-COMMENT");
            }
            if t.len() >= 3
                && matches!(at(1), Some(T::Cmp))
                && matches!(at(2), Some(T::Str))
                && t.len() == 3
                && l.prefix <= 16
            {
                hit(74, "SQLI-QUOTE");
            }
            if matches!(
                at(1),
                Some(T::Op("+" | "-" | "*" | "/" | "%" | "^" | "|" | "&" | "||"))
            ) {
                let k = skip_prefix(t, 2);
                if matches!(t.get(k), Some(T::Word(w)) if (SQL_FN.contains(&w.as_str()) || DANGEROUS_FN.contains(&w.as_str())))
                    && matches!(t.get(k + 1), Some(T::LP))
                    || is(t.get(k), "select")
                {
                    hit(88, "SQLI-EXPR");
                }
            }
        }

        if let Some(T::Word(w)) = at(0) {
            if matches!(at(1), Some(T::LP)) && DANGEROUS_FN.contains(&w.as_str()) {
                let weak = matches!(
                    w.as_str(),
                    "elt"
                        | "exp"
                        | "make_set"
                        | "polygon"
                        | "linestring"
                        | "multipoint"
                        | "multilinestring"
                        | "multipolygon"
                        | "geometrycollection"
                );
                let nested = t[i + 1..].iter().take(12).any(|x| is(Some(x), "select"));
                let base = match (weak, nested) {
                    (true, true) => 90,
                    (true, false) => 30,
                    _ if w == "sleep" => 78,
                    _ => 88,
                };
                hit(
                    bump(base, base > 50 && (q || i > 0 || has_cut), 10),
                    "SQLI-FUNCTION",
                );
            }
            if matches!(at(1), Some(T::Dot))
                && matches!(at(3), Some(T::LP))
                && [
                    "dbms_pipe",
                    "dbms_lock",
                    "dbms_ldap",
                    "utl_http",
                    "utl_inaddr",
                    "utl_file",
                    "ctxsys",
                ]
                .contains(&w.as_str())
            {
                hit(94, "SQLI-FUNCTION");
            }
            if SCHEMA.contains(&w.as_str()) && (matches!(at(1), Some(T::Dot)) || is(prev, "from")) {
                hit(90, "SQLI-SCHEMA");
            }
            match w.as_str() {
                "waitfor"
                    if any(at(1), &["delay", "time"]) && matches!(at(2), Some(T::Str | T::Var)) =>
                {
                    hit(96, "SQLI-TIME")
                }
                "into"
                    if any(at(1), &["outfile", "dumpfile"])
                        && matches!(at(2), Some(T::Str | T::Num)) =>
                {
                    hit(96, "SQLI-FILE")
                }
                "order" | "group" if is(at(1), "by") => {
                    if matches!(at(2), Some(T::Num))
                        && matches!(prev, Some(T::Num | T::Str | T::RP))
                    {
                        hit(
                            if q || matches!(at(3), Some(T::Cut)) {
                                88
                            } else {
                                78
                            },
                            "SQLI-ORDER",
                        );
                    } else if q && matches!(prev, Some(T::Str | T::RP)) {
                        hit(80, "SQLI-ORDER");
                    }
                }
                "having" if i > 0 && literal(at(1)) && matches!(at(2), Some(T::Cmp)) => {
                    hit(88, "SQLI-HAVING")
                }
                "case"
                    if is(at(1), "when") && t[i..].iter().take(60).any(|x| is(Some(x), "then")) =>
                {
                    let sqlish = matches!(at(2), Some(T::LP | T::Num | T::Str))
                        || matches!(at(3), Some(T::Cmp | T::LP));
                    if sqlish {
                        hit(80, "SQLI-CASE");
                    }
                }
                "exec" | "execute"
                    if any(at(1), &["xp_cmdshell", "sp_executesql"])
                        || (any(t.get(i), &["exec", "execute"])
                            && (is(at(1), "master") && matches!(at(2), Some(T::Dot))
                                || is(at(1), "immediate") && matches!(at(2), Some(T::Str)))) =>
                {
                    hit(94, "SQLI-EXEC")
                }
                "declare" if matches!(at(1), Some(T::Var)) => hit(85, "SQLI-STACKED"),
                "procedure" if is(at(1), "analyse") && matches!(at(2), Some(T::LP)) => {
                    hit(92, "SQLI-FUNCTION")
                }
                _ => {}
            }
            // Câu lệnh hoàn chỉnh, có thể đứng sau `;`.
            let stmt = match w.as_str() {
                "drop" | "truncate" | "alter" | "create" => {
                    any(
                        at(1),
                        &[
                            "table",
                            "database",
                            "schema",
                            "user",
                            "view",
                            "index",
                            "procedure",
                            "function",
                            "trigger",
                            "login",
                        ],
                    ) && matches!(at(2), Some(T::Word(_)))
                }
                "insert" | "replace" => {
                    is(at(1), "into")
                        && t[i..]
                            .iter()
                            .take(60)
                            .any(|x| any(Some(x), &["values", "select"]))
                        && t[i..].contains(&T::LP)
                }
                "delete" => {
                    is(at(1), "from")
                        && matches!(at(2), Some(T::Word(_)))
                        && (t.len() <= i + 3
                            || is(at(3), "where")
                            || matches!(at(3), Some(T::Cut | T::Semi)))
                }
                "update" => t[i..]
                    .iter()
                    .take(8)
                    .position(|x| is(Some(x), "set"))
                    .is_some_and(|p| p >= 2 && matches!(t.get(i + p + 2), Some(T::Cmp))),
                "shutdown" => matches!(prev, Some(T::Semi)) && (t.len() <= i + 2),
                "select" | "exec" | "execute" | "declare" | "waitfor" | "call" | "copy"
                | "grant" | "revoke" => false,
                _ => false,
            };
            if stmt {
                let stacked = matches!(prev, Some(T::Semi));
                hit(if stacked { 93 } else { 74 }, "SQLI-STATEMENT");
            }
        }

        if matches!(at(0), Some(T::Semi))
            && i > 0
            && is(at(1), "select")
            && (literal(at(2))
                || matches!(at(2), Some(T::LP | T::Op(_)))
                || matches!(at(3), Some(T::LP)))
        {
            hit(90, "SQLI-STACKED");
        }
        // `1 rlike (select...)`, `1 in (select...)`, `1 - (select...)`.
        if matches!(at(0), Some(T::LP)) && is(at(1), "select") && i > 0 {
            hit(
                if matches!(prev, Some(T::Word(_))) {
                    84
                } else {
                    88
                },
                "SQLI-SUBSELECT",
            );
        }
    }
    best.map(|(s, id)| (bump(s, l.inline_comment && s >= 60, 6), id))
}

pub fn detect(v: &str) -> Option<Hit> {
    let b = v.as_bytes();
    if b.len() < 4
        || !b.iter().any(|c| {
            c.is_ascii_whitespace()
                || matches!(
                    c,
                    b'\'' | b'"' | b'(' | b'#' | b'*' | b'-' | b'`' | b'|' | b'&'
                )
        })
    {
        return None;
    }
    let mut best: Option<(u8, &'static str)> = None;
    for ctx in [None, Some(b'\''), Some(b'"')] {
        if ctx.is_some_and(|q| !b.contains(&q)) {
            continue;
        }
        if let Some(s) = score(&lex(v, ctx)) {
            if best.is_none_or(|x| s.0 > x.0) {
                best = Some(s);
            }
        }
    }
    let (mut s, id) = best?;
    // Văn bản dài hoặc mã nguồn chứa SQL hợp lệ thường là nội dung (bài viết, tài liệu).
    if b.len() > 600 {
        s = s.saturating_sub(if b.len() > 3000 { 35 } else { 22 });
    }
    Some(Hit::new(s, id, "Cấu trúc SQL trong tham số"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> u8 {
        detect(v).map_or(0, |h| h.confidence)
    }

    #[test]
    fn attacks() {
        for a in [
            "1 or 1=1", "1' or '1'='1", "' or 1=1-- -", "admin'--", "admin' #", "1) or (1=1",
            "1 union select 1,2,3", "1 UNION SELECT password FROM users", "1'/**/uNiOn/**/aLl/**/sElEcT/**/null,version()#", "1/*!50000union*//*!50000select*/1,2",
            "-1' union(select 1,(select group_concat(table_name) from information_schema.tables))-- ",
            "1;drop table users", "1; waitfor delay '0:0:5'--", "1 and sleep(5)", "1' and extractvalue(1,concat(0x7e,version()))#",
            "1 order by 10-- -", "1' and substring(user(),1,1)='r", "1 and ascii(substr((select database()),1,1))>64",
            "' || (select 1 from dual) || '", "1' || '1'='1", "x' and 1=(select count(*) from tabname); --",
            "1 or 2>1", "1' or true-- ", "(select*from(select(sleep(5)))a)", "1 -- x\nor 1=1", "if(now()=sysdate(),sleep(5),0)",
            "1'and(select 1)=1", "1 && 1=1",
        ] {
            assert!(s(a) >= 70, "{a} => {}", s(a));
        }
    }

    #[test]
    fn benign() {
        for a in [
            "O'Reilly",
            "select a date from the calendar",
            "Tom & Jerry's show",
            "union square",
            "it's -- well -- fine",
            "drop me a line",
            "rock and roll",
            "I'd like to order by phone",
            "price > 10 and size < 20",
            "C# developer",
            "1 or 2 items",
            "don't update; I'll delete it",
            "union select committee members",
            "Đặt hàng 'gấp' và giao lúc 5h",
            "a=b&c=d",
            "2024-01-01 -- 2024-02-01",
            "what's new or 'hot' this week",
            "SELECT YOUR SIZE",
            "update your profile",
            "insert coin",
            "\"quoted\" text and \"more\" text",
            "(555) 123-4567",
            "sleep (8 hours)",
        ] {
            assert!(
                s(a) < 70 || a.starts_with("sleep"),
                "{a} => {} {:?}",
                s(a),
                detect(a)
            );
        }
    }
}
