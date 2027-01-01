use freemarker::{
    cache::StringLoader,
    core::{Element, ElementKind, Expr, ExprKind, NewBuiltinClassResolver},
    value::TNumber,
    Configuration, TModel, Template, TemplateError,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{self, Write},
    rc::Rc,
    sync::Arc,
};

/// Counts are byte counts (UTF-8), except for the number of aliases.
pub const MAX_ALIASES: usize = 32;
pub const MAX_SOURCE: usize = 32 * 1024;
pub const MAX_JSON: usize = 64 * 1024;
pub const MAX_OUTPUT: usize = 256 * 1024;
const MAX_VISITS: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Limit(&'static str),
    InvalidAlias,
    Duplicate(String),
    Missing(String),
    Data(String),
    Syntax {
        name: String,
        line: u32,
        column: u32,
        detail: String,
    },
    Unsupported {
        name: String,
        line: u32,
        column: u32,
    },
    Cycle(String),
    Evaluation(String),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

fn valid(name: &str) -> bool {
    (1..=96).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

// No callable models or host objects enter the environment.
fn model(v: Value) -> TModel {
    match v {
        Value::Null => TModel::nothing(),
        Value::String(s) => TModel::from_scalar(s),
        Value::Bool(b) => TModel::from_boolean(b),
        Value::Array(a) => TModel::from_sequence(a.into_iter().map(model).collect()),
        Value::Object(m) => TModel::from_hash(m.into_iter().map(|(k, v)| (k, model(v))).collect()),
        Value::Number(n) => TModel::from_number(if let Some(i) = n.as_i64() {
            TNumber::from_i64(i)
        } else if let Some(u) = n.as_u64() {
            TNumber::BigInt(u.into())
        } else {
            TNumber::Double(n.as_f64().expect("finite JSON number"))
        }),
    }
}

fn width(v: &Value) -> usize {
    match v {
        Value::Array(a) => a.len().max(a.iter().map(width).max().unwrap_or(0)),
        Value::Object(m) => m.len().max(m.values().map(width).max().unwrap_or(0)),
        _ => 0,
    }
}

fn engine_error(e: TemplateError) -> Error {
    match e {
        TemplateError::Parse {
            template,
            line,
            col,
            message,
        } => Error::Syntax {
            name: template,
            line,
            column: col,
            detail: message,
        },
        TemplateError::NotFound { name } => Error::Missing(name),
        other => Error::Evaluation(other.to_string()),
    }
}

fn ref_expr(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Ident(_) => true,
        ExprKind::Dot { target, .. } => ref_expr(target),
        _ => false,
    }
}

type Catalog = BTreeMap<String, Rc<Template>>;

// Validate every branch and cap a conservative estimate of expanded element visits.
// Memoization stops repeated includes from multiplying the preflight's own work.
struct Profile<'a> {
    all: &'a Catalog,
    active: BTreeSet<String>,
    costs: BTreeMap<String, usize>,
    width: usize,
}
impl Profile<'_> {
    fn cost(&mut self, name: &str) -> Result<usize, Error> {
        if let Some(&n) = self.costs.get(name) {
            return Ok(n);
        }
        let t = self
            .all
            .get(name)
            .ok_or_else(|| Error::Missing(name.into()))?;
        if !self.active.insert(name.into()) {
            return Err(Error::Cycle(name.into()));
        }
        let n = self.nodes(name, &t.root)?;
        self.active.remove(name);
        self.costs.insert(name.into(), n);
        Ok(n)
    }
    fn nodes(&mut self, name: &str, nodes: &[Element]) -> Result<usize, Error> {
        use ElementKind::*;
        let mut sum = 0usize;
        for node in nodes {
            let unsupported = || Error::Unsupported {
                name: name.into(),
                line: node.span.line,
                column: node.span.col,
            };
            let sub = match &node.kind {
                Text { .. } | Comment { .. } => 0,
                Interpolation {
                    expr,
                    legacy_min_frac: None,
                    legacy_max_frac: None,
                } if ref_expr(expr) => 0,
                If { cond, then, else_ } if ref_expr(cond) => self
                    .nodes(name, then)?
                    .max(self.nodes(name, else_.as_deref().unwrap_or_default())?),
                List {
                    seq,
                    var,
                    var2: None,
                    body,
                    else_,
                } if ref_expr(seq) && !var.is_empty() => {
                    let repeated = (1 + self.nodes(name, body)?).saturating_mul(self.width);
                    repeated.max(self.nodes(name, else_.as_deref().unwrap_or_default())?)
                }
                Include { path, attrs } if attrs.is_empty() => {
                    let ExprKind::Str(target) = &path.kind else {
                        return Err(unsupported());
                    };
                    if !valid(target) {
                        return Err(Error::InvalidAlias);
                    }
                    self.cost(target)?
                }
                _ => return Err(unsupported()),
            };
            sum = sum.saturating_add(sub).saturating_add(1);
            if sum > MAX_VISITS {
                return Err(Error::Limit("expanded elements"));
            }
        }
        Ok(sum)
    }
}

#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    overflow: bool,
}
impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > MAX_OUTPUT - self.bytes.len() {
            self.overflow = true;
            return Err(io::Error::other("output byte limit"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Render a trusted neutral template bundle against one caller-supplied JSON object.
/// Each call owns its loader, configuration, cache, checked ASTs, data and output.
/// Names are flat logical aliases, never paths. No work or output is shared across calls.
/// See the README for profile grammar, limits and threat-model exclusions.
pub fn render(entry: &str, sources: &[(&str, &str)], json: &str) -> Result<String, Error> {
    if !valid(entry) {
        return Err(Error::InvalidAlias);
    }
    if sources.len() > MAX_ALIASES {
        return Err(Error::Limit("aliases"));
    }
    if json.len() > MAX_JSON {
        return Err(Error::Limit("JSON bytes"));
    }
    let mut names = BTreeSet::new();
    let mut n = 0usize;
    for &(name, text) in sources {
        if !valid(name) {
            return Err(Error::InvalidAlias);
        }
        n = n.saturating_add(text.len()).saturating_add(name.len());
        if n > MAX_SOURCE {
            return Err(Error::Limit("source bytes"));
        }
        if !names.insert(name) {
            return Err(Error::Duplicate(name.into()));
        }
        // Headers are consumed before the public AST is returned. Reserve their
        // introducers everywhere, even in comments or literal text, rather than
        // allowing a parse-time setting our AST profile cannot inspect.
        if text.contains("<#ftl") || text.contains("[#ftl") {
            return Err(Error::Unsupported {
                name: name.into(),
                line: 0,
                column: 0,
            });
        }
    }
    if !names.contains(entry) {
        return Err(Error::Missing(entry.into()));
    }
    let data: Value = serde_json::from_str(json).map_err(|e| Error::Data(e.to_string()))?;
    if !data.is_object() {
        return Err(Error::Data("root must be a JSON object".into()));
    }
    let loader = Arc::new(StringLoader::default());
    for &(name, text) in sources {
        loader.put(name, text);
    }
    let mut cfg = Configuration::new();
    cfg.template_loader = loader;
    cfg.shared_vars.clear();
    cfg.settings.locale.clear(); // No localized alias alternatives.
    cfg.settings.new_builtin_class_resolver = NewBuiltinClassResolver::AllowsNothing;
    cfg.settings.template_exception_handler = "rethrow".into();
    let mut all = Catalog::new();
    for name in names {
        let t = cfg.get_template(name).map_err(engine_error)?;
        if !t.macros.is_empty() || t.encoding.is_some() || !t.ns_prefixes.is_empty() {
            return Err(Error::Unsupported {
                name: name.into(),
                line: 0,
                column: 0,
            });
        }
        all.insert(name.into(), t);
    }
    let mut profile = Profile {
        all: &all,
        active: BTreeSet::new(),
        costs: BTreeMap::new(),
        width: width(&data),
    };
    for key in all.keys() {
        profile.cost(key)?;
    }
    let mut out = Output::default();
    let result = all[entry].process(model(data), &mut out);
    if out.overflow {
        return Err(Error::Limit("output bytes"));
    }
    result.map_err(engine_error)?;
    String::from_utf8(out.bytes).map_err(|_| Error::Evaluation("non-UTF-8 output".into()))
}
