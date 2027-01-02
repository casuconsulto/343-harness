//! Representation layer (slice 3): view registry, bundle
//! validation, compact generation format, diffs, snapshot +
//! event fold, presence derivation, and view sessions.
//!
//! A view is a client: it consumes the snapshot (§5.1) plus the
//! sequenced event stream and issues commands through the same
//! api as every other surface. The kernel stores view bundles
//! content-addressed (artifact kind `view_bundle`) and never
//! executes view code. Registry changes are kernel events
//! (`view.registered` / `view.pinned` / `view.retired` /
//! `view.patch_proposed` / `view.patched` /
//! `view.patch_rolled_back`) committed in the same transaction
//! as the registry row change, so the view set itself replays.
//!
//! Tree shape is the slice 2 tree model under the contract v1
//! fields (§5.1): `tree_id` is the root task id, tasks carry
//! `parent_task_id` / `depth` (plus additive `role` /
//! `spawn_seq`), and `trees` holds one `{tree_id,
//! root_task_id}` entry per root — nesting lives on the tasks,
//! not in the tree entry. Pre-slice-2 events without tree
//! fields fold to the degraded solo-root shape (§4.6).

use crate::model::{new_id, now_ms, run_is_terminal, EventRow};
use crate::sha256::sha256_hex;
use crate::store::{set_owner_only, KernelStore, StoreError, StoreResult};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const VIEW_CONTRACT_VERSION: i64 = 1;
/// Default bundle size cap (spec §6.2 step 3: ≤ 2mb).
pub const DEFAULT_MAX_BUNDLE_BYTES: usize = 2 * 1024 * 1024;
/// Capability vocabulary (spec §5.4). `read` is every view;
/// widening past the previously pinned manifest is never
/// silent — pin/apply refuse without explicit confirmation.
pub const VIEW_CAPABILITIES: &[&str] = &["read", "command", "approve", "registry"];
/// Patchable layers (spec §6.1).
pub const VIEW_LAYERS: &[&str] = &["binding", "structure", "skin"];
/// Snapshot sections a binding may name (spec §5.1).
pub const SNAPSHOT_SECTIONS: &[&str] = &[
    "trees",
    "tasks",
    "runs",
    "approvals",
    "grants",
    "processes",
    "views",
];

fn default_contract_version() -> i64 {
    VIEW_CONTRACT_VERSION
}
fn default_entry() -> String {
    "index.html".to_string()
}
fn default_layer() -> String {
    "structure".to_string()
}
fn empty_object() -> Value {
    json!({})
}

/// View manifest: identity + provenance + contract requirement
/// + declared capabilities + declarative binding (spec §4.3,
/// §6.1 layer 1). `author` is `builtin`, `operator`, or
/// `agent:<task_id>` — no anonymous views.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ViewManifest {
    pub view_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub author: String,
    #[serde(default = "default_contract_version")]
    pub contract_version: i64,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default = "empty_object")]
    pub binding: Value,
    #[serde(default = "default_entry")]
    pub entry: String,
}

/// One component in the flat, id-addressed component list (the
/// patch/diff unit, spec §6.9). `children` references other
/// component ids; exactly one root (`id == "root"`, or the sole
/// unreferenced component) anchors the tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ViewComponent {
    pub id: String,
    #[serde(rename = "type")]
    pub component_type: String,
    #[serde(default = "default_layer")]
    pub layer: String,
    #[serde(default = "empty_object")]
    pub props: Value,
    #[serde(default = "empty_object")]
    pub binding: Value,
    #[serde(default)]
    pub children: Vec<String>,
}

/// One static file in a bundle. Text only in contract v1; the
/// bundle is served under CSP in a sandboxed frame (lane B),
/// so no external references may appear in file content.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ViewBundleFile {
    pub path: String,
    pub content: String,
}

/// A complete view bundle: manifest + component list + skin
/// tokens (layer 3, pure presentation) + static files. Stored
/// content-addressed; `bundle_hash` is the sha256 of the
/// canonical JSON serialization of this struct.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ViewBundle {
    pub manifest: ViewManifest,
    #[serde(default)]
    pub components: Vec<ViewComponent>,
    #[serde(default = "empty_object")]
    pub skin: Value,
    #[serde(default)]
    pub files: Vec<ViewBundleFile>,
}

impl ViewBundle {
    /// Canonical bytes: struct field order is stable, maps in
    /// `Value` props/skin/binding serialize sorted (serde_json
    /// default BTreeMap), so identical bundles hash identically.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
    pub fn bundle_hash(&self) -> String {
        sha256_hex(&self.canonical_bytes())
    }
}

/// Registry row: the view's current identity, pin, and latest
/// version. Manifest fields mirror the latest version's
/// manifest; the pinned version's manifest is authoritative
/// for serving/capabilities (see `get_view_version`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ViewRecord {
    pub view_id: String,
    pub name: String,
    pub description: String,
    pub author: String,
    pub contract_version: i64,
    pub capabilities: Vec<String>,
    pub binding: Value,
    pub entry: String,
    pub pinned_version: Option<i64>,
    pub latest_version: i64,
    pub retired: bool,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// One immutable registered version of a view.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ViewVersionRecord {
    pub view_id: String,
    pub version: i64,
    pub manifest: ViewManifest,
    pub components: Vec<ViewComponent>,
    pub skin: Value,
    pub bundle_hash: String,
    pub artifact_id: Option<String>,
    pub byte_len: i64,
    pub author: String,
    pub created_at_ms: i64,
    pub event_seq: i64,
}

/// A proposed/applied patch (spec §6.4). `status` is
/// `proposed` or `applied`; rollback is a pin move, not a
/// patch status rewrite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ViewPatchRecord {
    pub patch_id: String,
    pub view_id: String,
    pub base_version: i64,
    pub description: String,
    pub author: String,
    pub task_id: Option<String>,
    pub status: String,
    pub applied_version: Option<i64>,
    pub diff: Value,
    pub bundle_hash: String,
    pub artifact_id: Option<String>,
    pub created_at_ms: i64,
    pub applied_at_ms: Option<i64>,
    pub event_seq: i64,
}

/// A minted view session (spec §5.3). Only the token hash is
/// stored; the record never carries the token itself.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ViewSessionRecord {
    pub session_id: String,
    pub view_id: String,
    pub version: i64,
    pub capabilities: Vec<String>,
    pub operator: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

/// One vocabulary component schema: the catalog is the trust
/// boundary (spec §6.3/§6.9). `props` entries are
/// `(name, type, required, description)`; generation prompts
/// are built from these, never hand-maintained prose.
#[derive(Debug, Clone, Copy)]
pub struct ComponentSchema {
    pub component_type: &'static str,
    pub layer: &'static str,
    pub description: &'static str,
    pub binding_sections: &'static [&'static str],
    pub props: &'static [(&'static str, &'static str, bool, &'static str)],
}

const LABEL_PROP: (&str, &str, bool, &str) = ("label", "string", false, "visible text label");

/// The component vocabulary: spec §6.3 list plus the
/// input/output layer components of §6.8 (chat thread is
/// already in §6.3; text/voice/attachment/command inputs and
/// message-stream/surface outputs complete the base chat's
/// composition). `code` is the sandboxed escape hatch and
/// must re-earn label/focusable/sandboxed declarations.
pub const VOCABULARY: &[ComponentSchema] = &[
    ComponentSchema { component_type: "task-tree", layer: "structure", description: "tree of tasks with parent/child grouping by root_task_id", binding_sections: &["trees", "tasks"], props: &[LABEL_PROP, ("tree_id", "string", false, "restrict to one tree")] },
    ComponentSchema { component_type: "run-list", layer: "structure", description: "list of runs with status, activity, provider/model", binding_sections: &["runs"], props: &[LABEL_PROP, ("status", "string", false, "status filter"), ("provider", "string", false, "provider alias filter")] },
    ComponentSchema { component_type: "run-card", layer: "structure", description: "one run: status, activity, branch, budget fraction, presence", binding_sections: &["runs"], props: &[LABEL_PROP, ("run_id", "string", false, "bound run; omit inside a run-list")] },
    ComponentSchema { component_type: "event-log", layer: "structure", description: "sequenced event lines (seq, time, task, kind, summary)", binding_sections: &["tasks", "runs"], props: &[LABEL_PROP, ("kinds", "string[]", false, "event kind filter"), ("limit", "number", false, "max lines")] },
    ComponentSchema { component_type: "approval-card", layer: "structure", description: "one pending approval, decidable, bound to exact approval_id; deny always present, nothing pre-selected", binding_sections: &["approvals"], props: &[LABEL_PROP, ("approval_id", "string", false, "bound approval; omit inside a queue")] },
    ComponentSchema { component_type: "approval-queue", layer: "structure", description: "all pending approvals as cards", binding_sections: &["approvals"], props: &[LABEL_PROP] },
    ComponentSchema { component_type: "diff-viewer", layer: "structure", description: "patch/diff artifact with per-file expand; withheld files named", binding_sections: &["tasks", "runs"], props: &[LABEL_PROP, ("artifact_id", "string", false, "bound artifact")] },
    ComponentSchema { component_type: "artifact-viewer", layer: "structure", description: "artifact content by media type, truncation labeled", binding_sections: &["tasks", "runs"], props: &[LABEL_PROP, ("artifact_id", "string", false, "bound artifact")] },
    ComponentSchema { component_type: "process-list", layer: "structure", description: "managed processes with status and required flag", binding_sections: &["processes"], props: &[LABEL_PROP] },
    ComponentSchema { component_type: "budget-meter", layer: "structure", description: "budget burn with real numerator/denominator fraction", binding_sections: &["tasks", "runs"], props: &[LABEL_PROP, ("scope", "string", false, "task|run|tree")] },
    ComponentSchema { component_type: "provider-strip", layer: "structure", description: "provider/model aliases actually serving current steps", binding_sections: &["runs"], props: &[LABEL_PROP] },
    ComponentSchema { component_type: "message-box", layer: "structure", description: "send a message to a run (input intent, idempotency-keyed)", binding_sections: &["runs"], props: &[LABEL_PROP, ("run_id", "string", false, "target run")] },
    ComponentSchema { component_type: "office-floor", layer: "structure", description: "2d overhead cubicles; presence derived honestly from run/approval state, movement only on spawn/handoff/message events", binding_sections: &["trees", "tasks", "runs", "approvals"], props: &[LABEL_PROP, ("floors", "number", false, "floor count")] },
    ComponentSchema { component_type: "terminal-pane", layer: "structure", description: "log-shaped rendering of one run's events, keyboard first", binding_sections: &["runs"], props: &[LABEL_PROP, ("run_id", "string", false, "bound run")] },
    ComponentSchema { component_type: "chat-thread", layer: "structure", description: "conversational thread: messages, tool entries, inline approval cards and surfaces in event order", binding_sections: &["tasks", "runs", "approvals"], props: &[LABEL_PROP, ("tree_id", "string", false, "bound tree")] },
    ComponentSchema { component_type: "message-stream", layer: "structure", description: "output layer default surface: agent messages and generated surfaces inline", binding_sections: &["tasks", "runs"], props: &[LABEL_PROP] },
    ComponentSchema { component_type: "surface", layer: "structure", description: "bounded output region; inline, expandable full-screen, pinnable, promotable to a registry view", binding_sections: &["tasks", "runs", "approvals"], props: &[LABEL_PROP, ("title", "string", false, "surface title")] },
    ComponentSchema { component_type: "text-input", layer: "structure", description: "input layer: message/description/command entry with explicit routing mode", binding_sections: &[], props: &[LABEL_PROP, ("mode", "string", false, "message|describe-patch|create-task"), ("placeholder", "string", false, "placeholder text")] },
    ComponentSchema { component_type: "voice-input", layer: "structure", description: "input layer: dictation into the same text intent; transcript labeled", binding_sections: &[], props: &[LABEL_PROP] },
    ComponentSchema { component_type: "attachment-input", layer: "structure", description: "input layer: files/images/@file mentions, secret-like paths carded before attach", binding_sections: &[], props: &[LABEL_PROP] },
    ComponentSchema { component_type: "approval-actions", layer: "structure", description: "input layer: decide intents bound to exact approval_id", binding_sections: &["approvals"], props: &[LABEL_PROP, ("approval_id", "string", false, "bound approval")] },
    ComponentSchema { component_type: "command-bar", layer: "structure", description: "input layer: structured command intents (cancel, resume, message, pin, rollback, describe-patch)", binding_sections: &["tasks", "runs", "views"], props: &[LABEL_PROP] },
    ComponentSchema { component_type: "patch-shell", layer: "structure", description: "describe a change to this view; preview then apply hot", binding_sections: &["views"], props: &[LABEL_PROP, ("view_id", "string", false, "target view; defaults to containing view")] },
    ComponentSchema { component_type: "panel", layer: "structure", description: "generic labeled container region", binding_sections: &[], props: &[LABEL_PROP, ("title", "string", false, "panel title")] },
    ComponentSchema { component_type: "code", layer: "structure", description: "sandboxed code component escape hatch; must declare label, focusable, code:true, sandboxed:true and re-earn honesty/accessibility", binding_sections: &[], props: &[("label", "string", true, "visible text label"), ("focusable", "bool", true, "keyboard focusable"), ("code", "bool", true, "must be true"), ("sandboxed", "bool", true, "must be true"), ("source", "string", false, "component source, validated like bundle files")] },
];

pub fn vocabulary_schema(component_type: &str) -> Option<&'static ComponentSchema> {
    VOCABULARY
        .iter()
        .find(|c| c.component_type == component_type)
}

pub fn is_vocabulary_type(component_type: &str) -> bool {
    vocabulary_schema(component_type).is_some()
}

// ---- validation (spec §6.2 step 3) ----

pub fn is_view_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn is_component_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .next()
            .map(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            .unwrap_or(false)
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn is_safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains("://")
        && path
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

const BUNDLE_FILE_EXTENSIONS: &[&str] = &["html", "css", "js", "mjs", "json", "svg", "txt", "md"];

/// Scan one text surface (file content, code source, skin /
/// props string) for constructs the sandbox forbids. Returns
/// named findings; empty means clean.
fn scan_forbidden(text: &str, where_: &str, errors: &mut Vec<String>) {
    let lower = text.to_ascii_lowercase();
    // External references: no outbound network, no external
    // fonts/images/fetches, ever (spec §6.5).
    for needle in [
        "http://",
        "https://",
        "fonts.googleapis",
        "fonts.gstatic",
        "@import",
        "data:text/html",
    ] {
        if lower.contains(needle) {
            errors.push(format!(
                "{where_}: external reference `{needle}` is forbidden (no external urls/fonts; csp default-src 'none')"
            ));
        }
    }
    for needle in [
        "src=\"//",
        "src='//",
        "href=\"//",
        "href='//",
        "url(//",
        "url(\"//",
        "url('//",
    ] {
        if lower.contains(needle) {
            errors.push(format!(
                "{where_}: protocol-relative external reference `{needle}` is forbidden"
            ));
        }
    }
    // Eval-shaped constructs the sandbox forbids.
    for needle in [
        "eval(",
        "eval (",
        "function(",
        "new function",
        "importscripts",
        "document.write",
    ] {
        if lower.contains(needle) {
            errors.push(format!(
                "{where_}: forbidden construct `{needle}` (eval-shaped code is not allowed in view bundles)"
            ));
        }
    }
    // Color-only status hooks (spec §10): status must carry
    // shape/icon/label alongside color, always.
    for needle in [
        "color-only",
        "color_only",
        "statuscoloronly",
        "data-status-color",
    ] {
        if lower.contains(needle) {
            errors.push(format!(
                "{where_}: color-only status hook `{needle}` is forbidden (status needs shape/icon/label alongside color)"
            ));
        }
    }
}

fn scan_value_strings(value: &Value, where_: &str, errors: &mut Vec<String>) {
    match value {
        Value::String(s) => scan_forbidden(s, where_, errors),
        Value::Array(items) => {
            for item in items {
                scan_value_strings(item, where_, errors);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                scan_value_strings(v, &format!("{where_}.{k}"), errors);
            }
        }
        _ => {}
    }
}

fn capability_diff(previous: Option<&ViewManifest>, next: &ViewManifest) -> Value {
    let prev: BTreeSet<&str> = previous
        .map(|m| m.capabilities.iter().map(|s| s.as_str()).collect())
        .unwrap_or_default();
    let cur: BTreeSet<&str> = next.capabilities.iter().map(|s| s.as_str()).collect();
    let added: Vec<&str> = cur.difference(&prev).copied().collect();
    let removed: Vec<&str> = prev.difference(&cur).copied().collect();
    json!({
        "added": added,
        "removed": removed,
        // Widening is relative to a previous manifest; a first
        // registration declares, it does not widen.
        "widening": if previous.is_some() { json!(added) } else { json!([]) },
    })
}

/// Mechanical validation gate (spec §6.2 step 3). On success
/// returns a diff summary against `previous` (capability
/// changes with widening flagged, size, component/layer
/// census); on failure every named error found, so a
/// generating task can repair in one round. Widening is
/// flagged here and gated at pin/apply time, never silent.
pub fn validate_bundle(
    bundle: &ViewBundle,
    max_bytes: usize,
    previous: Option<&ViewManifest>,
) -> Result<Value, Vec<String>> {
    let mut errors: Vec<String> = Vec::new();
    let m = &bundle.manifest;

    if !is_view_slug(&m.view_id) {
        errors.push(format!(
            "manifest.view_id `{}` is not a slug ([a-z0-9-], 1-64 chars, no leading/trailing/double hyphen)",
            m.view_id
        ));
    }
    if m.name.trim().is_empty() || m.name.len() > 120 {
        errors.push("manifest.name must be 1-120 chars".to_string());
    }
    if m.description.len() > 1000 {
        errors.push("manifest.description must be <= 1000 chars".to_string());
    }
    let author_ok = m.author == "builtin"
        || m.author == "operator"
        || m.author
            .strip_prefix("agent:")
            .map(|id| !id.trim().is_empty())
            .unwrap_or(false);
    if !author_ok {
        errors.push(format!(
            "manifest.author `{}` must be builtin, operator, or agent:<task_id>",
            m.author
        ));
    }
    if m.contract_version != VIEW_CONTRACT_VERSION {
        errors.push(format!(
            "manifest.contract_version {} is not supported (this kernel speaks contract {})",
            m.contract_version, VIEW_CONTRACT_VERSION
        ));
    }
    let mut seen_caps = HashSet::new();
    for cap in &m.capabilities {
        if !VIEW_CAPABILITIES.contains(&cap.as_str()) {
            errors.push(format!(
                "manifest.capabilities: unknown capability `{cap}` (known: {})",
                VIEW_CAPABILITIES.join(", ")
            ));
        }
        if !seen_caps.insert(cap.as_str()) {
            errors.push(format!("manifest.capabilities: duplicate `{cap}`"));
        }
    }
    if !m.capabilities.iter().any(|c| c == "read") {
        errors.push("manifest.capabilities must include `read` (every view reads)".to_string());
    }
    if !is_safe_relative_path(&m.entry) {
        errors.push(format!(
            "manifest.entry `{}` must be a safe relative path",
            m.entry
        ));
    }
    // Binding: declarative, known keys only.
    match &m.binding {
        Value::Object(map) => {
            for (k, v) in map {
                match k.as_str() {
                    "sections" => match v.as_array() {
                        Some(sections) => {
                            for section in sections {
                                match section.as_str() {
                                    Some(s) if SNAPSHOT_SECTIONS.contains(&s) => {}
                                    other => errors.push(format!(
                                        "manifest.binding.sections: unknown section {other:?} (known: {})",
                                        SNAPSHOT_SECTIONS.join(", ")
                                    )),
                                }
                            }
                        }
                        None => errors
                            .push("manifest.binding.sections must be an array".to_string()),
                    },
                    "event_kinds" => {
                        if !v
                            .as_array()
                            .map(|a| a.iter().all(|x| x.is_string()))
                            .unwrap_or(false)
                        {
                            errors.push(
                                "manifest.binding.event_kinds must be an array of strings"
                                    .to_string(),
                            );
                        }
                    }
                    "tree_id" | "status" | "provider" => {
                        if !v.is_string() && !v.is_null() {
                            errors.push(format!("manifest.binding.{k} must be a string"));
                        }
                    }
                    other => errors.push(format!(
                        "manifest.binding: unknown key `{other}` (known: sections, event_kinds, tree_id, status, provider)"
                    )),
                }
            }
        }
        Value::Null => {}
        _ => errors.push("manifest.binding must be an object".to_string()),
    }

    // Size bound over the canonical bundle bytes.
    let byte_len = bundle.canonical_bytes().len();
    if byte_len > max_bytes {
        errors.push(format!(
            "bundle is {byte_len} bytes, over the {max_bytes} byte cap"
        ));
    }

    // Files.
    let mut seen_paths = HashSet::new();
    for file in &bundle.files {
        if !is_safe_relative_path(&file.path) {
            errors.push(format!(
                "files: path `{}` must be a safe relative path",
                file.path
            ));
            continue;
        }
        if !seen_paths.insert(file.path.as_str()) {
            errors.push(format!("files: duplicate path `{}`", file.path));
        }
        let ext = file.path.rsplit('.').next().unwrap_or("");
        if !BUNDLE_FILE_EXTENSIONS.contains(&ext) {
            errors.push(format!(
                "files: `{}` extension `.{ext}` is not allowed (text bundle files: {})",
                file.path,
                BUNDLE_FILE_EXTENSIONS.join(", ")
            ));
        }
        scan_forbidden(&file.content, &format!("file {}", file.path), &mut errors);
    }
    if !bundle.files.is_empty() && !bundle.files.iter().any(|f| f.path == m.entry) {
        errors.push(format!(
            "manifest.entry `{}` is not among bundle files",
            m.entry
        ));
    }
    if bundle.components.is_empty() && bundle.files.is_empty() {
        errors.push(
            "bundle has neither components nor files; a view must declare one or the other"
                .to_string(),
        );
    }
    scan_value_strings(&bundle.skin, "skin", &mut errors);
    if !bundle.skin.is_object() && !bundle.skin.is_null() {
        errors.push("skin must be an object of presentation tokens".to_string());
    }

    // Components.
    let mut by_id: HashMap<&str, &ViewComponent> = HashMap::new();
    for component in &bundle.components {
        if !is_component_id(&component.id) {
            errors.push(format!(
                "component id `{}` must match [a-z0-9][a-z0-9-_]*",
                component.id
            ));
        }
        if by_id.insert(component.id.as_str(), component).is_some() {
            errors.push(format!("duplicate component id `{}`", component.id));
        }
        if !VIEW_LAYERS.contains(&component.layer.as_str()) {
            errors.push(format!(
                "component `{}`: unknown layer `{}` (known: {})",
                component.id,
                component.layer,
                VIEW_LAYERS.join(", ")
            ));
        }
        if !component.props.is_object() && !component.props.is_null() {
            errors.push(format!(
                "component `{}`: props must be an object",
                component.id
            ));
        }
        if !component.binding.is_object() && !component.binding.is_null() {
            errors.push(format!(
                "component `{}`: binding must be an object",
                component.id
            ));
        }
        let props = component.props.as_object();
        let prop_bool = |key: &str| {
            props
                .and_then(|p| p.get(key))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        };
        let is_code = component.component_type == "code" || prop_bool("code");
        if is_code {
            if !prop_bool("code") {
                errors.push(format!(
                    "component `{}`: code components must declare props.code=true",
                    component.id
                ));
            }
            if !prop_bool("sandboxed") {
                errors.push(format!(
                    "component `{}`: code components must declare props.sandboxed=true",
                    component.id
                ));
            }
            let label_ok = props
                .and_then(|p| p.get("label"))
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if !label_ok {
                errors.push(format!(
                    "component `{}`: code components must declare a non-empty props.label",
                    component.id
                ));
            }
            if !prop_bool("focusable") {
                errors.push(format!(
                    "component `{}`: code components must declare props.focusable=true (keyboard operability)",
                    component.id
                ));
            }
        } else if !is_vocabulary_type(&component.component_type) {
            errors.push(format!(
                "component `{}`: unknown type `{}` (compose the vocabulary, or declare a sandboxed code component with code:true)",
                component.id, component.component_type
            ));
        }
        // Color-only status via props: a status color with no
        // label/shape/icon alongside.
        if let Some(props) = props {
            let has_status_color = props.contains_key("status_color")
                || props.contains_key("color_by_status")
                || props.contains_key("statusColor");
            let has_non_color = ["label", "shape", "icon", "pattern"]
                .iter()
                .any(|k| props.contains_key(*k));
            if has_status_color && !has_non_color {
                errors.push(format!(
                    "component `{}`: status color without label/shape/icon is color-only encoding (protanomaly floor)",
                    component.id
                ));
            }
        }
        scan_value_strings(
            &component.props,
            &format!("component {} props", component.id),
            &mut errors,
        );
        scan_value_strings(
            &component.binding,
            &format!("component {} binding", component.id),
            &mut errors,
        );
        for child in &component.children {
            if child == &component.id {
                errors.push(format!(
                    "component `{}` lists itself as a child",
                    component.id
                ));
            }
        }
    }
    // Children refs + root + reachability + cycles.
    if !bundle.components.is_empty() {
        let mut referenced: HashSet<&str> = HashSet::new();
        for component in &bundle.components {
            for child in &component.children {
                referenced.insert(child.as_str());
                if !by_id.contains_key(child.as_str()) {
                    errors.push(format!(
                        "component `{}` references unknown child `{child}`",
                        component.id
                    ));
                }
            }
        }
        let root_id: Option<String> = if by_id.contains_key("root") {
            Some("root".to_string())
        } else {
            let unreferenced: Vec<&str> = bundle
                .components
                .iter()
                .map(|c| c.id.as_str())
                .filter(|id| !referenced.contains(id))
                .collect();
            match unreferenced.len() {
                1 => Some(unreferenced[0].to_string()),
                0 => {
                    errors.push(
                        "components have no root (every component is a child; cycle or missing root)"
                            .to_string(),
                    );
                    None
                }
                _ => {
                    errors.push(format!(
                        "components have no single root: {} unreferenced components ({}) and none named `root`",
                        unreferenced.len(),
                        unreferenced.join(", ")
                    ));
                    None
                }
            }
        };
        if let Some(root_id) = root_id {
            // DFS: cycle detection + reachability from root.
            #[derive(PartialEq, Clone, Copy)]
            enum Mark {
                Visiting,
                Done,
            }
            fn dfs<'a>(
                id: &'a str,
                by_id: &HashMap<&'a str, &'a ViewComponent>,
                marks: &mut HashMap<&'a str, Mark>,
                errors: &mut Vec<String>,
            ) {
                match marks.get(id) {
                    Some(Mark::Visiting) => {
                        errors.push(format!("component cycle through `{id}`"));
                        return;
                    }
                    Some(Mark::Done) => return,
                    None => {}
                }
                marks.insert(id, Mark::Visiting);
                if let Some(component) = by_id.get(id) {
                    for child in &component.children {
                        if by_id.contains_key(child.as_str()) {
                            dfs(child.as_str(), by_id, marks, errors);
                        }
                    }
                }
                marks.insert(id, Mark::Done);
            }
            let mut marks: HashMap<&str, Mark> = HashMap::new();
            dfs(&root_id, &by_id, &mut marks, &mut errors);
            for component in &bundle.components {
                if !marks.contains_key(component.id.as_str()) {
                    errors.push(format!(
                        "component `{}` is not reachable from root `{root_id}`",
                        component.id
                    ));
                }
            }
        }
    }

    if errors.is_empty() {
        let mut layers: Vec<&str> = bundle.components.iter().map(|c| c.layer.as_str()).collect();
        layers.sort_unstable();
        layers.dedup();
        Ok(json!({
            "capabilities": capability_diff(previous, m),
            "size_bytes": byte_len,
            "component_count": bundle.components.len(),
            "file_count": bundle.files.len(),
            "layers": layers,
            "raw_bundle": bundle.components.is_empty(),
        }))
    } else {
        Err(errors)
    }
}

// ---- diffs (spec §6.6) ----

fn component_fields_changed(old: &ViewComponent, new: &ViewComponent) -> Vec<&'static str> {
    let mut fields = Vec::new();
    if old.component_type != new.component_type {
        fields.push("type");
    }
    if old.layer != new.layer {
        fields.push("layer");
    }
    if old.props != new.props {
        fields.push("props");
    }
    if old.binding != new.binding {
        fields.push("binding");
    }
    if old.children != new.children {
        fields.push("children");
    }
    fields
}

/// Component-level diff: added/removed/changed ids, grouped
/// by layer (a changed component counts under its new layer).
pub fn diff_components(old: &[ViewComponent], new: &[ViewComponent]) -> Value {
    let old_by: BTreeMap<&str, &ViewComponent> = old.iter().map(|c| (c.id.as_str(), c)).collect();
    let new_by: BTreeMap<&str, &ViewComponent> = new.iter().map(|c| (c.id.as_str(), c)).collect();
    let added: Vec<&str> = new_by
        .keys()
        .filter(|id| !old_by.contains_key(**id))
        .copied()
        .collect();
    let removed: Vec<&str> = old_by
        .keys()
        .filter(|id| !new_by.contains_key(**id))
        .copied()
        .collect();
    let mut changed: Vec<Value> = Vec::new();
    let mut unchanged = 0usize;
    for (id, new_c) in &new_by {
        if let Some(old_c) = old_by.get(id) {
            let fields = component_fields_changed(old_c, new_c);
            if fields.is_empty() {
                unchanged += 1;
            } else {
                changed.push(json!({
                    "id": id,
                    "layer": new_c.layer,
                    "fields": fields,
                }));
            }
        }
    }
    let mut by_layer = Map::new();
    for layer in VIEW_LAYERS {
        let layer_added: Vec<&str> = added
            .iter()
            .filter(|id| new_by[**id].layer == *layer)
            .copied()
            .collect();
        let layer_removed: Vec<&str> = removed
            .iter()
            .filter(|id| old_by[**id].layer == *layer)
            .copied()
            .collect();
        let layer_changed: Vec<&str> = changed
            .iter()
            .filter(|c| c["layer"].as_str() == Some(layer))
            .filter_map(|c| c["id"].as_str())
            .collect();
        by_layer.insert(
            layer.to_string(),
            json!({
                "added": layer_added,
                "removed": layer_removed,
                "changed": layer_changed,
            }),
        );
    }
    json!({
        "added": added,
        "removed": removed,
        "changed": changed,
        "by_layer": by_layer,
        "unchanged_count": unchanged,
    })
}

fn changed_component_ids(diff: &Value) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for key in ["added", "removed"] {
        if let Some(items) = diff[key].as_array() {
            for item in items {
                if let Some(id) = item.as_str() {
                    ids.insert(id.to_string());
                }
            }
        }
    }
    if let Some(items) = diff["changed"].as_array() {
        for item in items {
            if let Some(id) = item["id"].as_str() {
                ids.insert(id.to_string());
            }
        }
    }
    ids
}

fn skin_token_diff(old: &Value, new: &Value) -> Value {
    let old_obj = old.as_object().cloned().unwrap_or_default();
    let new_obj = new.as_object().cloned().unwrap_or_default();
    let added: Vec<&str> = new_obj
        .keys()
        .filter(|k| !old_obj.contains_key(*k))
        .map(|k| k.as_str())
        .collect();
    let removed: Vec<&str> = old_obj
        .keys()
        .filter(|k| !new_obj.contains_key(*k))
        .map(|k| k.as_str())
        .collect();
    let changed: Vec<&str> = new_obj
        .keys()
        .filter(|k| old_obj.get(*k).map(|v| v != &new_obj[*k]).unwrap_or(false))
        .map(|k| k.as_str())
        .collect();
    json!({
        "added_tokens": added,
        "removed_tokens": removed,
        "changed_tokens": changed,
    })
}

fn file_diff(old: &[ViewBundleFile], new: &[ViewBundleFile]) -> Value {
    let old_by: BTreeMap<&str, &str> = old
        .iter()
        .map(|f| (f.path.as_str(), f.content.as_str()))
        .collect();
    let new_by: BTreeMap<&str, &str> = new
        .iter()
        .map(|f| (f.path.as_str(), f.content.as_str()))
        .collect();
    json!({
        "added": new_by.keys().filter(|p| !old_by.contains_key(**p)).copied().collect::<Vec<_>>(),
        "removed": old_by.keys().filter(|p| !new_by.contains_key(**p)).copied().collect::<Vec<_>>(),
        "changed": new_by.keys().filter(|p| old_by.get(**p).map(|c| *c != new_by[**p]).unwrap_or(false)).copied().collect::<Vec<_>>(),
    })
}

/// Full bundle diff (spec §6.6): components by layer, binding,
/// capabilities (widening flagged loud), skin tokens, files,
/// size delta, and whether the patch is skin-only (the
/// auto-apply gate, §14.2).
pub fn diff_bundles(old: &ViewBundle, new: &ViewBundle) -> Value {
    let components = diff_components(&old.components, &new.components);
    let capabilities = capability_diff(Some(&old.manifest), &new.manifest);
    let skin = skin_token_diff(&old.skin, &new.skin);
    let files = file_diff(&old.files, &new.files);
    let binding_changed = old.manifest.binding != new.manifest.binding
        || old
            .components
            .iter()
            .any(|c| c.layer == "binding" && changed_component_ids(&components).contains(&c.id));
    let manifest_changed = old.manifest.name != new.manifest.name
        || old.manifest.description != new.manifest.description
        || old.manifest.entry != new.manifest.entry
        || old.manifest.contract_version != new.manifest.contract_version;
    let skin_changed = skin["added_tokens"]
        .as_array()
        .map(|a| !a.is_empty())
        .unwrap_or(false)
        || skin["removed_tokens"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false)
        || skin["changed_tokens"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false);
    let files_changed = ["added", "removed", "changed"]
        .iter()
        .any(|k| files[k].as_array().map(|a| !a.is_empty()).unwrap_or(false));
    let components_changed = !changed_component_ids(&components).is_empty();
    let caps_changed = ["added", "removed"].iter().any(|k| {
        capabilities[k]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    });
    let mut layers_changed: Vec<&str> = Vec::new();
    if binding_changed {
        layers_changed.push("binding");
    }
    if components_changed || files_changed || manifest_changed || caps_changed {
        layers_changed.push("structure");
    }
    if skin_changed {
        layers_changed.push("skin");
    }
    // Skin-only: presentation tokens (and skin-layer
    // components) changed, nothing else. The only shape the
    // auto-apply gate may wave through without preview.
    let skin_layer_only_components = changed_component_ids(&components).iter().all(|id| {
        let in_old = old.components.iter().find(|c| &c.id == id);
        let in_new = new.components.iter().find(|c| &c.id == id);
        in_old.map(|c| c.layer == "skin").unwrap_or(true)
            && in_new.map(|c| c.layer == "skin").unwrap_or(true)
    });
    let skin_only = (skin_changed || components_changed)
        && skin_layer_only_components
        && !binding_changed
        && !files_changed
        && !manifest_changed
        && !caps_changed;
    json!({
        "components": components,
        "capabilities": capabilities,
        "binding_changed": binding_changed,
        "manifest_changed": manifest_changed,
        "skin": skin,
        "files": files,
        "size_delta_bytes": new.canonical_bytes().len() as i64 - old.canonical_bytes().len() as i64,
        "layers_changed": layers_changed,
        "skin_only": skin_only,
    })
}

// ---- compact generation format (spec §6.9, openui-style) ----
//
// One component per line:
//   root = Panel(label="office", children=[floor, queue])
//   floor = OfficeFloor(floors=2)
//   queue = ApprovalQueue()
// Values: "strings", numbers, true/false, null, [id, id]
// arrays (bare ids or strings), and bare identifiers as enum
// strings (layer=skin). `children=[...]`, `layer=...`, and
// `binding={...}` are structural keys; everything else lands
// in props. Type names are PascalCase vocabulary (OfficeFloor
// -> office-floor) or kebab-case directly. `#` and `//`
// comments, whole-line or trailing. Errors name their line.

fn pascal_to_kebab(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('-');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

struct LineParser<'a> {
    chars: Vec<char>,
    pos: usize,
    line_no: usize,
    errors: &'a mut Vec<String>,
}

impl<'a> LineParser<'a> {
    fn error(&mut self, message: &str) {
        self.errors
            .push(format!("line {}: {}", self.line_no, message));
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(c) if c.is_whitespace()) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, want: char) -> bool {
        self.skip_ws();
        if self.peek() == Some(want) {
            self.pos += 1;
            true
        } else {
            self.error(&format!("expected `{want}`"));
            false
        }
    }
    fn ident(&mut self) -> Option<String> {
        self.skip_ws();
        let start = self.pos;
        while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            self.pos += 1;
        }
        if self.pos == start {
            self.error("expected an identifier");
            None
        } else {
            Some(self.chars[start..self.pos].iter().collect())
        }
    }
    fn string(&mut self) -> Option<String> {
        // Opening quote is current char.
        self.bump();
        let mut out = String::new();
        loop {
            match self.bump() {
                None => {
                    self.error("unterminated string");
                    return None;
                }
                Some('"') => return Some(out),
                Some('\\') => match self.bump() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        self.error("unterminated string escape");
                        return None;
                    }
                },
                Some(c) => out.push(c),
            }
        }
    }
    fn value(&mut self) -> Option<Value> {
        self.skip_ws();
        match self.peek()? {
            '"' => self.string().map(Value::String),
            '[' => {
                self.bump();
                let mut items = Vec::new();
                loop {
                    self.skip_ws();
                    if self.peek() == Some(']') {
                        self.bump();
                        break;
                    }
                    match self.value() {
                        Some(v) => items.push(v),
                        None => return None,
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => {
                            self.bump();
                        }
                        Some(']') => {
                            self.bump();
                            break;
                        }
                        _ => {
                            self.error("expected `,` or `]` in array");
                            return None;
                        }
                    }
                }
                Some(Value::Array(items))
            }
            '{' => {
                self.bump();
                let mut map = Map::new();
                loop {
                    self.skip_ws();
                    if self.peek() == Some('}') {
                        self.bump();
                        break;
                    }
                    let key = self.ident()?;
                    if !self.expect('=') && !self.expect(':') {
                        return None;
                    }
                    let v = self.value()?;
                    map.insert(key, v);
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => {
                            self.bump();
                        }
                        Some('}') => {
                            self.bump();
                            break;
                        }
                        _ => {
                            self.error("expected `,` or `}` in object");
                            return None;
                        }
                    }
                }
                Some(Value::Object(map))
            }
            c if c.is_ascii_digit() || c == '-' => {
                let start = self.pos;
                while matches!(self.peek(), Some(c) if c.is_ascii_digit() || c == '.' || c == '-' || c == 'e' || c == 'E' || c == '+')
                {
                    self.pos += 1;
                }
                let text: String = self.chars[start..self.pos].iter().collect();
                if let Ok(i) = text.parse::<i64>() {
                    Some(json!(i))
                } else if let Ok(f) = text.parse::<f64>() {
                    serde_json::Number::from_f64(f)
                        .map(Value::Number)
                        .or_else(|| {
                            self.error(&format!("bad number `{text}`"));
                            None
                        })
                } else {
                    self.error(&format!("bad number `{text}`"));
                    None
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let word = self.ident()?;
                match word.as_str() {
                    "true" => Some(json!(true)),
                    "false" => Some(json!(false)),
                    "null" => Some(Value::Null),
                    // Bare identifier: enum string / component id.
                    _ => Some(Value::String(word)),
                }
            }
            other => {
                self.error(&format!("unexpected character `{other}` in value"));
                None
            }
        }
    }
}

fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                if i == 0 || bytes[i - 1] != b'\\' {
                    in_string = !in_string;
                }
            }
            b'#' if !in_string => return &line[..i],
            b'/' if !in_string && i + 1 < bytes.len() && bytes[i + 1] == b'/' => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

/// Parse the compact generation format into components.
/// Every error names its line; a parse with any error returns
/// all of them and no components (repair in one round).
pub fn parse_generation_lines(text: &str) -> Result<Vec<ViewComponent>, Vec<String>> {
    let mut components = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_line_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let mut parser = LineParser {
            chars: line.chars().collect(),
            pos: 0,
            line_no,
            errors: &mut errors,
        };
        let Some(id) = parser.ident() else { continue };
        if !parser.expect('=') {
            continue;
        }
        let Some(type_name) = parser.ident() else {
            continue;
        };
        let component_type = if type_name.contains('-') {
            type_name.clone()
        } else {
            pascal_to_kebab(&type_name)
        };
        if !is_vocabulary_type(&component_type) {
            parser.error(&format!(
                "unknown component type `{type_name}` (vocabulary: {}; or Code(...) for the sandboxed escape hatch)",
                VOCABULARY
                    .iter()
                    .map(|c| c.component_type)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            continue;
        }
        if !parser.expect('(') {
            continue;
        }
        let mut props = Map::new();
        let mut binding = json!({});
        let mut layer = vocabulary_schema(&component_type)
            .map(|s| s.layer.to_string())
            .unwrap_or_else(|| "structure".to_string());
        let mut children: Vec<String> = Vec::new();
        let mut ok = true;
        loop {
            parser.skip_ws();
            match parser.peek() {
                Some(')') => {
                    parser.bump();
                    break;
                }
                None => {
                    parser.error("unterminated component (missing `)`)");
                    ok = false;
                    break;
                }
                _ => {}
            }
            let Some(key) = parser.ident() else {
                ok = false;
                break;
            };
            if !parser.expect('=') {
                ok = false;
                break;
            }
            let Some(value) = parser.value() else {
                ok = false;
                break;
            };
            match key.as_str() {
                "children" => match value.as_array() {
                    Some(items) => {
                        for item in items {
                            match item.as_str() {
                                Some(child) => children.push(child.to_string()),
                                None => {
                                    parser.error("children must be an array of component ids");
                                    ok = false;
                                }
                            }
                        }
                    }
                    None => {
                        parser.error("children must be an array of component ids");
                        ok = false;
                    }
                },
                "layer" => match value.as_str() {
                    Some(l) => layer = l.to_string(),
                    None => {
                        parser.error("layer must be a bare identifier (binding|structure|skin)");
                        ok = false;
                    }
                },
                "binding" => binding = value,
                _ => {
                    props.insert(key, value);
                }
            }
            parser.skip_ws();
            match parser.peek() {
                Some(',') => {
                    parser.bump();
                }
                Some(')') => {
                    parser.bump();
                    break;
                }
                _ => {
                    parser.error("expected `,` or `)` after argument");
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        parser.skip_ws();
        if parser.peek().is_some() {
            parser.error("trailing characters after component");
            continue;
        }
        components.push(ViewComponent {
            id,
            component_type,
            layer,
            props: Value::Object(props),
            binding,
            children,
        });
    }
    if errors.is_empty() {
        Ok(components)
    } else {
        Err(errors)
    }
}

/// The view-author brief's vocabulary section, generated from
/// component schemas (spec §6.9 prompt-from-schema) so it can
/// never drift from the validator's catalog.
pub fn prompt_from_vocabulary() -> String {
    let mut out = String::new();
    out.push_str(
        "You are authoring a view for the 343-harness representation layer (contract v1).\n\
         A view is a client: it renders a snapshot + sequenced events and issues commands \
         through the contract api. It owns no task state.\n\n\
         Emit components in the compact generation format, one per line:\n\
         \x20 root = Panel(label=\"office\", children=[floor, queue])\n\
         \x20 floor = OfficeFloor(floors=2)\n\
         \x20 queue = ApprovalQueue()\n\
         Values: \"strings\", numbers, true/false, null, [id, id] arrays, bare identifiers \
         as enum strings. children=[...] lists child component ids; layer= is \
         binding|structure|skin (default structure); binding={...} declares data binding; \
         every other key is a prop. # and // start comments. Exactly one root component \
         (id `root`, or the sole unreferenced component); every component must be reachable \
         from it; ids are unique [a-z0-9-_].\n\n\
         Rules the validator enforces: compose the vocabulary below before writing code; \
         Code(...) is the sandboxed escape hatch and must declare label, focusable=true, \
         code=true, sandboxed=true. No external urls or fonts, no eval/Function/importScripts/\
         document.write, no color-only status (shape/icon/label alongside color, always). \
         Presence is honest: a worker at a desk means a run is executing, a raised hand means \
         a pending approval exists, unknown renders as unknown. No decorative activity.\n\n\
         Vocabulary (type, layer, bound snapshot sections, props):\n",
    );
    for schema in VOCABULARY {
        let pascal: String = schema
            .component_type
            .split('-')
            .map(|part| {
                let mut chars = part.chars();
                match chars.next() {
                    Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                    None => String::new(),
                }
            })
            .collect();
        out.push_str(&format!(
            "- {} ({}) [{}] binds [{}]: {}\n",
            pascal,
            schema.component_type,
            schema.layer,
            schema.binding_sections.join(", "),
            schema.description
        ));
        for (name, ty, required, description) in schema.props {
            out.push_str(&format!(
                "    {}{}: {} — {}\n",
                name,
                if *required { " (required)" } else { "" },
                ty,
                description
            ));
        }
    }
    out.push_str(
        "\nCapabilities a manifest may declare: read (every view), command, approve, \
         registry. Widening capabilities past the pinned version requires explicit operator \
         confirmation at pin time.\n",
    );
    out
}

// ---- activity + presence derivation (spec §8) ----

/// Honest activity for one run, derived only from named
/// kernel truth: run status, a pending approval row, running
/// process/tool rows, and the latest event kind. `unknown`
/// renders as unknown, never as busy. The contract enum is
/// the spec §5.1 set plus `preparing` and `unknown`.
pub fn derive_activity(
    status: &str,
    approval_pending: bool,
    running_process: bool,
    running_tool_calls: i64,
    last_event_kind: Option<&str>,
) -> &'static str {
    if approval_pending || status == "waiting_approval" {
        return "waiting_approval";
    }
    match status {
        "waiting_children" => "waiting_children",
        "verifying" => "verifying",
        "preparing" => "preparing",
        "queued" => "idle",
        "interrupted" | "needs_attention" => "idle",
        s if run_is_terminal(s) => "idle",
        "running" => {
            if running_process {
                "process"
            } else if running_tool_calls > 0 {
                "tool"
            } else {
                match last_event_kind {
                    Some("tool.started") => "tool",
                    Some("process.spawned") => "process",
                    // Between steps the executor is model-bound;
                    // inference is the honest default phase for a
                    // running run with nothing else in flight.
                    _ => "inference",
                }
            }
        }
        _ => "unknown",
    }
}

/// Presence claim for one snapshot run (spec §8 table): every
/// visual state maps to kernel truth, with a non-color shape
/// and label alongside any color a view chooses (§10).
/// `approval_pending` is whether a pending approval row exists
/// for this run (the raised hand).
pub fn presence_for_run(run: &Value, approval_pending: bool) -> Value {
    let status = run["status"].as_str().unwrap_or("unknown");
    let activity = run["activity"].as_str().unwrap_or("unknown");
    let (presence, shape, label, at_desk, raised_hand): (&str, &str, String, bool, bool) =
        if approval_pending || status == "waiting_approval" {
            (
                "waiting_approval",
                "raised_hand",
                "waiting for approval".to_string(),
                true,
                true,
            )
        } else if activity == "waiting_children" || status == "waiting_children" {
            (
                "waiting_children",
                "desk_waiting",
                "waiting for children".to_string(),
                true,
                false,
            )
        } else if matches!(status, "running" | "preparing" | "verifying") {
            let label = match activity {
                "inference" => "working: inference".to_string(),
                "tool" => "working: tool".to_string(),
                "process" => "working: process".to_string(),
                "verifying" => "verifying".to_string(),
                "preparing" => "preparing workspace".to_string(),
                other => format!("working: {other}"),
            };
            ("active", "desk", label, true, false)
        } else if status == "queued" {
            (
                "queued",
                "queue",
                "queued (waiting for admission)".to_string(),
                false,
                false,
            )
        } else if run_is_terminal(status) {
            // Terminal runs leave a nameplate with outcome, not
            // a ghost worker.
            (
                "terminal",
                "empty",
                format!("finished: {status}"),
                false,
                false,
            )
        } else if matches!(status, "interrupted" | "needs_attention") {
            (
                "needs_attention",
                "alert",
                format!("needs attention: {status}"),
                true,
                false,
            )
        } else {
            (
                "unknown",
                "question",
                format!("unknown status: {status}"),
                false,
                false,
            )
        };
    json!({
        "presence": presence,
        "shape": shape,
        "label": label,
        "activity": activity,
        "status": status,
        "at_desk": at_desk,
        "raised_hand": raised_hand,
        "outcome": if run_is_terminal(status) { json!(status) } else { Value::Null },
    })
}

// ---- snapshot fold (spec §5.2) ----

fn budget_value(caps: &Value, usage_cost: f64, input_tokens: u64, output_tokens: u64) -> Value {
    let max_cost = caps
        .get("max_estimated_cost_usd")
        .cloned()
        .unwrap_or(Value::Null);
    let fraction = max_cost
        .as_f64()
        .filter(|cap| *cap > 0.0)
        .map(|cap| usage_cost / cap);
    json!({
        "max_model_steps": caps.get("max_model_steps").cloned().unwrap_or(Value::Null),
        "max_tool_calls": caps.get("max_tool_calls").cloned().unwrap_or(Value::Null),
        "max_wall_secs": caps.get("max_wall_secs").cloned().unwrap_or(Value::Null),
        "max_estimated_cost_usd": max_cost,
        "max_input_tokens": caps.get("max_input_tokens").cloned().unwrap_or(Value::Null),
        "max_output_tokens": caps.get("max_output_tokens").cloned().unwrap_or(Value::Null),
        "estimated_cost_usd": usage_cost,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "fraction": fraction,
    })
}

fn derive_task_status_fold(run_status: &str) -> &str {
    match run_status {
        "queued" => "queued",
        "preparing" | "running" | "verifying" => "running",
        "waiting_approval" => "waiting_approval",
        "interrupted" | "needs_attention" => "needs_attention",
        other => other,
    }
}

fn find_mut<'a>(items: &'a mut Vec<Value>, key: &str, id: &str) -> Option<&'a mut Value> {
    items.iter_mut().find(|item| item[key].as_str() == Some(id))
}

fn remove_where(items: &mut Vec<Value>, key: &str, id: &str) {
    items.retain(|item| item[key].as_str() != Some(id));
}

/// Recompute every run's activity from the snapshot's own
/// approvals/processes arrays — the same derivation the
/// snapshot builder uses, so fold and snapshot agree.
fn recompute_activities(snapshot: &mut Value) {
    let pending_runs: HashSet<String> = snapshot["approvals"]
        .as_array()
        .map(|approvals| {
            approvals
                .iter()
                .filter_map(|a| a["run_id"].as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let process_runs: HashSet<String> = snapshot["processes"]
        .as_array()
        .map(|processes| {
            processes
                .iter()
                .filter(|p| matches!(p["status"].as_str(), Some("starting") | Some("running")))
                .filter_map(|p| p["run_id"].as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if let Some(runs) = snapshot["runs"].as_array_mut() {
        for run in runs.iter_mut() {
            let run_id = run["run_id"].as_str().unwrap_or_default().to_string();
            let activity = derive_activity(
                run["status"].as_str().unwrap_or("unknown"),
                pending_runs.contains(&run_id),
                process_runs.contains(&run_id),
                run["running_tool_calls"].as_i64().unwrap_or(0),
                run["last_event_kind"].as_str(),
            );
            run["activity"] = json!(activity);
        }
    }
}

fn refresh_task_budget(snapshot: &mut Value, task_id: &str) {
    // Usage is task-cumulative: the latest run's usage is the
    // task total (a resumed run folds in its predecessor's).
    let (mut cost, mut input, mut output) = (0.0f64, 0u64, 0u64);
    if let Some(runs) = snapshot["runs"].as_array() {
        if let Some(run) = runs
            .iter()
            .rev()
            .find(|r| r["task_id"].as_str() == Some(task_id))
        {
            cost = run["budget"]["estimated_cost_usd"].as_f64().unwrap_or(0.0);
            input = run["budget"]["input_tokens"].as_u64().unwrap_or(0);
            output = run["budget"]["output_tokens"].as_u64().unwrap_or(0);
        }
    }
    if let Some(tasks) = snapshot["tasks"].as_array_mut() {
        if let Some(task) = find_mut(tasks, "task_id", task_id) {
            let caps = task["budget"].clone();
            task["budget"] = budget_value(&caps, cost, input, output);
        }
    }
}

/// Ensure the one `trees` entry for a root exists (§5.1:
/// `{tree_id, root_task_id}`, tree_id == root task id).
/// Idempotent; insertion order is first-appearance, matching
/// the snapshot builder's rowid dedupe.
fn ensure_tree(snapshot: &mut Value, root_task_id: &str) {
    if let Some(trees) = snapshot["trees"].as_array_mut() {
        if !trees
            .iter()
            .any(|t| t["tree_id"].as_str() == Some(root_task_id))
        {
            trees.push(json!({"tree_id": root_task_id, "root_task_id": root_task_id}));
        }
    }
}

/// Set budget caps from an allocation payload (`allocated` /
/// `allocated_budget`), preserving accrued usage — allocation
/// and enforcement move together in the store, so task and
/// run caps follow the event.
fn set_budget_caps(budget: &mut Value, caps: &Value) {
    let cost = budget["estimated_cost_usd"].as_f64().unwrap_or(0.0);
    let input = budget["input_tokens"].as_u64().unwrap_or(0);
    let output = budget["output_tokens"].as_u64().unwrap_or(0);
    *budget = budget_value(caps, cost, input, output);
}

/// Tree position from an event payload's slice 2 tree fields
/// (`root_task_id` / `parent_task_id` / `depth` / `role`).
/// Absent fields are the degraded pre-slice-2 shape: a solo
/// root (`parent: null`, tree = own id, depth 0). A child
/// payload without a root inherits its parent's tree when the
/// parent is already folded.
fn payload_tree_position(
    snapshot: &Value,
    payload: &Value,
    task_id: &str,
) -> (Value, String, Value) {
    let parent = payload
        .get("parent_task_id")
        .cloned()
        .unwrap_or(Value::Null);
    let parent_task = parent.as_str().and_then(|parent_id| {
        snapshot["tasks"].as_array().and_then(|tasks| {
            tasks
                .iter()
                .find(|t| t["task_id"].as_str() == Some(parent_id))
                .cloned()
        })
    });
    let root = payload["root_task_id"]
        .as_str()
        .map(|s| s.to_string())
        .or_else(|| {
            parent_task
                .as_ref()
                .and_then(|t| t["tree_id"].as_str().map(|s| s.to_string()))
        })
        .unwrap_or_else(|| task_id.to_string());
    let depth = payload
        .get("depth")
        .cloned()
        .filter(|d| !d.is_null())
        .unwrap_or_else(|| match &parent_task {
            Some(parent) => json!(parent["depth"].as_i64().unwrap_or(0) + 1),
            None if parent.is_null() => json!(0),
            None => json!(1),
        });
    (parent, root, depth)
}

/// Pure fold: apply one event to a snapshot value in place.
/// Deterministic; unknown kinds/fields are ignored (forward
/// compatibility, spec §5.2) except `seq` and the run's
/// `last_event_kind`, which always advance. Snapshot(S) +
/// fold(events S+1..T) ≡ snapshot(T) for the contract fields
/// (tested on seeded store events; `taken_at_ms` is the
/// snapshot's own clock and does not fold).
/// Thread entry for a message event, or None for non-message
/// kinds. Floor slice (2027-01-02): snapshot carried no
/// messages section, so reload lost the thread; kernel
/// payloads carry text in `content`.
pub fn message_entry(event: &EventRow) -> Option<Value> {
    let role = match event.kind.as_str() {
        "message.user" => "user",
        "message.assistant" => "agent",
        _ => return None,
    };
    let text = event
        .payload
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    Some(json!({
        "id": format!("seq:{}", event.seq),
        "seq": event.seq,
        "ts_ms": event.created_at_ms,
        "kind": "message",
        "role": role,
        "text": text,
        "status": if text.is_empty() { json!("empty") } else { Value::Null },
        "event_kind": event.kind,
        "task_id": event.task_id,
        "run_id": event.run_id,
        "provider_alias": event.payload.get("provider_entry").cloned().unwrap_or(Value::Null),
        "model_alias": event.payload.get("model").cloned().unwrap_or(Value::Null),
    }))
}

pub fn fold_snapshot_event(snapshot: &mut Value, event: &EventRow) {
    let payload = &event.payload;
    snapshot["seq"] = json!(event.seq);
    if let Some(entry) = message_entry(event) {
        if !snapshot["messages"].is_array() {
            snapshot["messages"] = json!([]);
        }
        if let Some(messages) = snapshot["messages"].as_array_mut() {
            if !messages
                .iter()
                .any(|m| m["seq"].as_i64() == Some(event.seq))
            {
                messages.push(entry);
            }
            if messages.len() > 200 {
                let excess = messages.len() - 200;
                messages.drain(0..excess);
            }
        }
    }
    // last_event_kind tracks the latest event naming the run,
    // whatever its kind — same rule as the snapshot builder.
    if let Some(run_id) = &event.run_id {
        if let Some(runs) = snapshot["runs"].as_array_mut() {
            if let Some(run) = find_mut(runs, "run_id", run_id) {
                run["last_event_kind"] = json!(event.kind);
            }
        }
    }
    // Slice 2 tree events (child.*, budget.*, grant.inherited,
    // run.cancel_requested, …) carry tree_fields: ensure the
    // tree entry exists and backfill a task folded degraded
    // (tree_id == own id) once a payload names its real root.
    // Role is not backfilled here — child.spawn_rejected's
    // payload role is the *requested* child's, not the
    // event task's.
    if let Some(root) = payload["root_task_id"].as_str() {
        ensure_tree(snapshot, root);
        if let Some(task_id) = &event.task_id {
            if root != task_id {
                if let Some(tasks) = snapshot["tasks"].as_array_mut() {
                    if let Some(task) = find_mut(tasks, "task_id", task_id) {
                        if task["tree_id"].as_str() == Some(task_id.as_str())
                            || task["tree_id"].is_null()
                        {
                            task["parent_task_id"] = payload
                                .get("parent_task_id")
                                .cloned()
                                .unwrap_or(Value::Null);
                            task["tree_id"] = json!(root);
                            if let Some(depth) = payload.get("depth") {
                                if !depth.is_null() {
                                    task["depth"] = depth.clone();
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    match event.kind.as_str() {
        "task.created" => {
            if let Some(task_id) = &event.task_id {
                // Root payloads carry root_task_id=id/depth 0
                // and no parent key; child payloads carry the
                // full tree_fields. Neither carries the other's
                // budget/routing/repo shape: children inherit
                // the parent's repo (workspace attenuation) and
                // get caps from child.spawned/budget.allocated.
                let (parent, root, depth) = payload_tree_position(snapshot, payload, task_id);
                let inherited_repo = parent.as_str().and_then(|parent_id| {
                    snapshot["tasks"].as_array().and_then(|tasks| {
                        tasks
                            .iter()
                            .find(|t| t["task_id"].as_str() == Some(parent_id))
                            .map(|t| t["repo"].clone())
                    })
                });
                let budget = budget_value(payload.get("budget").unwrap_or(&Value::Null), 0.0, 0, 0);
                if let Some(tasks) = snapshot["tasks"].as_array_mut() {
                    if let Some(task) = find_mut(tasks, "task_id", task_id) {
                        // Idempotent re-fold / stub from an
                        // earlier child.spawned: fill what is
                        // still null, never reset state.
                        task["parent_task_id"] = parent.clone();
                        task["tree_id"] = json!(root);
                        task["depth"] = depth.clone();
                        for (field, value) in [
                            ("title", payload.get("title").cloned()),
                            ("mode", payload.get("workspace_mode").cloned()),
                            ("role", payload.get("role").cloned()),
                            ("spawn_seq", payload.get("spawn_seq").cloned()),
                        ] {
                            if task[field].is_null() {
                                if let Some(value) = value {
                                    task[field] = value;
                                }
                            }
                        }
                        if task["repo"].is_null() {
                            task["repo"] = payload
                                .get("repo_path")
                                .cloned()
                                .unwrap_or_else(|| inherited_repo.clone().unwrap_or(Value::Null));
                        }
                        if let Some(caps) = payload.get("budget") {
                            if !caps.is_null() {
                                set_budget_caps(&mut task["budget"], caps);
                            }
                        }
                    } else {
                        tasks.push(json!({
                            "task_id": task_id,
                            "parent_task_id": parent,
                            "tree_id": root,
                            "depth": depth,
                            "role": payload.get("role").cloned().unwrap_or(Value::Null),
                            "spawn_seq": payload.get("spawn_seq").cloned().unwrap_or(Value::Null),
                            "title": payload.get("title").cloned().unwrap_or(Value::Null),
                            "status": "queued",
                            "mode": payload.get("workspace_mode").cloned().unwrap_or(Value::Null),
                            "repo": payload.get("repo_path").cloned()
                                .unwrap_or_else(|| inherited_repo.unwrap_or(Value::Null)),
                            "budget": budget.clone(),
                        }));
                    }
                }
                ensure_tree(snapshot, &root);
                // The first run is created with the task; its
                // run.queued event follows and no-ops.
                if let Some(run_id) = &event.run_id {
                    let routing = payload.get("routing").cloned().unwrap_or(Value::Null);
                    if let Some(runs) = snapshot["runs"].as_array_mut() {
                        if let Some(run) = find_mut(runs, "run_id", run_id) {
                            if run["provider_alias"].is_null() {
                                run["provider_alias"] =
                                    routing.get("provider").cloned().unwrap_or(Value::Null);
                            }
                            if run["model_alias"].is_null() {
                                run["model_alias"] =
                                    routing.get("model").cloned().unwrap_or(Value::Null);
                            }
                        } else {
                            runs.push(json!({
                                "run_id": run_id,
                                "task_id": task_id,
                                "status": "queued",
                                "activity": "idle",
                                "provider_alias": routing.get("provider").cloned().unwrap_or(Value::Null),
                                "model_alias": routing.get("model").cloned().unwrap_or(Value::Null),
                                "branch": Value::Null,
                                "started_at_ms": Value::Null,
                                "budget": budget,
                                "running_tool_calls": 0,
                                "last_event_kind": "task.created",
                            }));
                        }
                    }
                }
            }
        }
        "child.spawned" => {
            // Ensure child task/tree/run presence idempotently
            // (a fold window may start after task.created),
            // then apply what only this event carries:
            // spawn_seq and the allocated budget caps.
            let child_id = payload["child_task_id"]
                .as_str()
                .map(|s| s.to_string())
                .or_else(|| event.task_id.clone());
            if let Some(child_id) = child_id {
                let (parent, root, depth) = payload_tree_position(snapshot, payload, &child_id);
                let inherited_repo = parent.as_str().and_then(|parent_id| {
                    snapshot["tasks"].as_array().and_then(|tasks| {
                        tasks
                            .iter()
                            .find(|t| t["task_id"].as_str() == Some(parent_id))
                            .map(|t| t["repo"].clone())
                    })
                });
                let allocated = payload.get("allocated_budget").cloned();
                if let Some(tasks) = snapshot["tasks"].as_array_mut() {
                    if let Some(task) = find_mut(tasks, "task_id", &child_id) {
                        task["parent_task_id"] = parent.clone();
                        task["tree_id"] = json!(root);
                        task["depth"] = depth.clone();
                        for (field, value) in [
                            ("title", payload.get("title").cloned()),
                            ("mode", payload.get("workspace_mode").cloned()),
                            ("role", payload.get("role").cloned()),
                            ("spawn_seq", payload.get("spawn_seq").cloned()),
                        ] {
                            if task[field].is_null() {
                                if let Some(value) = value {
                                    task[field] = value;
                                }
                            }
                        }
                        if task["repo"].is_null() {
                            if let Some(repo) = inherited_repo.clone() {
                                task["repo"] = repo;
                            }
                        }
                        if let Some(caps) = &allocated {
                            set_budget_caps(&mut task["budget"], caps);
                        }
                    } else {
                        let mut task = json!({
                            "task_id": child_id,
                            "parent_task_id": parent,
                            "tree_id": root,
                            "depth": depth,
                            "role": payload.get("role").cloned().unwrap_or(Value::Null),
                            "spawn_seq": payload.get("spawn_seq").cloned().unwrap_or(Value::Null),
                            "title": payload.get("title").cloned().unwrap_or(Value::Null),
                            "status": "queued",
                            "mode": payload.get("workspace_mode").cloned().unwrap_or(Value::Null),
                            "repo": inherited_repo.unwrap_or(Value::Null),
                            "budget": budget_value(&Value::Null, 0.0, 0, 0),
                        });
                        if let Some(caps) = &allocated {
                            set_budget_caps(&mut task["budget"], caps);
                        }
                        tasks.push(task);
                    }
                }
                ensure_tree(snapshot, &root);
                let child_run_id = payload["child_run_id"]
                    .as_str()
                    .map(|s| s.to_string())
                    .or_else(|| event.run_id.clone());
                if let Some(run_id) = child_run_id {
                    if let Some(runs) = snapshot["runs"].as_array_mut() {
                        if let Some(run) = find_mut(runs, "run_id", &run_id) {
                            if let Some(caps) = &allocated {
                                set_budget_caps(&mut run["budget"], caps);
                            }
                        } else {
                            let mut run = json!({
                                "run_id": run_id,
                                "task_id": child_id,
                                "status": "queued",
                                "activity": "idle",
                                "provider_alias": Value::Null,
                                "model_alias": Value::Null,
                                "branch": Value::Null,
                                "started_at_ms": Value::Null,
                                "budget": budget_value(&Value::Null, 0.0, 0, 0),
                                "running_tool_calls": 0,
                                "last_event_kind": "child.spawned",
                            });
                            if let Some(caps) = &allocated {
                                set_budget_caps(&mut run["budget"], caps);
                            }
                            runs.push(run);
                        }
                    }
                }
            }
        }
        "budget.allocated" | "budget.topped_up" => {
            // Allocation caps move task + non-terminal run
            // budget_json together in the store.
            let task_id = payload["task_id"]
                .as_str()
                .map(|s| s.to_string())
                .or_else(|| event.task_id.clone());
            if let (Some(task_id), Some(caps)) = (task_id, payload.get("allocated")) {
                if let Some(tasks) = snapshot["tasks"].as_array_mut() {
                    if let Some(task) = find_mut(tasks, "task_id", &task_id) {
                        set_budget_caps(&mut task["budget"], caps);
                    }
                }
                if let Some(runs) = snapshot["runs"].as_array_mut() {
                    for run in runs.iter_mut() {
                        if run["task_id"].as_str() == Some(task_id.as_str())
                            && !run_is_terminal(run["status"].as_str().unwrap_or(""))
                        {
                            set_budget_caps(&mut run["budget"], caps);
                        }
                    }
                }
            }
        }
        "run.queued" => {
            if let (Some(task_id), Some(run_id)) = (&event.task_id, &event.run_id) {
                let task_budget = snapshot["tasks"]
                    .as_array()
                    .and_then(|tasks| {
                        tasks
                            .iter()
                            .find(|t| t["task_id"].as_str() == Some(task_id))
                            .map(|t| t["budget"].clone())
                    })
                    .unwrap_or_else(|| budget_value(&Value::Null, 0.0, 0, 0));
                if let Some(runs) = snapshot["runs"].as_array_mut() {
                    if find_mut(runs, "run_id", run_id).is_none() {
                        runs.push(json!({
                            "run_id": run_id,
                            "task_id": task_id,
                            "status": "queued",
                            "activity": "idle",
                            "provider_alias": Value::Null,
                            "model_alias": Value::Null,
                            "branch": Value::Null,
                            "started_at_ms": Value::Null,
                            "budget": task_budget,
                            "running_tool_calls": 0,
                            "last_event_kind": "run.queued",
                        }));
                    }
                }
                if let Some(tasks) = snapshot["tasks"].as_array_mut() {
                    if let Some(task) = find_mut(tasks, "task_id", task_id) {
                        task["status"] = json!("queued");
                    }
                }
            }
        }
        "run.resumed" => {
            if let (Some(task_id), Some(run_id)) = (&event.task_id, &event.run_id) {
                // Cumulative usage seeds from the predecessor
                // run, matching the executor's durable budget.
                let seed = payload["resumed_from_run_id"].as_str().and_then(|from| {
                    snapshot["runs"].as_array().and_then(|runs| {
                        runs.iter()
                            .find(|r| r["run_id"].as_str() == Some(from))
                            .map(|r| {
                                (
                                    r["budget"]["estimated_cost_usd"].as_f64().unwrap_or(0.0),
                                    r["budget"]["input_tokens"].as_u64().unwrap_or(0),
                                    r["budget"]["output_tokens"].as_u64().unwrap_or(0),
                                )
                            })
                    })
                });
                if let Some(runs) = snapshot["runs"].as_array_mut() {
                    if find_mut(runs, "run_id", run_id).is_none() {
                        runs.push(json!({
                            "run_id": run_id,
                            "task_id": task_id,
                            "status": "queued",
                            "activity": "idle",
                            "provider_alias": payload.get("provider_alias").cloned().unwrap_or(Value::Null),
                            "model_alias": payload.get("model_alias").cloned().unwrap_or(Value::Null),
                            "branch": Value::Null,
                            "started_at_ms": Value::Null,
                            "budget": budget_value(
                                payload.get("budget").unwrap_or(&Value::Null),
                                seed.map(|s| s.0).unwrap_or(0.0),
                                seed.map(|s| s.1).unwrap_or(0),
                                seed.map(|s| s.2).unwrap_or(0),
                            ),
                            "running_tool_calls": 0,
                            "last_event_kind": "run.resumed",
                        }));
                    }
                }
                if let Some(tasks) = snapshot["tasks"].as_array_mut() {
                    if let Some(task) = find_mut(tasks, "task_id", task_id) {
                        task["status"] = json!("queued");
                    }
                }
            }
        }
        "run.claimed" | "run.status_changed" | "run.finished" | "run.cancelled"
        | "run.interrupted" => {
            if let Some(run_id) = &event.run_id {
                let new_status = payload["new_status"].as_str().map(|s| s.to_string());
                if let Some(new_status) = new_status {
                    if let Some(runs) = snapshot["runs"].as_array_mut() {
                        if let Some(run) = find_mut(runs, "run_id", run_id) {
                            run["status"] = json!(new_status);
                            if let Some(started) = payload.get("started_at_ms") {
                                if !started.is_null() && run["started_at_ms"].is_null() {
                                    run["started_at_ms"] = started.clone();
                                }
                            }
                        }
                    }
                    if let Some(task_id) = &event.task_id {
                        if let Some(tasks) = snapshot["tasks"].as_array_mut() {
                            if let Some(task) = find_mut(tasks, "task_id", task_id) {
                                task["status"] = json!(derive_task_status_fold(&new_status));
                            }
                        }
                    }
                }
            }
        }
        "run.workspace_prepared" => {
            if let Some(run_id) = &event.run_id {
                if let Some(runs) = snapshot["runs"].as_array_mut() {
                    if let Some(run) = find_mut(runs, "run_id", run_id) {
                        if let Some(branch) = payload.get("branch_name") {
                            run["branch"] = branch.clone();
                        }
                    }
                }
            }
        }
        "inference.attempt" | "inference.finished" | "message.assistant" => {
            if let Some(run_id) = &event.run_id {
                let mut task_id: Option<String> = None;
                if let Some(runs) = snapshot["runs"].as_array_mut() {
                    if let Some(run) = find_mut(runs, "run_id", run_id) {
                        task_id = run["task_id"].as_str().map(|s| s.to_string());
                        if let Some(provider) = payload.get("provider_entry") {
                            if !provider.is_null() {
                                run["provider_alias"] = provider.clone();
                            }
                        }
                        if let Some(model) = payload.get("model") {
                            if !model.is_null() {
                                run["model_alias"] = model.clone();
                            }
                        }
                        // Usage truth (executor): cost accrues
                        // from succeeded attempts, tokens from
                        // the finished inference.
                        let caps = run["budget"].clone();
                        let mut cost = caps["estimated_cost_usd"].as_f64().unwrap_or(0.0);
                        let mut input = caps["input_tokens"].as_u64().unwrap_or(0);
                        let mut output = caps["output_tokens"].as_u64().unwrap_or(0);
                        if event.kind == "inference.attempt"
                            && payload["outcome"].as_str() == Some("Succeeded")
                        {
                            cost += payload["estimated_cost_usd"].as_f64().unwrap_or(0.0);
                        }
                        if event.kind == "inference.finished" {
                            input += payload["prompt_tokens"].as_u64().unwrap_or(0);
                            output += payload["completion_tokens"].as_u64().unwrap_or(0);
                        }
                        run["budget"] = budget_value(&caps, cost, input, output);
                    }
                }
                if let Some(task_id) = task_id {
                    refresh_task_budget(snapshot, &task_id);
                }
            }
        }
        "tool.started" => {
            if let Some(run_id) = &event.run_id {
                if let Some(runs) = snapshot["runs"].as_array_mut() {
                    if let Some(run) = find_mut(runs, "run_id", run_id) {
                        let n = run["running_tool_calls"].as_i64().unwrap_or(0);
                        run["running_tool_calls"] = json!(n + 1);
                    }
                }
            }
        }
        "tool.finished" | "tool.denied" | "tool.interrupted_unknown" => {
            if let Some(run_id) = &event.run_id {
                if let Some(runs) = snapshot["runs"].as_array_mut() {
                    if let Some(run) = find_mut(runs, "run_id", run_id) {
                        let n = run["running_tool_calls"].as_i64().unwrap_or(0);
                        run["running_tool_calls"] = json!((n - 1).max(0));
                    }
                }
            }
            // A denial is also an approval decision.
            if event.kind == "tool.denied" {
                if let Some(approval_id) = payload["approval_id"].as_str() {
                    if let Some(approvals) = snapshot["approvals"].as_array_mut() {
                        remove_where(approvals, "approval_id", approval_id);
                    }
                }
            }
        }
        "tool.approval_requested" => {
            if let Some(approval_id) = payload["approval_id"].as_str() {
                if let Some(approvals) = snapshot["approvals"].as_array_mut() {
                    if find_mut(approvals, "approval_id", approval_id).is_none() {
                        approvals.push(json!({
                            "approval_id": approval_id,
                            "task_id": event.task_id,
                            "run_id": event.run_id,
                            "kind": payload.get("kind").cloned().unwrap_or(Value::Null),
                            "summary": payload.get("summary").cloned().unwrap_or(Value::Null),
                            "risk": payload.get("risk").cloned()
                                .unwrap_or_else(|| payload.get("kind").cloned().unwrap_or(Value::Null)),
                            "scope": payload.get("requested_scope").cloned().unwrap_or(json!({})),
                            "expires_at_ms": payload.get("expires_at_ms").cloned().unwrap_or(Value::Null),
                            "status": "pending",
                        }));
                    }
                }
            }
        }
        "tool.approved" | "approval.expired" | "approval.cancelled" => {
            if let Some(approval_id) = payload["approval_id"].as_str() {
                if let Some(approvals) = snapshot["approvals"].as_array_mut() {
                    remove_where(approvals, "approval_id", approval_id);
                }
            }
        }
        "grant.created" => {
            if let Some(grant_id) = payload["grant_id"].as_str() {
                // Checkout grants persist task/run NULL and
                // task grants persist run NULL, even though
                // the event names the creating task/run.
                let grant_for = payload["grant_for"].as_str();
                let checkout = grant_for == Some("checkout");
                let task_scoped = checkout || grant_for == Some("task");
                if let Some(grants) = snapshot["grants"].as_array_mut() {
                    if find_mut(grants, "grant_id", grant_id).is_none() {
                        grants.push(json!({
                            "grant_id": grant_id,
                            "task_id": if checkout { Value::Null } else { json!(event.task_id) },
                            "run_id": if task_scoped { Value::Null } else { json!(event.run_id) },
                            "scope": payload.get("scope").cloned().unwrap_or(json!({})),
                            "source": payload.get("source").cloned().unwrap_or(Value::Null),
                            "expires_at_ms": payload.get("expires_at_ms").cloned().unwrap_or(Value::Null),
                        }));
                    }
                }
            }
        }
        "grant.inherited" => {
            // Task-bound inherited grant (run NULL, source
            // `inherited`), emitted inside the spawn
            // transaction before task.created.
            if let Some(grant_id) = payload["grant_id"].as_str() {
                if let Some(grants) = snapshot["grants"].as_array_mut() {
                    if find_mut(grants, "grant_id", grant_id).is_none() {
                        grants.push(json!({
                            "grant_id": grant_id,
                            "task_id": event.task_id,
                            "run_id": Value::Null,
                            "scope": payload.get("scope").cloned().unwrap_or(json!({})),
                            "source": "inherited",
                            "expires_at_ms": payload.get("expires_at_ms").cloned().unwrap_or(Value::Null),
                        }));
                    }
                }
            }
        }
        "grant.revoked" | "grant.expired" | "grant.inheritance_void" => {
            if let Some(grant_id) = payload["grant_id"].as_str() {
                if let Some(grants) = snapshot["grants"].as_array_mut() {
                    remove_where(grants, "grant_id", grant_id);
                }
            }
        }
        "grant.expiry_extended" => {
            if let Some(grant_id) = payload["grant_id"].as_str() {
                if let Some(grants) = snapshot["grants"].as_array_mut() {
                    if let Some(grant) = find_mut(grants, "grant_id", grant_id) {
                        grant["expires_at_ms"] =
                            payload.get("expires_at_ms").cloned().unwrap_or(Value::Null);
                    }
                }
            }
        }
        "process.spawned" => {
            if let Some(process_id) = payload["process_id"].as_str() {
                if let Some(processes) = snapshot["processes"].as_array_mut() {
                    if find_mut(processes, "process_id", process_id).is_none() {
                        processes.push(json!({
                            "process_id": process_id,
                            "run_id": event.run_id,
                            "task_id": event.task_id,
                            "status": "running",
                            "required": payload.get("required_for_completion").cloned().unwrap_or(json!(false)),
                            "purpose": payload.get("purpose").cloned().unwrap_or(Value::Null),
                        }));
                    }
                }
            }
        }
        "process.exited" | "process.killed" | "process.interrupted_unknown" => {
            if let Some(process_id) = payload["process_id"].as_str() {
                let status = if event.kind == "process.killed" {
                    "killed"
                } else if event.kind == "process.interrupted_unknown" {
                    "interrupted_unknown"
                } else if payload.get("error").is_some() {
                    "failed"
                } else {
                    "exited"
                };
                if let Some(processes) = snapshot["processes"].as_array_mut() {
                    if let Some(process) = find_mut(processes, "process_id", process_id) {
                        process["status"] = json!(status);
                    } else {
                        // Spawn-failure shape: exited without a
                        // prior spawned event in the fold window.
                        processes.push(json!({
                            "process_id": process_id,
                            "run_id": event.run_id,
                            "task_id": event.task_id,
                            "status": status,
                            "required": payload.get("required_for_completion").cloned().unwrap_or(json!(false)),
                            "purpose": payload.get("purpose").cloned().unwrap_or(Value::Null),
                        }));
                    }
                }
            }
        }
        "view.registered" => {
            if let Some(view_id) = payload["view_id"].as_str() {
                let version = payload["version"].as_i64().unwrap_or(0);
                if let Some(views) = snapshot["views"].as_array_mut() {
                    if let Some(view) = find_mut(views, "view_id", view_id) {
                        view["name"] = payload.get("name").cloned().unwrap_or(Value::Null);
                        view["author"] = payload.get("author").cloned().unwrap_or(Value::Null);
                        view["contract_version"] =
                            payload.get("contract_version").cloned().unwrap_or(json!(1));
                        view["capabilities"] =
                            payload.get("capabilities").cloned().unwrap_or(json!([]));
                        view["latest_version"] = json!(version);
                        view["retired"] = json!(false);
                        if let Some(pinned) = payload.get("pinned_version") {
                            view["pinned_version"] = pinned.clone();
                        }
                    } else {
                        views.push(json!({
                            "view_id": view_id,
                            "name": payload.get("name").cloned().unwrap_or(Value::Null),
                            "author": payload.get("author").cloned().unwrap_or(Value::Null),
                            "contract_version": payload.get("contract_version").cloned().unwrap_or(json!(1)),
                            "capabilities": payload.get("capabilities").cloned().unwrap_or(json!([])),
                            "pinned_version": payload.get("pinned_version").cloned().unwrap_or(Value::Null),
                            "latest_version": version,
                            "retired": false,
                        }));
                        views.sort_by(|a, b| a["view_id"].as_str().cmp(&b["view_id"].as_str()));
                    }
                }
            }
        }
        "view.pinned" | "view.patched" | "view.patch_rolled_back" => {
            if let Some(view_id) = payload["view_id"].as_str() {
                let version = payload["version"]
                    .as_i64()
                    .or_else(|| payload["to_version"].as_i64());
                if let Some(views) = snapshot["views"].as_array_mut() {
                    if let Some(view) = find_mut(views, "view_id", view_id) {
                        if let Some(version) = version {
                            view["pinned_version"] = json!(version);
                            let latest = view["latest_version"].as_i64().unwrap_or(0);
                            if version > latest {
                                view["latest_version"] = json!(version);
                            }
                        }
                        if event.kind == "view.patched" {
                            if let Some(caps) = payload.get("capabilities") {
                                view["capabilities"] = caps.clone();
                            }
                            if let Some(author) = payload.get("author") {
                                view["author"] = author.clone();
                            }
                            if let Some(name) = payload.get("name") {
                                view["name"] = name.clone();
                            }
                        }
                    }
                }
            }
        }
        "view.retired" => {
            if let Some(view_id) = payload["view_id"].as_str() {
                if let Some(views) = snapshot["views"].as_array_mut() {
                    if let Some(view) = find_mut(views, "view_id", view_id) {
                        view["retired"] = json!(true);
                    }
                }
            }
        }
        // view.patch_proposed and everything else: seq (and
        // last_event_kind) already advanced; no snapshot field
        // changes. Unknown kinds are ignored by design.
        _ => {}
    }
    recompute_activities(snapshot);
}

/// An empty contract-v1 snapshot at seq 0: the fold seed for
/// replay from the beginning of the log.
pub fn empty_snapshot() -> Value {
    json!({
        "contract_version": VIEW_CONTRACT_VERSION,
        "seq": 0,
        "taken_at_ms": 0,
        "trees": [],
        "tasks": [],
        "runs": [],
        "approvals": [],
        "grants": [],
        "processes": [],
        "views": [],
        "messages": [],
    })
}

// ---- store integration: registry, patches, sessions, snapshot ----

fn validation(errors: Vec<String>) -> StoreError {
    StoreError::Validation(errors.join("; "))
}

fn view_record_from_row(row: &rusqlite::Row) -> rusqlite::Result<ViewRecord> {
    let capabilities: Vec<String> =
        serde_json::from_str(&row.get::<_, String>("capabilities_json")?).unwrap_or_default();
    let binding: Value =
        serde_json::from_str(&row.get::<_, String>("binding_json")?).unwrap_or_else(|_| json!({}));
    Ok(ViewRecord {
        view_id: row.get("view_id")?,
        name: row.get("name")?,
        description: row.get("description")?,
        author: row.get("author")?,
        contract_version: row.get("contract_version")?,
        capabilities,
        binding,
        entry: row.get("entry")?,
        pinned_version: row.get("pinned_version")?,
        latest_version: row.get("latest_version")?,
        retired: row.get::<_, i64>("retired")? != 0,
        created_at_ms: row.get("created_at_ms")?,
        updated_at_ms: row.get("updated_at_ms")?,
    })
}

fn view_version_from_row(row: &rusqlite::Row) -> rusqlite::Result<ViewVersionRecord> {
    let manifest: ViewManifest = serde_json::from_str(&row.get::<_, String>("manifest_json")?)
        .unwrap_or(ViewManifest {
            view_id: row.get("view_id")?,
            name: String::new(),
            description: String::new(),
            author: String::new(),
            contract_version: VIEW_CONTRACT_VERSION,
            capabilities: vec!["read".to_string()],
            binding: json!({}),
            entry: default_entry(),
        });
    let components: Vec<ViewComponent> =
        serde_json::from_str(&row.get::<_, String>("components_json")?).unwrap_or_default();
    let skin: Value =
        serde_json::from_str(&row.get::<_, String>("skin_json")?).unwrap_or_else(|_| json!({}));
    Ok(ViewVersionRecord {
        view_id: row.get("view_id")?,
        version: row.get("version")?,
        manifest,
        components,
        skin,
        bundle_hash: row.get("bundle_hash")?,
        artifact_id: row.get("artifact_id")?,
        byte_len: row.get("byte_len")?,
        author: row.get("author")?,
        created_at_ms: row.get("created_at_ms")?,
        event_seq: row.get("event_seq")?,
    })
}

fn view_patch_from_row(row: &rusqlite::Row) -> rusqlite::Result<ViewPatchRecord> {
    Ok(ViewPatchRecord {
        patch_id: row.get("patch_id")?,
        view_id: row.get("view_id")?,
        base_version: row.get("base_version")?,
        description: row.get("description")?,
        author: row.get("author")?,
        task_id: row.get("task_id")?,
        status: row.get("status")?,
        applied_version: row.get("applied_version")?,
        diff: serde_json::from_str(&row.get::<_, String>("diff_json")?)
            .unwrap_or_else(|_| json!({})),
        bundle_hash: row.get("bundle_hash")?,
        artifact_id: row.get("artifact_id")?,
        created_at_ms: row.get("created_at_ms")?,
        applied_at_ms: row.get("applied_at_ms")?,
        event_seq: row.get("event_seq")?,
    })
}

fn view_session_from_row(row: &rusqlite::Row) -> rusqlite::Result<ViewSessionRecord> {
    Ok(ViewSessionRecord {
        session_id: row.get("session_id")?,
        view_id: row.get("view_id")?,
        version: row.get("version")?,
        capabilities: serde_json::from_str(&row.get::<_, String>("capabilities_json")?)
            .unwrap_or_default(),
        operator: row.get("operator")?,
        created_at_ms: row.get("created_at_ms")?,
        expires_at_ms: row.get("expires_at_ms")?,
        revoked_at_ms: row.get("revoked_at_ms")?,
    })
}

fn get_view_tx(tx: &Transaction, view_id: &str) -> StoreResult<Option<ViewRecord>> {
    Ok(tx
        .query_row(
            "SELECT * FROM views WHERE view_id = ?1",
            params![view_id],
            view_record_from_row,
        )
        .optional()?)
}

fn get_view_version_tx(
    tx: &Transaction,
    view_id: &str,
    version: i64,
) -> StoreResult<Option<ViewVersionRecord>> {
    Ok(tx
        .query_row(
            "SELECT * FROM view_versions WHERE view_id = ?1 AND version = ?2",
            params![view_id, version],
            view_version_from_row,
        )
        .optional()?)
}

fn author_task_id(author: &str) -> Option<&str> {
    author.strip_prefix("agent:").filter(|id| !id.is_empty())
}

/// Three-way merge for rebase apply: `base` is what the patch
/// was authored against, `current` is the pinned bundle now,
/// `patch` is the proposed bundle. Caller has already checked
/// component/skin/file/manifest overlap; this merges the
/// non-overlapping changes so intervening work survives.
fn merge_bundles(base: &ViewBundle, current: &ViewBundle, patch: &ViewBundle) -> ViewBundle {
    let base_by: BTreeMap<&str, &ViewComponent> =
        base.components.iter().map(|c| (c.id.as_str(), c)).collect();
    let patch_by: BTreeMap<&str, &ViewComponent> = patch
        .components
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();
    let mut components: Vec<ViewComponent> = Vec::new();
    for component in &current.components {
        match (
            base_by.get(component.id.as_str()),
            patch_by.get(component.id.as_str()),
        ) {
            // Removed by the patch.
            (Some(_), None) => {}
            // Changed by the patch (and not intervening-changed,
            // per the overlap check): take the patch's version.
            (Some(base_c), Some(patch_c)) if base_c != patch_c => {
                components.push((*patch_c).clone())
            }
            _ => components.push(component.clone()),
        }
    }
    for component in &patch.components {
        if !base_by.contains_key(component.id.as_str())
            && !components.iter().any(|c| c.id == component.id)
        {
            components.push(component.clone());
        }
    }
    // Skin: token-level three-way.
    let mut skin = current.skin.as_object().cloned().unwrap_or_default();
    let base_skin = base.skin.as_object().cloned().unwrap_or_default();
    let patch_skin = patch.skin.as_object().cloned().unwrap_or_default();
    for (token, value) in &patch_skin {
        if base_skin.get(token) != Some(value) {
            skin.insert(token.clone(), value.clone());
        }
    }
    for token in base_skin.keys() {
        if !patch_skin.contains_key(token) {
            skin.remove(token);
        }
    }
    // Files: patch's set wins only if the patch changed files.
    let files = if patch.files != base.files {
        patch.files.clone()
    } else {
        current.files.clone()
    };
    // Manifest: per-field three-way; author is the patch's.
    let mut manifest = current.manifest.clone();
    if patch.manifest.name != base.manifest.name {
        manifest.name = patch.manifest.name.clone();
    }
    if patch.manifest.description != base.manifest.description {
        manifest.description = patch.manifest.description.clone();
    }
    if patch.manifest.entry != base.manifest.entry {
        manifest.entry = patch.manifest.entry.clone();
    }
    if patch.manifest.binding != base.manifest.binding {
        manifest.binding = patch.manifest.binding.clone();
    }
    if patch.manifest.capabilities != base.manifest.capabilities {
        manifest.capabilities = patch.manifest.capabilities.clone();
    }
    manifest.author = patch.manifest.author.clone();
    ViewBundle {
        manifest,
        components,
        skin: Value::Object(skin),
        files,
    }
}

/// Overlap check for rebase: ids/tokens/paths/fields both the
/// intervening versions (base -> current) and the patch
/// (base -> patch) changed. Non-empty means conflict.
fn rebase_conflicts(base: &ViewBundle, current: &ViewBundle, patch: &ViewBundle) -> Vec<String> {
    let mut conflicts = Vec::new();
    let intervening =
        changed_component_ids(&diff_components(&base.components, &current.components));
    let patch_changed =
        changed_component_ids(&diff_components(&base.components, &patch.components));
    for id in intervening.intersection(&patch_changed) {
        conflicts.push(format!("component `{id}`"));
    }
    let skin_tokens = |diff: &Value| -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for key in ["added_tokens", "removed_tokens", "changed_tokens"] {
            if let Some(items) = diff[key].as_array() {
                for item in items {
                    if let Some(token) = item.as_str() {
                        set.insert(token.to_string());
                    }
                }
            }
        }
        set
    };
    let intervening_skin = skin_tokens(&skin_token_diff(&base.skin, &current.skin));
    let patch_skin = skin_tokens(&skin_token_diff(&base.skin, &patch.skin));
    for token in intervening_skin.intersection(&patch_skin) {
        conflicts.push(format!("skin token `{token}`"));
    }
    let file_paths = |diff: &Value| -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for key in ["added", "removed", "changed"] {
            if let Some(items) = diff[key].as_array() {
                for item in items {
                    if let Some(path) = item.as_str() {
                        set.insert(path.to_string());
                    }
                }
            }
        }
        set
    };
    let intervening_files = file_paths(&file_diff(&base.files, &current.files));
    let patch_files = file_paths(&file_diff(&base.files, &patch.files));
    for path in intervening_files.intersection(&patch_files) {
        conflicts.push(format!("file `{path}`"));
    }
    if current.manifest.binding != base.manifest.binding
        && patch.manifest.binding != base.manifest.binding
        && patch.manifest.binding != current.manifest.binding
    {
        conflicts.push("manifest binding".to_string());
    }
    if current.manifest.capabilities != base.manifest.capabilities
        && patch.manifest.capabilities != base.manifest.capabilities
        && patch.manifest.capabilities != current.manifest.capabilities
    {
        conflicts.push("manifest capabilities".to_string());
    }
    conflicts
}

impl KernelStore {
    /// Write bundle bytes content-addressed (pre-lock, like
    /// `create_artifact`) after refusing secret-like content:
    /// a bundle that redaction would alter is rejected named,
    /// never silently rewritten, so hash and served bytes
    /// always agree.
    fn stage_bundle_artifact(&self, bundle: &ViewBundle) -> StoreResult<(String, String, Vec<u8>)> {
        let bytes = bundle.canonical_bytes();
        let text = String::from_utf8_lossy(&bytes);
        if self.redactor().redact(&text) != text {
            return Err(StoreError::Validation(
                "bundle contains secret-like content; view bundles carry no secrets".to_string(),
            ));
        }
        let hash = sha256_hex(&bytes);
        let rel = format!("artifacts/sha256/{}/{}", &hash[..2], hash);
        let abs = self.home().join(&rel);
        if let Some(parent) = abs.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| StoreError::Other(anyhow::Error::from(e)))?;
        }
        if !abs.exists() {
            let tmp = abs.with_extension(format!("tmp{}", std::process::id()));
            std::fs::write(&tmp, &bytes).map_err(|e| StoreError::Other(anyhow::Error::from(e)))?;
            set_owner_only(&tmp);
            let _ = std::fs::rename(&tmp, &abs);
            let _ = std::fs::remove_file(&tmp);
        }
        Ok((hash, rel, bytes))
    }

    /// Artifact row for a staged bundle inside the registry
    /// transaction (kind `view_bundle`, deduped by hash), so
    /// registry row + artifact + event commit atomically.
    fn insert_bundle_artifact_tx(
        &self,
        tx: &Transaction,
        bundle: &ViewBundle,
        hash: &str,
        rel: &str,
        byte_len: usize,
        summary: &str,
    ) -> StoreResult<String> {
        if let Some(existing) = tx
            .query_row(
                "SELECT id FROM artifacts WHERE kind = 'view_bundle' AND sha256 = ?1 ORDER BY created_at_ms LIMIT 1",
                params![hash],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            return Ok(existing);
        }
        let task_id = author_task_id(&bundle.manifest.author).filter(|id| {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM tasks WHERE id = ?1)",
                params![id],
                |row| row.get::<_, bool>(0),
            )
            .unwrap_or(false)
        });
        let id = new_id("artifact");
        tx.execute(
            "INSERT INTO artifacts(id, task_id, run_id, kind, media_type, sha256, byte_len, storage_path, summary, metadata_json, created_at_ms)
             VALUES(?1, ?2, NULL, 'view_bundle', 'application/json', ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                task_id,
                hash,
                byte_len as i64,
                rel,
                self.redactor().redact(summary),
                json!({
                    "view_id": bundle.manifest.view_id,
                    "author": bundle.manifest.author,
                    "redaction": "checked_clean",
                })
                .to_string(),
                now_ms()
            ],
        )?;
        Ok(id)
    }

    fn read_bundle_artifact_tx(
        &self,
        tx: &Transaction,
        artifact_id: &str,
    ) -> StoreResult<ViewBundle> {
        let storage_path: String = tx
            .query_row(
                "SELECT storage_path FROM artifacts WHERE id = ?1",
                params![artifact_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("artifact {artifact_id}")))?;
        let root = self.home().join("artifacts");
        let abs = self.home().join(&storage_path);
        let canonical_root = root
            .canonicalize()
            .map_err(|e| StoreError::Other(anyhow::Error::from(e)))?;
        let canonical = abs
            .canonicalize()
            .map_err(|e| StoreError::Other(anyhow::Error::from(e)))?;
        if !canonical.starts_with(&canonical_root) {
            return Err(StoreError::Conflict(
                "artifact path escapes artifact root".into(),
            ));
        }
        let bytes =
            std::fs::read(&canonical).map_err(|e| StoreError::Other(anyhow::Error::from(e)))?;
        serde_json::from_slice(&bytes).map_err(|e| {
            StoreError::Other(anyhow::anyhow!(
                "view bundle artifact {artifact_id} corrupt: {e}"
            ))
        })
    }

    fn bundle_for_version_tx(
        &self,
        tx: &Transaction,
        view_id: &str,
        version: i64,
    ) -> StoreResult<ViewBundle> {
        let record = get_view_version_tx(tx, view_id, version)?
            .ok_or_else(|| StoreError::NotFound(format!("view {view_id} version {version}")))?;
        match &record.artifact_id {
            Some(artifact_id) => self.read_bundle_artifact_tx(tx, artifact_id),
            None => Ok(ViewBundle {
                manifest: record.manifest,
                components: record.components,
                skin: record.skin,
                files: Vec::new(),
            }),
        }
    }

    fn check_capability_widening(
        previous: Option<&ViewManifest>,
        next: &ViewManifest,
        confirm: bool,
        context: &str,
    ) -> StoreResult<()> {
        let diff = capability_diff(previous, next);
        let widening = diff["widening"].as_array().cloned().unwrap_or_default();
        if !widening.is_empty() && !confirm {
            let names: Vec<&str> = widening.iter().filter_map(|v| v.as_str()).collect();
            return Err(StoreError::Validation(format!(
                "{context}: capability widening ({}) requires explicit operator confirmation at pin time; never silent",
                names.join(", ")
            )));
        }
        Ok(())
    }

    /// Register a bundle as a new version of its view (version
    /// 1 for a new view_id). `pin` moves the pin to the new
    /// version in the same transaction; capability widening
    /// past the currently pinned manifest requires
    /// `confirm_capability_widening`. Registering a retired
    /// view revives it. Events: `view.registered`, plus
    /// `view.pinned` when the pin is set/moved.
    pub fn register_view(
        &self,
        bundle: &ViewBundle,
        actor: &str,
        pin: bool,
        confirm_capability_widening: bool,
        max_bytes: usize,
    ) -> StoreResult<ViewRecord> {
        self.register_view_inner(
            bundle,
            actor,
            pin,
            false,
            confirm_capability_widening,
            max_bytes,
        )
    }

    /// Idempotent builtin registration (spec §4.4): registers
    /// the shipped bundle as a new version only if its hash
    /// differs from the latest version, and pins only if no
    /// pin exists — an operator pin (including operator-
    /// patched versions) survives a binary upgrade.
    pub fn ensure_builtin_view(
        &self,
        bundle: &ViewBundle,
        max_bytes: usize,
    ) -> StoreResult<ViewRecord> {
        self.ensure_writable()?;
        // Pin policy: an operator-patched pin survives a binary
        // upgrade; a pin still on a builtin-authored version moves
        // to the new builtin, or shipped ui fixes would register
        // silently behind the old pin and never reach the operator
        // (the "is it cached?" failure). Cache-busting is the pin.
        let mut move_pin = false;
        {
            let conn = self.lock();
            if let Some(existing) = conn
                .query_row(
                    "SELECT * FROM views WHERE view_id = ?1",
                    params![bundle.manifest.view_id],
                    view_record_from_row,
                )
                .optional()?
            {
                let latest_hash: Option<String> = conn
                    .query_row(
                        "SELECT bundle_hash FROM view_versions WHERE view_id = ?1 AND version = ?2",
                        params![existing.view_id, existing.latest_version],
                        |row| row.get(0),
                    )
                    .optional()?;
                if latest_hash.as_deref() == Some(bundle.bundle_hash().as_str())
                    && !existing.retired
                {
                    return Ok(existing);
                }
                if let Some(pinned) = existing.pinned_version {
                    let pinned_author: Option<String> = conn
                        .query_row(
                            "SELECT author FROM view_versions WHERE view_id = ?1 AND version = ?2",
                            params![existing.view_id, pinned],
                            |row| row.get(0),
                        )
                        .optional()?;
                    move_pin = pinned_author.as_deref() == Some("builtin");
                }
            }
        }
        self.register_view_inner(bundle, "builtin", move_pin, true, false, max_bytes)
    }

    fn register_view_inner(
        &self,
        bundle: &ViewBundle,
        actor: &str,
        pin: bool,
        pin_if_absent: bool,
        confirm_capability_widening: bool,
        max_bytes: usize,
    ) -> StoreResult<ViewRecord> {
        self.ensure_writable()?;
        if actor.trim().is_empty() {
            return Err(StoreError::Validation("actor must be named".to_string()));
        }
        let (hash, rel, bytes) = self.stage_bundle_artifact(bundle)?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let existing = get_view_tx(&tx, &bundle.manifest.view_id)?;
        let previous_manifest = match &existing {
            Some(view) => {
                get_view_version_tx(&tx, &view.view_id, view.latest_version)?.map(|v| v.manifest)
            }
            None => None,
        };
        validate_bundle(bundle, max_bytes, previous_manifest.as_ref()).map_err(validation)?;
        let version = existing.as_ref().map(|v| v.latest_version + 1).unwrap_or(1);
        let previous_pinned = existing.as_ref().and_then(|v| v.pinned_version);
        let move_pin = pin || (pin_if_absent && previous_pinned.is_none());
        if move_pin {
            if let Some(pinned) = previous_pinned {
                let pinned_manifest =
                    get_view_version_tx(&tx, &bundle.manifest.view_id, pinned)?.map(|v| v.manifest);
                Self::check_capability_widening(
                    pinned_manifest.as_ref(),
                    &bundle.manifest,
                    confirm_capability_widening,
                    "register_view pin",
                )?;
            }
        }
        let artifact_id = self.insert_bundle_artifact_tx(
            &tx,
            bundle,
            &hash,
            &rel,
            bytes.len(),
            &format!("view bundle {} v{}", bundle.manifest.view_id, version),
        )?;
        let now = now_ms();
        let pinned_version = if move_pin {
            Some(version)
        } else {
            previous_pinned
        };
        tx.execute(
            "INSERT INTO views(view_id, name, description, author, contract_version, capabilities_json, binding_json, entry, pinned_version, latest_version, retired, created_at_ms, updated_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?11)
             ON CONFLICT(view_id) DO UPDATE SET
               name = excluded.name, description = excluded.description,
               author = excluded.author, contract_version = excluded.contract_version,
               capabilities_json = excluded.capabilities_json,
               binding_json = excluded.binding_json, entry = excluded.entry,
               pinned_version = excluded.pinned_version,
               latest_version = excluded.latest_version, retired = 0,
               updated_at_ms = excluded.updated_at_ms",
            params![
                bundle.manifest.view_id,
                self.redactor().redact(&bundle.manifest.name),
                self.redactor().redact(&bundle.manifest.description),
                bundle.manifest.author,
                bundle.manifest.contract_version,
                serde_json::to_string(&bundle.manifest.capabilities).unwrap_or_else(|_| "[]".into()),
                bundle.manifest.binding.to_string(),
                bundle.manifest.entry,
                pinned_version,
                version,
                now
            ],
        )?;
        let event_task_id = author_task_id(&bundle.manifest.author).filter(|id| {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM tasks WHERE id = ?1)",
                params![id],
                |row| row.get::<_, bool>(0),
            )
            .unwrap_or(false)
        });
        let seq = self.append_event_tx(
            &tx,
            event_task_id,
            None,
            "view.registered",
            "operator",
            Some(actor),
            json!({
                "view_id": bundle.manifest.view_id,
                "version": version,
                "name": bundle.manifest.name,
                "author": bundle.manifest.author,
                "contract_version": bundle.manifest.contract_version,
                "capabilities": bundle.manifest.capabilities,
                "bundle_hash": hash,
                "artifact_id": artifact_id,
                "pinned_version": pinned_version,
                "previous_pinned_version": previous_pinned,
            }),
        )?;
        tx.execute(
            "INSERT INTO view_versions(view_id, version, manifest_json, components_json, skin_json, bundle_hash, artifact_id, byte_len, author, created_at_ms, event_seq)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                bundle.manifest.view_id,
                version,
                serde_json::to_string(&bundle.manifest).unwrap_or_default(),
                serde_json::to_string(&bundle.components).unwrap_or_default(),
                bundle.skin.to_string(),
                hash,
                artifact_id,
                bytes.len() as i64,
                bundle.manifest.author,
                now,
                seq
            ],
        )?;
        if move_pin && previous_pinned != Some(version) {
            self.append_event_tx(
                &tx,
                None,
                None,
                "view.pinned",
                "operator",
                Some(actor),
                json!({
                    "view_id": bundle.manifest.view_id,
                    "version": version,
                    "previous_pinned_version": previous_pinned,
                }),
            )?;
        }
        let record = get_view_tx(&tx, &bundle.manifest.view_id)?.expect("just registered");
        tx.commit()?;
        Ok(record)
    }

    pub fn get_view(&self, view_id: &str) -> StoreResult<Option<ViewRecord>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM views WHERE view_id = ?1",
                params![view_id],
                view_record_from_row,
            )
            .optional()?)
    }

    pub fn list_views(&self, include_retired: bool) -> StoreResult<Vec<ViewRecord>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT * FROM views WHERE (?1 OR retired = 0) ORDER BY view_id")?;
        let rows = stmt.query_map(params![include_retired as i64], view_record_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_view_version(
        &self,
        view_id: &str,
        version: i64,
    ) -> StoreResult<Option<ViewVersionRecord>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM view_versions WHERE view_id = ?1 AND version = ?2",
                params![view_id, version],
                view_version_from_row,
            )
            .optional()?)
    }

    pub fn list_view_versions(&self, view_id: &str) -> StoreResult<Vec<ViewVersionRecord>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT * FROM view_versions WHERE view_id = ?1 ORDER BY version")?;
        let rows = stmt.query_map(params![view_id], view_version_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Full bundle for a version (pinned when `version` is
    /// None), reconstructed from the content-addressed
    /// artifact. Retired views refuse serving: callers that
    /// need history use `get_view_version` + artifact read.
    pub fn get_view_bundle(
        &self,
        view_id: &str,
        version: Option<i64>,
    ) -> StoreResult<Option<ViewBundle>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let Some(view) = get_view_tx(&tx, view_id)? else {
            return Ok(None);
        };
        if view.retired {
            return Err(StoreError::InvalidTransition(format!(
                "view {view_id} is retired; serving refused"
            )));
        }
        let version = match version.or(view.pinned_version) {
            Some(v) => v,
            None => return Ok(None),
        };
        Ok(Some(self.bundle_for_version_tx(&tx, view_id, version)?))
    }

    /// Move the pin to an existing version (promotion).
    /// Capability widening past the currently pinned manifest
    /// requires explicit confirmation. Event: `view.pinned`.
    pub fn pin_view(
        &self,
        view_id: &str,
        version: i64,
        actor: &str,
        confirm_capability_widening: bool,
    ) -> StoreResult<ViewRecord> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let view = get_view_tx(&tx, view_id)?
            .ok_or_else(|| StoreError::NotFound(format!("view {view_id}")))?;
        if view.retired {
            return Err(StoreError::InvalidTransition(format!(
                "view {view_id} is retired; pin refused"
            )));
        }
        let target = get_view_version_tx(&tx, view_id, version)?
            .ok_or_else(|| StoreError::NotFound(format!("view {view_id} version {version}")))?;
        if view.pinned_version == Some(version) {
            return Ok(view);
        }
        if let Some(pinned) = view.pinned_version {
            let pinned_manifest = get_view_version_tx(&tx, view_id, pinned)?.map(|v| v.manifest);
            Self::check_capability_widening(
                pinned_manifest.as_ref(),
                &target.manifest,
                confirm_capability_widening,
                "pin_view",
            )?;
        }
        tx.execute(
            "UPDATE views SET pinned_version = ?1, updated_at_ms = ?2 WHERE view_id = ?3",
            params![version, now_ms(), view_id],
        )?;
        self.append_event_tx(
            &tx,
            None,
            None,
            "view.pinned",
            "operator",
            Some(actor),
            json!({
                "view_id": view_id,
                "version": version,
                "previous_pinned_version": view.pinned_version,
            }),
        )?;
        let record = get_view_tx(&tx, view_id)?.expect("exists");
        tx.commit()?;
        Ok(record)
    }

    /// Soft-retire a view: stops listing/serving by default,
    /// bundles and history remain. Idempotent. Event:
    /// `view.retired`.
    pub fn retire_view(&self, view_id: &str, actor: &str) -> StoreResult<ViewRecord> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let view = get_view_tx(&tx, view_id)?
            .ok_or_else(|| StoreError::NotFound(format!("view {view_id}")))?;
        if view.retired {
            return Ok(view);
        }
        tx.execute(
            "UPDATE views SET retired = 1, updated_at_ms = ?1 WHERE view_id = ?2",
            params![now_ms(), view_id],
        )?;
        self.append_event_tx(
            &tx,
            None,
            None,
            "view.retired",
            "operator",
            Some(actor),
            json!({"view_id": view_id, "pinned_version": view.pinned_version}),
        )?;
        let record = get_view_tx(&tx, view_id)?.expect("exists");
        tx.commit()?;
        Ok(record)
    }

    /// Rollback is a pin move to a prior version, recorded as
    /// its own event naming the target — history is never
    /// rewritten (spec §6.2 step 6).
    pub fn rollback_view(
        &self,
        view_id: &str,
        to_version: i64,
        actor: &str,
        confirm_capability_widening: bool,
    ) -> StoreResult<ViewRecord> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let view = get_view_tx(&tx, view_id)?
            .ok_or_else(|| StoreError::NotFound(format!("view {view_id}")))?;
        if view.retired {
            return Err(StoreError::InvalidTransition(format!(
                "view {view_id} is retired; rollback refused"
            )));
        }
        let target = get_view_version_tx(&tx, view_id, to_version)?
            .ok_or_else(|| StoreError::NotFound(format!("view {view_id} version {to_version}")))?;
        if view.pinned_version == Some(to_version) {
            return Ok(view);
        }
        if let Some(pinned) = view.pinned_version {
            let pinned_manifest = get_view_version_tx(&tx, view_id, pinned)?.map(|v| v.manifest);
            Self::check_capability_widening(
                pinned_manifest.as_ref(),
                &target.manifest,
                confirm_capability_widening,
                "rollback_view",
            )?;
        }
        tx.execute(
            "UPDATE views SET pinned_version = ?1, updated_at_ms = ?2 WHERE view_id = ?3",
            params![to_version, now_ms(), view_id],
        )?;
        self.append_event_tx(
            &tx,
            None,
            None,
            "view.patch_rolled_back",
            "operator",
            Some(actor),
            json!({
                "view_id": view_id,
                "version": to_version,
                "to_version": to_version,
                "from_version": view.pinned_version,
                "previous_pinned_version": view.pinned_version,
            }),
        )?;
        let record = get_view_tx(&tx, view_id)?.expect("exists");
        tx.commit()?;
        Ok(record)
    }

    /// Record a patch proposal against a base version
    /// (spec §6.2 steps 1-3): description/author/task recorded
    /// before apply, bundle validated against the base
    /// manifest (widening flagged in the stored diff, gated at
    /// apply), diff computed and stored. Event:
    /// `view.patch_proposed`.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_view_patch(
        &self,
        view_id: &str,
        base_version: i64,
        description: &str,
        author: &str,
        task_id: Option<&str>,
        bundle: &ViewBundle,
        max_bytes: usize,
    ) -> StoreResult<ViewPatchRecord> {
        self.ensure_writable()?;
        if bundle.manifest.view_id != view_id {
            return Err(StoreError::Validation(format!(
                "patch bundle view_id `{}` does not match target view `{view_id}`",
                bundle.manifest.view_id
            )));
        }
        if description.trim().is_empty() {
            return Err(StoreError::Validation(
                "patch description must be recorded (no anonymous patches)".to_string(),
            ));
        }
        let (hash, rel, bytes) = self.stage_bundle_artifact(bundle)?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let view = get_view_tx(&tx, view_id)?
            .ok_or_else(|| StoreError::NotFound(format!("view {view_id}")))?;
        if view.retired {
            return Err(StoreError::InvalidTransition(format!(
                "view {view_id} is retired; patch refused"
            )));
        }
        if let Some(task_id) = task_id {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM tasks WHERE id = ?1)",
                params![task_id],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(StoreError::Validation(format!(
                    "patch task_id {task_id} does not exist"
                )));
            }
        }
        let base_bundle = self.bundle_for_version_tx(&tx, view_id, base_version)?;
        validate_bundle(bundle, max_bytes, Some(&base_bundle.manifest)).map_err(validation)?;
        let diff = diff_bundles(&base_bundle, bundle);
        let artifact_id = self.insert_bundle_artifact_tx(
            &tx,
            bundle,
            &hash,
            &rel,
            bytes.len(),
            &format!("view patch bundle {view_id} base v{base_version}"),
        )?;
        let patch_id = new_id("viewpatch");
        let seq = self.append_event_tx(
            &tx,
            task_id,
            None,
            "view.patch_proposed",
            "operator",
            Some(author),
            json!({
                "patch_id": patch_id,
                "view_id": view_id,
                "base_version": base_version,
                "description": description,
                "author": author,
                "task_id": task_id,
                "bundle_hash": hash,
                "diff_hash": sha256_hex(diff.to_string().as_bytes()),
                "layers_changed": diff["layers_changed"],
                "skin_only": diff["skin_only"],
                "capability_widening": diff["capabilities"]["widening"],
            }),
        )?;
        tx.execute(
            "INSERT INTO view_patches(patch_id, view_id, base_version, description, author, task_id, status, applied_version, diff_json, bundle_hash, artifact_id, bundle_json, created_at_ms, applied_at_ms, event_seq)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, 'proposed', NULL, ?7, ?8, ?9, ?10, ?11, NULL, ?12)",
            params![
                patch_id,
                view_id,
                base_version,
                self.redactor().redact(description),
                author,
                task_id,
                diff.to_string(),
                hash,
                artifact_id,
                String::from_utf8_lossy(&bytes).to_string(),
                now_ms(),
                seq
            ],
        )?;
        let record = tx.query_row(
            "SELECT * FROM view_patches WHERE patch_id = ?1",
            params![patch_id],
            view_patch_from_row,
        )?;
        tx.commit()?;
        Ok(record)
    }

    pub fn get_view_patch(&self, patch_id: &str) -> StoreResult<Option<ViewPatchRecord>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM view_patches WHERE patch_id = ?1",
                params![patch_id],
                view_patch_from_row,
            )
            .optional()?)
    }

    pub fn list_view_patches(&self, view_id: &str) -> StoreResult<Vec<ViewPatchRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM view_patches WHERE view_id = ?1 ORDER BY created_at_ms, rowid",
        )?;
        let rows = stmt.query_map(params![view_id], view_patch_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Apply a proposed patch hot: new version + pin move +
    /// `view.patched` in one transaction. Conflict rule
    /// (spec §6.7): if the pin moved past the patch's base,
    /// apply refuses unless `rebase` is set and the patch's
    /// changed components/tokens/files do not overlap the
    /// intervening changes — then a three-way merge preserves
    /// both. `auto_skin` is the auto-apply path: only
    /// skin-only patches may pass it; anything else requires
    /// preview + operator confirm (the caller passes
    /// `auto_skin=false` after confirming). Capability
    /// widening past the pinned manifest requires
    /// `confirm_capability_widening`.
    pub fn apply_view_patch(
        &self,
        patch_id: &str,
        actor: &str,
        auto_skin: bool,
        confirm_capability_widening: bool,
        rebase: bool,
        max_bytes: usize,
    ) -> StoreResult<ViewPatchRecord> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let patch = tx
            .query_row(
                "SELECT * FROM view_patches WHERE patch_id = ?1",
                params![patch_id],
                view_patch_from_row,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("view patch {patch_id}")))?;
        if patch.status != "proposed" {
            return Err(StoreError::InvalidTransition(format!(
                "view patch {patch_id} is {}; only proposed patches apply",
                patch.status
            )));
        }
        let view = get_view_tx(&tx, &patch.view_id)?
            .ok_or_else(|| StoreError::NotFound(format!("view {}", patch.view_id)))?;
        if view.retired {
            return Err(StoreError::InvalidTransition(format!(
                "view {} is retired; patch apply refused",
                patch.view_id
            )));
        }
        let patch_bundle_json: String = tx.query_row(
            "SELECT bundle_json FROM view_patches WHERE patch_id = ?1",
            params![patch_id],
            |row| row.get(0),
        )?;
        let patch_bundle: ViewBundle = serde_json::from_str(&patch_bundle_json).map_err(|e| {
            StoreError::Other(anyhow::anyhow!("view patch {patch_id} bundle corrupt: {e}"))
        })?;
        let base_bundle = self.bundle_for_version_tx(&tx, &patch.view_id, patch.base_version)?;
        let pinned = view.pinned_version;
        let mut rebased = false;
        let merged = match pinned {
            Some(pinned_version) if pinned_version != patch.base_version => {
                if !rebase {
                    return Err(StoreError::Conflict(format!(
                        "view {} pin moved: patch base is v{}, pinned is v{}; rebase or discard (never silent last-writer-wins)",
                        patch.view_id, patch.base_version, pinned_version
                    )));
                }
                let current_bundle =
                    self.bundle_for_version_tx(&tx, &patch.view_id, pinned_version)?;
                let conflicts = rebase_conflicts(&base_bundle, &current_bundle, &patch_bundle);
                if !conflicts.is_empty() {
                    return Err(StoreError::Conflict(format!(
                        "view {} patch conflicts with intervening v{}..v{} changes on: {}",
                        patch.view_id,
                        patch.base_version,
                        pinned_version,
                        conflicts.join(", ")
                    )));
                }
                rebased = true;
                merge_bundles(&base_bundle, &current_bundle, &patch_bundle)
            }
            _ => patch_bundle.clone(),
        };
        let pinned_manifest = match pinned {
            Some(pinned_version) => {
                get_view_version_tx(&tx, &patch.view_id, pinned_version)?.map(|v| v.manifest)
            }
            None => None,
        };
        validate_bundle(&merged, max_bytes, pinned_manifest.as_ref()).map_err(validation)?;
        Self::check_capability_widening(
            pinned_manifest.as_ref(),
            &merged.manifest,
            confirm_capability_widening,
            "apply_view_patch",
        )?;
        let diff = diff_bundles(&base_bundle, &patch_bundle);
        if auto_skin && diff["skin_only"].as_bool() != Some(true) {
            return Err(StoreError::Validation(format!(
                "auto-apply is skin-only; patch {patch_id} changes layers {} and requires preview + operator confirm",
                diff["layers_changed"]
            )));
        }
        // Stage merged bytes (file write under the conn lock is
        // a small local write; the merge result is only known
        // inside the transaction).
        let (hash, rel, bytes) = self.stage_bundle_artifact(&merged)?;
        let artifact_id = self.insert_bundle_artifact_tx(
            &tx,
            &merged,
            &hash,
            &rel,
            bytes.len(),
            &format!("view bundle {} patch {patch_id}", patch.view_id),
        )?;
        let version = view.latest_version + 1;
        let now = now_ms();
        let seq = self.append_event_tx(
            &tx,
            patch.task_id.as_deref(),
            None,
            "view.patched",
            "operator",
            Some(actor),
            json!({
                "patch_id": patch_id,
                "view_id": patch.view_id,
                "version": version,
                "base_version": patch.base_version,
                "previous_pinned_version": pinned,
                "author": merged.manifest.author,
                "name": merged.manifest.name,
                "task_id": patch.task_id,
                "capabilities": merged.manifest.capabilities,
                "bundle_hash": hash,
                "artifact_id": artifact_id,
                "diff_hash": sha256_hex(diff.to_string().as_bytes()),
                "layers_changed": diff["layers_changed"],
                "skin_only": diff["skin_only"],
                "rebased": rebased,
                "auto_skin": auto_skin,
            }),
        )?;
        tx.execute(
            "INSERT INTO view_versions(view_id, version, manifest_json, components_json, skin_json, bundle_hash, artifact_id, byte_len, author, created_at_ms, event_seq)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                patch.view_id,
                version,
                serde_json::to_string(&merged.manifest).unwrap_or_default(),
                serde_json::to_string(&merged.components).unwrap_or_default(),
                merged.skin.to_string(),
                hash,
                artifact_id,
                bytes.len() as i64,
                merged.manifest.author,
                now,
                seq
            ],
        )?;
        tx.execute(
            "UPDATE views SET name = ?1, description = ?2, author = ?3, contract_version = ?4,
               capabilities_json = ?5, binding_json = ?6, entry = ?7,
               pinned_version = ?8, latest_version = ?8, updated_at_ms = ?9
             WHERE view_id = ?10",
            params![
                self.redactor().redact(&merged.manifest.name),
                self.redactor().redact(&merged.manifest.description),
                merged.manifest.author,
                merged.manifest.contract_version,
                serde_json::to_string(&merged.manifest.capabilities)
                    .unwrap_or_else(|_| "[]".into()),
                merged.manifest.binding.to_string(),
                merged.manifest.entry,
                version,
                now,
                patch.view_id
            ],
        )?;
        tx.execute(
            "UPDATE view_patches SET status = 'applied', applied_version = ?1, applied_at_ms = ?2 WHERE patch_id = ?3",
            params![version, now, patch_id],
        )?;
        let record = tx.query_row(
            "SELECT * FROM view_patches WHERE patch_id = ?1",
            params![patch_id],
            view_patch_from_row,
        )?;
        tx.commit()?;
        Ok(record)
    }

    /// Mint a view session token (spec §5.3): scoped to
    /// view+version, carrying only capabilities the version's
    /// manifest declared, short-lived, revocable. Only the
    /// token hash is stored. Returns `(token, record)`; the
    /// token is shown once, to the shell.
    pub fn mint_view_session(
        &self,
        view_id: &str,
        version: Option<i64>,
        capabilities: &[String],
        ttl_secs: i64,
        operator: &str,
    ) -> StoreResult<(String, ViewSessionRecord)> {
        self.ensure_writable()?;
        if !(60..=86_400).contains(&ttl_secs) {
            return Err(StoreError::Validation(format!(
                "view session ttl_secs {ttl_secs} out of range 60..=86400"
            )));
        }
        if operator.trim().is_empty() {
            return Err(StoreError::Validation(
                "view session operator must be named".to_string(),
            ));
        }
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let view = get_view_tx(&tx, view_id)?
            .ok_or_else(|| StoreError::NotFound(format!("view {view_id}")))?;
        if view.retired {
            return Err(StoreError::InvalidTransition(format!(
                "view {view_id} is retired; session refused"
            )));
        }
        let version = version.or(view.pinned_version).ok_or_else(|| {
            StoreError::Validation(format!(
                "view {view_id} has no pinned version to scope a session to"
            ))
        })?;
        let version_record = get_view_version_tx(&tx, view_id, version)?
            .ok_or_else(|| StoreError::NotFound(format!("view {view_id} version {version}")))?;
        if !capabilities.iter().any(|c| c == "read") {
            return Err(StoreError::Validation(
                "view session capabilities must include `read`".to_string(),
            ));
        }
        for cap in capabilities {
            if !version_record.manifest.capabilities.contains(cap) {
                return Err(StoreError::Validation(format!(
                    "capability `{cap}` is not declared by view {view_id} v{version} manifest (declared: {}); session scope cannot exceed the manifest",
                    version_record.manifest.capabilities.join(", ")
                )));
            }
        }
        let token = format!(
            "view_{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let session_id = new_id("viewsession");
        let now = now_ms();
        let expires_at_ms = now + ttl_secs * 1000;
        tx.execute(
            "INSERT INTO view_sessions(session_id, token_hash, view_id, version, capabilities_json, operator, created_at_ms, expires_at_ms, revoked_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)",
            params![
                session_id,
                sha256_hex(token.as_bytes()),
                view_id,
                version,
                serde_json::to_string(capabilities).unwrap_or_else(|_| "[]".into()),
                operator,
                now,
                expires_at_ms
            ],
        )?;
        let record = tx.query_row(
            "SELECT * FROM view_sessions WHERE session_id = ?1",
            params![session_id],
            view_session_from_row,
        )?;
        tx.commit()?;
        Ok((token, record))
    }

    /// Validate a view session token: hash lookup, not
    /// revoked, not expired, view not retired. `None` for
    /// every failure shape (no oracle for which).
    pub fn validate_view_session(&self, token: &str) -> StoreResult<Option<ViewSessionRecord>> {
        let conn = self.lock();
        let record = conn
            .query_row(
                "SELECT s.* FROM view_sessions s JOIN views v ON v.view_id = s.view_id
                 WHERE s.token_hash = ?1 AND s.revoked_at_ms IS NULL
                   AND s.expires_at_ms > ?2 AND v.retired = 0",
                params![sha256_hex(token.as_bytes()), now_ms()],
                view_session_from_row,
            )
            .optional()?;
        Ok(record)
    }

    pub fn revoke_view_session(&self, session_id: &str) -> StoreResult<bool> {
        self.ensure_writable()?;
        let conn = self.lock_writable()?;
        let changed = conn.execute(
            "UPDATE view_sessions SET revoked_at_ms = ?1 WHERE session_id = ?2 AND revoked_at_ms IS NULL",
            params![now_ms(), session_id],
        )?;
        Ok(changed > 0)
    }
}

impl KernelStore {
    /// Contract v1 snapshot (spec §5.1): one read transaction,
    /// `seq` is the last event included, every field redacted.
    /// Default bound is live + recent-terminal work
    /// (non-terminal tasks plus terminal within 24h); `all`
    /// returns everything. `tree_id` (the root task id, §5.1)
    /// and `status` (task status) narrow rows without
    /// changing seq semantics. Ordering is insertion order
    /// (rowid) per section, views by view_id — the same order
    /// `fold_snapshot_event` maintains.
    pub fn views_snapshot(
        &self,
        all: bool,
        tree_id: Option<&str>,
        status: Option<&str>,
    ) -> StoreResult<Value> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let seq: i64 = tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM events", [], |row| {
            row.get(0)
        })?;
        let now = now_ms();
        let cutoff = now - 24 * 60 * 60 * 1000;

        // Tasks with slice 2 tree columns. `tree_id` in the
        // contract is the root task id; a null/empty
        // root_task_id (pre-migration row) is its own root.
        #[derive(Clone)]
        struct TaskLite {
            id: String,
            parent_task_id: Option<String>,
            root_task_id: String,
            depth: i64,
            role: Option<String>,
            spawn_seq: Option<i64>,
            title: Option<String>,
            status: String,
            mode: String,
            repo: Option<String>,
            budget_json: String,
            updated_at_ms: i64,
        }
        let mut tasks: Vec<TaskLite> = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, parent_task_id, root_task_id, depth, role, spawn_seq,
                        title, status, workspace_mode, repo_path, budget_json, updated_at_ms
                 FROM tasks ORDER BY rowid",
            )?;
            let rows = stmt.query_map([], |row| {
                let id: String = row.get(0)?;
                let root: Option<String> = row.get(2)?;
                Ok(TaskLite {
                    root_task_id: root.filter(|r| !r.is_empty()).unwrap_or_else(|| id.clone()),
                    id,
                    parent_task_id: row.get(1)?,
                    depth: row.get(3)?,
                    role: row.get(4)?,
                    spawn_seq: row.get(5)?,
                    title: row.get(6)?,
                    status: row.get(7)?,
                    mode: row.get(8)?,
                    repo: row.get(9)?,
                    budget_json: row.get(10)?,
                    updated_at_ms: row.get(11)?,
                })
            })?;
            for row in rows {
                tasks.push(row?);
            }
        }
        tasks.retain(|task| {
            (all || !run_is_terminal(&task.status) || task.updated_at_ms >= cutoff)
                && tree_id.map(|t| t == task.root_task_id).unwrap_or(true)
                && status.map(|s| s == task.status).unwrap_or(true)
        });
        let task_ids: HashSet<&str> = tasks.iter().map(|t| t.id.as_str()).collect();

        // Approvals pending (raised hands).
        let mut approvals: Vec<Value> = Vec::new();
        let mut pending_runs: HashSet<String> = HashSet::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, task_id, run_id, kind, summary, detail_json, requested_scope_json, expires_at_ms
                 FROM approvals WHERE status = 'pending' ORDER BY rowid",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                ))
            })?;
            for row in rows {
                let (id, task_id, run_id, kind, summary, detail_json, scope_json, expires) = row?;
                if let Some(task_id) = &task_id {
                    if !task_ids.contains(task_id.as_str()) {
                        continue;
                    }
                }
                if let Some(run_id) = &run_id {
                    pending_runs.insert(run_id.clone());
                }
                let detail: Value = serde_json::from_str(&detail_json).unwrap_or(json!({}));
                let risk = detail
                    .get("risk_class")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&kind)
                    .to_string();
                approvals.push(json!({
                    "approval_id": id,
                    "task_id": task_id,
                    "run_id": run_id,
                    "kind": kind,
                    "summary": summary,
                    "risk": risk,
                    "scope": serde_json::from_str::<Value>(&scope_json).unwrap_or(json!({})),
                    "expires_at_ms": expires,
                    "status": "pending",
                }));
            }
        }

        // Processes for included runs (filled after runs are
        // known; queried here, filtered below).
        struct ProcessLite {
            id: String,
            run_id: String,
            task_id: Option<String>,
            status: String,
            required: bool,
            purpose: String,
            created_at_ms: i64,
        }
        let mut process_rows: Vec<ProcessLite> = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT p.id, p.run_id, r.task_id, p.status, p.required_for_completion, p.purpose, p.created_at_ms
                 FROM processes p JOIN runs r ON r.id = p.run_id ORDER BY p.rowid",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(ProcessLite {
                    id: row.get(0)?,
                    run_id: row.get(1)?,
                    task_id: row.get(2)?,
                    status: row.get(3)?,
                    required: row.get::<_, i64>(4)? != 0,
                    purpose: row.get(5)?,
                    created_at_ms: row.get(6)?,
                })
            })?;
            for row in rows {
                process_rows.push(row?);
            }
        }

        // Runs.
        struct RunLite {
            id: String,
            task_id: String,
            status: String,
            branch: Option<String>,
            started_at_ms: Option<i64>,
            routing_json: String,
            budget_json: String,
            usage_json: String,
        }
        let mut run_rows: Vec<RunLite> = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, task_id, status, branch_name, started_at_ms, routing_json, budget_json, usage_json
                 FROM runs ORDER BY rowid",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(RunLite {
                    id: row.get(0)?,
                    task_id: row.get(1)?,
                    status: row.get(2)?,
                    branch: row.get(3)?,
                    started_at_ms: row.get(4)?,
                    routing_json: row.get(5)?,
                    budget_json: row.get(6)?,
                    usage_json: row.get(7)?,
                })
            })?;
            for row in rows {
                let run = row?;
                if task_ids.contains(run.task_id.as_str()) {
                    run_rows.push(run);
                }
            }
        }
        let run_ids: HashSet<&str> = run_rows.iter().map(|r| r.id.as_str()).collect();
        let processes: Vec<Value> = process_rows
            .iter()
            .filter(|p| run_ids.contains(p.run_id.as_str()))
            .filter(|p| {
                all || matches!(p.status.as_str(), "starting" | "running")
                    || p.created_at_ms >= cutoff
            })
            .map(|p| {
                json!({
                    "process_id": p.id,
                    "run_id": p.run_id,
                    "task_id": p.task_id,
                    "status": p.status,
                    "required": p.required,
                    "purpose": p.purpose,
                })
            })
            .collect();
        let process_runs: HashSet<&str> = process_rows
            .iter()
            .filter(|p| matches!(p.status.as_str(), "starting" | "running"))
            .map(|p| p.run_id.as_str())
            .collect();

        let mut runs: Vec<Value> = Vec::new();
        // Task usage is cumulative across runs (usage_json
        // scope task_cumulative): the latest run's usage is
        // the task total, never a sum over runs.
        let mut task_usage: HashMap<String, (f64, u64, u64)> = HashMap::new();
        for run in &run_rows {
            let last_event_kind: Option<String> = tx
                .query_row(
                    "SELECT kind FROM events WHERE run_id = ?1 ORDER BY seq DESC LIMIT 1",
                    params![run.id],
                    |row| row.get(0),
                )
                .optional()?;
            let inference_payload: Option<String> = tx
                .query_row(
                    "SELECT payload_json FROM events
                     WHERE run_id = ?1 AND kind IN ('inference.finished', 'inference.attempt', 'message.assistant')
                     ORDER BY seq DESC LIMIT 1",
                    params![run.id],
                    |row| row.get(0),
                )
                .optional()?;
            let routing: Value = serde_json::from_str(&run.routing_json).unwrap_or(json!({}));
            let (mut provider, mut model) = (
                routing.get("provider").cloned().unwrap_or(Value::Null),
                routing.get("model").cloned().unwrap_or(Value::Null),
            );
            if let Some(payload) =
                inference_payload.and_then(|text| serde_json::from_str::<Value>(&text).ok())
            {
                if let Some(p) = payload.get("provider_entry") {
                    if !p.is_null() {
                        provider = p.clone();
                    }
                }
                if let Some(m) = payload.get("model") {
                    if !m.is_null() {
                        model = m.clone();
                    }
                }
            }
            let running_tool_calls: i64 = tx.query_row(
                "SELECT COUNT(*) FROM tool_calls WHERE run_id = ?1 AND status = 'running'",
                params![run.id],
                |row| row.get(0),
            )?;
            let caps: Value = serde_json::from_str(&run.budget_json).unwrap_or(json!({}));
            let usage: Value = serde_json::from_str(&run.usage_json).unwrap_or(json!({}));
            let cost = usage["estimated_cost_usd"].as_f64().unwrap_or(0.0);
            let input = usage["input_tokens"].as_u64().unwrap_or(0);
            let output = usage["output_tokens"].as_u64().unwrap_or(0);
            task_usage.insert(run.task_id.clone(), (cost, input, output));
            let activity = derive_activity(
                &run.status,
                pending_runs.contains(&run.id),
                process_runs.contains(run.id.as_str()),
                running_tool_calls,
                last_event_kind.as_deref(),
            );
            runs.push(json!({
                "run_id": run.id,
                "task_id": run.task_id,
                "status": run.status,
                "activity": activity,
                "provider_alias": provider,
                "model_alias": model,
                "branch": run.branch,
                "started_at_ms": run.started_at_ms,
                "budget": budget_value(&caps, cost, input, output),
                "running_tool_calls": running_tool_calls,
                "last_event_kind": last_event_kind,
            }));
        }

        let task_values: Vec<Value> = tasks
            .iter()
            .map(|task| {
                let caps: Value = serde_json::from_str(&task.budget_json).unwrap_or(json!({}));
                let (cost, input, output) =
                    task_usage.get(&task.id).copied().unwrap_or((0.0, 0, 0));
                json!({
                    "task_id": task.id,
                    "parent_task_id": task.parent_task_id,
                    "tree_id": task.root_task_id,
                    "depth": task.depth,
                    "role": task.role,
                    "spawn_seq": task.spawn_seq,
                    "title": task.title,
                    "status": task.status,
                    "mode": task.mode,
                    "repo": task.repo,
                    "budget": budget_value(&caps, cost, input, output),
                })
            })
            .collect();
        // One tree entry per root (§5.1 shape), first
        // appearance in task rowid order — the fold's order.
        let mut trees: Vec<Value> = Vec::new();
        for task in &tasks {
            if !trees
                .iter()
                .any(|t| t["tree_id"].as_str() == Some(task.root_task_id.as_str()))
            {
                trees.push(json!({
                    "tree_id": task.root_task_id,
                    "root_task_id": task.root_task_id,
                }));
            }
        }

        // Grants active now (not revoked, not expired).
        let mut grants: Vec<Value> = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, task_id, run_id, scope_json, source, expires_at_ms FROM grants
                 WHERE revoked_at_ms IS NULL AND (expires_at_ms IS NULL OR expires_at_ms > ?1)
                 ORDER BY rowid",
            )?;
            let rows = stmt.query_map(params![now], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                ))
            })?;
            for row in rows {
                let (id, task_id, run_id, scope_json, source, expires) = row?;
                // Filters narrow rows: task grants follow
                // their task, global (checkout) grants remain.
                if let Some(task_id) = &task_id {
                    if !task_ids.contains(task_id.as_str()) {
                        continue;
                    }
                }
                grants.push(json!({
                    "grant_id": id,
                    "task_id": task_id,
                    "run_id": run_id,
                    "scope": serde_json::from_str::<Value>(&scope_json).unwrap_or(json!({})),
                    "source": source,
                    "expires_at_ms": expires,
                }));
            }
        }

        // Views with pins (retired included, flagged).
        let mut views: Vec<Value> = Vec::new();
        {
            let mut stmt = tx.prepare("SELECT * FROM views ORDER BY view_id")?;
            let rows = stmt.query_map([], view_record_from_row)?;
            for row in rows {
                let view = row?;
                views.push(json!({
                    "view_id": view.view_id,
                    "name": view.name,
                    "author": view.author,
                    "contract_version": view.contract_version,
                    "capabilities": view.capabilities,
                    "pinned_version": view.pinned_version,
                    "latest_version": view.latest_version,
                    "retired": view.retired,
                }));
            }
        }

        // Thread messages (floor slice): most recent 200
        // message events for included tasks, seq order, so a
        // reload replays the same thread the live fold showed.
        let mut messages: Vec<Value> = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT seq, id, task_id, run_id, kind, schema_version,
                        actor_kind, actor_id, payload_json, created_at_ms
                 FROM events
                 WHERE kind IN ('message.user', 'message.assistant')
                 ORDER BY seq DESC LIMIT 1000",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(EventRow {
                    seq: row.get(0)?,
                    id: row.get(1)?,
                    task_id: row.get(2)?,
                    run_id: row.get(3)?,
                    kind: row.get(4)?,
                    schema_version: row.get(5)?,
                    actor_kind: row.get(6)?,
                    actor_id: row.get(7)?,
                    payload: serde_json::from_str(
                        &row.get::<_, String>(8)?,
                    )
                    .unwrap_or(json!({})),
                    created_at_ms: row.get(9)?,
                })
            })?;
            let mut collected: Vec<Value> = Vec::new();
            for row in rows {
                let event = row?;
                if let Some(task_id) = &event.task_id {
                    if !task_ids.contains(task_id.as_str()) {
                        continue;
                    }
                }
                if let Some(entry) = message_entry(&event) {
                    collected.push(entry);
                }
                if collected.len() >= 200 {
                    break;
                }
            }
            collected.reverse();
            messages = collected;
        }

        let snapshot = json!({
            "contract_version": VIEW_CONTRACT_VERSION,
            "seq": seq,
            "taken_at_ms": now,
            "trees": trees,
            "tasks": task_values,
            "runs": runs,
            "approvals": approvals,
            "grants": grants,
            "processes": processes,
            "views": views,
            "messages": messages,
        });
        tx.commit()?;
        Ok(self.redactor().redact_value(&snapshot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CreateTaskRequest;
    use crate::redact::Redactor;
    use std::path::PathBuf;

    fn open_store(label: &str) -> (PathBuf, KernelStore) {
        let home =
            std::env::temp_dir().join(format!("kernel-views-{}-{}", label, uuid::Uuid::new_v4()));
        let store = KernelStore::open(&home, Redactor::default()).unwrap();
        (home, store)
    }

    fn component(id: &str, ty: &str, children: &[&str]) -> ViewComponent {
        ViewComponent {
            id: id.to_string(),
            component_type: ty.to_string(),
            layer: "structure".to_string(),
            props: json!({"label": id}),
            binding: json!({}),
            children: children.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn bundle(view_id: &str, caps: &[&str], components: Vec<ViewComponent>) -> ViewBundle {
        ViewBundle {
            manifest: ViewManifest {
                view_id: view_id.to_string(),
                name: format!("{view_id} view"),
                description: "test view".to_string(),
                author: "operator".to_string(),
                contract_version: 1,
                capabilities: caps.iter().map(|s| s.to_string()).collect(),
                binding: json!({"sections": ["tasks", "runs", "approvals"]}),
                entry: "index.html".to_string(),
            },
            components,
            skin: json!({"accent": "green", "density": "cozy"}),
            files: vec![ViewBundleFile {
                path: "index.html".to_string(),
                content: "<html><body>view</body></html>".to_string(),
            }],
        }
    }

    fn chat_bundle(caps: &[&str]) -> ViewBundle {
        bundle(
            "chat",
            caps,
            vec![
                component("root", "panel", &["thread", "input"]),
                component("thread", "chat-thread", &[]),
                component("input", "text-input", &[]),
            ],
        )
    }

    fn office_bundle(extra: &[&str]) -> ViewBundle {
        let mut children = vec!["floor", "queue"];
        children.extend(extra.iter().copied());
        let mut components = vec![
            component("root", "panel", &children),
            component("floor", "office-floor", &[]),
            component("queue", "approval-queue", &[]),
        ];
        for id in extra {
            components.push(component(id, "budget-meter", &[]));
        }
        bundle("office", &["read", "approve"], components)
    }

    #[test]
    fn registry_pin_rollback_retire() {
        let (_home, store) = open_store("registry");
        let v1 = store
            .register_view(
                &chat_bundle(&["read", "command"]),
                "operator",
                true,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        assert_eq!(v1.pinned_version, Some(1));
        assert_eq!(v1.latest_version, 1);

        let mut v2_bundle = chat_bundle(&["read", "command"]);
        v2_bundle.skin = json!({"accent": "pink", "density": "cozy"});
        let v2 = store
            .register_view(
                &v2_bundle,
                "operator",
                false,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        assert_eq!(v2.latest_version, 2);
        assert_eq!(
            v2.pinned_version,
            Some(1),
            "register without pin does not move the pin"
        );

        let pinned = store.pin_view("chat", 2, "operator", false).unwrap();
        assert_eq!(pinned.pinned_version, Some(2));
        let rolled = store.rollback_view("chat", 1, "operator", false).unwrap();
        assert_eq!(rolled.pinned_version, Some(1));

        let kinds: Vec<String> = store
            .events_after(0, None, 100)
            .unwrap()
            .into_iter()
            .map(|e| e.kind)
            // Schema migration events (v2/v3) precede registry
            // events on a fresh store; this test pins the view
            // vocabulary, not the migration preamble.
            .filter(|k| k.starts_with("view."))
            .collect();
        assert_eq!(
            kinds,
            vec![
                "view.registered",
                "view.pinned",
                "view.registered",
                "view.pinned",
                "view.patch_rolled_back"
            ]
        );

        let retired = store.retire_view("chat", "operator").unwrap();
        assert!(retired.retired);
        assert!(store.list_views(false).unwrap().is_empty());
        assert_eq!(store.list_views(true).unwrap().len(), 1);
        assert!(
            store.get_view_bundle("chat", None).is_err(),
            "retired serving refused"
        );
        assert!(store.pin_view("chat", 1, "operator", false).is_err());
        // History remains addressable.
        assert_eq!(store.list_view_versions("chat").unwrap().len(), 2);
        // Re-register revives.
        let revived = store
            .register_view(
                &chat_bundle(&["read"]),
                "operator",
                true,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        assert!(!revived.retired);
        assert_eq!(revived.latest_version, 3);
        assert_eq!(revived.pinned_version, Some(3));
    }

    #[test]
    fn builtin_pin_survival() {
        let (_home, store) = open_store("builtin");
        let mut builtin = chat_bundle(&["read", "command", "approve"]);
        builtin.manifest.author = "builtin".to_string();
        let first = store
            .ensure_builtin_view(&builtin, DEFAULT_MAX_BUNDLE_BYTES)
            .unwrap();
        assert_eq!(first.pinned_version, Some(1));
        // Idempotent: same bundle, no new version.
        let again = store
            .ensure_builtin_view(&builtin, DEFAULT_MAX_BUNDLE_BYTES)
            .unwrap();
        assert_eq!(again.latest_version, 1);

        // Operator patches the base chat; pin moves to v2.
        let mut patched = builtin.clone();
        patched.manifest.author = "operator".to_string();
        patched
            .components
            .push(component("rail", "provider-strip", &[]));
        patched.components[0].children.push("rail".to_string());
        let patch = store
            .propose_view_patch(
                "chat",
                1,
                "add a rail",
                "operator",
                None,
                &patched,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        let applied = store
            .apply_view_patch(
                &patch.patch_id,
                "operator",
                false,
                false,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        assert_eq!(applied.applied_version, Some(2));
        assert_eq!(
            store.get_view("chat").unwrap().unwrap().pinned_version,
            Some(2)
        );

        // Binary upgrade registers a newer builtin; the
        // operator pin survives.
        let mut newer = builtin.clone();
        newer.skin = json!({"accent": "cyan", "density": "cozy"});
        let upgraded = store
            .ensure_builtin_view(&newer, DEFAULT_MAX_BUNDLE_BYTES)
            .unwrap();
        assert_eq!(upgraded.latest_version, 3);
        assert_eq!(
            upgraded.pinned_version,
            Some(2),
            "upgrade must not steal the pin"
        );
    }

    #[test]
    fn builtin_upgrade_moves_builtin_pin() {
        let (_home, store) = open_store("builtin-pin-move");
        let mut builtin = chat_bundle(&["read", "command", "approve"]);
        builtin.manifest.author = "builtin".to_string();
        let first = store
            .ensure_builtin_view(&builtin, DEFAULT_MAX_BUNDLE_BYTES)
            .unwrap();
        assert_eq!(first.pinned_version, Some(1));
        // Shipped ui fix in a new binary: pin still on the old
        // builtin version, so it moves — reload gets the new bundle.
        let mut newer = builtin.clone();
        newer.skin = json!({"density": "minimal"});
        let upgraded = store
            .ensure_builtin_view(&newer, DEFAULT_MAX_BUNDLE_BYTES)
            .unwrap();
        assert_eq!(upgraded.latest_version, 2);
        assert_eq!(upgraded.pinned_version, Some(2));
    }

    #[test]
    fn old_db_upgrade_gains_registry() {
        let (home, store) = open_store("upgrade");
        let created = store
            .create_task(
                &CreateTaskRequest::new("pre-slice-3 task"),
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(store.schema_version(), 4);
        store.release_instance_lock();
        drop(store);
        // Simulate a slice-1 (schema v1) DB.
        {
            let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
            conn.execute_batch(
                "DROP TABLE view_sessions;
                 DROP TABLE view_patches;
                 DROP TABLE view_versions;
                 DROP TABLE views;
                 DELETE FROM schema_migrations WHERE version IN (2, 3);",
            )
            .unwrap();
        }
        let reopened = KernelStore::open(&home, Redactor::default()).unwrap();
        assert_eq!(reopened.schema_version(), 4);
        assert!(reopened.get_task(&created.task.id).unwrap().is_some());
        assert!(reopened.list_views(true).unwrap().is_empty());
        let view = reopened
            .register_view(
                &chat_bundle(&["read"]),
                "operator",
                true,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        assert_eq!(view.pinned_version, Some(1));
        reopened.release_instance_lock();
    }

    #[test]
    fn migration_3_checksum_mismatch_refuses() {
        let (home, store) = open_store("checksum");
        store.release_instance_lock();
        drop(store);
        {
            let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
            conn.execute_batch(
                "ALTER TABLE views DROP COLUMN entry;
                 UPDATE schema_migrations SET checksum = 'bogus' WHERE version = 3;",
            )
            .unwrap();
        }
        let err = match KernelStore::open(&home, Redactor::default()) {
            Ok(_) => panic!("corrupt migration 3 must refuse to open"),
            Err(err) => err,
        };
        assert!(
            format!("{err:#}").contains("migration 3 checksum mismatch"),
            "got: {err:#}"
        );
    }

    #[test]
    fn validation_rejections() {
        let base = chat_bundle(&["read", "command"]);
        assert!(validate_bundle(&base, DEFAULT_MAX_BUNDLE_BYTES, None).is_ok());

        let cases: Vec<(Box<dyn Fn(&mut ViewBundle)>, &str)> = vec![
            (
                Box::new(|b| b.manifest.view_id = "Bad Slug!".into()),
                "not a slug",
            ),
            (
                Box::new(|b| b.manifest.contract_version = 2),
                "contract_version 2",
            ),
            (
                Box::new(|b| b.manifest.capabilities.push("root".into())),
                "unknown capability",
            ),
            (
                Box::new(|b| b.manifest.capabilities = vec!["command".into()]),
                "must include `read`",
            ),
            (
                Box::new(|b| b.manifest.author = "anonymous".into()),
                "manifest.author",
            ),
            (
                Box::new(|b| b.manifest.binding = json!({"sections": ["secrets"]})),
                "unknown section",
            ),
            (
                Box::new(|b| {
                    b.files[0].content =
                        "<script src=\"https://evil.example/x.js\"></script>".into()
                }),
                "external reference",
            ),
            (
                Box::new(|b| b.files[0].content = "@import url(fonts.googleapis.com/css);".into()),
                "external reference",
            ),
            (
                Box::new(|b| {
                    b.files.push(ViewBundleFile {
                        path: "app.js".into(),
                        content: "eval(userInput)".into(),
                    })
                }),
                "eval(",
            ),
            (
                Box::new(|b| {
                    b.files.push(ViewBundleFile {
                        path: "app.js".into(),
                        content: "const f = new Function('x')".into(),
                    })
                }),
                "new function",
            ),
            (
                Box::new(|b| {
                    b.files.push(ViewBundleFile {
                        path: "app.js".into(),
                        content: "importScripts('w.js')".into(),
                    })
                }),
                "importscripts",
            ),
            (
                Box::new(|b| {
                    b.files.push(ViewBundleFile {
                        path: "app.js".into(),
                        content: "document.write('x')".into(),
                    })
                }),
                "document.write",
            ),
            (
                Box::new(|b| b.files[0].content = "<div class=\"status-color-only\"></div>".into()),
                "color-only",
            ),
            (
                Box::new(|b| b.components[1].props = json!({"status_color": "red"})),
                "color-only encoding",
            ),
            (
                Box::new(|b| b.components[1].component_type = "hologram".into()),
                "unknown type",
            ),
            (
                Box::new(|b| b.components[1].component_type = "code".into()),
                "props.code=true",
            ),
            (
                Box::new(|b| {
                    b.components[1].component_type = "code".into();
                    b.components[1].props = json!({"code": true, "sandboxed": true});
                }),
                "props.label",
            ),
            (
                Box::new(|b| {
                    b.components[1].component_type = "code".into();
                    b.components[1].props = json!({"code": true, "sandboxed": true, "label": "x"});
                }),
                "props.focusable=true",
            ),
            (
                Box::new(|b| b.components.push(component("thread", "run-list", &[]))),
                "duplicate component id",
            ),
            (
                Box::new(|b| b.components[0].children.push("ghost".into())),
                "unknown child",
            ),
            (
                Box::new(|b| b.components[0].children = vec!["thread".into()]),
                "not reachable",
            ),
            (
                Box::new(|b| {
                    b.components[0].id = "main".into();
                    b.components.push(component("orphan", "run-list", &[]));
                }),
                "no single root",
            ),
            (
                Box::new(|b| b.manifest.entry = "missing.html".into()),
                "not among bundle files",
            ),
            (
                Box::new(|b| {
                    b.files.push(ViewBundleFile {
                        path: "../escape.js".into(),
                        content: "x".into(),
                    })
                }),
                "safe relative path",
            ),
            (
                Box::new(|b| b.components[1].layer = "vibes".into()),
                "unknown layer",
            ),
        ];
        for (mutate, needle) in cases {
            let mut candidate = base.clone();
            mutate(&mut candidate);
            let errors = validate_bundle(&candidate, DEFAULT_MAX_BUNDLE_BYTES, None)
                .expect_err(&format!("case `{needle}` must reject"));
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "case `{needle}`: errors were {errors:?}"
            );
        }
        // Size cap.
        let errors = validate_bundle(&base, 64, None).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("over the 64 byte cap")),
            "{errors:?}"
        );
        // Widening is flagged in the diff, gated at pin/apply.
        let previous = chat_bundle(&["read"]).manifest;
        let widened = chat_bundle(&["read", "approve"]);
        let diff = validate_bundle(&widened, DEFAULT_MAX_BUNDLE_BYTES, Some(&previous)).unwrap();
        assert_eq!(diff["capabilities"]["widening"], json!(["approve"]));
    }

    #[test]
    fn generation_parse_and_prompt() {
        let text = r#"
            # office view
            root = Panel(label="office", children=[floor, queue, meter])
            floor = OfficeFloor(floors=2) // two floors
            queue = ApprovalQueue()
            meter = BudgetMeter(scope=tree, label="burn #1")
        "#;
        let components = parse_generation_lines(text).unwrap();
        assert_eq!(components.len(), 4);
        assert_eq!(components[0].id, "root");
        assert_eq!(components[0].children, vec!["floor", "queue", "meter"]);
        assert_eq!(components[1].component_type, "office-floor");
        assert_eq!(components[1].props["floors"], json!(2));
        assert_eq!(components[3].props["scope"], json!("tree"));
        assert_eq!(components[3].props["label"], json!("burn #1"));
        // Parsed components validate as a bundle.
        let generated = bundle("office", &["read", "approve"], components);
        assert!(validate_bundle(&generated, DEFAULT_MAX_BUNDLE_BYTES, None).is_ok());

        let errors = parse_generation_lines("root = Panel()\nbad = Hologram()\nalso bad here\n")
            .unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.starts_with("line 2:") && e.contains("unknown component type")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.starts_with("line 3:")),
            "{errors:?}"
        );

        let prompt = prompt_from_vocabulary();
        for needle in [
            "OfficeFloor",
            "approval-card",
            "ChatThread",
            "TextInput",
            "color-only",
            "children=[",
        ] {
            assert!(prompt.contains(needle), "prompt missing {needle}");
        }
    }

    #[test]
    fn diff_shapes() {
        let old = office_bundle(&[]);
        let new = office_bundle(&["meter"]);
        let diff = diff_bundles(&old, &new);
        assert_eq!(diff["components"]["added"], json!(["meter"]));
        assert_eq!(
            diff["components"]["by_layer"]["structure"]["added"],
            json!(["meter"])
        );
        assert_eq!(diff["skin_only"], json!(false));
        assert!(diff["size_delta_bytes"].as_i64().unwrap() > 0);

        let mut skin_only = old.clone();
        skin_only.skin = json!({"accent": "pink", "density": "cozy"});
        let diff = diff_bundles(&old, &skin_only);
        assert_eq!(diff["skin_only"], json!(true));
        assert_eq!(diff["skin"]["changed_tokens"], json!(["accent"]));
        assert_eq!(diff["layers_changed"], json!(["skin"]));

        let mut widened = old.clone();
        widened.manifest.capabilities.push("registry".to_string());
        let diff = diff_bundles(&old, &widened);
        assert_eq!(diff["capabilities"]["widening"], json!(["registry"]));
        assert_eq!(diff["skin_only"], json!(false));
    }

    #[test]
    fn patch_conflict_rebase_and_skin_gate() {
        let (_home, store) = open_store("patch");
        store
            .register_view(
                &office_bundle(&[]),
                "operator",
                true,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        // Two patches against base v1, non-overlapping.
        let patch_a = store
            .propose_view_patch(
                "office",
                1,
                "add budget meter",
                "operator",
                None,
                &office_bundle(&["meter"]),
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        let mut b_bundle = office_bundle(&[]);
        b_bundle.components[2].props = json!({"label": "approvals!"});
        let patch_b = store
            .propose_view_patch(
                "office",
                1,
                "rename queue",
                "operator",
                None,
                &b_bundle,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        // Overlapping with A.
        let mut c_bundle = office_bundle(&["meter"]);
        c_bundle.components[3].props = json!({"label": "other meter"});
        let patch_c = store
            .propose_view_patch(
                "office",
                1,
                "different meter",
                "operator",
                None,
                &c_bundle,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();

        // Skin gate: structure patch cannot auto-apply.
        let err = store
            .apply_view_patch(
                &patch_a.patch_id,
                "operator",
                true,
                false,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap_err();
        assert!(
            format!("{err}").contains("auto-apply is skin-only"),
            "{err}"
        );

        let applied_a = store
            .apply_view_patch(
                &patch_a.patch_id,
                "operator",
                false,
                false,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        assert_eq!(applied_a.applied_version, Some(2));

        // B without rebase: pin moved past base.
        let err = store
            .apply_view_patch(
                &patch_b.patch_id,
                "operator",
                false,
                false,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap_err();
        assert!(format!("{err}").contains("pin moved"), "{err}");
        // B with rebase: non-overlapping, merges.
        let applied_b = store
            .apply_view_patch(
                &patch_b.patch_id,
                "operator",
                false,
                false,
                true,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        assert_eq!(applied_b.applied_version, Some(3));
        let merged = store.get_view_bundle("office", None).unwrap().unwrap();
        assert!(
            merged.components.iter().any(|c| c.id == "meter"),
            "intervening change preserved"
        );
        assert_eq!(
            merged
                .components
                .iter()
                .find(|c| c.id == "queue")
                .unwrap()
                .props["label"],
            json!("approvals!")
        );
        // C overlaps A on `meter`: rebase refuses, naming it.
        let err = store
            .apply_view_patch(
                &patch_c.patch_id,
                "operator",
                false,
                false,
                true,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap_err();
        assert!(format!("{err}").contains("component `meter`"), "{err}");

        // Skin-only patch auto-applies.
        let mut skin_bundle = store.get_view_bundle("office", None).unwrap().unwrap();
        skin_bundle.skin = json!({"accent": "cyan", "density": "cozy"});
        let skin_patch = store
            .propose_view_patch(
                "office",
                3,
                "cyan accent",
                "operator",
                None,
                &skin_bundle,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        assert_eq!(skin_patch.diff["skin_only"], json!(true));
        let applied = store
            .apply_view_patch(
                &skin_patch.patch_id,
                "operator",
                true,
                false,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        assert_eq!(applied.applied_version, Some(4));
        // Double-apply refuses.
        assert!(store
            .apply_view_patch(
                &skin_patch.patch_id,
                "operator",
                true,
                false,
                false,
                DEFAULT_MAX_BUNDLE_BYTES
            )
            .is_err());
    }

    #[test]
    fn capability_widening_gate() {
        let (_home, store) = open_store("widening");
        store
            .register_view(
                &chat_bundle(&["read"]),
                "operator",
                true,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        store
            .register_view(
                &chat_bundle(&["read", "approve"]),
                "operator",
                false,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        let err = store.pin_view("chat", 2, "operator", false).unwrap_err();
        assert!(
            format!("{err}").contains("capability widening (approve)"),
            "{err}"
        );
        let pinned = store.pin_view("chat", 2, "operator", true).unwrap();
        assert_eq!(pinned.pinned_version, Some(2));
    }

    #[test]
    fn bundle_artifact_content_addressed() {
        let (_home, store) = open_store("artifact");
        let bundle = chat_bundle(&["read"]);
        store
            .register_view(&bundle, "operator", true, false, DEFAULT_MAX_BUNDLE_BYTES)
            .unwrap();
        let v1 = store.get_view_version("chat", 1).unwrap().unwrap();
        assert_eq!(v1.bundle_hash, bundle.bundle_hash());
        let artifact = store
            .get_artifact(v1.artifact_id.as_deref().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(artifact.kind, "view_bundle");
        assert_eq!(artifact.sha256, bundle.bundle_hash());
        assert_eq!(
            store.get_view_bundle("chat", None).unwrap().unwrap(),
            bundle
        );
        // Identical patch bundle dedupes to the same artifact.
        let patch = store
            .propose_view_patch(
                "chat",
                1,
                "no-op",
                "operator",
                None,
                &bundle,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        assert_eq!(patch.artifact_id, v1.artifact_id);
    }

    #[test]
    fn session_scope_expiry_revoke() {
        let (home, store) = open_store("session");
        store
            .register_view(
                &chat_bundle(&["read", "command"]),
                "operator",
                true,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        let (token, record) = store
            .mint_view_session("chat", None, &["read".to_string()], 3600, "local")
            .unwrap();
        assert!(token.starts_with("view_"));
        let validated = store.validate_view_session(&token).unwrap().unwrap();
        assert_eq!(validated.session_id, record.session_id);
        assert_eq!(validated.capabilities, vec!["read".to_string()]);
        assert!(store.validate_view_session("view_nope").unwrap().is_none());
        // Scope cannot exceed the manifest.
        let err = store
            .mint_view_session(
                "chat",
                None,
                &["read".to_string(), "approve".to_string()],
                3600,
                "local",
            )
            .unwrap_err();
        assert!(format!("{err}").contains("capability `approve`"), "{err}");
        // Expiry.
        {
            let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
            conn.execute(
                "UPDATE view_sessions SET expires_at_ms = ?1 WHERE session_id = ?2",
                params![now_ms() - 1000, record.session_id],
            )
            .unwrap();
        }
        assert!(
            store.validate_view_session(&token).unwrap().is_none(),
            "expired session refused"
        );
        // Revoke.
        let (token2, record2) = store
            .mint_view_session(
                "chat",
                Some(1),
                &["read".to_string(), "command".to_string()],
                3600,
                "local",
            )
            .unwrap();
        assert!(store.revoke_view_session(&record2.session_id).unwrap());
        assert!(store.validate_view_session(&token2).unwrap().is_none());
        assert!(!store.revoke_view_session(&record2.session_id).unwrap());
        // Retired view sessions stop validating.
        let (token3, _record3) = store
            .mint_view_session("chat", None, &["read".to_string()], 3600, "local")
            .unwrap();
        store.retire_view("chat", "operator").unwrap();
        assert!(store.validate_view_session(&token3).unwrap().is_none());
    }

    #[test]
    fn presence_table() {
        let run = |status: &str, activity: &str| json!({"status": status, "activity": activity});
        let p = presence_for_run(&run("running", "inference"), true);
        assert_eq!(p["presence"], json!("waiting_approval"));
        assert_eq!(p["raised_hand"], json!(true));
        assert_eq!(p["shape"], json!("raised_hand"));
        let p = presence_for_run(&run("running", "tool"), false);
        assert_eq!(p["presence"], json!("active"));
        assert_eq!(p["label"], json!("working: tool"));
        let p = presence_for_run(&run("queued", "idle"), false);
        assert_eq!(p["presence"], json!("queued"));
        assert_eq!(p["at_desk"], json!(false));
        let p = presence_for_run(&run("succeeded_verified", "idle"), false);
        assert_eq!(p["presence"], json!("terminal"));
        assert_eq!(p["outcome"], json!("succeeded_verified"));
        assert_eq!(p["at_desk"], json!(false));
        let p = presence_for_run(&run("needs_attention", "idle"), false);
        assert_eq!(p["presence"], json!("needs_attention"));
        let p = presence_for_run(&run("mystery", "unknown"), false);
        assert_eq!(p["presence"], json!("unknown"));
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use crate::model::{Budget, CreateTaskRequest, GrantScope, SpawnChildRequest};
    use crate::redact::Redactor;
    use std::path::PathBuf;

    fn open_store(label: &str) -> (PathBuf, KernelStore) {
        let home =
            std::env::temp_dir().join(format!("kernel-views-{}-{}", label, uuid::Uuid::new_v4()));
        let store = KernelStore::open(&home, Redactor::default()).unwrap();
        (home, store)
    }

    fn chat_bundle() -> ViewBundle {
        ViewBundle {
            manifest: ViewManifest {
                view_id: "chat".to_string(),
                name: "chat view".to_string(),
                description: "base".to_string(),
                author: "builtin".to_string(),
                contract_version: 1,
                capabilities: vec![
                    "read".to_string(),
                    "command".to_string(),
                    "approve".to_string(),
                ],
                binding: json!({"sections": ["tasks", "runs", "approvals"]}),
                entry: "index.html".to_string(),
            },
            components: vec![
                ViewComponent {
                    id: "root".to_string(),
                    component_type: "panel".to_string(),
                    layer: "structure".to_string(),
                    props: json!({"label": "root"}),
                    binding: json!({}),
                    children: vec!["thread".to_string()],
                },
                ViewComponent {
                    id: "thread".to_string(),
                    component_type: "chat-thread".to_string(),
                    layer: "structure".to_string(),
                    props: json!({"label": "thread"}),
                    binding: json!({}),
                    children: vec![],
                },
            ],
            skin: json!({"accent": "green"}),
            files: vec![ViewBundleFile {
                path: "index.html".to_string(),
                content: "<html></html>".to_string(),
            }],
        }
    }

    fn assert_fold_equivalent(store: &KernelStore) {
        let snapshot = store.views_snapshot(true, None, None).unwrap();
        let mut folded = empty_snapshot();
        for event in store.events_after(0, None, 10_000).unwrap() {
            fold_snapshot_event(&mut folded, &event);
        }
        assert_eq!(folded["seq"], snapshot["seq"], "seq");
        for section in [
            "trees",
            "tasks",
            "runs",
            "approvals",
            "grants",
            "processes",
            "views",
            "messages",
        ] {
            assert_eq!(
                folded[section],
                snapshot[section],
                "section {section} diverged\nfolded: {}\nsnapshot: {}",
                serde_json::to_string_pretty(&folded[section]).unwrap(),
                serde_json::to_string_pretty(&snapshot[section]).unwrap()
            );
        }
    }

    #[test]
    fn snapshot_fold_equivalence_seeded() {
        let (_home, store) = open_store("fold");
        let mut req = CreateTaskRequest::new("build the thing");
        req.title = Some("build the thing".to_string());
        req.grants = vec![GrantScope {
            tool_name: Some("read_file".to_string()),
            risk_class: Some("read".to_string()),
            ..Default::default()
        }];
        req.grant_expires_at_ms = Some(now_ms() + 3_600_000);
        let created = store.create_task(&req, None, None, None).unwrap();
        let task_id = created.task.id.clone();
        let run_id = created.run.id.clone();

        store
            .append_event(
                Some(&task_id),
                Some(&run_id),
                "message.user",
                "human",
                json!({"content": "hello harness", "queued": true}),
            )
            .unwrap();
        store
            .append_event(
                Some(&task_id),
                Some(&run_id),
                "message.assistant",
                "agent",
                json!({"content": "hello oz", "provider_entry": "nim", "model": "m1"}),
            )
            .unwrap();
        store
            .transition_run(&run_id, "preparing", "kernel", "claimed", json!({}))
            .unwrap();
        store
            .append_event(
                Some(&task_id),
                Some(&run_id),
                "run.workspace_prepared",
                "kernel",
                json!({"branch_name": "harness/test-branch", "workspace_path": "/tmp/ws"}),
            )
            .unwrap();
        store
            .update_run_fields(
                &run_id,
                None,
                None,
                Some("harness/test-branch"),
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        store
            .transition_run(
                &run_id,
                "running",
                "kernel",
                "workspace prepared",
                json!({}),
            )
            .unwrap();
        store
            .append_event(
                Some(&task_id),
                Some(&run_id),
                "inference.attempt",
                "router",
                json!({
                    "provider_entry": "groq",
                    "model": "llama-test",
                    "outcome": "Succeeded",
                    "estimated_cost_usd": 0.25,
                    "prompt_tokens": 100,
                    "completion_tokens": 50,
                }),
            )
            .unwrap();
        store
            .append_event(
                Some(&task_id),
                Some(&run_id),
                "inference.finished",
                "router",
                json!({
                    "provider_entry": "groq",
                    "model": "llama-test",
                    "prompt_tokens": 100,
                    "completion_tokens": 50,
                }),
            )
            .unwrap();
        store
            .update_run_fields(
                &run_id,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(
                    &json!({
                        "model_steps": 1,
                        "tool_calls": 0,
                        "input_tokens": 100,
                        "output_tokens": 50,
                        "estimated_cost_usd": 0.25,
                        "wall_secs": 3,
                        "scope": "task_cumulative",
                    })
                    .to_string(),
                ),
            )
            .unwrap();
        store
            .append_event(
                Some(&task_id),
                Some(&run_id),
                "tool.started",
                "kernel",
                json!({"tool_call_id": "tc1", "tool_name": "read_file"}),
            )
            .unwrap();
        store
            .append_event(
                Some(&task_id),
                Some(&run_id),
                "tool.finished",
                "kernel",
                json!({"tool_call_id": "tc1", "tool_name": "read_file"}),
            )
            .unwrap();

        // Approval parks the run: raised hand in snapshot.
        let scope = GrantScope {
            tool_name: Some("write_file".to_string()),
            risk_class: Some("write".to_string()),
            path: Some("/tmp/ws/file".to_string()),
            ..Default::default()
        };
        let approval = store
            .create_approval(
                &task_id,
                &run_id,
                None,
                "tool",
                "write a file",
                json!({"risk_class": "write"}),
                &scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        store
            .transition_run(&run_id, "waiting_approval", "kernel", "parked", json!({}))
            .unwrap();
        let mid = store.views_snapshot(true, None, None).unwrap();
        assert_eq!(mid["approvals"].as_array().unwrap().len(), 1);
        assert_eq!(mid["approvals"][0]["risk"], json!("write"));
        assert_eq!(mid["runs"][0]["activity"], json!("waiting_approval"));
        assert_eq!(mid["runs"][0]["provider_alias"], json!("groq"));
        assert_eq!(mid["runs"][0]["branch"], json!("harness/test-branch"));
        assert_eq!(mid["tasks"][0]["parent_task_id"], Value::Null);
        assert_eq!(mid["tasks"][0]["tree_id"], json!(task_id));
        assert_eq!(mid["tasks"][0]["depth"], json!(0));
        let presence = presence_for_run(&mid["runs"][0], true);
        assert_eq!(presence["raised_hand"], json!(true));
        assert_fold_equivalent(&store);

        // Decide (run grant minted), resume, process, grant
        // create+revoke, view register+patch.
        store
            .decide_approval(
                &approval.id,
                true,
                "human",
                None,
                Some(scope),
                "run",
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        store
            .transition_run(&run_id, "running", "kernel", "approval decided", json!({}))
            .unwrap();
        let process = store
            .create_process(
                &run_id,
                &task_id,
                None,
                "verification",
                Some(&["true".to_string()]),
                None,
                None,
                "/tmp",
                "boot-test",
                true,
                false,
            )
            .unwrap();
        store
            .update_process(
                &process.id,
                &task_id,
                &run_id,
                "running",
                None,
                None,
                None,
                None,
                None,
                Some("process.spawned"),
                json!({
                    "process_id": process.id,
                    "purpose": "verification",
                    "required_for_completion": true,
                }),
            )
            .unwrap();
        let during = store.views_snapshot(true, None, None).unwrap();
        assert_eq!(during["runs"][0]["activity"], json!("process"));
        assert_fold_equivalent(&store);
        store
            .update_process(
                &process.id,
                &task_id,
                &run_id,
                "exited",
                None,
                None,
                Some(0),
                None,
                None,
                Some("process.exited"),
                json!({"process_id": process.id, "exit_code": 0}),
            )
            .unwrap();
        let extra_grant = store
            .create_grant(
                &task_id,
                Some(&run_id),
                &GrantScope {
                    tool_name: Some("shell".to_string()),
                    risk_class: Some("write".to_string()),
                    ..Default::default()
                },
                "test",
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        store.revoke_grant(&extra_grant.id).unwrap();

        store
            .register_view(
                &chat_bundle(),
                "builtin",
                true,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        let mut patched = chat_bundle();
        patched.manifest.author = "operator".to_string();
        patched.skin = json!({"accent": "pink"});
        let patch = store
            .propose_view_patch(
                "chat",
                1,
                "pink accent",
                "operator",
                Some(&task_id),
                &patched,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();
        store
            .apply_view_patch(
                &patch.patch_id,
                "operator",
                true,
                false,
                false,
                DEFAULT_MAX_BUNDLE_BYTES,
            )
            .unwrap();

        let snapshot = store.views_snapshot(true, None, None).unwrap();
        assert_eq!(snapshot["views"][0]["pinned_version"], json!(2));
        assert_eq!(snapshot["approvals"].as_array().unwrap().len(), 0);
        assert_eq!(snapshot["grants"].as_array().unwrap().len(), 2);
        assert_fold_equivalent(&store);
    }

    #[test]
    fn snapshot_fold_equivalence_parent_child_tree() {
        let (_home, store) = open_store("tree-fold");
        let mut req = CreateTaskRequest::new("root task: build the thing");
        req.title = Some("root task".to_string());
        req.repo_path = Some("/tmp/repo".to_string());
        req.budget = Budget {
            max_model_steps: 100,
            max_tool_calls: 300,
            max_wall_secs: 7200,
            max_estimated_cost_usd: Some(4.0),
            max_input_tokens: Some(10_000),
            max_output_tokens: Some(10_000),
        };
        let root = store
            .create_task(&req, None, None, Some("base-sha"))
            .unwrap();
        let root_id = root.task.id.clone();

        // Snapshot at S (root only), then spawn child +
        // grandchild: snapshot(S) + events(S+1..T) must equal
        // snapshot(T), tree fields included.
        let at_s = store.views_snapshot(true, None, None).unwrap();
        let seq_s = at_s["seq"].as_i64().unwrap();

        let mut child_req = SpawnChildRequest::new("implement module a with tests");
        child_req.title = Some("child task".to_string());
        child_req.role = Some("implement".to_string());
        let child = store
            .spawn_child(&root.run.id, &child_req, "views-spawn-1")
            .unwrap();
        let mut grand_req = SpawnChildRequest::new("write the module a tests");
        grand_req.title = Some("grandchild task".to_string());
        grand_req.role = Some("test".to_string());
        let grandchild = store
            .spawn_child(&child.run.id, &grand_req, "views-spawn-2")
            .unwrap();

        let snapshot = store.views_snapshot(true, None, None).unwrap();
        // One tree entry per root, §5.1 shape; nesting on tasks.
        assert_eq!(
            snapshot["trees"],
            json!([{"tree_id": root_id, "root_task_id": root_id}])
        );
        let tasks = snapshot["tasks"].as_array().unwrap();
        assert_eq!(tasks.len(), 3);
        assert_eq!(tasks[0]["parent_task_id"], Value::Null);
        assert_eq!(tasks[0]["tree_id"], json!(root_id));
        assert_eq!(tasks[0]["depth"], json!(0));
        assert_eq!(tasks[0]["role"], Value::Null);
        assert_eq!(tasks[0]["spawn_seq"], Value::Null);
        assert_eq!(tasks[1]["task_id"], json!(child.task.id));
        assert_eq!(tasks[1]["parent_task_id"], json!(root_id));
        assert_eq!(tasks[1]["tree_id"], json!(root_id));
        assert_eq!(tasks[1]["depth"], json!(1));
        assert_eq!(tasks[1]["role"], json!("implement"));
        assert_eq!(tasks[1]["spawn_seq"], json!(1));
        assert_eq!(tasks[2]["task_id"], json!(grandchild.task.id));
        assert_eq!(tasks[2]["parent_task_id"], json!(child.task.id));
        assert_eq!(tasks[2]["tree_id"], json!(root_id));
        assert_eq!(tasks[2]["depth"], json!(2));
        assert_eq!(tasks[2]["role"], json!("test"));
        assert_eq!(tasks[2]["spawn_seq"], json!(1));

        // tree_id filter matches the root and returns the
        // whole tree; a child id is not a tree_id.
        let by_tree = store.views_snapshot(true, Some(&root_id), None).unwrap();
        assert_eq!(by_tree["tasks"].as_array().unwrap().len(), 3);
        assert_eq!(by_tree["trees"].as_array().unwrap().len(), 1);
        assert_eq!(by_tree["seq"], snapshot["seq"]);
        let by_child = store
            .views_snapshot(true, Some(&child.task.id), None)
            .unwrap();
        assert_eq!(by_child["tasks"].as_array().unwrap().len(), 0);

        // Fold from empty and fold from snapshot(S) both land
        // on snapshot(T) section for section.
        assert_fold_equivalent(&store);
        let mut folded = at_s;
        for event in store.events_after(seq_s, None, 10_000).unwrap() {
            fold_snapshot_event(&mut folded, &event);
        }
        assert_eq!(folded["seq"], snapshot["seq"], "seq");
        for section in [
            "trees",
            "tasks",
            "runs",
            "approvals",
            "grants",
            "processes",
            "views",
        ] {
            assert_eq!(
                folded[section],
                snapshot[section],
                "section {section} diverged\nfolded: {}\nsnapshot: {}",
                serde_json::to_string_pretty(&folded[section]).unwrap(),
                serde_json::to_string_pretty(&snapshot[section]).unwrap()
            );
        }
    }

    #[test]
    fn snapshot_filters_and_redaction() {
        let (_home, store) = open_store("filters");
        let mut req = CreateTaskRequest::new("secret task");
        req.title = Some("api_key=supersecretvalue123 task".to_string());
        let first = store.create_task(&req, None, None, None).unwrap();
        let second = store
            .create_task(&CreateTaskRequest::new("other"), None, None, None)
            .unwrap();
        store
            .transition_run(&second.run.id, "cancelled", "human", "no", json!({}))
            .unwrap();

        let all = store.views_snapshot(true, None, None).unwrap();
        assert_eq!(all["tasks"].as_array().unwrap().len(), 2);
        let title = all["tasks"][0]["title"].as_str().unwrap();
        assert!(
            !title.contains("supersecretvalue123"),
            "title redacted: {title}"
        );

        let by_tree = store
            .views_snapshot(true, Some(&first.task.id), None)
            .unwrap();
        assert_eq!(by_tree["tasks"].as_array().unwrap().len(), 1);
        assert_eq!(
            by_tree["seq"], all["seq"],
            "filters never change seq semantics"
        );
        let by_status = store.views_snapshot(true, None, Some("cancelled")).unwrap();
        assert_eq!(by_status["tasks"].as_array().unwrap().len(), 1);
        assert_eq!(by_status["tasks"][0]["task_id"], json!(second.task.id));
        // Default bound still includes recent terminal work.
        let bounded = store.views_snapshot(false, None, None).unwrap();
        assert_eq!(bounded["tasks"].as_array().unwrap().len(), 2);
    }
}
