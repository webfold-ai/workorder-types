//! Work tracking — projects, work items, cycles, states, relations.
//!
//! The delivery surface: what Plane calls a work item and Jira calls an issue.
//!
//! Originated in biota's `http-server/src/kernel/runtime.rs` (module `work`, feature-gated
//! `opsfold-work-items`), which was itself the current copy of code opsfold previously read via a
//! frozen pre-deletion snapshot of `bedrock`. Consolidated here as the one copy every consumer
//! depends on.
//!
//! Deliberately dependency-light and free of any rendering/UI coupling: the original module's
//! `to_record()`/`to_records()` projection into biota's `ui::dataview::Record` stays in biota as
//! a wrapper around these types, since that's a presentation concern specific to one consumer,
//! not part of the shared model.
//!
//! ## The HashTrinity face
//! - **B** = [`WorkItem`] — what a unit of work *is*: state, assignee, estimate, dates.
//! - **B/U** = [`Backlog`] — the accumulator. Cycle membership, blocking graph and per-state
//!   counts are certified once, then read O(1).
//! - **NB** = the blocked item. Work that *cannot* start is the flaw that reorders a plan, so
//!   [`Backlog::blocked`] is a first-class query rather than a filter someone remembers to apply.
//!
//! ## Why external requester is on the item from day one
//! Retrofitting a customer-facing reporter onto an internal-only schema is the expensive version
//! of that migration, so [`WorkItem`] carries `requester` and `customer` now, even while only
//! staff create items.

use serde::{Deserialize, Serialize};
use wirefold::Table;

pub type ItemId = String;
pub type ProjectId = String;
pub type CycleId = String;
pub type CommentId = String;

// ── comments ────────────────────────────────────────────────────────────────────────────────────

/// A comment thread lives on the item, not under a block. An id, an author, a body, and the day
/// it was written.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Comment {
    pub id: CommentId,
    pub author: String,
    pub text: String,
    /// Days since epoch. Deliberately not a `chrono` type, so this module stays dependency-light.
    pub created_day: Option<i64>,
}

impl Comment {
    pub fn new(id: impl Into<CommentId>, text: impl Into<String>) -> Self {
        Comment {
            id: id.into(),
            author: String::new(),
            text: text.into(),
            created_day: None,
        }
    }

    pub fn by(mut self, author: impl Into<String>) -> Self {
        self.author = author.into();
        self
    }

    pub fn on_day(mut self, day: i64) -> Self {
        self.created_day = Some(day);
        self
    }
}

// ── states ──────────────────────────────────────────────────────────────────────────────────────

/// Where an item sits in its lifecycle. `group` is what burndown and "is it done" read; the
/// human-facing name is per-project so a team can say "In Review" without changing semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateGroup {
    Backlog,
    Unstarted,
    Started,
    Completed,
    Cancelled,
}

impl StateGroup {
    /// Completed *and* cancelled both leave the board — cancelled work is finished work that
    /// produced nothing, and counting it as open makes every burndown lie.
    pub fn is_terminal(self) -> bool {
        matches!(self, StateGroup::Completed | StateGroup::Cancelled)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            StateGroup::Backlog => "backlog",
            StateGroup::Unstarted => "unstarted",
            StateGroup::Started => "started",
            StateGroup::Completed => "completed",
            StateGroup::Cancelled => "cancelled",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// Stable persisted identity, supplied by the owning application. Never inferred from a name or slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Project binding of the persisted state. An unbound in-memory state leaves this absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    pub name: String,
    pub group: StateGroup,
}

impl State {
    pub fn new(name: impl Into<String>, group: StateGroup) -> Self {
        State {
            id: None,
            project_id: None,
            name: name.into(),
            group,
        }
    }

    pub fn identified(mut self, id: impl Into<String>, project_id: impl Into<ProjectId>) -> Self {
        self.id = Some(id.into());
        self.project_id = Some(project_id.into());
        self
    }
}

/// How two items relate. Stored once on the source item; [`Backlog`] certifies the inverse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationKind {
    Blocks,
    Duplicates,
    Relates,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Relation {
    pub kind: RelationKind,
    pub target: ItemId,
}

// ── B: the work item ────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkItem {
    pub id: ItemId,
    pub title: String,
    pub project: ProjectId,
    /// Authorized tenant/workspace context supplied by the application adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    pub state: State,
    /// Canonical ordered assignees; the first remains the primary assignee for single-owner UIs.
    /// Older serialized `assignee: string|null` values are accepted on read only.
    #[serde(
        default,
        alias = "assignee",
        deserialize_with = "deserialize_assignees"
    )]
    pub assignees: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<i64>,
    /// Persisted optimistic-concurrency revision; wall time is not a revision counter.
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// Source instants, kept separately from day-based planning to avoid losing precision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<String>,
    pub labels: Vec<String>,
    /// Story points or hours — the unit is the project's business.
    pub estimate: Option<f64>,
    /// 0 none, 1 urgent, 2 high, 3 medium, 4 low — Linear's ordering, where 1 sorts above 4.
    /// `0` is "nobody has said", which is different from "low": a board that treats unset as
    /// low silently buries new work.
    pub priority: u8,
    pub cycle: Option<CycleId>,
    pub parent: Option<ItemId>,
    pub relations: Vec<Relation>,
    /// Days since epoch. Deliberately not a chrono type: this crate stays dependency-light and
    /// compiles to WASM, and every consumer already has its own date handling.
    pub start_day: Option<i64>,
    pub due_day: Option<i64>,
    /// Set when the item entered a terminal state — burndown reads this, not `updated_at`.
    pub completed_day: Option<i64>,
    /// Who asked for this. `None` = staff-originated. Present from day one for the Zammad path.
    pub requester: Option<String>,
    /// The customer organisation this work is for, if any.
    pub customer: Option<String>,
    /// Infrastructure this item is about.
    pub subjects: Vec<String>,
    /// Who last wrote to this item through a handler. Empty means no handler has touched it.
    pub author: String,
    /// Comments are threaded under the item, not under a block.
    pub comments: Vec<Comment>,
    /// The body, as Markdown. A title alone cannot carry a repro, a command or a decision, so
    /// every one of those ended up in a comment where it could not be edited.
    pub description: String,
    /// Images and links hung off the item. Held here rather than inside `description` so a
    /// client can list them without parsing Markdown, and so a link keeps its own label.
    pub attachments: Vec<Attachment>,
}

/// A file, image or URL attached to a work item.
///
/// `url` is a reference, never inline bytes: an object store already holds blobs, and a base64
/// payload here would be copied into every snapshot of the whole backlog.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    pub id: String,
    /// `image` renders inline; `link` renders as an anchor; `file` renders as a download. An
    /// unknown kind renders as a link, which is the safe reading of an unrecognised reference.
    pub kind: String,
    pub name: String,
    pub url: String,
}

impl Attachment {
    pub fn new(
        id: impl Into<String>,
        kind: impl Into<String>,
        name: impl Into<String>,
        url: impl Into<String>,
    ) -> Self {
        Attachment {
            id: id.into(),
            kind: kind.into(),
            name: name.into(),
            url: url.into(),
        }
    }
}

impl WorkItem {
    pub fn new(
        id: impl Into<ItemId>,
        title: impl Into<String>,
        project: impl Into<ProjectId>,
        state: State,
    ) -> Self {
        WorkItem {
            id: id.into(),
            title: title.into(),
            project: project.into(),
            workspace_id: None,
            state,
            assignees: Vec::new(),
            number: None,
            position: None,
            revision: 0,
            created_by: None,
            created_at: None,
            updated_at: None,
            start_at: None,
            due_at: None,
            labels: Vec::new(),
            estimate: None,
            cycle: None,
            parent: None,
            relations: Vec::new(),
            start_day: None,
            due_day: None,
            completed_day: None,
            requester: None,
            customer: None,
            subjects: Vec::new(),
            author: String::new(),
            comments: Vec::new(),
            description: String::new(),
            attachments: Vec::new(),
            priority: 0,
        }
    }

    pub fn prioritised(mut self, priority: u8) -> Self {
        self.priority = priority.min(4);
        self
    }

    pub fn assigned_to(mut self, who: impl Into<String>) -> Self {
        self.assignees = vec![who.into()];
        self
    }

    /// Read the primary assignee without introducing a second mutable owner field.
    pub fn assignee(&self) -> Option<&str> {
        self.assignees.first().map(String::as_str)
    }

    pub fn assigned_to_many(mut self, assignees: Vec<String>) -> Self {
        self.assignees = assignees;
        self
    }

    pub fn estimated(mut self, points: f64) -> Self {
        self.estimate = Some(points);
        self
    }

    pub fn in_cycle(mut self, cycle: impl Into<CycleId>) -> Self {
        self.cycle = Some(cycle.into());
        self
    }

    pub fn scheduled(mut self, start_day: i64, due_day: i64) -> Self {
        self.start_day = Some(start_day);
        self.due_day = Some(due_day);
        self
    }

    pub fn blocked_by_nothing(self) -> Self {
        self
    }

    pub fn authored_by(mut self, author: impl Into<String>) -> Self {
        self.author = author.into();
        self
    }

    pub fn blocking(mut self, target: impl Into<ItemId>) -> Self {
        self.relations.push(Relation {
            kind: RelationKind::Blocks,
            target: target.into(),
        });
        self
    }

    pub fn for_customer(
        mut self,
        customer: impl Into<String>,
        requester: impl Into<String>,
    ) -> Self {
        self.customer = Some(customer.into());
        self.requester = Some(requester.into());
        self
    }

    pub fn about(mut self, subject: impl Into<String>) -> Self {
        self.subjects.push(subject.into());
        self
    }

    pub fn described(mut self, markdown: impl Into<String>) -> Self {
        self.description = markdown.into();
        self
    }

    /// Attach by id. Re-attaching the same id replaces it, so a rename is not a duplicate.
    pub fn attach(&mut self, attachment: Attachment) {
        match self.attachments.iter_mut().find(|a| a.id == attachment.id) {
            Some(slot) => *slot = attachment,
            None => self.attachments.push(attachment),
        }
    }

    /// Returns whether anything was removed, so a caller can answer 404 rather than pretend.
    pub fn detach(&mut self, id: &str) -> bool {
        let before = self.attachments.len();
        self.attachments.retain(|a| a.id != id);
        before != self.attachments.len()
    }

    pub fn is_open(&self) -> bool {
        !self.state.group.is_terminal()
    }

    /// Move to a new state, stamping or clearing completion. Returns whether anything changed.
    pub fn set_state(&mut self, state: State, today: i64) -> bool {
        if self.state == state {
            return false;
        }
        let was_terminal = self.state.group.is_terminal();
        let now_terminal = state.group.is_terminal();
        self.state = state;
        if now_terminal && !was_terminal {
            self.completed_day = Some(today);
        } else if !now_terminal && was_terminal {
            // Reopened work is not still completed.
            self.completed_day = None;
        }
        true
    }

    /// Overdue = has a due date, that date has passed, and it is still open.
    pub fn is_overdue(&self, today: i64) -> bool {
        match self.due_day {
            Some(due) => self.is_open() && due < today,
            None => false,
        }
    }
}

// ── containers ──────────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Project {
    pub id: ProjectId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<i64>,
    #[serde(default)]
    pub is_public: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<String>,
    pub states: Vec<State>,
    pub archived: bool,
}

impl Project {
    /// A project with the conventional five states. A team that wants different names replaces
    /// `states`; the groups are what the system reasons about.
    pub fn new(id: impl Into<ProjectId>, name: impl Into<String>) -> Self {
        Project {
            id: id.into(),
            workspace_id: None,
            name: name.into(),
            description: String::new(),
            space_id: None,
            position: None,
            is_public: false,
            created_at: None,
            updated_at: None,
            archived_at: None,
            states: vec![
                State::new("Backlog", StateGroup::Backlog),
                State::new("Todo", StateGroup::Unstarted),
                State::new("In Progress", StateGroup::Started),
                State::new("Done", StateGroup::Completed),
                State::new("Cancelled", StateGroup::Cancelled),
            ],
            archived: false,
        }
    }

    pub fn state(&self, name: &str) -> Option<&State> {
        self.states.iter().find(|s| s.name == name)
    }
}

fn deserialize_assignees<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Assignees {
        Many(Vec<String>),
        Legacy(Option<String>),
    }
    match Assignees::deserialize(deserializer)? {
        Assignees::Many(values) => Ok(values),
        Assignees::Legacy(value) => Ok(value.into_iter().collect()),
    }
}

/// The planning-ladder rung a cycle sits on. Each rung nests inside the one above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CycleKind {
    /// Three days, one artifact.
    Arc,
    /// Ten working days, six arcs.
    Horizon,
    /// Six weeks, three horizons.
    Train,
    /// Four trains, 24 weeks.
    StableLine,
}

impl CycleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CycleKind::Arc => "arc",
            CycleKind::Horizon => "horizon",
            CycleKind::Train => "train",
            CycleKind::StableLine => "stable_line",
        }
    }
}

/// A time-boxed iteration. Sprint, in other vocabularies. With `kind` and `parent` it also
/// expresses the planning ladder: arcs inside horizons inside trains inside stable lines.
#[derive(Clone, Debug, PartialEq)]
pub struct Cycle {
    pub id: CycleId,
    pub project: ProjectId,
    pub name: String,
    pub start_day: i64,
    pub end_day: i64,
    pub kind: CycleKind,
    pub parent: Option<CycleId>,
}

impl Cycle {
    pub fn new(
        id: impl Into<CycleId>,
        project: impl Into<ProjectId>,
        name: impl Into<String>,
        start_day: i64,
        end_day: i64,
    ) -> Self {
        Cycle {
            id: id.into(),
            project: project.into(),
            name: name.into(),
            start_day,
            end_day,
            kind: CycleKind::Arc,
            parent: None,
        }
    }

    pub fn with_kind(mut self, kind: CycleKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn under(mut self, parent: impl Into<CycleId>) -> Self {
        self.parent = Some(parent.into());
        self
    }

    pub fn contains(&self, day: i64) -> bool {
        day >= self.start_day && day <= self.end_day
    }

    pub fn length_days(&self) -> i64 {
        (self.end_day - self.start_day).max(0) + 1
    }
}

/// One day of a burndown: how much work remained at end of that day.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BurndownPoint {
    pub day: i64,
    /// Estimate still open at end of day.
    pub remaining: f64,
    /// Straight-line ideal from the cycle's starting total to zero.
    pub ideal: f64,
}

// ── B/U: the backlog accumulator ────────────────────────────────────────────────────────────────

/// Every item, plus the indexes certified over them.
#[derive(Clone, Debug, Default)]
pub struct Backlog {
    items: Table<ItemId, WorkItem>,
    by_cycle: Table<CycleId, Vec<ItemId>>,
    /// item → items that block it (the inverse of the stored `Blocks` relation). `Vec`, not a
    /// set — `certify` checks membership itself before each push (hashtrinity has no keyed set).
    blocked_by: Table<ItemId, Vec<ItemId>>,
    children: Table<ItemId, Vec<ItemId>>,
    /// Cycles are authored data. A parent chain makes the planning ladder queryable.
    pub(crate) cycles: Table<CycleId, Cycle>,
    /// cycle → direct child cycles, derived from `Cycle::parent`.
    pub(crate) cycle_children: Table<CycleId, Vec<CycleId>>,
    /// Projects are authored data, exactly as cycles are. Before this, a project existed only as
    /// whatever string somebody typed on an item, so two spellings were two projects and a
    /// picker had nothing real to offer.
    pub(crate) projects: Table<ProjectId, Project>,
}

impl Backlog {
    pub fn new() -> Self {
        Backlog::default()
    }

    pub fn insert(&mut self, item: WorkItem) {
        self.items.put(item.id.clone(), item);
    }

    pub fn get(&self, id: &str) -> Option<&WorkItem> {
        self.items.get(&id.to_string())
    }

    /// Direct in-place access to the item at `id`.
    pub fn get_mut(&mut self, id: &str) -> Option<&mut WorkItem> {
        self.items.get_mut(&id.to_string())
    }

    /// Mutate the item at `id` in place, or do nothing if it doesn't exist. Remove + edit + put
    /// rather than a `get_mut` hashtrinity's `Table` deliberately doesn't have.
    pub fn update<T>(&mut self, id: &str, f: impl FnOnce(&mut WorkItem) -> T) -> Option<T> {
        let key = id.to_string();
        let mut item = self.items.remove(&key)?;
        let out = f(&mut item);
        self.items.put(key, item);
        Some(out)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn items(&self) -> impl Iterator<Item = &WorkItem> {
        self.items.iter().map(|(_, item)| item)
    }

    /// Rebuild cycle membership, the blocking inverse and the sub-item index. One pass.
    pub fn certify(&mut self) {
        self.by_cycle = Table::new();
        self.blocked_by = Table::new();
        self.children = Table::new();
        self.cycle_children = Table::new();

        for item in self.items.iter().map(|(_, v)| v) {
            if let Some(cycle) = &item.cycle {
                self.by_cycle.push(cycle.clone(), item.id.clone());
            }
            if let Some(parent) = &item.parent {
                self.children.push(parent.clone(), item.id.clone());
            }
            for relation in &item.relations {
                if relation.kind == RelationKind::Blocks
                    && !self
                        .blocked_by
                        .neighbors(&relation.target)
                        .contains(&item.id)
                {
                    self.blocked_by
                        .push(relation.target.clone(), item.id.clone());
                }
            }
        }

        for (_, cycle) in self.cycles.iter() {
            if let Some(parent) = &cycle.parent {
                self.cycle_children.push(parent.clone(), cycle.id.clone());
            }
        }
    }

    pub fn in_cycle(&self, cycle: &str) -> Vec<&WorkItem> {
        self.by_cycle
            .neighbors(&cycle.to_string())
            .iter()
            .filter_map(|id| self.items.get(id))
            .collect()
    }

    /// Items whose cycle is `root` or any descendant cycle in the ladder. This is how
    /// "what shipped in train 3" becomes a single query.
    pub fn items_in_cycle_tree(&self, root: &str) -> Vec<&WorkItem> {
        let mut out = self.in_cycle(root);
        let mut queue: Vec<String> = self.cycle_children.neighbors(&root.to_string()).to_vec();
        let mut seen = std::collections::BTreeSet::new();
        seen.insert(root.to_string());
        while let Some(current) = queue.pop() {
            if !seen.insert(current.clone()) {
                continue;
            }
            out.extend(self.in_cycle(&current));
            queue.extend(self.cycle_children.neighbors(&current).iter().cloned());
        }
        out
    }

    pub fn add_cycle(&mut self, cycle: Cycle) {
        self.cycles.put(cycle.id.clone(), cycle);
    }

    pub fn add_project(&mut self, project: Project) {
        self.projects.put(project.id.clone(), project);
    }

    pub fn get_project(&self, id: &str) -> Option<&Project> {
        self.projects.get(&id.to_string())
    }

    /// Every declared project, plus any project an item names that was never declared.
    ///
    /// The second half matters: items predate this table, and a picker that offered only
    /// declared projects would hide the project half the backlog is already filed under.
    pub fn projects(&self) -> Vec<Project> {
        let mut out: Vec<Project> = self.projects.iter().map(|(_, p)| p.clone()).collect();
        for (_, item) in self.items.iter() {
            if !item.project.is_empty() && !out.iter().any(|p| p.id == item.project) {
                out.push(Project::new(item.project.clone(), item.project.clone()));
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn get_cycle(&self, id: &str) -> Option<&Cycle> {
        self.cycles.get(&id.to_string())
    }

    pub fn cycles(&self) -> impl Iterator<Item = &Cycle> {
        self.cycles.iter().map(|(_, cycle)| cycle)
    }

    pub fn children_of(&self, id: &str) -> Vec<&WorkItem> {
        self.children
            .neighbors(&id.to_string())
            .iter()
            .filter_map(|c| self.items.get(c))
            .collect()
    }

    /// Items that block `id` and are themselves still open. A blocker that is done no longer
    /// blocks — treating it otherwise is the classic stale-dependency bug.
    pub fn blockers_of(&self, id: &str) -> Vec<&WorkItem> {
        self.blocked_by
            .neighbors(&id.to_string())
            .iter()
            .filter_map(|b| self.items.get(b))
            .filter(|b| b.is_open())
            .collect()
    }

    /// Open items with at least one open blocker — the NB face, work that cannot start.
    pub fn blocked(&self) -> Vec<&WorkItem> {
        let mut out: Vec<&WorkItem> = self
            .items
            .iter()
            .map(|(_, v)| v)
            .filter(|item| item.is_open() && !self.blockers_of(&item.id).is_empty())
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Open items with no open blockers — what can actually be picked up next.
    pub fn ready(&self) -> Vec<&WorkItem> {
        let mut out: Vec<&WorkItem> = self
            .items
            .iter()
            .map(|(_, v)| v)
            .filter(|item| item.is_open() && self.blockers_of(&item.id).is_empty())
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub fn overdue(&self, today: i64) -> Vec<&WorkItem> {
        let mut out: Vec<&WorkItem> = self
            .items
            .iter()
            .map(|(_, v)| v)
            .filter(|item| item.is_overdue(today))
            .collect();
        out.sort_by(|a, b| a.due_day.cmp(&b.due_day).then_with(|| a.id.cmp(&b.id)));
        out
    }

    /// Count of open items per state name, for board column headers. Sorted by name — `Table`'s
    /// own order is arbitrary (hash-bucket layout), and this feeds a rendered list a human reads.
    pub fn counts_by_state(&self) -> Vec<(String, usize)> {
        let mut counts: Table<String, i64> = Table::new();
        for item in self.items.iter().map(|(_, v)| v) {
            counts.add(item.state.name.clone(), 1);
        }
        let mut out: Vec<(String, usize)> = counts
            .iter()
            .map(|(name, &n)| (name.clone(), n as usize))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Total estimate across a cycle, and how much is complete. Rolls up through the parent
    /// chain, so a train includes every arc beneath it.
    pub fn cycle_progress(&self, cycle: &str) -> (f64, f64) {
        let mut total = 0.0;
        let mut done = 0.0;
        for item in self.items_in_cycle_tree(cycle) {
            // Cancelled work leaves the total, exactly as it does in `burndown`.
            if item.state.group == StateGroup::Cancelled {
                continue;
            }
            let points = item.estimate.unwrap_or(0.0);
            total += points;
            if item.state.group == StateGroup::Completed {
                done += points;
            }
        }
        (done, total)
    }

    /// Burndown across a cycle's days.
    ///
    /// Remaining on a given day counts every item not yet completed *by end of that day*, using
    /// `completed_day`. Cancelled work is removed from the total rather than counted as burned —
    /// otherwise cancelling a story looks identical to finishing it.
    pub fn burndown(&self, cycle: &Cycle) -> Vec<BurndownPoint> {
        let (points, _) = self.burndown_with_unit(cycle);
        points
    }

    /// Burndown, and the unit it is measured in.
    ///
    /// Points when the cycle has any estimate at all, otherwise a count of items. A team that
    /// does not estimate is the common case, and measuring them in points draws a flat zero line
    /// that reads as a broken chart rather than as "nobody estimated". The unit is returned so
    /// the caller can say which it is instead of leaving the reader to guess.
    pub fn burndown_with_unit(&self, cycle: &Cycle) -> (Vec<BurndownPoint>, &'static str) {
        let items = self.items_in_cycle_tree(&cycle.id);
        let estimated: f64 = items
            .iter()
            .filter(|i| i.state.group != StateGroup::Cancelled)
            .map(|i| i.estimate.unwrap_or(0.0))
            .sum();
        let by_points = estimated > 0.0;
        let weight = |item: &WorkItem| {
            if by_points {
                item.estimate.unwrap_or(0.0)
            } else {
                1.0
            }
        };
        let total: f64 = items
            .iter()
            .filter(|i| i.state.group != StateGroup::Cancelled)
            .map(|i| weight(i))
            .sum();

        let days = cycle.length_days().max(1);
        let mut out = Vec::with_capacity(days as usize);
        for offset in 0..days {
            let day = cycle.start_day + offset;
            let remaining: f64 = items
                .iter()
                .filter(|item| item.state.group != StateGroup::Cancelled)
                .filter(|item| match item.completed_day {
                    Some(done) => done > day,
                    None => true,
                })
                .map(|item| weight(item))
                .sum();
            let ideal = if days <= 1 {
                0.0
            } else {
                total * (1.0 - offset as f64 / (days - 1) as f64)
            };
            out.push(BurndownPoint {
                day,
                remaining,
                ideal,
            });
        }
        (out, if by_points { "points" } else { "items" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day_state() -> State {
        State::new("In Progress", StateGroup::Started)
    }

    #[test]
    fn set_state_stamps_and_clears_completed_day() {
        let mut item = WorkItem::new("i1", "test", "p1", day_state());
        assert!(item.set_state(State::new("Done", StateGroup::Completed), 10));
        assert_eq!(item.completed_day, Some(10));
        assert!(item.set_state(State::new("In Progress", StateGroup::Started), 12));
        assert_eq!(item.completed_day, None);
    }

    #[test]
    fn blocked_and_ready_partition_open_items() {
        let mut backlog = Backlog::new();
        // "b".blocking("a") means b blocks a — a is the one that cannot start.
        backlog.insert(WorkItem::new("a", "blocked", "p1", day_state()));
        backlog.insert(WorkItem::new("b", "blocker", "p1", day_state()).blocking("a"));
        backlog.certify();

        assert_eq!(backlog.blocked().len(), 1);
        assert_eq!(backlog.blocked()[0].id, "a");
        assert!(backlog.ready().iter().any(|i| i.id == "b"));
    }

    #[test]
    fn cycle_tree_rolls_up_through_parent_chain() {
        let mut backlog = Backlog::new();
        backlog.add_cycle(
            Cycle::new("horizon1", "p1", "Horizon 1", 0, 9).with_kind(CycleKind::Horizon),
        );
        backlog.add_cycle(
            Cycle::new("arc1", "p1", "Arc 1", 0, 2)
                .with_kind(CycleKind::Arc)
                .under("horizon1"),
        );
        backlog.insert(
            WorkItem::new("i1", "in arc", "p1", day_state())
                .in_cycle("arc1")
                .estimated(3.0),
        );
        backlog.certify();

        assert_eq!(backlog.in_cycle("arc1").len(), 1);
        assert_eq!(backlog.items_in_cycle_tree("horizon1").len(), 1);
    }
}
