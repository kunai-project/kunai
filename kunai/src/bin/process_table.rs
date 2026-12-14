use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};
use std::path::PathBuf;
use std::sync::Arc;

use gene::escape_invalid_utf8;
use kunai::containers::Container;
use kunai::info::{ProcKey, StdEventInfo, TaskKey};
use kunai::util::tgkill;
use kunai_common::bpf_events::TaskInfo;
use kunai_common::creds;
use kunai_common::path::Metadata;
use kunai_common::user_ns::UserNs;

const MAX_ANCESTORS: usize = 1024;

/// Per-process state (a thread group in kernel terms).
#[derive(Debug, Clone)]
pub(crate) struct Process {
    pub(crate) image: PathBuf,
    // what eBPF saw of `image` at execve or clone, `None` if unknown
    pub(crate) image_ebpf_meta: Option<Metadata>,
    pub(crate) command_line: String,
    pub(crate) pid: i32,
    pub(crate) leader: TaskKey,
    // PF_KTHREAD is uniform across a process
    pub(crate) kthread: bool,
    pub(crate) resolved: HashMap<IpAddr, String>,
    pub(crate) container: Option<Container>,
    // ProcKey rather than TaskKey because the kernel silently re-parents
    // children to a sibling thread when the parent thread exits.
    pub(crate) real_parent_key: Option<ProcKey>,
    // children processes
    pub(crate) children: HashSet<ProcKey>,
    // keys of the threads of this process
    pub(crate) threads: HashSet<TaskKey>,
    // last parent task info seen before a re-parenting, reported in place of
    // the new parent once re-parented
    pub(crate) parent_task_info: Option<TaskInfo>,
    // flag telling if this process comes from procfs
    // parsing at kunai start
    pub(crate) procfs: bool,
    // set when the stored parent differs from the one seen in events
    pub(crate) reparented: bool,
}

impl Process {
    // A process is alive as long as one of its tasks is, the leader
    // exiting alone does not kill the process.
    #[inline(always)]
    pub(crate) fn is_alive(&self) -> bool {
        !self.threads.is_empty()
    }

    // run when the last task of the process exits
    pub(crate) fn on_exit(&mut self) {
        // this does not allocate the new map
        self.resolved.clear();
        self.resolved.shrink_to_fit();
    }
}

/// Per-task (as opposed to per-process) state.
#[derive(Debug, Clone)]
pub(crate) struct Task {
    pub(crate) proc_key: ProcKey,
    pub(crate) tgid: i32,
    pub(crate) pid: i32,
    // shared with the leader task when equal, replaced wholesale on change
    pub(crate) cgroups: Arc<[String]>,
    pub(crate) nodename: Option<Arc<str>>,
    // set on execve and clone only, so it may be stale after unshare/setns:
    // users check its inode against the event's
    pub(crate) user_ns: Option<Arc<UserNs>>,
    // Baseline credentials used to detect out-of-band tampering. Only ever set
    // from what commit_creds() installs, it is our ground truth.
    pub(crate) expected_creds: creds::Creds,
    // Credentials of the last creds_tampered event reported, used not to
    // re-fire on every subsequent event while a divergence lasts.
    pub(crate) reported_creds: Option<creds::Creds>,
    // Timestamp (ns since boot) the task was last known alive, from its last
    // event or the sweep's liveness check. The sweep skips recent ones.
    pub(crate) last_seen_alive: u64,
}

/// Process map, kept apart from [`crate::EventConsumer`] so that events can
/// borrow from it while [`crate::EventSink`] is mutably borrowed.
#[derive(Default)]
pub(crate) struct Processes(HashMap<ProcKey, Process>);

impl Deref for Processes {
    type Target = HashMap<ProcKey, Process>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Processes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Processes {
    /// get the list of ancestors given a [ProcKey]. If skip is 0 the last
    /// item is the image of the task referenced by `k`. One can skip ancestors
    /// by setting `skip` > 0.
    pub(crate) fn get_all_ancestors(&self, mut k: ProcKey, mut skip: u16) -> Vec<Cow<'_, str>> {
        let mut ancestors = vec![];
        let mut last = None;

        while let Some(task) = self.get(&k) {
            last = Some(task);
            if skip == 0 {
                ancestors.push(escape_invalid_utf8(
                    task.image.as_os_str().as_encoded_bytes(),
                ));
            } else {
                skip -= 1;
            }

            if ancestors.len() >= MAX_ANCESTORS - 1 {
                break;
            }

            k = match task.real_parent_key {
                Some(v) => v,
                None => {
                    break;
                }
            };
        }

        if ancestors.len() >= MAX_ANCESTORS - 1 {
            ancestors.push("(truncated)".into());
        } else if let Some(last) = last
            && last.pid != 1
            && !last.kthread
            && skip == 0
        {
            ancestors.push("?".into());
        }

        ancestors.reverse();
        ancestors
    }
}

/// True if no thread `t.pid` exists in process `t.tgid`. Any other error
/// keeps the task.
pub(crate) fn task_is_dead(t: &Task) -> bool {
    matches!(tgkill(t.tgid, t.pid, 0), Err(e) if e.raw_os_error() == Some(libc::ESRCH))
}

/// Processes and their tasks, kept consistent with each other.
#[derive(Default)]
pub(crate) struct ProcessTable {
    pub(crate) processes: Processes,
    pub(crate) tasks: HashMap<TaskKey, Task>,
    cap: usize,
}

/// Time (ns) a task must go unseen before the sweep checks it is alive.
const RECHECK_AFTER: u64 = 60_000_000_000;
/// Live tasks are rechecked in this many groups, spread over [`RECHECK_AFTER`],
/// so that tasks checked together don't all come due on the same sweep.
const RECHECK_GROUPS: u64 = 8;

impl ProcessTable {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            processes: Processes(HashMap::with_capacity(cap)),
            tasks: HashMap::with_capacity(cap),
            cap,
        }
    }

    /// Returns the user namespace `inum` of task `tk`, fixing up the task's
    /// one with `lookup` if it changed namespace (unshare/setns) since we
    /// last set it.
    pub(crate) fn task_user_ns(
        &mut self,
        tk: &TaskKey,
        inum: u32,
        lookup: impl FnOnce(u32) -> Option<Arc<UserNs>>,
    ) -> Option<Arc<UserNs>> {
        let task = self.tasks.get_mut(tk);
        if let Some(ns) = task.as_ref().and_then(|t| t.user_ns.as_ref())
            && ns.inum == inum
        {
            return Some(Arc::clone(ns));
        }
        let ns = lookup(inum);
        if let Some(t) = task {
            t.user_ns = ns.clone();
        }
        ns
    }

    /// `timestamp` is the event's, in ns since boot.
    pub(crate) fn track_task(&mut self, ti: &TaskInfo, timestamp: u64) {
        let tk = TaskKey::from(ti);
        let pk = ProcKey::from(ti);
        let process = self.processes.get_mut(&pk);
        if let Some(t) = self.tasks.get_mut(&tk) {
            t.last_seen_alive = timestamp;
        } else {
            let leader = process.as_ref().and_then(|p| self.tasks.get(&p.leader));
            let task = Task {
                proc_key: pk,
                tgid: ti.tgid,
                pid: ti.pid,
                cgroups: leader.map(|l| Arc::clone(&l.cgroups)).unwrap_or_default(),
                nodename: leader.and_then(|l| l.nodename.clone()),
                user_ns: leader.and_then(|l| l.user_ns.clone()),
                expected_creds: ti.creds,
                reported_creds: None,
                last_seen_alive: timestamp,
            };
            self.tasks.insert(tk, task);
        }
        if let Some(p) = process {
            p.threads.insert(tk);
        }
    }

    /// Returns true if this exit ended the whole process, false for
    /// late exits of an already exited process.
    pub(crate) fn untrack_task(&mut self, ti: &TaskInfo, pk: ProcKey, exit_group: bool) -> bool {
        let tk = TaskKey::from(ti);
        self.tasks.remove(&tk);

        match self.processes.get_mut(&pk) {
            Some(p) => {
                if !p.is_alive() {
                    return false;
                }
                p.threads.remove(&tk);
                if exit_group {
                    for t in p.threads.drain() {
                        self.tasks.remove(&t);
                    }
                }
                !p.is_alive()
            }
            // unknown process, we can only rely on what the event tells us
            None => exit_group || ti.is_thread_leader(),
        }
    }

    /// Removes the process `pk` after a successful execve and drops the
    /// [`Task`]s of all its threads but the one that exec'd.
    ///
    /// Mirrors the kernel's `de_thread()`: other threads are killed and the
    /// exec'ing one takes over the leader identity, i.e. `pk.to_thread_leader_key()`.
    ///
    /// Returns the removed [`Process`], if it was tracked.
    pub(crate) fn untrack_exec_proc(&mut self, pk: ProcKey) -> Option<Process> {
        self.processes.remove(&pk).inspect(|p| {
            let tk = pk.to_thread_leader_key();
            for t in p.threads.iter().filter(|&&t| t != tk) {
                self.tasks.remove(t);
            }
        })
    }

    /// Drops stale tasks and returns the processes it left without threads.
    /// `now` is in ns since boot.
    ///
    /// A task is stale if a newer task has its pid (the pid was reused) or if
    /// `is_dead` says so. Only tasks unseen for [`RECHECK_AFTER`] are passed
    /// to `is_dead`, and being found alive counts as being seen.
    pub(crate) fn sweep_stale_tasks(
        &mut self,
        now: u64,
        is_dead: impl Fn(&Task) -> bool,
    ) -> Vec<ProcKey> {
        let mut newest: HashMap<i32, TaskKey> = HashMap::with_capacity(self.tasks.len());
        for (tk, t) in self.tasks.iter() {
            newest
                .entry(t.pid)
                .and_modify(|n| {
                    if tk.start_time_sec() > n.start_time_sec() {
                        *n = *tk
                    }
                })
                .or_insert(*tk);
        }

        let mut stale = vec![];
        for (tk, t) in self.tasks.iter_mut() {
            if newest[&t.pid] != *tk {
                stale.push(*tk);
            } else if now.saturating_sub(t.last_seen_alive) < RECHECK_AFTER {
                continue;
            } else if is_dead(t) {
                stale.push(*tk);
            } else {
                // backdate by a pid-based share of RECHECK_AFTER so tasks
                // found alive together don't all come due on the same sweep
                let group = t.pid as u64 % RECHECK_GROUPS;
                t.last_seen_alive = now.saturating_sub(group * RECHECK_AFTER / RECHECK_GROUPS);
            }
        }

        let mut exited = vec![];
        for tk in stale {
            if let Some(t) = self.tasks.remove(&tk)
                && let Some(p) = self.processes.get_mut(&t.proc_key)
                && p.threads.remove(&tk)
                && !p.is_alive()
            {
                exited.push(t.proc_key);
            }
        }

        exited
    }

    /// Registers a thread read from procfs. A zombie thread is kept in `tasks`
    /// but not in `threads`: we will never see its exit, so it must not keep
    /// the process alive.
    pub(crate) fn track_procfs_task(
        &mut self,
        threads: &mut HashSet<TaskKey>,
        key: TaskKey,
        state: char,
        task: Task,
    ) {
        if state != 'Z' {
            threads.insert(key);
        }
        self.tasks.insert(key, task);
    }

    /// Registers the process `ti` belongs to and links it to its parent.
    // each argument is a distinct Process field, a struct would only rename them
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn insert_process(
        &mut self,
        ti: &TaskInfo,
        image: PathBuf,
        image_ebpf_meta: Option<Metadata>,
        command_line: String,
        cgroups: &[String],
        parent_key: ProcKey,
        parent_task_info: TaskInfo,
    ) {
        let pk = ProcKey::from(ti);
        let tk = TaskKey::from(ti);

        let container = Container::from_cgroups(cgroups).or_else(|| {
            Container::from_ancestors(&self.processes.get_all_ancestors(parent_key, 0))
        });

        // we track children processes, not tasks
        self.processes.entry(parent_key).and_modify(|e| {
            e.children.insert(pk);
        });

        self.processes.insert(
            pk,
            Process {
                image,
                image_ebpf_meta,
                command_line,
                pid: ti.tgid,
                // the process may first be seen from a non-leader thread
                leader: pk.to_thread_leader_key(),
                kthread: ti.is_kernel_thread(),
                resolved: HashMap::new(),
                container,
                real_parent_key: Some(parent_key),
                children: HashSet::new(),
                threads: HashSet::from([tk]),
                parent_task_info: Some(parent_task_info),
                procfs: false,
                reparented: false,
            },
        );
    }

    /// Replaces the parent of a re-parented process with the last one seen
    /// before re-parenting, and flags zombies.
    pub(crate) fn fixup_real_parent(&mut self, std_info: &mut StdEventInfo) {
        if let Some(p) = self.processes.get_mut(&std_info.process_key())
            && let Some(rpk) = p.real_parent_key
        {
            if !p.reparented && rpk == std_info.parent_key() {
                // keep the last parent state seen before a re-parenting
                p.parent_task_info = Some(std_info.bpf.parent);
            } else {
                p.reparented = true;
                if let Some(pti) = p.parent_task_info {
                    std_info.bpf.parent = pti;
                    std_info.bpf.process.zombie = true
                }
            }
        }

        // we must set the zombie flag of the parent if needed
        if self
            .processes
            .get(&std_info.parent_key())
            .map(|t| t.reparented)
            .unwrap_or_default()
        {
            std_info.bpf.parent.zombie = true
        }
    }

    pub(crate) fn shrink_to_cap(&mut self) {
        // 2x headroom so a shrunk map doesn't regrow on the next inserts
        let procs = self.processes.len();
        self.processes.shrink_to((procs * 2).max(self.cap));
        self.tasks.shrink_to((self.tasks.len() * 2).max(self.cap));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kunai_common::bpf_events;

    fn pkey(pid: i32) -> ProcKey {
        ProcKey::from_proc_uuid(kunai_common::uuid::ProcUuid {
            leader_start_time_ns: 0,
            random: 0,
            tgid: pid,
        })
    }

    fn process(pid: i32, image: &str, parent: Option<i32>) -> Process {
        let leader = TaskKey::from(&TaskInfo {
            pid,
            tgid: pid,
            ..Default::default()
        });
        Process {
            image: image.into(),
            image_ebpf_meta: None,
            command_line: String::new(),
            pid,
            leader,
            kthread: false,
            resolved: HashMap::new(),
            container: None,
            real_parent_key: parent.map(pkey),
            children: HashSet::new(),
            threads: HashSet::from([leader]),
            parent_task_info: None,
            procfs: false,
            reparented: false,
        }
    }

    fn thread(tgid: i32, pid: i32) -> TaskInfo {
        TaskInfo {
            pid,
            tgid,
            tg_uuid: kunai_common::uuid::ProcUuid {
                leader_start_time_ns: 0,
                random: 0,
                tgid,
            },
            ..Default::default()
        }
    }

    /// process 100 with threads 100 (leader), 101 and 102
    fn threaded() -> ProcessTable {
        let mut t = ProcessTable::default();
        t.processes
            .insert(pkey(100), process(100, "/bin/app", None));
        for pid in [100, 101, 102] {
            t.track_task(&thread(100, pid), 0);
        }
        t
    }

    fn exit(t: &mut ProcessTable, pid: i32, exit_group: bool) -> bool {
        t.untrack_task(&thread(100, pid), pkey(100), exit_group)
    }

    #[test]
    fn track_task_registers_threads() {
        let t = threaded();
        assert_eq!(t.tasks.len(), 3);
        assert_eq!(t.processes[&pkey(100)].threads.len(), 3);
    }

    #[test]
    fn track_task_seeds_creds_without_a_known_process() {
        let mut t = ProcessTable::default();
        let ti = TaskInfo {
            creds: creds::Creds {
                uid: 1000,
                euid: 1001,
                cap_effective: 1 << 12,
                ..Default::default()
            },
            ..thread(100, 100)
        };

        t.track_task(&ti, 1);

        let task = &t.tasks[&TaskKey::from(&ti)];
        assert_eq!(task.expected_creds, ti.creds);
        assert_eq!(task.reported_creds, None);
    }

    #[test]
    fn track_task_seeds_thread_creds_independently_of_leader() {
        let mut t = threaded();
        let leader = TaskKey::from(&thread(100, 100));
        let leader_creds = creds::Creds {
            uid: 1000,
            ..Default::default()
        };
        t.tasks.get_mut(&leader).unwrap().expected_creds = leader_creds;
        let ti = TaskInfo {
            creds: creds::Creds {
                uid: 1001,
                cap_permitted: 1 << 12,
                ..Default::default()
            },
            ..thread(100, 103)
        };

        t.track_task(&ti, 1);

        let task = &t.tasks[&TaskKey::from(&ti)];
        assert_eq!(task.expected_creds, ti.creds);
        assert_eq!(task.reported_creds, None);
        assert_eq!(t.tasks[&leader].expected_creds, leader_creds);
    }

    #[test]
    fn track_task_preserves_existing_creds_baseline_and_report() {
        let mut t: ProcessTable = threaded();
        let mut ti = thread(100, 101);
        let key = TaskKey::from(&ti);
        let baseline = t.tasks[&key].expected_creds;
        let reported = creds::Creds {
            uid: 1000,
            ..Default::default()
        };
        t.tasks.get_mut(&key).unwrap().reported_creds = Some(reported);
        ti.creds = creds::Creds {
            uid: 1001,
            ..Default::default()
        };

        t.track_task(&ti, 1);

        let task = &t.tasks[&key];
        assert_eq!(task.expected_creds, baseline);
        assert_eq!(task.reported_creds, Some(reported));
    }

    #[test]
    fn leader_exit_with_live_sibling_keeps_group() {
        let mut t = threaded();
        assert!(!exit(&mut t, 100, false));
        assert!(t.processes[&pkey(100)].is_alive());
        assert!(!t.tasks.contains_key(&TaskKey::from(&thread(100, 100))));
        assert_eq!(t.tasks.len(), 2);
    }

    #[test]
    fn sibling_exit_keeps_group() {
        let mut t = threaded();
        assert!(!exit(&mut t, 101, false));
        assert_eq!(t.processes[&pkey(100)].threads.len(), 2);
    }

    #[test]
    fn last_thread_exit_ends_group() {
        let mut t = threaded();
        assert!(!exit(&mut t, 100, false));
        assert!(!exit(&mut t, 101, false));
        assert!(exit(&mut t, 102, false));
        assert!(!t.processes[&pkey(100)].is_alive());
        assert!(t.tasks.is_empty());
    }

    #[test]
    fn exit_group_drains_all_threads() {
        let mut t = threaded();
        assert!(exit(&mut t, 101, true));
        assert!(!t.processes[&pkey(100)].is_alive());
        assert!(t.tasks.is_empty());
    }

    #[test]
    fn unknown_group_exit() {
        let mut t = ProcessTable::default();
        let mut untrack = |pid, eg| t.untrack_task(&thread(7, pid), pkey(7), eg);
        assert!(!untrack(8, false));
        assert!(untrack(8, true));
        assert!(untrack(7, false));
    }

    #[test]
    fn exit_events_do_not_resurrect_tasks() {
        let mut t = threaded();
        assert!(exit(&mut t, 101, true));
        // a late exit from an already drained thread
        assert!(!exit(&mut t, 102, false));
        assert!(t.tasks.is_empty());
    }

    #[test]
    fn sweep_keeps_process_with_live_threads() {
        let mut t = threaded();
        let app = pkey(100);
        let stale = TaskKey::from(&thread(100, 101));

        let now = RECHECK_AFTER;

        assert!(t.sweep_stale_tasks(now, |t| t.pid == 101).is_empty());
        assert!(!t.tasks.contains_key(&stale));
        assert!(!t.processes[&app].threads.contains(&stale));
        assert!(t.processes[&app].is_alive());
    }

    #[test]
    fn sweep_reports_process_without_threads() {
        let mut t = threaded();
        let app = pkey(100);

        assert_eq!(t.sweep_stale_tasks(RECHECK_AFTER, |_| true), [app]);
        assert!(t.tasks.is_empty());
        assert!(!t.processes[&app].is_alive());
    }

    #[test]
    fn sweep_skips_recently_seen_tasks() {
        let mut t = threaded();
        let app = pkey(100);
        let busy = thread(100, 101);
        let busy_key = TaskKey::from(&busy);

        let seen = RECHECK_AFTER;
        let due = seen + RECHECK_AFTER;

        t.track_task(&busy, seen);
        assert!(t.sweep_stale_tasks(seen, |_| true).is_empty());
        assert_eq!(t.processes[&app].threads, HashSet::from([busy_key]));

        assert!(t.sweep_stale_tasks(due - 1, |_| true).is_empty());
        assert_eq!(t.sweep_stale_tasks(due, |_| true), [app]);
    }

    /// Sweeps at `now`, finding every task alive, and returns the pids checked.
    fn checked_pids(t: &mut ProcessTable, now: u64) -> Vec<i32> {
        let checked = std::cell::RefCell::new(vec![]);
        t.sweep_stale_tasks(now, |t| {
            checked.borrow_mut().push(t.pid);
            false
        });
        let mut checked = checked.into_inner();
        checked.sort();
        checked
    }

    #[test]
    fn sweep_spreads_rechecks_of_live_tasks() {
        let mut t = threaded();
        let step = RECHECK_AFTER / RECHECK_GROUPS;

        assert_eq!(checked_pids(&mut t, RECHECK_AFTER), [100, 101, 102]);
        // groups are pid % 8: 102 is in group 6, 101 in 5, 100 in 4
        assert_eq!(checked_pids(&mut t, RECHECK_AFTER + 2 * step), [102]);
        assert_eq!(checked_pids(&mut t, RECHECK_AFTER + 3 * step), [101]);
    }

    #[test]
    fn task_user_ns_follows_namespace_changes() {
        let mut t = threaded();
        let tk = TaskKey::from(&thread(100, 101));
        let ns = Arc::new(UserNs {
            inum: 42,
            ..Default::default()
        });
        let known = |inum| (inum == 42).then(|| Arc::clone(&ns));

        // the task is seen in a namespace before its maps get written
        assert!(t.task_user_ns(&tk, 42, |_| None).is_none());

        assert!(Arc::ptr_eq(&t.task_user_ns(&tk, 42, known).unwrap(), &ns));
        assert!(Arc::ptr_eq(t.tasks[&tk].user_ns.as_ref().unwrap(), &ns));
        // the task's one is used without lookup
        assert!(t.task_user_ns(&tk, 42, |_| unreachable!()).is_some());

        // unshare to an unknown namespace drops the stale one
        assert!(t.task_user_ns(&tk, 43, known).is_none());
        assert!(t.tasks[&tk].user_ns.is_none());
    }

    #[test]
    fn sweep_drops_task_whose_pid_was_reused() {
        let mut t = threaded();
        let app = pkey(100);
        let old = TaskKey::from(&thread(100, 101));
        // pid 101 recycled by a thread of another process, 5s later
        let reuser = TaskInfo {
            start_time: 5_000_000_000,
            ..thread(200, 101)
        };
        let reuser_key = TaskKey::from(&reuser);
        t.track_task(&reuser, 0);

        assert!(t.sweep_stale_tasks(1, |_| false).is_empty());
        assert!(!t.tasks.contains_key(&old));
        assert!(!t.processes[&app].threads.contains(&old));
        assert!(t.tasks.contains_key(&reuser_key));
    }

    #[test]
    fn procfs_zombie_leader_does_not_keep_process_alive() {
        let app = pkey(100);
        let leader = thread(100, 100);
        let sibling = thread(100, 101);
        let mut proc = process(100, "/bin/app", None);
        proc.threads.clear();

        let mut t = ProcessTable::default();
        for (ti, state) in [(leader, 'Z'), (sibling, 'S')] {
            let task = Task {
                proc_key: app,
                tgid: ti.tgid,
                pid: ti.pid,
                cgroups: Arc::from([]),
                nodename: None,
                user_ns: None,
                expected_creds: creds::Creds::default(),
                reported_creds: None,
                last_seen_alive: 0,
            };
            t.track_procfs_task(&mut proc.threads, TaskKey::from(&ti), state, task);
        }

        // the leader task is kept, startup container detection reads its cgroups
        assert!(t.tasks.contains_key(&TaskKey::from(&leader)));
        assert_eq!(proc.threads, HashSet::from([TaskKey::from(&sibling)]));

        // so the sibling exit ends the process
        t.processes.insert(app, proc);
        assert!(t.untrack_task(&sibling, app, false));
    }

    #[test]
    fn process_seen_from_non_leader_has_leader_key() {
        let init = pkey(1);
        let app = pkey(100);
        let sibling = thread(100, 101);
        let mut t = ProcessTable::default();
        t.processes.insert(init, process(1, "/sbin/init", None));

        t.insert_process(
            &sibling,
            "/bin/app".into(),
            None,
            String::new(),
            &[],
            init,
            thread(1, 1),
        );

        let p = &t.processes;
        assert_eq!(p[&app].leader, TaskKey::from(&thread(100, 100)));
        assert_eq!(p[&app].threads, HashSet::from([TaskKey::from(&sibling)]));
        assert!(p[&init].children.contains(&app));
    }

    fn std_info(process: TaskInfo, parent: TaskInfo) -> StdEventInfo {
        StdEventInfo::from_bpf(
            bpf_events::EventInfo {
                process,
                parent,
                ..Default::default()
            },
            0,
        )
    }

    #[test]
    fn reparented_process_uses_last_parent_seen() {
        let mut t = ProcessTable {
            processes: rooted_chain(),
            ..Default::default()
        };
        let init = thread(1, 1);
        let ls = thread(20, 20);
        // start_time tells this bash state apart from a fresh thread(10, 10)
        let mut bash = thread(10, 10);
        bash.start_time = 42;

        let mut i = std_info(ls, bash);
        t.fixup_real_parent(&mut i);
        let saved = t.processes[&ProcKey::from(&ls)].parent_task_info.unwrap();
        assert_eq!((saved.pid, saved.start_time), (bash.pid, bash.start_time));
        assert!(!i.bpf.process.zombie);

        // bash exited, ls got re-parented to init
        let mut i = std_info(ls, init);
        t.fixup_real_parent(&mut i);
        assert!(t.processes[&ProcKey::from(&ls)].reparented);
        assert!(i.bpf.process.zombie);
        assert_eq!(
            (i.bpf.parent.pid, i.bpf.parent.start_time),
            (bash.pid, bash.start_time)
        );
    }

    #[test]
    fn execve_from_non_leader_keeps_only_exec_task() {
        let mut t = threaded();
        // the execing thread takes over the leader pid and start_time
        let tk = TaskKey::from(&thread(100, 100));
        assert!(t.untrack_exec_proc(pkey(100)).is_some());
        assert!(!t.processes.contains_key(&pkey(100)));
        assert_eq!(t.tasks.keys().collect::<Vec<_>>(), [&tk]);
    }

    /// init(1) -> bash(10) -> ls(20)
    fn rooted_chain() -> Processes {
        let mut p = Processes::default();
        p.insert(pkey(1), process(1, "/sbin/init", None));
        p.insert(pkey(10), process(10, "/bin/bash", Some(1)));
        p.insert(pkey(20), process(20, "/bin/ls", Some(10)));
        p
    }

    #[test]
    fn ancestors_rooted_at_init() {
        let p = rooted_chain();
        assert_eq!(
            p.get_all_ancestors(pkey(20), 0),
            ["/sbin/init", "/bin/bash", "/bin/ls"]
        );
    }

    #[test]
    fn ancestors_skip() {
        let p = rooted_chain();
        assert_eq!(
            p.get_all_ancestors(pkey(20), 1),
            ["/sbin/init", "/bin/bash"]
        );
        // skipping past the root leaves nothing, and no "?" marker
        assert!(p.get_all_ancestors(pkey(20), 5).is_empty());
    }

    #[test]
    fn ancestors_unknown_key() {
        assert!(rooted_chain().get_all_ancestors(pkey(99), 0).is_empty());
    }

    #[test]
    fn ancestors_broken_chain() {
        let mut p = Processes::default();
        p.insert(pkey(42), process(42, "/usr/bin/sshd", None));
        p.insert(pkey(43), process(43, "/bin/sh", Some(42)));
        assert_eq!(
            p.get_all_ancestors(pkey(43), 0),
            ["?", "/usr/bin/sshd", "/bin/sh"]
        );
    }

    #[test]
    fn ancestors_kthread_root() {
        let mut kthreadd = process(2, "kthreadd", None);
        kthreadd.kthread = true;
        let mut p = Processes::default();
        p.insert(pkey(2), kthreadd);
        p.insert(pkey(50), process(50, "/bin/sh", Some(2)));
        assert_eq!(p.get_all_ancestors(pkey(50), 0), ["kthreadd", "/bin/sh"]);
    }

    #[test]
    fn ancestors_cycle_is_truncated() {
        let mut p = Processes::default();
        p.insert(pkey(100), process(100, "/a", Some(101)));
        p.insert(pkey(101), process(101, "/b", Some(100)));
        let a = p.get_all_ancestors(pkey(100), 0);
        assert_eq!(a.len(), MAX_ANCESTORS);
        assert_eq!(a[0], "(truncated)");
        assert_eq!(a[MAX_ANCESTORS - 1], "/a");
    }
}
