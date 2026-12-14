# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Breaking changes

- `ancestors` is emitted as a list instead of a `|`-joined string.
- DNS names in `dns_query` events are lowercased (ASCII letters only), in
  the query, in answer records and in the `hostname` of later network
  events. Domain IoCs and rules must use lowercase.
- The `hostname` of `connect` and `send_data` events comes only from DNS
  answers received by the same process since its last `execve`, so a
  process can no longer label another one's connections with names it
  forged. Applications resolving through a local service instead of port
  53 (glibc `nss-resolve` with systemd-resolved, nscd) now get `?`.
- DNS names are escaped label by label: invalid UTF-8 bytes are written as
  `\xNN` and a `.` inside a label as `\x2e`, so a label holding a dot cannot
  pass for several labels.
- DNS TXT records keep every string in packet order, joined with `;`.
  Invalid UTF-8 bytes are written as `\xNN` and a `;` inside a string as
  `\x3b`. Keys, values and duplicates are no longer dropped.
- Invalid UTF-8 in event text is written as `\xNN` instead of U+FFFD, a
  dropped argument or a dropped event. A `\` right before `xNN` is doubled
  so the text decodes back to the exact bytes. Rules matching such paths
  must use the escaped form. Requires gene 0.9.
- `dns_server` in `dns_query` events is the source address of the UDP
  answer packet. Where cgroup BPF programs rewrite socket addresses (e.g.
  Cilium socket load balancing), it is the real backend instead of the
  service address used by the application.
- `kunai replay` no longer runs rule actions (`kill`, `scan-files`).
  Detections are still printed.
- User and group names of container tasks come from the host's tables.
  In-container names moved to the `namespace` field of each identity (e.g.
  `creds.effective.namespace.user`). `task.namespaces` is always present,
  with `mnt` and `user` set to `null` when unknown.
- `kunai-common` API: `String::as_str` and `comm_str` are removed,
  `to_string_lossy` is renamed `escaped` and `to_argv` returns
  `Vec<String>`. `get_clk_tck` returns `u64` and fails on a `CLK_TCK`
  outside `1..=NS_PER_SEC`; `KeyError::InvalidClkTck` is removed, such a
  value is reported as `KeyError::Io`. `DnsQueryData::packet_data`,
  `DnsQueryData::tcp_header` and `DnsQueryData::header_is_null` are
  removed; parse a DNS message with `domain_responses(&[u8])`.
- Building from source: `xtask` and its aliases (`xrun`, `xbuild`,
  `xrelease`) are removed in favour of standard `cargo` commands.
- The `--workers` option and the `workers` setting are removed: Kunai
  always runs one thread reading events and one processing them. A
  `workers` setting left in a configuration file is ignored.
- `connect` events no longer have a `connected` field. A TCP event means a
  connection was started (its handshake result is unknown), a UDP event
  means the socket was associated with a peer (no packet is sent). Failed
  attempts are no longer reported: TCP connects failing before the SYN
  (no route, no free local port, denied by an LSM or cgroup BPF program)
  and UDP connects returning an error.
- `connect` events report the address the socket really connects to. Where
  cgroup BPF programs rewrite it (e.g. Cilium socket load balancing), it is
  the backend instead of the service address used by the application; a
  connect to `0.0.0.0` or `::` shows a loopback address.
- `connect` events cover TCP and UDP (also ping and raw sockets) only:
  SCTP connects are no longer reported.
- `connect` events also come from kernel threads (NFS, CIFS, iSCSI, Ceph,
  extra MPTCP subflows), and a socket restored by CRIU (`TCP_REPAIR`)
  shows up as a TCP connect.

### Added

- `creds_tampered` event: reports a task whose credentials (user and group
  ids, capabilities) differ from the ones Kunai tracked since its creation
  or its last `commit_creds`.
- Rules accept `decision: exclude` to leave matching events out of
  detections or filters (gene 0.7).
- Rule operators from gene 0.9: `matches` (alias of `~=`), `contains`,
  `startswith`, `endswith`, and their case-insensitive forms `imatches`,
  `iequals`, `icontains`, `istartswith`, `iendswith` (ASCII letters only).
- `query_type` field in `dns_query` events, and support for many more DNS
  record types.
- `magic` field describing the file type in file hashes.
- `rotate_interval` output option to rotate logs by time.
- `kunai uninstall` command. `--all` also removes configuration and logs,
  `--force` skips confirmation prompts.
- `KUNAI_HOST_UUID_SEED` environment variable to derive a stable host UUID,
  e.g. in containers. Without it the machine id is used, then
  `/proc/sys/kernel/random/boot_id`, then a random UUID.
- The `mmap`, `mprotect`, `exit`, `prctl` and `init_module` probes use raw
  tracepoints, so they load on Android kernels.
- Kunai starts on kernels without `CONFIG_USER_NS`.

### Changed

- The container name comes from the `nodename` of the thread that emitted
  the event.
- A process stays alive as long as one of its threads runs: a thread group
  leader calling `pthread_exit` no longer marks the process as exited.
  Re-parenting uses the last parent the child saw.
- File tampering errors report both the kernel and the userland values.
- Events are read by a thread woken by the kernel instead of polling every
  10 ms, and processed on a separate thread. Hashing and YARA scans no
  longer delay reading, unless 512 events are already waiting to be
  processed. An idle Kunai no longer wakes up. Events are processed 100 to
  200 ms after they happen, so that events from different CPUs stay in
  order.
- On kernels built without `CONFIG_SECURITY_PATH`, Kunai starts with a
  warning and without `file_rename` and `file_unlink` events, instead of
  failing to attach their probes.
- Kernel symbols and BTF are freed once eBPF programs are attached instead
  of being kept for the whole run: idle resident memory drops from about
  78 to 32 MB (static musl build).

### Security

- The `kill` action signals the thread group through a pidfd, and only if
  the start time of its leader still matches the event, so a reused PID is
  never killed. A mismatch is logged and failed attempts are not retried.
  Where seccomp blocks `pidfd_open` (Docker < 20.10), kills fail with a
  logged error.
- `kill` refuses PID 0 and -1.
- A mount namespace opened for enrichment is checked against the one in
  the event; on mismatch the event is not enriched.
- `/etc/passwd` and `/etc/group` read from a container must be regular
  files of at most 1 MiB and 16384 entries. Rejected files are remembered
  per file identity instead of being parsed again on every event.
- Cached file hashes and signatures are keyed by device, inode and ctime,
  so a same-size file with copied times no longer inherits previous
  results.
- Files larger than 100 MB are not hashed or scanned with YARA.
- `dns_query` events can no longer be forged by the monitored process. The
  DNS server address no longer comes from the address buffer passed to
  `recvfrom`/`recvmsg`, which made any TCP data look like a DNS answer
  from a chosen server. UDP and TCP answers are read from the received
  packets instead of the process's buffer, which another thread could
  rewrite.
- File scans never open special files for reading, cap reads at the
  opened length and publish no digest when a read fails.
- eBPF probes reject a file descriptor equal to the size of the task's fd
  table. One slot past the end of the table was read.
- File paths of 770 to 1024 bytes are reported whole. Their first bytes
  were dropped, so a truncated path could be hashed, scanned and reported
  in place of the real one.
- YARA scans time out after 3 seconds and report a `yara scan error:
  timeout` scan error. A slow rule or crafted file could stall event
  processing. A file that timed out is not scanned again until it changes.
- The mount namespace of an event is opened as soon as the event is read,
  instead of when it is processed. Under load, a process in a short-lived
  namespace (e.g. `unshare -Urm`) could exit before its executable was
  hashed and scanned. A process that exits before its event is read is
  still missed: its file metadata carries an `unknown namespace` error.
- `connect` events are read from the socket in kernel memory, once the
  kernel has picked the source address and port. Kunai no longer goes
  blind to connects after many blocking connects to unreachable hosts, a
  thread rewriting the address buffer during a blocking connect can no
  longer change the reported destination, and connects made through
  io_uring or TCP Fast Open (`sendto` with `MSG_FASTOPEN`) are reported.
- `scan-files` checks a file against what eBPF saw of it (inode, size,
  mtime, ctime) before scanning, so a file renamed over, or replaced by a
  symlink, after the event is not scanned in its place. A mismatch gives a
  `file changed since kernel event` scan error and a warning in the logs.
  Checked: execve executable and interpreter, `mmap_exec` mapped file,
  `read`, `read_config` and `write_close` paths, and the process executable
  of other events. Not checked (scanned by path): `write`, `write_config`,
  `file_create`, the new name of `file_rename`, and executables of
  processes found at startup. Legitimate changes give the same error:
  - the process executable is compared with its state at execve or
    clone, so after a `chmod`, `chown`, `setcap`, relabel or hard link on
    a running binary, its later scans fail until the process exits;
  - a file changed between the kernel event and the scan, such as a
    growing log file after a `read` event, fails;
  - after a package upgrade replaces a binary, processes still running
    the old version fail to scan it: the path now holds a different
    file. Previously the new file was scanned and reported as theirs.

### Fixed

- `SIGTERM` (e.g. `systemctl stop`) shuts Kunai down cleanly, so buffered
  events are no longer lost.
- Events already read when Kunai stops, or reloads after a resume from
  suspend, are processed instead of dropped. A second `Ctrl-C` or
  `SIGTERM` stops Kunai at once.
- Events from Kunai's own worker threads are no longer reported.
- Events read on different CPUs are no longer delivered out of order.
- An event matching both a detection and a filter is printed once instead
  of twice, and `scan-files` requested by both runs once.
- Kunai reloads its probes after every suspend, `s2idle` included, and
  after hibernation. The previous `syscore_resume` trigger never fired on
  `s2idle` and caused hibernation and resume problems.
- Corrupted data read from `bio_vec`-backed I/O.
- Mount namespaces are released when their last process exits. They were
  kept alive with their tmpfs mounts, which could lead to OOM kills on
  hosts running many short-lived jailed jobs.
- Process tracking memory shrinks back after a fork storm.
- DNS answers received over UDP with `recvmmsg`, io_uring, or `recvmsg`
  and `recvfrom` (IPv6) on an unconnected socket are reported. A
  `MSG_PEEK` followed by a read reports the answer once instead of twice.
- DNS answers received over TCP are reported whatever the way the process
  reads them: glibc reading the length prefix and the message separately,
  or a single read returning several messages.
- Probes follow recent kernel changes (`io_uring` checked up to Linux 7.3,
  `security_task_alloc`, `vfs_unlink`).
- On kernels 6.13 and later, the inode ctime reported by eBPF no longer
  differs from `stat()` (multigrain flag in `i_ctime_nsec`).
- `/etc/passwd` and `/etc/group` load independently: a missing `passwd` no
  longer hides group names, and a missing file in a container no longer
  falls back to the host's tables.
- IPv6 sockets talking to IPv4 hosts report plain IPv4 addresses instead
  of `::ffff:a.b.c.d` in `connect`, `send_data` and `dns_query` events, so
  `hostname`, `public`, `is_v6` and `community_id` are correct for them.
  `socket.domain` still reports `AF_INET6`.

[Unreleased]: https://github.com/kunai-project/kunai/compare/v0.6.2...HEAD
