// do not depends on types from the kernel headers
#include "types.h"

// uncomment if BPF_CORE_READ must be used
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

/*
IMPORTANT: it seems defining and using typedefs (for structs) in shim
makes it fail at linking, so don't do it.
Using anonymous structs seems to make the linking fail
*/

// this just a simple C macro to make easier shim definition
// the macro prefix the function name by "shim_" so that doing we can
// easily filter the shim functions to bindgen.
#define _SHIM_GETTER(ret, proto, accessed_member)                \
	__attribute__((always_inline)) ret proto                     \
	{                                                            \
		return __builtin_preserve_access_index(accessed_member); \
	}

#define _SHIM_GETTER_BPF_CORE_READ(ret, proto, struc, memb) \
	__attribute__((always_inline)) ret proto                \
	{                                                       \
		return BPF_CORE_READ(struc, memb);                  \
	}

#define _SHIM_GETTER_BPF_CORE_READ_BITFIELD(ret, proto, struc, memb) \
	__attribute__((always_inline)) ret proto                         \
	{                                                                \
		return BPF_CORE_READ_BITFIELD_PROBED(struc, memb);           \
	}

#define _SHIM_GETTER_BPF_CORE_READ_USER(ret, proto, struc, memb) \
	__attribute__((always_inline)) ret proto                     \
	{                                                            \
		return BPF_CORE_READ_USER(struc, memb);                  \
	}

#define _SHIM_GETTER_BPF_CORE_READ_RECAST(ret, proto, old_struct, new_struct, memb) \
	__attribute__((always_inline)) ret proto                                        \
	{                                                                               \
		struct old_struct *old = (void *)new_struct;                                \
		return BPF_CORE_READ(old, memb);                                            \
	}

// macro used to define a function to check if a field exists
#define _FIELD_EXISTS_DEF(_struct, memb, memb_name)                                                       \
	__attribute__((always_inline)) _Bool shim_##_struct##_##memb_name##_##exists(struct _struct *_struct) \
	{                                                                                                     \
		return bpf_core_field_exists(_struct->memb);                                                      \
	}

#define SHIM_BITFIELD(struc, memb)                                                                                                  \
	_SHIM_GETTER_BPF_CORE_READ_BITFIELD(typeof(((struct struc *)0)->memb), shim_##struc##_##memb(struct struc *struc), struc, memb) \
	_FIELD_EXISTS_DEF(struc, memb, memb)

#define SHIM(struc, memb)                                                                                                              \
	_SHIM_GETTER_BPF_CORE_READ(typeof(((struct struc *)0)->memb), shim_##struc##_##memb(struct struc *struc), struc, memb)             \
	_SHIM_GETTER_BPF_CORE_READ_USER(typeof(((struct struc *)0)->memb), shim_##struc##_##memb##_user(struct struc *struc), struc, memb) \
	_FIELD_EXISTS_DEF(struc, memb, memb)

// Like SHIM, but writes the result through an out-pointer instead of
// returning it by value. Required for types larger than a register (e.g.
// struct timespec64): rustc and clang can silently disagree on the
// by-value aggregate-return ABI for the bpf target (hidden sret arg vs.
// not), so returning through an explicit pointer sidesteps that ABI
// entirely on both sides of the Rust/C boundary.
#define SHIM_OUT(struc, memb)                                                                                                                  \
	__attribute__((always_inline)) void shim_##struc##_##memb(struct struc *struc, typeof(((struct struc *)0)->memb) * out)                    \
	{                                                                                                                                            \
		*out = BPF_CORE_READ(struc, memb);                                                                                                      \
	}                                                                                                                                            \
	__attribute__((always_inline)) void shim_##struc##_##memb##_user(struct struc *struc, typeof(((struct struc *)0)->memb) * out)              \
	{                                                                                                                                            \
		*out = BPF_CORE_READ_USER(struc, memb);                                                                                                 \
	}                                                                                                                                            \
	_FIELD_EXISTS_DEF(struc, memb, memb)

#define SHIM_WITH_NAME(struc, memb, memb_name)                                                                                              \
	_SHIM_GETTER_BPF_CORE_READ(typeof(((struct struc *)0)->memb), shim_##struc##_##memb_name(struct struc *struc), struc, memb)             \
	_SHIM_GETTER_BPF_CORE_READ_USER(typeof(((struct struc *)0)->memb), shim_##struc##_##memb_name##_user(struct struc *struc), struc, memb) \
	_FIELD_EXISTS_DEF(struc, memb, memb_name)

#define SHIM_REF(struc, memb)                                                                                             \
	_SHIM_GETTER(typeof(&(((struct struc *)0)->memb)), shim_##struc##_##memb(struct struc *struc), &(struc->memb))        \
	_SHIM_GETTER(typeof(&(((struct struc *)0)->memb)), shim_##struc##_##memb##_user(struct struc *struc), &(struc->memb)) \
	_FIELD_EXISTS_DEF(struc, memb, memb)

#define ARRAY_SHIM(struc, memb)                                                                                                 \
	_SHIM_GETTER(typeof(&(((struct struc *)0)->memb[0])), shim_##struc##_##memb(struct struc *struc), &(struc->memb[0]))        \
	_SHIM_GETTER(typeof(&(((struct struc *)0)->memb[0])), shim_##struc##_##memb##_user(struct struc *struc), &(struc->memb[0])) \
	_FIELD_EXISTS_DEF(struc, memb, memb)

#define ARRAY_SHIM_WITH_NAME(struc, memb, memb_name)                                                                                 \
	_SHIM_GETTER(typeof(&(((struct struc *)0)->memb[0])), shim_##struc##_##memb_name(struct struc *struc), &(struc->memb[0]))        \
	_SHIM_GETTER(typeof(&(((struct struc *)0)->memb[0])), shim_##struc##_##memb_name##_user(struct struc *struc), &(struc->memb[0])) \
	_FIELD_EXISTS_DEF(struc, memb, memb_name)

#define SHIM_ENUM_VALUE(enum_type, enum_value)                                      \
	__attribute__((always_inline)) unsigned int shim_##enum_type##_##enum_value()   \
	{                                                                               \
		return bpf_core_enum_value(enum enum_type, enum_value);                     \
	}                                                                               \
	__attribute__((always_inline)) _Bool shim_##enum_type##_##enum_value##_exists() \
	{                                                                               \
		return bpf_core_enum_value_exists(enum enum_type, enum_value);              \
	}

// Exposes the CO-RE-resolved size of a struct as shim_size_of_<struct>().
// The returned value reflects the actual kernel struct size at runtime, not
// the (potentially incomplete) definition in this file.
#define SHIM_SIZE_OF(struc)                                          \
	__attribute__((always_inline)) __u64 shim_size_of_##struc()      \
	{                                                                \
		return bpf_core_type_size(struct struc);                     \
	}

// pt_regs, read via CO-RE so a kernel layout change
// fails the load instead of silently reading the wrong bytes.
#if defined(BPF_TARGET_ARCH_X86_64)
struct pt_regs
{
	unsigned long di;
	unsigned long si;
	unsigned long dx;
	unsigned long r10;
	unsigned long r8;
	unsigned long r9;
	unsigned long ax;
	unsigned long orig_ax;
} __attribute__((preserve_access_index));

SHIM(pt_regs, di);
SHIM(pt_regs, si);
SHIM(pt_regs, dx);
SHIM(pt_regs, r10);
SHIM(pt_regs, r8);
SHIM(pt_regs, r9);
SHIM(pt_regs, ax);
SHIM(pt_regs, orig_ax);
#elif defined(BPF_TARGET_ARCH_AARCH64)
struct pt_regs
{
	unsigned long regs[8];
	__s32 syscallno;
} __attribute__((preserve_access_index));

SHIM_WITH_NAME(pt_regs, regs[0], reg0);
SHIM_WITH_NAME(pt_regs, regs[1], reg1);
SHIM_WITH_NAME(pt_regs, regs[2], reg2);
SHIM_WITH_NAME(pt_regs, regs[3], reg3);
SHIM_WITH_NAME(pt_regs, regs[4], reg4);
SHIM_WITH_NAME(pt_regs, regs[5], reg5);
SHIM_WITH_NAME(pt_regs, regs[6], reg6);
SHIM_WITH_NAME(pt_regs, regs[7], reg7);
SHIM(pt_regs, syscallno);
#endif

struct kgid_t
{
	gid_t val;
} __attribute__((preserve_access_index));

struct kuid_t
{
	uid_t val;
} __attribute__((preserve_access_index));

// Defining shim for cred struct
// We just need to define the fields we need to access
//
//   pre-6.3:  struct kernel_cap_struct { __u32 cap[2]; }
//   >= 6.3:   typedef struct { __u64 val; } kernel_cap_t;
struct kernel_cap_t
{
	union {
		__u32 cap[2];
		__u64 val;
	};
} __attribute__((preserve_access_index));

// NOTE: no standalone shim is defined for kernel_cap_t. In kernel BTF the only
// type named kernel_cap_t is a TYPEDEF pointing to an anonymous STRUCT (and it
// was struct kernel_cap_struct before 6.3), so there is no named struct CO-RE
// could anchor a relocation on.

struct uid_gid_extent
{
	__u32 first;
	__u32 lower_first;
	__u32 count;
} __attribute__((preserve_access_index));

// only the inline extents are declared: beyond UID_GID_MAP_MAX_BASE_EXTENTS
// the kernel moves them to sorted arrays behind pointers
#define UID_GID_MAP_MAX_BASE_EXTENTS 5

struct uid_gid_map
{
	__u32 nr_extents;
	union {
		struct uid_gid_extent extent[UID_GID_MAP_MAX_BASE_EXTENTS];
	};
} __attribute__((preserve_access_index));

SHIM(uid_gid_map, nr_extents);
ARRAY_SHIM(uid_gid_map, extent);

struct ns_common
{
	unsigned int inum;
} __attribute__((preserve_access_index));

SHIM(ns_common, inum);

struct user_namespace
{
	struct uid_gid_map uid_map;
	struct uid_gid_map gid_map;
	struct ns_common ns;
} __attribute__((preserve_access_index));

SHIM_REF(user_namespace, ns);
SHIM_REF(user_namespace, uid_map);
SHIM_REF(user_namespace, gid_map);

struct cred
{
	struct user_namespace *user_ns;
	struct kuid_t uid;
	struct kgid_t gid;
	struct kuid_t suid;
	struct kgid_t sgid;
	struct kuid_t euid;
	struct kgid_t egid;
	struct kuid_t fsuid;
	struct kgid_t fsgid;
	struct kernel_cap_t cap_inheritable;
	struct kernel_cap_t cap_permitted;
	struct kernel_cap_t cap_effective;
} __attribute__((preserve_access_index));

SHIM(cred, user_ns);
SHIM_WITH_NAME(cred, uid.val,    uid);
SHIM_WITH_NAME(cred, gid.val,    gid);
SHIM_WITH_NAME(cred, euid.val,   euid);
SHIM_WITH_NAME(cred, egid.val,   egid);
SHIM_WITH_NAME(cred, suid.val,   suid);
SHIM_WITH_NAME(cred, sgid.val,   sgid);
SHIM_WITH_NAME(cred, fsuid.val,  fsuid);
SHIM_WITH_NAME(cred, fsgid.val,  fsgid);

SHIM_WITH_NAME(cred, cap_effective.val,    cap_effective_val);
SHIM_WITH_NAME(cred, cap_effective.cap[0], cap_effective_cap_lo);
SHIM_WITH_NAME(cred, cap_effective.cap[1], cap_effective_cap_hi);

SHIM_WITH_NAME(cred, cap_permitted.val,    cap_permitted_val);
SHIM_WITH_NAME(cred, cap_permitted.cap[0], cap_permitted_cap_lo);
SHIM_WITH_NAME(cred, cap_permitted.cap[1], cap_permitted_cap_hi);

SHIM_WITH_NAME(cred, cap_inheritable.val,    cap_inheritable_val);
SHIM_WITH_NAME(cred, cap_inheritable.cap[0], cap_inheritable_cap_lo);
SHIM_WITH_NAME(cred, cap_inheritable.cap[1], cap_inheritable_cap_hi);


struct qstr
{
	union {
		__u64 hash_len;
		struct
		{
			u32 hash;
			u32 len;
		};
	};

	const unsigned char *name;
}
__attribute__((preserve_access_index));

SHIM(qstr, name);
SHIM(qstr, hash_len);
SHIM(qstr, hash);
SHIM(qstr, len);

struct vfsmount
{
	struct dentry *mnt_root;
} __attribute__((preserve_access_index));

SHIM(vfsmount, mnt_root);

struct mountpoint;

struct mount
{
	struct mount *mnt_parent;
	struct dentry *mnt_mountpoint;
	struct vfsmount mnt;
	struct mountpoint *mnt_mp;
} __attribute__((preserve_access_index));

SHIM(mount, mnt_parent);
SHIM(mount, mnt_mountpoint);
SHIM_REF(mount, mnt)
SHIM(mount, mnt_mp)

__attribute__((always_inline)) struct mount *shim_mount_from_vfsmount(struct vfsmount *vfs)
{
	struct mount *mount = 0;
	struct vfsmount *vfsmount = __builtin_preserve_access_index(&(mount->mnt));
	__u64 offset = (void *)vfsmount - (void *)mount;
	return ((void *)vfs - offset);
}

struct super_block
{
	struct dentry *s_root;
} __attribute__((preserve_access_index));

SHIM(super_block, s_root);

struct dentry
{
	unsigned int d_flags;
	struct dentry *d_parent;
	struct qstr d_name;
	struct super_block *d_sb;
	struct inode *d_inode;
} __attribute__((preserve_access_index));

SHIM(dentry, d_parent);
SHIM(dentry, d_flags);
SHIM_REF(dentry, d_name);
SHIM(dentry, d_sb);
SHIM(dentry, d_inode)

struct mountpoint
{
	struct dentry *m_dentry;
} __attribute__((preserve_access_index));

SHIM(mountpoint, m_dentry);

struct path
{
	struct vfsmount *mnt;
	struct dentry *dentry;
} __attribute__((preserve_access_index));

SHIM(path, mnt);
SHIM(path, dentry);

typedef __s64 time64_t;

struct timespec64
{
	time64_t tv_sec;
	long int tv_nsec;
};

typedef short unsigned int umode_t;
typedef long long int __kernel_loff_t;
typedef __kernel_loff_t loff_t;

struct inode
{
	umode_t i_mode;
	unsigned long i_ino;
	struct super_block *i_sb;
	loff_t i_size;
	// mac time changed in kernel 6.11
	// https://elixir.bootlin.com/linux/v6.11/source/include/linux/fs.h#L668
	time64_t i_atime_sec;
	time64_t i_mtime_sec;
	time64_t i_ctime_sec;
	u32 i_atime_nsec;
	u32 i_mtime_nsec;
	u32 i_ctime_nsec;
	// use these kernels < 6.11
	union {
		struct timespec64 i_atime;
		struct timespec64 __i_atime;
	};
	union {
		struct timespec64 i_mtime;
		struct timespec64 __i_mtime;
	};
	union {
		struct timespec64 i_ctime;
		struct timespec64 __i_ctime;
	};
} __attribute__((preserve_access_index));

SHIM(inode, i_ino);
SHIM(inode, i_mode);
SHIM(inode, i_sb);
SHIM(inode, i_size);
SHIM_OUT(inode, i_atime);
SHIM_OUT(inode, __i_atime);
SHIM(inode, i_atime_sec);
SHIM(inode, i_atime_nsec);
SHIM_OUT(inode, i_mtime);
SHIM_OUT(inode, __i_mtime);
SHIM(inode, i_mtime_sec);
SHIM(inode, i_mtime_nsec);
SHIM_OUT(inode, i_ctime);
SHIM_OUT(inode, __i_ctime);
SHIM(inode, i_ctime_sec);
SHIM(inode, i_ctime_nsec);

struct file
{
	struct inode *f_inode;
	struct path f_path;
	void *private_data;
	unsigned int f_flags;
	unsigned int f_mode;
} __attribute__((preserve_access_index));

SHIM_REF(file, f_path);
SHIM(file, f_inode);
SHIM(file, private_data);
SHIM(file, f_flags);
SHIM(file, f_mode);

struct seq_file
{
	void *private;
} __attribute__((preserve_access_index));

SHIM(seq_file, private);

struct fd
{
	struct file *file;
	unsigned int flags;
} __attribute__((preserve_access_index));

SHIM(fd, file);
SHIM(fd, flags);

struct mm_struct
{
	unsigned long arg_start;
	unsigned long arg_end;
	struct file *exe_file;
} __attribute__((preserve_access_index));

SHIM(mm_struct, arg_start);
SHIM(mm_struct, arg_end);
SHIM(mm_struct, exe_file);

// Defining shim for task_struct
// We just need to define the fields we need to access
#define COMM_LEN 16

struct mnt_namespace
{
	struct ns_common ns;
	struct mount *root;
	unsigned int mounts; /* # of mounts in the namespace */
} __attribute__((preserve_access_index));

SHIM_REF(mnt_namespace, ns);
SHIM(mnt_namespace, root);
SHIM(mnt_namespace, mounts);

#define __NEW_UTS_LEN 64

struct new_utsname
{
	char sysname[__NEW_UTS_LEN + 1];
	char nodename[__NEW_UTS_LEN + 1];
	char release[__NEW_UTS_LEN + 1];
	char version[__NEW_UTS_LEN + 1];
	char machine[__NEW_UTS_LEN + 1];
	char domainname[__NEW_UTS_LEN + 1];
} __attribute__((preserve_access_index));

ARRAY_SHIM(new_utsname, sysname);
ARRAY_SHIM(new_utsname, nodename);
ARRAY_SHIM(new_utsname, release);
ARRAY_SHIM(new_utsname, version);
ARRAY_SHIM(new_utsname, machine);
ARRAY_SHIM(new_utsname, domainname);

struct uts_namespace
{
	struct new_utsname name;
	struct ns_common ns;
} __attribute__((preserve_access_index));

SHIM_REF(uts_namespace, ns);
SHIM_REF(uts_namespace, name);

struct nsproxy
{
	struct mnt_namespace *mnt_ns;
	struct uts_namespace *uts_ns;
} __attribute__((preserve_access_index));

SHIM(nsproxy, mnt_ns);
SHIM(nsproxy, uts_ns);

struct kernfs_node
{
	struct kernfs_node *parent;
	const char *name;
} __attribute__((preserve_access_index));

SHIM(kernfs_node, parent);
SHIM(kernfs_node, name);

struct cgroup
{
	struct kernfs_node *kn; /* cgroup kernfs entry */
} __attribute__((preserve_access_index));

SHIM(cgroup, kn);

struct cgroup_subsys_state
{
	struct cgroup *cgroup;
} __attribute__((preserve_access_index));

SHIM(cgroup_subsys_state, cgroup);

// Task group related information
struct task_group
{
	struct cgroup_subsys_state css;
} __attribute__((preserve_access_index));

SHIM_REF(task_group, css);

struct fdtable
{
	unsigned int max_fds;
	struct file **fd; /* current fd array */
} __attribute__((preserve_access_index));

SHIM(fdtable, max_fds);
SHIM(fdtable, fd);

struct files_struct
{
	struct fdtable *fdt;
	struct file *fd_array[1];
} __attribute__((preserve_access_index));

ARRAY_SHIM(files_struct, fd_array);
SHIM(files_struct, fdt);

struct task_struct
{
	unsigned int flags;
	pid_t pid;
	__u64 start_time;
	// attempt to make compatible with older kernels
	union {
		__u64 start_boottime;
		__u64 real_start_time;
	};
	pid_t tgid;
	unsigned char comm[COMM_LEN];
	struct cred *cred; // gives an example of nested access
	struct task_struct *real_parent;
	struct task_struct *group_leader;
	struct mm_struct *mm;
	struct files_struct *files;
	struct nsproxy *nsproxy;
	struct task_group *sched_task_group;
} __attribute__((preserve_access_index));

SHIM(task_struct, flags);
SHIM(task_struct, start_time);
SHIM(task_struct, start_boottime);
SHIM(task_struct, real_start_time);
ARRAY_SHIM(task_struct, comm);
SHIM(task_struct, pid);
SHIM(task_struct, tgid);
SHIM(task_struct, cred);
SHIM(task_struct, group_leader);
SHIM(task_struct, real_parent);
SHIM(task_struct, mm);
SHIM(task_struct, files);
SHIM(task_struct, nsproxy);
SHIM(task_struct, sched_task_group);

#define KSYM_NAME_LEN 512

struct bpf_ksym
{

	unsigned char name[KSYM_NAME_LEN];
} __attribute__((preserve_access_index));

ARRAY_SHIM(bpf_ksym, name);

#define BPF_OBJ_NAME_LEN 16U

struct bpf_prog_aux
{
	__u32 id;
	unsigned char name[BPF_OBJ_NAME_LEN];
	const unsigned char *attach_func_name;
	__u32 verified_insns;
	struct bpf_ksym ksym;
} __attribute__((preserve_access_index));

SHIM(bpf_prog_aux, id);
ARRAY_SHIM(bpf_prog_aux, name);
SHIM(bpf_prog_aux, attach_func_name);
SHIM(bpf_prog_aux, verified_insns)
SHIM_REF(bpf_prog_aux, ksym);

#define BPF_TAG_SIZE 8
enum bpf_prog_type
{
	PROG_TYPE
};

enum bpf_attach_type
{
	ATTACH_TYPE
};

struct bpf_prog
{
	__u32 len;
	// these are enums it does not work defining them like that
	enum bpf_prog_type type;
	enum bpf_attach_type expected_attach_type;
	unsigned char tag[BPF_TAG_SIZE];
	struct bpf_prog_aux *aux;
	struct sock_fprog_kern *orig_prog;
} __attribute__((preserve_access_index));

SHIM(bpf_prog, aux);
SHIM(bpf_prog, orig_prog);
ARRAY_SHIM(bpf_prog, tag);
SHIM(bpf_prog, type);
SHIM(bpf_prog, expected_attach_type);
SHIM(bpf_prog, len);

struct sock_filter
{				/* Filter block */
	__u16 code; /* Actual filter code */
	__u8 jt;	/* Jump true */
	__u8 jf;	/* Jump false */
	__u32 k;	/* Generic multiuse field */
} __attribute__((preserve_access_index));

SHIM(sock_filter, code);
SHIM(sock_filter, jt);
SHIM(sock_filter, jf);
SHIM(sock_filter, k);

struct sock_fprog
{
	unsigned short len;
	struct sock_filter *filter;
} __attribute__((preserve_access_index));

SHIM(sock_fprog, len);
SHIM(sock_fprog, filter);

struct sock_fprog_kern
{
	u16 len;
	struct sock_filter *filter;
} __attribute__((preserve_access_index));

SHIM(sock_fprog_kern, len);
SHIM(sock_fprog_kern, filter);

struct linux_binprm
{
	struct mm_struct *mm;
	struct file *file;
	struct cred *cred;
} __attribute__((preserve_access_index));

SHIM(linux_binprm, mm);
SHIM(linux_binprm, file);
SHIM(linux_binprm, cred);

struct load_info
{
	const unsigned char *name;
} __attribute__((preserve_access_index));

SHIM(load_info, name);

typedef __u64 __addrpair;
typedef __u32 __portpair;

struct in6_addr
{
	union {
		__u8 u6_addr8[16];
		__be16 u6_addr16[8];
		__be32 u6_addr32[4];
	} in6_u;
} __attribute__((preserve_access_index));

ARRAY_SHIM_WITH_NAME(in6_addr, in6_u.u6_addr8, u6_addr8);

typedef short unsigned int __kernel_sa_family_t;
typedef __kernel_sa_family_t sa_family_t;

struct sockaddr
{
	sa_family_t sa_family;
} __attribute__((preserve_access_index));

SHIM(sockaddr, sa_family);

struct in_addr
{
	__be32 s_addr;
} __attribute((preserve_access_index));

struct sockaddr_in
{
	__kernel_sa_family_t sin_family;
	__be16 sin_port;
	struct in_addr sin_addr;
	unsigned char __pad[8];
} __attribute__((preserve_access_index));

SHIM(sockaddr_in, sin_family);
SHIM(sockaddr_in, sin_port);
SHIM_WITH_NAME(sockaddr_in, sin_addr.s_addr, s_addr);

struct sockaddr_in6
{
	short unsigned int sin6_family;
	__be16 sin6_port;
	__be32 sin6_flowinfo;
	struct in6_addr sin6_addr;
	__u32 sin6_scope_id;
} __attribute__((preserve_access_index));

SHIM(sockaddr_in6, sin6_family);
SHIM(sockaddr_in6, sin6_port);
SHIM_REF(sockaddr_in6, sin6_addr);

struct iphdr
{
	__be32 saddr;
} __attribute__((preserve_access_index));

SHIM(iphdr, saddr);

struct ipv6hdr
{
	struct in6_addr saddr;
} __attribute__((preserve_access_index));

SHIM_REF(ipv6hdr, saddr);

struct udphdr
{
	__be16 source;
} __attribute__((preserve_access_index));

SHIM(udphdr, source);

struct sock_common
{
	union {
		__addrpair skc_addrpair;
	};

	union {
		__portpair skc_portpair;
	};

	unsigned short skc_family;

	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;

} __attribute__((preserve_access_index));

SHIM(sock_common, skc_family);
SHIM(sock_common, skc_addrpair);
SHIM(sock_common, skc_portpair);
SHIM_REF(sock_common, skc_v6_daddr);
SHIM_REF(sock_common, skc_v6_rcv_saddr);

struct sk_buff
{
	unsigned int len;
	unsigned int data_len;
	__u16 transport_header;
	__u16 network_header;
	__be16 protocol;
	// an offset from head on 64-bit kernels
	unsigned int end;
	unsigned char *head;
	unsigned char *data;
	struct sock *sk;
	char cb[48];
} __attribute__((preserve_access_index));

SHIM(sk_buff, sk);
ARRAY_SHIM(sk_buff, cb);
SHIM(sk_buff, len);
SHIM(sk_buff, data_len);
SHIM(sk_buff, transport_header);
SHIM(sk_buff, network_header);
SHIM(sk_buff, protocol);
SHIM(sk_buff, end);
SHIM(sk_buff, head);
SHIM(sk_buff, data);

// skb_frag_t since 6.9, a struct bio_vec before
struct skb_frag
{
	unsigned long netmem;
	unsigned int len;
	unsigned int offset;
} __attribute__((preserve_access_index));

SHIM(skb_frag, netmem);
SHIM(skb_frag, len);
SHIM(skb_frag, offset);

struct skb_shared_info
{
	__u8 nr_frags;
	struct skb_frag frags[1];
} __attribute__((preserve_access_index));

SHIM(skb_shared_info, nr_frags);
ARRAY_SHIM(skb_shared_info, frags);

struct sk_buff_list
{
	struct sk_buff *next;
	struct sk_buff *prev;
} __attribute__((preserve_access_index));

SHIM(sk_buff_list, next);
SHIM(sk_buff_list, prev);

struct sk_buff_head
{
	struct sk_buff *next;
	struct sk_buff *prev;
	struct sk_buff_list list;

	__u32 qlen;
} __attribute__((preserve_access_index));

SHIM(sk_buff_head, next);
SHIM(sk_buff_head, prev);
SHIM_REF(sk_buff_head, list);
SHIM(sk_buff_head, qlen);

struct sock
{
	struct sock_common __sk_common;
	//__u16 sk_protocol;
	__u8 sk_protocol;
	// sk_type is always a u16, bitfield or not
	__u16 sk_type;
	struct sk_buff_head sk_receive_queue;
} __attribute__((preserve_access_index));

// BPF core trims any ___$SUFFIX and treat structure
// as if suffix is not there
// https://nakryiko.com/posts/bpf-core-reference-guide/#handling-incompatible-field-and-type-changes
struct sock___pre_5_6
{
	// on kernel < 5.6 sk_protocol is a bitfield
	__u8 sk_protocol;
} __attribute__((preserve_access_index));

SHIM_BITFIELD(sock___pre_5_6, sk_protocol);

SHIM_REF(sock, __sk_common);
SHIM(sock, sk_protocol);
SHIM_BITFIELD(sock, sk_type);
SHIM_REF(sock, sk_receive_queue)

// TCP_SKB_CB(skb), stored in skb->cb
struct tcp_skb_cb
{
	__u32 seq;
	// a __u8 before 6.15, read with the field size of the running kernel
	__u16 tcp_flags;
} __attribute__((preserve_access_index));

SHIM(tcp_skb_cb, seq);
SHIM_BITFIELD(tcp_skb_cb, tcp_flags);

struct tcp_sock
{
	__u32 copied_seq;
	__u32 rcv_nxt;
	__u64 bytes_received;
} __attribute__((preserve_access_index));

SHIM(tcp_sock, copied_seq);
SHIM(tcp_sock, rcv_nxt);
SHIM(tcp_sock, bytes_received);

struct socket
{
	struct sock *sk;
} __attribute__((preserve_access_index));

SHIM(socket, sk);

struct iovec
{
	void *iov_base;
	__kernel_size_t iov_len;
} __attribute__((preserve_access_index));

SHIM(iovec, iov_base);
SHIM(iovec, iov_len);

enum iter_type
{
	/* iter types */
	ITER_IOVEC,
	ITER_KVEC,
	ITER_BVEC,
	ITER_PIPE,
	ITER_XARRAY,
	ITER_DISCARD,
	ITER_UBUF,
};

SHIM_ENUM_VALUE(iter_type, ITER_IOVEC);
SHIM_ENUM_VALUE(iter_type, ITER_KVEC);
SHIM_ENUM_VALUE(iter_type, ITER_BVEC);
SHIM_ENUM_VALUE(iter_type, ITER_PIPE);
SHIM_ENUM_VALUE(iter_type, ITER_XARRAY);
SHIM_ENUM_VALUE(iter_type, ITER_DISCARD);
SHIM_ENUM_VALUE(iter_type, ITER_UBUF);

struct page
{
	long unsigned int flags;
} __attribute__((preserve_access_index));

SHIM_SIZE_OF(page);

struct bio_vec
{
	struct page *bv_page;
	unsigned int bv_len;
	unsigned int bv_offset;
} __attribute__((preserve_access_index));

SHIM(bio_vec, bv_page);
SHIM(bio_vec, bv_len);
SHIM(bio_vec, bv_offset);

struct skb_shared_info___pre_6_9
{
	struct bio_vec frags[1];
} __attribute__((preserve_access_index));

ARRAY_SHIM(skb_shared_info___pre_6_9, frags);

struct iov_iter
{
	union {
		u8 iter_type;
		unsigned int type;
	};
	size_t count;
	union {
		struct iovec *iov;
		struct iovec *__iov;
		void *ubuf;
		struct bio_vec *bvec;
	};

	union {
		unsigned long nr_segs;
	};
} __attribute__((preserve_access_index));

SHIM(iov_iter, iter_type);
SHIM(iov_iter, type);
SHIM(iov_iter, count);
SHIM(iov_iter, nr_segs);
SHIM(iov_iter, ubuf);
SHIM(iov_iter, iov);
SHIM(iov_iter, __iov);
SHIM(iov_iter, bvec);

struct msghdr
{
	void *msg_name;
	int msg_namelen;
	struct iov_iter msg_iter;
} __attribute__((preserve_access_index));

SHIM(msghdr, msg_name);
SHIM(msghdr, msg_namelen);
SHIM_REF(msghdr, msg_iter);

struct user_msghdr
{
	void *msg_name;
	int msg_namelen;
	struct iovec *msg_iov;
	__kernel_size_t msg_iovlen;
} __attribute__((preserve_access_index));

SHIM(user_msghdr, msg_name);
SHIM(user_msghdr, msg_namelen);
SHIM(user_msghdr, msg_iov);
SHIM(user_msghdr, msg_iovlen);

struct kernel_clone_args
{
	u64 flags;
} __attribute__((preserve_access_index));

SHIM(kernel_clone_args, flags);

// available only in [ 5.1 ; 5.4 ]
struct sqe_submit
{
	const struct io_uring_sqe *sqe;
} __attribute__((preserve_access_index));

SHIM(sqe_submit, sqe);

struct io_uring_sqe
{
	__u8 opcode; /* type of operation for this sqe */
} __attribute__((preserve_access_index));

SHIM(io_uring_sqe, opcode);

struct io_kiocb
{
	u8 opcode;
} __attribute__((preserve_access_index));

SHIM(io_kiocb, opcode);
