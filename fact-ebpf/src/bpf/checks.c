// clang-format off
#include "vmlinux.h"

#include "bound_path.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
// clang-format on

SEC("lsm/path_unlink")
int BPF_PROG(check_path_unlink_supports_bpf_d_path, struct path* dir, struct dentry* dentry) {
  struct bound_path_t* p = path_read(dir);
  bpf_printk("dir: %s", p->path);
  return 0;
}

SEC("lsm/inode_set_acl")
int BPF_PROG(check_inode_set_acl, struct mnt_idmap* idmap, struct dentry* dentry, const char* acl_name,
             struct posix_acl* kacl) {
  return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(check_tp_btf_sched_process_exec) {
  return 0;
}
