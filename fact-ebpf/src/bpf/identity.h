#pragma once

// clang-format off
#include "vmlinux.h"

#include "maps.h"
#include "types.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
// clang-format on

// Most of the user correlation is here, including maps. Primarily this is to
// avoid spreading the feature across lots of files. Can be spread out if this
// becomes an always-enabled feature.
#ifdef FACT_USER_CORRELATION

// TODO(ROX-40378): make env vars configurable.
#  define IDENTITY_NAME_PREFIX "STACKROX_USER_NAME="
#  define IDENTITY_UID_PREFIX "STACKROX_USER_UID="
#  define IDENTITY_NAME_PREFIX_LEN (sizeof(IDENTITY_NAME_PREFIX) - 1)
#  define IDENTITY_UID_PREFIX_LEN (sizeof(IDENTITY_UID_PREFIX) - 1)
#  define IDENTITY_MAX_PREFIX_LEN \
    (IDENTITY_NAME_PREFIX_LEN > IDENTITY_UID_PREFIX_LEN ? IDENTITY_NAME_PREFIX_LEN : IDENTITY_UID_PREFIX_LEN)

#  define IDENTITY_PAGE_SIZE 4096
#  define IDENTITY_MAX_PAGES 4
#  define IDENTITY_MAX_STRINGS 256
#  define IDENTITY_MAX_ENV_SIZE (IDENTITY_PAGE_SIZE * IDENTITY_MAX_PAGES)
#  define IDENTITY_ENV_BUF_SIZE 256

struct identity_scan_t {
  unsigned long env_start;
  unsigned long env_end;
  unsigned long name_value;
  unsigned long uid_value;
  __u32 off;
  __u8 in_truncation;
};

struct identity_scratch_t {
  identity_t identity;
  struct identity_scan_t scan;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct identity_scratch_t);
  __uint(max_entries, 1);
} identity_scratch SEC(".maps");

__always_inline static struct identity_scratch_t* get_identity_scratch() {
  unsigned int zero = 0;
  return bpf_map_lookup_elem(&identity_scratch, &zero);
}

struct task_identity_value_t {
  identity_t identity;
  __u64 creator_cgroup;
};

struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __type(key, __u32);
  __type(value, struct task_identity_value_t);
  __uint(max_entries, 0);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} task_identity SEC(".maps");

__always_inline static struct metrics_by_hook_t* identity_metrics(void) {
  struct metrics_t* m = get_metrics();
  return m ? &m->identity : NULL;
}

__always_inline static struct metrics_by_hook_t* identity_fork_metrics(void) {
  struct metrics_t* m = get_metrics();
  return m ? &m->identity_fork : NULL;
}

// Returns true if the task entered a new cgroup at exec.
//
// Prevents intra-cgroup execs from forging identity. Fails closed.
__always_inline static bool identity_runtime_entry(struct task_struct* task,
                                                   struct metrics_by_hook_t* metrics) {
  unsigned long own_cgroup = (unsigned long)task_memory_cgroup(task);
  if (own_cgroup == 0) {
    if (metrics) {
      metrics->ignored++;
    }
    return false;
  }
  // Creator cgroup is recorded at fork and survives reparenting
  // (parent exit rewrites real_parent to the reaper in a different
  // cgroup without the child moving). A differing current
  // parent alone is not trusted for pre-existing tasks.
  struct task_identity_value_t* creator_val = bpf_task_storage_get(&task_identity, task, 0, 0);
  if (creator_val != NULL && creator_val->creator_cgroup != 0) {
    bool is_entry = (unsigned long)creator_val->creator_cgroup != own_cgroup;
    if (!is_entry && metrics) {
      metrics->ignored++;
    }
    return is_entry;
  }
  if (metrics) {
    metrics->ignored++;
  }
  return false;
}

// Transfers the creator cgroup from parent to child.
__always_inline static void identity_record_creator(struct task_struct* child, struct task_struct* parent,
                                                    struct metrics_by_hook_t* metrics) {
  unsigned long pcgroup = (unsigned long)task_memory_cgroup(parent);
  if (pcgroup == 0) {
    return;
  }
  struct task_identity_value_t* storage =
      bpf_task_storage_get(&task_identity, child, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (storage == NULL) {
    if (metrics) {
      metrics->error++;
    }
    return;
  }
  storage->creator_cgroup = (__u64)pcgroup;
}

// Copies a field into dst from the src (userspace env memory.)
// Returns true if the copy succeeds, false otherwise
__always_inline static bool identity_copy_field(char* dst, __u32 dst_max, unsigned long src_addr) {
  if (src_addr == 0) {
    return false;
  }
  long ret = bpf_probe_read_user_str(dst, dst_max, (const void*)src_addr);
  if (ret > 0 && dst[0] != '\0') {
    return true;
  }
  dst[0] = '\0';
  return false;
}

__always_inline static bool identity_scan_done(const struct identity_scan_t* scan) {
  return scan->name_value != 0 && scan->uid_value != 0;
}

// Attempt to match the username and uid prefixes against the given string
// Sets scan->name_value or scan->uid_value if the prefix matches
__always_inline static void identity_try_match_env(struct identity_scan_t* scan, const char* buf,
                                                   __u32 len, unsigned long str_addr) {
  if (scan->name_value == 0) {
    if (len >= IDENTITY_NAME_PREFIX_LEN &&
        bpf_strncmp(buf, IDENTITY_NAME_PREFIX_LEN, IDENTITY_NAME_PREFIX) == 0) {
      if (len > IDENTITY_NAME_PREFIX_LEN && buf[IDENTITY_NAME_PREFIX_LEN] != '\0') {
        scan->name_value = str_addr + IDENTITY_NAME_PREFIX_LEN;
      }
    }
  }
  if (scan->uid_value == 0) {
    if (len >= IDENTITY_UID_PREFIX_LEN &&
        bpf_strncmp(buf, IDENTITY_UID_PREFIX_LEN, IDENTITY_UID_PREFIX) == 0) {
      if (len > IDENTITY_UID_PREFIX_LEN && buf[IDENTITY_UID_PREFIX_LEN] != '\0') {
        scan->uid_value = str_addr + IDENTITY_UID_PREFIX_LEN;
      }
    }
  }
}

// Resolve the scan's offset to an env address, with verifier-appeasing bounds checks
__always_inline static bool identity_resolve_str_addr(const struct identity_scan_t* scan,
                                                      unsigned long env_len,
                                                      unsigned long* out_addr) {
  __u32 off = scan->off;
  if (off >= env_len) {
    return false;
  }
  unsigned long addr = scan->env_start + off;
  if (addr >= scan->env_end) {
    return false;
  }
  *out_addr = addr;
  return true;
}

// Advance the scan to the next string, with verifier-appeasing bounds checks.
// len includes the terminating NUL (bpf_probe_read_user_str semantics), so
// adv == len moves to the next NUL-separated entry.
__always_inline static bool identity_advance(struct identity_scan_t* scan, __u32 len,
                                             unsigned long env_len) {
  __u32 off = scan->off;
  __u32 adv = len;
  if (off + adv < off) {
    return true;
  }
  if (off + adv > env_len) {
    scan->off = env_len;
    return true;
  }
  scan->off = off + adv;
  return false;
}

// Scan env one string at a time using a 256 byte stack buffer to appease the
// verifier.
//
// This is a bpf_loop callback, so offsets and addresses are validated for
// each iteration.
static long identity_scan_env_str(__u32 idx, void* _ctx) {
  struct identity_scratch_t* s = get_identity_scratch();
  if (s == NULL) {
    return 1;
  }
  struct identity_scan_t* scan = &s->scan;
  if (identity_scan_done(scan)) {
    return 1;
  }
  if (idx >= IDENTITY_MAX_PAGES * IDENTITY_MAX_STRINGS) {
    return 1;
  }

  unsigned long env_len = scan->env_end - scan->env_start;
  CLAMP_MAX(env_len, IDENTITY_MAX_ENV_SIZE);

  unsigned long str_addr;
  if (!identity_resolve_str_addr(scan, env_len, &str_addr)) {
    return 1;
  }

  char buf[IDENTITY_ENV_BUF_SIZE];
  long ret = bpf_probe_read_user_str(buf, IDENTITY_ENV_BUF_SIZE, (const void*)str_addr);
  if (ret <= 0) {
    scan->off++;
    return 0;
  }

  __u32 len = (__u32)ret;
  // bpf_probe_read_user_str returns buffer size (256) on truncation after
  // synthesising a NUL. The truncated chunk and its continuations are interior
  // to a single env value and must not be treated as new entries. Track
  // continuation until a non-truncated chunk (real NUL) is seen. Exact-fit
  // 255-char values also return 256 and are conservatively skipped, but this is
  // rare and harmless for the short prefixes
  bool truncated = (len == IDENTITY_ENV_BUF_SIZE);
  if (truncated) {
    scan->in_truncation = 1;
  } else if (scan->in_truncation) {
    // Tail of an overlong value; continuation ends here, do not match.
    scan->in_truncation = 0;
  } else {
    identity_try_match_env(scan, buf, len, str_addr);
    if (identity_scan_done(scan)) {
      return 1;
    }
  }

  if (identity_advance(scan, len, env_len)) {
    return 1;
  }
  return 0;
}

// Scan env for STACKROX_USER_* (max 16 KiB). Empty values are ignored.
__always_inline static bool identity_scan_env(struct identity_scratch_t* s,
                                              struct metrics_by_hook_t* metrics) {
  struct task_struct* task = bpf_get_current_task_btf();
  unsigned long env_start = BPF_CORE_READ(task, mm, env_start);
  unsigned long env_end = BPF_CORE_READ(task, mm, env_end);
  if (env_start == 0 || env_end <= env_start) {
    if (metrics) {
      metrics->ignored++;
    }
    return false;
  }

  s->scan.env_start = env_start;
  s->scan.env_end = env_end;
  s->scan.name_value = 0;
  s->scan.uid_value = 0;
  s->scan.off = 0;
  s->scan.in_truncation = 0;

  bpf_loop(IDENTITY_MAX_PAGES * IDENTITY_MAX_STRINGS, identity_scan_env_str, NULL, 0);

  if (!identity_scan_done(&s->scan)) {
    if (metrics) {
      metrics->ignored++;
    }
    return false;
  }

  __builtin_memset(&s->identity, 0, sizeof(s->identity));
  if (!identity_copy_field(s->identity.username, IDENTITY_USERNAME_MAX, s->scan.name_value) ||
      !identity_copy_field(s->identity.uid, IDENTITY_UID_MAX, s->scan.uid_value)) {
    if (metrics) {
      metrics->error++;
    }
    return false;
  }
  return true;
}

__always_inline static bool identity_copy_to_task_storage(struct task_struct* task, const identity_t* identity) {
  struct task_identity_value_t* storage =
      bpf_task_storage_get(&task_identity, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (storage == NULL) {
    return false;
  }
  __builtin_memcpy(&storage->identity, identity, sizeof(*identity));
  return true;
}

__always_inline static void identity_fill(process_t* p) {
  __builtin_memset(&p->identity, 0, sizeof(p->identity));
  struct task_struct* task = bpf_get_current_task_btf();
  if (task == NULL) {
    return;
  }
  struct task_struct* leader = bpf_task_acquire(task->group_leader);
  if (leader == NULL) {
    return;
  }
  struct task_identity_value_t* storage = bpf_task_storage_get(&task_identity, leader, 0, 0);
  if (storage != NULL) {
    p->identity = storage->identity;
  }
  bpf_task_release(leader);
}

#endif
